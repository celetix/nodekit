//! Synthetic peer for the Node's private, single-generation HTTP/1.1 socket.
//! No TCP listener, inference, prompt echo, request logging or external crates.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SOCKET: &str = "/run/engine/ipc.sock";
const MAX_BODY: usize = 2 * 1024 * 1024;
const USAGE: &str = r#"{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    Json,
    Stream { usage: bool },
}

// Skip one serde_json string without interpreting any of the prompt as control data.
fn after_text(text: &str) -> Option<&str> {
    let mut bytes = text.strip_prefix('"')?.bytes();
    loop {
        match bytes.next()? {
            b'"' => return text.get(text.len() - bytes.len()..),
            b'\\' => match bytes.next()? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => (),
                b'u' if (0..4).all(|_| bytes.next().is_some_and(|b| b.is_ascii_hexdigit())) => (),
                _ => return None,
            },
            0..=31 => return None,
            _ => (),
        }
    }
}

// Only the exact compact Generate serialization from task.rs, after decryption.
// This is not a parser for arbitrary provider JSON.
fn generate(body: &str, model: &str) -> Option<Reply> {
    let mut rest = body
        .strip_prefix(r#"{"model":""#)?
        .strip_prefix(model)?
        .strip_prefix(r#"","messages":["#)?;
    for _ in 0..1024 {
        rest = rest.strip_prefix(r#"{"role":""#)?;
        let (role, content) = rest.split_once(r#"","content":"#)?;
        if !matches!(role, "user" | "assistant" | "system") {
            return None;
        }
        rest = after_text(content)?.strip_prefix('}')?;
        if let Some(next) = rest.strip_prefix(',') {
            rest = next;
            continue;
        }
        let (limit, options) = rest
            .strip_prefix(r#"],"max_tokens":"#)?
            .split_once(r#","stream":"#)?;
        if limit.starts_with('0')
            || !limit.bytes().all(|b| b.is_ascii_digit())
            || !(1..=32768).contains(&limit.parse::<u32>().ok()?)
        {
            return None;
        }
        return match options {
            "false}" => Some(Reply::Json),
            "true}" | r#"true,"stream_options":{"include_usage":false}}"# => {
                Some(Reply::Stream { usage: false })
            }
            r#"true,"stream_options":{"include_usage":true}}"# => {
                Some(Reply::Stream { usage: true })
            }
            _ => None,
        };
    }
    None
}

fn send(socket: &mut UnixStream, status: &str, body: &str) -> io::Result<()> {
    write!(
        socket,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn answer(socket: &mut UnixStream, model: &str, id: u64, reply: Reply) -> io::Result<()> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let fields = format!(r#""id":"chatcmpl-mock-{id}","model":"{model}","created":{timestamp}"#);
    let Reply::Stream { usage } = reply else {
        let message =
            r#"{"index":0,"message":{"role":"assistant","content":"MOCK"},"finish_reason":"stop"}"#;
        let json = format!(
            r#"{{{fields},"object":"chat.completion","choices":[{message}],"usage":{USAGE}}}"#
        );
        return send(socket, "200 OK", &json);
    };
    // An explicit close delimits the body. A truncated stream never gets [DONE].
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\n"
    )?;
    let chunk = format!(r#"{fields},"object":"chat.completion.chunk""#);
    for choice in [
        r#"{"index":0,"delta":{"role":"assistant"},"finish_reason":null}"#,
        r#"{"index":0,"delta":{"content":"MOCK"},"finish_reason":null}"#,
        r#"{"index":0,"delta":{},"finish_reason":"stop"}"#,
    ] {
        write!(socket, "data: {{{chunk},\"choices\":[{choice}]}}\n\n")?;
    }
    if usage {
        write!(
            socket,
            "data: {{{chunk},\"choices\":[],\"usage\":{USAGE}}}\n\n"
        )?;
    }
    socket.write_all(b"data: [DONE]\n\n")
}

fn serve(mut socket: UnixStream, model: &str, id: u64, paused: &mut bool) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    let mut reader = BufReader::new(&socket);
    let mut head = (&mut reader).take(16 * 1024);
    let mut route = String::new();
    head.read_line(&mut route)?;
    let mut length = None;
    let mut json = None;
    let mut line = String::new();
    loop {
        line.clear();
        head.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let Some((key, value)) = line.strip_suffix("\r\n").and_then(|h| h.split_once(':')) else {
            return send(&mut socket, "400 Bad Request", "");
        };
        let value = value.trim();
        if key.eq_ignore_ascii_case("content-length") {
            let Ok(size) = value.parse::<usize>() else {
                return send(&mut socket, "400 Bad Request", "");
            };
            if size > MAX_BODY || length.replace(size).is_some() {
                return send(&mut socket, "400 Bad Request", "");
            }
        } else if key.eq_ignore_ascii_case("content-type") {
            if json
                .replace(value.eq_ignore_ascii_case("application/json"))
                .is_some()
            {
                return send(&mut socket, "400 Bad Request", "");
            }
        } else if key.eq_ignore_ascii_case("transfer-encoding")
            || key.eq_ignore_ascii_case("content-encoding")
        {
            return send(&mut socket, "400 Bad Request", "");
        }
    }
    let mut data = vec![0; length.unwrap_or_default()];
    reader.read_exact(&mut data)?;
    match route.as_str() {
        "POST /pause HTTP/1.1\r\n" if data.is_empty() => {
            *paused = true;
            socket.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        }
        _ if *paused => send(&mut socket, "503 Service Unavailable", ""),
        "GET /health HTTP/1.1\r\n" if data.is_empty() => send(&mut socket, "200 OK", "{}"),
        "GET /v1/models HTTP/1.1\r\n" if data.is_empty() => send(
            &mut socket,
            "200 OK",
            &format!(r#"{{"data":[{{"id":"{model}"}}]}}"#),
        ),
        "POST /v1/chat/completions HTTP/1.1\r\n" if json == Some(true) => {
            match std::str::from_utf8(&data)
                .ok()
                .and_then(|body| generate(body, model))
            {
                Some(reply) => answer(&mut socket, model, id, reply),
                None => send(&mut socket, "400 Bad Request", ""),
            }
        }
        _ => send(&mut socket, "404 Not Found", ""),
    }
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let model = args.next().unwrap_or_default();
    if args.next().is_some()
        || model.len() > 256
        || !model
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        || model.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(io::Error::other("invalid model name"));
    }
    // Require the real verified projection before publishing the socket.
    File::open("/model/config.json")?.read_exact(&mut [0])?;
    let listener = UnixListener::bind(SOCKET)?;
    // Serving serially means pause cannot acknowledge while a response is in flight.
    let mut paused = false;
    for (id, stream) in (1_u64..).zip(listener.incoming()) {
        let _ = serve(stream?, &model, id, &mut paused);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{"model":"sku","messages":[{"role":"system","content":""},{"role":"user","content":"서울\n\"stream\":true,\"include_usage\":true"}],"max_tokens":12,"stream":false}"#;

    fn exchange(request: &str, paused: &mut bool) -> String {
        let (mut client, engine) = UnixStream::pair().unwrap();
        client.write_all(request.as_bytes()).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        serve(engine, "sku", 1, paused).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        reply
    }

    fn post(body: &str) -> String {
        format!(
            "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn prompt_cannot_select_streaming_or_usage() {
        let mut paused = false;
        let response = exchange(&post(BODY), &mut paused);
        assert!(response.contains("application/json") && response.contains("MOCK"));
        assert!(!response.contains("서울"));
        assert_eq!(generate(BODY, "other"), None);
        assert_eq!(generate(&format!("{BODY}x"), "sku"), None);
        let stream = BODY.strip_suffix("false}").unwrap();
        for (suffix, count) in [
            ("true}", 4),
            (r#"true,"stream_options":{"include_usage":false}}"#, 4),
            (r#"true,"stream_options":{"include_usage":true}}"#, 5),
        ] {
            let reply = exchange(&post(&format!("{stream}{suffix}")), &mut paused);
            assert!(reply.contains("text/event-stream") && reply.ends_with("data: [DONE]\n\n"));
            assert_eq!(reply.matches("data: ").count(), count);
            assert_eq!(reply.contains(USAGE), count == 5);
        }
    }

    #[test]
    fn readiness_framing_and_pause() {
        let mut paused = false;
        for path in ["/health", "/v1/models"] {
            let response = exchange(&format!("GET {path} HTTP/1.1\r\n\r\n"), &mut paused);
            assert!(response.starts_with("HTTP/1.1 200"));
            if path == "/v1/models" {
                assert!(response.contains(r#"{"data":[{"id":"sku"}]}"#));
            }
        }
        for invalid in [
            "Transfer-Encoding: chunked",
            "Content-Length: 0\r\nContent-Length: 0",
            "Content-Length: 9999999",
        ] {
            assert!(
                exchange(
                    &format!("POST /pause HTTP/1.1\r\n{invalid}\r\n\r\n"),
                    &mut paused
                )
                .starts_with("HTTP/1.1 400")
            );
            assert!(!paused);
        }
        assert!(exchange("POST /pause HTTP/1.1\r\n\r\n", &mut paused).starts_with("HTTP/1.1 204"));
        assert!(exchange(&post(BODY), &mut paused).starts_with("HTTP/1.1 503"));
    }
}
