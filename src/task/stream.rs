//! Pull one complete engine SSE event at a time. A transport EOF cannot create `[DONE]`.
mod protection;
use super::{ActiveTask, OUTPUT_LIMIT, Value, io};
use hyper::body::{Body, Bytes, Frame};
use protection::Sealing;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::time::{Instant, Sleep, sleep_until};

const EVENT_LIMIT: usize = 128 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Deltas { include_usage: bool },
    Usage,
    End,
    Done,
}

pub(super) struct Events {
    upstream: reqwest::Body,
    chunk: Bytes,
    pending: Vec<u8>,
    received: usize,
    deadline: Pin<Box<Sleep>>,
    model: String,
    id: Option<String>,
    phase: Phase,
    protection: Option<Sealing>,
    failed: bool,
    _guard: ActiveTask,
}

impl Events {
    pub(super) fn new(
        upstream: reqwest::Body,
        deadline: Instant,
        model: String,
        include_usage: bool,
        guard: ActiveTask,
    ) -> Self {
        Self {
            upstream,
            chunk: Bytes::new(),
            pending: vec![],
            received: 0,
            deadline: Box::pin(sleep_until(deadline)),
            model,
            id: None,
            phase: Phase::Deltas { include_usage },
            protection: None,
            failed: false,
            _guard: guard,
        }
    }

    pub(super) fn protect(
        mut self,
        binding: &super::Acquired,
        context: &crate::session::output::model::Record,
    ) -> Self {
        let end = self.deadline.deadline().min(binding.deadline());
        self.deadline = Box::pin(sleep_until(end));
        self.protection = Some(Sealing::new(&self.model, binding, context));
        self
    }

    // Framing, JSON and terminal validation precede release of this event. Keep
    // upstream bytes intact (including UTF-8 split between HTTP frames).
    fn validate(&mut self, event: &[u8]) -> Result<(), io::Error> {
        // The supported engine emits LF or CRLF. Do not let a bare CR be
        // interpreted as a different event boundary by a downstream SSE parser.
        if event.windows(2).any(|w| w[0] == b'\r' && w[1] != b'\n') {
            return Err(invalid());
        }
        let mut data = None;
        for line in std::str::from_utf8(event).map_err(|_| invalid())?.lines() {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let value = line.strip_prefix("data:").ok_or_else(invalid)?;
            if data
                .replace(value.strip_prefix(' ').unwrap_or(value))
                .is_some()
            {
                return Err(invalid());
            }
        }
        let Some(data) = data else {
            return Ok(());
        };
        if data == "[DONE]" {
            if self.phase != Phase::End {
                return Err(invalid());
            }
            self.phase = Phase::Done;
            return Ok(());
        }
        let v: Value = serde_json::from_str(data).map_err(|_| invalid())?;
        let id = v["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        if v["object"] != "chat.completion.chunk"
            || v["model"] != self.model
            || self.id.as_deref().is_some_and(|stored| stored != id)
        {
            return Err(invalid());
        }
        if self.id.is_none() {
            self.id = Some(id.to_owned());
        }
        match (self.phase, v["choices"].as_array().map(Vec::as_slice)) {
            (Phase::Usage, Some([])) if v["usage"].is_object() => self.phase = Phase::End,
            (Phase::Deltas { include_usage }, Some([c]))
                if c["index"] == 0
                    && c["delta"].is_object()
                    && (c["delta"]["role"].is_null() || c["delta"]["role"] == "assistant")
                    && (c["delta"]["content"].is_null() || c["delta"]["content"].is_string()) =>
            {
                if !c["finish_reason"].is_null() {
                    if !matches!(c["finish_reason"].as_str(), Some("stop" | "length")) {
                        return Err(invalid());
                    }
                    self.phase = if include_usage {
                        Phase::Usage
                    } else {
                        Phase::End
                    };
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "incomplete or invalid engine stream",
    )
}

impl Body for Events {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.failed {
            return Poll::Ready(None);
        }
        let next = self.poll_event(cx);
        if matches!(&next, Poll::Ready(Some(Err(_)))) {
            self.failed = true;
        }
        next
    }
}

impl Events {
    fn poll_event(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        loop {
            if self.phase == Phase::Done && self.protection.is_none() {
                return Poll::Ready(None);
            }
            if let Some(s) = &self.protection
                && !s.live()
            {
                return Poll::Ready(Some(Err(invalid())));
            }
            if self.deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "engine stream deadline",
                ))));
            }
            if let Some(s) = &mut self.protection {
                if let Some(bytes) = s.pop() {
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
                if s.finished() {
                    return Poll::Ready(None);
                }
            }
            if self.phase == Phase::Done {
                if !self.chunk.is_empty() {
                    return Poll::Ready(Some(Err(invalid())));
                }
                match ready!(Pin::new(&mut self.upstream).poll_frame(cx)) {
                    None => {
                        self.protection.as_mut().expect("protected end").finish()?;
                        continue;
                    }
                    Some(Ok(f)) if f.data_ref().is_some_and(Bytes::is_empty) => continue,
                    _ => return Poll::Ready(Some(Err(invalid()))),
                }
            }
            while !self.chunk.is_empty() {
                let n = self
                    .chunk
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(self.chunk.len(), |p| p + 1);
                if n > EVENT_LIMIT - self.pending.len() {
                    return Poll::Ready(Some(Err(invalid())));
                }
                let piece = self.chunk.split_to(n);
                self.pending.extend_from_slice(&piece);
                if self.pending.ends_with(b"\n\n") || self.pending.ends_with(b"\n\r\n") {
                    let event = std::mem::take(&mut self.pending);
                    self.validate(&event)?;
                    if let Some(s) = &mut self.protection {
                        s.accept(&event)?;
                        break;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(event)))));
                }
            }
            if !self.chunk.is_empty()
                || self.phase == Phase::Done
                || self.protection.as_ref().is_some_and(Sealing::pending)
            {
                continue;
            }
            match ready!(Pin::new(&mut self.upstream).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Ok(bytes) = frame.into_data() else {
                        return Poll::Ready(Some(Err(invalid())));
                    };
                    if bytes.len() > OUTPUT_LIMIT - self.received {
                        return Poll::Ready(Some(Err(invalid())));
                    }
                    self.received += bytes.len();
                    self.chunk = bytes;
                }
                Some(Err(_)) | None => return Poll::Ready(Some(Err(invalid()))),
            }
        }
    }
}
