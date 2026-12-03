//! Negative worker-boundary fixture for the packaged CA role, not reconstruction
//! or hardware success. The overlaid image program deliberately exits unsuccessfully.
#[allow(dead_code)]
#[path = "support/http.rs"]
mod http;

use hyper::{Request, StatusCode, body::Bytes, header};
use nodekit::https;
use std::{fs, path::PathBuf, time::Duration};

#[tokio::test]
#[ignore = "requires actual packaged CA role with an explicitly overlaid negative worker probe"]
async fn packaged_ca_worker_hides_private_paths_and_refuses_probe_output()
-> Result<(), https::Error> {
    assert_eq!(std::env::var("NODEKIT_TEST_CA_WORKER_ROOT")?, "1");
    let jobs = PathBuf::from(std::env::var("NODEKIT_TEST_CA_WORKER_JOBS")?);
    let pid = std::env::var("NODEKIT_TEST_CA_PID")?.parse::<u32>()?;
    let output = PathBuf::from(std::env::var("NODEKIT_TEST_CA_WORKER_OUTPUT")?);
    let _canary = tokio::net::TcpListener::bind("127.0.0.1:39091").await?;
    let mut peer = http::peer::Peer::open(
        "127.0.0.1:0".parse()?,
        http::peer::Reply::LocalReplay,
        "nodekit",
    )
    .await;
    let mut connection = https::Connection::connect_ca("127.0.0.1:443".parse()?).await?;
    let initial = connection
        .request(
            Request::builder().uri("https://nodekit/node").body(())?,
            Bytes::new(),
            8192,
        )
        .await?;
    assert_eq!(initial.status(), StatusCode::OK);
    let assigned = connection
        .request(
            Request::builder()
                .method("PUT")
                .uri("https://nodekit/node")
                .header(header::IF_MATCH, initial.headers()[header::ETAG].clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(())?,
            Bytes::from(serde_json::to_vec(&serde_json::json!({
                "nodes":[{"id":"abcdef2345", "address":peer.address}],
            }))?),
            8192,
        )
        .await?;
    assert_eq!(assigned.status(), StatusCode::NO_CONTENT);
    let record = connection
        .while_open(tokio::time::timeout(
            Duration::from_secs(90),
            wait_for_probe(&jobs),
        ))
        .await???;
    let escaped = escaped_processes()?;
    assert!(
        !escaped.is_empty(),
        "escaped session must be running before removal"
    );
    let parent_session = session(pid)?;
    assert!(
        escaped
            .iter()
            .any(|pid| session(*pid).is_ok_and(|id| id != parent_session))
    );
    let cleared = connection
        .request(
            Request::builder()
                .method("PUT")
                .uri("https://nodekit/node")
                .header(header::IF_MATCH, assigned.headers()[header::ETAG].clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(())?,
            Bytes::from_static(b"{\"nodes\":[]}"),
            8192,
        )
        .await?;
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?
                .trim()
                .is_empty()
                && escaped.iter().all(|pid| process_stopped(*pid))
            {
                return Ok::<(), https::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    assert!(!record.join("prepared.json").exists());
    assert!(!record.join("binding.json").exists());
    assert!(peer.nonces.try_recv().is_ok());
    fs::copy(
        record.join("prepare-local.log"),
        output.join("worker-probe.log"),
    )?;
    fs::write(
        output.join("worker-probe.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"native-packaged-runtime-negative-probe-not-reconstruction-or-hardware",
            "normal_sandbox_path":true,"fixture_image_program":true,
            "escaped_session_stopped":true,"escaped_pids":escaped,
            "private_paths_and_network_boundaries":true,"assignment_removed":true,
            "supervisor_reaped":true,"prepared_result":false,"certificate_issued":false,
            "CA_approved":false,
        }))?,
    )?;
    peer.stop().await;
    Ok(())
}

async fn wait_for_probe(jobs: &std::path::Path) -> Result<PathBuf, https::Error> {
    loop {
        for entry in fs::read_dir(jobs)? {
            let entry = entry?;
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with("image-verification-")
            {
                continue;
            }
            if fs::read_to_string(entry.path().join("prepare-local.log")).is_ok_and(|log| {
                log.lines()
                    .any(|line| line.starts_with("QUALIFICATION_WORKER_BOUNDARIES_OK "))
                    && log
                        .lines()
                        .any(|line| line == "QUALIFICATION_ESCAPED_SESSION_READY")
            }) {
                return Ok(entry.path());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn session(pid: u32) -> Result<u32, https::Error> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat.rsplit_once(") ").ok_or("missing process fields")?;
    Ok(fields
        .split_whitespace()
        .nth(3)
        .ok_or("missing session ID")?
        .parse()?)
}

fn escaped_processes() -> std::io::Result<Vec<u32>> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if fs::read(entry.path().join("cmdline")).is_ok_and(|bytes| {
            String::from_utf8_lossy(&bytes).contains("nodekit-escaped-worker-qualification")
        }) {
            pids.push(pid);
        }
    }
    Ok(pids)
}

fn process_stopped(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(") ")
            .is_some_and(|(_, fields)| fields.starts_with('Z')),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}
