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
async fn packaged_ca_worker_drops_privileges_and_refuses_probe_output() -> Result<(), https::Error>
{
    assert_eq!(std::env::var("NODEKIT_TEST_CA_WORKER_ROOT")?, "1");
    let jobs = PathBuf::from(std::env::var("NODEKIT_TEST_CA_WORKER_JOBS")?);
    let pid = std::env::var("NODEKIT_TEST_CA_PID")?.parse::<u32>()?;
    let output = PathBuf::from(std::env::var("NODEKIT_TEST_CA_WORKER_OUTPUT")?);
    let mut peer = http::peer::Peer::open(
        "127.0.0.1:0".parse()?,
        http::peer::Reply::LocalReplay,
        "nodekit",
    )
    .await;
    let mut connection = http::management_connection().await?;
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
    let children = probe_processes()?;
    assert!(
        children.len() >= 2,
        "expected worker and group child before cancellation"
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
                && children.iter().all(|pid| process_stopped(*pid))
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
    fs::copy(record.join("measure.log"), output.join("worker-probe.log"))?;
    fs::write(
        output.join("worker-probe.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"native-packaged-runtime-negative-probe-not-reconstruction-or-hardware",
            "direct_measurement":true,"fixture_image_program":true,
            "private_pty":true,"ordinary_sandbox_build":true,
            "process_group_stopped":true,"probe_pids":children,
            "no_new_privileges":true,"assignment_removed":true,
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
            if fs::read_to_string(entry.path().join("measure.log")).is_ok_and(|log| {
                log.lines().any(|line| {
                    line.starts_with("QUALIFICATION_WORKER_BOUNDARIES_OK ")
                        && line.ends_with(" pty=1 sandbox_build=1")
                }) && log
                    .lines()
                    .any(|line| line == "QUALIFICATION_GROUP_CHILD_READY")
            }) {
                return Ok(entry.path());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn probe_processes() -> std::io::Result<Vec<u32>> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if fs::read(entry.path().join("cmdline")).is_ok_and(|bytes| {
            String::from_utf8_lossy(&bytes).contains("image-verification-")
                && bytes.split(|b| *b == 0).any(|v| v == b"measure")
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
