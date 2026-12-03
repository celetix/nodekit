//! Operator-assigned negative endpoint. It replays a previously captured public
//! response without repairing its nonce/key binding; it never signs or installs.
#[allow(dead_code)]
#[path = "support/http.rs"]
mod http;

use nodekit::{
    https,
    verification::{Evidence, EvidenceBody, tdx},
};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, sync::atomic::Ordering, time::Duration};

#[tokio::test]
#[ignore = "explicit temporary GCP CA assignment to a firewall-scoped replay endpoint"]
async fn replay_endpoint_observes_fresh_challenges_without_installation() -> Result<(), https::Error>
{
    assert_eq!(std::env::var("NODEKIT_TEST_LIVE_GCP")?, "1");
    let ca: std::net::IpAddr = std::env::var("NODEKIT_TEST_REPLAY_CA_IP")?.parse()?;
    let path =
        PathBuf::from(std::env::var_os("NODEKIT_TEST_REPLAY_BODY").ok_or("missing replay body")?);
    let bytes = fs::read(&path)?;
    let body = EvidenceBody::parse(&bytes)?;
    assert_eq!(body.provider, "gcp");
    assert_eq!(body.manifest.as_bytes(), nodekit::MANIFEST);
    let evidence = Evidence {
        report: body.report,
        auxiliary: body.auxiliary,
    };
    let output = PathBuf::from(
        std::env::var_os("NODEKIT_TEST_REPLAY_OUTPUT").ok_or("missing replay output")?,
    );
    fs::create_dir(&output)?;
    let mut peer = http::peer::Peer::open(
        "0.0.0.0:443".parse()?,
        http::peer::Reply::SavedReplay,
        "nodekit",
    )
    .await;
    fs::write(output.join("spki.der"), &peer.spki)?;
    fs::write(output.join("ready"), "explicit assignment still required\n")?;
    let started = tokio::time::Instant::now();
    let mut nonces = Vec::new();
    while started.elapsed() < Duration::from_secs(180) {
        assert_eq!(
            peer.installations.load(Ordering::SeqCst),
            0,
            "CA attempted installation on invalid replay evidence"
        );
        if output.join("stop").exists() {
            break;
        }
        if let Ok(Some(nonce)) =
            tokio::time::timeout(Duration::from_millis(250), peer.nonces.recv()).await
        {
            assert!(!nonces.contains(&nonce));
            let expected = nodekit::attestation::report_data(&nonce, &peer.spki);
            assert!(tdx::Verifier::check_evidence(&evidence, expected).is_err());
            nonces.push(nonce);
            fs::write(
                output.join("challenges.json"),
                serde_json::to_vec_pretty(&nonces)?,
            )?;
        }
    }
    let attempts = peer.installations.load(Ordering::SeqCst);
    peer.stop().await;
    assert!(
        nonces.len() >= 2,
        "need metadata and fresh verification challenges"
    );
    assert_eq!(attempts, 0);
    let exchanges = peer.exchanges.lock().unwrap().clone();
    assert!(exchanges.iter().all(|(remote, _)| remote.ip() == ca));
    assert!(
        exchanges.iter().any(|(remote, _)| {
            exchanges
                .iter()
                .filter(|(address, _)| address == remote)
                .count()
                >= 2
        }),
        "need a same-connection rechallenge, not only separate bootstrap retries"
    );
    assert_eq!(
        fs::read(&path)?,
        bytes,
        "replay payload changed during observation"
    );
    fs::write(
        output.join("proof.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"operator-assigned-negative-endpoint-not-production-control-authorization",
            "replay_sha256":format!("{:x}",Sha256::digest(&bytes)),"challenges":nonces,
            "observed_seconds":started.elapsed().as_secs(),"installation_attempts":attempts,
            "same_connection_rechallenge":true,"exchanges":exchanges,
            "binding_invalid_for_endpoint_key":true,"CA_approved":false,
        }))?,
    )?;
    Ok(())
}
