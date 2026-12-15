//! Ignored library test, also standing in for NTPD in the disposable role fixture.
//! The synthetic inventory is private to this test, never a production constructor.
use crate::{
    engine::{Engine, Model, State},
    model::{ModelFile, hub::Inventory, inventory_digest, store::VerifiedFiles},
    state::Desired,
};
use ::attestation::{Attester as _, tdx::Attester};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn wait_for(ready: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(12);
    while !ready() {
        assert!(Instant::now() < end, "engine transition timed out");
        thread::sleep(Duration::from_millis(20));
    }
}

fn prepared(placement: &str) -> Model {
    let files = [
        ("config.json", &b"{}"[..]),
        ("model.safetensors", &b"weights"[..]),
    ]
    .into_iter()
    .map(|(path, bytes)| ModelFile {
        path: path.to_owned(),
        size: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes)),
    })
    .collect::<Vec<_>>();
    let source = "test/fixture".to_owned();
    let revision = "a".repeat(40);
    let origin = Inventory {
        digest: inventory_digest(&source, &revision, &files).unwrap(),
        files,
        source,
        revision,
        raw: std::collections::BTreeMap::new(),
    };
    let disk = fs::File::open("/disk").unwrap();
    let verified = VerifiedFiles::open(&disk, &origin).unwrap();
    let mut desired = Desired::default();
    let snapshot = json!({
        "generation": 1,
        "models": [{"id":"fixture", "source":origin.source(), "revision":origin.revision()}],
        "placements": [{"id":placement, "model":"fixture", "state":"running"}],
    });
    desired
        .accept(&serde_json::to_vec(&snapshot).unwrap())
        .unwrap();
    let model = desired.mount(1, placement, verified).unwrap();
    assert_eq!(model.execution().0, placement);
    assert_eq!(model.execution().1.digest(), origin.digest());
    model.assert_readonly_fixture();
    model
}

#[test]
#[ignore = "only inside the disposable engine_runtime_fixture.py namespaces"]
fn lifecycle() {
    for fd in 4..=7 {
        assert!(!Path::new(&format!("/proc/self/fd/{fd}")).exists());
    }
    for path in [
        "/dev/nvidiactl",
        "/dev/nvidia7",
        "/dev/nvidia-uvm",
        "/dev/nodekit-gpu",
    ] {
        assert!(fs::symlink_metadata(path).is_err());
    }
    if std::env::args().next().unwrap().ends_with("ntpd") {
        loop {
            thread::park();
        }
    }
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    let files = limits
        .lines()
        .find_map(|s| s.strip_prefix("Max open files"))
        .unwrap();
    assert_eq!(
        files.split_whitespace().take(2).collect::<Vec<_>>(),
        ["16384", "16384"]
    );
    assert_eq!(fs::metadata("/proc/self/fd/0").unwrap().rdev(), 0x103);
    assert!(!Path::new("/run/log").exists());
    let bundle = "/etc/ssl/certs/ca-certificates.crt";
    assert!(fs::metadata(bundle).unwrap().len() > 0);
    assert!(fs::OpenOptions::new().write(true).open(bundle).is_err());
    let model = prepared("pabc23");
    let engine = Engine::new();
    assert!(engine.start(model.clone()));
    assert!(!engine.start(model.clone()));
    let control = engine.clone();
    thread::spawn(move || {
        let socket = Path::new("/run/engine/ipc.sock");
        let mut previous = None;
        for expected in ["cold", "warm"] {
            wait_for(|| {
                control.state() == State::Ready
                    && fs::symlink_metadata(socket).is_ok_and(|m| Some(m.ino()) != previous)
            });
            previous = Some(fs::symlink_metadata(socket).unwrap().ino());
            let mut s = UnixStream::connect(socket).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 7\r\n\r\nfixture")
                .unwrap();
            let mut body = String::new();
            s.read_to_string(&mut body).unwrap();
            assert!(body.contains(&format!("\"content\":\"{expected}\"")));
        }
        control.stop();
        wait_for(|| control.state() == State::Idle && !socket.exists());
        assert!(!control.restart());
        control.switch(model);
        wait_for(|| control.state() == State::Ready);
        let held = fs::symlink_metadata(socket).unwrap().ino();
        assert!(control.drain());
        wait_for(|| control.state() == State::Drained);
        assert_eq!(fs::symlink_metadata(socket).unwrap().ino(), held);
        assert!(!control.restart());
        control.stop();
        wait_for(|| control.state() == State::Idle && !socket.exists());
        control.switch(prepared("pabc24"));
        wait_for(|| control.state() == State::Ready);
        let before = fs::symlink_metadata(socket).unwrap().ino();
        assert!(control.restart());
        wait_for(|| {
            control.state() == State::Ready
                && fs::symlink_metadata(socket).is_ok_and(|m| m.ino() != before)
        });
        let mut ready = fs::symlink_metadata(socket).unwrap().ino();
        fs::write("/run/nodekit/passed", b"cold warm").unwrap();
        // A listening socket alone does not mean the manager completed both
        // readiness probes. Exercise OOM only against a published generation.
        for marker in ["waiter-ready", "oom-ready"] {
            wait_for(|| {
                control.state() == State::Ready
                    && fs::symlink_metadata(socket).is_ok_and(|m| m.ino() != ready)
            });
            ready = fs::symlink_metadata(socket).unwrap().ino();
            fs::write(Path::new("/run/nodekit").join(marker), b"ready").unwrap();
        }
    });
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    crate::engine::run(key, Attester::open().unwrap(), engine).unwrap();
}
