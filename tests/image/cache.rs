use std::{
    os::unix::fs::{PermissionsExt, symlink},
    sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::*;

#[test]
fn internal_target_jobs_are_allowed_without_exposing_source_or_cache_outputs() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let jobs = source.join("target/image/jobs");
    fs::create_dir_all(&jobs).unwrap();
    fs::create_dir(source.join("src")).unwrap();
    let cache = source.join("target/image/cache");
    private_directory(&cache).unwrap();
    paths(&source, &cache, &jobs.join("result.json")).unwrap();
    assert!(paths(&source, &cache, &source.join("src/result.json")).is_err());
    assert!(paths(&source, &cache, &cache.join("result.json")).is_err());
    fs::write(jobs.join("result.json"), b"old").unwrap();
    assert!(paths(&source, &cache, &jobs.join("result.json")).is_err());
    std::os::unix::fs::symlink(source.join("src"), jobs.join("escape")).unwrap();
    assert!(paths(&source, &cache, &jobs.join("escape/result.json")).is_err());
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_owned()
}

fn request() -> Request {
    Request {
        target: Target::Node,
        revision: "a".repeat(40),
        provider: "gcp".into(),
        format: None,
        manifest: include_str!("../../manifest.toml").into(),
    }
}

fn capture() -> Captured {
    Captured::local(&root(), &request()).unwrap()
}

fn cache_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn fixture(pending: &Path) -> Result<Dependency> {
    crate::components::tests::cache_fixture(&pending.join("workspace/target/image"), "gcp-assembly")
}

#[test]
fn exact_manifest_bytes_and_revision_separate_builds() {
    let original = capture();
    let mut changed = request();
    changed
        .manifest
        .push_str("\n# another recipe serialization\n");
    let other = Captured::local(&root(), &changed).unwrap();
    assert_ne!(
        original.identity.key().unwrap(),
        other.identity.key().unwrap()
    );
    assert_ne!(original.source.source_hash(), other.source.source_hash());
    assert_eq!(
        original.identity.environment_sha256,
        other.identity.environment_sha256
    );
    let dir = tempfile::tempdir().unwrap();
    other
        .source
        .stage(dir.path(), &other.recipe.sources)
        .unwrap();
    assert_eq!(
        fs::read(dir.path().join("manifest.toml")).unwrap(),
        changed.manifest.as_bytes()
    );

    changed = request();
    changed.revision = "b".repeat(40);
    let other = Captured::local(&root(), &changed).unwrap();
    assert_ne!(
        original.identity.key().unwrap(),
        other.identity.key().unwrap()
    );
    assert_eq!(original.source.source_hash(), other.source.source_hash());
}

#[test]
fn different_valid_recipe_at_same_revision_is_not_rejected_for_checkout_mismatch() {
    let original = capture();
    let mut changed = request();
    changed.manifest = changed
        .manifest
        .replace("network_profile = \"dhcp\"", "network_profile = \"static\"");
    assert_ne!(changed.manifest, request().manifest);
    let other = Captured::local(&root(), &changed).unwrap();
    assert_ne!(
        original.identity.key().unwrap(),
        other.identity.key().unwrap()
    );
    assert_eq!(original.identity.revision, other.identity.revision);
}

#[test]
fn all_declared_inputs_invalidate_key_and_default_format_is_normalized() {
    let original = capture();
    for field in 0..9 {
        let mut other = original.identity.clone();
        match field {
            0 => other.revision = "b".repeat(40),
            1 => other.provider = "native".into(),
            2 => other.format = Some("intel-tdx-v5".into()),
            3 => other.manifest_sha256 = "b".repeat(64),
            4 => other.image_sha256 = "b".repeat(64),
            5 => other.workspace_sha256 = "b".repeat(64),
            6 => other.environment_sha256 = "b".repeat(64),
            7 => other.closure_sha256 = "b".repeat(64),
            _ => other.target = Target::Ca,
        }
        assert_ne!(original.identity.key().unwrap(), other.key().unwrap());
    }
    let mut explicit = request();
    explicit.format = Some("intel-tdx-v4".into());
    assert_eq!(
        original.identity,
        Captured::local(&root(), &explicit).unwrap().identity
    );
    explicit.format = Some("intel-tdx-v5".into());
    assert_ne!(
        original.identity.key().unwrap(),
        Captured::local(&root(), &explicit)
            .unwrap()
            .identity
            .key()
            .unwrap()
    );
}

#[test]
fn preparation_target_defaults_only_at_the_request_boundary() {
    let mut value = serde_json::to_value(request()).unwrap();
    value.as_object_mut().unwrap().remove("target");
    assert_eq!(
        serde_json::from_value::<Request>(value.clone())
            .unwrap()
            .target,
        Target::Node
    );
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!("CA"),
        serde_json::json!("gcp"),
    ] {
        value["target"] = invalid;
        assert!(serde_json::from_value::<Request>(value.clone()).is_err());
    }
    let mut value = serde_json::to_value(capture().identity).unwrap();
    value.as_object_mut().unwrap().remove("target");
    assert!(serde_json::from_value::<Identity>(value).is_err());
}

#[test]
fn ca_capture_cannot_reuse_node_identity_or_cache_key() {
    let node = capture();
    let mut candidate = request();
    candidate.target = Target::Ca;
    let ca = Captured::local(&root(), &candidate).unwrap();
    assert_eq!(ca.identity.target, Target::Ca);
    assert_ne!(node.identity, ca.identity);
    assert_ne!(node.identity.key().unwrap(), ca.identity.key().unwrap());
    assert_eq!(node.identity.closure_sha256, ca.identity.closure_sha256);
}

#[test]
fn changed_local_runtime_changes_key_but_changed_launcher_requires_recompile() {
    let original = capture();
    let staged = tempfile::tempdir().unwrap();
    original
        .source
        .stage(staged.path(), &original.recipe.sources)
        .unwrap();
    let source = staged.path().join("src/main.rs");
    let mut bytes = fs::read(&source).unwrap();
    bytes.extend(b"\n// changed local source at the same revision\n");
    fs::write(source, bytes).unwrap();
    let other = Captured::local(staged.path(), &request()).unwrap();
    assert_ne!(
        original.identity.key().unwrap(),
        other.identity.key().unwrap()
    );
    fs::write(
        staged.path().join("image/src/build.rs"),
        b"different launcher",
    )
    .unwrap();
    assert!(Captured::local(staged.path(), &request()).is_err());
}

#[test]
fn strict_bounded_request_has_no_quote_nonce_or_peer_path_fields() {
    let mut input = serde_json::json!({
        "revision": "a".repeat(40), "provider": "gcp", "manifest": request().manifest,
    });
    for field in ["quote", "nonce", "report", "spki", "source", "command"] {
        input[field] = serde_json::json!("untrusted");
        assert!(serde_json::from_value::<Request>(input.clone()).is_err());
        input.as_object_mut().unwrap().remove(field);
    }
    for revision in [
        "",
        "HEAD",
        "../source",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let mut changed = request();
        changed.revision = revision.into();
        assert!(Captured::local(&root(), &changed).is_err());
    }
    let mut changed = request();
    changed.manifest = " ".repeat(64 * 1024 + 1);
    assert!(Captured::local(&root(), &changed).is_err());
    changed = request();
    changed.format = Some("amd-sev-snp-v3".into());
    assert!(Captured::local(&root(), &changed).is_err());
    changed = request();
    changed.provider = "native".into();
    changed.format = Some("intel-tdx-v4".into());
    assert!(Captured::local(&root(), &changed).is_err());
}

#[test]
fn lock_changes_are_not_implicitly_approved_or_updated() {
    let mut changed = request();
    let original = capture();
    changed.manifest = changed
        .manifest
        .replace(&original.identity.environment_sha256, &"0".repeat(64));
    assert_ne!(changed.manifest, request().manifest);
    assert!(Captured::local(&root(), &changed).is_err());
}

#[test]
fn cache_hit_reopens_receipt_and_manifest_variant_builds_separately() {
    let dir = cache_directory();
    let identity = capture().identity;
    let first = cached(dir.path(), &identity, fixture).unwrap();
    let second = cached(dir.path(), &identity, |_| {
        panic!("cache hit must not build")
    })
    .unwrap();
    assert_eq!(first.root(), second.root());
    let mut other = identity;
    other.manifest_sha256 = "b".repeat(64);
    let third = cached(dir.path(), &other, fixture).unwrap();
    assert_ne!(first.root(), third.root());
    first.recheck().unwrap();
    third.recheck().unwrap();
}

#[test]
fn concurrent_same_key_preparations_build_once() {
    let dir = cache_directory();
    let identity = capture().identity;
    let barrier = Barrier::new(2);
    let calls = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let work = || {
            barrier.wait();
            cached(dir.path(), &identity, |pending| {
                calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(50));
                fixture(pending)
            })
            .unwrap()
            .root()
            .to_owned()
        };
        let first = scope.spawn(work);
        let second = scope.spawn(work);
        assert_eq!(first.join().unwrap(), second.join().unwrap());
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn failed_or_abandoned_build_is_not_a_hit_and_retry_can_publish() {
    let dir = cache_directory();
    let identity = capture().identity;
    assert!(
        cached(dir.path(), &identity, |pending| {
            fs::write(pending.join("partial"), "unfinished")?;
            bail!("interrupted")
        })
        .is_err()
    );
    assert!(!dir.path().join(identity.key().unwrap()).exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1); // locks only
    fs::create_dir(dir.path().join(".pending-abandoned")).unwrap();
    let image = cached(dir.path(), &identity, fixture).unwrap();
    image.recheck().unwrap();
}

#[test]
fn corrupted_payload_is_an_error_not_a_hit_or_silent_rebuild() {
    let dir = cache_directory();
    let identity = capture().identity;
    let image = cached(dir.path(), &identity, fixture).unwrap();
    fs::write(image.root().join("result"), "tampered").unwrap();
    assert!(
        cached(dir.path(), &identity, |_| panic!(
            "must not silently rebuild corrupt cache"
        ))
        .is_err()
    );
}

#[test]
fn incomplete_wrong_input_and_traversing_receipts_are_rejected() {
    for mutation in 0..4 {
        let dir = cache_directory();
        let identity = capture().identity;
        cached(dir.path(), &identity, fixture).unwrap();
        let receipt = dir
            .path()
            .join(identity.key().unwrap())
            .join("complete.json");
        let mut complete: Complete = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
        match mutation {
            0 => complete.inputs.revision = "b".repeat(40),
            1 => complete.artifact_key = "../../elsewhere".into(),
            2 => complete.payload_sha256 = "b".repeat(64),
            _ => {
                fs::remove_file(&receipt).unwrap();
            }
        }
        if mutation != 3 {
            fs::write(&receipt, serde_json::to_vec(&complete).unwrap()).unwrap();
        }
        assert!(
            cached(dir.path(), &identity, |_| panic!(
                "invalid cache must fail closed"
            ))
            .is_err()
        );
    }
}

#[test]
fn cache_and_receipt_symlinks_and_shared_directory_are_rejected() {
    let dir = cache_directory();
    let identity = capture().identity;
    let link = dir.path().join("link");
    symlink(dir.path(), &link).unwrap();
    assert!(cached(&link, &identity, fixture).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(cached(dir.path(), &identity, fixture).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let entry = dir.path().join(identity.key().unwrap());
    symlink(dir.path(), &entry).unwrap();
    assert!(cached(dir.path(), &identity, fixture).is_err());
    fs::remove_file(&entry).unwrap();
    cached(dir.path(), &identity, fixture).unwrap();
    let receipt = entry.join("complete.json");
    fs::rename(&receipt, entry.join("saved.json")).unwrap();
    symlink("saved.json", &receipt).unwrap();
    assert!(cached(dir.path(), &identity, fixture).is_err());
}

#[test]
fn artifact_outside_pending_workspace_cannot_be_published() {
    let dir = cache_directory();
    let outside = tempfile::tempdir().unwrap();
    let identity = capture().identity;
    assert!(cached(dir.path(), &identity, |_| fixture(outside.path())).is_err());
    assert!(!dir.path().join(identity.key().unwrap()).exists());
}

#[test]
fn bounded_regular_inputs_and_atomic_no_clobber_results() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("request.json");
    fs::write(&input, b"12345").unwrap();
    assert!(read_bounded(&input, 4).is_err());
    assert_eq!(read_bounded(&input, 5).unwrap(), b"12345");
    let link = dir.path().join("link");
    symlink(&input, &link).unwrap();
    assert!(read_bounded(&link, 5).is_err());
    assert!(read_bounded(dir.path(), 5).is_err());
    assert!(publish_json(&input, &"replacement").is_err());
    assert_eq!(fs::read(&input).unwrap(), b"12345");
    let output = dir.path().join("result.json");
    publish_json(&output, &"complete").unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"\"complete\"");
}
