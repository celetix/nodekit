use super::*;
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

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

#[test]
fn same_key_graphs_survive_concurrent_pruning_and_abandoned_staging_is_reclaimed() -> Result<()> {
    let state = cache_directory();
    let cache = state.path().join("cache");
    private_directory(&cache)?;
    let key = "a".repeat(64);
    let first = Graph::create(&cache, &key, None)?;
    let second = std::thread::scope(|scope| {
        scope
            .spawn(|| Graph::create(&cache, &key, None))
            .join()
            .unwrap()
    })?;
    assert!(first.dir.path().exists());
    assert_ne!(first.dir.path(), second.dir.path());
    let Graph {
        dir, _lease: lease, ..
    } = second;
    let abandoned = dir.keep();
    drop(lease);
    // A managed retry protects its own staging, not an abandoned graph of the same key.
    let job = state.path().join("jobs/cli-ca-retry");
    fs::create_dir_all(&job)?;
    File::create_new(job.join(".cache-key"))?;
    let worker = File::open(&job)?;
    worker.lock_shared()?;
    let retry = Graph::create(&cache, &key, Some(&worker))?;
    assert!(!abandoned.exists());
    assert!(first.dir.path().exists() && retry.dir.path().exists());
    let Graph {
        dir, _lease: lease, ..
    } = retry;
    let draining = dir.keep();
    drop(lease);
    drop(Graph::create(&cache, &key, None)?);
    assert!(draining.exists());
    drop(worker);
    drop(Graph::create(&cache, &key, None)?);
    assert!(!draining.exists());
    Ok(())
}

#[test]
fn roots_preserve_all_live_keys_and_only_prune_owned_inactive_links() -> Result<()> {
    let state = cache_directory();
    let cache = state.path().join("cache");
    let jobs = state.path().join("jobs");
    let job = jobs.join("cli-ca-fixture");
    for dir in [&cache, &jobs, &job] {
        private_directory(dir)?;
    }
    let lease = File::open(&job)?;
    lease.lock_shared()?;
    File::create_new(job.join(".cache-key"))?;
    let held = "0".repeat(64);
    drop(Graph::create(&cache, &held, Some(&lease))?);
    let live = "1".repeat(64);
    let _active = Graph::create(&cache, &live, None)?;
    let roots = cache.join("roots");
    let keys: Vec<_> = (0..10).map(|i| i.to_string().repeat(64)).collect();
    for key in &keys {
        for (prefix, kind) in [
            ("", "gcp"),
            ("native-", "native"),
            ("archive-", "gcp-archive"),
        ] {
            symlink(
                format!("/nix/store/{}-nodekit-{kind}-node-{key}", "a".repeat(32)),
                roots.join(format!("{prefix}{key}")),
            )?;
        }
    }
    let foreign = roots.join("f".repeat(64));
    symlink("/not-a-nodekit-output", &foreign)?;
    let _sweep = Graph::create(&cache, &"e".repeat(64), None)?;
    assert!(roots.join(&held).is_symlink() && roots.join(&live).is_symlink());
    assert!(foreign.is_symlink());
    assert_eq!(fs::read_dir(&roots)?.count(), 6 * 3 + 1);
    drop(lease);
    let _sweep = Graph::create(&cache, &"d".repeat(64), None)?;
    assert_eq!(fs::read_dir(&roots)?.count(), 5 * 3 + 1);
    assert!(roots.join(&live).is_symlink());
    prune_roots(&roots, &BTreeSet::from([live.clone()]), 0)?;
    assert_eq!(fs::read_dir(&roots)?.count(), 3 + 1);
    assert!(roots.join(live).is_symlink() && foreign.is_symlink());
    Ok(())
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
    other.source.stage(dir.path(), &other.sources).unwrap();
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
fn cache_identity_requires_a_target() {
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
        .stage(staged.path(), &original.sources)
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
        staged.path().join("image/src/main.rs"),
        b"different launcher",
    )
    .unwrap();
    assert!(Captured::local(staged.path(), &request()).is_err());
}

#[test]
fn reject_invalid_revision_oversized_manifest_and_unsupported_format() {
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
fn cache_and_root_symlinks_and_shared_directories_are_rejected() {
    let dir = cache_directory();
    private_directory(dir.path()).unwrap();
    let link = dir.path().join("roots");
    symlink(dir.path(), &link).unwrap();
    assert!(private_directory(&link).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(private_directory(dir.path()).is_err());
}
#[test]
fn bounded_regular_inputs_reject_directories_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("manifest.toml");
    fs::write(&input, b"12345").unwrap();
    assert!(read_bounded(&input, 4).is_err());
    assert_eq!(read_bounded(&input, 5).unwrap(), b"12345");
    let link = dir.path().join("link");
    symlink(&input, &link).unwrap();
    assert!(read_bounded(&link, 5).is_err());
    assert!(read_bounded(dir.path(), 5).is_err());
}
