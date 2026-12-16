use super::*;

#[test]
fn release_uses_only_the_pinned_local_commit_and_exact_captured_bytes() -> Result<()> {
    let sources = recipe::Sources::new();
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let input = Nodekit::load(checkout, "native", TEST_REVISION)?;
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().canonicalize()?;
    input.stage(&root, &sources)?;
    let git = |args: &[&str]| -> Result<String> {
        crate::environment::capture(
            crate::environment::tool("git")
                .current_dir(&root)
                .args(args),
        )
    };
    git(&["init", "--quiet", "--template=", "--object-format=sha1"])?;
    git(&["add", "--force", "."])?;
    git(&[
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "fixture",
    ])?;
    let revision = git(&["rev-parse", "HEAD"])?;
    let mut snapshot = Nodekit::load(&root, "native", revision.trim())?;
    snapshot.verify_release(&root, &sources)?;
    snapshot.revision = "f".repeat(40);
    assert!(snapshot.verify_release(&root, &sources).is_err());
    snapshot.revision = revision.trim().into();
    snapshot.files.insert("src/extra.rs".into(), vec![0]);
    assert!(snapshot.verify_release(&root, &sources).is_err());
    snapshot.files.remove("src/extra.rs");
    snapshot.files.get_mut("manifest.toml").unwrap().push(b'\n');
    assert!(snapshot.verify_release(&root, &sources).is_err());
    Ok(())
}

#[test]
fn fixed_workspace_contains_only_approved_sources() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let sources = recipe::Sources::new();
    let workspace = Nodekit::load(root, "native", TEST_REVISION)?;
    let output = tempfile::tempdir()?;
    let staged = output.path().canonicalize()?;
    workspace.stage(&staged, &sources)?;
    let verify = || workspace.verify_staged(&staged, &sources);
    verify()?;
    for name in [
        "src/bin/ca.rs",
        "image/src/main.rs",
        "image/nix/linux.nix",
        "image/nix/components/busybox.nix",
        "image/nix/components/dhcpcd.nix",
        "image/nix/components/setpriv.nix",
        "image/nix/components/kernel.nix",
        "image/nix/providers/gcp.nix",
        "image/nix/components/engine/vllm.lock",
    ] {
        assert!(staged.join(name).is_file());
    }
    for extra in [".git", "tests", "target", ".cargo", "image/overlays"] {
        let path = staged.join(extra);
        assert!(!path.exists());
        fs::create_dir(&path)?;
        assert!(verify().is_err());
        fs::remove_dir(path)?;
    }
    let extra = staged.join("image/src/undeclared.rs");
    fs::write(&extra, b"unapproved")?;
    assert!(verify().is_err());
    fs::remove_file(extra)?;
    let file = staged.join("image/src/main.rs");
    let original = fs::read(&file)?;
    fs::write(&file, b"changed")?;
    assert!(verify().is_err());
    fs::write(&file, original)?;
    verify()?;
    fs::remove_file(&file)?;
    std::os::unix::fs::symlink(root.join("image/src/main.rs"), file)?;
    assert!(verify().is_err());
    Ok(())
}
