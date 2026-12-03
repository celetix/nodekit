use super::*;

fn fixture() -> (tempfile::TempDir, Workspace) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let manifest = crate::Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let sources =
        recipe::Sources::new(&crate::build::requirements(&manifest, crate::Target::Node).unwrap())
            .unwrap();
    let runtime = Nodekit::load(root, "native", super::super::nodekit::TEST_REVISION).unwrap();
    let workspace = Workspace::new(runtime, sources);
    let output = tempfile::tempdir().unwrap();
    workspace
        .runtime
        .stage(
            &output.path().join("payload/workspace/nodekit"),
            &workspace.sources,
        )
        .unwrap();
    fs::write(
        output.path().join("sources.toml"),
        workspace.record().unwrap(),
    )
    .unwrap();
    fs::write(output.path().join("build-options.txt"), CONFIG).unwrap();
    (output, workspace)
}

#[test]
fn fixed_workspace_contains_only_declared_runtime_and_builder_inputs() {
    let (output, workspace) = fixture();
    workspace.verify(output.path()).unwrap();
    let root = output.path().join("payload/workspace/nodekit");
    assert!(root.join("src/bin/ca.rs").is_file());
    assert!(root.join("image/src/main.rs").is_file());
    assert!(!root.join(".git").exists());
    assert!(!root.join("target").exists());
    assert!(!root.join("tests").exists());
    assert!(!root.join("image/src/undeclared.rs").exists());
}

#[test]
fn rejects_extra_builder_sources_overrides_mutations_and_state() {
    let (output, workspace) = fixture();
    let root = output.path().join("payload/workspace/nodekit");
    for extra in [
        "image/src/undeclared.rs",
        ".cargo/config.toml",
        "target/image/cache/unapproved",
    ] {
        let path = root.join(extra);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"unapproved").unwrap();
        assert!(workspace.verify(output.path()).is_err(), "accepted {extra}");
        fs::remove_file(path).unwrap();
        if extra.starts_with(".cargo/") {
            fs::remove_dir_all(root.join(".cargo")).unwrap();
        }
        if extra.starts_with("target/") {
            fs::remove_dir_all(root.join("target")).unwrap();
        }
    }
    let source = root.join("image/src/main.rs");
    let original = fs::read(&source).unwrap();
    fs::write(&source, b"changed").unwrap();
    assert!(workspace.verify(output.path()).is_err());
    fs::write(source, original).unwrap();
    workspace.verify(output.path()).unwrap();
}
