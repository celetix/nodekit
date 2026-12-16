//! Opt-in native Linux fixture. Uses a caller-provided local Nix store; no Docker.
use super::*;

#[test]
fn collection_requires_the_exact_appliance_tmpfs_mounts() {
    let mounts = "31 24 0:7 /ca/nix /nix rw - tmpfs tmpfs rw\n32 24 0:7 /ca/tmp /tmp rw - tmpfs tmpfs rw\n33 24 0:7 /ca/image /workspace/nodekit/target/image rw - tmpfs tmpfs rw\n";
    assert!(appliance_mounts(mounts));
    for wrong in [
        mounts.replace("0:7 /ca/nix", "0:8 /ca/nix"),
        mounts.replace("/ca/nix", "/host/nix"),
        mounts.replace("tmpfs", "ext4"),
        mounts.replace("/tmp rw", "/other rw"),
        mounts.repeat(2),
    ] {
        assert!(!appliance_mounts(&wrong));
    }
    assert!(!appliance_store(Path::new("/home/user/target/image/cache")).unwrap());
}

/// Isolate the actual provider derivation from kernel and engine compilation.
pub(crate) fn disk_fixture(root: &Path, key: &str) -> Result<(Artifact, PathBuf)> {
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml"))?;
    let mut inputs = Inputs::new(&manifest)?;
    let launcher = Launcher::new(root)?;
    if environment::inventory().is_err() {
        let (inventory, digest, paths) = launcher.acquire(&inputs, &root.join("tools"))?;
        ensure!(
            inputs.check_lock(&manifest)?.closure_sha256 == digest,
            "unapproved test environment"
        );
        environment::install(serde_json::from_slice(&fs::read(inventory)?)?, &paths)?;
    }
    ensure!(crate::manifest::is_sha256(key), "invalid fixture key");
    inputs.files.insert(
        "default.nix".into(),
        format!(
            r#"{{ nixpkgs, inputs }}: {{
      packages.x86_64-linux = import ./providers/gcp.nix {{
        pkgs = import nixpkgs {{ system = inputs.system; }};
        identity = {{ target = "node"; network = "dhcp"; key = "{key}"; }};
        boot = ./boot;
      }};
    }}"#
        ),
    );
    let graph = root.join(key);
    inputs.stage(&graph)?;
    fs::create_dir(graph.join("boot"))?;
    for file in ["initrd.gz", "bzImage"] {
        fs::copy(root.join("boot").join(file), graph.join("boot").join(file))?;
    }
    let path = launcher.realize(&graph, "gcp", &root.join(format!("result-{key}")))?;
    let disk = Artifact::open(&path, key, crate::Target::Node, true)?;
    assert!(!path.join("disk.raw.tar.gz").exists());
    let archive = launcher.realize(&graph, "archive", &root.join(format!("archive-{key}")))?;
    disk.recheck()?;
    Ok((disk, archive))
}

fn entries(launcher: &Launcher, graph: &Path, attr: &str) -> Result<BTreeMap<String, String>> {
    let result = output(
        launcher
            .flake_command("eval", graph, attr)
            .args(["--offline", "--json"]),
    )?;
    Ok(serde_json::from_str(&result)?)
}

#[test]
#[ignore = "native Nix graph evaluation with the pinned Nixpkgs store input"]
fn isolated_inputs_change_only_their_consumers() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml"))?;
    let sources = recipe::Sources::new();
    sources.verify(root)?;
    let workspace = crate::workspace::Nodekit::load(root, "gcp", crate::workspace::TEST_REVISION)?;
    let state = tempfile::tempdir()?;
    let launcher = Launcher::new(state.path())?;
    let graph = state.path().join("graph");
    let mut inputs = Inputs::new(&manifest)?;
    inputs.check_lock(&manifest)?;
    let mut data: serde_json::Value = serde_json::from_str(&inputs.files["inputs.json"])?;
    // Evaluate both platform graphs regardless of which pair this workspace approved.
    data["backend"] = json!("vllm");
    data["platform"] = json!("cuda");
    data["identity"] = json!({"target":"node","network":"dhcp","provider":"gcp",
        "revision":crate::workspace::TEST_REVISION,"key":"a".repeat(64)});
    inputs
        .files
        .insert("inputs.json".into(), sorted_json(data.clone())?);
    inputs.stage(&graph)?;
    let staged = graph.join("workspace");
    workspace.stage(&staged, &sources)?;
    let paths = || entries(&launcher, &graph, "native.verification.entries");
    let engine = || entries(&launcher, &graph, "native.volume.verification.entries");
    let originals = engine()?;
    assert_eq!(
        originals.keys().map(String::as_str).collect::<Vec<_>>(),
        ["closure", "engine", "engineShell"]
    );
    let before = paths()?;
    for name in ["engine", "engineShell", "volume", "closure"] {
        assert!(!before.contains_key(name));
    }
    let fragment = staged.join("image/init/node.sh");
    let original = fs::read(&fragment)?;
    fs::write(
        &fragment,
        [original.as_slice(), b"\n# input isolation fixture\n"].concat(),
    )?;
    let changed = paths()?;
    for (name, previous) in &before {
        assert_eq!(
            previous != &changed[name],
            matches!(name.as_str(), "init" | "rootfs"),
            "{name}"
        );
    }
    fs::write(fragment, original)?;
    assert_eq!(before, paths()?);
    let mut mock = data.clone();
    mock["backend"] = json!("mock");
    fs::write(graph.join("inputs.json"), sorted_json(mock.clone())?)?;
    assert!(paths().is_err(), "mock must not accept CUDA");
    mock["platform"] = json!("none");
    fs::write(graph.join("inputs.json"), sorted_json(mock.clone())?)?;
    let mock_parts = paths()?;
    let mock_roots = engine()?;
    assert!(mock_roots["engine"].ends_with("-nodekit-mock-engine"));
    for name in ["kernel", "init", "rootfs"] {
        assert_ne!(mock_parts[name], before[name]);
    }
    mock["backend"] = json!("vllm");
    fs::write(graph.join("inputs.json"), sorted_json(mock)?)?;
    assert!(paths().is_err(), "vLLM must not omit CUDA");
    let mut without_engine = data.clone();
    without_engine["backend"] = serde_json::Value::Null;
    fs::write(graph.join("inputs.json"), sorted_json(without_engine)?)?;
    assert!(paths().is_err(), "Node cannot omit its engine");
    assert!(engine().is_err());
    data["identity"]["target"] = json!("ca");
    fs::write(graph.join("inputs.json"), sorted_json(data)?)?;
    let ca = paths()?;
    assert!(engine().is_err());
    for name in ["nodekit", "volume", "engine", "engineShell", "closure"] {
        assert!(!ca.contains_key(name));
    }
    for name in ["workspace", "bootstrap", "image", "ca"] {
        assert!(ca.contains_key(name));
    }
    for name in ["dhcpcd", "hooks", "ntpd", "setpriv"] {
        assert_eq!(ca[name], before[name]);
    }
    for name in ["init", "initTools", "kernel", "rootfs"] {
        assert_ne!(ca[name], before[name]);
    }
    let mut data: serde_json::Value = serde_json::from_str(&inputs.files["inputs.json"])?;
    data["identity"]["network"] = json!("static");
    fs::write(graph.join("inputs.json"), sorted_json(data)?)?;
    let static_node = paths()?;
    assert!(!static_node.contains_key("dhcpcd") && !static_node.contains_key("hooks"));
    for entries in [&before, &ca, &static_node] {
        assert!(!entries.keys().any(|name| name.starts_with("drives-")));
    }
    Ok(())
}

#[test]
#[ignore = "native Nix with a reviewed lock; disposable checkout state, no store mutation"]
fn failed_out_link_and_concurrent_retries_do_not_poison_the_same_derivation() -> Result<()> {
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml"))?;
    let inputs = Inputs::new(&manifest)?;
    let expected = inputs.check_lock(&manifest)?;
    let state = tempfile::tempdir()?;
    let launcher = Launcher::new(state.path())?;
    let graph = state.path().join("graph");
    inputs.stage(&graph)?;
    inputs.verify(&graph)?;
    let parent = state.path().join("results");
    let link = parent.join("inventory");
    fs::write(&parent, b"blocked")?;
    assert!(launcher.realize(&graph, "inventory", &link).is_err());
    assert_eq!(fs::read(&parent)?, b"blocked");
    fs::remove_file(&parent)?;
    fs::create_dir(&parent)?;
    let retry = || launcher.realize(&graph, "inventory", &link);
    let (a, b) = std::thread::scope(|scope| {
        let second = scope.spawn(retry);
        (retry(), second.join().unwrap())
    });
    let path = a?;
    assert_eq!(b?, path);
    assert_eq!(fs::read_link(link)?, path);
    let records = output(
        launcher
            .command()
            .args(["path-info", "--recursive", "--json"])
            .arg(&path),
    )?;
    let (digest, paths) = closure_digest(records.as_bytes())?;
    assert_eq!(digest, expected.closure_sha256);
    serde_json::from_slice::<environment::ToolInventory>(&fs::read(path)?)?.validate(&paths)?;
    inputs.verify(&graph)
}

#[test]
#[ignore = "native x86_64 Linux, writable local Nix store, network/cache and an approved build.lock required"]
fn pinned_nix_environment_verifies_without_mutating_manifest() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let bytes = fs::read(root.join("manifest.toml")).unwrap();
    let manifest = Manifest::parse(&bytes).unwrap();
    let inputs = Inputs::new(&manifest).unwrap();
    let lock = inputs.check_lock(&manifest).unwrap();
    let state = tempfile::tempdir().unwrap();
    let launcher = Launcher::new(state.path()).unwrap();
    let (inventory, digest, paths) = launcher
        .acquire(&inputs, &state.path().join("tools"))
        .unwrap();
    assert_eq!(digest, lock.closure_sha256);
    let mut tools: environment::ToolInventory =
        serde_json::from_slice(&fs::read(inventory).unwrap()).unwrap();
    tools.validate(&paths).unwrap();
    assert!(!tools.tools.contains_key("cargo"));
    let nix = tools.tools.remove("nix").unwrap();
    assert!(tools.validate(&paths).is_err());
    tools.tools.insert("nix".into(), "/usr/bin/nix".into());
    assert!(tools.validate(&paths).is_err());
    tools.tools.insert("nix".into(), nix);
    tools
        .tools
        .insert("unexpected".into(), "/usr/bin/true".into());
    assert!(tools.validate(&paths).is_err());
    let zero = format!("sha256:{}", "0".repeat(52));
    let ones = format!("sha256:1{}", "z".repeat(51));
    let converted = output(
        launcher
            .command()
            .args(["hash", "convert", "--to", "sri", &zero, &ones]),
    )
    .unwrap();
    assert_eq!(
        converted.lines().collect::<Vec<_>>(),
        [
            format!("sha256-{}=", "A".repeat(43)),
            format!("sha256-{}8=", "/".repeat(42))
        ]
    );
    assert_eq!(fs::read(root.join("manifest.toml")).unwrap(), bytes);
}
