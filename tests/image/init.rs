use super::*;

fn node_with_engine(profile: NetworkProfile, devices: DeviceProfile) -> Vec<u8> {
    Init::render_node(profile, EngineMount { profile: devices }).unwrap()
}

#[test]
#[ignore = "writes actual rendered Node INIT for native shell fixtures"]
fn render_node_scripts_for_native_fixtures() {
    let directory = PathBuf::from(
        std::env::var_os("NODEKIT_TEST_INIT_SCRIPTS").expect("fresh output directory"),
    );
    fs::create_dir(&directory).unwrap();
    let mut hashes = std::collections::BTreeMap::new();
    for profile in [NetworkProfile::Static, NetworkProfile::Dhcp] {
        for (suffix, devices) in [
            ("", DeviceProfile::None),
            ("-gpu", DeviceProfile::DedicatedNvidiaV1),
        ] {
            let script = node_with_engine(profile, devices);
            let name = format!("node-{}{suffix}.sh", profile.as_str());
            hashes.insert(name.clone(), recipe::sha256(&script));
            fs::write(directory.join(name), script).unwrap();
        }
    }
    fs::write(
        directory.join("sources.json"),
        serde_json::to_vec(&serde_json::json!({
            "template": recipe::sha256(INIT),
            "renderer": recipe::sha256(include_bytes!("../../image/src/init.rs")),
            "node": recipe::sha256(NODE.as_bytes()),
            "cuda": recipe::sha256(CUDA.as_bytes()),
            "ca": recipe::sha256(CA.as_bytes()),
            "scripts": hashes,
        }))
        .unwrap(),
    )
    .unwrap();
}

fn assert_shell_syntax(script: &str) {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };
    let mut child = Command::new("sh")
        .arg("-n")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "rendered INIT shell syntax"
    );
}

#[test]
fn ca_render_is_fixed_target_with_separate_mounts_and_no_signing_worker() {
    let root = format!("/nix/store/{}-fixture", "a".repeat(32));
    let view = RuntimeView {
        stores: vec![root.clone()],
        programs: ["env", "nix", "nix-store", "sh"]
            .into_iter()
            .map(|name| (name.into(), format!("{root}/bin/{name}")))
            .collect(),
        certificate: format!("{root}/certificate"),
    };
    let node = String::from_utf8(Init::render(NetworkProfile::Dhcp).unwrap()).unwrap();
    let ca = String::from_utf8(Init::render_ca(NetworkProfile::Dhcp, &view).unwrap()).unwrap();
    assert_shell_syntax(&node);
    assert_shell_syntax(&ca);
    // Common shell helpers use a global `device` scratch variable. The CA
    // device loop must preserve its path across that helper call.
    let scratch = tempfile::tempdir().unwrap();
    for directory in ["dev", "etc", "usr/bin"] {
        fs::create_dir_all(scratch.path().join(directory)).unwrap();
        fs::set_permissions(
            scratch.path().join(directory),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let commands = format!(
        "{}\nset -eu\numask 077\nsandbox=$FIXTURE_ROOT\nmust() {{ shift; case \"$1\" in mkdir|ln) \"$@\" ;; esac; }}\nbind_readonly() {{ :; }}\ncheck_device() {{ device=$2; }}\nmount_view() {{ printf '%s\\n' \"$*\"; }}\nfail() {{ exit 99; }}\nprepare_target_root\n",
        ca_fragment(&view).unwrap()
    );
    let result = std::process::Command::new("sh")
        .args(["-c", &commands])
        .env("FIXTURE_ROOT", scratch.path())
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    let mounts = String::from_utf8(result.stdout).unwrap();
    assert!(
        mounts.contains("-t devpts -o newinstance,nosuid,noexec,mode=0600,ptmxmode=0666 devpts ")
    );
    assert_eq!(
        fs::read_link(scratch.path().join("dev/ptmx")).unwrap(),
        Path::new("pts/ptmx")
    );
    assert!(!mounts.contains("--bind /dev/pts"));
    assert!(!node.contains("devpts"));
    assert!(!ca.contains("net/tun"));
    assert!(!scratch.path().join("dev/net").exists());
    for device in ["zero", "full", "random", "urandom", "tty"] {
        assert!(mounts.contains(&format!("--bind /dev/{device} ")));
    }
    assert!(!mounts.contains("/dev/1:5"));
    // `mkdir -p -m` does not apply -m to intermediate directories. Keep the
    // certificate path traversable under INIT's deliberately restrictive umask.
    assert_eq!(
        fs::metadata(scratch.path().join("etc/ssl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert!(node.contains("APPLICATION_ROLE=nodekit\n"));
    assert!(ca.contains("APPLICATION_ROLE=ca\n"));
    for script in [&node, &ca] {
        assert_eq!(script.matches("prepare_target() {").count(), 1);
        assert!(!script.contains("@TARGET_FUNCTIONS@"));
    }
    assert!(!node.contains("/sys/fs/cgroup/ca") && !node.contains("bootstrap-registration"));
    assert!(node.contains("--engine-launch:4)") && !node.contains("engine_model_device"));
    assert!(!node.contains("--role engine") && !node.contains("engine_supervise()"));
    assert!(!ca.contains("--role engine") && !ca.contains("/dev/vdb"));
    assert!(!ca.contains("gpu_prepare()") && !ca.contains("modules_disabled"));
    assert!(ca.contains("destination=/workspace/nodekit/target/image"));
    assert!(ca.contains("destination=/nix"));
    assert!(ca.contains("destination=/tmp"));
    for (name, path) in &view.programs {
        assert_eq!(
            fs::read_link(scratch.path().join("usr/bin").join(name)).unwrap(),
            Path::new(path)
        );
    }
    assert_eq!(
        fs::read_link(scratch.path().join("etc/ssl/certs/ca-certificates.crt")).unwrap(),
        Path::new(&view.certificate)
    );
    assert!(ca.contains(&format!(
        "for store in '{root}'; do bind_readonly \"$store\"; done"
    )));
    assert!(ca.contains("size=64g,nr_inodes=1048576"));
    assert!(ca.contains("94489280512 > /sys/fs/cgroup/ca/memory.max"));
    assert!(ca.contains("2048 > /sys/fs/cgroup/ca/pids.max"));
    assert!(ca.contains("ntpd|ca) [ ! -e \"/proc/$$/fd/3\" ]"));
    assert!(!ca.contains("@PROGRAM_PATHS@") && !ca.contains("@STORE_PATHS@"));
    let mut bad = view;
    bad.certificate.push_str("'; injected");
    assert!(Init::render_ca(NetworkProfile::Dhcp, &bad).is_err());
}

#[test]
fn node_device_policy_is_closed_and_fixed_at_build_time() {
    let node =
        String::from_utf8(node_with_engine(NetworkProfile::Dhcp, DeviceProfile::None)).unwrap();
    let gpu = String::from_utf8(node_with_engine(
        NetworkProfile::Dhcp,
        DeviceProfile::DedicatedNvidiaV1,
    ))
    .unwrap();
    assert_shell_syntax(&gpu);
    assert_shell_syntax(&node);
    for code in [
        CUDA,
        "    gpu_prepare\n",
        "    gpu_prepare_root\n",
        "    gpu_bind\n",
        "modules_disabled",
        "for mod in nvidia nvidia-uvm",
    ] {
        assert!(gpu.contains(code), "missing CUDA policy: {code}");
        assert!(!node.contains(code), "CUDA policy in mock: {code}");
    }
    for script in [&node, &gpu] {
        assert!(!script.contains("@PLATFORM_") && !script.contains("engine_device_profile"));
        assert!(script.contains("engine_open_regular /opt/nodekit/engine.squashfs 444"));
    }
    assert!(serde_json::from_str::<DeviceProfile>("\"other\"").is_err());
    assert_eq!(
        serde_json::from_str::<DeviceProfile>("\"dedicated-nvidia-v1\"").unwrap(),
        DeviceProfile::DedicatedNvidiaV1
    );
}

#[test]
fn node_boot_does_not_select_a_model_disk() {
    let script = String::from_utf8(node_with_engine(
        NetworkProfile::Static,
        DeviceProfile::None,
    ))
    .unwrap();
    for retired in ["engine-model", "mount_model_disk", "MODEL_DISK", "/dev/vdb"] {
        assert!(!script.contains(retired));
    }
}

#[test]
fn only_one_call_is_selected_and_both_functions_remain() {
    let static_init = String::from_utf8(Init::render(NetworkProfile::Static).unwrap()).unwrap();
    let dhcp_init = String::from_utf8(Init::render(NetworkProfile::Dhcp).unwrap()).unwrap();
    for script in [&static_init, &dhcp_init] {
        assert!(script.contains("read_config_file /run/config-drive/config.env"));
        assert!(script.contains("\n    read_config\n    configure_"));
        assert!(script.contains("\n    mount_disk\n"));
        assert!(script.contains("configure_static() {"));
        assert!(script.contains("configure_dhcp() {"));
        assert!(!script.contains("@NETWORK_SETUP_CALL@"));
    }
    assert_eq!(static_init.matches("\n    configure_static\n").count(), 1);
    assert!(!static_init.contains("\n    configure_dhcp\n"));
    assert_eq!(dhcp_init.matches("\n    configure_dhcp\n").count(), 1);
    assert_eq!(
        static_init.replace("\n    configure_static\n", "\n    configure_dhcp\n"),
        dhcp_init
    );
    assert!(render("no marker", NetworkProfile::Dhcp).is_err());
    assert!(
        render(
            "@NETWORK_SETUP_CALL@\n@NETWORK_SETUP_CALL@",
            NetworkProfile::Static
        )
        .is_err()
    );
}

#[test]
fn kernel_mounted_root_needs_no_copy_bootstrap() {
    let root = tempfile::tempdir().unwrap();
    stage(root.path(), NetworkProfile::Dhcp).unwrap();
    assert_eq!(
        fs::read(root.path().join("init")).unwrap(),
        Init::render(NetworkProfile::Dhcp).unwrap()
    );
    assert!(!root.path().join("init-bootstrap").exists());
    let source = std::str::from_utf8(INIT).unwrap();
    assert!(!source.contains("switch_root"));
    assert!(!source.contains("cp -a"));
    assert!(source.contains("pivot_root . oldroot"));
    assert!(source.contains("kernel-mounted ext4 root on ram0"));
}

#[test]
fn staged_init_rejects_other_profile_mutation_modes_and_links() {
    for profile in [NetworkProfile::Static, NetworkProfile::Dhcp] {
        let root = tempfile::tempdir().unwrap();
        stage(root.path(), profile).unwrap();
        verify_files(root.path(), profile).unwrap();
        let other = if profile == NetworkProfile::Static {
            NetworkProfile::Dhcp
        } else {
            NetworkProfile::Static
        };
        assert!(verify_files(root.path(), other).is_err());
        assert_eq!(
            fs::read(root.path().join("init")).unwrap(),
            Init::render(profile).unwrap()
        );
        assert_eq!(
            fs::read_dir(root.path().join("payload")).unwrap().count(),
            0
        );
        assert!(CONFIG.contains("tools=source-built-util-linux-setpriv-static-pie"));
        fs::write(root.path().join("init"), "#!/bin/sh\nexit 0\n").unwrap();
        assert!(verify_files(root.path(), profile).is_err());
        stage(root.path(), profile).unwrap();
        fs::set_permissions(root.path().join("init"), fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(verify_files(root.path(), profile).is_err());
        fs::remove_file(root.path().join("init")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.path().join("init")).unwrap();
        assert!(verify_files(root.path(), profile).is_err());
    }
}
