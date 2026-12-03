use super::*;

#[test]
#[ignore = "writes actual rendered Node INIT for native shell fixtures"]
fn render_node_scripts_for_native_fixtures() {
    let directory = PathBuf::from(
        std::env::var_os("NODEKIT_TEST_INIT_SCRIPTS").expect("fresh output directory"),
    );
    fs::create_dir(&directory).unwrap();
    let mut hashes = std::collections::BTreeMap::new();
    for profile in [NetworkProfile::Static, NetworkProfile::Dhcp] {
        let script = Init::render(profile).unwrap();
        let name = format!("node-{}.sh", profile.as_str());
        hashes.insert(name.clone(), recipe::sha256(&script));
        fs::write(directory.join(name), script).unwrap();
    }
    fs::write(
        directory.join("sources.json"),
        serde_json::to_vec(&serde_json::json!({
            "template": recipe::sha256(INIT),
            "renderer": recipe::sha256(include_bytes!("../../image/src/components/init.rs")),
            "fragment": recipe::sha256(include_bytes!("../../image/src/components/init/ca.rs")),
            "scripts": hashes,
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn ca_render_is_fixed_target_with_separate_mounts_and_no_signing_worker() {
    let root = format!("/nix/store/{}-fixture", "a".repeat(32));
    let view = RuntimeView {
        stores: vec![root.clone()],
        programs: ["bwrap", "env", "nix", "nix-store", "pasta", "sh"]
            .into_iter()
            .map(|name| (name.into(), format!("{root}/bin/{name}")))
            .collect(),
        certificate: format!("{root}/certificate"),
    };
    let node = String::from_utf8(Init::render(NetworkProfile::Dhcp).unwrap()).unwrap();
    let ca = String::from_utf8(
        Init::render_target(NetworkProfile::Dhcp, Target::Ca, Some(&view)).unwrap(),
    )
    .unwrap();
    for script in [&node, &ca] {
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
    // Common shell helpers use a global `device` scratch variable. The CA
    // device loop must preserve its path across that helper call.
    let scratch = tempfile::tempdir().unwrap();
    for directory in ["dev/net", "etc", "usr/bin"] {
        fs::create_dir_all(scratch.path().join(directory)).unwrap();
        fs::set_permissions(
            scratch.path().join(directory),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let commands = format!(
        "{}\nset -eu\numask 077\nsandbox=$FIXTURE_ROOT\nmust() {{ shift; case \"$1\" in mkdir) \"$@\" ;; esac; }}\nbind_readonly() {{ :; }}\ncheck_device() {{ device=$2; }}\nmount_view() {{ printf '%s\\n' \"$*\"; }}\nfail() {{ exit 99; }}\nprepare_ca_root\n",
        ca::functions(&view).unwrap()
    );
    let result = std::process::Command::new("sh")
        .args(["-c", &commands])
        .env("FIXTURE_ROOT", scratch.path())
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    let mounts = String::from_utf8(result.stdout).unwrap();
    for device in ["zero", "full", "random", "urandom", "tty", "net/tun"] {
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
    assert!(!node.contains("prepare_ca_root()"));
    assert!(!node.contains("memory.max"));
    assert!(ca.contains("destination=/workspace/nodekit/target/image"));
    assert!(ca.contains("destination=/nix"));
    assert!(ca.contains("destination=/tmp"));
    assert!(ca.contains(&format!("bind_readonly '{root}'")));
    assert!(ca.contains("memory.max") && ca.contains("pids.max"));
    assert!(ca.contains("ntpd|ca) [ ! -e \"/proc/$$/fd/3\" ]"));
    assert!(!ca.contains("@APPLICATION_") && !ca.contains("@CA_FUNCTIONS@"));
    assert!(Init::render_target(NetworkProfile::Dhcp, Target::Ca, None).is_err());
    assert!(Init::render_target(NetworkProfile::Dhcp, Target::Node, Some(&view)).is_err());
    let mut bad = view;
    bad.certificate.push_str("'; injected");
    assert!(Init::render_target(NetworkProfile::Dhcp, Target::Ca, Some(&bad)).is_err());
}

#[test]
fn only_one_call_is_selected_and_both_functions_remain() {
    let static_init = String::from_utf8(Init::render(NetworkProfile::Static).unwrap()).unwrap();
    let dhcp_init = String::from_utf8(Init::render(NetworkProfile::Dhcp).unwrap()).unwrap();
    for script in [&static_init, &dhcp_init] {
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
    assert_eq!(Init::config_inputs().len(), 1);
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
