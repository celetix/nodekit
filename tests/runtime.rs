use std::{
    process::{Command, Stdio},
    thread,
    time::Duration,
};

#[test]
fn reports_version_and_keeps_real_services_unimplemented() {
    let binary = env!("CARGO_BIN_EXE_nodekit");
    let version = Command::new(binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("nodekit ", env!("CARGO_PKG_VERSION"))
    );
    let help = Command::new(binary).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("blocking placeholder") && help.contains("not implemented"));
    for args in [
        vec!["serve"],
        vec!["serve", "--mock"],
        vec!["attest"],
        vec!["attest-helper"],
        vec!["idle", "extra"],
    ] {
        assert_eq!(
            Command::new(binary)
                .args(args)
                .output()
                .unwrap()
                .status
                .code(),
            Some(1)
        );
    }
}

#[test]
fn idle_remains_alive_until_terminated_without_output() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nodekit"))
        .arg("idle")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(200));
    let running = child.try_wait().unwrap().is_none();
    if running {
        child.kill().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(running, "idle exited before explicit termination");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}
