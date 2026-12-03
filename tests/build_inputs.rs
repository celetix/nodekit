use std::process::Command;

#[test]
fn embedded_inputs_are_exact_and_ignore_runtime_environment() {
    assert_eq!(nodekit::MANIFEST, include_bytes!("../manifest.toml"));
    assert_eq!(nodekit::PROVIDER, env!("NODEKIT_PROVIDER"));
    assert_eq!(nodekit::REVISION, env!("NODEKIT_REVISION"));

    if std::env::var_os("NODEKIT_TEST_BUILD_INPUT_CHILD").is_some() {
        assert_eq!(
            std::env::var("NODEKIT_PROVIDER").unwrap(),
            "runtime-poison-provider"
        );
        assert_eq!(
            std::env::var("NODEKIT_REVISION").unwrap(),
            "runtime-poison-revision"
        );
        assert_ne!(nodekit::PROVIDER, "runtime-poison-provider");
        assert_ne!(nodekit::REVISION, "runtime-poison-revision");
        return;
    }

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "embedded_inputs_are_exact_and_ignore_runtime_environment",
        ])
        .env("NODEKIT_TEST_BUILD_INPUT_CHILD", "1")
        .env("NODEKIT_PROVIDER", "runtime-poison-provider")
        .env("NODEKIT_REVISION", "runtime-poison-revision")
        .output()
        .unwrap();
    assert!(output.status.success(), "child failed: {output:?}");
}
