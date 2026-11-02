use std::path::Path;

use super::Nodekit;

#[test]
fn root_package_snapshot_captures_the_executable_not_test_or_builder_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let nodekit = Nodekit::load(root).unwrap();
    assert!(!root.join("runtime").exists());
    assert_eq!(
        nodekit.files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["Cargo.lock", "Cargo.toml", "src/main.rs"]
    );
    let manifest: toml::Value =
        toml::from_str(std::str::from_utf8(&nodekit.files["Cargo.toml"]).unwrap()).unwrap();
    assert_eq!(manifest["package"]["name"].as_str(), Some("nodekit"));
    assert_eq!(
        manifest["package"]["version"].as_str(),
        Some(nodekit.version.as_str())
    );
    assert_ne!(nodekit.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        manifest["workspace"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        ["image"]
    );
}
