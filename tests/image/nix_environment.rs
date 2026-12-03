//! Opt-in native Linux fixture. Uses a caller-provided local Nix store; no Docker.
use super::*;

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
    let recipe = crate::prepare(&manifest).unwrap();
    lock(&root, &manifest, &recipe, &bytes, false).unwrap();
    assert_eq!(fs::read(root.join("manifest.toml")).unwrap(), bytes);
}
