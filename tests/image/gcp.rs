use super::*;
use std::path::PathBuf;

#[test]
fn direct_linux_efi_policy_has_one_entrypoint_and_no_loader_config() {
    assert_eq!(EFI_PATH, "::/EFI/BOOT/BOOTX64.EFI");
    let source = include_str!("../../image/nix/providers/gcp.nix");
    assert!(source.contains(EFI_PATH));
    assert!(source.contains(INITRD_PATH));
    assert!(source.contains("::/EFI/BOOT/initrd.1"));
    assert!(source.contains("mkfs.fat --invariant"));
    for retired in [
        "systemd-bootx64.efi",
        "::/vmlinuz",
        "::/initramfs.cpio.gz",
        "loader.conf",
        "boot_entry(",
    ] {
        assert!(!source.contains(retired));
    }
}
#[test]
#[ignore = "pinned native Nix store and disk tools; never boots a guest"]
fn real_gcp_efi_disk_is_reproducible_and_preserves_payload() {
    let root = tempfile::tempdir().unwrap();
    let boot = root.path().join("boot");
    fs::create_dir(&boot).unwrap();
    let bytes = b"MZ PACKAGING FIXTURE, NOT AN EXECUTABLE UKI\n";
    let root_bytes = b"external initrd packaging fixture";
    fs::write(boot.join("bzImage"), bytes).unwrap();
    fs::write(boot.join("initrd.gz"), root_bytes).unwrap();
    let mut results = Vec::new();
    for name in ["first", "second"] {
        let key = crate::recipe::sha256(name.as_bytes());
        let (output, archive) = crate::nix::disk_fixture(root.path(), &key).unwrap();
        let directory = output.root();
        let disk = directory.join("disk.raw");
        assert_eq!(extract_payload(&disk, EFI_PATH).unwrap(), bytes);
        assert_eq!(extract_payload(&disk, INITRD_PATH).unwrap(), root_bytes);
        assert_eq!(fs::metadata(&disk).unwrap().len(), DISK_BYTES);
        verify_archive(&output, &archive).unwrap();
        assert!(verify_archive(&output, directory).is_err());
        esp::verify_inventory(&disk).unwrap();
        assert_eq!(
            boot::validated_gpt(&File::open(&disk).unwrap()).unwrap(),
            boot::canonical_gpt(
                esp::Geometry::for_disk(DISK_BYTES).unwrap(),
                &crate::recipe::sha256(bytes),
                &crate::recipe::sha256(root_bytes)
            )
            .unwrap()
        );
        let inventory = capture(
            tool("mdir")
                .args(["-b", "-s", "-i"])
                .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
                .arg("::/"),
        )
        .unwrap();
        assert!(inventory.contains("BOOTX64.EFI"));
        assert!(inventory.to_lowercase().contains("initrd.gz"));
        assert!(!inventory.contains("loader") && !inventory.contains("vmlinuz"));
        results.push((
            crate::artifact::file_hash(&disk).unwrap(),
            crate::artifact::file_hash(&archive.join("disk.raw.tar.gz")).unwrap(),
        ));
        std::thread::sleep(std::time::Duration::from_millis(2100));
    }
    assert_eq!(results[0], results[1]);
    println!(
        "GCP disk fixture sha256={} (not a guest boot)",
        results[0].0.sha256
    );
}

#[test]
#[ignore = "completed native Node/CA artifacts and their pinned build environment"]
fn derive_composed_image_expectations_without_quote_inputs() {
    let root = PathBuf::from(std::env::var_os("NODEKIT_TEST_IMAGE_WORKSPACE").unwrap());
    let output = PathBuf::from(std::env::var_os("NODEKIT_TEST_EXPECTATIONS").unwrap());
    fs::create_dir(&output).unwrap();
    let manifest =
        crate::manifest::Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let state = root.join("target/image");
    let (digest, paths) =
        crate::nix::closure_digest(&fs::read(state.join("environment/closure.json")).unwrap())
            .unwrap();
    assert_eq!(digest, manifest.build.lock.unwrap().closure_sha256);
    let tools =
        serde_json::from_slice(&fs::read(state.join("environment/toolchain")).unwrap()).unwrap();
    crate::environment::install(tools, &paths).unwrap();
    let mut roots = Vec::new();
    for target in [crate::Target::Node, crate::Target::Ca] {
        let path = PathBuf::from(
            std::env::var_os(format!(
                "NODEKIT_TEST_{}_ARTIFACT",
                target.as_str().to_ascii_uppercase()
            ))
            .unwrap(),
        );
        let image = Artifact::from_disk(&path).unwrap();
        let layout = fs::read_to_string(image.file("layout.txt").unwrap()).unwrap();
        assert!(
            layout
                .lines()
                .any(|line| line == format!("target={}", target.as_str()))
        );
        let boot = boot::reconstruct(&image.root().join("disk.raw"), &[]).unwrap();
        let expected = Gcp::expectations(boot, &output).unwrap();
        roots.push(expected.rtmr2.clone());
        fs::write(
            output.join(format!("{}.json", target.as_str())),
            serde_json::to_vec_pretty(&serde_json::json!({
                "scope": "artifact-expectations-not-hardware-qualification",
                "target": target, "artifact_key": image.key(),
                "disk": image.recorded("disk.raw").unwrap(),
                "expected": expected, "approved": false,
            }))
            .unwrap(),
        )
        .unwrap();
    }
    assert_ne!(
        roots[0], roots[1],
        "CA and Node RAM roots must not share expectations"
    );
}
