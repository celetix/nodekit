use super::*;
use std::path::PathBuf;

#[test]
fn direct_linux_efi_policy_has_one_entrypoint_and_no_loader_config() {
    assert_eq!(EFI_PATH, "::/EFI/BOOT/BOOTX64.EFI");
    assert!(CONFIG.starts_with("profile=gcp;"));
    assert!(!CONFIG.contains("gcp-uefi"));
    assert!(CONFIG.contains("boot=linux-efi-direct"));
    assert!(CONFIG.contains("gcp_boot_verified=false"));
    let source = include_str!("../../image/src/providers/gcp/mod.rs");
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
#[ignore = "pinned Linux disk tools required; filesystem fixture only, never boots a guest"]
fn real_gcp_efi_disk_is_reproducible_and_preserves_payload() {
    let root = tempfile::tempdir().unwrap();
    let efi = root.path().join("fixture.efi");
    let bytes = b"MZ PACKAGING FIXTURE, NOT AN EXECUTABLE UKI\n";
    fs::write(&efi, bytes).unwrap();
    let initrd = root.path().join("initrd.gz");
    let root_bytes = b"external initrd packaging fixture";
    fs::write(&initrd, root_bytes).unwrap();
    let mut results = Vec::new();
    for name in ["first", "second"] {
        let directory = root.path().join(name);
        fs::create_dir(&directory).unwrap();
        let disk = directory.join("disk.raw");
        pack_disk(&efi, &initrd, root.path(), &disk).unwrap();
        assert_eq!(extract_payload(&disk, EFI_PATH).unwrap(), bytes);
        assert_eq!(extract_payload(&disk, INITRD_PATH).unwrap(), root_bytes);
        assert_eq!(fs::metadata(&disk).unwrap().len(), DISK_BYTES);
        pack_archive(&directory, root.path()).unwrap();
        verify_archive(&directory).unwrap();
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
            crate::components::file_hash(&disk).unwrap(),
            crate::components::file_hash(&directory.join("disk.raw.tar.gz")).unwrap(),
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
    let manifest = Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let state = root.join("target/image");
    let (digest, paths) =
        crate::nix::closure_digest(&fs::read(state.join("environment/closure.json")).unwrap())
            .unwrap();
    assert_eq!(digest, manifest.build.lock.unwrap().closure_sha256);
    let tools =
        serde_json::from_slice(&fs::read(state.join("environment/toolchain")).unwrap()).unwrap();
    crate::environment::install(tools, paths, &state, false).unwrap();
    let mut roots = Vec::new();
    for target in [crate::Target::Node, crate::Target::Ca] {
        let path = PathBuf::from(
            std::env::var_os(format!(
                "NODEKIT_TEST_{}_ARTIFACT",
                target.as_str().to_ascii_uppercase()
            ))
            .unwrap(),
        );
        let image = Dependency::open("gcp-assembly", path).unwrap();
        let layout = fs::read_to_string(image.file("layout.txt").unwrap()).unwrap();
        assert!(
            layout
                .lines()
                .any(|line| line == format!("target={}", target.as_str()))
        );
        let expected = Gcp::new(Format::IntelTdxV4)
            .unwrap()
            .expected(&image, &output)
            .unwrap();
        roots.push(expected.rtmr2.clone());
        fs::write(
            output.join(format!("{}.json", target.as_str())),
            serde_json::to_vec_pretty(&serde_json::json!({
                "scope": "artifact-expectations-not-hardware-qualification",
                "target": target, "artifact_key": image.key(),
                "disk": crate::components::file_hash(&image.file("disk.raw").unwrap()).unwrap(),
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
