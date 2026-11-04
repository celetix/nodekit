use super::*;

#[test]
fn direct_uki_policy_has_one_firmware_entrypoint_and_no_loader_config() {
    assert_eq!(EFI_PATH, "::/EFI/BOOT/BOOTX64.EFI");
    assert!(CONFIG.contains("boot=uki-direct"));
    assert!(CONFIG.contains("gcp_boot_verified=false"));
    let source = include_str!("../../image/src/gcp_uefi.rs");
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
fn real_gcp_uki_disk_is_reproducible_and_preserves_payload() {
    let root = tempfile::tempdir().unwrap();
    let uki = root.path().join("fixture.efi");
    let bytes = b"MZ PACKAGING FIXTURE, NOT AN EXECUTABLE UKI\n";
    fs::write(&uki, bytes).unwrap();
    let mut results = Vec::new();
    for name in ["first", "second"] {
        let directory = root.path().join(name);
        fs::create_dir(&directory).unwrap();
        let disk = directory.join("disk.raw");
        pack_disk(&uki, root.path(), &disk).unwrap();
        assert_eq!(extract_uki(&disk).unwrap(), bytes);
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
