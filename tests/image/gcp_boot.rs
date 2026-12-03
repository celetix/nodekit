use super::*;

fn digest(hex: &str) -> [u8; 48] {
    assert_eq!(hex.len(), 96);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn seal(header: &mut [u8], entries: &[u8]) {
    put32(header, 88, crc32(entries));
    put32(header, 16, 0);
    put32(header, 16, crc32(&header[..HEADER]));
}

fn fixture() -> (Vec<u8>, Vec<u8>) {
    let mut header = vec![0; 512];
    header[..8].copy_from_slice(b"EFI PART");
    put32(&mut header, 8, 0x0001_0000);
    put32(&mut header, 12, 92);
    put64(&mut header, 24, 1);
    put64(&mut header, 32, DISK_BYTES / SECTOR - 1);
    put64(&mut header, 40, ESP_START);
    put64(&mut header, 48, DISK_BYTES / SECTOR - 34);
    header[56..72].fill(1);
    put64(&mut header, 72, 2);
    put32(&mut header, 80, 128);
    put32(&mut header, 84, 128);
    let mut entries = vec![0; 128 * 128];
    entries[..16].copy_from_slice(&ESP_TYPE);
    entries[16..32].fill(2);
    put64(&mut entries, 32, ESP_START);
    put64(&mut entries, 40, ESP_START + ESP_SECTORS - 1);
    entries[56..62].copy_from_slice(b"E\0F\0I\0");
    seal(&mut header, &entries);
    (header, entries)
}

#[test]
fn gpt_hashes_original_header_count_and_only_populated_entries() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let (header, entries) = fixture();
    let event = gpt_event(&header, &entries).unwrap();
    assert_eq!(event.len(), 228);
    assert_eq!(&event[..92], &header[..92]);
    assert_eq!(&event[92..100], &1u64.to_le_bytes());
    assert_eq!(&event[100..], &entries[..128]);
    assert_ne!(Sha384::digest(&event), Sha384::digest(&entries));
    assert_eq!(
        <[u8; 48]>::from(Sha384::digest(&event)),
        digest(
            "08590e776c73326aa6a32fec4b80bbb3a88758a706b69a3d87d89e186e2130a169909cf0801562061c182673888dfab7"
        )
    );
}

#[test]
fn malformed_or_unsupported_gpt_is_not_silently_measured() {
    let (header, entries) = fixture();
    for length in [0, 91, 511, 513] {
        let mut bad = header.clone();
        bad.resize(length, 0);
        assert!(gpt_event(&bad, &entries).is_err());
    }
    assert!(gpt_event(&header, &entries[..entries.len() - 1]).is_err());
    // Recompute checksums: these must fail layout checks, not only CRC checks.
    for at in [0, 8, 12, 20, 24, 32, 40, 48, 72, 80, 84, 100] {
        let mut bad = header.clone();
        bad[at] ^= 1;
        seal(&mut bad, &entries);
        assert!(gpt_event(&bad, &entries).is_err(), "header offset {at}");
    }
    for at in [0, 32, 40, 48, 56, 62, 128, entries.len() - 1] {
        let mut bad = entries.clone();
        bad[at] ^= 1;
        let mut sealed = header.clone();
        seal(&mut sealed, &bad);
        assert!(gpt_event(&sealed, &bad).is_err(), "entry offset {at}");
    }
    for at in [16, 88] {
        let mut bad = header.clone();
        bad[at] ^= 1;
        assert!(gpt_event(&bad, &entries).is_err());
    }
    let mut bad = entries.clone();
    bad[16] ^= 1; // Otherwise valid different partition GUID, stale CRC.
    assert!(gpt_event(&header, &bad).is_err());
}

#[test]
fn backup_gpt_must_agree_and_have_a_valid_checksum() {
    let (primary, entries) = fixture();
    let disk = tempfile::tempfile().unwrap();
    disk.set_len(DISK_BYTES).unwrap();
    let last = DISK_BYTES / SECTOR - 1;
    let mut backup = primary.clone();
    put64(&mut backup, 24, last);
    put64(&mut backup, 32, 1);
    put64(&mut backup, 72, last - 32);
    seal(&mut backup, &entries);
    disk.write_all_at(&backup, last * SECTOR).unwrap();
    disk.write_all_at(&entries, (last - 32) * SECTOR).unwrap();
    check_backup(&disk, &primary, &entries).unwrap();
    backup[56] ^= 1;
    seal(&mut backup, &entries);
    disk.write_all_at(&backup, last * SECTOR).unwrap();
    assert!(check_backup(&disk, &primary, &entries).is_err());
    disk.set_len(DISK_BYTES - SECTOR).unwrap();
    assert!(check_backup(&disk, &primary, &entries).is_err());
}

#[test]
fn initrd_and_exact_load_options_extend_in_order_without_event_labels() {
    let (header, entries) = fixture();
    let gpt = gpt_event(&header, &entries).unwrap();
    let kernel = [0x42; 48];
    let empty_options = registers(&gpt, &kernel, b"initrd", b"").unwrap();
    assert_eq!(
        empty_options[0],
        digest(
            "9b30c9f2805dbe2b9e861a80536d80cf5046930a340ff17184bec86b0af1ea3e525b16fbea5c1858894678e68104d2df"
        )
    );
    let digest = Sha384::digest(b"initrd");
    let expected: [u8; 48] = Sha384::new()
        .chain_update([0; 48])
        .chain_update(digest)
        .finalize()
        .into();
    assert_eq!(empty_options[1], expected);
    let options = b"x\0\0\0";
    let with_options = registers(&gpt, &kernel, b"initrd", options).unwrap();
    let first = Sha384::new()
        .chain_update([0; 48])
        .chain_update(Sha384::digest(options))
        .finalize();
    let expected: [u8; 48] = Sha384::new()
        .chain_update(first)
        .chain_update(digest)
        .finalize()
        .into();
    assert_eq!(with_options[1], expected);
    assert_eq!(with_options[0], empty_options[0]);
    assert_ne!(with_options[1], empty_options[1]);
    assert_ne!(
        registers(&gpt, &kernel, b"changed", b"").unwrap()[1],
        empty_options[1]
    );
    assert_ne!(
        registers(&gpt, &[0x43; 48], b"initrd", b"").unwrap()[0],
        empty_options[0]
    );
    let mut changed_gpt = gpt;
    changed_gpt[56] ^= 1;
    assert_ne!(
        registers(&changed_gpt, &kernel, b"initrd", b"").unwrap()[0],
        empty_options[0]
    );
    assert!(registers(b"", &kernel, b"", b"").is_err());
    assert!(registers(b"", &kernel, b"initrd", b"x").is_err());
    assert!(registers(b"", &kernel, b"initrd", &vec![0; 65538]).is_err());
}

#[test]
#[ignore = "verified GCP artifact, approved firmware fixture and native mtools required"]
fn google_tcb_policy_uses_binding_instead_of_all_register_measurements() {
    use crate::providers::{Format, Provider, gcp};
    let path = std::env::var_os("NODEKIT_TEST_GCP_MEASURE_IMAGE").expect("GCP artifact");
    let firmware = std::env::var_os("NODEKIT_TEST_GCP_FIRMWARE_FILE").expect("firmware fixture");
    let image = crate::components::Dependency::open("gcp-assembly", path.into()).unwrap();
    let provider = gcp::Gcp::new(Format::IntelTdxV4).unwrap();
    let approved = "624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1";
    let mut inputs = gcp::Inputs {
        firmware: std::fs::read(firmware).unwrap(),
        firmware_sha384: digest(approved),
        tcg2_present: false,
        load_options: Vec::new(),
        acpi: None,
    };
    let error = provider
        .measurements(&image, &inputs)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("restricted ACPI inspection None")
            && error.contains("Google firmware and platform provisioning are in the TCB"),
        "{error}"
    );
    println!("{error}");
    // Original captures exercise restricted inspection, not automatic approval
    // or authenticated binding to the current image/guest.
    inputs.acpi = Some(gcp::Acpi {
        loader: include_bytes!("fixtures/gcp-acpi/loader.bin").to_vec(),
        blobs: std::collections::BTreeMap::from([
            (
                "etc/vanadium/acpi/rsdp".into(),
                include_bytes!("fixtures/gcp-acpi/rsdp.bin").to_vec(),
            ),
            (
                "etc/vanadium/acpi/tables".into(),
                include_bytes!("fixtures/gcp-acpi/tables.bin").to_vec(),
            ),
        ]),
    });
    let error = provider
        .measurements(&image, &inputs)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("restricted ACPI inspection Some") && error.contains("use Gcp::bind_image"),
        "{error}"
    );
    println!("{error}");
    inputs.tcg2_present = true;
    assert!(
        provider
            .measurements(&image, &inputs)
            .unwrap_err()
            .to_string()
            .contains("no-TCG2")
    );
    inputs.firmware[0] ^= 1;
    assert!(
        provider
            .measurements(&image, &inputs)
            .unwrap_err()
            .to_string()
            .contains("firmware SHA-384 mismatch")
    );
}

#[test]
#[ignore = "authenticated historical disk and native mtools required; no guest boot"]
fn historical_direct_efi_artifact_matches_previously_authenticated_quotes() {
    let root = std::env::var_os("NODEKIT_TEST_BOOT_REFERENCE").expect("historical fixtures");
    let disk = Path::new(&root).join("disk.raw");
    let [rtmr1, rtmr2] = reconstruct(&disk, &[]).unwrap();
    // Two quotes from one historical boot, not a firmware approval allowlist.
    assert_eq!(
        rtmr1,
        digest(
            "00fd57bacda0c91f6a075d84800f7f87c49f68880f3e591d98d6afd39fac905566a2622dc293fc865265f53e82532a94"
        )
    );
    assert_eq!(
        rtmr2,
        digest(
            "fbb7713f915f9409b6a398d263662c92919f1b385ffd22e60eeb1d00eafcbe8e9729bfd526fd416f027b78798195ee39"
        )
    );
}
