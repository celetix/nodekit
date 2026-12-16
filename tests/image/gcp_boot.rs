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

fn gpt_event(h: &[u8], e: &[u8]) -> Result<Vec<u8>> {
    gpt_event_for(h, e, esp::Geometry::for_disk(DISK_BYTES)?)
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
fn producer_guids_bind_both_native_digests() {
    let (mut header, mut entries) = fixture();
    header[56..72].copy_from_slice(&0x2cd8_0955_ffc2_7583_83ab_ecd1_2156_ddb1_u128.to_be_bytes());
    entries[16..32].copy_from_slice(&0x1a80_4f09_df7d_4382_87b7_856c_020b_afd4_u128.to_be_bytes());
    seal(&mut header, &entries);
    let kernel = "a".repeat(64);
    let initrd = "b".repeat(64);
    let geometry = esp::Geometry::for_disk(DISK_BYTES).unwrap();
    let event = canonical_gpt(geometry, &kernel, &initrd).unwrap();
    assert_eq!(event, gpt_event(&header, &entries).unwrap());
    assert_ne!(event, canonical_gpt(geometry, &initrd, &kernel).unwrap());
    entries[16] ^= 1;
    seal(&mut header, &entries);
    assert_ne!(event, gpt_event(&header, &entries).unwrap());
}

#[test]
fn diskless_split_payload_matches_the_recorded_direct_efi_event() {
    // The original 5 GiB disk was built by sfdisk and measured through its ESP.
    // No disk, Quote or expected event bytes enter the synthetic GPT producer.
    let geometry = esp::Geometry::for_payload(4_969_984, 4_909_962_270).unwrap();
    let event = canonical_gpt(
        geometry,
        "e004eb201121539fd40798558c99d3a9856341a45a297a04c8c20b80b31e48da",
        "8826e9720aaf0c0d75a43bf588a3a80018e2211e3da89a1f402f5d09b1f6086a",
    )
    .unwrap();
    assert_eq!(event.len(), 228);
    assert_eq!(
        <[u8; 48]>::from(Sha384::digest(&event)),
        digest(
            "fd86bfe5437ffa8d55231fdd3b051ca70b3e7ce82e76760e766fc79954ff237d5ccf621691fb9c83b56522104a5cdae1"
        )
    );
    let kernel = digest(
        "98a355f712b361e2db626834d50011802048d836ef0efdb265fd08e3a6b0a20e4ade36b58d82834c599a70fffd886980",
    );
    let [rtmr1, _] = register_digests(&event, &kernel, &[0; 48], &[]).unwrap();
    assert_eq!(
        rtmr1,
        digest(
            "8388fccd2779bd0e37df6e899b5b2e8870a49d961e4e122c918f6c548104195c63d0dbcdf4c18fd4a3ee86fa48aa2936"
        )
    );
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
#[ignore = "completed split GCP build; offline artifact expectations, no hardware evidence"]
fn split_disk_measurement_matches_single_native_gzip_event() {
    let root = std::path::PathBuf::from(std::env::var_os("NODEKIT_TEST_IMAGE_WORKSPACE").unwrap());
    let state = root.join("target/image");
    let records = std::fs::read(state.join("environment/closure.json")).unwrap();
    let (digest, paths) = crate::nix::closure_digest(&records).unwrap();
    let manifest =
        crate::manifest::Manifest::parse(&std::fs::read(root.join("manifest.toml")).unwrap())
            .unwrap();
    assert_eq!(digest, manifest.build.lock.unwrap().closure_sha256);
    let tools =
        serde_json::from_slice(&std::fs::read(state.join("environment/toolchain")).unwrap())
            .unwrap();
    crate::environment::install(tools, &paths).unwrap();
    let disk =
        std::path::PathBuf::from(std::env::var_os("NODEKIT_TEST_GCP_MEASURE_IMAGE").unwrap())
            .canonicalize()
            .unwrap();
    let (_, key) = disk
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .rsplit_once('-')
        .unwrap();
    let deployed = crate::artifact::Artifact::open(&disk, key, crate::Target::Node, true).unwrap();
    let initrd = state
        .join("cache/roots")
        .join(format!("native-{key}"))
        .join("initrd.gz")
        .canonicalize()
        .unwrap();
    let native =
        crate::artifact::Artifact::open(initrd.parent().unwrap(), key, crate::Target::Node, false)
            .unwrap();
    assert_eq!(initrd, native.file("initrd.gz").unwrap());
    let [rtmr1, rtmr2] = reconstruct(&deployed.root().join("disk.raw"), &[]).unwrap();
    assert_eq!(from_native(&native, &[]).unwrap(), [rtmr1, rtmr2]);
    let mut hash = Sha384::new();
    let size = std::io::copy(&mut File::open(initrd).unwrap(), &mut hash).unwrap();
    assert!(
        size > esp::FAT_MAX,
        "fixture did not exercise actual FAT32 splitting"
    );
    let mut register = Rtmr::new();
    register.extend(&hash.finalize().into());
    assert_eq!(register.finish(), rtmr2);
    println!("native gzip bytes={size} disk RTMR1={rtmr1:02x?} disk RTMR2={rtmr2:02x?}");
}

#[test]
#[ignore = "verified GCP artifact, approved firmware fixture and native mtools required"]
fn google_tcb_policy_uses_binding_instead_of_all_register_measurements() {
    use crate::providers::{Format, Provider, gcp};
    let path = std::env::var_os("NODEKIT_TEST_GCP_MEASURE_IMAGE").expect("GCP artifact");
    let firmware = std::env::var_os("NODEKIT_TEST_GCP_FIRMWARE_FILE").expect("firmware fixture");
    let image = crate::artifact::Artifact::from_disk(std::path::Path::new(&path)).unwrap();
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
    // Explicit historical one-file profile only; production never falls back on a missing slot.
    let gpt = validated_gpt(&File::open(&disk).unwrap()).unwrap();
    let kernel = crate::efi::measurement(&extract_payload(&disk, EFI_PATH).unwrap()).unwrap();
    let [rtmr1, rtmr2] = registers(
        &gpt,
        &kernel,
        &extract_payload(&disk, INITRD_PATH).unwrap(),
        &[],
    )
    .unwrap();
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
