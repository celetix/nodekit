use super::*;

fn fixture() -> Acpi {
    Acpi {
        loader: include_bytes!("fixtures/gcp-acpi/loader.bin").to_vec(),
        blobs: BTreeMap::from([
            (
                RSDP.into(),
                include_bytes!("fixtures/gcp-acpi/rsdp.bin").to_vec(),
            ),
            (
                TABLES.into(),
                include_bytes!("fixtures/gcp-acpi/tables.bin").to_vec(),
            ),
        ]),
    }
}

fn set_word(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
}

#[test]
fn captured_originals_pass_restricted_inspection_without_becoming_approval() {
    let input = fixture();
    let before = input.blobs.clone();
    let result = input.inspect(&VENDOR_FIRMWARE).unwrap();
    assert_eq!(result.aml_tables, 2);
    assert_eq!(result.methods, 121);
    assert_eq!(result.regions, 11);
    assert_eq!(
        input.blobs, before,
        "inspection must not relocate originals"
    );
    for (actual, expected) in result.digests.iter().zip([
        "ee0cc4f8fa34d548c7bad109ad5da7a7469c6a84967b919120b63bdfd9a50def29f37e0b7f0d40110304c70f1615998f",
        "957129f88ef987bf483b2fd0b8b7fab43b5477e394a683f74fbf662217e8fa2279c2fed9b877ccea0c9b9be916b55cca",
        "70cb7693cd1bee8a9870f8ab7b049e06960196c7f3c1a486b771d8205446ede22d45b7bcc3bbc0e9ec44b5eb7df3b84d",
    ]) {
        let decoded = (0..expected.len()).step_by(2).map(|at| u8::from_str_radix(&expected[at..at + 2], 16).unwrap()).collect::<Vec<_>>();
        assert_eq!(actual.as_slice(), decoded);
    }
    assert_eq!(
        result.digests[2],
        <[u8; 48]>::from(Sha384::digest(&input.blobs[TABLES]))
    );
}

#[test]
fn vendor_handlers_require_the_reviewed_firmware_profile() {
    assert!(
        fixture()
            .inspect(&[0; 48])
            .unwrap_err()
            .to_string()
            .contains("unqualified firmware")
    );
}

#[test]
fn vendor_writes_cannot_change_aml_opcodes_names_or_package_lengths() {
    for offset in [64, 64 + 36, 64 + 37, 0x23c] {
        let mut input = fixture();
        set_word(&mut input.loader, 2 * 128 + 60, offset);
        assert!(
            input.inspect(&VENDOR_FIRMWARE).is_err(),
            "offset {offset:#x}"
        );
    }
}

#[test]
fn every_vendor_write_width_must_fit_one_parsed_data_span() {
    let input = fixture();
    let data = &input.blobs[TABLES];
    let parsed = aml::inspect(&[&data[100..7725], &data[8052..10541]]).unwrap();
    let single = parsed.data[0]
        .iter()
        .find(|span| span.len() == 1)
        .unwrap()
        .start
        + 100;
    for kind in [0x8000_0003, 0x8000_0004] {
        let record = input
            .loader
            .as_chunks::<128>()
            .0
            .iter()
            .position(|command| word(command, 0) == kind)
            .unwrap();
        let fields = if kind == 0x8000_0003 { 16 } else { 14 };
        for field in 0..fields {
            if kind == 0x8000_0003 && field == 2 {
                continue;
            }
            let mut changed = fixture();
            set_word(&mut changed.loader, record * 128 + 60 + field * 4, single);
            let error = changed.inspect(&VENDOR_FIRMWARE).unwrap_err().to_string();
            assert!(
                error.contains("may change AML instructions/structure"),
                "{kind:x}/{field}: {error}"
            );
        }
    }
}

#[test]
fn vendor_patches_are_bounded_nonoverlapping_and_ordered() {
    let mut input = fixture();
    set_word(&mut input.loader, 2 * 128 + 60, u32::MAX as usize);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    let first = word(&input.loader, 2 * 128 + 60);
    set_word(&mut input.loader, 2 * 128 + 64, first);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    for index in 0..128 {
        input.loader.swap(2 * 128 + index, 3 * 128 + index);
    }
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    input.loader[3 * 128 + 116] = 1;
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
}

#[test]
fn checksums_cannot_hide_aml_or_overwrite_code() {
    let mut input = fixture();
    set_word(&mut input.loader, 4 * 128 + 60, 64 + 36);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    set_word(&mut input.loader, 4 * 128 + 68, 36);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    set_word(input.blobs.get_mut(TABLES).unwrap(), 64 + 4, 36);
    set_word(&mut input.loader, 4 * 128 + 68, 36);
    assert!(
        input.inspect(&VENDOR_FIRMWARE).is_err(),
        "hidden body must be unclassified data"
    );
}

#[test]
fn pointer_writes_are_limited_to_the_validated_acpi_graph() {
    let mut input = fixture();
    set_word(&mut input.loader, 5 * 128 + 116, 64 + 36);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    set_word(input.blobs.get_mut(RSDP).unwrap(), 16, 64);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    set_word(input.blobs.get_mut(TABLES).unwrap(), 11040 + 36, 64);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    input.loader.drain(5 * 128..6 * 128);
    assert!(
        input.inspect(&VENDOR_FIRMWARE).is_err(),
        "required relocation is missing"
    );
}

#[test]
fn patching_after_final_checksum_is_rejected() {
    let mut input = fixture();
    let checksum = input.loader.drain(4 * 128..5 * 128).collect::<Vec<_>>();
    input.loader.splice(2 * 128..2 * 128, checksum);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
}

#[test]
fn forbidden_region_is_rejected_in_real_table() {
    let mut input = fixture();
    let blob = input.blobs.get_mut(TABLES).unwrap();
    let offset = blob
        .windows(7)
        .position(|bytes| bytes == b"\x5b\x80DBG_\x01")
        .expect("debug SystemIO region");
    blob[offset + 6] = 0;
    assert!(
        input
            .inspect(&VENDOR_FIRMWARE)
            .unwrap_err()
            .to_string()
            .contains("forbidden AML address space")
    );
}

#[test]
fn unknown_tables_files_commands_and_nonzero_padding_fail_closed() {
    let mut input = fixture();
    input.blobs.insert("other".into(), vec![0]);
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    input.blobs.get_mut(TABLES).unwrap()[10544..10548].copy_from_slice(b"EVIL");
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    for command in [0, 1, 4, 0x8000_0005] {
        let mut input = fixture();
        set_word(&mut input.loader, 2 * 128, command);
        assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    }
    let mut input = fixture();
    input.loader[2 * 128 + 127] = 1;
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    let mut input = fixture();
    input.blobs.get_mut(TABLES).unwrap()[10969] = 1;
    assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
}

#[test]
fn arbitrary_truncated_originals_fail_without_panics() {
    for end in [0, 1, 7, 35, 36, 63, 64, 99, 100, 7727, 8015, 11095] {
        let mut input = fixture();
        input.blobs.get_mut(TABLES).unwrap().truncate(end);
        assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    }
    for end in [0, 8, 16, 20, 35] {
        let mut input = fixture();
        input.blobs.get_mut(RSDP).unwrap().truncate(end);
        assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    }
    for end in [0, 1, 127, 128, 256, 2815] {
        let mut input = fixture();
        input.loader.truncate(end);
        assert!(input.inspect(&VENDOR_FIRMWARE).is_err());
    }
}
