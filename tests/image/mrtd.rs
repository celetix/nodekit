use super::*;

#[test]
#[ignore = "downloads the fixed official Google firmware; not guest boot or attestation"]
fn official_firmware_download_reconstructs_the_pinned_mrtd() {
    let cache = tempfile::tempdir().unwrap();
    let path = acquire(cache.path()).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let expected = "f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3";
    let expected: [u8; 48] =
        std::array::from_fn(|i| u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).unwrap());
    assert_eq!(mrtd(&bytes).unwrap(), expected);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(acquire(cache.path()).unwrap(), path);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    if let Some(directory) = std::env::var_os("NODEKIT_TEST_NETWORK_RECORDS") {
        let directory = std::path::Path::new(&directory);
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join("google-firmware.fd"), &bytes).unwrap();
    }
}
use sha2::{Digest, Sha384};

const META: usize = 0x1110;
const FIRST: usize = META + HEADER;

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn fixture() -> Vec<u8> {
    let mut bytes = vec![0x5a; 8192];
    bytes[4096..].fill(0xa5);
    bytes[META - 16..META].copy_from_slice(&METADATA_GUID);
    bytes[META..META + 4].copy_from_slice(b"TDVF");
    put32(&mut bytes, META + 4, 112);
    put32(&mut bytes, META + 8, 1);
    put32(&mut bytes, META + 12, 3);
    for (index, (offset, size, base, kind, attributes)) in [
        (4096, 4096, 0xffff_f000, 0, 1),
        (0, 4096, 0xffff_e000, 1, 0),
        (0, 0, 0x80_0000, 2, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let start = FIRST + index * SECTION;
        put32(&mut bytes, start, offset);
        put32(&mut bytes, start + 4, size);
        put64(&mut bytes, start + 8, base);
        put64(&mut bytes, start + 16, 4096);
        put32(&mut bytes, start + 24, kind);
        put32(&mut bytes, start + 28, attributes);
    }
    let footer = bytes.len() - TRAILER - ENTRY;
    let pointer = footer - ENTRY - 4;
    put32(&mut bytes, pointer, u32::try_from(8192 - META).unwrap());
    bytes[pointer + 4..pointer + 6].copy_from_slice(&22u16.to_le_bytes());
    bytes[pointer + 6..footer].copy_from_slice(&OFFSET_GUID);
    bytes[footer..footer + 2].copy_from_slice(&40u16.to_le_bytes());
    bytes[footer + 2..footer + ENTRY].copy_from_slice(&FOOTER_GUID);
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|&byte| [byte >> 4, byte & 0xf])
        .map(|digit| char::from(b"0123456789abcdef"[usize::from(digit)]))
        .collect()
}

#[test]
fn metadata_directed_stream_is_not_the_firmware_hash() {
    let bytes = fixture();
    assert_eq!(bytes, include_bytes!("fixtures/tdvf-mrtd.fd"));
    let digest = mrtd(&bytes).unwrap();
    // Independent native Google oracle at the revision cited in firmware.rs.
    assert_eq!(
        hex(&digest),
        "f292004f4a43d06615e7ca381d3c062fd6956ce206be301b1edd51d9f0afd5cac500ed80d553012b6991f95a603be86b"
    );
    assert_ne!(digest.as_slice(), Sha384::digest(&bytes).as_slice());
    assert_eq!(digest, mrtd(&bytes).unwrap());
    let mut changed = bytes.clone();
    changed[4096] ^= 1;
    assert_ne!(digest, mrtd(&changed).unwrap());
    // CFV is PAGE.ADDed but its mutable contents are not extended. A separate
    // approved SHA-384 pin must authenticate the complete firmware binary.
    changed = bytes;
    changed[0] ^= 1;
    assert_eq!(digest, mrtd(&changed).unwrap());
}

#[test]
fn descriptor_order_addresses_and_unextended_pages_affect_mrtd() {
    let original = fixture();
    let digest = mrtd(&original).unwrap();
    let mut changed = original.clone();
    put64(&mut changed, FIRST + 2 * SECTION + 8, 0x90_0000);
    assert_ne!(digest, mrtd(&changed).unwrap());
    changed = original.clone();
    put64(&mut changed, FIRST + 2 * SECTION + 16, 8192);
    assert_ne!(digest, mrtd(&changed).unwrap());
    changed = original;
    for index in 0..SECTION {
        changed.swap(FIRST + index, FIRST + SECTION + index);
    }
    assert_ne!(digest, mrtd(&changed).unwrap());
}

#[test]
fn rejects_malformed_metadata_and_unsupported_launch_semantics() {
    for (offset, value) in [
        (META, 0),
        (META + 4, 16),
        (META + 8, 2),
        (META + 12, 0),
        (META + 12, u32::MAX),
        (FIRST, u32::MAX),
        (FIRST + 4, u32::MAX),
        (FIRST + 24, 4),
        (FIRST + 28, 2),
        (FIRST + 28, 0),
        (FIRST + SECTION, 4096),       // duplicate raw volume range
        (FIRST + SECTION + 24, 2),     // missing coverage / duplicate HOB
        (FIRST + 2 * SECTION + 28, 1), // do not guess TDHOB contents
        (FIRST + 2 * SECTION + 4, 16), // no dynamic input from file
        (FIRST + 2 * SECTION + 24, 3), // no TDHOB
    ] {
        let mut bytes = fixture();
        put32(&mut bytes, offset, value);
        assert!(mrtd(&bytes).is_err(), "accepted {offset:x}={value:x}");
    }
    for (offset, value) in [
        (FIRST + 8, 1),
        (FIRST + 16, 0),
        (FIRST + 16, 4097),
        (FIRST + 8, u64::MAX - 4095),
        (FIRST + 8, 1 << 52),
        (FIRST + 2 * SECTION + 8, 0xffff_f000),
        (FIRST + 2 * SECTION + 16, MAX_MEMORY),
    ] {
        let mut bytes = fixture();
        put64(&mut bytes, offset, value);
        assert!(mrtd(&bytes).is_err(), "accepted {offset:x}={value:x}");
    }
}

#[test]
fn rejects_bad_tables_duplicate_guids_and_truncation_without_panics() {
    let original = fixture();
    let footer = original.len() - TRAILER - ENTRY;
    for length in 0..256 {
        assert!(mrtd(&original[..length]).is_err());
    }
    for offset in [
        footer,
        footer + 2,
        footer - ENTRY,
        footer - ENTRY + 2,
        META - 16,
    ] {
        let mut bytes = original.clone();
        bytes[offset] ^= 0xff;
        assert!(mrtd(&bytes).is_err());
    }
    for value in [0, 15, u32::MAX] {
        let mut bytes = original.clone();
        put32(&mut bytes, footer - 22, value);
        assert!(mrtd(&bytes).is_err());
    }
    let mut duplicate = original.clone();
    duplicate.copy_within(footer - 22..footer, footer - 44);
    duplicate[footer..footer + 2].copy_from_slice(&62u16.to_le_bytes());
    assert!(
        mrtd(&duplicate)
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    assert!(mrtd(&vec![0; MAX_FIRMWARE + 1]).is_err());
    // Corruptions may be valid changes to bytes, but must never panic.
    for offset in (0..original.len()).step_by(13) {
        let mut bytes = original.clone();
        bytes[offset] ^= 0xff;
        let _ = mrtd(&bytes);
    }
}

#[test]
#[ignore = "requires downloaded GCP firmware artifacts; no network or approval is performed by the test"]
fn gcp_firmware_matches_published_and_independently_recalculated_mrtd() {
    #[derive(serde::Deserialize)]
    struct Vector {
        firmware_sha384: String,
        mrtd: String,
    }
    let root = std::path::PathBuf::from(
        std::env::var_os("NODEKIT_TEST_GCP_FIRMWARE").expect("NODEKIT_TEST_GCP_FIRMWARE"),
    );
    let vectors: Vec<Vector> =
        serde_json::from_slice(include_bytes!("fixtures/gcp-mrtd.json")).unwrap();
    for vector in vectors {
        let bytes = std::fs::read(root.join(format!("{}.fd", vector.firmware_sha384))).unwrap();
        assert_eq!(hex(&Sha384::digest(&bytes)), vector.firmware_sha384);
        assert_eq!(hex(&mrtd(&bytes).unwrap()), vector.mrtd);
        println!("{} {}", vector.firmware_sha384, vector.mrtd);
    }
}
