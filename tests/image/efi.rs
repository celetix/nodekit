use super::*;

fn pe(sections: &[(&str, &[u8], usize)]) -> Vec<u8> {
    let mut bytes = vec![0u8; 1024];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
    bytes[128..132].copy_from_slice(b"PE\0\0");
    bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[134..136].copy_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
    bytes[148..150].copy_from_slice(&240u16.to_le_bytes());
    bytes[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[168..172].copy_from_slice(&4096u32.to_le_bytes());
    bytes[184..188].copy_from_slice(&4096u32.to_le_bytes());
    bytes[188..192].copy_from_slice(&512u32.to_le_bytes());
    bytes[212..216].copy_from_slice(&1024u32.to_le_bytes());
    bytes[220..222].copy_from_slice(&10u16.to_le_bytes());
    bytes[260..264].copy_from_slice(&16u32.to_le_bytes());
    let mut address = 4096usize;
    for (index, (name, data, virtual_size)) in sections.iter().enumerate() {
        let at = 392 + index * 40;
        bytes[at..at + name.len()].copy_from_slice(name.as_bytes());
        bytes[at + 8..at + 12]
            .copy_from_slice(&u32::try_from(*virtual_size).unwrap().to_le_bytes());
        bytes[at + 12..at + 16].copy_from_slice(&u32::try_from(address).unwrap().to_le_bytes());
        let raw_size = data.len().div_ceil(512) * 512;
        bytes[at + 16..at + 20].copy_from_slice(&u32::try_from(raw_size).unwrap().to_le_bytes());
        let offset = bytes.len();
        bytes[at + 20..at + 24].copy_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
        bytes[at + 36..at + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(offset + raw_size, 0);
        address += virtual_size.max(&raw_size).div_ceil(4096) * 4096;
    }
    bytes[208..212].copy_from_slice(&u32::try_from(address).unwrap().to_le_bytes());
    bytes
}

#[test]
fn exact_kernel_copy_and_no_external_uki_sections_are_required() {
    let kernel = pe(&[(".text", b"kernel", 6)]);
    let kernel_size = kernel.len();
    let image = pe(&[
        (".text", b"stub", 4),
        (".linux", &kernel, kernel_size),
        (".initrd", b"gzip", 4),
        (".cmdline", b"console=ttyS0\n", 14),
        (".osrel", b"ID=nodekit\n", 11),
    ]);
    verify(&kernel, &kernel).unwrap();
    assert!(verify(&image, &image).is_err());
    for (needle, replacement) in [(b"gzip".as_slice(), b"evil".as_slice()), (b"stub", b"hack")] {
        let mut corrupt = image.clone();
        let at = corrupt
            .windows(needle.len())
            .position(|bytes| bytes == needle)
            .unwrap();
        corrupt[at..at + needle.len()].copy_from_slice(replacement);
        assert!(verify(&corrupt, &kernel).is_err());
    }
}

#[test]
fn malformed_pe_ranges_duplicates_architecture_and_signatures_fail_closed() {
    let original = pe(&[(".text", b"stub", 4), (".data", b"data", 4)]);
    for (at, value) in [
        (132, 0u32),
        (296, 512),
        (392 + 20, u32::MAX),
        (432 + 12, 4096),
        (432 + 20, 1024),
    ] {
        let mut bytes = original.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(Pe::parse(&bytes).is_err(), "offset {at}");
    }
    let duplicate = pe(&[(".text", b"stub", 4), (".text", b"data", 4)]);
    assert!(Pe::parse(&duplicate).is_err());
    for end in [0, 2, 64, 128, 392, 1024, original.len() - 1] {
        assert!(Pe::parse(&original[..end]).is_err());
    }
}

#[test]
fn measurement_uses_file_order_excludes_checksum_and_includes_overlay() {
    // Name order is deliberately opposite file order; BSS contributes no bytes.
    let mut image = pe(&[
        (".ztext", b"kernel", 6),
        (".adata", b"data", 4),
        (".bss", b"", 4096),
    ]);
    image.extend_from_slice(b"file overlay");
    let expected: [u8; 48] = Sha384::new()
        .chain_update(&image[..216])
        .chain_update(&image[220..296])
        .chain_update(&image[304..])
        .finalize()
        .into();
    let digest = measurement(&image).unwrap();
    assert_eq!(digest, expected);
    assert_ne!(digest, <[u8; 48]>::from(Sha384::digest(&image)));
    image[216..220].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    assert_eq!(measurement(&image).unwrap(), digest);
    let last = image.len() - 1;
    for at in [2, 1024, 1536, last] {
        let mut changed = image.clone();
        changed[at] ^= 1;
        assert_ne!(measurement(&changed).unwrap(), digest, "offset {at}");
    }
    // Reordering section headers must not change the section-data hashing order.
    let first = image[392..432].to_vec();
    let second = image[432..472].to_vec();
    image[392..432].copy_from_slice(&second);
    image[432..472].copy_from_slice(&first);
    let expected: [u8; 48] = Sha384::new()
        .chain_update(&image[..216])
        .chain_update(&image[220..296])
        .chain_update(&image[304..])
        .finalize()
        .into();
    assert_eq!(measurement(&image).unwrap(), expected);
}

#[test]
fn measurement_rejects_gaps_signatures_and_invalid_directory_counts() {
    let original = pe(&[(".text", b"kernel", 6)]);
    let mut gapped = original.clone();
    gapped.splice(1024..1024, [0; 512]);
    gapped[412..416].copy_from_slice(&1536u32.to_le_bytes());
    assert!(
        measurement(&gapped)
            .unwrap_err()
            .to_string()
            .contains("gapped")
    );
    for (at, value) in [(296, 512), (300, 32), (260, 4), (260, 17), (260, u32::MAX)] {
        let mut malformed = original.clone();
        malformed[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(measurement(&malformed).is_err(), "offset {at}");
    }
}

#[test]
#[ignore = "native EFI kernel artifact and NODEKIT_TEST_KERNEL required"]
fn real_native_efi_preserves_exact_kernel_bytes() {
    let path = std::env::var_os("NODEKIT_TEST_KERNEL").expect("fixture kernel");
    let kernel = std::fs::read(path).unwrap();
    verify(&kernel, &kernel).unwrap();
    let measured = measurement(&kernel).unwrap();
    println!("kernel PE/COFF SHA-384: {measured:02x?}");
    let mut corrupt = kernel.clone();
    let end = corrupt.len() - 1;
    corrupt[end] ^= 1;
    assert!(verify(&corrupt, &kernel).is_err());
    assert_ne!(measurement(&corrupt).unwrap(), measured);
}
