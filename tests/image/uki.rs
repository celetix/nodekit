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
fn exact_sections_and_stable_stub_are_required() {
    let stub = pe(&[(".text", b"stub", 4)]);
    let kernel = pe(&[(".text", b"kernel", 6)]);
    let kernel_size = kernel.len();
    let image = pe(&[
        (".text", b"stub", 4),
        (".linux", &kernel, kernel_size),
        (".initrd", b"gzip", 4),
        (".cmdline", b"console=ttyS0\n", 14),
        (".osrel", b"ID=nodekit\n", 11),
    ]);
    verify(
        &image,
        &stub,
        &kernel,
        b"gzip",
        b"console=ttyS0\n",
        b"ID=nodekit\n",
    )
    .unwrap();
    for (needle, replacement) in [(b"gzip".as_slice(), b"evil".as_slice()), (b"stub", b"hack")] {
        let mut corrupt = image.clone();
        let at = corrupt
            .windows(needle.len())
            .position(|bytes| bytes == needle)
            .unwrap();
        corrupt[at..at + needle.len()].copy_from_slice(replacement);
        assert!(
            verify(
                &corrupt,
                &stub,
                &kernel,
                b"gzip",
                b"console=ttyS0\n",
                b"ID=nodekit\n"
            )
            .is_err()
        );
    }
    for invalid in [
        b"".as_slice(),
        b"x\n\n",
        b"x\0\n",
        b"x\r\n",
        b"missing newline",
    ] {
        assert!(validate_cmdline(invalid).is_err());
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
#[ignore = "pinned Linux/amd64 UKI build tools and NODEKIT_TEST_KERNEL required"]
fn real_ukify_is_reproducible_and_embeds_exact_native_bytes() {
    let kernel = std::env::var_os("NODEKIT_TEST_KERNEL").expect("fixture kernel");
    let tools = Tools::load().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut results = Vec::new();
    for name in ["first", "second-different-path"] {
        let directory = root.path().join(name);
        fs::create_dir(&directory).unwrap();
        fs::copy(&kernel, directory.join("bzImage")).unwrap();
        fs::write(directory.join("cmdline.txt"), b"console=ttyS0\n").unwrap();
        let fixture = directory.join("fixture");
        fs::write(&fixture, b"PACKAGING FIXTURE, NOT A BOOTABLE INITRAMFS\n").unwrap();
        run(tool("gzip")
            .args(["-n", "-c"])
            .arg(fixture)
            .stdout(fs::File::create(directory.join("initramfs.cpio.gz")).unwrap()))
        .unwrap();
        tools
            .build(&directory, &directory, b"ID=nodekit\n")
            .unwrap();
        let bytes = fs::read(directory.join("nodekit.efi")).unwrap();
        results.push(bytes);
        fs::write(directory.join("cmdline.txt"), "tampered\n").unwrap();
        assert!(tools.verify(&directory, b"ID=nodekit\n").is_err());
    }
    assert_eq!(results[0], results[1]);
    println!(
        "UKI fixture sha256={} bytes={} (not a guest boot)",
        recipe::sha256(&results[0]),
        results[0].len()
    );
}
