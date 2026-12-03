//! Native Linux EFI image checks. No external EFI loader or UKI assembly.
//! PE integrity is not remote attestation or a verified firmware measurement.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha384};

pub const POLICY: &str = "efi=linux-stub,amd64,unsigned\nroot=ext4-initrd-ram0\ncmdline=builtin-override\nexternal-initrd=EFI/BOOT/initrd.gz\nboot_verified=false\n";

pub fn verify(image: &[u8], kernel: &[u8]) -> Result<()> {
    ensure!(
        image == kernel,
        "EFI output differs from independent kernel producer"
    );
    let pe = Pe::parse(image)?;
    ensure!(
        pe.entry > 0 && pe.base.is_multiple_of(4096),
        "invalid Linux EFI entry/base"
    );
    ensure!(
        pe.sections
            .values()
            .any(|section| section.flags & 0x2000_0000 != 0 && !section.raw.is_empty()),
        "missing executable EFI payload"
    );
    for name in [".linux", ".initrd", ".cmdline", ".osrel"] {
        ensure!(
            !pe.sections.contains_key(name),
            "unexpected external UKI section"
        );
    }
    Ok(())
}

/// UEFI PE/COFF SHA-384 for the existing unsigned, contiguous Linux EFI image.
/// Excludes the checksum and certificate-directory entry, orders sections by
/// file offset (not name or virtual address), and includes trailing file data.
/// This is not a signature check or a hash of the loaded/relocated image.
pub fn measurement(image: &[u8]) -> Result<[u8; 48]> {
    verify(image, image)?;
    let pe = Pe::parse(image)?;
    let mut hash = Sha384::new();
    hash.update(&image[..pe.optional + 64]);
    hash.update(&image[pe.optional + 68..pe.optional + 144]);
    hash.update(&image[pe.optional + 152..pe.headers]);

    let mut sections: Vec<_> = pe.sections.values().filter(|s| !s.raw.is_empty()).collect();
    sections.sort_by_key(|section| section.offset);
    let end = sections.into_iter().try_fold(pe.headers, |end, section| {
        // Authenticode's SUM_OF_BYTES_HASHED rule is ambiguous for gapped
        // layouts. Our kernel has contiguous raw sections; reject others.
        ensure!(
            section.offset == end,
            "unsupported gapped PE measurement layout"
        );
        hash.update(section.raw);
        Ok::<_, anyhow::Error>(end + section.raw.len())
    })?;
    hash.update(&image[end..]);
    Ok(hash.finalize().into())
}

struct Section<'a> {
    offset: usize,
    address: usize,
    size: usize,
    flags: u32,
    raw: &'a [u8],
}

struct Pe<'a> {
    optional: usize,
    headers: usize,
    entry: u32,
    base: u64,
    sections: BTreeMap<String, Section<'a>>,
}

fn take(bytes: &[u8], at: usize, length: usize) -> Result<&[u8]> {
    bytes
        .get(at..at.checked_add(length).context("PE range overflow")?)
        .context("truncated PE")
}

impl<'a> Pe<'a> {
    // Bounded parser, not a firmware loader or a substitute for its PE hashing.
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let u16_at =
            |at| -> Result<u16> { Ok(u16::from_le_bytes(take(bytes, at, 2)?.try_into()?)) };
        let u32_at =
            |at| -> Result<u32> { Ok(u32::from_le_bytes(take(bytes, at, 4)?.try_into()?)) };
        ensure!(take(bytes, 0, 2)? == b"MZ", "not a PE executable");
        let coff = u32_at(0x3c)? as usize;
        ensure!(
            take(bytes, coff, 4)? == b"PE\0\0" && u16_at(coff + 4)? == 0x8664,
            "not AMD64 PE"
        );
        let count = usize::from(u16_at(coff + 6)?);
        ensure!((1..=96).contains(&count), "invalid PE section count");
        let optional = coff + 24;
        let optional_size = usize::from(u16_at(coff + 20)?);
        take(bytes, optional, optional_size)?;
        ensure!(
            optional_size >= 152 && u16_at(optional)? == 0x20b && u16_at(optional + 68)? == 10,
            "not a PE32+ EFI application"
        );
        let directories = usize::try_from(u32_at(optional + 108)?)?;
        ensure!(
            (5..=16).contains(&directories) && 112 + directories * 8 <= optional_size,
            "invalid PE data-directory count"
        );
        ensure!(
            u32_at(optional + 144)? == 0 && u32_at(optional + 148)? == 0,
            "signed PE is outside unsigned image policy"
        );
        let alignment = u32_at(optional + 32)? as usize;
        let file_alignment = u32_at(optional + 36)? as usize;
        ensure!(
            alignment.is_power_of_two()
                && file_alignment.is_power_of_two()
                && alignment >= file_alignment,
            "invalid PE alignment"
        );
        let image_size = u32_at(optional + 56)? as usize;
        let headers = u32_at(optional + 60)? as usize;
        let table = optional + optional_size;
        ensure!(
            table + count * 40 <= headers && headers <= bytes.len(),
            "PE headers overlap data"
        );
        let sections = read_sections(
            bytes,
            table,
            count,
            headers,
            alignment,
            file_alignment,
            image_size,
        )?;
        let entry = u32_at(optional + 16)?;
        ensure!(
            sections
                .values()
                .any(|section| section.flags & 0x2000_0000 != 0
                    && (entry as usize) >= section.address
                    && (entry as usize) < section.address + section.size),
            "PE entrypoint is not executable"
        );
        Ok(Self {
            optional,
            headers,
            entry,
            base: u64::from_le_bytes(take(bytes, optional + 24, 8)?.try_into()?),
            sections,
        })
    }
}

fn read_sections(
    bytes: &[u8],
    table: usize,
    count: usize,
    headers: usize,
    alignment: usize,
    file_alignment: usize,
    image_size: usize,
) -> Result<BTreeMap<String, Section<'_>>> {
    let u32_at = |at| -> Result<u32> { Ok(u32::from_le_bytes(take(bytes, at, 4)?.try_into()?)) };
    let mut sections = BTreeMap::new();
    let mut memory = Vec::new();
    let mut files = Vec::new();
    for index in 0..count {
        let at = table + index * 40;
        let name = std::str::from_utf8(take(bytes, at, 8)?)?
            .trim_end_matches('\0')
            .to_string();
        ensure!(
            !name.is_empty() && !name.contains('\0'),
            "invalid PE section name"
        );
        let size = u32_at(at + 8)? as usize;
        let address = u32_at(at + 12)? as usize;
        let raw_size = u32_at(at + 16)? as usize;
        let raw_at = u32_at(at + 20)? as usize;
        let end = address
            .checked_add(size.max(raw_size))
            .context("PE virtual range overflow")?;
        ensure!(
            address >= headers && address.is_multiple_of(alignment) && end <= image_size,
            "invalid PE virtual range"
        );
        ensure!(
            !memory
                .iter()
                .any(|&(start, stop)| address < stop && end > start),
            "overlapping PE virtual sections"
        );
        memory.push((address, end));
        if raw_size > 0 {
            ensure!(
                raw_at >= headers
                    && raw_at.is_multiple_of(file_alignment)
                    && raw_size.is_multiple_of(file_alignment),
                "invalid PE file range"
            );
            let stop = raw_at
                .checked_add(raw_size)
                .context("PE file range overflow")?;
            ensure!(
                !files
                    .iter()
                    .any(|&(start, end)| raw_at < end && stop > start),
                "overlapping PE file sections"
            );
            files.push((raw_at, stop));
        }
        let section = Section {
            offset: raw_at,
            address,
            size,
            flags: u32_at(at + 36)?,
            raw: take(bytes, raw_at, raw_size)?,
        };
        ensure!(
            sections.insert(name, section).is_none(),
            "duplicate PE section"
        );
    }
    Ok(sections)
}

#[cfg(test)]
#[path = "../../tests/image/efi.rs"]
mod tests;
