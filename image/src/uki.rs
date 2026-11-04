//! UKI packaging helper owned by native Assembly, not a separate build profile.
//! Signing and firmware/TDX measurement verification are deliberately not implied.
use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    components::{Artifact, file_hash},
    recipe,
    source::{run, tool},
};

const STUB: &str = "/usr/lib/systemd/boot/efi/linuxx64.efi.stub";
const UKIFY: &str = "/usr/bin/ukify";
pub const POLICY: &str =
    "uki=systemd-stub,amd64,unsigned\nuki-config=none\nuki-uname=omitted\nboot_verified=false\n";

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    stub: Artifact,
    ukify: Artifact,
}

impl Tools {
    pub fn load() -> Result<Self> {
        let result = Self {
            stub: file_hash(Path::new(STUB))?,
            ukify: file_hash(Path::new(UKIFY))?,
        };
        Pe::parse(&fs::read(STUB)?)?;
        Ok(result)
    }

    pub fn identity(&self) -> Result<String> {
        Ok(recipe::sha256(toml::to_string(self)?.as_bytes()))
    }

    pub fn build(&self, directory: &Path, work: &Path, os_release: &[u8]) -> Result<()> {
        ensure!(
            *self == Self::load()?,
            "UKI tools changed after assembly input binding"
        );
        let kernel = directory.join("bzImage");
        Pe::parse(&fs::read(&kernel)?)?;
        validate_cmdline(&fs::read(directory.join("cmdline.txt"))?)?;
        let metadata = work.join("uki-os-release");
        fs::write(&metadata, os_release)?;
        // Explicit paths/config prevent builder-host OS metadata, configuration,
        // keys, uname autodetection or signing helpers entering the image.
        run(tool(UKIFY)
            .args([
                "build",
                "--config=/dev/null",
                "--efi-arch=x64",
                "--uname=",
                "--no-sign-kernel",
            ])
            .arg(format!("--stub={STUB}"))
            .arg("--linux")
            .arg(kernel)
            .arg("--initrd")
            .arg(directory.join("initramfs.cpio.gz"))
            .arg(format!(
                "--cmdline=@{}",
                directory.join("cmdline.txt").display()
            ))
            .arg(format!("--os-release=@{}", metadata.display()))
            .arg("--output")
            .arg(directory.join("nodekit.efi"))
            .env("SOURCE_DATE_EPOCH", crate::tree::EPOCH.to_string()))?;
        self.verify(directory, os_release)
    }

    pub fn verify(&self, directory: &Path, os_release: &[u8]) -> Result<()> {
        ensure!(*self == Self::load()?, "UKI tools changed");
        verify(
            &fs::read(directory.join("nodekit.efi"))?,
            &fs::read(STUB)?,
            &fs::read(directory.join("bzImage"))?,
            &fs::read(directory.join("initramfs.cpio.gz"))?,
            &fs::read(directory.join("cmdline.txt"))?,
            os_release,
        )
    }
}

fn validate_cmdline(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    let line = text
        .strip_suffix('\n')
        .context("cmdline must end with one newline")?;
    ensure!(
        !line.is_empty() && !line.chars().any(char::is_control),
        "invalid UKI command line"
    );
    Ok(())
}

fn verify(
    image: &[u8],
    stub: &[u8],
    kernel: &[u8],
    initrd: &[u8],
    cmdline: &[u8],
    osrel: &[u8],
) -> Result<()> {
    validate_cmdline(cmdline)?;
    let pe = Pe::parse(image)?;
    let original = Pe::parse(stub)?;
    Pe::parse(kernel)?;
    ensure!(
        pe.entry == original.entry && pe.base == original.base,
        "UKI entrypoint/base changed"
    );
    for (name, section) in &original.sections {
        let actual = pe.sections.get(name).context("missing EFI stub section")?;
        ensure!(
            section.address == actual.address && section.flags == actual.flags,
            "EFI stub section mapping changed"
        );
        // ukify merges the kernel/stub SBAT revocation records. All executable
        // stub bytes and other original sections must remain unchanged.
        if name != ".sbat" {
            ensure!(
                section.size == actual.size && section.raw == actual.raw,
                "EFI stub section bytes changed: {name}"
            );
        }
    }
    let payload = [
        (".linux", kernel, kernel.len()),
        (".initrd", initrd, initrd.len()),
        (".cmdline", cmdline, cmdline.len()),
        (".osrel", osrel, osrel.len()),
    ];
    for (name, bytes, size) in payload {
        ensure!(
            !original.sections.contains_key(name),
            "stub already contains UKI payload"
        );
        let section = pe
            .sections
            .get(name)
            .context("missing UKI payload section")?;
        ensure!(
            section.size == size
                && section.raw.starts_with(bytes)
                && section.raw[bytes.len()..].iter().all(|byte| *byte == 0),
            "UKI payload differs from native artifact: {name}"
        );
    }
    ensure!(
        pe.sections.len() == original.sections.len() + payload.len(),
        "unexpected UKI sections"
    );
    Ok(())
}

struct Section<'a> {
    address: usize,
    size: usize,
    flags: u32,
    raw: &'a [u8],
}

struct Pe<'a> {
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
    // Independent bounded PE reader, not a firmware loader. It checks section
    // ranges/uniqueness/overlap as well as exact payload bytes after ukify.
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
        ensure!(
            u32_at(optional + 108)? >= 5
                && u32_at(optional + 144)? == 0
                && u32_at(optional + 148)? == 0,
            "signed PE is outside unsigned UKI policy"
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
#[path = "../../tests/image/uki.rs"]
mod tests;
