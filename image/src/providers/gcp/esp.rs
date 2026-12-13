//! FAT32 is a transport, not the initrd format. The unpatched EFI stub consumes
//! both fixed command-line slots in order. A small image has an empty second file.
use super::{DISK_BYTES, ESP_SECTORS, ESP_START, INITRD_PATH, SECTOR};
use crate::{environment::tool, stream_io};
use anyhow::{Result, ensure};
use std::{io, path::Path};

pub(super) const SLOTS: [&str; 2] = [INITRD_PATH, "::/EFI/BOOT/initrd.1"];
pub(super) const FAT_MAX: u64 = u32::MAX as u64;
const MAX_KERNEL: u64 = 128 << 20;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Geometry {
    pub bytes: u64,
    pub sectors: u64,
}

impl Geometry {
    pub fn for_disk(bytes: u64) -> Result<Self> {
        ensure!(
            bytes.is_multiple_of(DISK_BYTES) && (DISK_BYTES..=9 * DISK_BYTES).contains(&bytes),
            "unsupported measurement disk size"
        );
        let sectors = if bytes == DISK_BYTES {
            ESP_SECTORS
        } else {
            bytes / SECTOR - 2 * ESP_START
        };
        Ok(Self { bytes, sectors })
    }
    pub fn for_payload(kernel: u64, initrd: u64) -> Result<Self> {
        ensure!(
            (1..=MAX_KERNEL).contains(&kernel),
            "invalid EFI kernel size"
        );
        split(initrd, FAT_MAX)?;
        let payload = kernel + initrd;
        let bytes = if payload <= 112 << 20 {
            DISK_BYTES
        } else {
            (payload + payload / 64 + (64 << 20))
                .div_ceil(DISK_BYTES)
                .max(2)
                * DISK_BYTES
        };
        Self::for_disk(bytes)
    }
}

// Put the short overflow first. The stub reallocates and copies its old buffer
// when appending the next file; minimize peak memory and the size of that copy.
pub(super) fn split(total: u64, limit: u64) -> Result<[u64; 2]> {
    ensure!(
        total > 0 && limit > 0 && total <= 2 * limit,
        "initrd exceeds two FAT32 slots or is empty"
    );
    Ok(if total <= limit {
        [total, 0]
    } else {
        [total - limit, limit]
    })
}

pub(super) fn verify_inventory(disk: &Path) -> Result<()> {
    for (directory, expected) in [
        ("::/", &["efi/"][..]),
        ("::/EFI/", &["boot/"][..]),
        (
            "::/EFI/BOOT/",
            &["bootx64.efi", "initrd.1", "initrd.gz"][..],
        ),
    ] {
        let mut listing = Vec::new();
        stream_io::stdout(
            tool("mdir")
                .args(["-a", "-b", "-i"])
                .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
                .arg(directory),
            |reader| stream_io::pump(reader, &mut listing, 4096, |_| {}),
        )?;
        check_entries(directory, std::str::from_utf8(&listing)?, expected)?;
    }
    Ok(())
}

fn check_entries(directory: &str, listing: &str, expected: &[&str]) -> Result<()> {
    let prefix = directory.to_ascii_lowercase();
    let listing = listing.to_ascii_lowercase();
    let mut entries = Vec::new();
    for line in listing.lines() {
        entries.push(
            line.strip_prefix(prefix.as_str())
                .ok_or_else(|| anyhow::anyhow!("invalid ESP path"))?,
        );
    }
    entries.sort_unstable();
    ensure!(
        entries == expected,
        "unexpected ESP inventory at {directory}"
    );
    Ok(())
}

pub(super) fn read_parts(disk: &Path, mut observe: impl FnMut(&[u8])) -> Result<u64> {
    let mut sizes = [0; 2];
    for (size, path) in sizes.iter_mut().zip(SLOTS) {
        *size = stream_io::stdout(
            tool("mcopy")
                .arg("-i")
                .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
                .args([path, "-"]),
            |r| stream_io::pump(r, io::sink(), FAT_MAX, &mut observe),
        )?;
    }
    let total = sizes.iter().sum();
    ensure!(
        sizes == split(total, FAT_MAX)?,
        "noncanonical initrd slot lengths"
    );
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_rejects_extra_missing_duplicate_and_misdirected_entries() {
        let dir = "::/EFI/";
        check_entries(dir, "::/efi/BOOT/\n", &["boot/"]).unwrap();
        for bad in [
            "",
            "::/else/boot/\n",
            "::/efi/boot/\n::/efi/other\n",
            "::/efi/boot/\n::/efi/BOOT/\n",
        ] {
            assert!(check_entries(dir, bad, &["boot/"]).is_err());
        }
    }

    #[test]
    fn canonical_boundaries() {
        assert_eq!(split(1, FAT_MAX).unwrap(), [1, 0]);
        assert_eq!(split(FAT_MAX, FAT_MAX).unwrap(), [FAT_MAX, 0]);
        assert_eq!(split(FAT_MAX + 1, FAT_MAX).unwrap(), [1, FAT_MAX]);
        assert_eq!(split(2 * FAT_MAX, FAT_MAX).unwrap(), [FAT_MAX, FAT_MAX]);
        assert!(split(2 * FAT_MAX + 1, FAT_MAX).is_err());
        assert!(split(0, FAT_MAX).is_err());
    }
}
