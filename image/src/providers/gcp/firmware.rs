//! GCP metadata-directed OVMF/TDVF launch adapter, not a firmware authenticator.
//! Parses provider inputs and feeds the shared attestation MRTD calculator.
//!
//! Measurement stream: Intel TDX module specification, MRTD build-time measurement.
//! GCP compatibility reference: google/gce-tcb-verifier at
//! 90c4907799c2eb19ce2a1052ada634750f16a8f2, `tdx/{measurement,mrtd_from_ovmf}.go`
//! and `ovmf/{fw_guid_table_ops,tdx_data}.go`. This independently implemented parser
//! deliberately supports only the metadata-directed launch, not Google's legacy
//! measure-all-regions/TDHOB compatibility mode. No launch mode is inferred from
//! an observed quote or selected by trying until a digest matches.

use std::{collections::BTreeSet, ops::Range};

use anyhow::{Context, Result, bail, ensure};
use attestation::Mrtd;

/// Fetch the independently pinned firmware, not a Quote-selected endorsement.
pub fn acquire(cache: &std::path::Path) -> Result<std::path::PathBuf> {
    use super::auxiliary::expected::FIRMWARE_SHA384;
    use sha2::{Digest as _, Sha384};
    use std::{
        fs::{self, File},
        io::Read as _,
    };
    let directory = cache.join("firmware");
    crate::cache::private_directory(&directory)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join("download.lock"))?;
    lock.lock()?;
    let destination = directory.join(format!("{FIRMWARE_SHA384}.fd"));
    if !destination.try_exists()? {
        let pending = tempfile::NamedTempFile::new_in(&directory)?;
        let url = format!(
            "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/{FIRMWARE_SHA384}.fd"
        );
        crate::environment::run(
            crate::environment::tool("curl")
                .args([
                    "--disable",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--proto",
                    "=https",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "60",
                    "--max-filesize",
                    "16777216",
                    "--output",
                ])
                .arg(pending.path())
                .arg(url),
        )?;
        let mut bytes = Vec::new();
        File::open(pending.path())?
            .take((MAX_FIRMWARE + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_FIRMWARE
                && format!("{:x}", Sha384::digest(&bytes)) == FIRMWARE_SHA384,
            "GCP firmware SHA-384 mismatch"
        );
        pending.as_file().sync_all()?;
        pending.persist_noclobber(&destination)?;
        File::open(&directory)?.sync_all()?;
    }
    ensure!(
        fs::symlink_metadata(&destination)?.is_file(),
        "firmware must be a regular file"
    );
    Ok(destination)
}

const PAGE: u64 = 4096;
const CHUNK: usize = 256;
const ENTRY: usize = 18;
const TRAILER: usize = 32;
const HEADER: usize = 16;
const SECTION: usize = 32;
// Work limits, not claims about every possible TDX platform configuration.
const MAX_FIRMWARE: usize = 16 * 1024 * 1024;
const MAX_SECTIONS: usize = 128;
const MAX_MEMORY: u64 = 64 * 1024 * 1024;
const FOOTER_GUID: [u8; 16] = [
    0xde, 0x82, 0xb5, 0x96, 0xb2, 0x1f, 0xf7, 0x45, 0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d,
];
const OFFSET_GUID: [u8; 16] = [
    0x35, 0x65, 0x7a, 0xe4, 0x4a, 0x98, 0x98, 0x47, 0x86, 0x5e, 0x46, 0x85, 0xa7, 0xbf, 0x8e, 0xc2,
];
const METADATA_GUID: [u8; 16] = [
    0xf3, 0xf9, 0xea, 0xe9, 0x8e, 0x16, 0xd5, 0x44, 0xa8, 0xeb, 0x7f, 0x4d, 0x87, 0x38, 0xf6, 0xae,
];

struct Region {
    kind: u32,
    memory: Range<u64>,
    data: Range<usize>,
    extend: bool,
}

/// Select the original configuration volume from validated firmware metadata.
/// This is an independent firmware-file preimage, not live variable/HOB reconstruction.
///
/// # Errors
/// Rejects invalid metadata, oversized firmware and missing/ambiguous CFV sections.
pub fn configuration_volume(firmware: &[u8]) -> Result<&[u8]> {
    ensure!(
        firmware.len() <= MAX_FIRMWARE,
        "TDVF firmware exceeds size limit"
    );
    let regions = regions(firmware)?;
    let mut volumes = regions.iter().filter(|region| region.kind == 1);
    let volume = volumes
        .next()
        .context("missing TDVF configuration volume")?;
    ensure!(
        volumes.next().is_none(),
        "ambiguous TDVF configuration volumes"
    );
    Ok(&firmware[volume.data.clone()])
}

/// Reconstructs MRTD from OVMF's TDVF metadata and firmware bytes.
///
/// Adds every declared 4 KiB page in descriptor order; only EXTENDMR firmware
/// volumes contribute 256-byte content extensions. Unmeasured regions are still
/// PAGE.ADDed, never silently skipped. Addresses and operation records use the
/// TDX little-endian ABI. This is not SHA-384 of the firmware file.
///
/// The caller must independently approve/authenticate the complete firmware and
/// select this launch profile. In particular, mutable/unextended CFV bytes are
/// not authenticated by MRTD: pinning the input file does not prove that live
/// unmeasured guest contents equal that file. No download, quote lookup, signature verification,
/// RTMR reconstruction or source-reproducibility claim is made here.
///
/// # Errors
/// Rejects malformed/ambiguous metadata, unsupported versions/types/attributes,
/// dynamic regions requiring content measurement, overlapping or overflowing
/// ranges, incomplete firmware-volume coverage, and inputs exceeding work limits.
pub fn mrtd(firmware: &[u8]) -> Result<[u8; 48]> {
    ensure!(
        firmware.len() <= MAX_FIRMWARE,
        "TDVF firmware exceeds size limit"
    );
    let regions = regions(firmware)?;
    let mut measurement = Mrtd::new();
    regions.into_iter().try_for_each(|region| {
        (region.memory.start..region.memory.end)
            .step_by(4096)
            .try_for_each(|gpa| -> Result<()> {
                measurement
                    .add_page(gpa)
                    .map_err(anyhow::Error::from_boxed)?;
                if !region.extend {
                    return Ok(());
                }
                let offset = usize::try_from(gpa - region.memory.start)? + region.data.start;
                firmware[offset..offset + 4096]
                    .as_chunks::<CHUNK>()
                    .0
                    .iter()
                    .enumerate()
                    .try_for_each(|(chunk, data)| {
                        measurement
                            .extend(gpa + u64::try_from(chunk * CHUNK)?, data)
                            .map_err(anyhow::Error::from_boxed)
                    })
            })
    })?;
    Ok(measurement.finish())
}

fn number<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset.checked_add(N).context("TDVF field overflow")?;
    Ok(bytes
        .get(offset..end)
        .context("truncated TDVF field")?
        .try_into()?)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(number(bytes, offset)?))
}

fn descriptor(firmware: &[u8]) -> Result<&[u8]> {
    let footer = firmware
        .len()
        .checked_sub(TRAILER + ENTRY)
        .context("truncated OVMF footer")?;
    ensure!(
        number::<16>(firmware, footer + 2)? == FOOTER_GUID,
        "invalid OVMF footer GUID"
    );
    let size = usize::from(u16::from_le_bytes(number(firmware, footer)?));
    ensure!(size >= ENTRY, "invalid OVMF table size");
    let table_start = (footer + ENTRY)
        .checked_sub(size)
        .context("OVMF table exceeds firmware")?;
    let mut end = footer;
    let mut guids = BTreeSet::new();
    let mut metadata = None;
    while end > table_start {
        ensure!(end - table_start >= ENTRY, "truncated OVMF GUID entry");
        let tail = end - ENTRY;
        let length = usize::from(u16::from_le_bytes(number(firmware, tail)?));
        ensure!(
            length >= ENTRY && length <= end - table_start,
            "invalid OVMF GUID entry size"
        );
        let guid = number::<16>(firmware, tail + 2)?;
        ensure!(guids.insert(guid), "duplicate OVMF GUID entry");
        let start = end - length;
        if guid == OFFSET_GUID {
            ensure!(length == ENTRY + 4, "invalid TDVF metadata pointer size");
            let offset = usize::try_from(u32_at(firmware, start)?)?;
            ensure!(offset >= HEADER, "invalid TDVF metadata offset");
            let location = firmware
                .len()
                .checked_sub(offset)
                .context("TDVF metadata offset outside firmware")?;
            let guid_start = location
                .checked_sub(16)
                .context("missing TDVF metadata GUID")?;
            ensure!(
                number::<16>(firmware, guid_start)? == METADATA_GUID,
                "invalid TDVF metadata GUID"
            );
            metadata = Some(location);
        }
        end = start;
    }
    let start = metadata.context("missing TDVF metadata pointer")?;
    let bytes = &firmware[start..];
    ensure!(number::<4>(bytes, 0)? == *b"TDVF", "invalid TDVF signature");
    ensure!(u32_at(bytes, 8)? == 1, "unsupported TDVF metadata version");
    let count = usize::try_from(u32_at(bytes, 12)?)?;
    ensure!(
        (1..=MAX_SECTIONS).contains(&count),
        "invalid TDVF section count"
    );
    let length = HEADER + SECTION * count;
    ensure!(
        usize::try_from(u32_at(bytes, 4)?)? == length,
        "invalid TDVF metadata length"
    );
    ensure!(
        start + length <= table_start,
        "TDVF metadata overlaps OVMF GUID table"
    );
    bytes.get(HEADER..length).context("truncated TDVF sections")
}

fn regions(firmware: &[u8]) -> Result<Vec<Region>> {
    let metadata = descriptor(firmware)?;
    let count = metadata.len() / SECTION;
    let mut regions: Vec<Region> = Vec::with_capacity(count);
    let mut volumes = Vec::new();
    let mut memory = 0u64;
    let mut boot = false;
    let mut hob = false;
    for section in metadata.as_chunks::<SECTION>().0 {
        let offset = usize::try_from(u32_at(section, 0)?)?;
        let size = usize::try_from(u32_at(section, 4)?)?;
        let base = u64::from_le_bytes(number(section, 8)?);
        let length = u64::from_le_bytes(number(section, 16)?);
        let kind = u32_at(section, 24)?;
        let attributes = u32_at(section, 28)?;
        ensure!(attributes & !1 == 0, "unsupported TDVF section attributes");
        ensure!(
            length != 0 && length.is_multiple_of(PAGE) && base.is_multiple_of(PAGE),
            "unaligned or empty TDVF region"
        );
        let end = base.checked_add(length).context("TDVF GPA overflow")?;
        ensure!(end <= 1u64 << 52, "TDVF GPA exceeds architectural limit");
        memory = memory
            .checked_add(length)
            .context("TDVF memory size overflow")?;
        ensure!(memory <= MAX_MEMORY, "TDVF added memory exceeds work limit");
        ensure!(
            regions
                .iter()
                .all(|r| base >= r.memory.end || end <= r.memory.start),
            "overlapping TDVF GPA ranges"
        );
        let data_end = offset
            .checked_add(size)
            .context("TDVF data range overflow")?;
        let data = offset..data_end;
        match kind {
            0 | 1 => {
                ensure!(
                    size != 0 && u64::try_from(size)? == length && data_end <= firmware.len(),
                    "invalid TDVF firmware-volume range"
                );
                if kind == 0 {
                    ensure!(attributes == 1, "boot firmware volume is not measured");
                    boot = true;
                }
                volumes.push(data.clone());
            }
            2 | 3 => {
                ensure!(
                    offset == 0 && size == 0 && attributes == 0,
                    "unsupported measured or file-backed dynamic TDVF region"
                );
                if kind == 2 {
                    ensure!(!hob, "duplicate TDHOB region");
                    ensure!(
                        length >= u64::try_from(56 + 48 * count + 8)?,
                        "TDHOB region too small"
                    );
                    hob = true;
                }
            }
            _ => bail!("unsupported TDVF section type: {kind}"),
        }
        regions.push(Region {
            kind,
            memory: base..end,
            data,
            extend: attributes == 1,
        });
    }
    ensure!(boot && hob, "missing BFV or TDHOB region");
    volumes.sort_by_key(|range| range.start);
    let mut covered = 0;
    for volume in volumes {
        ensure!(
            volume.start == covered,
            "overlapping or incomplete TDVF firmware volumes"
        );
        covered = volume.end;
    }
    ensure!(
        covered == firmware.len(),
        "incomplete TDVF firmware coverage"
    );
    Ok(regions)
}

#[cfg(test)]
#[path = "../../../../tests/image/mrtd.rs"]
mod tests;
