//! Independent RTMR1/RTMR2 reconstruction for the selected direct-EFI profile.
//! No event log or quote is an input. Google firmware and platform provisioning
//! are in the TCB; RTMR0 reconstruction is not required by that policy.
//!
//! Reference algorithms: edk2 46548b1adac82211d8d11da12dd914f41e7aa775,
//! `TdTcg2Dxe` `OnReadyToBoot`/`OnExitBootServices` and `DxeTpm2MeasureBootLib` GPT
//! measurement; pinned Linux EFI stub `efi_measure_tagged_event`. Upstream edk2
//! is a compatibility reference, not proof of Google's production semantics.

use std::{fs::File, os::unix::fs::FileExt, path::Path};

use anyhow::{Context, Result, ensure};
use attestation::Rtmr;
use sha2::{Digest, Sha256, Sha384};

#[cfg(test)]
use super::{DISK_BYTES, ESP_SECTORS, INITRD_PATH};
use super::{EFI_PATH, ESP_START, SECTOR, esp, extract_payload};

const HEADER: usize = 92;
const ENTRY: usize = 128;
const ENTRIES: usize = 128;
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const ACTIONS: [&[u8]; 3] = [
    b"Calling EFI Application from Boot Option",
    b"Exit Boot Services Invocation",
    b"Exit Boot Services Returned with Success",
];

/// Returns independently reconstructed RTMR1/RTMR2 for the Google-in-TCB policy.
/// The caller must select the no-TCG2, single successful boot-attempt profile.
/// Nonempty load options are measured BEFORE the Linux stub's option quirks and
/// before initrd, even when the kernel uses `CONFIG_CMDLINE_OVERRIDE`.
pub fn reconstruct(disk: &Path, load_options: &[u8]) -> Result<[[u8; 48]; 2]> {
    let disk_file = File::open(disk)?;
    let geometry = esp::Geometry::for_disk(disk_file.metadata()?.len())?;
    let gpt = validated_gpt(&disk_file)?;
    let kernel = extract_payload(disk, EFI_PATH)?;
    let kernel_digest = crate::efi::measurement(&kernel)?;
    let mut hash = Sha384::new();
    let n = esp::read_parts(disk, |b| hash.update(b))?;
    ensure!(
        esp::Geometry::for_payload(kernel.len() as u64, n)? == geometry,
        "noncanonical boot disk capacity"
    );
    register_digests(&gpt, &kernel_digest, &hash.finalize().into(), load_options)
}

/// Derive the exact no-TCG2 EFI events from the verified boot output. There
/// is one logical initrd event even if deployment needs two FAT32 files.
pub(super) fn from_native(
    native: &crate::artifact::Artifact,
    options: &[u8],
) -> Result<[[u8; 48]; 2]> {
    native.expect("assembly")?;
    let kernel = native.recorded("bzImage")?;
    let initrd = native.recorded("initrd.gz")?;
    let geometry = esp::Geometry::for_payload(kernel.bytes, initrd.bytes)?;
    let event = canonical_gpt(geometry, &kernel.sha256, &initrd.sha256)?;
    let pe = crate::efi::measurement(&native.read("bzImage")?)?;
    register_digests(
        &event,
        &pe,
        initrd
            .initrd_sha384
            .as_ref()
            .context("missing initrd digest")?,
        options,
    )
}

pub(super) fn validated_gpt(disk_file: &File) -> Result<Vec<u8>> {
    let geometry = esp::Geometry::for_disk(disk_file.metadata()?.len())?;
    let mut header = [0; 512];
    let mut entries = [0; ENTRY * ENTRIES];
    disk_file.read_exact_at(&mut header, SECTOR)?;
    disk_file.read_exact_at(&mut entries, 2 * SECTOR)?;
    let gpt = gpt_event_for(&header, &entries, geometry)?;
    check_backup(disk_file, &header, &entries)?;
    Ok(gpt)
}

#[cfg(test)]
fn registers(
    gpt: &[u8],
    kernel_digest: &[u8; 48],
    initrd: &[u8],
    load_options: &[u8],
) -> Result<[[u8; 48]; 2]> {
    ensure!(!initrd.is_empty(), "missing measured initrd");
    ensure!(
        initrd.len() as u64 <= ESP_SECTORS * SECTOR,
        "initrd exceeds ESP bound"
    );
    register_digests(
        gpt,
        kernel_digest,
        &Sha384::digest(initrd).into(),
        load_options,
    )
}

pub(super) fn register_digests(
    gpt: &[u8],
    kernel_digest: &[u8; 48],
    initrd_digest: &[u8; 48],
    load_options: &[u8],
) -> Result<[[u8; 48]; 2]> {
    // A work limit for this profile, not a claim about all firmware load options.
    ensure!(
        load_options.len() <= 64 * 1024,
        "EFI load options exceed measurement limit"
    );
    ensure!(
        load_options.len().is_multiple_of(2),
        "unaligned UTF-16 EFI load options"
    );

    let mut rtmr1 = Rtmr::new();
    for digest in [
        Sha384::digest(ACTIONS[0]).into(),
        Sha384::digest([0; 4]).into(),
        Sha384::digest(gpt).into(),
        *kernel_digest,
        Sha384::digest(ACTIONS[1]).into(),
        Sha384::digest(ACTIONS[2]).into(),
    ] {
        rtmr1.extend(&digest);
    }
    let mut rtmr2 = Rtmr::new();
    if !load_options.is_empty() {
        rtmr2.extend(&Sha384::digest(load_options).into());
    }
    rtmr2.extend(initrd_digest);
    Ok([rtmr1.finish(), rtmr2.finish()])
}

/// `EFI_GPT_DATA` = original 92-byte header, UINT64 count, populated entries in
/// slot order. Neither the entire disk nor the padded partition array is hashed.
/// Accept only the layout of the GCP derivation, not arbitrary GPTs.
fn gpt_event_for(header: &[u8], entries: &[u8], geometry: esp::Geometry) -> Result<Vec<u8>> {
    ensure!(
        header.len() == 512 && entries.len() == ENTRY * ENTRIES,
        "truncated GPT measurement input"
    );
    ensure!(
        &header[..8] == b"EFI PART" && u32_at(header, 8) == 0x0001_0000,
        "unsupported GPT signature/revision"
    );
    ensure!(
        usize::try_from(u32_at(header, 12))? == HEADER
            && header[20..24] == [0; 4]
            && header[HEADER..].iter().all(|byte| *byte == 0),
        "unsupported GPT header layout"
    );
    ensure!(
        u64_at(header, 24) == 1
            && u64_at(header, 32) == geometry.bytes / SECTOR - 1
            && u64_at(header, 40) == ESP_START
            && u64_at(header, 48) == geometry.bytes / SECTOR - 34,
        "unsupported GPT disk geometry"
    );
    ensure!(
        header[56..72] != [0; 16]
            && u64_at(header, 72) == 2
            && usize::try_from(u32_at(header, 80))? == ENTRIES
            && usize::try_from(u32_at(header, 84))? == ENTRY,
        "unsupported GPT partition table"
    );
    check_header_crc(header)?;
    ensure!(
        u32_at(header, 88) == crc32(entries),
        "GPT entry-array CRC mismatch"
    );

    let partition = &entries[..ENTRY];
    ensure!(
        partition[..16] == ESP_TYPE
            && partition[16..32] != [0; 16]
            && u64_at(partition, 32) == ESP_START
            && u64_at(partition, 40) == ESP_START + geometry.sectors - 1
            && u64_at(partition, 48) == 0,
        "unsupported GPT ESP layout"
    );
    ensure!(
        &partition[56..62] == b"E\0F\0I\0"
            && partition[62..].iter().all(|byte| *byte == 0)
            && entries[ENTRY..].iter().all(|byte| *byte == 0),
        "unsupported GPT partition name or additional entries"
    );

    let mut event = Vec::with_capacity(HEADER + 8 + ENTRY);
    event.extend_from_slice(&header[..HEADER]);
    event.extend_from_slice(&1u64.to_le_bytes());
    event.extend_from_slice(partition);
    Ok(event)
}

/// Reproduce the single-ESP sfdisk layout in memory. The header CRC covers
/// 92 bytes; the array CRC covers all 128 entries, including the empty ones.
pub(super) fn canonical_gpt(
    geometry: esp::Geometry,
    kernel: &str,
    initrd: &str,
) -> Result<Vec<u8>> {
    let guid = |label: &str| {
        let mut hash = Sha256::digest(format!("{label}:{kernel}:{initrd}"));
        hash[6] = 0x80 | (hash[6] & 0x0f);
        hash[8] = 0x80 | (hash[8] & 0x0f);
        hash[0..4].reverse();
        hash[4..6].reverse();
        hash[6..8].reverse();
        hash
    };
    let mut entries = [0; ENTRY * ENTRIES];
    entries[..16].copy_from_slice(&ESP_TYPE);
    entries[16..32].copy_from_slice(&guid("esp")[..16]);
    entries[32..40].copy_from_slice(&ESP_START.to_le_bytes());
    entries[40..48].copy_from_slice(&(ESP_START + geometry.sectors - 1).to_le_bytes());
    entries[56..62].copy_from_slice(b"E\0F\0I\0");

    let mut header = [0; 512];
    header[..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
    header[12..16].copy_from_slice(&u32::try_from(HEADER)?.to_le_bytes());
    header[24..32].copy_from_slice(&1_u64.to_le_bytes());
    header[32..40].copy_from_slice(&(geometry.bytes / SECTOR - 1).to_le_bytes());
    header[40..48].copy_from_slice(&ESP_START.to_le_bytes());
    header[48..56].copy_from_slice(&(geometry.bytes / SECTOR - 34).to_le_bytes());
    header[56..72].copy_from_slice(&guid("disk")[..16]);
    header[72..80].copy_from_slice(&2_u64.to_le_bytes());
    header[80..84].copy_from_slice(&u32::try_from(ENTRIES)?.to_le_bytes());
    header[84..88].copy_from_slice(&u32::try_from(ENTRY)?.to_le_bytes());
    header[88..92].copy_from_slice(&crc32(&entries).to_le_bytes());
    let checksum = crc32(&header[..HEADER]);
    header[16..20].copy_from_slice(&checksum.to_le_bytes());
    gpt_event_for(&header, &entries, geometry)
}

fn check_backup(disk: &File, primary: &[u8], entries: &[u8]) -> Result<()> {
    let last = esp::Geometry::for_disk(disk.metadata()?.len())?.bytes / SECTOR - 1;
    let mut header = [0; 512];
    let mut backup_entries = [0; ENTRY * ENTRIES];
    disk.read_exact_at(&mut header, last * SECTOR)?;
    disk.read_exact_at(&mut backup_entries, (last - 32) * SECTOR)?;
    check_header_crc(&header)?;
    let mut expected = primary.to_vec();
    expected[16..20].copy_from_slice(&header[16..20]);
    expected[24..32].copy_from_slice(&last.to_le_bytes());
    expected[32..40].copy_from_slice(&1u64.to_le_bytes());
    expected[72..80].copy_from_slice(&(last - 32).to_le_bytes());
    ensure!(
        header.as_slice() == expected && backup_entries == entries,
        "GPT backup differs from primary"
    );
    Ok(())
}

fn check_header_crc(header: &[u8]) -> Result<()> {
    let mut bytes = header[..HEADER].to_vec();
    bytes[16..20].fill(0);
    ensure!(
        u32_at(header, 16) == crc32(&bytes),
        "GPT header CRC mismatch"
    );
    Ok(())
}

// Accessors are used only after exact buffer-size checks above.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("checked GPT range"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("checked GPT range"))
}

fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1))
        })
    })
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp_boot.rs"]
mod tests;
