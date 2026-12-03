//! Original `fw_cfg` buffers and a restricted Google loader/AML policy.
//!
//! This is input inspection, not quote authentication or firmware approval.
//! Never substitute relocated Linux ACPI tables for the measured originals.
//! The vendor command grammar below is specific to the inspected firmware;
//! firmware upgrades require a new handler review, not a captured-hash allowlist.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha384};

use super::aml;

const RSDP: &str = "etc/vanadium/acpi/rsdp";
const TABLES: &str = "etc/vanadium/acpi/tables";
const MAX_BLOB: usize = 1024 * 1024;
// SHA-384 of the firmware whose vendor handlers were inspected. This selects
// semantics only: the caller must separately authenticate/approve the firmware.
pub const VENDOR_FIRMWARE: [u8; 48] = [
    0x62, 0x4a, 0xc4, 0x19, 0xf0, 0x63, 0xf0, 0xd1, 0x7a, 0x26, 0x1e, 0x6b, 0xa5, 0x12, 0x17, 0x4c,
    0xd1, 0x74, 0x19, 0x4f, 0xfd, 0x06, 0xe7, 0x25, 0x31, 0xdc, 0xe3, 0x51, 0x4e, 0xc7, 0xe1, 0x48,
    0xaa, 0x87, 0x63, 0x31, 0xb9, 0x5d, 0xfa, 0x20, 0xcd, 0x43, 0x41, 0x00, 0x4b, 0x28, 0x0f, 0xb1,
];

/// Untrusted original inputs, not independently approved expectations.
/// File names are `fw_cfg` keys, never paths to open on the verifier host.
pub struct Acpi {
    pub loader: Vec<u8>,
    pub blobs: BTreeMap<String, Vec<u8>>,
}

/// A restricted syntax/patch inspection result, NOT an attestation verdict.
#[derive(Debug)]
pub struct AcpiInspection {
    /// Original loader, then original blobs in allocation order.
    pub digests: [[u8; 48]; 3],
    pub aml_tables: usize,
    pub methods: usize,
    pub regions: usize,
}

impl Acpi {
    /// Check the complete supported table graph and every loader write before
    /// inspecting AML. The buffers are not relocated or executed.
    ///
    /// No SystemMemory/DataTable address spaces or dynamic AML table loading
    /// are accepted. `SystemIO`/`PCI_Config` effects and interpreter/driver safety
    /// are NOT approved by this inspection. The caller must bind all three
    /// digests, in order, to an authenticated complete boot event stream.
    ///
    /// # Errors
    /// Rejects unsupported tables, AML, firmware handlers, malformed buffers,
    /// incomplete relocation graphs and patches that can change AML structure.
    pub fn inspect(&self, firmware_sha384: &[u8; 48]) -> Result<AcpiInspection> {
        ensure!(
            !self.loader.is_empty()
                && self.loader.len() <= 512 * 1024
                && self.loader.len().is_multiple_of(128),
            "invalid ACPI loader length"
        );
        ensure!(self.blobs.len() == 2, "unsupported ACPI blob set");
        let rsdp = self.blobs.get(RSDP).context("missing original ACPI RSDP")?;
        let blob = self
            .blobs
            .get(TABLES)
            .context("missing original ACPI tables")?;
        ensure!(
            !blob.is_empty() && blob.len() <= MAX_BLOB,
            "invalid ACPI blob size"
        );
        ensure!(
            rsdp.len() == 36
                && &rsdp[..8] == b"RSD PTR "
                && rsdp[15] == 0
                && rsdp[20..].iter().all(|b| *b == 0),
            "unsupported original ACPI RSDP profile"
        );
        let commands = self.commands()?;
        let tables = table_layout(blob, &commands)?;
        let aml_tables = tables
            .iter()
            .filter(|table| matches!(&table.signature, b"DSDT" | b"SSDT"))
            .collect::<Vec<_>>();
        let bodies = aml_tables
            .iter()
            .map(|table| &blob[table.start + 36..table.end()])
            .collect::<Vec<_>>();
        let inspected = aml::inspect(&bodies)?;
        let spans = aml_tables
            .iter()
            .zip(&inspected.data)
            .flat_map(|(table, spans)| {
                spans
                    .iter()
                    .map(move |span| span.start + table.start + 36..span.end + table.start + 36)
            })
            .collect::<Vec<_>>();
        self.check_patches(firmware_sha384, &commands, &tables, &spans)?;
        Ok(AcpiInspection {
            digests: [
                Sha384::digest(&self.loader).into(),
                Sha384::digest(rsdp).into(),
                Sha384::digest(blob).into(),
            ],
            aml_tables: bodies.len(),
            methods: inspected.methods,
            regions: inspected.regions,
        })
    }

    fn check_patches(
        &self,
        firmware: &[u8; 48],
        commands: &[&[u8; 128]],
        tables: &[Table],
        spans: &[Range<usize>],
    ) -> Result<()> {
        let mut writes: BTreeMap<&str, Vec<Range<usize>>> = BTreeMap::new();
        let mut pointers = BTreeSet::new();
        let mut checksums = BTreeSet::new();
        let mut stages = BTreeMap::new();
        let mut finalized = BTreeSet::new();
        for &command in &commands[2..] {
            let name = file(command)?;
            let kind = word(command, 0);
            let current = self.blobs.get(name).context("unknown ACPI patch file")?;
            match kind {
                2 => {
                    let target = text(&command[60..116])?;
                    ensure!(target == TABLES, "unsupported ACPI pointer target");
                    let offset = word(command, 116);
                    let size = usize::from(command[120]);
                    ensure!(
                        matches!(size, 4 | 8) && command[121..].iter().all(|b| *b == 0),
                        "unsupported ACPI pointer encoding"
                    );
                    let value = integer(current, offset, size)?;
                    pointer(tables, name, offset, size, value)?;
                    ensure!(
                        pointers.insert((name, offset, size)),
                        "duplicate ACPI pointer patch"
                    );
                    patch(
                        &mut writes,
                        &finalized,
                        tables,
                        name,
                        offset,
                        size,
                        current.len(),
                    )?;
                }
                3 => {
                    ensure!(
                        command[72..].iter().all(|b| *b == 0),
                        "invalid ACPI checksum padding"
                    );
                    let result = word(command, 60);
                    let start = word(command, 64);
                    let length = word(command, 68);
                    if name == RSDP {
                        ensure!(
                            result == 8 && start == 0 && length == 36,
                            "unsupported RSDP checksum"
                        );
                    } else {
                        ensure!(
                            tables.iter().any(|t| t.start == start
                                && t.length == length
                                && result == start + 9),
                            "checksum does not cover an entire ACPI table"
                        );
                    }
                    ensure!(checksums.insert((name, start)), "duplicate ACPI checksum");
                    patch(
                        &mut writes,
                        &finalized,
                        tables,
                        name,
                        result,
                        1,
                        current.len(),
                    )?;
                    finalized.insert((name, start));
                }
                0x8000_0003 | 0x8000_0004 => {
                    for (offset, size) in vendor_patches(command, firmware, spans, &mut stages)? {
                        patch(
                            &mut writes,
                            &finalized,
                            tables,
                            name,
                            offset,
                            size,
                            current.len(),
                        )?;
                    }
                }
                _ => bail!("unsupported ACPI loader command"),
            }
        }
        ensure!(
            stages.values().all(|stage| *stage == 2),
            "incomplete ACPI PCI patch stages"
        );
        ensure!(
            checksums.len() == tables.len() + 1,
            "missing ACPI table checksum"
        );
        graph(&self.blobs[TABLES], &self.blobs[RSDP], tables, &pointers)
    }

    fn commands(&self) -> Result<Vec<&[u8; 128]>> {
        let mut commands = Vec::new();
        let mut padding = false;
        for command in self.loader.as_chunks::<128>().0 {
            if word(command, 0) == 0 {
                ensure!(
                    command.iter().all(|b| *b == 0),
                    "invalid ACPI loader padding"
                );
                padding = true;
                continue;
            }
            ensure!(!padding, "ACPI command after trailing padding");
            commands.push(command);
        }
        ensure!(commands.len() >= 3, "missing ACPI allocations/patches");
        for (index, expected) in [RSDP, TABLES].iter().enumerate() {
            let command = commands[index];
            ensure!(
                word(command, 0) == 1 && file(command)? == *expected,
                "unsupported ACPI allocation order"
            );
            let alignment = word(command, 60);
            ensure!(
                alignment.is_power_of_two() && alignment <= 4096 && matches!(command[64], 1 | 2),
                "invalid ACPI allocation"
            );
            ensure!(
                command[65..].iter().all(|b| *b == 0),
                "invalid ACPI allocation padding"
            );
        }
        for &command in &commands[2..] {
            ensure!(
                matches!(word(command, 0), 2 | 3 | 0x8000_0003 | 0x8000_0004),
                "unsupported ACPI loader command (including fw_cfg writes)"
            );
            ensure!(
                matches!(file(command)?, RSDP | TABLES),
                "unknown ACPI patch file"
            );
        }
        Ok(commands)
    }
}

// Handler offsets/widths come from the authenticated firmware disassembly:
// Stage1 0x6e7e / stores at 0x6fe8..0x70b8 and 0x7520..0x7563;
// Stage2 0x72f3 / stores at 0x737b..0x73c3. Both run after measurement.
fn vendor_patches(
    command: &[u8; 128],
    firmware: &[u8; 48],
    spans: &[Range<usize>],
    stages: &mut BTreeMap<u8, u8>,
) -> Result<Vec<(usize, usize)>> {
    ensure!(
        firmware == &VENDOR_FIRMWARE,
        "unqualified firmware ACPI vendor-command profile"
    );
    ensure!(
        file(command)? == TABLES,
        "ACPI PCI patch targets wrong blob"
    );
    let first = word(command, 0) == 0x8000_0003;
    let (widths, bus, padding): (&[usize], u8, usize) = if first {
        (
            &[4, 4, 1, 8, 8, 8, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4],
            command[124],
            125,
        )
    } else {
        (&[4; 14], command[116], 117)
    };
    ensure!(
        command[padding..].iter().all(|b| *b == 0),
        "invalid ACPI PCI patch padding"
    );
    let state = stages.entry(bus).or_insert(0);
    ensure!(
        *state == u8::from(!first),
        "duplicate/out-of-order ACPI PCI stage"
    );
    *state += 1;
    widths
        .iter()
        .enumerate()
        .map(|(index, &size)| {
            let offset = word(command, 60 + 4 * index);
            let end = offset.checked_add(size).context("ACPI patch overflow")?;
            ensure!(
                spans
                    .iter()
                    .any(|span| span.start <= offset && end <= span.end),
                "ACPI PCI patch may change AML instructions/structure"
            );
            Ok((offset, size))
        })
        .collect()
}

struct Table {
    signature: [u8; 4],
    start: usize,
    length: usize,
}

impl Table {
    fn end(&self) -> usize {
        self.start + self.length
    }
}

fn table_layout(blob: &[u8], commands: &[&[u8; 128]]) -> Result<Vec<Table>> {
    ensure!(
        blob.len() >= 64 && &blob[..4] == b"FACS" && word(blob, 4) == 64,
        "unsupported ACPI FACS"
    );
    // No waking vector, global-lock state, or firmware-dependent extension.
    ensure!(
        blob[8..64].iter().all(|b| *b == 0),
        "unsupported original FACS contents"
    );
    let mut tables = Vec::new();
    for &command in commands {
        if word(command, 0) != 3 || file(command)? != TABLES {
            continue;
        }
        let start = word(command, 64);
        let length = word(command, 68);
        let end = start
            .checked_add(length)
            .context("ACPI table size overflow")?;
        ensure!(
            start >= 64 && length >= 36 && end <= blob.len(),
            "ACPI table outside original blob"
        );
        ensure!(
            word(blob, start + 4) == length,
            "ACPI header/checksum length mismatch"
        );
        let signature: [u8; 4] = blob[start..start + 4]
            .try_into()
            .expect("checked ACPI header");
        ensure!(
            matches!(
                &signature,
                b"DSDT" | b"SSDT" | b"FACP" | b"APIC" | b"WAET" | b"SRAT" | b"RSDT"
            ),
            "unsupported ACPI table signature"
        );
        tables.push(Table {
            signature,
            start,
            length,
        });
        ensure!(tables.len() <= 64, "ACPI table count exceeds limit");
    }
    tables.sort_by_key(|table| table.start);
    let mut end = 64;
    for table in &tables {
        ensure!(table.start >= end, "overlapping ACPI table spans");
        ensure!(
            blob[end..table.start].iter().all(|b| *b == 0),
            "unclassified bytes between ACPI tables"
        );
        end = table.end();
    }
    ensure!(
        blob[end..].iter().all(|b| *b == 0),
        "unclassified trailing ACPI data"
    );
    for required in [b"DSDT", b"FACP", b"RSDT"] {
        ensure!(
            tables.iter().filter(|t| &t.signature == required).count() == 1,
            "missing/duplicate ACPI root table"
        );
    }
    Ok(tables)
}

fn pointer(tables: &[Table], file: &str, offset: usize, size: usize, value: usize) -> Result<()> {
    let find = |signature: &[u8; 4]| {
        tables
            .iter()
            .find(|t| &t.signature == signature)
            .expect("validated ACPI graph table")
    };
    if file == RSDP {
        ensure!(
            offset == 16 && size == 4 && value == find(b"RSDT").start,
            "invalid RSDP relocation"
        );
        return Ok(());
    }
    let fadt = find(b"FACP");
    let root = find(b"RSDT");
    let allowed = (size == 4 && offset == fadt.start + 36
        || size == 8 && offset == fadt.start + 132)
        && value == 0
        || (size == 4 && offset == fadt.start + 40 || size == 8 && offset == fadt.start + 140)
            && value == find(b"DSDT").start
        || size == 4
            && offset >= root.start + 36
            && offset + 4 <= root.end()
            && (offset - root.start - 36).is_multiple_of(4)
            && tables
                .iter()
                .any(|t| t.start == value && !matches!(&t.signature, b"DSDT" | b"RSDT"));
    ensure!(
        allowed,
        "ACPI pointer may change AML or an unsupported field"
    );
    Ok(())
}

fn graph(
    blob: &[u8],
    rsdp: &[u8],
    tables: &[Table],
    pointers: &BTreeSet<(&str, usize, usize)>,
) -> Result<()> {
    let fadt = tables
        .iter()
        .find(|t| &t.signature == b"FACP")
        .expect("validated FADT");
    let root = tables
        .iter()
        .find(|t| &t.signature == b"RSDT")
        .expect("validated RSDT");
    let dsdt = tables
        .iter()
        .find(|t| &t.signature == b"DSDT")
        .expect("validated DSDT");
    ensure!(
        fadt.length == 276 && (root.length - 36).is_multiple_of(4),
        "unsupported FADT/RSDT layout"
    );
    let mut expected = BTreeSet::from([(RSDP, 16, 4)]);
    for (offset, size, target) in [
        (36, 4, 0),
        (40, 4, dsdt.start),
        (132, 8, 0),
        (140, 8, dsdt.start),
    ] {
        ensure!(
            integer(blob, fadt.start + offset, size)? == target,
            "invalid FADT original pointer"
        );
        expected.insert((TABLES, fadt.start + offset, size));
    }
    let mut linked = BTreeSet::new();
    for offset in (root.start + 36..root.end()).step_by(4) {
        let value = integer(blob, offset, 4)?;
        ensure!(linked.insert(value), "duplicate RSDT entry");
        expected.insert((TABLES, offset, 4));
    }
    let wanted = tables
        .iter()
        .filter(|t| !matches!(&t.signature, b"DSDT" | b"RSDT"))
        .map(|t| t.start)
        .collect::<BTreeSet<_>>();
    ensure!(
        linked == wanted && pointers == &expected && word(rsdp, 16) == root.start,
        "incomplete ACPI relocation graph"
    );
    Ok(())
}

fn patch<'a>(
    writes: &mut BTreeMap<&'a str, Vec<Range<usize>>>,
    finalized: &BTreeSet<(&str, usize)>,
    tables: &[Table],
    file: &'a str,
    offset: usize,
    size: usize,
    bound: usize,
) -> Result<()> {
    let end = offset.checked_add(size).context("ACPI patch overflow")?;
    ensure!(end <= bound, "ACPI patch outside original blob");
    if file == TABLES {
        let table = tables
            .iter()
            .find(|table| offset >= table.start && end <= table.end())
            .context("ACPI patch outside classified table")?;
        ensure!(
            !finalized.contains(&(file, table.start)),
            "ACPI patch after final checksum"
        );
    } else {
        ensure!(
            !finalized.contains(&(file, 0)),
            "RSDP patch after final checksum"
        );
    }
    let ranges = writes.entry(file).or_default();
    ensure!(
        ranges
            .iter()
            .all(|old| offset >= old.end || end <= old.start),
        "overlapping ACPI patches"
    );
    ranges.push(offset..end);
    Ok(())
}

fn text(bytes: &[u8]) -> Result<&str> {
    let end = bytes
        .iter()
        .position(|b| *b == 0)
        .context("unterminated fw_cfg name")?;
    ensure!(
        end > 0
            && bytes[end..].iter().all(|b| *b == 0)
            && bytes[..end].iter().all(|b| (0x21..=0x7e).contains(b)),
        "invalid fw_cfg name"
    );
    Ok(std::str::from_utf8(&bytes[..end])?)
}

fn file(command: &[u8; 128]) -> Result<&str> {
    text(&command[4..60])
}

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("bounded ACPI word")) as usize
}

fn integer(bytes: &[u8], at: usize, size: usize) -> Result<usize> {
    let end = at.checked_add(size).context("ACPI integer overflow")?;
    let source = bytes.get(at..end).context("ACPI integer outside blob")?;
    let mut value = [0; 8];
    ensure!(size <= value.len(), "ACPI integer width exceeds limit");
    value[..size].copy_from_slice(source);
    usize::try_from(u64::from_le_bytes(value)).context("ACPI pointer exceeds address range")
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp_acpi.rs"]
mod tests;
