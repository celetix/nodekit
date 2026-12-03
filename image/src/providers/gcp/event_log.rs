//! Bounded CC event-log replay and role validation for the reviewed GCP firmware.
//! A log is untrusted: replay is bound to an authenticated quote by binding.rs.
//! Event labels/indices are not separately signed. Never discover ACPI by a
//! label search: its three slots are fixed after the checked configuration prefix.
use anyhow::{Context, Result, ensure};
use attestation::Rtmr;
use sha2::{Digest, Sha384};

use super::auxiliary::{Event, parse_log};
#[cfg(test)]
use super::auxiliary::{MAX_EVENTS, MAX_LOG};
const GLOBAL: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
];
const SECURITY: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
];

pub struct Log<'a> {
    events: Vec<Event<'a>>,
    pub replay: [[u8; 48]; 4],
}

impl<'a> Log<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let framed = parse_log(bytes)?;
        let mut registers = std::array::from_fn::<_, 4, _>(|_| Rtmr::new());
        for event in &framed.events {
            if event.kind != 3 {
                registers[event.register - 1].extend(&event.digest);
            }
        }
        Ok(Self {
            events: framed.events,
            replay: registers.map(Rtmr::finish),
        })
    }

    pub fn check_profile(&self, cfv: [u8; 48], acpi: &[[u8; 48]; 3], options: &[u8]) -> Result<()> {
        let registers: [Vec<&Event<'_>>; 4] = std::array::from_fn(|index| {
            self.events
                .iter()
                .filter(|event| event.kind != 3 && event.register == index + 1)
                .collect()
        });
        configuration(&registers[0], cfv, acpi)?;
        boot(&registers[1])?;
        let payloads = &registers[2];
        ensure!(
            payloads.len() == 1 + usize::from(!options.is_empty()),
            "unexpected RTMR2 events"
        );
        if !options.is_empty() {
            tagged(payloads[0], 0x8f3b_22ed, b"LOADED_IMAGE::LoadOptions\0")?;
            hashed(payloads[0], options)?;
        }
        tagged(payloads[payloads.len() - 1], 0x8f3b_22ec, b"Linux initrd\0")?;
        // Explicit profile restriction, checked against the quote by replay;
        // this is not filling an unknown RTMR3 expectation with zero.
        ensure!(
            registers[3].is_empty(),
            "RTMR3 extensions are outside this boot profile"
        );
        Ok(())
    }
}

fn configuration(events: &[&Event<'_>], cfv: [u8; 48], acpi: &[[u8; 48]; 3]) -> Result<()> {
    ensure!(
        events.len() >= 11,
        "incomplete RTMR0 configuration sequence"
    );
    ensure!(
        events[0].kind == 0x8000_000b && events[0].data.starts_with(b"\x09TdxTable\0"),
        "unexpected first RTMR0 role"
    );
    ensure!(
        events[1].kind == 0x8000_000a && events[1].digest == cfv,
        "RTMR0 firmware configuration mismatch"
    );
    for (index, (name, guid)) in [
        ("SecureBoot", &GLOBAL),
        ("PK", &GLOBAL),
        ("KEK", &GLOBAL),
        ("db", &SECURITY),
        ("dbx", &SECURITY),
    ]
    .iter()
    .enumerate()
    {
        let event = events[index + 2];
        ensure!(
            event.kind == 0x8000_0001,
            "unexpected security-variable event"
        );
        let value = variable(event.data, name, guid)?;
        if *name == "SecureBoot" {
            ensure!(value == [0], "signed/SecureBoot profile is unsupported");
        }
        hashed(event, event.data)?;
    }
    let mut at = 7;
    if events[at].kind == 0x8000_0001 {
        variable(events[at].data, "dbt", &SECURITY)?;
        hashed(events[at], events[at].data)?;
        at += 1;
    }
    let separator = events[at];
    ensure!(
        separator.kind == 4 && separator.data == [0; 4],
        "missing configuration separator"
    );
    hashed(separator, separator.data)?;
    at += 1;
    for digest in acpi {
        let event = events.get(at).context("missing measured ACPI original")?;
        ensure!(
            event.kind == 10 && event.data == b"ACPI DATA" && event.digest == *digest,
            "ACPI original does not match its measured RTMR0 slot"
        );
        at += 1;
    }
    boot_variables(&events[at..])
}

fn boot_variables(events: &[&Event<'_>]) -> Result<()> {
    // Absence of BootOrder is permitted, not inferred as an independent input.
    let Some(first) = events.first() else {
        return Ok(());
    };
    ensure!(first.kind == 0x8000_0002, "unexpected event after ACPI");
    let order = variable(first.data, "BootOrder", &GLOBAL)?;
    ensure!(
        !order.is_empty() && order.len() <= 512 && order.len().is_multiple_of(2),
        "invalid measured BootOrder"
    );
    hashed(first, order)?;
    let ids = order
        .as_chunks::<2>()
        .0
        .iter()
        .map(|id| u16::from_le_bytes(*id))
        .collect::<Vec<_>>();
    ensure!(
        ids.iter().collect::<std::collections::BTreeSet<_>>().len() == ids.len(),
        "duplicate measured boot option"
    );
    let mut offset = 0;
    for event in &events[1..] {
        ensure!(
            event.kind == 0x8000_0002,
            "unexpected executable/configuration event after ACPI"
        );
        let mut matched = None;
        // Missing Boot#### variables are not measured by firmware. Present
        // entries still have to appear as a unique subsequence of BootOrder.
        while offset < ids.len() {
            let name = format!("Boot{:04X}", ids[offset]);
            offset += 1;
            if let Ok(value) = variable(event.data, &name, &GLOBAL) {
                matched = Some(value);
                break;
            }
        }
        hashed(event, matched.context("boot-variable order/name mismatch")?)?;
    }
    Ok(())
}

fn variable<'a>(bytes: &'a [u8], name: &str, guid: &[u8; 16]) -> Result<&'a [u8]> {
    let mut data = Cursor { bytes, at: 0 };
    ensure!(data.take(16)? == guid, "UEFI variable GUID mismatch");
    let count = usize::try_from(data.u64()?)?;
    let size = usize::try_from(data.u64()?)?;
    ensure!(
        count == name.len() && size <= 64 * 1024,
        "UEFI variable extent mismatch"
    );
    let encoded = name
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    ensure!(
        data.take(encoded.len())? == encoded,
        "UEFI variable name mismatch"
    );
    let value = data.take(size)?;
    ensure!(data.at == bytes.len(), "trailing UEFI variable bytes");
    Ok(value)
}

fn boot(events: &[&Event<'_>]) -> Result<()> {
    ensure!(events.len() == 6, "unexpected executable/RTMR1 event count");
    for (index, label) in [
        (0, b"Calling EFI Application from Boot Option".as_slice()),
        (4, b"Exit Boot Services Invocation".as_slice()),
        (5, b"Exit Boot Services Returned with Success".as_slice()),
    ] {
        ensure!(
            events[index].kind == 0x8000_0007 && events[index].data == label,
            "unexpected EFI action"
        );
        hashed(events[index], label)?;
    }
    ensure!(
        events[1].kind == 4 && events[1].data == [0; 4],
        "unexpected boot separator"
    );
    hashed(events[1], events[1].data)?;
    ensure!(
        events[2].kind == 0x8000_0006 && events[3].kind == 0x8000_0003,
        "unexpected GPT/kernel executable event"
    );
    hashed(events[2], events[2].data)?;
    // Kernel PE digest is independently checked through boot::reconstruct, not
    // against image-load metadata (which is not the measured image preimage).
    ensure!(
        events[3].data.len() >= 32,
        "truncated EFI image-load metadata"
    );
    let mut metadata = Cursor {
        bytes: events[3].data,
        at: 24,
    };
    let length = usize::try_from(metadata.u64()?)?;
    metadata.take(length)?;
    ensure!(
        metadata.at == metadata.bytes.len(),
        "invalid EFI device-path extent"
    );
    Ok(())
}

fn tagged(event: &Event<'_>, id: u32, label: &[u8]) -> Result<()> {
    ensure!(event.kind == 6, "unexpected Linux measurement event");
    let mut data = Cursor {
        bytes: event.data,
        at: 0,
    };
    ensure!(data.u32()? == id, "unexpected Linux measurement tag");
    let length = usize::try_from(data.u32()?)?;
    ensure!(
        data.take(length)? == label && data.at == data.bytes.len(),
        "invalid Linux measurement label/extent"
    );
    Ok(())
}

fn hashed(event: &Event<'_>, bytes: &[u8]) -> Result<()> {
    ensure!(
        event.digest == <[u8; 48]>::from(Sha384::digest(bytes)),
        "event preimage mismatch"
    );
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(length)
            .context("CCEL extent overflow")?;
        let bytes = self.bytes.get(self.at..end).context("truncated CCEL")?;
        self.at = end;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp_event_log.rs"]
mod tests;
