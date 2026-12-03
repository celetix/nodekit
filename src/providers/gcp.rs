//! GCP auxiliary wire envelope, shared by the runtime and image provider.
//! Framing is not authentication: the provider must bind every original buffer
//! through the complete event log to a verified Quote and apply image/AML policy.

#[path = "gcp/expected.rs"]
pub mod expected;

use std::io;

pub const MAX_AUXILIARY: usize = 64 * 1024;
const MAGIC: &[u8; 8] = b"NKGCPaux";
const HEADER: usize = 28;

/// Borrowed original bytes, never relocated sysfs ACPI tables or peer filenames.
pub struct Parts<'a> {
    pub log: &'a [u8],
    pub loader: &'a [u8],
    pub rsdp: &'a [u8],
    pub tables: &'a [u8],
}

/// Structurally valid but untrusted GCP auxiliary bytes. No approval is implied.
#[derive(Clone, Debug)]
pub struct Auxiliary(Vec<u8>);

impl Auxiliary {
    /// Encode v1, flags=0, four little-endian u32 lengths, then exact bytes in
    /// log/loader/RSDP/tables order. The shared CCEL parser removes only verified
    /// terminal allocation padding, never zeros inside events or ACPI originals.
    ///
    /// # Errors
    /// Rejects malformed/unsupported CCEL, empty components and aggregate
    /// overflow/size-limit violations.
    pub fn encode(parts: &Parts<'_>) -> io::Result<Self> {
        let log = parse_log(parts.log)?;
        let fields = [log.compact, parts.loader, parts.rsdp, parts.tables];
        let mut total = HEADER;
        for field in fields {
            total = total.checked_add(field.len()).ok_or_else(invalid)?;
            if field.is_empty() || total > MAX_AUXILIARY {
                return Err(invalid());
            }
        }
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        for field in fields {
            bytes.extend_from_slice(
                &u32::try_from(field.len())
                    .map_err(|_| invalid())?
                    .to_le_bytes(),
            );
        }
        for field in fields {
            bytes.extend_from_slice(field);
        }
        Ok(Self(bytes))
    }

    /// Decode the complete envelope without trusting its contents or allocating.
    ///
    /// # Errors
    /// Rejects unsupported magic/version/flags, empty/overflowing extents,
    /// truncation, trailing bytes and values above the fixed transport bound.
    pub fn decode(bytes: &[u8]) -> io::Result<Parts<'_>> {
        if bytes.len() < HEADER
            || bytes.len() > MAX_AUXILIARY
            || &bytes[..8] != MAGIC
            || bytes[8..12] != [1, 0, 0, 0]
        {
            return Err(invalid());
        }
        let mut at = HEADER;
        let mut fields = [&[][..]; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            let start = 12 + index * 4;
            let length = usize::try_from(u32::from_le_bytes(
                bytes[start..start + 4].try_into().map_err(|_| invalid())?,
            ))
            .map_err(|_| invalid())?;
            let end = at.checked_add(length).ok_or_else(invalid)?;
            if length == 0 {
                return Err(invalid());
            }
            *field = bytes.get(at..end).ok_or_else(invalid)?;
            at = end;
        }
        if at != bytes.len() {
            return Err(invalid());
        }
        let [log, loader, rsdp, tables] = fields;
        Ok(Parts {
            log,
            loader,
            rsdp,
            tables,
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) const MAX_LOG: usize = 1024 * 1024;
pub(crate) const MAX_EVENTS: usize = 512;

/// Untrusted framed event; labels and indices are not separately authenticated.
pub struct Event<'a> {
    pub register: usize,
    pub kind: u32,
    pub digest: [u8; 48],
    pub data: &'a [u8],
}

/// Bounded CCEL framing only, not a replay result or an authorization token.
pub struct Ccel<'a> {
    pub events: Vec<Event<'a>>,
    pub compact: &'a [u8],
}

/// Shared framing, not measurement approval. A single parser determines the
/// record boundary for both the sender's padding removal and verifier replay.
///
/// # Errors
/// Rejects unsupported specification/banks/indices, malformed or excessive
/// records, non-extending metadata outside this profile and invalid padding.
pub fn parse_log(bytes: &[u8]) -> io::Result<Ccel<'_>> {
    check(bytes.len() <= MAX_LOG)?;
    let mut input = Reader { bytes, at: 0 };
    check(input.u32()? == 1 && input.u32()? == 3)?;
    check(input.take(20)? == [0; 20])?;
    let length = usize::try_from(input.u32()?).map_err(|_| invalid())?;
    let mut spec = Reader {
        bytes: input.take(length)?,
        at: 0,
    };
    check(spec.take(16)? == b"Spec ID Event03\0")?;
    check(spec.u32()? == 0 && spec.take(4)? == [0, 2, 0, 2])?;
    check(spec.u32()? == 1 && spec.u16()? == 12 && spec.u16()? == 48)?;
    let vendor_length = usize::from(spec.take(1)?[0]);
    spec.take(vendor_length)?;
    check(spec.at == spec.bytes.len())?;

    let mut events = Vec::new();
    while input.at < bytes.len() {
        // Padding may terminate the complete stream, never hide later records.
        if bytes[input.at..].iter().all(|byte| *byte == 0)
            || bytes[input.at..].iter().all(|byte| *byte == 255)
        {
            break;
        }
        if events.len() >= MAX_EVENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CCEL event count exceeds limit",
            ));
        }
        let register = usize::try_from(input.u32()?).map_err(|_| invalid())?;
        let kind = input.u32()?;
        check(register <= 4 && input.u32()? == 1 && input.u16()? == 12)?;
        let digest = input.take(48)?.try_into().map_err(|_| invalid())?;
        let length = usize::try_from(input.u32()?).map_err(|_| invalid())?;
        check(length <= 128 * 1024)?;
        let data = input.take(length)?;
        if kind == 3 {
            check(register == 0 && digest == [0; 48] && data.starts_with(b"SP800-155 Event3"))?;
        } else {
            check((1..=4).contains(&register))?;
        }
        events.push(Event {
            register,
            kind,
            digest,
            data,
        });
    }
    check(!events.is_empty())?;
    Ok(Ccel {
        events,
        compact: &bytes[..input.at],
    })
}

fn check(condition: bool) -> io::Result<()> {
    if condition { Ok(()) } else { Err(invalid()) }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or_else(invalid)?;
        let bytes = self.bytes.get(self.at..end).ok_or_else(invalid)?;
        self.at = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| invalid())?,
        ))
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| invalid())?,
        ))
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid GCP auxiliary envelope")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(3u32.to_le_bytes());
        bytes.extend([0; 20]);
        bytes.extend(33u32.to_le_bytes());
        bytes.extend(b"Spec ID Event03\0");
        bytes.extend(0u32.to_le_bytes());
        bytes.extend([0, 2, 0, 2]);
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(12u16.to_le_bytes());
        bytes.extend(48u16.to_le_bytes());
        bytes.push(0);
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(4u32.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(12u16.to_le_bytes());
        bytes.extend([7; 48]);
        bytes.extend(4u32.to_le_bytes());
        bytes.extend([0; 4]);
        bytes
    }

    fn fixture() -> Auxiliary {
        Auxiliary::encode(&Parts {
            log: &log(),
            loader: b"loader\0",
            rsdp: b"rsdp\0",
            tables: b"tables\0\0",
        })
        .unwrap()
    }

    #[test]
    fn exact_v1_order_and_original_bytes_round_trip() {
        let envelope = fixture();
        let bytes = envelope.as_bytes();
        assert_eq!(&bytes[..12], b"NKGCPaux\x01\0\0\0");
        assert_eq!(
            &bytes[12..28],
            &[135, 0, 0, 0, 7, 0, 0, 0, 5, 0, 0, 0, 8, 0, 0, 0]
        );
        let parts = Auxiliary::decode(bytes).unwrap();
        assert_eq!(parts.log, log());
        assert_eq!(parts.tables, b"tables\0\0");
        assert_eq!(Auxiliary::encode(&parts).unwrap().as_bytes(), bytes);
    }

    #[test]
    fn headers_extents_truncation_and_trailing_data_fail_closed() {
        let bytes = fixture().as_bytes().to_vec();
        for len in 0..bytes.len() {
            assert!(Auxiliary::decode(&bytes[..len]).is_err());
        }
        for offset in [0, 8, 9, 10, 11] {
            let mut bad = bytes.clone();
            bad[offset] ^= 2;
            assert!(Auxiliary::decode(&bad).is_err());
        }
        for index in 0..4 {
            for length in [0u32, u32::MAX] {
                let mut bad = bytes.clone();
                bad[12 + index * 4..16 + index * 4].copy_from_slice(&length.to_le_bytes());
                assert!(Auxiliary::decode(&bad).is_err());
            }
        }
        let mut bad = bytes;
        bad.push(0);
        assert!(Auxiliary::decode(&bad).is_err());
    }

    #[test]
    fn aggregate_limit_includes_the_header_and_all_four_fields() {
        let log = log();
        let data = vec![0; MAX_AUXILIARY - HEADER - log.len() - 2];
        let envelope = Auxiliary::encode(&Parts {
            log: &log,
            loader: &[0],
            rsdp: &[0],
            tables: &data,
        })
        .unwrap();
        assert_eq!(envelope.as_bytes().len(), MAX_AUXILIARY);
        assert!(Auxiliary::decode(envelope.as_bytes()).is_ok());
        let mut bigger = envelope.as_bytes().to_vec();
        bigger.push(0);
        assert!(Auxiliary::decode(&bigger).is_err());
        assert!(
            Auxiliary::encode(&Parts {
                log: &log,
                loader: &[0, 0],
                rsdp: &[0],
                tables: &data
            })
            .is_err()
        );
        assert!(
            Auxiliary::encode(&Parts {
                log: &[],
                loader: &[0],
                rsdp: &[0],
                tables: &[0]
            })
            .is_err()
        );
    }

    #[test]
    fn malformed_corpus_cannot_panic_or_allocate_from_peer_lengths() {
        for length in 0..128 {
            for seed in 0..32u8 {
                let mut bytes = vec![seed; length];
                if length >= HEADER {
                    bytes[..12].copy_from_slice(b"NKGCPaux\x01\0\0\0");
                }
                let _ = Auxiliary::decode(&bytes);
                let _ = parse_log(&bytes);
            }
        }
    }
}
