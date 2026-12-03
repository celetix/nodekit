//! TDX build-time measurement operations, independent of firmware and provider.

use sha2::{Digest, Sha384};

/// Streaming MRTD calculation, not a TDX module emulator or launch approval.
/// Call operations in actual launch order; no sorting or implicit extensions.
/// The caller owns page existence/uniqueness, launch GPA width and work limits.
#[derive(Default)]
#[must_use]
pub struct Mrtd {
    hash: Sha384,
}

impl Mrtd {
    /// Starts the SHA-384 stream (not a zero digest extension chain).
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a 4 KiB page's GPA record, without measuring its contents.
    ///
    /// # Errors
    /// Rejects unaligned addresses or GPAs outside the architectural 52-bit
    /// maximum before modifying state. A launch may impose a narrower GPA width.
    pub fn add_page(&mut self, gpa: u64) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        address(gpa, 4096)?;
        self.operation(b"MEM.PAGE.ADD", gpa);
        Ok(())
    }

    /// Measures exactly 256 bytes at a 256-byte-aligned GPA.
    /// This is MR.EXTEND for MRTD, not an RTMR extend operation. Dynamic content
    /// must be supplied by the caller, never synthesized from a firmware format.
    ///
    /// # Errors
    /// Rejects unaligned or out-of-range GPAs before modifying state.
    pub fn extend(
        &mut self,
        gpa: u64,
        data: &[u8; 256],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        address(gpa, 256)?;
        self.operation(b"MR.EXTEND", gpa);
        self.hash.update(data);
        Ok(())
    }

    /// Finalizes the ordered operation stream. This does not establish that the
    /// stream describes an executable or approved launch.
    #[must_use]
    pub fn finish(self) -> [u8; 48] {
        self.hash.finalize().into()
    }

    fn operation(&mut self, name: &[u8], gpa: u64) {
        let mut record = [0u8; 128];
        record[..name.len()].copy_from_slice(name);
        record[16..24].copy_from_slice(&gpa.to_le_bytes());
        self.hash.update(record);
    }
}

fn address(gpa: u64, alignment: u64) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Both granularities divide 2^52, so the last byte of an aligned region
    // below the bound is also within the bound, without wrapping arithmetic.
    if !gpa.is_multiple_of(alignment) || gpa >= 1u64 << 52 {
        return Err("unaligned or out-of-range TDX measurement GPA".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_abi_preserves_addresses_contents_and_interleaved_order() {
        let mut actual = Mrtd::new();
        actual.add_page(0x1234_5678_9000).unwrap();
        actual.add_page(0x3000).unwrap();
        actual.extend(0x1234_5678_9100, &[0x5a; 256]).unwrap();
        actual.extend(0x3000, &[0xa5; 256]).unwrap();
        let stream: Vec<u8> = [
            (b"MEM.PAGE.ADD".as_slice(), 0x1234_5678_9000u64, None),
            (b"MEM.PAGE.ADD".as_slice(), 0x3000, None),
            (b"MR.EXTEND".as_slice(), 0x1234_5678_9100, Some(0x5a)),
            (b"MR.EXTEND".as_slice(), 0x3000, Some(0xa5)),
        ]
        .into_iter()
        .flat_map(|(name, gpa, contents)| {
            let mut record = [0u8; 128];
            record[..name.len()].copy_from_slice(name);
            record[16..24].copy_from_slice(&gpa.to_le_bytes());
            record
                .into_iter()
                .chain(contents.into_iter().flat_map(|byte| [byte; 256]))
        })
        .collect();
        assert_eq!(
            actual.finish().as_slice(),
            Sha384::digest(&stream).as_slice()
        );
        assert_eq!(&stream[16..24], &[0, 0x90, 0x78, 0x56, 0x34, 0x12, 0, 0]);
        // The complete stream has a separately generated SHA-384 known answer.
        assert_eq!(
            format!("{:x}", Sha384::digest(&stream)),
            "e505dd3314a573860c144e8c1d3fdb3ea1efafd0c8eb963abb62d01cafa48ce35a31072795cac42dabb824076d1a28e3"
        );
    }

    #[test]
    fn invalid_calls_leave_state_unchanged_and_architectural_edges_are_bounded() {
        let mut actual = Mrtd::new();
        let mut expected = Mrtd::new();
        assert!(
            [1, 4095, 1u64 << 52, u64::MAX, u64::MAX - 4095]
                .into_iter()
                .all(|gpa| actual.add_page(gpa).is_err())
        );
        assert!(
            [1, 255, 1u64 << 52, u64::MAX, u64::MAX - 255]
                .into_iter()
                .all(|gpa| actual.extend(gpa, &[0; 256]).is_err())
        );
        [&mut actual, &mut expected]
            .into_iter()
            .try_for_each(|state| {
                state.add_page((1u64 << 52) - 4096)?;
                state.extend((1u64 << 52) - 256, &[1; 256])
            })
            .unwrap();
        assert_eq!(actual.finish(), expected.finish());
        assert_eq!(
            Mrtd::new().finish().as_slice(),
            Sha384::digest([]).as_slice()
        );
    }
}
