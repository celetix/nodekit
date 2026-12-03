//! A single TDX runtime measurement register's extension chain.

use sha2::{Digest, Sha384};

/// Starts at the initial zero register and extends event digests in call order.
/// Own one instance per RTMR. Register selection, event measurement algorithms,
/// skipped/non-extending events and boot policy belong to the caller.
/// Never seed this calculation from an observed quote or untrusted log digests.
#[must_use]
pub struct Rtmr {
    value: [u8; 48],
}

impl Default for Rtmr {
    fn default() -> Self {
        Self::new()
    }
}

impl Rtmr {
    pub fn new() -> Self {
        Self { value: [0; 48] }
    }

    /// Extends the already measured event digest, not the event's raw bytes:
    /// `SHA384(previous_register || event_digest)`. No implicit extra hash.
    pub fn extend(&mut self, digest: &[u8; 48]) {
        let mut hash = Sha384::new();
        hash.update(self.value);
        hash.update(digest);
        self.value = hash.finalize().into();
    }

    #[must_use]
    pub fn finish(self) -> [u8; 48] {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: [u8; 48]) -> String {
        bytes
            .into_iter()
            .flat_map(|byte| [byte >> 4, byte & 0xf])
            .map(|digit| char::from(b"0123456789abcdef"[usize::from(digit)]))
            .collect()
    }

    #[test]
    fn independent_known_answers_order_and_register_isolation() {
        assert_eq!(Rtmr::new().finish(), [0; 48]);
        let mut registers: [Rtmr; 4] = std::array::from_fn(|_| Rtmr::new());
        registers[0].extend(&[0x11; 48]);
        registers[1].extend(&[0x22; 48]);
        registers[0].extend(&[0x22; 48]);
        registers[1].extend(&[0x11; 48]);
        registers[2].extend(&[0; 48]);
        let result = registers.map(Rtmr::finish);
        assert_eq!(
            hex(result[0]),
            "3b0aa70f13ee0d6d1e004bc3925da1d69fa9638c77923663dd226028623932c61139aacb3696bd7a45990d5eb4ca2868"
        );
        assert_eq!(
            hex(result[1]),
            "19c9fd4d32db5a0f959491976547f0b3950e1ff7d65cb9e92d4f18ae092e31ef905bc0d9437483fc42235d9a7b04fb51"
        );
        assert_eq!(
            hex(result[2]),
            "f57bb7ed82c6ae4a29e6c9879338c592c7d42a39135583e8ccbe3940f2344b0eb6eb8503db0ffd6a39ddd00cd07d8317"
        );
        assert_eq!(result[3], [0; 48]);
        assert_ne!(result[0], result[1]);
    }
}
