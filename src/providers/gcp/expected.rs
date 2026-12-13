//! Public artifact expectations, never a node verdict. No Quote, nonce, SPKI,
//! verification clock or issuance decision crosses the image worker boundary.
use serde::{Deserialize, Serialize};

pub const FIRMWARE_SHA384: &str = "624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1";
pub const PROFILE: &str = "gcp-image-expectations-v1";

/// Exact boot inventory for diskless measurement, in digest order.
pub const PAYLOAD: [&str; 4] = ["bzImage", "cmdline.txt", "initrd.gz", "kernel.config"];

/// Bind each filename, byte count and lowercase SHA-256 in a fixed order.
/// This is an inventory checksum, not the approval key or a Quote verdict.
#[must_use]
pub fn payload_hash(files: [(u64, String); PAYLOAD.len()]) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"nodekit:gcp-payload:v3\0");
    for (name, (bytes, digest)) in PAYLOAD.into_iter().zip(files) {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(bytes.to_be_bytes());
        hash.update(digest.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

/// Check the exact store basename, not a convenience link, arbitrary store
/// path or a receipt from the opposite role. NAR verification is separate.
#[must_use]
pub fn boot_output(path: &std::path::Path, role: &str, key: &str) -> bool {
    let Some((hash, name)) = path
        .to_str()
        .and_then(|p| p.strip_prefix("/nix/store/"))
        .and_then(|p| p.split_once('-'))
    else {
        return false;
    };
    matches!(role, "node" | "ca")
        && key.len() == 64
        && key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && hash.len() == 32
        && hash
            .bytes()
            .all(|c| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&c))
        && name == format!("nodekit-native-{role}-{key}")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub kind: String,
    pub firmware_sha384: String,
    pub mrtd: String,
    pub rtmr1: String,
    pub rtmr2: String,
    pub rtmr3: String,
}

impl Expected {
    /// This profile trusts Google firmware/platform provisioning for RTMR0.
    /// It does NOT substitute zero or a Quote value for an expected RTMR0.
    ///
    /// # Errors
    /// Rejects unknown profiles, firmware pins and malformed/nonzero RTMR3.
    pub fn measurements(&self) -> Result<[[u8; 48]; 4], &'static str> {
        if self.kind != PROFILE || self.firmware_sha384 != FIRMWARE_SHA384 {
            return Err("unqualified GCP image-measurement profile");
        }
        let values = [
            decode(&self.mrtd)?,
            decode(&self.rtmr1)?,
            decode(&self.rtmr2)?,
            decode(&self.rtmr3)?,
        ];
        if values[3] != [0; 48] {
            return Err("RTMR3 extensions are outside this boot profile");
        }
        Ok(values)
    }
}

fn decode(value: &str) -> Result<[u8; 48], &'static str> {
    if value.len() != 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid expected measurement encoding");
    }
    let mut bytes = [0; 48];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid expected measurement encoding")?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expectations_are_complete_and_profile_scoped() {
        let mut expected = Expected {
            kind: PROFILE.into(),
            firmware_sha384: FIRMWARE_SHA384.into(),
            mrtd: "a".repeat(96),
            rtmr1: "b".repeat(96),
            rtmr2: "c".repeat(96),
            rtmr3: "0".repeat(96),
        };
        assert_eq!(expected.measurements().unwrap()[0], [0xaa; 48]);
        expected.rtmr2 = "é".repeat(48);
        assert!(expected.measurements().is_err());
        expected.rtmr2 = "c".repeat(96);
        expected.rtmr3 = "1".repeat(96);
        assert!(expected.measurements().is_err());
        expected.rtmr3 = "0".repeat(96);
        expected.firmware_sha384 = "0".repeat(96);
        assert!(expected.measurements().is_err());
    }
}
