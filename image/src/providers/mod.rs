//! Provider-specific measurement contracts. Packaging belongs to Nix.
pub mod gcp;

use anyhow::{Result, bail};

use crate::artifact::Artifact;

/// Nodekit evidence labels, including the vendor's native structure version.
/// A quote version is not a guest-image version or a complete launch recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    IntelTdxV4,
    IntelTdxV5,
    AmdSevSnpV3,
    AmdSevSnpV4,
    AmdSevSnpV5,
}

impl Format {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IntelTdxV4 => "intel-tdx-v4",
            Self::IntelTdxV5 => "intel-tdx-v5",
            Self::AmdSevSnpV3 => "amd-sev-snp-v3",
            Self::AmdSevSnpV4 => "amd-sev-snp-v4",
            Self::AmdSevSnpV5 => "amd-sev-snp-v5",
        }
    }

    /// Parses only the explicit protocol labels, never aliases or a fallback.
    ///
    /// # Errors
    /// Rejects unknown, missing or unsupported structure-version labels.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "intel-tdx-v4" => Ok(Self::IntelTdxV4),
            "intel-tdx-v5" => Ok(Self::IntelTdxV5),
            "amd-sev-snp-v3" => Ok(Self::AmdSevSnpV3),
            "amd-sev-snp-v4" => Ok(Self::AmdSevSnpV4),
            "amd-sev-snp-v5" => Ok(Self::AmdSevSnpV5),
            _ => bail!("unsupported evidence format: {value}"),
        }
    }
}

pub trait Provider {
    /// Additional launch/boot inputs, not evidence-supplied expected digests.
    type Inputs;
    /// Platform-specific measurements only, not TCB policy or REPORTDATA.
    type Measurements;

    fn format(&self) -> Format;

    /// Derive expected measurements from artifacts and explicit launch inputs.
    ///
    /// # Errors
    /// Must fail when a required measurement cannot be independently derived;
    /// unknown values must not become zeroes, copied quote fields or success.
    fn measurements(&self, image: &Artifact, inputs: &Self::Inputs) -> Result<Self::Measurements>;
}

#[cfg(test)]
#[path = "../../../tests/image/providers.rs"]
mod tests;
