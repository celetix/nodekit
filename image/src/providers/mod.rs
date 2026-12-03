//! A configured provider owns recipe selection, final packaging and the
//! corresponding measurement contract. Components remain the build engine.

pub mod gcp;

use anyhow::{Result, bail};

use crate::{
    components::{BuildContext, Dependency, RecipeInput, Requirements},
    manifest::Manifest,
};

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

    /// Select the complete recipe before resolving packages or building images.
    ///
    /// # Errors
    /// Rejects unsupported configurations or incomplete recipe inputs.
    fn requirements(&self, manifest: &Manifest, target: crate::Target)
    -> Result<Vec<Requirements>>;

    /// Build through the existing component cache, staging and receipt checks.
    /// The provider owns the native configuration as well as final packaging.
    ///
    /// # Errors
    /// Returns recipe, environment, component or output verification failures.
    fn build(&self, manifest: &Manifest, context: &BuildContext) -> Result<Dependency>;

    /// Derive expected measurements from artifacts and explicit launch inputs.
    ///
    /// # Errors
    /// Must fail when a required measurement cannot be independently derived;
    /// unknown values must not become zeroes, copied quote fields or success.
    fn measurements(&self, image: &Dependency, inputs: &Self::Inputs)
    -> Result<Self::Measurements>;
}

/// All statically referenced provider modules must also be available when the
/// builder workspace is staged, even when a different recipe is selected.
#[must_use]
pub fn implementation_inputs() -> &'static [RecipeInput] {
    &[
        (
            "src/providers/gcp.rs",
            include_bytes!("../../../src/providers/gcp.rs"),
        ),
        (
            "src/providers/gcp/expected.rs",
            include_bytes!("../../../src/providers/gcp/expected.rs"),
        ),
        (
            "image/src/providers/gcp/mod.rs",
            include_bytes!("gcp/mod.rs"),
        ),
        (
            "image/src/providers/gcp/binding.rs",
            include_bytes!("gcp/binding.rs"),
        ),
        (
            "image/src/providers/gcp/event_log.rs",
            include_bytes!("gcp/event_log.rs"),
        ),
        (
            "image/src/providers/gcp/boot.rs",
            include_bytes!("gcp/boot.rs"),
        ),
        (
            "image/src/providers/gcp/acpi.rs",
            include_bytes!("gcp/acpi.rs"),
        ),
        (
            "image/src/providers/gcp/aml.rs",
            include_bytes!("gcp/aml.rs"),
        ),
        (
            "image/src/providers/gcp/firmware.rs",
            include_bytes!("gcp/firmware.rs"),
        ),
    ]
}

#[cfg(test)]
#[path = "../../../tests/image/providers.rs"]
mod tests;
