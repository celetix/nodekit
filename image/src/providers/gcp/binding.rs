//! GCP verification with Google firmware and platform/ACPI provisioning in the
//! trusted computing base. MRTD pins the approved firmware; RTMR1/2 bind the
//! rebuilt image. RTMR0 is governed by that TCB trust, not independent replay.
//! The full-log/ACPI path remains available for optional diagnostics.

use anyhow::{Context, Result, ensure};
use attestation::{
    Evidence,
    tdx::{AuthenticatedQuote, Verifier},
};
use sha2::{Digest, Sha384};

use super::{
    Acpi, AcpiInspection, Format, Gcp, Inputs,
    auxiliary::{Auxiliary, Parts},
    boot,
    event_log::Log,
    firmware,
};
use crate::artifact::Artifact;

/// Untrusted evidence supplied separately from independently approved inputs.
/// `encode` creates the GCP auxiliary envelope; only `bind_wire_evidence`
/// interprets that envelope. Native TDX verification still rejects auxiliary.
pub struct BootEvidence {
    pub quote: Evidence,
    pub log: Vec<u8>,
}

impl BootEvidence {
    /// Encode the existing report/auxiliary fields without rewriting originals.
    /// Only structurally validated CCEL terminal padding is omitted.
    ///
    /// # Errors
    /// Rejects existing native auxiliary, invalid/oversized logs or envelopes,
    /// empty/oversized reports, and missing/extra original-buffer keys.
    pub fn encode(&self, acpi: &Acpi) -> Result<Evidence> {
        check_report(&self.quote)?;
        ensure!(
            self.quote.auxiliary.is_empty(),
            "native TDX auxiliary must be empty"
        );
        ensure!(acpi.blobs.len() == 2, "unexpected ACPI buffer keys");
        let auxiliary = Auxiliary::encode(&Parts {
            log: &self.log,
            loader: &acpi.loader,
            rsdp: acpi
                .blobs
                .get("etc/vanadium/acpi/rsdp")
                .context("missing original RSDP")?,
            tables: acpi
                .blobs
                .get("etc/vanadium/acpi/tables")
                .context("missing original ACPI tables")?,
        })?;
        Ok(Evidence {
            report: self.quote.report.clone(),
            auxiliary: auxiliary.as_bytes().to_vec(),
        })
    }
}

fn check_report(evidence: &Evidence) -> Result<()> {
    ensure!(
        !evidence.report.is_empty() && evidence.report.len() <= 16 * 1024,
        "invalid report size"
    );
    Ok(())
}

fn decode_evidence(evidence: &Evidence) -> Result<(BootEvidence, Acpi)> {
    check_report(evidence)?;
    let parts = Auxiliary::decode(&evidence.auxiliary)?;
    // This explicit provider split is NOT native-verifier acceptance of arbitrary
    // auxiliary bytes: every decoded part must pass bind_authenticated below.
    Ok((
        BootEvidence {
            quote: Evidence {
                report: evidence.report.clone(),
                auxiliary: Vec::new(),
            },
            log: parts.log.to_vec(),
        },
        Acpi {
            loader: parts.loader.to_vec(),
            blobs: std::collections::BTreeMap::from([
                ("etc/vanadium/acpi/rsdp".into(), parts.rsdp.to_vec()),
                ("etc/vanadium/acpi/tables".into(), parts.tables.to_vec()),
            ]),
        },
    ))
}

/// Authenticated full-log/ACPI diagnostic evidence.
/// The selected Google-in-TCB policy does not require this diagnostic result.
/// Debug/service-TD, TCB/identity, freshness and service authorization are caller policy.
pub struct BootBinding {
    quote: AuthenticatedQuote,
    acpi: AcpiInspection,
}

impl BootBinding {
    #[must_use]
    pub fn quote(&self) -> &AuthenticatedQuote {
        &self.quote
    }

    #[must_use]
    pub fn acpi(&self) -> &AcpiInspection {
        &self.acpi
    }
}

/// Evidence verified under the GCP policy with Google in the TCB.
/// Verifies approved firmware MRTD, independently rebuilt RTMR1/2 and this
/// profile's unused RTMR3. Google firmware and platform/ACPI provisioning are
/// trusted rather than independently reconstructing RTMR0 or inspecting AML.
/// Service authorization remains the caller's responsibility.
pub struct ImageBinding {
    quote: AuthenticatedQuote,
}

impl ImageBinding {
    #[must_use]
    pub fn quote(&self) -> &AuthenticatedQuote {
        &self.quote
    }

    /// Whether RTMR0 was independently compared. This policy instead trusts
    /// Google firmware and platform provisioning as part of the TCB.
    #[must_use]
    pub const fn rtmr0_checked(&self) -> bool {
        false
    }
}

impl Gcp {
    /// Authenticate a native quote under the Google-in-TCB GCP policy.
    /// Pin approved firmware through MRTD and compare independently rebuilt
    /// image measurements. Platform/ACPI provisioning is trusted to Google,
    /// so RTMR0 replay and AML inspection are not policy requirements.
    /// Does not need a peer log or provider envelope. `inputs.acpi` is unused.
    /// Disk/firmware work is synchronous; use bounded verifier orchestration,
    /// not a serving loop, for this operation.
    /// The common native `Verifier::verify` still requires all measurements;
    /// this explicit provider path uses `authenticate`, never fabricated RTMR0.
    ///
    /// # Errors
    /// Rejects native quote/binding/collateral failures, unsupported profiles,
    /// invalid artifact receipts, firmware/MRTD/RTMR1/RTMR2 mismatches and nonzero
    /// RTMR3 (unused in the selected profile). Native auxiliary stays strict.
    pub async fn bind_image(
        &self,
        image: &Artifact,
        inputs: &Inputs,
        verifier: &Verifier,
        evidence: &Evidence,
        expected: [u8; 64],
    ) -> Result<ImageBinding> {
        self.check_quote_version(evidence)?;
        let quote = verifier
            .authenticate(evidence, expected)
            .await
            .map_err(anyhow::Error::from_boxed)?;

        image.expect("gcp-assembly")?;
        image.recheck()?;
        let boot = boot::reconstruct(&image.root().join("disk.raw"), &inputs.load_options)?;
        bind_image_authenticated(inputs, quote, boot)
    }

    fn check_quote_version(&self, evidence: &Evidence) -> Result<()> {
        let version = evidence.report.get(..2).context("missing quote version")?;
        let requested: u16 = match self.format {
            Format::IntelTdxV4 => 4,
            Format::IntelTdxV5 => 5,
            _ => unreachable!("GCP constructor rejects SNP"),
        };
        ensure!(
            version == requested.to_le_bytes(),
            "quote version differs from selected GCP provider"
        );
        Ok(())
    }

    /// Optional full-log diagnostic, separate from the Google-in-TCB policy.
    /// Bind original ACPI and the complete event stream to an authenticated
    /// quote and independent firmware/GPT/kernel/initrd expectations. The caller
    /// must supply fresh nonce/TLS-derived expected REPORTDATA. Never use
    /// peer metadata to select a revision or firmware approval automatically.
    /// CPU-intensive image/AML checks are synchronous; orchestration must run
    /// this operation in its bounded verifier worker, not on a serving loop.
    ///
    /// # Errors
    /// Rejects bad quote/REPORTDATA/collateral, unsupported versions/profile,
    /// any replay mismatch, unexpected events, executable/image mismatch and
    /// unsafe or unbound ACPI originals. Does not authorize deployment.
    pub async fn bind_evidence(
        &self,
        image: &Artifact,
        inputs: &Inputs,
        verifier: &Verifier,
        evidence: &BootEvidence,
        expected: [u8; 64],
    ) -> Result<BootBinding> {
        self.bind(
            image,
            inputs,
            verifier,
            evidence,
            expected,
            inputs.acpi.as_ref(),
        )
        .await
    }

    /// Validate the retained historical GCP diagnostic envelope. Neither current
    /// binary emits it; the Google-in-TCB policy does not require this envelope.
    /// Provider/revision/manifest approval precedes this call; the peer cannot
    /// select the verifier. Native authentication and all boot/AML checks remain.
    ///
    /// # Errors
    /// Also rejects absent/malformed/oversized auxiliary and a second ACPI source
    /// in `inputs`; wire originals must never be shadowed by local/cached ones.
    pub async fn bind_wire_evidence(
        &self,
        image: &Artifact,
        inputs: &Inputs,
        verifier: &Verifier,
        evidence: &Evidence,
        expected: [u8; 64],
    ) -> Result<BootBinding> {
        ensure!(
            inputs.acpi.is_none(),
            "wire evidence cannot also supply local ACPI originals"
        );
        let (boot, acpi) = decode_evidence(evidence)?;
        self.bind(image, inputs, verifier, &boot, expected, Some(&acpi))
            .await
    }

    async fn bind(
        &self,
        image: &Artifact,
        inputs: &Inputs,
        verifier: &Verifier,
        evidence: &BootEvidence,
        expected: [u8; 64],
        acpi: Option<&Acpi>,
    ) -> Result<BootBinding> {
        ensure!(evidence.log.len() <= 1024 * 1024, "CCEL exceeds size limit");
        self.check_quote_version(&evidence.quote)?;

        let quote = verifier
            .authenticate(&evidence.quote, expected)
            .await
            .map_err(anyhow::Error::from_boxed)?;

        image.expect("gcp-assembly")?;
        image.recheck()?;
        let boot = boot::reconstruct(&image.root().join("disk.raw"), &inputs.load_options)?;
        bind_authenticated(inputs, quote, &evidence.log, boot, acpi)
    }
}

fn bind_image_authenticated(
    inputs: &Inputs,
    quote: AuthenticatedQuote,
    independent_boot: [[u8; 48]; 2],
) -> Result<ImageBinding> {
    ensure!(
        <[u8; 48]>::from(Sha384::digest(&inputs.firmware)) == inputs.firmware_sha384,
        "GCP firmware SHA-384 mismatch"
    );
    ensure!(
        inputs.firmware_sha384 == super::acpi::VENDOR_FIRMWARE,
        "unqualified GCP image-measurement profile"
    );
    ensure!(
        !inputs.tcg2_present,
        "GCP external-initrd RTMR binding requires the no-TCG2 boot profile"
    );

    let report = quote
        .claims()
        .report
        .as_td10()
        .context("expected authenticated TDX report")?;
    ensure!(
        report.mr_td == firmware::mrtd(&inputs.firmware)?,
        "TDX MRTD mismatch"
    );
    check_image_registers(
        &independent_boot,
        &[report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3],
    )?;
    Ok(ImageBinding { quote })
}

fn check_image_registers(expected: &[[u8; 48]; 2], actual: &[[u8; 48]; 4]) -> Result<()> {
    // RTMR0/platform configuration is covered by trust in Google's TCB.
    // Compare independent image expectations; never copy quote values into them.
    ensure!(actual[1] == expected[0], "independent RTMR1 image mismatch");
    ensure!(
        actual[2] == expected[1],
        "independent RTMR2 payload mismatch"
    );
    ensure!(
        actual[3] == [0; 48],
        "RTMR3 extensions are outside this boot profile"
    );
    Ok(())
}

fn bind_authenticated(
    inputs: &Inputs,
    quote: AuthenticatedQuote,
    log: &[u8],
    independent_boot: [[u8; 48]; 2],
    acpi: Option<&Acpi>,
) -> Result<BootBinding> {
    ensure!(
        <[u8; 48]>::from(Sha384::digest(&inputs.firmware)) == inputs.firmware_sha384,
        "GCP firmware SHA-384 mismatch"
    );
    ensure!(
        inputs.firmware_sha384 == super::acpi::VENDOR_FIRMWARE,
        "unqualified GCP event-role profile"
    );

    let report = quote
        .claims()
        .report
        .as_td10()
        .context("expected authenticated TDX report")?;
    ensure!(
        report.mr_td == firmware::mrtd(&inputs.firmware)?,
        "TDX MRTD mismatch"
    );

    let log = authenticated_log(&quote, log)?;
    let actual = [report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3];
    ensure!(
        !inputs.tcg2_present,
        "GCP external-initrd RTMR binding requires the no-TCG2 boot profile"
    );
    let [rtmr1, rtmr2] = independent_boot;
    ensure!(actual[1] == rtmr1, "independent RTMR1 image mismatch");
    ensure!(actual[2] == rtmr2, "independent RTMR2 payload mismatch");

    let acpi = acpi
        .context("missing original ACPI evidence")?
        .inspect(&inputs.firmware_sha384)?;
    let cfv = Sha384::digest(firmware::configuration_volume(&inputs.firmware)?).into();
    log.check_profile(cfv, &acpi.digests, &inputs.load_options)?;

    Ok(BootBinding { quote, acpi })
}

fn authenticated_log<'a>(quote: &AuthenticatedQuote, bytes: &'a [u8]) -> Result<Log<'a>> {
    let report = quote
        .claims()
        .report
        .as_td10()
        .context("expected authenticated TDX report")?;
    let log = Log::parse(bytes)?;
    for (index, (replayed, actual)) in log
        .replay
        .iter()
        .zip([report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3])
        .enumerate()
    {
        ensure!(*replayed == actual, "CCEL/quote RTMR{index} mismatch");
    }
    Ok(log)
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp_binding.rs"]
mod tests;
