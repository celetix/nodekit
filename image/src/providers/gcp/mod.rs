//! Measure the verified boot payload without a disk. Deployment also checks
//! the actual disk and requires exactly the same EFI events.
mod acpi;
mod aml;
#[path = "../../../../src/providers/gcp.rs"]
mod auxiliary;
mod binding;
mod boot;
mod esp;
mod event_log;
mod firmware;

pub use acpi::{Acpi, AcpiInspection};
pub use auxiliary::expected::{Expected, PAYLOAD, boot_output, payload_hash};
pub use binding::{BootBinding, BootEvidence, ImageBinding};

use anyhow::{Result, bail, ensure};
use attestation::tdx::Measurements;
use sha2::{Digest, Sha256, Sha384};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, PermissionsExt},
    path::Path,
};

use crate::{
    artifact::Artifact,
    environment::{capture, tool},
    manifest::NetworkProfile,
    providers::{Format, Provider},
};

const DISK_BYTES: u64 = 1024 * 1024 * 1024;
const SECTOR: u64 = 512;
const ESP_SECTORS: u64 = 256 * 1024;
const ESP_START: u64 = 2048;
const EFI_PATH: &str = "::/EFI/BOOT/BOOTX64.EFI";
const INITRD_PATH: &str = "::/EFI/BOOT/initrd.gz";

/// Approved boot inputs, never obtained from a peer's Quote or log.
pub struct Inputs {
    pub firmware: Vec<u8>,
    /// Independent reference digest. Loading bytes is not signature verification.
    pub firmware_sha384: [u8; 48],
    pub tcg2_present: bool,
    /// Exact EFI load options before any Linux-specific interpretation.
    pub load_options: Vec<u8>,
    /// Historical full-log diagnostics only, not required by the Google-in-TCB policy.
    pub acpi: Option<Acpi>,
}

#[derive(Debug)]
pub struct Gcp {
    format: Format,
}

impl Gcp {
    /// Reconstruct artifact expectations, not an authenticated verdict.
    /// # Errors
    /// Rejects invalid boot inventories, firmware hashes and unsupported layouts.
    pub fn expected(&self, image: &Artifact, cache: &Path) -> Result<Expected> {
        // The launcher rechecks the exact native inventory before handing it off.
        Self::expectations(boot::from_native(image, &[])?, cache)
    }

    fn expectations(boot: [[u8; 48]; 2], cache: &Path) -> Result<Expected> {
        use auxiliary::expected::{FIRMWARE_SHA384, PROFILE};
        let path = firmware::acquire(cache)?;
        let firmware = crate::cache::read_bounded(&path, 16 * 1024 * 1024)?;
        ensure!(
            format!("{:x}", Sha384::digest(&firmware)) == FIRMWARE_SHA384,
            "GCP firmware SHA-384 mismatch"
        );
        // Fixed, reviewed no-TCG2, empty LoadOptions profile. No invented RTMR0.
        let hex = |bytes: [u8; 48]| {
            bytes
                .into_iter()
                .flat_map(|b| {
                    let alphabet = b"0123456789abcdef";
                    [
                        char::from(alphabet[usize::from(b >> 4)]),
                        char::from(alphabet[usize::from(b & 15)]),
                    ]
                })
                .collect::<String>()
        };
        Ok(Expected {
            kind: PROFILE.into(),
            firmware_sha384: FIRMWARE_SHA384.into(),
            mrtd: hex(firmware::mrtd(&firmware)?),
            rtmr1: hex(boot[0]),
            rtmr2: hex(boot[1]),
            rtmr3: "0".repeat(96),
        })
    }

    /// Select the evidence contract, not the host's Quote generation version.
    /// # Errors
    /// No SNP image or launch recipe is implemented.
    pub fn new(format: Format) -> Result<Self> {
        ensure!(
            matches!(format, Format::IntelTdxV4 | Format::IntelTdxV5),
            "GCP recipe is not implemented for {}",
            format.as_str()
        );
        Ok(Self { format })
    }
}

impl Provider for Gcp {
    type Inputs = Inputs;
    type Measurements = Measurements;

    fn format(&self) -> Format {
        self.format
    }

    fn measurements(&self, image: &Artifact, inputs: &Inputs) -> Result<Measurements> {
        image.expect("gcp-assembly")?;
        image.recheck()?;
        let digest: [u8; 48] = Sha384::digest(&inputs.firmware).into();
        ensure!(
            digest == inputs.firmware_sha384,
            "GCP firmware SHA-384 mismatch"
        );
        let mrtd = firmware::mrtd(&inputs.firmware)?;
        ensure!(
            !inputs.tcg2_present,
            "GCP external-initrd RTMR binding requires the no-TCG2 boot profile"
        );
        let [rtmr1, rtmr2] =
            boot::reconstruct(&image.root().join("disk.raw"), &inputs.load_options)?;
        let inspection: Option<AcpiInspection> = inputs
            .acpi
            .as_ref()
            .map(|acpi| acpi.inspect(&inputs.firmware_sha384))
            .transpose()?;
        let acpi = inspection.as_ref().map(|checked| {
            (
                checked.digests,
                checked.aml_tables,
                checked.methods,
                checked.regions,
            )
        });
        // Do not invent a missing RTMR0 or substitute authenticated observations.
        bail!(
            "GCP {} MRTD {mrtd:02x?}, RTMR1 {rtmr1:02x?}, RTMR2 {rtmr2:02x?} reconstructed; \
             restricted ACPI inspection {acpi:02x?}; Google firmware and platform provisioning are in the TCB; \
             use Gcp::bind_image instead of all-register measurement reconstruction",
            self.format.as_str()
        )
    }
}

pub(crate) struct GcpAssembly<'a> {
    native: &'a Artifact,
    geometry: esp::Geometry,
    target: crate::Target,
    network_profile: NetworkProfile,
}

impl<'a> GcpAssembly<'a> {
    pub fn new(native: &'a Artifact, network_profile: NetworkProfile) -> Result<Self> {
        native.expect("assembly")?;
        Ok(Self {
            geometry: esp::Geometry::for_payload(
                native.recorded("bzImage")?.bytes,
                native.recorded("initrd.gz")?.bytes,
            )?,
            target: native.target,
            network_profile,
            native,
        })
    }

    pub fn layout(&self) -> Result<String> {
        let esp_sectors = self.geometry.sectors;
        let disk_bytes = self.geometry.bytes;
        Ok(format!(
            "profile=gcp\nboot=linux-efi-direct\ngcp_boot_verified=false\nsecure_boot_signed=false\nroot=ext4-initrd-ram0\ntarget={}\nnetwork_profile={}\nnetwork_verified=false\nefi_sha256={}\ninitrd_sha256={}\ndisk_bytes={disk_bytes}\nesp_start={ESP_START}\nesp_sectors={esp_sectors}\ninitrd_slots=initrd.gz,initrd.1\n",
            self.target.as_str(),
            self.network_profile.as_str(),
            self.native.recorded("bzImage")?.sha256,
            self.native.recorded("initrd.gz")?.sha256
        ))
    }

    pub fn verify(&self, root: &Path) -> Result<()> {
        let disk_path = root.join("disk.raw");
        let disk = File::open(&disk_path)?;
        ensure!(
            disk.metadata()?.len() == self.geometry.bytes,
            "wrong GCP disk size"
        );
        let mut signature = [0u8; 8];
        disk.read_exact_at(&mut signature, SECTOR)?;
        ensure!(&signature == b"EFI PART", "invalid GPT header");
        let dump = capture(tool("sfdisk").arg("--dump").arg(&disk_path))?;
        ensure!(dump.contains("label: gpt"), "GCP disk has no GPT label");
        ensure!(
            fs::read_to_string(root.join("layout.txt"))? == self.layout()?,
            "GCP layout mismatch"
        );
        let kernel = extract_payload(&disk_path, EFI_PATH)?;
        ensure!(
            kernel == self.native.read("bzImage")?,
            "ESP kernel mismatch"
        );
        let event = boot::validated_gpt(&disk)?;
        let kernel_info = self.native.recorded("bzImage")?;
        ensure!(
            event
                == boot::canonical_gpt(
                    self.geometry,
                    &kernel_info.sha256,
                    &self.native.recorded("initrd.gz")?.sha256
                )?,
            "GPT event differs from canonical boot layout"
        );
        esp::verify_inventory(&disk_path)?;
        let mut hash = Sha256::new();
        let mut measured = Sha384::new();
        let n = esp::read_parts(&disk_path, |b| {
            hash.update(b);
            measured.update(b);
        })?;
        let expected = self.native.recorded("initrd.gz")?;
        ensure!(
            n == expected.bytes && format!("{:x}", hash.finalize()) == expected.sha256,
            "reassembled initrd differs from native output"
        );
        let actual = boot::register_digests(
            &event,
            &crate::efi::measurement(&kernel)?,
            &measured.finalize().into(),
            &[],
        )?;
        ensure!(
            actual == boot::from_native(self.native, &[])?,
            "disk and native RTMR expectations differ"
        );
        Ok(())
    }
}

/// Deployment-only check: the sole tar member must expand to the verified disk.
pub(crate) fn verify_archive(disk: &Artifact, root: &Path) -> Result<()> {
    disk.expect("gcp-assembly")?;
    let name = format!(
        "nodekit-gcp-archive-{}-{}",
        disk.target.as_str(),
        disk.key()
    );
    ensure!(
        root.to_str().is_some_and(
            |s| crate::nix::store_path(s) && s.split_once('-').is_some_and(|(_, n)| n == name)
        ) && root.canonicalize()? == root
            && fs::symlink_metadata(root)?.is_dir()
            && fs::read_dir(root)?.count() == 1,
        "wrong GCP archive output"
    );
    let archive = root.join("disk.raw.tar.gz");
    let metadata = fs::symlink_metadata(&archive)?;
    ensure!(
        metadata.is_file()
            && metadata.len() != 0
            && metadata.permissions().mode() & 0o7777 == 0o444,
        "invalid archive file"
    );
    ensure!(
        capture(tool("tar").arg("-tzf").arg(&archive))? == "disk.raw\n",
        "unexpected GCP archive entries"
    );
    let raw = disk.recorded("disk.raw")?;
    crate::stream_io::stdout(tool("tar").arg("-xOzf").arg(archive).arg("disk.raw"), |r| {
        crate::stream_io::checked_copy(r, std::io::sink(), raw.bytes, &raw.sha256)
    })
}

fn extract_payload(disk: &Path, path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    crate::stream_io::stdout(
        tool("mcopy")
            .arg("-i")
            .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
            .args([path, "-"]),
        |r| crate::stream_io::pump(r, &mut bytes, 128 << 20, |_| {}),
    )?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp.rs"]
mod tests;
