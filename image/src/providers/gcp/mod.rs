//! GCP recipe selection, final disk packaging and measurement contract.
//! The initial recipe is TDX-only; recognizing an SNP evidence format does not
//! make this image SNP-capable. Native producers remain independent outputs.
mod acpi;
mod aml;
mod binding;
mod boot;
// One provider-owned wire codec shared with the runtime; no attestation-crypto
// dependency on GCP's ACPI or event interpretation.
#[path = "../../../../src/providers/gcp.rs"]
mod auxiliary;
mod event_log;
mod firmware;

pub use acpi::{Acpi, AcpiInspection};
pub use auxiliary::expected::Expected;
pub use binding::{BootBinding, BootEvidence, ImageBinding};

use attestation::tdx::Measurements;

use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{FileExt, PermissionsExt},
    path::Path,
    process::Stdio,
};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256, Sha384};

use crate::{
    assembly::Assembly,
    build,
    components::{
        self, BuildContext, Component, Dependency, RecipeInput, Requirements, SourceIdentity,
    },
    manifest::{Manifest, NetworkProfile},
    providers::{Format, Provider},
    recipe,
    source::{capture, run, tool},
};

const CONFIG: &str =
    "profile=gcp;boot=linux-efi-direct;layout=gpt-single-esp;gcp_boot_verified=false;";
const OUTPUTS: &[&str] = &["disk.raw", "disk.raw.tar.gz", "layout.txt"];
// GCP raw image imports require a whole GiB; the ESP itself stays 128 MiB.
const DISK_BYTES: u64 = 1024 * 1024 * 1024;
const SECTOR: u64 = 512;
const ESP_SECTORS: u64 = 256 * 1024;
const ESP_START: u64 = 2048;
const EFI_TYPE: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const EFI_PATH: &str = "::/EFI/BOOT/BOOTX64.EFI";
const INITRD_PATH: &str = "::/EFI/BOOT/initrd.gz";

/// Firmware inputs for GCP's metadata-directed TDVF-v1 launch profile only.
/// The digest must come from independently approved/authenticated reference
/// material, never from an observed quote or an untrusted caller's assertion.
/// This data type does not verify Google signatures or grant firmware approval.
/// Historical measure-all-regions/TDHOB launches are not supported.
pub struct Inputs {
    pub firmware: Vec<u8>,
    pub firmware_sha384: [u8; 48],
    /// Explicit approved boot configuration, not inferred from a quote/log.
    /// The current candidate profile requires the EFI TCG2 protocol absent;
    /// disabling a vTPM alone is not proof that firmware exposes no TCG2.
    pub tcg2_present: bool,
    /// Exact EFI `LoadOptions` bytes, before stub quirks, including any terminator.
    /// Empty means explicitly no options, not an unknown value.
    pub load_options: Vec<u8>,
    /// Optional diagnostic original `fw_cfg` buffers for AML/loader inspection.
    /// The Google-in-TCB `bind_image` policy does not require or inspect them.
    /// The full-log diagnostic binds all three original digests to the Quote;
    /// restricted inspection alone does not authenticate these supplied bytes.
    /// None means no diagnostic originals, not absence of ACPI on the platform.
    pub acpi: Option<Acpi>,
}

/// A configured GCP build, selected before native recipe preparation.
#[derive(Debug)]
pub struct Gcp {
    format: Format,
}

impl Gcp {
    /// Derive only artifact expectations for the selected Google-in-TCB profile.
    /// Firmware comes from Google's fixed, digest-addressed public artifact,
    /// never from a Quote or a user-provided policy file.
    ///
    /// # Errors
    /// Rejects corrupt receipts, firmware hashes and unsupported disk layouts.
    pub fn expected(&self, image: &Dependency, cache: &Path) -> Result<Expected> {
        use auxiliary::expected::{FIRMWARE_SHA384, PROFILE};
        image.expect("gcp-assembly")?;
        image.recheck()?;
        let path = firmware::acquire(cache)?;
        let firmware = crate::cache::read_bounded(&path, 16 * 1024 * 1024)?;
        ensure!(
            format!("{:x}", Sha384::digest(&firmware)) == FIRMWARE_SHA384,
            "GCP firmware SHA-384 mismatch"
        );
        // Fixed reviewed no-TCG2, empty LoadOptions boot profile. RTMR0 remains
        // Google's platform trust boundary, not an invented expected register.
        let boot = boot::reconstruct(&image.file("disk.raw")?, &[])?;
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

    /// Selects the evidence contract, not the host's quote generation version.
    ///
    /// # Errors
    /// Rejects SNP: its kernel, INIT, runtime and launch-measurement recipe are
    /// not implemented by the existing TDX image configuration.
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

    fn requirements(
        &self,
        manifest: &Manifest,
        target: crate::Target,
    ) -> Result<Vec<Requirements>> {
        let mut requirements = build::requirements(manifest, target)?;
        requirements.push(Requirements::of::<GcpAssembly>(&())?);
        Ok(requirements)
    }

    fn build(&self, manifest: &Manifest, context: &BuildContext) -> Result<Dependency> {
        let native = build::native(manifest, context, "gcp")?;
        ensure!(
            Assembly::target(&native)? == context.target,
            "native assembly target differs from GCP request"
        );
        let component = GcpAssembly::new(native)?;
        let path = components::build(&component, context)?;
        Dependency::open(component.name(), path)
    }

    fn measurements(&self, image: &Dependency, inputs: &Inputs) -> Result<Measurements> {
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
        let [rtmr1, rtmr2] = boot::reconstruct(&image.file("disk.raw")?, &inputs.load_options)?;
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
        // Inspection is not authentication. In particular do not copy an
        // observed/replayed RTMR0 into independently expected Measurements.
        // The native verifier still requires complete independent expectations;
        // bind_image implements the Google-in-TCB policy; bind_evidence remains
        // an optional full-log diagnostic. This all-register reconstruction API
        // is not the selected policy interface and must not manufacture RTMR0.
        bail!(
            "GCP {} MRTD {mrtd:02x?}, RTMR1 {rtmr1:02x?}, RTMR2 {rtmr2:02x?} reconstructed; \
             restricted ACPI inspection {acpi:02x?}; Google firmware and platform provisioning are in the TCB; \
             use Gcp::bind_image instead of all-register measurement reconstruction",
            self.format.as_str()
        )
    }
}

struct GcpAssembly {
    native: Dependency,
    target: crate::Target,
    network_profile: NetworkProfile,
    source_hash: String,
}

impl GcpAssembly {
    fn new(native: Dependency) -> Result<Self> {
        native.expect("assembly")?;
        native.file("bzImage")?;
        native.file("initrd.gz")?;
        let mut hash = Sha256::new();
        let target = Assembly::target(&native)?;
        recipe::hash_field(&mut hash, b"nodekit:gcp-assembly:v6");
        recipe::hash_field(&mut hash, target.as_str().as_bytes());
        recipe::hash_field(&mut hash, native.key().as_bytes());
        recipe::hash_field(&mut hash, native.payload_hash()?.as_bytes());
        Ok(Self {
            network_profile: Assembly::network_profile(&native)?,
            target,
            native,
            source_hash: format!("{:x}", hash.finalize()),
        })
    }

    fn layout(&self) -> Result<String> {
        Ok(format!(
            "profile=gcp\nboot=linux-efi-direct\ngcp_boot_verified=false\nsecure_boot_signed=false\nroot=ext4-initrd-ram0\ntarget={}\nnetwork_profile={}\nnetwork_verified=false\nefi_sha256={}\ninitrd_sha256={}\ndisk_bytes={DISK_BYTES}\narchive=oldgnu-sparse,gzip-n-9\nesp_start={ESP_START}\nesp_sectors={ESP_SECTORS}\n",
            self.target.as_str(),
            self.network_profile.as_str(),
            recipe::sha256(&self.native.read("bzImage")?),
            recipe::sha256(&self.native.read("initrd.gz")?)
        ))
    }

    fn pack(&self, work: &Path, staging: &Path) -> Result<()> {
        self.native.recheck()?;
        pack_disk(
            &self.native.file("bzImage")?,
            &self.native.file("initrd.gz")?,
            work,
            &staging.join("disk.raw"),
        )?;
        fs::write(staging.join("layout.txt"), self.layout()?)?;
        pack_archive(staging, work)?;
        for output in OUTPUTS {
            fs::set_permissions(staging.join(output), fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    }
}

fn pack_disk(efi: &Path, initrd: &Path, work: &Path, disk: &Path) -> Result<()> {
    let digest = format!(
        "{}:{}",
        recipe::sha256(&fs::read(efi)?),
        recipe::sha256(&fs::read(initrd)?)
    );
    let disk_id = guid(&format!("disk:{digest}"));
    let partition_id = guid(&format!("esp:{digest}"));
    let temp = tempfile::Builder::new().prefix("gcp-").tempdir_in(work)?;
    let esp = temp.path().join("esp.img");
    File::create_new(&esp)?.set_len(ESP_SECTORS * SECTOR)?;
    run(tool("/usr/sbin/mkfs.fat")
        .args(["--invariant", "-F", "32", "-n", "NODEKIT_EFI"])
        .arg(&esp))?;
    for directory in ["::/EFI", "::/EFI/BOOT"] {
        run(tool("mmd")
            .env("SOURCE_DATE_EPOCH", "315532800")
            .arg("-i")
            .arg(&esp)
            .arg(directory))?;
    }
    // Consume both completed producers unchanged; no wrapper or kernel rebuild.
    for (source, destination) in [(efi, EFI_PATH), (initrd, INITRD_PATH)] {
        run(tool("mcopy")
            .env("SOURCE_DATE_EPOCH", "315532800")
            .arg("-i")
            .arg(&esp)
            .arg(source)
            .arg(destination))?;
    }

    File::create_new(disk)?.set_len(DISK_BYTES)?;
    let table = format!(
        "label: gpt\nlabel-id: {disk_id}\nunit: sectors\nsector-size: 512\n\nstart={ESP_START}, size={ESP_SECTORS}, type={EFI_TYPE}, uuid={partition_id}, name=EFI\n"
    );
    let mut sfdisk = tool("/usr/sbin/sfdisk")
        .arg(disk)
        .stdin(Stdio::piped())
        .spawn()
        .context("start sfdisk")?;
    sfdisk
        .stdin
        .take()
        .context("open sfdisk stdin")?
        .write_all(table.as_bytes())?;
    ensure!(sfdisk.wait()?.success(), "sfdisk failed to write GPT");
    run(tool("dd")
        .arg(format!("if={}", esp.display()))
        .arg(format!("of={}", disk.display()))
        .args(["bs=512", "conv=notrunc,sparse", "status=none"])
        .arg(format!("seek={ESP_START}")))?;
    Ok(())
}

fn guid(input: &str) -> String {
    let hash = recipe::sha256(input.as_bytes());
    format!(
        "{}-{}-8{}-8{}-{}",
        &hash[..8],
        &hash[8..12],
        &hash[13..16],
        &hash[17..20],
        &hash[20..32]
    )
}

impl Component for GcpAssembly {
    type Pins = ();

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![("image/src/providers/gcp/mod.rs", include_bytes!("mod.rs"))]
    }

    fn name(&self) -> &'static str {
        "gcp-assembly"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::components(env!("CARGO_PKG_VERSION").into(), self.source_hash.clone())
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        OUTPUTS
    }

    fn compile(&self, _: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        self.pack(work, staging)?;
        Ok(crate::tree::EPOCH)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        self.native.recheck()?;
        let disk_path = root.join("disk.raw");
        let disk = File::open(&disk_path)?;
        ensure!(disk.metadata()?.len() == DISK_BYTES, "wrong GCP disk size");
        let mut signature = [0u8; 8];
        disk.read_exact_at(&mut signature, SECTOR)?;
        ensure!(&signature == b"EFI PART", "invalid GPT header");
        let dump = capture(tool("/usr/sbin/sfdisk").arg("--dump").arg(&disk_path))?;
        ensure!(dump.contains("label: gpt"), "GCP disk has no GPT label");
        ensure!(
            fs::read_to_string(root.join("layout.txt"))? == self.layout()?,
            "GCP layout mismatch"
        );
        for (path, native) in [(EFI_PATH, "bzImage"), (INITRD_PATH, "initrd.gz")] {
            ensure!(
                extract_payload(&disk_path, path)? == self.native.read(native)?,
                "ESP payload differs from native assembly: {native}"
            );
        }
        verify_archive(root)?;
        Ok(())
    }
}

fn pack_archive(root: &Path, work: &Path) -> Result<()> {
    let temp = tempfile::tempdir_in(work)?;
    let tar = temp.path().join("disk.tar");
    run(tool("tar")
        .args([
            "--format=oldgnu",
            "--sparse",
            "--mtime=@1",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--mode=0644",
            "-cf",
        ])
        .arg(&tar)
        .arg("-C")
        .arg(root)
        .arg("disk.raw"))?;
    run(tool("gzip")
        .args(["-n", "-9", "-c"])
        .arg(tar)
        .stdout(File::create_new(root.join("disk.raw.tar.gz"))?))?;
    Ok(())
}

fn verify_archive(root: &Path) -> Result<()> {
    let archive = root.join("disk.raw.tar.gz");
    ensure!(
        capture(tool("tar").arg("-tzf").arg(&archive))? == "disk.raw\n",
        "unexpected GCP archive entries"
    );
    let temp = tempfile::tempdir()?;
    run(tool("tar")
        .args([
            "--extract",
            "--gzip",
            "--no-same-owner",
            "--no-same-permissions",
            "--file",
        ])
        .arg(archive)
        .arg("--directory")
        .arg(temp.path())
        .arg("disk.raw"))?;
    let extracted = crate::components::file_hash(&temp.path().join("disk.raw"))?;
    let raw = crate::components::file_hash(&root.join("disk.raw"))?;
    ensure!(
        extracted.bytes == DISK_BYTES && extracted.sha256 == raw.sha256,
        "GCP archive differs from disk.raw"
    );
    Ok(())
}

fn extract_payload(disk: &Path, path: &str) -> Result<Vec<u8>> {
    let temp = tempfile::tempdir()?;
    let extracted = temp.path().join("nodekit.efi");
    run(tool("mcopy")
        .arg("-i")
        .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
        .arg(path)
        .arg(&extracted))?;
    ensure!(
        fs::metadata(&extracted)?.len() <= ESP_SECTORS * SECTOR,
        "extracted ESP payload exceeds partition bound"
    );
    Ok(fs::read(extracted)?)
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp.rs"]
mod tests;
