//! BEGIN TEMP GCP UEFI PROFILE. Only disk packaging is platform-specific;
//! native Assembly owns the UKI and remains useful without this module.
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    os::unix::fs::{FileExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::{
    assembly::Assembly,
    components::{BuildContext, Component, Dependency, RecipeInput, SourceIdentity},
    manifest::NetworkProfile,
    recipe,
    source::{capture, run, tool},
};

const CONFIG: &str =
    "profile=gcp-uefi;boot=uki-direct;layout=gpt-single-esp;gcp_boot_verified=false;";
const OUTPUTS: &[&str] = &["disk.raw", "disk.raw.tar.gz", "layout.txt"];
// GCP raw image imports require a whole GiB; the ESP itself stays 128 MiB.
const DISK_BYTES: u64 = 1024 * 1024 * 1024;
const SECTOR: u64 = 512;
const ESP_SECTORS: u64 = 256 * 1024;
const ESP_START: u64 = 2048;
const EFI_TYPE: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const EFI_PATH: &str = "::/EFI/BOOT/BOOTX64.EFI";

pub struct GcpUefiAssembly {
    native: Dependency,
    network_profile: NetworkProfile,
    source_hash: String,
}

impl GcpUefiAssembly {
    pub fn new(native: PathBuf) -> Result<Self> {
        let native = Dependency::open("assembly", native)?;
        native.file("nodekit.efi")?;
        let mut hash = Sha256::new();
        recipe::hash_field(&mut hash, b"nodekit:gcp-uefi-assembly:v3");
        recipe::hash_field(&mut hash, native.key().as_bytes());
        recipe::hash_field(&mut hash, native.payload_hash()?.as_bytes());
        Ok(Self {
            network_profile: Assembly::network_profile(&native)?,
            native,
            source_hash: format!("{:x}", hash.finalize()),
        })
    }

    fn layout(&self) -> Result<String> {
        Ok(format!(
            "profile=gcp-uefi\nboot=uki-direct\ngcp_boot_verified=false\nsecure_boot_signed=false\nroot=initramfs\nnetwork_profile={}\nnetwork_verified=false\nuki_sha256={}\ndisk_bytes={DISK_BYTES}\narchive=oldgnu-sparse,gzip-n-9\nesp_start={ESP_START}\nesp_sectors={ESP_SECTORS}\n",
            self.network_profile.as_str(),
            recipe::sha256(&self.native.read("nodekit.efi")?)
        ))
    }

    fn pack(&self, work: &Path, staging: &Path) -> Result<()> {
        self.native.recheck()?;
        pack_disk(
            &self.native.file("nodekit.efi")?,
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

fn pack_disk(uki: &Path, work: &Path, disk: &Path) -> Result<()> {
    let digest = recipe::sha256(&fs::read(uki)?);
    let disk_id = guid(&format!("disk:{digest}"));
    let partition_id = guid(&format!("esp:{digest}"));
    let temp = tempfile::Builder::new()
        .prefix("gcp-uefi-")
        .tempdir_in(work)?;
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
    // Exact native UKI bytes, not systemd-boot plus a second set of payloads.
    run(tool("mcopy")
        .env("SOURCE_DATE_EPOCH", "315532800")
        .arg("-i")
        .arg(&esp)
        .arg(uki)
        .arg(EFI_PATH))?;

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

impl Component for GcpUefiAssembly {
    type Pins = ();

    fn dependencies((): &Self::Pins) -> Result<BTreeMap<String, String>> {
        Ok(BTreeMap::new())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![("image/src/gcp_uefi.rs", include_bytes!("gcp_uefi.rs"))]
    }

    fn name(&self) -> &'static str {
        "gcp-uefi-assembly"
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
        ensure!(
            extract_uki(&disk_path)? == self.native.read("nodekit.efi")?,
            "ESP UKI differs from native assembly"
        );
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

fn extract_uki(disk: &Path) -> Result<Vec<u8>> {
    let temp = tempfile::tempdir()?;
    let extracted = temp.path().join("nodekit.efi");
    run(tool("mcopy")
        .arg("-i")
        .arg(format!("{}@@{}", disk.display(), ESP_START * SECTOR))
        .arg(EFI_PATH)
        .arg(&extracted))?;
    Ok(fs::read(extracted)?)
}

#[cfg(test)]
#[path = "../../tests/image/gcp_uefi.rs"]
mod tests;
