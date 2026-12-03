use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Result, ensure};

use super::{BuildContext, Component, Dependency, RecipeInput, SourceIdentity, check_config};
use crate::{
    manifest::{NetworkProfile, SourcePins},
    source::{self, capture, run, tool},
};

const CONFIG: &str = include_str!("../../config/kernel.config");
// The producer fixes boot policy, not root contents. EFI packaging never rebuilds it.
pub const CMDLINE: &str = "console=ttyS0 random.trust_cpu=on random.trust_bootloader=off initrd=/EFI/BOOT/initrd.gz root=/dev/ram0 rootfstype=ext4 rw init=/init";

pub struct Kernel<'a>(pub &'a SourcePins, pub NetworkProfile);

impl Kernel<'_> {
    pub fn image(output: &Dependency) -> Result<Vec<u8>> {
        output.expect("kernel")?;
        output.read("bzImage")
    }
}

impl Component for Kernel<'_> {
    type Pins = SourcePins;

    fn validate_pins(pin: &SourcePins) -> Result<()> {
        ensure!(
            pin.version.starts_with("6.18."),
            "the current kernel recipe supports the 6.18 LTS series only"
        );
        Ok(())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/kernel.rs",
                include_bytes!("kernel.rs"),
            ),
            ("image/src/components/mod.rs", include_bytes!("mod.rs")),
            ("image/src/efi.rs", include_bytes!("../efi.rs")),
        ]
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[(
            "image/config/kernel.config",
            include_bytes!("../../config/kernel.config"),
        )]
    }

    fn name(&self) -> &'static str {
        "kernel"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::archive(self.0)
    }

    fn config(&self) -> &'static str {
        match self.1 {
            NetworkProfile::Static => CONFIG,
            NetworkProfile::Dhcp => concat!(
                include_str!("../../config/kernel.config"),
                "\n# DHCP/ARP sockets and dhcpcd PID-file flock; renewal stays in dhcpcd.\nCONFIG_PACKET=y\nCONFIG_FILE_LOCKING=y\n"
            ),
        }
    }

    fn outputs(&self) -> &'static [&'static str] {
        &["bzImage", "vmlinux", "System.map", "config"]
    }

    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        let version = &self.0.version;
        let (tree, epoch) = source::prepare(
            &context.cache,
            work,
            self.0,
            &format!("https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{version}.tar.xz"),
            &format!("linux-{version}"),
        )?;
        // With WRITE_MOUNTED=n, the RAM writer must really close before ext4
        // claims the device. Upstream fput queues work until userspace resume.
        let initrd = tree.join("init/do_mounts_rd.c");
        fs::write(
            &initrd,
            finish_initrd_writes(&fs::read_to_string(&initrd)?)?,
        )?;
        let output = work.join("build");
        fs::create_dir_all(&output)?;
        let builder = Builder {
            config: self.config().into(),
            tree,
            output,
            compiler: context.compiler.clone(),
            epoch,
            timestamp: capture(
                tool("date")
                    .args(["--utc", "--date"])
                    .arg(format!("@{epoch}"))
                    .arg("+%a %b %e %T UTC %Y"),
            )?
            .trim()
            .into(),
        };
        builder.compile()?;
        let release = capture(builder.make().args(["-s", "kernelrelease"]))?;
        ensure!(
            release.trim() == version,
            "unexpected kernel release: {release}"
        );
        for (name, relative) in [
            ("bzImage", "arch/x86/boot/bzImage"),
            ("vmlinux", "vmlinux"),
            ("System.map", "System.map"),
            ("config", ".config"),
        ] {
            fs::copy(builder.output.join(relative), staging.join(name))?;
        }
        Ok(epoch)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        let mut elf = [0u8; 64];
        File::open(root.join("vmlinux"))?.read_exact(&mut elf)?;
        let mut boot = [0u8; 0x238];
        File::open(root.join("bzImage"))?.read_exact(&mut boot)?;
        check_headers(&elf, &boot)?;
        let image = fs::read(root.join("bzImage"))?;
        crate::efi::verify(&image, &image)?;
        let config = fs::read_to_string(root.join("config"))?;
        check_config(self.config(), &config)?;
        ensure!(
            super::config_values(&config)?["CONFIG_CMDLINE"] == format!("\"{CMDLINE}\""),
            "kernel boot policy mismatch"
        );
        let map = fs::read_to_string(root.join("System.map"))?;
        for symbol in ["_text", "initrd_load", "rd_load_image", "ext4_fill_super"] {
            ensure!(
                map.lines()
                    .any(|line| line.ends_with(&format!(" {symbol}"))),
                "missing kernel symbol: {symbol}"
            );
        }
        Ok(())
    }
}

fn finish_initrd_writes(source: &str) -> Result<String> {
    let before = "\tfput(out_file);\nout:\n";
    ensure!(
        source.matches(before).count() == 1,
        "initrd close site changed upstream"
    );
    Ok(source.replacen(before,
        "\tfput(out_file);\n\t/* Finish the RAM writer before a filesystem claims the device. */\n\tinit_flush_fput();\nout:\n", 1))
}

struct Builder {
    config: String,
    tree: PathBuf,
    output: PathBuf,
    compiler: String,
    epoch: u64,
    timestamp: String,
}

impl Builder {
    fn make(&self) -> Command {
        let mut command = tool("make");
        command.arg("-C").arg(&self.tree)
            .arg(format!("O={}", self.output.display()))
            .arg("ARCH=x86")
            .arg(format!("CC={}", self.compiler))
            .arg(format!("HOSTCC={}", self.compiler))
            .arg("LOCALVERSION=")
            .arg(format!("KCFLAGS=-ffile-prefix-map={}=/usr/src/linux -ffile-prefix-map={}=/usr/src/linux-build", self.tree.display(), self.output.display()))
            .env("KCONFIG_WARN_UNKNOWN_SYMBOLS", "1").env("KCONFIG_WERROR", "1")
            .env("KBUILD_BUILD_USER", "nodekit").env("KBUILD_BUILD_HOST", "image")
            .env("KBUILD_BUILD_VERSION", "1").env("KBUILD_BUILD_TIMESTAMP", &self.timestamp)
            .env("SOURCE_DATE_EPOCH", self.epoch.to_string());
        command
    }

    fn compile(&self) -> Result<()> {
        let seed = self.output.join("nodekit.config");
        fs::write(&seed, &self.config)?;
        run(self
            .make()
            .env("KCONFIG_ALLCONFIG", &seed)
            .arg("allnoconfig"))?;
        run(self.make().arg("olddefconfig"))?;
        check_config(
            &self.config,
            &fs::read_to_string(self.output.join(".config"))?,
        )?;
        let jobs = std::thread::available_parallelism()?.get();
        println!(
            "Building kernel with {jobs} jobs; SOURCE_DATE_EPOCH={}",
            self.epoch
        );
        run(self.make().arg(format!("-j{jobs}")).arg("bzImage"))?;
        check_config(
            &self.config,
            &fs::read_to_string(self.output.join(".config"))?,
        )?;
        Ok(())
    }
}

fn check_headers(elf: &[u8; 64], boot: &[u8; 0x238]) -> Result<()> {
    ensure!(
        &elf[..6] == b"\x7fELF\x02\x01" && elf[18..20] == [62, 0],
        "vmlinux is not x86_64 ELF"
    );
    ensure!(
        boot[0x1fe..0x200] == [0x55, 0xaa]
            && &boot[0x202..0x206] == b"HdrS"
            && boot[0x236] & 1 == 1,
        "bzImage is not a 64-bit Linux boot image"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_ext4_root_has_fixed_policy_without_a_root_payload() {
        let values = super::super::config_values(CONFIG).unwrap();
        assert_eq!(values["CONFIG_CMDLINE"], format!("\"{CMDLINE}\""));
        assert_eq!(values["CONFIG_INITRAMFS_SOURCE"], "\"\"");
        assert_eq!(values["CONFIG_CMDLINE_OVERRIDE"], "y");
        assert_eq!(values["CONFIG_BLK_DEV_RAM_SIZE"], "262144");
        assert_eq!(values["CONFIG_USER_NS"], "y");
        assert_eq!(values["CONFIG_TUN"], "y");
        assert_eq!(values["CONFIG_UNIX98_PTYS"], "y");
        // Pinned OpenSSL's UDP fixture requires AF_INET6 socket creation even
        // when an isolated builder has no IPv6 uplink. Do not skip its tests.
        assert_eq!(values["CONFIG_IPV6"], "y");
        assert_eq!(values["CONFIG_IPV6_SIT"], "n");
        assert_eq!(values["CONFIG_IPV6_TUNNEL"], "n");
        assert_eq!(values["CONFIG_SWAP"], "n");
        assert_eq!(values["CONFIG_EXT4_FS"], "y");
        assert!(!CONFIG.contains("CONFIG_INITRAMFS_FORCE=y"));
    }

    #[test]
    fn initrd_close_barrier_is_exact_and_does_not_relax_write_protection() {
        let site = "\tfput(out_file);\nout:\n";
        let patched = finish_initrd_writes(site).unwrap();
        assert!(patched.contains("fput(out_file);\n\t/* Finish the RAM writer before a filesystem claims the device. */\n\tinit_flush_fput();\nout:"));
        for changed in ["unrecognized source", &site.repeat(2), &patched] {
            assert!(finish_initrd_writes(changed).is_err());
        }
        assert!(CONFIG.contains("CONFIG_BLK_DEV_WRITE_MOUNTED=n"));
    }

    #[test]
    fn rejects_non_kernel_binaries() {
        let mut elf = [0; 64];
        let mut boot = [0; 0x238];
        assert!(check_headers(&elf, &boot).is_err());
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 62;
        boot[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
        boot[0x202..0x206].copy_from_slice(b"HdrS");
        boot[0x236] = 1;
        check_headers(&elf, &boot).unwrap();
        elf[18] = 183;
        assert!(check_headers(&elf, &boot).is_err());
    }
}
