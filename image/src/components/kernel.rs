use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

use super::{BuildContext, Component, Dependency, RecipeInput, SourceIdentity, check_config};
use crate::{
    manifest::{NetworkProfile, SourcePins},
    recipe,
    source::{self, capture, run, tool},
};

const CONFIG: &str = include_str!("../../config/kernel.config");

pub struct Kernel<'a>(pub &'a SourcePins, pub NetworkProfile);

impl Kernel<'_> {
    pub fn image(output: &Dependency) -> Result<Vec<u8>> {
        output.expect("kernel")?;
        output.read("bzImage")
    }

    pub fn archive(output: &Dependency, spec: &Path, epoch: u64, destination: &Path) -> Result<()> {
        output.expect("kernel")?;
        let generator = output.file("gen_init_cpio")?;
        run(tool(generator.to_str().context("non-UTF8 generator path")?)
            .args(["-t", &epoch.to_string()])
            .arg(spec)
            .stdout(File::create_new(destination)?))
    }
}

impl Component for Kernel<'_> {
    type Pins = SourcePins;

    fn dependencies(pin: &SourcePins) -> Result<BTreeMap<String, String>> {
        ensure!(
            pin.version.starts_with("6.18."),
            "the current kernel recipe supports the 6.18 LTS series only"
        );
        recipe::require_exact(
            &pin.dependencies,
            // OpenSSL headers and pkg-config are supplied by the pinned image.
            &["bc", "bison", "flex", "libelf-dev"],
            "kernel dependencies",
        )?;
        Ok(pin.dependencies.clone())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/kernel.rs",
                include_bytes!("kernel.rs"),
            ),
            ("image/src/components/mod.rs", include_bytes!("mod.rs")),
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
                "\n# DHCP/ARP sockets and dhcpcd PID-file flock; renewal stays in dhcpcd.\nCONFIG_PACKET=y\nCONFIG_FILE_LOCKING=y\n",
            ),
        }
    }

    fn outputs(&self) -> &'static [&'static str] {
        &[
            "bzImage",
            "vmlinux",
            "System.map",
            "config",
            "gen_init_cpio",
        ]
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
        let output = work.join("build");
        fs::create_dir_all(&output)?;
        let builder = Builder {
            config: self.config(),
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
        // Host-only archive writer from the same verified Linux source. This
        // standalone upstream tool does not depend on a configured guest image.
        fs::create_dir_all(builder.output.join("usr"))?;
        run(tool(&format!("/usr/bin/{}", context.compiler))
            .args([
                "-O2",
                "-Wall",
                "-Werror",
                "-Wmissing-prototypes",
                "-Wstrict-prototypes",
            ])
            .arg(format!(
                "-ffile-prefix-map={}=/usr/src/linux",
                builder.tree.display()
            ))
            .arg(builder.tree.join("usr/gen_init_cpio.c"))
            .arg("-o")
            .arg(builder.output.join("usr/gen_init_cpio")))?;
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
            ("gen_init_cpio", "usr/gen_init_cpio"),
        ] {
            fs::copy(builder.output.join(relative), staging.join(name))?;
        }
        fs::set_permissions(
            staging.join("gen_init_cpio"),
            fs::Permissions::from_mode(0o755),
        )?;
        Ok(epoch)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        let mut elf = [0u8; 64];
        File::open(root.join("vmlinux"))?.read_exact(&mut elf)?;
        let mut boot = [0u8; 0x238];
        File::open(root.join("bzImage"))?.read_exact(&mut boot)?;
        check_headers(&elf, &boot)?;
        let generator = root.join("gen_init_cpio");
        let header = fs::read(&generator)?;
        ensure!(
            header.starts_with(b"\x7fELF\x02\x01"),
            "invalid host initramfs generator"
        );
        ensure!(
            fs::metadata(&generator)?.permissions().mode() & 0o7777 == 0o755,
            "invalid generator mode"
        );
        check_config(self.config(), &fs::read_to_string(root.join("config"))?)?;
        let map = fs::read_to_string(root.join("System.map"))?;
        ensure!(
            map.lines().any(|line| line.ends_with(" _text")),
            "invalid System.map"
        );
        Ok(())
    }
}

struct Builder {
    config: &'static str,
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
            .arg(format!("CC=/usr/bin/{}", self.compiler))
            .arg(format!("HOSTCC=/usr/bin/{}", self.compiler))
            .arg("LOCALVERSION=")
            .arg(format!("KCFLAGS=-ffile-prefix-map={}=/usr/src/linux -ffile-prefix-map={}=/usr/src/linux-build", self.tree.display(), self.output.display()))
            .env("KCONFIG_WARN_UNKNOWN_SYMBOLS", "1")
            .env("KCONFIG_WERROR", "1")
            .env("KBUILD_BUILD_USER", "nodekit")
            .env("KBUILD_BUILD_HOST", "image")
            .env("KBUILD_BUILD_VERSION", "1")
            .env("KBUILD_BUILD_TIMESTAMP", &self.timestamp)
            .env("SOURCE_DATE_EPOCH", self.epoch.to_string());
        command
    }

    fn compile(&self) -> Result<()> {
        let seed = self.output.join("nodekit.config");
        fs::write(&seed, self.config)?;
        run(self
            .make()
            .env("KCONFIG_ALLCONFIG", &seed)
            .arg("allnoconfig"))?;
        run(self.make().arg("olddefconfig"))?;
        check_config(
            self.config,
            &fs::read_to_string(self.output.join(".config"))?,
        )?;
        let jobs = std::thread::available_parallelism()?.get();
        println!(
            "Building kernel with {jobs} jobs; SOURCE_DATE_EPOCH={}",
            self.epoch
        );
        run(self.make().arg(format!("-j{jobs}")).arg("bzImage"))?;
        check_config(
            self.config,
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
