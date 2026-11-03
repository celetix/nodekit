//! Pinned IPv4 lease daemon. No device plugins or external crypto libraries.
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

use super::{BuildContext, Component, Dependency, Payload, RecipeInput, SourceIdentity};
use crate::{
    elf,
    manifest::SourcePins,
    recipe,
    source::{self, capture, run, tool},
};

const OPTIONS: &[&str] = &[
    "--prefix=/usr",
    "--sbindir=/usr/sbin",
    "--libexecdir=/usr/libexec",
    "--sysconfdir=/etc",
    "--rundir=/run/dhcpcd",
    "--dbdir=/run/dhcpcd/db",
    "--enable-static",
    "--disable-privsep",
    "--disable-seccomp",
    "--disable-debug",
    "--without-dev",
    "--without-udev",
    "--without-openssl",
    "--disable-auth",
    "--disable-ipv6",
    "--disable-ipv4ll",
    "--disable-arping",
    "--disable-ntp",
    "--with-hooks=resolv.conf",
    "--with-eghooks=",
];
const CFLAGS: &str = "-O2 -fPIE -fstack-protector-strong";
const LDFLAGS: &str = "-static-pie -Wl,-z,relro,-z,now,-z,noexecstack";
const POLICY: &str = include_str!("../../config/dhcpcd.conf");
const PAYLOAD: &[(&str, u32)] = &[
    ("etc/dhcpcd.conf", 0o644),
    ("usr/libexec/dhcpcd-hooks/20-resolv.conf", 0o644),
    ("usr/libexec/dhcpcd-run-hooks", 0o755),
    ("usr/sbin/dhcpcd", 0o755),
];

pub struct Dhcpcd<'a>(pub &'a SourcePins);

impl Dhcpcd<'_> {
    pub fn payload(output: &Dependency) -> Result<Payload<'_>> {
        output.expect("dhcpcd")?;
        check_layout(&output.root().join("payload"))?;
        Ok(output.payload("payload/"))
    }
}

impl Component for Dhcpcd<'_> {
    type Pins = SourcePins;

    fn dependencies(pin: &SourcePins) -> Result<BTreeMap<String, String>> {
        ensure!(
            pin.version == "10.3.1",
            "dhcpcd recipe supports the reviewed 10.3.1 release only"
        );
        recipe::require_exact(&pin.dependencies, &[], "dhcpcd dependencies")?;
        Ok(pin.dependencies.clone())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/dhcpcd.rs",
                include_bytes!("dhcpcd.rs"),
            ),
            ("image/src/elf.rs", include_bytes!("../elf.rs")),
        ]
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[(
            "image/config/dhcpcd.conf",
            include_bytes!("../../config/dhcpcd.conf"),
        )]
    }

    fn name(&self) -> &'static str {
        "dhcpcd"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::archive(self.0)
    }

    fn config(&self) -> &'static str {
        POLICY
    }

    fn outputs(&self) -> &'static [&'static str] {
        &[
            "payload",
            "COPYING",
            "config.h",
            "config.mk",
            "build-options.txt",
        ]
    }

    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        let version = &self.0.version;
        let (tree, epoch) = source::prepare(
            &context.cache,
            work,
            self.0,
            &format!(
                "https://github.com/NetworkConfiguration/dhcpcd/releases/download/v{version}/dhcpcd-{version}.tar.xz"
            ),
            &format!("dhcpcd-{version}"),
        )?;
        let builder = Builder {
            tree,
            compiler: context.compiler.clone(),
            epoch,
        };
        run(builder.command("/bin/sh").arg("./configure").args(OPTIONS))?;
        let jobs = std::thread::available_parallelism()?.get();
        // A command-line assignment deliberately overrides configure's appended
        // -static: GCC must select rcrt1.o and static-PIE linking, not ET_EXEC.
        run(builder
            .command("make")
            .args(["-C", "src", "dhcpcd"])
            .arg(format!("-j{jobs}"))
            .arg(format!("LDFLAGS={LDFLAGS}")))?;
        run(builder
            .command("make")
            .args(["-C", "hooks", "dhcpcd-run-hooks"]))?;

        let payload = staging.join("payload");
        elf::package_static_pie(
            &builder.tree.join("src/dhcpcd"),
            &payload,
            "usr/sbin/dhcpcd",
        )?;
        // Package only the unmodified upstream runner and resolver hook. No
        // hostname/NTP/service-manager hooks, examples, config plugins or udev.
        for (source, destination) in [
            ("hooks/dhcpcd-run-hooks", "usr/libexec/dhcpcd-run-hooks"),
            (
                "hooks/20-resolv.conf",
                "usr/libexec/dhcpcd-hooks/20-resolv.conf",
            ),
        ] {
            let target = payload.join(destination);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::copy(builder.tree.join(source), target)?;
        }
        fs::create_dir_all(payload.join("etc"))?;
        fs::write(payload.join("etc/dhcpcd.conf"), POLICY)?;
        for (file, mode) in PAYLOAD {
            fs::set_permissions(payload.join(file), fs::Permissions::from_mode(*mode))?;
        }
        elf::normalize_directories(&payload)?;
        for (source, destination) in [
            ("LICENSE", "COPYING"),
            ("config.h", "config.h"),
            ("config.mk", "config.mk"),
        ] {
            fs::copy(builder.tree.join(source), staging.join(destination))?;
            fs::set_permissions(staging.join(destination), fs::Permissions::from_mode(0o644))?;
        }
        // Keep reviewable configure output, without random staging paths.
        let make = fs::read_to_string(staging.join("config.mk"))?;
        fs::write(
            staging.join("config.mk"),
            make.replace(
                builder.tree.to_str().context("non-UTF8 build path")?,
                "/usr/src/dhcpcd",
            ),
        )?;
        fs::write(staging.join("build-options.txt"), build_options())?;
        fs::set_permissions(
            staging.join("build-options.txt"),
            fs::Permissions::from_mode(0o644),
        )?;
        Ok(epoch)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        let payload = root.join("payload");
        check_layout(&payload)?;
        let binary = payload.join("usr/sbin/dhcpcd");
        elf::verify_static_pie(&binary)?;
        let output =
            capture(tool(binary.to_str().context("non-UTF8 dhcpcd path")?).arg("--version"))?;
        ensure!(
            output.lines().next() == Some(&format!("dhcpcd {}", self.0.version)),
            "dhcpcd version mismatch"
        );
        ensure!(
            output
                .lines()
                .any(|line| line == "Compiled in features: INET ARP"),
            "unexpected dhcpcd features"
        );
        ensure!(
            fs::read_to_string(payload.join("etc/dhcpcd.conf"))? == POLICY,
            "dhcpcd policy mismatch"
        );
        ensure!(
            fs::read_to_string(root.join("build-options.txt"))? == build_options(),
            "dhcpcd build policy mismatch"
        );
        let config = fs::read_to_string(root.join("config.h"))?;
        let make = fs::read_to_string(root.join("config.mk"))?;
        check_configuration(&config, &make)?;
        for name in [
            "usr/libexec/dhcpcd-run-hooks",
            "usr/libexec/dhcpcd-hooks/20-resolv.conf",
        ] {
            run(tool("/bin/sh").arg("-n").arg(payload.join(name)))?;
        }
        Ok(())
    }
}

fn check_configuration(config: &str, make: &str) -> Result<()> {
    let sources = make
        .lines()
        .filter(|line| line.starts_with("PRIVSEP_SRCS"))
        .collect::<Vec<_>>();
    ensure!(
        sources.len() == 1
            && sources[0].split_once('=').is_some_and(|(name, value)| {
                name.trim() == "PRIVSEP_SRCS" && value.trim().is_empty()
            })
            && !make.contains("-DPRIVSEP")
            && !config.contains("PRIVSEP_USER"),
        "dhcpcd must not include privilege-separation workers or their seccomp sandbox"
    );
    ensure!(
        !config.contains("PLUGIN_DEV")
            && !make.contains("LIBUDEV")
            && !make.contains("DEV_PLUGINS"),
        "unexpected dhcpcd plugin configuration"
    );
    Ok(())
}

fn build_options() -> String {
    format!(
        "{}\nCFLAGS={CFLAGS}\nLDFLAGS={LDFLAGS}\n",
        OPTIONS.join("\n")
    )
}

struct Builder {
    tree: PathBuf,
    compiler: String,
    epoch: u64,
}

impl Builder {
    fn command(&self, name: &str) -> Command {
        let mut command = tool(name);
        command
            .current_dir(&self.tree)
            .env("CC", format!("/usr/bin/{}", self.compiler))
            .env(
                "CFLAGS",
                format!(
                    "{CFLAGS} -ffile-prefix-map={}=/usr/src/dhcpcd",
                    self.tree.display()
                ),
            )
            .env("LDFLAGS", LDFLAGS)
            .env("SOURCE_DATE_EPOCH", self.epoch.to_string());
        command
    }
}

fn check_layout(root: &Path) -> Result<()> {
    fn walk(root: &Path, path: &Path, actual: &mut BTreeMap<String, u32>) -> Result<()> {
        ensure!(
            fs::symlink_metadata(path)?.is_dir(),
            "invalid dhcpcd payload directory"
        );
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                walk(root, &path, actual)?;
            } else {
                ensure!(meta.is_file(), "non-regular dhcpcd payload");
                actual.insert(
                    path.strip_prefix(root)?
                        .to_str()
                        .context("non-UTF8 payload")?
                        .into(),
                    meta.permissions().mode() & 0o7777,
                );
            }
        }
        Ok(())
    }
    let mut actual = BTreeMap::new();
    walk(root, root, &mut actual)?;
    let expected = PAYLOAD
        .iter()
        .map(|(name, mode)| ((*name).to_string(), *mode))
        .collect();
    ensure!(actual == expected, "unexpected dhcpcd payload layout");
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/image/dhcpcd.rs"]
mod tests;
