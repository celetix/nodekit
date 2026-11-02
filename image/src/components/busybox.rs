use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

use super::{
    BuildContext, Component, Dependency, EnvironmentReport, RecipeInput, SourceIdentity,
    check_config, config_values,
};
use crate::{
    elf,
    manifest::SourcePins,
    recipe,
    source::{self, capture, run, tool},
};

#[derive(Clone, Copy)]
pub enum Variant {
    Init,
    Dhcp,
    Ntpd,
}

pub struct BusyBox<'a> {
    pub pin: &'a SourcePins,
    pub variant: Variant,
}

impl BusyBox<'_> {
    pub fn program(output: &Dependency, variant: Variant) -> Result<Vec<u8>> {
        let (name, binary) = match variant {
            Variant::Init => ("busybox-init", "busybox"),
            Variant::Dhcp => ("busybox-dhcp", "busybox"),
            Variant::Ntpd => ("busybox-ntpd", "ntpd"),
        };
        output.expect(name)?;
        output.read(binary)
    }

    pub fn check_script(output: &Dependency, variant: Variant, script: &Path) -> Result<()> {
        ensure!(
            matches!(variant, Variant::Init | Variant::Dhcp),
            "variant has no shell"
        );
        Self::program(output, variant)?;
        let binary = output.file("busybox")?;
        let binary = binary.to_str().context("non-UTF8 BusyBox path")?;
        let applets = capture(tool(binary).arg("--list"))?;
        ensure!(
            applets.lines().any(|line| line == "sh"),
            "script requires BusyBox sh"
        );
        capture(tool(binary).args(["sh", "-n"]).arg(script))?;
        Ok(())
    }

    fn binary(&self) -> &'static str {
        match self.variant {
            Variant::Ntpd => "ntpd",
            _ => "busybox",
        }
    }

    fn applets(&self) -> &'static str {
        match self.variant {
            Variant::Init => {
                "chmod\nchown\nenv\nip\nkill\nmkdir\nmkfifo\nmount\npivot_root\npoweroff\nrmdir\nsh\nsleep\nstat\ntee\numount\nunshare\n"
            }
            Variant::Dhcp => "cat\nchmod\necho\nmkdir\nrm\nsh\n",
            Variant::Ntpd => "ntpd\n",
        }
    }
}

impl Component for BusyBox<'_> {
    type Pins = SourcePins;

    fn dependencies(pin: &SourcePins) -> Result<BTreeMap<String, String>> {
        ensure!(
            pin.version.starts_with("1.38."),
            "the current BusyBox recipe supports the 1.38 series only"
        );
        recipe::require_exact(
            &pin.dependencies,
            // glibc development files, bzip2 and Linux UAPI are image-provided.
            &[],
            "BusyBox dependencies",
        )?;
        Ok(pin.dependencies.clone())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/busybox.rs",
                include_bytes!("busybox.rs"),
            ),
            ("image/src/components/mod.rs", include_bytes!("mod.rs")),
            ("image/src/elf.rs", include_bytes!("../elf.rs")),
        ]
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[
            (
                "image/config/busybox/init.config",
                include_bytes!("../../config/busybox/init.config"),
            ),
            (
                "image/config/busybox/dhcp.config",
                include_bytes!("../../config/busybox/dhcp.config"),
            ),
            (
                "image/config/busybox/ntpd.config",
                include_bytes!("../../config/busybox/ntpd.config"),
            ),
        ]
    }

    fn check_environment(compiler: &str) -> Result<EnvironmentReport> {
        let mut report = capture(tool("getconf").arg("GNU_LIBC_VERSION"))?;
        ensure!(
            report.starts_with("glibc "),
            "BusyBox requires image-provided glibc"
        );
        for name in ["libc.a", "libc_nonshared.a", "rcrt1.o", "crti.o", "crtn.o"] {
            let path = capture(
                tool(&format!("/usr/bin/{compiler}")).arg(format!("-print-file-name={name}")),
            )?;
            let path = Path::new(path.trim());
            ensure!(
                path.is_absolute(),
                "compiler cannot locate glibc input: {name}"
            );
            let path = path.canonicalize()?;
            ensure!(
                path.starts_with("/usr/lib/x86_64-linux-gnu") && path.is_file(),
                "glibc input outside image library directory: {name}"
            );
            writeln!(report, "{name}={}", path.display())?;
        }
        Ok(BTreeMap::from([("busybox-glibc", report)]))
    }

    fn name(&self) -> &'static str {
        match self.variant {
            Variant::Init => "busybox-init",
            Variant::Dhcp => "busybox-dhcp",
            Variant::Ntpd => "busybox-ntpd",
        }
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::archive(self.pin)
    }

    fn config(&self) -> &'static str {
        match self.variant {
            Variant::Init => include_str!("../../config/busybox/init.config"),
            Variant::Dhcp => include_str!("../../config/busybox/dhcp.config"),
            Variant::Ntpd => include_str!("../../config/busybox/ntpd.config"),
        }
    }

    fn outputs(&self) -> &'static [&'static str] {
        match self.variant {
            Variant::Ntpd => &["ntpd", "config", "applets", "COPYING"],
            _ => &["busybox", "config", "applets", "COPYING"],
        }
    }

    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        let version = &self.pin.version;
        let (tree, epoch) = source::prepare(
            &context.cache,
            work,
            self.pin,
            &format!("https://busybox.net/downloads/busybox-{version}.tar.bz2"),
            &format!("busybox-{version}"),
        )?;
        let config = tree.join("Config.in");
        fs::write(
            &config,
            patch_static_pie_config(&fs::read_to_string(&config)?)?,
        )?;
        let flags = tree.join("Makefile.flags");
        fs::write(
            &flags,
            patch_static_pie_flags(&fs::read_to_string(&flags)?)?,
        )?;
        let ash = tree.join("shell/ash.c");
        fs::write(&ash, patch_ash_prompt(&fs::read_to_string(&ash)?)?)?;
        let output = work.join("build");
        fs::create_dir_all(&output)?;
        // GCC uses the pinned image's matching glibc and Linux UAPI headers.
        let builder = Builder {
            tree,
            output,
            compiler: context.compiler.clone(),
            epoch,
        };
        let release = capture(builder.make().args(["-s", "kernelversion"]))?;
        ensure!(
            release.trim() == version,
            "unexpected BusyBox release: {release}"
        );
        let seed = builder.output.join("nodekit.config");
        // Unlike Linux, BusyBox allnoconfig resets even KCONFIG_ALLCONFIG y
        // values. Generate the full symbol inventory first, then overlay only
        // known requested symbols and resolve it noninteractively via defconfig.
        configure(builder.make().arg("allnoconfig"))?;
        let baseline = fs::read_to_string(builder.output.join(".config"))?;
        fs::write(&seed, seed_config(&baseline, self.config())?)?;
        configure(
            builder
                .make()
                .arg(format!("KBUILD_DEFCONFIG={}", seed.display()))
                .arg("defconfig"),
        )?;
        check_config(
            self.config(),
            &fs::read_to_string(builder.output.join(".config"))?,
        )?;
        let jobs = std::thread::available_parallelism()?.get();
        println!("Building {} with {jobs} jobs", self.name());
        run(builder.make().arg(format!("-j{jobs}")).arg("busybox"))?;
        check_config(
            self.config(),
            &fs::read_to_string(builder.output.join(".config"))?,
        )?;
        let table = fs::read_to_string(builder.output.join("include/applet_tables.h"))?;
        let applets = table_applets(&table)?;
        ensure!(
            applets == self.applets(),
            "unexpected compiled applets: {applets}"
        );
        if matches!(self.variant, Variant::Ntpd) {
            ensure!(
                table.contains("#define SINGLE_APPLET_MAIN ntpd_main"),
                "ntpd is not a single-applet build"
            );
        }
        fs::copy(builder.output.join("busybox"), staging.join(self.binary()))?;
        fs::set_permissions(
            staging.join(self.binary()),
            fs::Permissions::from_mode(0o755),
        )?;
        fs::copy(builder.output.join(".config"), staging.join("config"))?;
        fs::copy(builder.tree.join("LICENSE"), staging.join("COPYING"))?;
        fs::write(staging.join("applets"), applets)?;
        Ok(epoch)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        check_config(self.config(), &fs::read_to_string(root.join("config"))?)?;
        ensure!(
            fs::read_to_string(root.join("applets"))? == self.applets(),
            "BusyBox applet inventory mismatch"
        );
        let binary = root.join(self.binary());
        ensure!(
            fs::metadata(&binary)?.permissions().mode() & 0o7777 == 0o755,
            "BusyBox must be executable, not setuid/setgid"
        );
        elf::verify_static_pie(&binary)?;
        let executable = binary.to_str().context("non-UTF8 BusyBox path")?;
        let help = tool(executable).arg("--help").output()?;
        let help_text = format!(
            "{}{}",
            String::from_utf8(help.stdout)?,
            String::from_utf8(help.stderr)?
        );
        ensure!(help.status.success(), "BusyBox help failed");
        let config = fs::read_to_string(root.join("config"))?;
        ensure!(
            config
                .lines()
                .any(|line| line == format!("# Busybox version: {}", self.pin.version)),
            "BusyBox config version mismatch"
        );
        if matches!(self.variant, Variant::Ntpd) {
            ensure!(
                help_text.contains("Usage: ntpd"),
                "wrong standalone ntpd entrypoint"
            );
        } else {
            ensure!(
                help_text.contains(&format!("BusyBox v{}", self.pin.version)),
                "BusyBox version/help mismatch"
            );
            ensure!(
                capture(tool(executable).arg("--list"))? == self.applets(),
                "BusyBox dispatcher exposes unexpected applets"
            );
            if matches!(self.variant, Variant::Init | Variant::Dhcp) {
                let shell = capture(tool(executable).args([
                    "sh",
                    "-c",
                    "set -eu; [ 2 -eq 2 ]; printf 'shell-ok\\n'; (exit 0) & child=$!; wait \"$child\"",
                ]))?;
                ensure!(shell == "shell-ok\n", "BusyBox shell smoke test failed");
            }
        }
        Ok(())
    }
}

struct Builder {
    tree: PathBuf,
    output: PathBuf,
    compiler: String,
    epoch: u64,
}

impl Builder {
    fn make(&self) -> Command {
        let mut command = tool("make");
        command.arg("-C").arg(&self.tree).arg(format!("O={}", self.output.display()))
            .arg("ARCH=x86_64")
            .arg(format!("CC=/usr/bin/{}", self.compiler))
            .arg(format!("HOSTCC=/usr/bin/{}", self.compiler))
            .arg(format!("CONFIG_EXTRA_CFLAGS=-ffile-prefix-map={}=/usr/src/busybox -ffile-prefix-map={}=/usr/src/busybox-build", self.tree.display(), self.output.display()))
            .env("KCONFIG_NOTIMESTAMP", "1")
            .env("SOURCE_DATE_EPOCH", self.epoch.to_string());
        command
    }
}

fn patch_static_pie_config(source: &str) -> Result<String> {
    const OLD: &str = "config PIE\n\tbool \"Build position independent executable\"\n\tdefault n\n\tdepends on !STATIC\n";
    const NEW: &str = "config PIE\n\tbool \"Build position independent executable\"\n\tdefault n\n\t# nodekit, 2026-11-02: allow STATIC + PIE with the pinned GNU toolchain.\n";
    ensure!(
        source.matches(OLD).count() == 1,
        "BusyBox static PIE Kconfig patch preimage mismatch"
    );
    Ok(source.replace(OLD, NEW))
}

fn patch_static_pie_flags(source: &str) -> Result<String> {
    const OLD: &str = "ifeq ($(CONFIG_STATIC),y)\nCFLAGS_busybox += -static\nPKG_CONFIG_FLAGS += --static\nendif\n\nifeq ($(CONFIG_PIE),y)\nCFLAGS_busybox += $(ARCH_PIE)\nCFLAGS += $(ARCH_FPIE)\nendif\n";
    const NEW: &str = "# nodekit, 2026-11-02: static PIE needs its own GCC link mode, not -static -pie.\nifeq ($(CONFIG_STATIC),y)\nifeq ($(CONFIG_PIE),y)\nCFLAGS_busybox += -static-pie\nelse\nCFLAGS_busybox += -static\nendif\nPKG_CONFIG_FLAGS += --static\nendif\n\nifeq ($(CONFIG_PIE),y)\nifneq ($(CONFIG_STATIC),y)\nCFLAGS_busybox += $(ARCH_PIE)\nendif\nCFLAGS += $(ARCH_FPIE)\nendif\n";
    ensure!(
        source.matches(OLD).count() == 1,
        "BusyBox static PIE flags patch preimage mismatch"
    );
    Ok(source.replace(OLD, NEW))
}

// Fixed downstream patch, applied only to a freshly extracted verified archive.
// Do not hide the upstream typo by enabling prompt editing or suppressing warnings.
fn patch_ash_prompt(source: &str) -> Result<String> {
    const OLD: &str = "\tif (!get_cached_euid(&groupinfo.euid));\n\t\tvps1.var_text = \"PS1=# \";";
    const NEW: &str = "\t/* nodekit, 2026-11-01: remove the stray semicolon after the uid test. */\n\tif (!get_cached_euid(&groupinfo.euid))\n\t\tvps1.var_text = \"PS1=# \";";
    ensure!(
        source.matches(OLD).count() == 1,
        "BusyBox ash prompt patch preimage mismatch"
    );
    Ok(source.replace(OLD, NEW))
}

fn configure(command: &mut Command) -> Result<()> {
    // This older Kconfig does not fail on diagnostics by itself.
    let output = command.output()?;
    let diagnostics = String::from_utf8(output.stderr)?;
    ensure!(
        output.status.success() && diagnostics.trim().is_empty(),
        "BusyBox Kconfig failed or warned:\n{diagnostics}"
    );
    Ok(())
}

fn seed_config(baseline: &str, requested: &str) -> Result<String> {
    let mut values = config_values(baseline)?;
    // Also reset allnoconfig's default choice selections (notably sh=ash).
    // Mandatory/internal symbols are re-resolved by Kconfig, not invented here.
    for value in values.values_mut() {
        if value == "y" {
            *value = "n".into();
        }
    }
    for (name, value) in config_values(requested)? {
        ensure!(
            values.contains_key(&name),
            "unknown BusyBox config symbol: {name}"
        );
        values.insert(name, value);
    }
    let mut text = String::new();
    for (name, value) in values {
        if value == "n" {
            writeln!(&mut text, "# {name} is not set")?;
        } else {
            writeln!(&mut text, "{name}={value}")?;
        }
    }
    Ok(text)
}

fn table_applets(table: &str) -> Result<String> {
    let (_, names) = table
        .split_once("const char applet_names[] ALIGN1 = \"\"\n")
        .context("missing applet table")?;
    let (names, _) = names
        .split_once(";\n")
        .context("unterminated applet table")?;
    let mut list = String::new();
    for line in names.lines() {
        let name = line
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix("\" \"\\0\""))
            .context("invalid applet name")?;
        list.push_str(name);
        list.push('\n');
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    #[test]
    fn variants_have_distinct_configs_names_and_outputs() {
        let manifest = Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        for variant in [Variant::Init, Variant::Dhcp, Variant::Ntpd] {
            let build = BusyBox {
                pin: &manifest.components.busybox,
                variant,
            };
            config_values(build.config()).unwrap();
            assert!(build.config().contains("CONFIG_STATIC=y"));
            assert!(build.config().contains("CONFIG_STATIC_LIBGCC=y"));
            assert!(build.config().contains("CONFIG_PIE=y"));
            assert!(BusyBox::dependencies(build.pin).unwrap().is_empty());
            assert!(build.outputs().contains(&build.binary()));
            assert!(!build.applets().contains("modprobe"));
            assert!(!build.applets().contains("ash\n"));
        }
    }

    #[test]
    fn service_dhcp_shell_has_no_init_or_supervisor_tools() {
        let manifest = Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        let producer = |variant| BusyBox {
            pin: &manifest.components.busybox,
            variant,
        };
        let setup = producer(Variant::Init);
        let tools = producer(Variant::Dhcp);
        assert_eq!(tools.applets(), "cat\nchmod\necho\nmkdir\nrm\nsh\n");
        for applet in [
            "mount",
            "umount",
            "pivot_root",
            "unshare",
            "ip",
            "chown",
            "mkfifo",
            "rmdir",
            "env",
            "kill",
            "poweroff",
            "sleep",
            "stat",
            "tee",
        ] {
            assert!(setup.applets().lines().any(|name| name == applet));
            assert!(!tools.applets().lines().any(|name| name == applet));
        }
        for flag in ["CONFIG_ENV=y", "CONFIG_TEE=y"] {
            assert!(!tools.config().contains(flag));
        }
    }

    #[test]
    fn uses_image_gcc_without_musl_wrapper_or_foreign_uapi_overlay() {
        let builder = Builder {
            tree: "/source".into(),
            output: "/build".into(),
            compiler: "gcc-14".into(),
            epoch: 1,
        };
        let command = builder.make();
        let args = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(args.contains(&"CC=/usr/bin/gcc-14"));
        assert!(args.contains(&"HOSTCC=/usr/bin/gcc-14"));
        assert!(args.contains(&"CONFIG_EXTRA_CFLAGS=-ffile-prefix-map=/source=/usr/src/busybox -ffile-prefix-map=/build=/usr/src/busybox-build"));
        assert!(
            !args.iter().any(|arg| arg.contains("musl")
                || arg.contains("uapi")
                || arg.contains("-isystem"))
        );
        assert!(!command.get_envs().any(|(name, _)| name == "REALGCC"));
        let manifest = Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        let mut pin = manifest.components.busybox;
        pin.dependencies.insert("musl".into(), "1.2.5".into());
        assert!(BusyBox::dependencies(&pin).is_err());
    }

    #[test]
    fn static_pie_patches_require_exact_single_preimages() {
        let config = "config PIE\n\tbool \"Build position independent executable\"\n\tdefault n\n\tdepends on !STATIC\n";
        let flags = "ifeq ($(CONFIG_STATIC),y)\nCFLAGS_busybox += -static\nPKG_CONFIG_FLAGS += --static\nendif\n\nifeq ($(CONFIG_PIE),y)\nCFLAGS_busybox += $(ARCH_PIE)\nCFLAGS += $(ARCH_FPIE)\nendif\n";
        let patched_config = patch_static_pie_config(config).unwrap();
        let patched_flags = patch_static_pie_flags(flags).unwrap();
        assert!(!patched_config.contains("depends on !STATIC"));
        assert!(patched_flags.contains("CFLAGS_busybox += -static-pie\n"));
        assert!(patched_flags.contains("CFLAGS += $(ARCH_FPIE)\n"));
        assert!(patched_flags.contains("PKG_CONFIG_FLAGS += --static\n"));
        assert!(patch_static_pie_config(&patched_config).is_err());
        assert!(patch_static_pie_flags(&patched_flags).is_err());
        assert!(patch_static_pie_config(&format!("{config}{config}")).is_err());
        assert!(patch_static_pie_flags(&format!("{flags}{flags}")).is_err());
        assert!(patch_static_pie_config(&config.replace("default n", "default y")).is_err());
        assert!(patch_static_pie_flags(&flags.replace("-static\n", "-other\n")).is_err());
    }

    #[test]
    fn config_overlay_resets_choices_and_rejects_unknown_disabled_symbols() {
        let baseline =
            "CONFIG_SH_IS_ASH=y\n# CONFIG_SH_IS_NONE is not set\n# CONFIG_STATIC is not set";
        let resolved = seed_config(baseline, "CONFIG_SH_IS_NONE=y\nCONFIG_STATIC=y").unwrap();
        check_config(
            "CONFIG_SH_IS_ASH=n\nCONFIG_SH_IS_NONE=y\nCONFIG_STATIC=y",
            &resolved,
        )
        .unwrap();
        assert!(seed_config(baseline, "CONFIG_TYPO=n").is_err());
    }

    #[test]
    fn ash_patch_requires_exact_single_preimage() {
        let source = "\tif (!get_cached_euid(&groupinfo.euid));\n\t\tvps1.var_text = \"PS1=# \";";
        let patched = patch_ash_prompt(source).unwrap();
        assert!(!patched.contains("euid));"));
        assert!(patch_ash_prompt(&patched).is_err());
        assert!(patch_ash_prompt(&format!("{source}\n{source}")).is_err());
    }

    #[test]
    fn generated_inventory_is_parsed_strictly() {
        assert_eq!(
            table_applets("const char applet_names[] ALIGN1 = \"\"\n\"ntpd\" \"\\0\"\n;\n")
                .unwrap(),
            "ntpd\n"
        );
        assert!(table_applets("missing").is_err());
        assert!(table_applets("const char applet_names[] ALIGN1 = \"\"\ngarbage\n;\n").is_err());
    }
}
