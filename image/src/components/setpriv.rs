//! Image-owned util-linux setpriv. Link inputs come from the build environment,
//! not a semantic package registry or the builder's installed setpriv binary.
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Result, ensure};

use super::{BuildContext, Component, Dependency, RecipeInput, SourceIdentity};
use crate::{
    elf,
    manifest::SourcePins,
    source::{self, capture, run, tool},
};

const OPTIONS: &[&str] = &[
    "--prefix=/usr",
    "--disable-all-programs",
    "--enable-setpriv",
    "--disable-shared",
    "--enable-static",
    "--disable-nls",
    "--disable-asciidoc",
    "--disable-poman",
    "--without-selinux",
    "--without-smack",
    "--without-audit",
    "--without-udev",
    "--without-ncurses",
    "--without-ncursesw",
    "--without-readline",
];
const CFLAGS: &str = "-O2 -fPIE -fstack-protector-strong";
const LDFLAGS: &str = "-static-pie -Wl,-z,relro,-z,now,-z,noexecstack -Wl,-Map,setpriv.map";
const CONFIG: &str = "setpriv-abi=1\nsource=util-linux\nlinkage=static-pie\nprograms=setpriv-only\nmissing-libraries=upstream-configure-or-link-error\ncapabilities=upstream-libcap-ng\nselinux=disabled\nsmack=disabled\n";

pub struct Setpriv<'a>(pub &'a SourcePins);

impl Setpriv<'_> {
    pub fn url(pin: &SourcePins) -> String {
        let series = pin.version.rsplit_once('.').expect("validated version").0;
        format!(
            "https://cdn.kernel.org/pub/linux/utils/util-linux/v{series}/util-linux-{}.tar.xz",
            pin.version
        )
    }

    pub fn program(output: &Dependency) -> Result<PathBuf> {
        output.expect("setpriv")?;
        let binary = output.file("setpriv")?;
        check_binary(&binary)?;
        Ok(binary)
    }
}

impl Component for Setpriv<'_> {
    type Pins = SourcePins;

    fn validate_pins(pin: &SourcePins) -> Result<()> {
        ensure!(
            pin.version == "2.41.3",
            "setpriv recipe supports the reviewed util-linux 2.41.3 release only"
        );
        Ok(())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        vec![
            (
                "image/src/components/setpriv.rs",
                include_bytes!("setpriv.rs"),
            ),
            ("image/src/elf.rs", include_bytes!("../elf.rs")),
        ]
    }

    fn name(&self) -> &'static str {
        "setpriv"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::archive(self.0)
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        &[
            "setpriv",
            "COPYING",
            "config.h",
            "link-map.txt",
            "build-options.txt",
        ]
    }

    fn compile(&self, context: &BuildContext, work: &Path, staging: &Path) -> Result<u64> {
        let (tree, epoch) = source::prepare(
            &context.cache,
            work,
            self.0,
            &Self::url(self.0),
            &format!("util-linux-{}", self.0.version),
        )?;
        let command = |name: &str| -> Command {
            let mut command = tool(name);
            command
                .current_dir(&tree)
                .env("CC", &context.compiler)
                .env(
                    "CFLAGS",
                    format!(
                        "{CFLAGS} -ffile-prefix-map={}=/usr/src/nodekit-build",
                        work.display()
                    ),
                )
                .env("LDFLAGS", LDFLAGS)
                .env("SOURCE_DATE_EPOCH", epoch.to_string());
            command
        };
        // Explicit enable makes upstream reject a missing required library;
        // default auto-detection would silently omit the program instead.
        run(command("sh").arg("./configure").args(OPTIONS))?;
        run(command("make")
            .arg(format!("-j{}", std::thread::available_parallelism()?.get()))
            .arg("setpriv"))?;
        check_binary(&tree.join("setpriv"))?;
        fs::copy(tree.join("setpriv"), staging.join("setpriv"))?;
        for name in ["COPYING", "config.h"] {
            fs::copy(tree.join(name), staging.join(name))?;
        }
        let map = fs::read_to_string(tree.join("setpriv.map"))?;
        fs::write(
            staging.join("link-map.txt"),
            map.replace(
                work.to_str().expect("UTF-8 work path"),
                "/usr/src/nodekit-build",
            ),
        )?;
        fs::write(
            staging.join("build-options.txt"),
            format!(
                "{CONFIG}configure={}\nCFLAGS={CFLAGS}\nLDFLAGS={LDFLAGS}\n",
                OPTIONS.join(" ")
            ),
        )?;
        Ok(epoch)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        check_binary(&root.join("setpriv"))?;
        let version = capture(
            tool(root.join("setpriv").to_str().expect("UTF-8 binary path")).arg("--version"),
        )?;
        ensure!(
            version.trim() == format!("setpriv from util-linux {}", self.0.version),
            "wrong setpriv release"
        );
        ensure!(
            fs::read_to_string(root.join("build-options.txt"))?
                == format!(
                    "{CONFIG}configure={}\nCFLAGS={CFLAGS}\nLDFLAGS={LDFLAGS}\n",
                    OPTIONS.join(" ")
                ),
            "setpriv build options mismatch"
        );
        Ok(())
    }
}

fn check_binary(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
        "setpriv must be a regular mode-0755 executable"
    );
    elf::verify_static_pie(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_recipe_requires_the_program_without_a_package_registry() {
        let manifest =
            crate::manifest::Manifest::parse(include_bytes!("../../../manifest.toml")).unwrap();
        let pin = &manifest.components.setpriv;
        Setpriv::validate_pins(pin).unwrap();
        assert_eq!(
            Setpriv::url(pin),
            "https://cdn.kernel.org/pub/linux/utils/util-linux/v2.41/util-linux-2.41.3.tar.xz"
        );
        assert!(OPTIONS.contains(&"--enable-setpriv"));
        assert!(OPTIONS.contains(&"--disable-all-programs"));
        assert!(!OPTIONS.contains(&"--without-cap-ng"));
        assert!(LDFLAGS.contains("-static-pie"));
    }
}
