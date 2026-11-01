use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub build: BuildPins,
    pub components: ComponentPins,
    pub assembly: AssemblyPins,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildPins {
    pub image: DigestPin,
    pub rust: VersionPin,
    pub apt: Option<crate::apt::Lock>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestPin {
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionPin {
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentPins {
    pub kernel: SourcePins,
    pub busybox: SourcePins,
    pub dhcpcd: Option<SourcePins>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProfile {
    #[default]
    Static,
    Dhcp,
}

impl NetworkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dhcp => "dhcp",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyPins {
    #[serde(default)]
    pub network_profile: NetworkProfile,
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePins {
    pub version: String,
    pub sha256: String,
    pub dependencies: BTreeMap<String, String>,
}

impl Manifest {
    pub fn parse(input: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(input).context("manifest must be UTF-8")?;
        let manifest: Self = toml::from_str(text).context("parse manifest.toml")?;
        manifest.validate()?;

        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "unsupported manifest schema");
        ensure!(
            is_sha256(&self.build.image.sha256),
            "invalid build image digest"
        );
        if let Some(lock) = &self.build.apt {
            lock.validate()?;
        }

        let rust = &self.build.rust;
        let version = rust.version.split('.').collect::<Vec<_>>();
        ensure!(
            version.len() == 3 && version.iter().all(|part| decimal(part)),
            "Rust version must be an exact stable major.minor.patch"
        );
        ensure!(is_sha256(&rust.sha256), "invalid Rust archive SHA-256");

        ensure!(
            self.assembly.network_profile != NetworkProfile::Dhcp
                || self.components.dhcpcd.is_some(),
            "DHCP network profile requires components.dhcpcd pins"
        );

        for (name, pin) in [
            ("kernel", &self.components.kernel),
            ("BusyBox", &self.components.busybox),
        ]
        .into_iter()
        .chain(self.components.dhcpcd.as_ref().map(|pin| ("dhcpcd", pin)))
        {
            let version = pin.version.split('.').collect::<Vec<_>>();
            ensure!(
                version.len() == 3 && version.iter().all(|part| decimal(part)),
                "{name} version must be an exact stable major.minor.patch"
            );
            ensure!(is_sha256(&pin.sha256), "invalid {name} archive SHA-256");
        }

        for pins in [
            &self.components.kernel.dependencies,
            &self.components.busybox.dependencies,
            &self.assembly.dependencies,
        ]
        .into_iter()
        .chain(self.components.dhcpcd.as_ref().map(|pin| &pin.dependencies))
        {
            for (name, version) in pins {
                let valid_name = name.len() >= 2
                    && name.as_bytes()[0].is_ascii_alphanumeric()
                    && name.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
                    });
                ensure!(
                    valid_name && is_debian_package_version(version),
                    "invalid Debian package pin: {name}={version}"
                );
            }
        }

        Ok(())
    }
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Exact Debian package versions are manifest inputs; selectors and APT options
/// are rejected. The lock separately pins every resolved package archive hash.
pub fn is_debian_package_version(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || !value.as_bytes()[0].is_ascii_digit() {
        return false;
    }
    let (epoch, version) = match value.split_once(':') {
        Some((epoch, version)) => (epoch, version),
        None => ("", value),
    };
    !version.is_empty()
        && (epoch.is_empty() || epoch.bytes().all(|byte| byte.is_ascii_digit()))
        && !version.contains(':')
        && !version.contains("..")
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+~-".contains(&byte))
}

fn decimal(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

#[cfg(test)]
#[path = "../../tests/image/network_profile.rs"]
mod network_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const INPUT: &str = include_str!("../../manifest.toml");

    #[test]
    fn committed_manifest_is_valid() {
        Manifest::parse(INPUT.as_bytes()).unwrap();
    }

    #[test]
    fn rejects_unknown_schema_and_fields() {
        for input in [
            INPUT.replace("schema = 1", "schema = 2"),
            format!("unknown = true\n{INPUT}"),
        ] {
            assert!(Manifest::parse(input.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_recipe_controls_in_manifest() {
        for (section, field) in [
            ("[build.image]", "platform = \"linux/arm64\""),
            ("[build.rust]", "host = \"aarch64-unknown-linux-gnu\""),
            ("[build.apt]", "suite = \"bookworm\""),
            ("[build.apt]", "url = \"https://example.com\""),
        ] {
            let input = INPUT.replace(section, &format!("{section}\n{field}"));
            assert!(Manifest::parse(input.as_bytes()).is_err(), "{field}");
        }
        for extra in [
            "[build]\ncompiler = \"gcc-14\"\n",
            "[components.busybox.link]\nmode = \"dynamic\"\n",
            "[components.busybox]\nconfig = \"arbitrary.config\"\n",
            "[components.vllm]\nversion = \"unselected\"\n",
        ] {
            assert!(Manifest::parse(format!("{INPUT}\n{extra}").as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_unpinned_base_and_rust() {
        let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        manifest.build.image.sha256 = "latest".into();
        assert!(manifest.validate().is_err());

        let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        manifest.build.rust.version = "stable".into();
        assert!(manifest.validate().is_err());
        manifest.build.rust.version = "1.99.0".into();
        manifest.build.rust.sha256 = "latest".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn rejects_unpinned_kernel_and_recipe_controls() {
        for value in [
            "latest",
            "6.18",
            "6.18.60-rc1",
            "6.18.60/../other",
            "06.18.60",
        ] {
            let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
            manifest.components.kernel.version = value.into();
            assert!(manifest.validate().is_err());
        }
        let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        manifest.components.kernel.sha256 = "unverified".into();
        assert!(manifest.validate().is_err());
        let input = INPUT.replace(
            "[components.kernel]",
            "[components.kernel]\nconfig = \"untrusted\"",
        );
        assert!(Manifest::parse(input.as_bytes()).is_err());
    }

    #[test]
    fn rejects_unpinned_busybox_and_recipe_fields() {
        let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        manifest.components.busybox.version = "latest".into();
        assert!(manifest.validate().is_err());
        manifest.components.busybox.version = "1.38.0".into();
        manifest.components.busybox.sha256 = "unknown".into();
        assert!(manifest.validate().is_err());
        let input = INPUT.replace(
            "[components.busybox]",
            "[components.busybox]\nconfig = \"arbitrary\"",
        );
        assert!(Manifest::parse(input.as_bytes()).is_err());
    }

    #[test]
    fn rejects_snapshot_fallback() {
        let text = INPUT.replace(
            "[build.apt]",
            "[build.apt]\nsnapshot = \"20261031T000000Z\"",
        );
        assert!(Manifest::parse(text.as_bytes()).is_err());
    }

    #[test]
    fn validates_exact_debian_package_pins_in_every_scope() {
        for scope in 0..3 {
            for (name, version) in [
                ("curl", "*"),
                ("curl", ">=1"),
                ("curl", "1 --allow-unauthenticated"),
                ("--option", "1"),
                ("curl\nother", "1"),
                ("curl", "$(command)"),
                ("musl", "1.2.*"),
                ("musl", "1..2"),
            ] {
                let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
                let pins = match scope {
                    0 => &mut manifest.components.kernel.dependencies,
                    1 => &mut manifest.components.busybox.dependencies,
                    _ => &mut manifest.assembly.dependencies,
                };
                pins.insert(name.into(), version.into());
                assert!(manifest.validate().is_err(), "{name}={version}");
            }

            for (name, version) in [
                ("musl", "1.2.5-3.1~deb13u1"),
                ("bison", "2:3.8.2+dfsg-1+b2"),
                ("libjson-c-dev", "0.18+ds-1"),
                ("bc", "1.07.1-4"),
            ] {
                let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
                let pins = match scope {
                    0 => &mut manifest.components.kernel.dependencies,
                    1 => &mut manifest.components.busybox.dependencies,
                    _ => &mut manifest.assembly.dependencies,
                };
                pins.insert(name.into(), version.into());
                assert!(manifest.validate().is_ok(), "{name}={version}");
            }
        }
    }
}
