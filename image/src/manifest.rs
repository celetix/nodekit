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
    pub nixpkgs: NixpkgsPin,
    #[serde(default)]
    pub overlays: Vec<OverlayPin>,
    pub packages: Vec<PackagePin>,
    pub lock: Option<BuildLock>,
}

/// Names select pinned Nix definitions; there are no component/package roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PackagePin {
    Attribute(String),
    Options(PackageOptions),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageOptions {
    pub package: String,
    pub linkage: Linkage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Linkage {
    Static,
}

impl PackagePin {
    pub fn attribute(&self) -> &str {
        match self {
            Self::Attribute(value) => value,
            Self::Options(value) => &value.package,
        }
    }

    pub fn static_link(&self) -> bool {
        matches!(
            self,
            Self::Options(PackageOptions {
                linkage: Linkage::Static,
                ..
            })
        )
    }
}

/// Attribute paths only, never Nix expressions. Quoted segments allow upstream
/// names such as rust-bin.stable."1.99.0".minimal without a toolchain special case.
pub fn attribute_parts(value: &str) -> Result<Vec<String>> {
    ensure!(
        !value.is_empty() && value.len() <= 256,
        "invalid package attribute"
    );
    let mut remaining = value;
    let mut parts = Vec::new();
    loop {
        let (part, rest, quoted) = if let Some(tail) = remaining.strip_prefix('"') {
            let end = tail.find('"').context("unterminated attribute segment")?;
            (&tail[..end], &tail[end + 1..], true)
        } else {
            let end = remaining.find('.').unwrap_or(remaining.len());
            (&remaining[..end], &remaining[end..], false)
        };
        ensure!(
            !part.is_empty()
                && part.bytes().all(|c| c.is_ascii_alphanumeric()
                    || b"_-".contains(&c)
                    || (quoted && c == b'.'))
                && (quoted || part.as_bytes()[0].is_ascii_alphabetic() || part.starts_with('_')),
            "invalid attribute segment"
        );
        parts.push(part.into());
        if rest.is_empty() {
            return Ok(parts);
        }
        remaining = rest
            .strip_prefix('.')
            .context("invalid attribute separator")?;
        ensure!(!remaining.is_empty(), "empty attribute segment");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NixpkgsPin {
    pub rev: String,
    pub nar_hash: String,
}

/// Generic pinned overlay sources, imported in manifest order. No provider or
/// package name is interpreted by the builder; these are approved build code.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayPin {
    pub owner: String,
    pub repo: String,
    pub rev: String,
    pub nar_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BuildLock {
    pub inputs_sha256: String,
    pub closure_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub setpriv: SourcePins,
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
}

pub type SourcePins = VersionPin;

impl Manifest {
    pub fn parse(input: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(input).context("manifest must be UTF-8")?;
        let manifest: Self = toml::from_str(text).context("parse manifest.toml")?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.schema == 3, "unsupported manifest schema (expected 3)");
        ensure!(
            !self.build.packages.is_empty() && self.build.packages.len() <= 128,
            "invalid package list size"
        );
        for package in &self.build.packages {
            attribute_parts(package.attribute())?;
        }
        validate_repository(&self.build.nixpkgs.rev, &self.build.nixpkgs.nar_hash)?;
        ensure!(self.build.overlays.len() <= 16, "too many overlays");
        for overlay in &self.build.overlays {
            for name in [&overlay.owner, &overlay.repo] {
                ensure!(
                    !name.is_empty()
                        && name.len() <= 100
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
                    "invalid overlay repository"
                );
            }
            validate_repository(&overlay.rev, &overlay.nar_hash)?;
        }
        if let Some(lock) = &self.build.lock {
            ensure!(
                is_sha256(&lock.inputs_sha256) && is_sha256(&lock.closure_sha256),
                "invalid build lock"
            );
        }
        ensure!(
            self.assembly.network_profile != NetworkProfile::Dhcp
                || self.components.dhcpcd.is_some(),
            "DHCP network profile requires components.dhcpcd pins"
        );
        for pin in [
            &self.components.kernel,
            &self.components.busybox,
            &self.components.setpriv,
        ]
        .into_iter()
        .chain(self.components.dhcpcd.as_ref())
        {
            let parts = pin.version.split('.').collect::<Vec<_>>();
            ensure!(
                parts.len() == 3
                    && parts.iter().all(|p| !p.is_empty()
                        && p.bytes().all(|c| c.is_ascii_digit())
                        && (*p == "0" || !p.starts_with('0'))),
                "version must be exact major.minor.patch"
            );
            ensure!(is_sha256(&pin.sha256), "invalid source SHA-256");
        }
        Ok(())
    }
}

fn validate_repository(rev: &str, nar_hash: &str) -> Result<()> {
    ensure!(
        rev.len() == 40 && hex(rev),
        "repository needs an exact commit"
    );
    let hash = nar_hash
        .strip_prefix("sha256-")
        .context("invalid repository NAR hash")?;
    ensure!(
        hash.len() == 44
            && hash.ends_with('=')
            && hash[..43]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c))
            && b"AEIMQUYcgkosw048".contains(&hash.as_bytes()[42]),
        "invalid repository NAR hash"
    );
    Ok(())
}

fn hex(value: &str) -> bool {
    value
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64 && hex(value)
}

#[cfg(test)]
#[path = "../../tests/image/network_profile.rs"]
mod network_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const INPUT: &str = include_str!("../../manifest.toml");

    #[test]
    fn committed_manifest_and_missing_lock_parse_but_old_schema_and_unknown_fields_fail() {
        Manifest::parse(INPUT.as_bytes()).unwrap();
        for text in [
            INPUT.replace("schema = 3", "schema = 2"),
            format!("unknown = true\n{INPUT}"),
        ] {
            assert!(Manifest::parse(text.as_bytes()).is_err());
        }
        let mut value: toml::Value = toml::from_str(INPUT).unwrap();
        value["build"].as_table_mut().unwrap().remove("lock");
        Manifest::parse(toml::to_string(&value).unwrap().as_bytes()).unwrap();
    }

    #[test]
    fn package_attributes_are_data_not_expressions() {
        for path in [
            "",
            "../openssl",
            "openssl; abort",
            "${builtins.abort}",
            "foo..bar",
            "foo\nbar",
            "1invalid",
            "foo.",
            "foo.\"${abort}\"",
            "foo.\"bar\"baz",
        ] {
            assert!(attribute_parts(path).is_err(), "{path}");
        }
        assert_eq!(
            attribute_parts("rust-bin.stable.\"1.99.0\".minimal").unwrap(),
            ["rust-bin", "stable", "1.99.0", "minimal"]
        );
        assert_eq!(
            attribute_parts("glibc.static").unwrap(),
            ["glibc", "static"]
        );
    }

    #[test]
    fn packages_accept_only_names_and_supported_options() {
        #[derive(Deserialize)]
        struct List {
            packages: Vec<PackagePin>,
        }
        for input in ["'gnumake'", "{ package = 'libcap_ng', linkage = 'static' }"] {
            let value: List = toml::from_str(&format!("packages = [{input}]")).unwrap();
            assert_eq!(value.packages.len(), 1);
        }
        for input in [
            "{ package = 'a', linkage = 'dynamic' }",
            "{ package = 'a', linkage = 'static', command = 'run' }",
            "{ attribute = 'a', static_link = true }",
        ] {
            let text = format!("packages = [{input}]");
            assert!(toml::from_str::<List>(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn rejects_unpinned_or_unsafe_inputs() {
        let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
        manifest.build.nixpkgs.rev = "main".into();
        assert!(manifest.validate().is_err());
        for version in ["stable", "1.2", "1.2.3-rc1", "01.2.3", "1.2.$(command)"] {
            let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
            manifest.components.setpriv.version = version.into();
            assert!(manifest.validate().is_err());
        }
        for hash in [
            "sha256-",
            "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
            "sha256-../escape",
        ] {
            let mut manifest = Manifest::parse(INPUT.as_bytes()).unwrap();
            manifest.build.nixpkgs.nar_hash = hash.into();
            assert!(manifest.validate().is_err());
        }
    }
}
