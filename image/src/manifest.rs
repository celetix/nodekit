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
/// names such as tools."1.2.3".minimal without a package-specific parser.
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BuildLock {
    pub inputs_sha256: String,
    pub closure_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentPins {
    pub engine: EnginePin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnginePin {
    pub backend: String,
    pub platform: Platform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Cuda,
    None,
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
        let engine = &self.components.engine;
        ensure!(
            matches!(
                (engine.backend.as_str(), engine.platform),
                ("vllm", Platform::Cuda) | ("mock", Platform::None)
            ),
            "unsupported engine backend/platform pair"
        );
        if let Some(lock) = &self.build.lock {
            ensure!(
                is_sha256(&lock.inputs_sha256) && is_sha256(&lock.closure_sha256),
                "invalid build lock"
            );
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
    fn engine_rejects_retired_disk_selector() {
        let mut input: toml::Value = toml::from_str(INPUT).unwrap();
        assert!(Manifest::parse(INPUT.as_bytes()).is_ok());
        for bad in [
            "",
            "model",
            "vdb",
            "../vdb",
            "/dev/vdb",
            "vdb1",
            "nvme0n2p1",
            "nvme0n0",
            "nvme01n1",
            "nvme0n4294967296",
            "loop0",
            "ram0",
            "vdb'$(id)",
        ] {
            input["components"]["engine"]
                .as_table_mut()
                .unwrap()
                .insert("device".into(), bad.into());
            assert!(
                Manifest::parse(toml::to_string(&input).unwrap().as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn retired_management_settings_are_not_accepted() {
        for policy in ["true", "false", "{bucket='test-models'}"] {
            let toml = format!("{INPUT}\nprivate_management = {policy}\n");
            assert!(Manifest::parse(toml.as_bytes()).is_err());
        }
    }

    #[test]
    fn only_reviewed_engine_platform_pairs_are_accepted() {
        let input: toml::Value = toml::from_str(INPUT).unwrap();
        for (backend, platform, valid) in [
            ("vllm", "cuda", true),
            ("mock", "none", true),
            ("mock", "cuda", false),
            ("vllm", "none", false),
            ("mock", "unknown", false),
            ("vllm", "../cuda", false),
        ] {
            let mut candidate = input.clone();
            candidate["components"]["engine"]["backend"] = backend.into();
            candidate["components"]["engine"]["platform"] = platform.into();
            assert_eq!(
                Manifest::parse(toml::to_string(&candidate).unwrap().as_bytes()).is_ok(),
                valid
            );
        }
        for key in ["backend", "platform"] {
            let mut invalid = input.clone();
            invalid["components"]["engine"]
                .as_table_mut()
                .unwrap()
                .remove(key);
            assert!(Manifest::parse(toml::to_string(&invalid).unwrap().as_bytes()).is_err());
        }
        for extra in [
            "[components.kernel]\nmodules.node = ['nvidiaPackages.production']",
            "[components.engine.args]\nbackend = 'vllm'",
        ] {
            assert!(Manifest::parse(format!("{INPUT}\n{extra}\n").as_bytes()).is_err());
        }
        for backend in ["pkgs.vllm", "celetixEngines.vllm", "../vllm", "unknown"] {
            let mut invalid = input.clone();
            invalid["components"]["engine"]["backend"] = backend.into();
            assert!(Manifest::parse(toml::to_string(&invalid).unwrap().as_bytes()).is_err());
        }
        let mut missing = input;
        missing["components"]
            .as_table_mut()
            .unwrap()
            .remove("engine");
        assert!(Manifest::parse(toml::to_string(&missing).unwrap().as_bytes()).is_err());
    }

    #[test]
    fn engine_selection_needs_no_serving_table_and_rejects_retired_settings() {
        Manifest::parse(INPUT.as_bytes()).unwrap();
        assert!(
            Manifest::parse(
                format!("{INPUT}\n[components.engine.serving]\nmodel='fixture'\n").as_bytes()
            )
            .is_err()
        );
    }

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
            attribute_parts("tools.\"1.2.3\".minimal").unwrap(),
            ["tools", "1.2.3", "minimal"]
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
        for table in ["busybox", "dhcpcd", "setpriv", "kernel"] {
            assert!(
                Manifest::parse(
                    format!("{INPUT}\n[components.{table}]\nversion='1.2.3'\n").as_bytes()
                )
                .is_err()
            );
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
