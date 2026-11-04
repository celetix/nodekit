//! Assemble one initramfs root. Boot measurement/attestation is a separate boundary.
use std::{
    collections::BTreeMap,
    fs::{self, File},
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    components::{
        Artifact, BuildContext, Component, Dependency, RecipeInput, SourceIdentity,
        busybox::{BusyBox, Variant},
        dhcpcd::Dhcpcd,
        file_hash,
        init::Init,
        kernel::Kernel,
        nodekit::Nodekit,
    },
    manifest::{AssemblyPins, NetworkProfile},
    recipe,
    source::{run, tool},
    tree::{Content, EPOCH, Tree},
    uki,
};

const CONFIG: &str = "layout=single-initramfs\nroot=initramfs\nuid=0\ngid=0\nepoch=1\ninitramfs=newc,gzip-n-9\nservice-exec=nodekit-idle-ntpd-foreground\n";
const NETWORK: &str = include_str!("../config/network.conf");
const NTP: &str = include_str!("../config/ntp.conf");
const CMDLINE: &str = "console=ttyS0 random.trust_cpu=on random.trust_bootloader=off\n";
const NAMES: &[&str] = &["kernel", "busybox-init", "busybox-ntpd", "init", "nodekit"];
const OUTPUTS: &[&str] = &[
    "bzImage",
    "initramfs.cpio.gz",
    "nodekit.efi",
    "cmdline.txt",
    "build-options.txt",
    "assembly.toml",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    key: String,
    payload_sha256: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    schema: u32,
    runtime_ready: bool,
    network_profile: NetworkProfile,
    uki_tools: uki::Tools,
    missing: Vec<String>,
    inputs: BTreeMap<String, Input>,
    files: BTreeMap<String, Artifact>,
}

pub struct Assembly {
    profile: NetworkProfile,
    uki: uki::Tools,
    dependencies: BTreeMap<String, Dependency>,
    inputs: BTreeMap<String, Input>,
    tree: Tree,
    source_sha256: String,
}

impl Assembly {
    pub fn network_profile(output: &Dependency) -> Result<NetworkProfile> {
        output.expect("assembly")?;
        let receipt: Description =
            toml::from_str(std::str::from_utf8(&output.read("assembly.toml")?)?)?;
        ensure!(
            receipt.schema == 4 && !receipt.runtime_ready,
            "unsupported assembly receipt"
        );
        Ok(receipt.network_profile)
    }

    pub fn new(paths: BTreeMap<String, PathBuf>, profile: NetworkProfile) -> Result<Self> {
        let dhcp = profile == NetworkProfile::Dhcp;
        ensure!(
            paths.len() == NAMES.len() + 2 * usize::from(dhcp)
                && NAMES.iter().all(|name| paths.contains_key(*name))
                && paths.contains_key("dhcpcd") == dhcp
                && paths.contains_key("busybox-dhcp") == dhcp,
            "wrong assembly dependency set"
        );
        let mut dependencies = BTreeMap::new();
        let mut inputs = BTreeMap::new();
        for (name, path) in paths {
            let dependency = Dependency::open(&name, path)?;
            inputs.insert(
                name.clone(),
                Input {
                    key: dependency.key().into(),
                    payload_sha256: dependency.payload_hash()?,
                },
            );
            dependencies.insert(name, dependency);
        }

        let uki = uki::Tools::load()?;
        let source_sha256 = recipe::sha256(
            format!(
                "nodekit:assembly-with-uki:v1\n{}\n{}",
                source_hash(&inputs, profile, NETWORK, NTP)?,
                uki.identity()?
            )
            .as_bytes(),
        );
        let mut result = Self {
            profile,
            uki,
            dependencies,
            inputs,
            tree: Tree::default(),
            source_sha256,
        };
        result.tree = result.guest_tree()?;
        Ok(result)
    }

    fn guest_tree(&self) -> Result<Tree> {
        let mut tree = Tree::default();
        let script = Init::script(&self.dependencies["init"])?;
        ensure!(
            script == Init::render(self.profile)?,
            "init network profile mismatch"
        );
        tree.file("init", 0o755, &script)?;
        tree.payload(Init::payload(&self.dependencies["init"])?)?;
        tree.payload(Nodekit::payload(&self.dependencies["nodekit"])?)?;
        tree.file(
            "bin/busybox-init",
            0o755,
            &BusyBox::program(&self.dependencies["busybox-init"], Variant::Init)?,
        )?;
        tree.file(
            "usr/sbin/ntpd",
            0o755,
            &BusyBox::program(&self.dependencies["busybox-ntpd"], Variant::Ntpd)?,
        )?;
        for directory in ["dev", "proc", "sys", "run", "tmp"] {
            tree.add(
                directory,
                if directory == "tmp" { 0o1777 } else { 0o755 },
                Content::Directory,
            )?;
        }
        tree.add("dev/console", 0o600, Content::Character(5, 1))?;
        tree.add("dev/null", 0o666, Content::Character(1, 3))?;

        if self.profile == NetworkProfile::Dhcp {
            tree.payload(Dhcpcd::payload(&self.dependencies["dhcpcd"])?)?;
            tree.add(
                "bin/sh",
                0o777,
                Content::Symlink("/usr/libexec/busybox-dhcp".into()),
            )?;
            tree.file(
                "usr/libexec/busybox-dhcp",
                0o755,
                &BusyBox::program(&self.dependencies["busybox-dhcp"], Variant::Dhcp)?,
            )?;
            ensure!(
                std::str::from_utf8(&self.dependencies["kernel"].read("config")?)?
                    .lines()
                    .any(|line| line == "CONFIG_PACKET=y"),
                "DHCP kernel requires packet sockets"
            );
        }
        network_files(&mut tree, self.profile, NETWORK, NTP)?;
        tree.text("etc/hostname", "nodekit\n")?;
        tree.text("etc/hosts", "127.0.0.1 localhost nodekit\n")?;
        // Omit nsswitch.conf: use the pinned libc's default lookup policy.
        let passwd = "root:x:0:0:root:/:/sbin/nologin\nnodekit:x:10001:10001:nodekit:/run/nodekit:/sbin/nologin\nntpd:x:10002:10002:ntpd:/run/ntpd:/sbin/nologin\n";
        tree.text("etc/passwd", passwd)?;
        // OS identification remains in the UKI's explicit .osrel section only.
        // Mount tools use proc directly; no guest os-release or mtab alias.

        ensure!(
            !tree.nodes.keys().any(|path| {
                path == "usr/libexec/nodekit" || path.starts_with("usr/libexec/nodekit/")
            }),
            "retired init helper paths must not be packaged"
        );
        Ok(tree)
    }

    fn policy(&self) -> String {
        format!(
            "{CONFIG}{}network-profile={}\n",
            uki::POLICY,
            self.profile.as_str()
        )
    }

    fn description(&self, root: &Path) -> Result<Description> {
        let mut files = BTreeMap::new();
        for path in OUTPUTS.iter().filter(|path| **path != "assembly.toml") {
            files.insert((*path).into(), file_hash(&root.join(path))?);
        }
        Ok(Description {
            schema: 4,
            runtime_ready: false,
            network_profile: self.profile,
            uki_tools: uki::Tools::load()?,
            missing: vec![
                "nodekit-log-readers-tsm-access".into(),
                "seccomp-not-applied".into(),
                "nodekit-server-tls-attestation".into(),
            ],
            inputs: self.inputs.clone(),
            files,
        })
    }
}

impl Component for Assembly {
    type Pins = AssemblyPins;

    fn dependencies(pin: &AssemblyPins) -> Result<BTreeMap<String, String>> {
        recipe::require_exact(
            &pin.dependencies,
            &[
                "systemd-boot-efi",
                "systemd-ukify",
                // BEGIN TEMP GCP UEFI PROFILE build tools.
                "dosfstools",
                "fdisk",
                "mtools",
                // END TEMP GCP UEFI PROFILE build tools.
            ],
            "assembly dependencies",
        )?;
        Ok(pin.dependencies.clone())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        let mut inputs: Vec<RecipeInput> = vec![
            ("image/src/assembly.rs", include_bytes!("assembly.rs")),
            ("image/src/tree.rs", include_bytes!("tree.rs")),
            ("image/src/uki.rs", include_bytes!("uki.rs")),
        ];
        inputs.extend(Kernel::implementation_inputs());
        inputs.extend(BusyBox::implementation_inputs());
        inputs.extend(Init::implementation_inputs());
        inputs.extend(Nodekit::implementation_inputs());
        // Stage the module/config even for static: the builder compiles both
        // recipes, but only DHCP builds/package the daemon.
        inputs.extend(Dhcpcd::implementation_inputs());
        inputs
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[
            (
                "image/config/network.conf",
                include_bytes!("../config/network.conf"),
            ),
            (
                "image/config/ntp.conf",
                include_bytes!("../config/ntp.conf"),
            ),
            (
                "image/config/dhcpcd.conf",
                include_bytes!("../config/dhcpcd.conf"),
            ),
        ]
    }

    fn name(&self) -> &'static str {
        "assembly"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::components(env!("CARGO_PKG_VERSION").into(), self.source_sha256.clone())
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        OUTPUTS
    }

    fn compile(&self, _: &BuildContext, work: &Path, out: &Path) -> Result<u64> {
        let temp = tempfile::Builder::new()
            .prefix("assemble-")
            .tempdir_in(work)?;
        fs::write(
            out.join("bzImage"),
            Kernel::image(&self.dependencies["kernel"])?,
        )?;

        let staging = temp.path().join("initramfs");
        self.tree.materialize(&staging)?;
        let spec = temp.path().join("initramfs.list");
        fs::write(&spec, self.tree.cpio_spec(&staging)?)?;
        let cpio = temp.path().join("initramfs.cpio");
        Kernel::archive(&self.dependencies["kernel"], &spec, EPOCH, &cpio)?;
        self.tree.verify_cpio(&fs::read(&cpio)?)?;
        run(tool("/usr/bin/gzip")
            .args(["-n", "-9", "-c"])
            .arg(&cpio)
            .stdout(File::create_new(out.join("initramfs.cpio.gz"))?))?;
        fs::write(out.join("cmdline.txt"), CMDLINE)?;
        self.uki.build(out, temp.path(), os_release().as_bytes())?;
        fs::write(out.join("build-options.txt"), self.policy())?;
        for file in OUTPUTS.iter().filter(|path| **path != "assembly.toml") {
            fs::set_permissions(out.join(file), fs::Permissions::from_mode(0o644))?;
        }
        fs::write(
            out.join("assembly.toml"),
            toml::to_string_pretty(&self.description(out)?)?,
        )?;
        fs::set_permissions(out.join("assembly.toml"), fs::Permissions::from_mode(0o644))?;
        Ok(EPOCH)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        let metadata: Description =
            toml::from_str(&fs::read_to_string(root.join("assembly.toml"))?)?;
        ensure!(
            metadata == self.description(root)?,
            "assembly receipt mismatch"
        );
        ensure!(
            fs::read(root.join("bzImage"))? == Kernel::image(&self.dependencies["kernel"])?,
            "wrong assembled kernel"
        );
        ensure!(
            fs::read_to_string(root.join("build-options.txt"))? == self.policy()
                && fs::read_to_string(root.join("cmdline.txt"))? == CMDLINE,
            "assembly policy mismatch"
        );

        let unpacked = tempfile::NamedTempFile::new()?;
        run(tool("/usr/bin/gzip")
            .args(["-d", "-c"])
            .arg(root.join("initramfs.cpio.gz"))
            .stdout(unpacked.reopen()?))?;
        ensure!(
            unpacked.as_file().metadata()?.len() < 256 * 1024 * 1024,
            "oversized initramfs"
        );
        self.tree.verify_cpio(&fs::read(unpacked.path())?)?;
        self.uki.verify(root, os_release().as_bytes())?;
        Ok(())
    }
}

fn os_release() -> String {
    format!(
        "ID=nodekit\nNAME=nodekit\nBUILD_ID={}\n",
        env!("CARGO_PKG_VERSION")
    )
}

fn network_dns(text: &str) -> Result<String> {
    ensure!(
        text.ends_with('\n') && !text.contains('\r'),
        "network policy requires canonical newlines"
    );
    let fields: Vec<_> = text.lines().collect();
    ensure!(
        fields.len() == 6 && fields[0] == "nodekit-network-v2" && fields[1] == "eth0",
        "invalid network schema/interface"
    );
    let prefix: u8 = fields[3].parse()?;
    ensure!(
        (1..=32).contains(&prefix) && prefix.to_string() == fields[3],
        "invalid IPv4 prefix"
    );
    for field in [fields[2], fields[4], fields[5]] {
        ipv4(field)?;
    }
    Ok(fields[5].into())
}

fn ipv4(field: &str) -> Result<()> {
    let ip: Ipv4Addr = field.parse()?;
    let first = ip.octets()[0];
    ensure!(
        ip.to_string() == field && first > 0 && first < 224 && first != 127,
        "invalid IPv4 endpoint"
    );
    Ok(())
}

fn network_files(tree: &mut Tree, profile: NetworkProfile, network: &str, ntp: &str) -> Result<()> {
    ipv4(
        ntp.strip_suffix('\n')
            .ok_or_else(|| anyhow::anyhow!("NTP peer requires one canonical line"))?,
    )?;
    tree.text("etc/ntp.conf", ntp)?;
    match profile {
        NetworkProfile::Static => {
            let dns = network_dns(network)?;
            tree.text("etc/network.conf", network)?;
            tree.text(
                "etc/resolv.conf",
                &format!("nameserver {dns}\noptions timeout:2 attempts:2\n"),
            )?;
        }
        NetworkProfile::Dhcp => {
            // The pinned upstream resolver hook truncates/writes this inode in
            // place. Read-only service binds therefore also see lease renewals.
            tree.text("etc/resolv.conf", "")?;
            for command in ["cat", "chmod", "echo", "mkdir", "rm"] {
                tree.add(
                    &format!("usr/libexec/dhcpcd-bin/{command}"),
                    0o777,
                    Content::Symlink("/usr/libexec/busybox-dhcp".into()),
                )?;
            }
        }
    }
    Ok(())
}

fn source_hash(
    inputs: &BTreeMap<String, Input>,
    profile: NetworkProfile,
    network: &str,
    ntp: &str,
) -> Result<String> {
    let mut hash = Sha256::new();
    for bytes in [
        b"nodekit:assembly-inputs:v3".as_slice(),
        toml::to_string(inputs)?.as_bytes(),
        profile.as_str().as_bytes(),
        ntp.as_bytes(),
    ] {
        recipe::hash_field(&mut hash, bytes);
    }
    if profile == NetworkProfile::Static {
        recipe::hash_field(&mut hash, network.as_bytes());
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
#[path = "../../tests/image/network_assembly.rs"]
mod network_tests;
