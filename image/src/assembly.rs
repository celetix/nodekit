//! Assemble an independent ext4 initrd and copy the completed kernel unchanged.
//! Boot measurement/attestation is a separate boundary.
use std::{
    collections::BTreeMap,
    fs::{self, File},
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Target,
    components::{
        Artifact, BuildContext, Component, Dependency, RecipeInput, SourceIdentity,
        busybox::{BusyBox, Variant},
        dhcpcd::Dhcpcd,
        file_hash,
        init::Init,
        kernel::{CMDLINE, Kernel},
        nodekit::{Nodekit, Program},
        runtime::Runtime,
        workspace::Workspace,
    },
    efi, ext4,
    manifest::{AssemblyPins, NetworkProfile},
    recipe,
    source::{run, tool},
    tree::{Content, EPOCH, Tree},
};

const CONFIG: &str = "layout=independent-kernel-ext4-initrd\nroot=ext4-ram0\nblock-size=4096\njournal=none\nuid=0\ngid=0\nepoch=1\ninitrd=ext4,gzip-n-9\nservice-exec=build-target-and-ntpd-foreground\n";
const NETWORK: &str = include_str!("../config/network.conf");
const NTP: &str = include_str!("../config/ntp.conf");
const NAMES: &[&str] = &["kernel", "busybox-init", "busybox-ntpd", "init", "nodekit"];
const CA_NAMES: &[&str] = &[
    "kernel",
    "busybox-init",
    "busybox-ntpd",
    "init",
    "ca",
    "image",
    "workspace",
    "runtime",
];
const OUTPUTS: &[&str] = &[
    "bzImage",
    "kernel.config",
    "rootfs.ext4",
    "initrd.gz",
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
    target: Target,
    root: ext4::Layout,
    network_profile: NetworkProfile,
    missing: Vec<String>,
    inputs: BTreeMap<String, Input>,
    files: BTreeMap<String, Artifact>,
}

pub struct Assembly {
    target: Target,
    layout: ext4::Layout,
    profile: NetworkProfile,
    dependencies: BTreeMap<String, Dependency>,
    inputs: BTreeMap<String, Input>,
    tree: Tree,
    source_sha256: String,
}

impl Assembly {
    pub fn network_profile(output: &Dependency) -> Result<NetworkProfile> {
        Ok(Self::receipt(output)?.network_profile)
    }

    pub fn target(output: &Dependency) -> Result<Target> {
        Ok(Self::receipt(output)?.target)
    }

    fn receipt(output: &Dependency) -> Result<Description> {
        output.expect("assembly")?;
        let receipt: Description =
            toml::from_str(std::str::from_utf8(&output.read("assembly.toml")?)?)?;
        ensure!(
            receipt.schema == 7
                && !receipt.runtime_ready
                && receipt.root == ext4::Layout::for_target(receipt.target),
            "unsupported assembly receipt"
        );
        Ok(receipt)
    }

    pub fn new(
        paths: BTreeMap<String, PathBuf>,
        profile: NetworkProfile,
        target: Target,
    ) -> Result<Self> {
        let dhcp = profile == NetworkProfile::Dhcp;
        let names = match target {
            Target::Node => NAMES,
            Target::Ca => CA_NAMES,
        };
        ensure!(
            paths.len() == names.len() + 2 * usize::from(dhcp)
                && names.iter().all(|name| paths.contains_key(*name))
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

        let layout = ext4::Layout::for_target(target);
        let capacity: u64 = std::str::from_utf8(&dependencies["kernel"].read("config")?)?
            .lines()
            .find_map(|line| line.strip_prefix("CONFIG_BLK_DEV_RAM_SIZE="))
            .context("kernel RAM disk capacity missing")?
            .parse()?;
        ensure!(
            capacity >= layout.bytes / 1024,
            "kernel RAM disk capacity is smaller than ext4 image"
        );

        let source_sha256 = recipe::sha256(
            format!(
                "nodekit:assembly-ext4-initrd:v2\n{}\n{}\n{CMDLINE}",
                target.as_str(),
                source_hash(&inputs, profile, NETWORK, NTP)?
            )
            .as_bytes(),
        );
        let mut result = Self {
            target,
            layout,
            profile,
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
        let expected = match self.target {
            Target::Node => Init::render(self.profile)?,
            Target::Ca => Init::render_target(
                self.profile,
                self.target,
                Some(&Runtime::view(&self.dependencies["runtime"])?),
            )?,
        };
        ensure!(script == expected, "init network profile mismatch");
        tree.file("init", 0o755, &script)?;
        tree.add("lost+found", 0o700, Content::Directory)?;
        tree.payload(Init::payload(&self.dependencies["init"])?)?;
        match self.target {
            Target::Node => tree.payload(Nodekit::payload(&self.dependencies["nodekit"])?)?,
            Target::Ca => {
                tree.payload(Nodekit::program_payload(
                    &self.dependencies["ca"],
                    Program::Ca,
                )?)?;
                tree.payload(Nodekit::program_payload(
                    &self.dependencies["image"],
                    Program::Image,
                )?)?;
                tree.payload(Workspace::payload(&self.dependencies["workspace"])?)?;
                tree.add("workspace/nodekit/target/image", 0o755, Content::Directory)?;
                Runtime::install(&self.dependencies["runtime"], &mut tree)?;
            }
        }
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
        let passwd = if self.target == Target::Ca {
            "root:x:0:0:root:/:/sbin/nologin\nworker:x:1000:1000:worker:/tmp:/bin/sh\nca:x:10001:10001:ca:/tmp:/sbin/nologin\nntpd:x:10002:10002:ntpd:/run/ntpd:/sbin/nologin\n"
        } else {
            passwd
        };
        tree.text("etc/passwd", passwd)?;
        if self.target == Target::Ca {
            tree.text(
                "etc/group",
                "root:x:0:\nworker:x:1000:\nca:x:10001:\nntpd:x:10002:\n",
            )?;
        }
        // Release metadata stays in artifact receipts, not a UKI .osrel section.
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
            "{CONFIG}{}network-profile={}\ntarget={}\nroot-bytes={}\ninodes={}\n",
            efi::POLICY,
            self.profile.as_str(),
            self.target.as_str(),
            self.layout.bytes,
            self.layout.inodes
        )
    }

    fn description(&self, root: &Path) -> Result<Description> {
        let mut files = BTreeMap::new();
        for path in OUTPUTS.iter().filter(|path| **path != "assembly.toml") {
            files.insert((*path).into(), file_hash(&root.join(path))?);
        }
        Ok(Description {
            schema: 7,
            runtime_ready: false,
            target: self.target,
            root: self.layout,
            network_profile: self.profile,
            missing: match self.target {
                Target::Node => vec![
                    "nodekit-log-readers-tsm-access".into(),
                    "seccomp-not-applied".into(),
                    "nodekit-server-tls-attestation".into(),
                ],
                Target::Ca => vec![
                    "ca-in-guest-worker-qualification".into(),
                    "ca-budget-retention-validation".into(),
                    "ca-coordinator-control-authorization".into(),
                    "seccomp-not-applied".into(),
                ],
            },
            inputs: self.inputs.clone(),
            files,
        })
    }
}

impl Component for Assembly {
    type Pins = AssemblyPins;

    fn implementation_inputs() -> Vec<RecipeInput> {
        let mut inputs: Vec<RecipeInput> = vec![
            ("image/src/assembly.rs", include_bytes!("assembly.rs")),
            ("image/src/tree.rs", include_bytes!("tree.rs")),
            ("image/src/ext4.rs", include_bytes!("ext4.rs")),
            ("image/src/efi.rs", include_bytes!("efi.rs")),
        ];
        inputs.extend(Kernel::implementation_inputs());
        inputs.extend(BusyBox::implementation_inputs());
        inputs.extend(Init::implementation_inputs());
        inputs.extend(Nodekit::implementation_inputs());
        inputs.extend(Workspace::implementation_inputs());
        inputs.extend(Runtime::implementation_inputs());
        // Stage the module/config even for static: the builder compiles both
        // recipes, but only DHCP builds/package the daemon.
        inputs.extend(Dhcpcd::implementation_inputs());
        inputs
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[
            (
                "image/config/mke2fs.conf",
                include_bytes!("../config/mke2fs.conf"),
            ),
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

    fn compile(&self, context: &BuildContext, work: &Path, out: &Path) -> Result<u64> {
        ensure!(
            context.target == self.target,
            "assembly target differs from build context"
        );
        let temp = tempfile::Builder::new()
            .prefix("assemble-")
            .tempdir_in(work)?;

        ext4::build(
            &self.tree,
            temp.path(),
            &out.join("rootfs.ext4"),
            self.layout,
        )?;
        run(tool("/usr/bin/gzip")
            .args(["-n", "-9", "-c"])
            .arg(out.join("rootfs.ext4"))
            .stdout(File::create_new(out.join("initrd.gz"))?))?;
        fs::write(out.join("cmdline.txt"), format!("{CMDLINE}\n"))?;
        let kernel = &self.dependencies["kernel"];
        kernel.recheck()?;
        fs::copy(kernel.file("bzImage")?, out.join("bzImage"))?;
        fs::copy(kernel.file("config")?, out.join("kernel.config"))?;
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
            fs::read_to_string(root.join("build-options.txt"))? == self.policy()
                && fs::read_to_string(root.join("cmdline.txt"))? == format!("{CMDLINE}\n"),
            "assembly policy mismatch"
        );

        ext4::verify(&self.tree, &root.join("rootfs.ext4"), self.layout)?;
        let unpacked = tempfile::NamedTempFile::new()?;
        run(tool("/usr/bin/gzip")
            .args(["-d", "-c"])
            .arg(root.join("initrd.gz"))
            .stdout(unpacked.reopen()?))?;
        ensure!(
            unpacked.as_file().metadata()?.len() == self.layout.bytes
                && fs::read(unpacked.path())? == fs::read(root.join("rootfs.ext4"))?,
            "initrd differs from ext4 producer output"
        );
        let kernel = &self.dependencies["kernel"];
        kernel.recheck()?;
        ensure!(
            fs::read(root.join("kernel.config"))? == kernel.read("config")?,
            "kernel configuration changed in assembly"
        );
        efi::verify(&fs::read(root.join("bzImage"))?, &Kernel::image(kernel)?)?;
        Ok(())
    }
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
