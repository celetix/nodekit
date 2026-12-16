//! Independently reconstruct the exact expected guest tree. Never execute
//! guest programs in the verifier or take expected file hashes from the peer.
use crate::{
    Target,
    artifact::{Artifact, FileInfo, file_hash},
    cache::Captured,
    efi, elf,
    environment::{capture, tool},
    ext4,
    init::{EngineMount, Init},
    manifest::{NetworkProfile, Platform, attribute_parts, is_sha256},
    nix, runtime,
    tree::{Content, Tree},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
const NTP: &str = include_str!("../config/ntp.conf");
const BASE: &str = include_str!("../config/kernel/base.config");
const NODE: &str = include_str!("../config/kernel/node.config");
const CUDA: &str = include_str!("../config/kernel/cuda.config");
const CA: &str = include_str!("../config/kernel/ca.config");
const DHCP: &str = "CONFIG_PACKET=y\n";
// The producer fixes boot policy, not root contents. EFI packaging never rebuilds it.
pub const CMDLINE: &str = "console=ttyS0 random.trust_cpu=on random.trust_bootloader=off initrd=/EFI/BOOT/initrd.gz initrd=/EFI/BOOT/initrd.1 root=/dev/ram0 rootfstype=ext4 rw init=/init";
/// Closed set of reviewed Node INIT policies; never shell code or caller device paths.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceProfile {
    #[default]
    None,
    DedicatedNvidiaV1,
}

impl From<Platform> for DeviceProfile {
    fn from(platform: Platform) -> Self {
        match platform {
            Platform::None => Self::None,
            Platform::Cuda => Self::DedicatedNvidiaV1,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    // Field order is part of the exact JSON emitted by components/engine/default.nix.
    pub schema: u32,
    pub package: String,
    pub store_path: PathBuf,
    pub model_integrity: String,
    pub closure_sha256: String,
    pub sha256: String,
    pub bytes: u64,
    pub entrypoint: String,
    pub device_profile: DeviceProfile,
}

impl Descriptor {
    pub fn check(&self) -> Result<()> {
        attribute_parts(&self.package)?;
        ensure!(
            self.schema == 3
                && self.model_integrity == "fs-verity"
                && self.entrypoint == "/usr/bin/engine"
                && self.bytes > 0
                && self.store_path.to_str().is_some_and(crate::nix::store_path)
                && is_sha256(&self.closure_sha256)
                && is_sha256(&self.sha256),
            "invalid engine descriptor"
        );
        Ok(())
    }

    pub fn verify_volume(&self, volume: &Path) -> Result<FileInfo> {
        self.check()?;
        let meta = fs::symlink_metadata(volume)?;
        ensure!(
            meta.is_file() && meta.len() == self.bytes,
            "unexpected engine volume inode or size"
        );
        let mut magic = [0; 4];
        fs::File::open(volume)?.read_exact(&mut magic)?;
        ensure!(magic == *b"hsqs", "not a SquashFS volume");
        let info = file_hash(volume)?;
        ensure!(
            info.sha256 == self.sha256 && info.bytes == self.bytes,
            "engine volume does not match descriptor"
        );
        Ok(info)
    }
}

// Shared Kconfig parsing/checking; each producer still owns its config policy.
pub fn config_values(text: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let pair = if let Some(value) = line
            .strip_prefix("# ")
            .and_then(|s| s.strip_suffix(" is not set"))
        {
            Some((value, "n"))
        } else if line.starts_with("CONFIG_") {
            Some(line.split_once('=').context("invalid Kconfig assignment")?)
        } else {
            ensure!(line.starts_with('#'), "invalid Kconfig line: {line}");
            None
        };
        if let Some((name, value)) = pair {
            ensure!(
                name.starts_with("CONFIG_") && !value.is_empty(),
                "invalid Kconfig value"
            );
            ensure!(
                values.insert(name.into(), value.into()).is_none(),
                "duplicate Kconfig symbol: {name}"
            );
        }
    }
    Ok(values)
}

fn check_config(requested: &str, resolved: &str) -> Result<()> {
    let resolved = config_values(resolved)?;
    let mut mismatches = Vec::new();
    for (name, expected) in config_values(requested)? {
        let actual = resolved.get(&name).map_or("n", String::as_str);
        if actual != expected {
            mismatches.push(format!("{name}: wanted {expected}, got {actual}"));
        }
    }
    ensure!(
        mismatches.is_empty(),
        "config requirements were not satisfied:\n{}",
        mismatches.join("\n")
    );
    Ok(())
}

#[derive(Clone, Copy)]
pub enum Variant {
    Init(Target),
    Dhcp,
    Ntpd,
}

impl Variant {
    pub fn applets(self) -> &'static str {
        match self {
            Self::Init(Target::Node) => {
                "chmod\nchown\nenv\nhexdump\ninsmod\nip\nkill\nln\nmkdir\nmkfifo\nmknod\nmount\npivot_root\npoweroff\nrmdir\nsh\nsleep\nstat\ntee\numount\nunlink\nunshare\n"
            }
            Self::Init(Target::Ca) => {
                "chmod\nchown\nenv\nhexdump\nip\nkill\nln\nmkdir\nmkfifo\nmount\npivot_root\npoweroff\nrmdir\nsh\nsleep\nstat\ntee\numount\nunlink\nunshare\n"
            }
            Variant::Dhcp => "cat\nchmod\necho\nmkdir\nrm\nsh\n",
            Variant::Ntpd => "ntpd\n",
        }
    }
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

fn part_names(target: Target, network: NetworkProfile) -> Vec<&'static str> {
    let mut names = vec!["init", "setpriv", "initTools", "kernel", "ntpd", "rootfs"];
    match target {
        Target::Node => names.push("nodekit"),
        Target::Ca => names.extend(["workspace", "bootstrap", "ca", "image"]),
    }
    if network == NetworkProfile::Dhcp {
        names.extend(["dhcpcd", "hooks"]);
    }
    names.sort_unstable();
    names
}

fn executable(tree: &mut Tree, guest: &str, binary: &Path) -> Result<()> {
    tree.file(guest, 0o755, &elf::verify_static_pie(binary)?)
}
fn busybox(tree: &mut Tree, root: &Path, variant: Variant) -> Result<()> {
    let (mut seed, binary, path) = match variant {
        Variant::Init(_) => (
            include_str!("../config/busybox/init.config").to_owned(),
            "busybox",
            "bin/busybox-init",
        ),
        Variant::Dhcp => (
            include_str!("../config/busybox/dhcp.config").to_owned(),
            "busybox",
            "usr/libexec/busybox-dhcp",
        ),
        Variant::Ntpd => (
            include_str!("../config/busybox/ntpd.config").to_owned(),
            "ntpd",
            "usr/sbin/ntpd",
        ),
    };
    if matches!(variant, Variant::Init(Target::Node)) {
        seed.push_str("\nCONFIG_MODPROBE_SMALL=y\nCONFIG_INSMOD=y\nCONFIG_MKNOD=y\n");
    }
    check_config(&seed, &fs::read_to_string(root.join("config"))?)?;
    let table = fs::read_to_string(root.join("applet_tables.h"))?;
    ensure!(
        table_applets(&table)? == variant.applets(),
        "unexpected BusyBox applets"
    );
    if matches!(variant, Variant::Ntpd) {
        ensure!(
            table.contains("#define SINGLE_APPLET_MAIN ntpd_main"),
            "expected standalone ntpd"
        );
    } else {
        ensure!(
            fs::read_to_string(root.join("applets"))? == variant.applets(),
            "dispatcher mismatch"
        );
    }
    executable(tree, path, &root.join(binary))
}
fn seed(target: Target, network: NetworkProfile, platform: Platform, verity: bool) -> String {
    [
        BASE,
        if target == Target::Node { NODE } else { CA },
        match (target, platform) {
            (Target::Node, Platform::Cuda) => CUDA,
            (Target::Node, Platform::None) => "CONFIG_MODULES=n\n",
            (Target::Ca, _) => "",
        },
        if network == NetworkProfile::Dhcp {
            DHCP
        } else {
            ""
        },
        if verity { "CONFIG_FS_VERITY=y\n" } else { "" },
    ]
    .join("\n")
}

// Linux x86 boot protocol: kernel_version is relative to the start of the
// setup code at 0x200. Bind the actual boot release to the evaluated bundle.
fn kernel_release(image: &[u8]) -> Result<&str> {
    let field = image.get(0x20e..0x210).context("missing kernel_version")?;
    let offset = usize::from(u16::from_le_bytes(field.try_into()?));
    ensure!(offset != 0, "missing kernel version string");
    let version = image
        .get(0x200 + offset..)
        .context("invalid kernel_version")?;
    let end = version
        .iter()
        .take(256)
        .position(|&b| b == 0)
        .context("unterminated kernel version")?;
    let release = std::str::from_utf8(&version[..end])?
        .split_ascii_whitespace()
        .next()
        .context("empty kernel release")?;
    ensure!(
        release
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
        "invalid kernel release"
    );
    Ok(release)
}

fn kernel(
    tree: &mut Tree,
    root: &Path,
    target: Target,
    profile: NetworkProfile,
    platform: Platform,
    verity: bool,
) -> Result<u64> {
    let mut elf = [0; 64];
    File::open(root.join("vmlinux"))?.read_exact(&mut elf)?;
    let mut boot = [0; 0x238];
    File::open(root.join("bzImage"))?.read_exact(&mut boot)?;
    check_headers(&elf, &boot)?;
    let kernel = fs::read(root.join("bzImage"))?;
    let release = kernel_release(&kernel)?;
    let bundle = format!("nodekit-{}-kernel-{release}", target.as_str());
    ensure!(
        root.file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.split_once('-'))
            .is_some_and(|(_, name)| name == bundle),
        "wrong kernel role or release"
    );
    let config = fs::read_to_string(root.join("config"))?;
    check_config(&seed(target, profile, platform, verity), &config)?;
    ensure!(
        config_values(&config)?
            .get("CONFIG_FS_VERITY")
            .map_or("n", String::as_str)
            == if verity { "y" } else { "n" },
        "kernel model read policy differs from selected backend"
    );
    ensure!(
        config_values(&config)?["CONFIG_CMDLINE"] == format!("\"{CMDLINE}\""),
        "boot policy mismatch"
    );
    let map = fs::read_to_string(root.join("System.map"))?;
    for symbol in ["_text", "initrd_load", "rd_load_image", "ext4_fill_super"] {
        ensure!(
            map.lines().any(|l| l.ends_with(&format!(" {symbol}"))),
            "kernel symbol missing: {symbol}"
        );
    }
    let prefix = format!("payload/lib/modules/{release}/");
    let mut files = BTreeMap::new();
    index_bundle(root, root, &prefix, &mut files)?;
    let modular = target == Target::Node && platform == Platform::Cuda;
    if modular {
        for module in ["nvidia", "nvidia-uvm"] {
            ensure!(
                files.contains_key(&format!("{prefix}kernel/drivers/video/{module}.ko")),
                "missing CUDA module: {module}"
            );
        }
    }
    let mut bytes = 0u64;
    for (path, info) in files {
        if let Some(dest) = path.strip_prefix("payload/") {
            ensure!(modular, "unexpected kernel payload");
            bytes = bytes
                .checked_add(info.bytes)
                .context("module size overflow")?;
            tree.add(dest, 0o444, Content::Artifact(root.join(&path), info))?;
        }
    }
    Ok(bytes)
}

fn verify_producers(
    farm: &Path,
    producers: &BTreeMap<String, PathBuf>,
    expected: &[&str],
) -> Result<()> {
    ensure!(
        producers
            .keys()
            .map(String::as_str)
            .eq(expected.iter().copied()),
        "wrong Linux producer set"
    );
    ensure!(
        fs::symlink_metadata(farm)?.is_dir() && fs::read_dir(farm)?.count() == producers.len(),
        "wrong verification input inventory"
    );
    for (name, path) in producers {
        ensure!(
            path.to_str().is_some_and(nix::store_path),
            "invalid producer path"
        );
        ensure!(
            fs::read_link(farm.join(name))?.as_os_str() == path.as_os_str(),
            "producer differs from the evaluated Nix graph: {name}"
        );
    }
    Ok(())
}

pub fn verify_root(
    c: &Captured,
    closure: &[u8],
    farm: &Path,
    paths: &BTreeMap<String, PathBuf>,
    volume: Option<VerifiedVolume>,
) -> Result<FileInfo> {
    let target = c.identity.target;
    let profile = c.manifest.assembly.network_profile;
    let engine = &c.manifest.components.engine;
    verify_producers(farm, paths, &part_names(target, profile))?;
    for path in paths.values() {
        ensure!(path.canonicalize()? == *path, "redirected producer path");
    }
    let mut tree = Tree::default();
    let verity = volume
        .as_ref()
        .is_some_and(|v| v.descriptor.model_integrity == "fs-verity");
    let module_bytes = kernel(
        &mut tree,
        &paths["kernel"],
        target,
        profile,
        engine.platform,
        verity,
    )?;
    let (script, layout) = match (target, volume) {
        (Target::Node, Some(verified)) => {
            // The same pinned cacert output as CA, copied into the small Node
            // root instead of exposing a Nix store or an operator-supplied file.
            tree.file(
                "etc/ssl/certs/ca-certificates.crt",
                0o644,
                &fs::read(&crate::environment::inventory()?.certificate)?,
            )?;
            tree.file(
                "etc/nodekit/engine-artifact.json",
                0o444,
                &serde_json::to_vec(&verified.descriptor)?,
            )?;
            tree.add(
                "opt/nodekit/engine.squashfs",
                0o444,
                Content::Artifact(verified.path, verified.info),
            )?;
            let mount = EngineMount::selected(engine, &verified.descriptor)?;
            (
                Init::render_node(profile, mount)?,
                ext4::Layout::node(verified.descriptor.bytes, module_bytes)?,
            )
        }
        (Target::Ca, None) => {
            ensure!(module_bytes == 0, "CA cannot include kernel modules");
            let view = runtime::verify(&paths["bootstrap"], closure, &mut tree)?;
            let workspace = &paths["workspace"];
            c.source.verify_staged(workspace, &c.sources)?;
            for (name, data) in &c.sources.files {
                tree.file(&format!("workspace/nodekit/{name}"), 0o444, data)?;
            }
            for (name, data) in &c.source.files {
                tree.file(&format!("workspace/nodekit/{name}"), 0o444, data)?;
            }
            tree.add("workspace/nodekit/target/image", 0o755, Content::Directory)?;
            (Init::render_ca(profile, &view)?, ext4::Layout::CA)
        }
        _ => anyhow::bail!("wrong engine composition"),
    };
    ensure!(
        fs::read(&paths["init"])? == script,
        "INIT differs from approved policy"
    );
    tree.file("init", 0o755, &script)?;
    system_files(&mut tree, c, paths)?;
    let root = &paths["rootfs"];
    let expected = file_hash(root)?;
    ensure!(
        expected.mode == 0o444 && expected.bytes == layout.bytes,
        "invalid ext4 store output"
    );
    ext4::verify(&tree, root, layout)?;
    Ok(expected)
}

pub fn verify_boot(image: &Artifact, c: &Captured, kernel: &Path, root: &FileInfo) -> Result<()> {
    image.expect("assembly")?;
    ensure!(
        image.target == c.identity.target && image.key() == c.identity.key()?,
        "wrong Linux identity"
    );
    efi::verify(&image.read("bzImage")?, &fs::read(kernel.join("bzImage"))?)?;
    ensure!(
        image.read("kernel.config")? == fs::read(kernel.join("config"))?
            && image.read("cmdline.txt")? == format!("{CMDLINE}\n").as_bytes(),
        "boot policy mismatch"
    );
    crate::stream_io::stdout(
        tool("gzip")
            .args(["-d", "-c"])
            .arg(image.root().join("initrd.gz")),
        |r| crate::stream_io::checked_copy(r, std::io::sink(), root.bytes, &root.sha256),
    )
}

pub struct VerifiedVolume {
    descriptor: Descriptor,
    path: PathBuf,
    info: FileInfo,
}

pub fn verify_engine(
    farm: &Path,
    paths: &BTreeMap<String, PathBuf>,
    output: &Path,
    pin: &crate::manifest::EnginePin,
) -> Result<VerifiedVolume> {
    verify_producers(farm, paths, &["closure", "engine", "engineShell"])?;
    for path in paths.values() {
        ensure!(path.canonicalize()? == *path, "redirected engine producer");
    }
    ensure!(
        output.canonicalize()? == output && fs::read_dir(output)?.count() == 2,
        "unexpected engine volume inventory"
    );
    let volume = output.join("engine.squashfs");
    let metadata = crate::cache::read_bounded(&output.join("engine-artifact.json"), 4096)?;
    let descriptor: Descriptor = serde_json::from_slice(&metadata)?;
    if pin.backend == "mock" {
        elf::verify_static_pie(&paths["engine"].join("bin/engine"))?;
    }
    let info = descriptor.verify_volume(&volume)?;
    let raw = capture(
        tool("nix")
            .args([
                "--store",
                "local",
                "--extra-experimental-features",
                "nix-command",
                "path-info",
                "--recursive",
                "--json",
            ])
            .arg(&paths["engine"])
            .arg(&paths["engineShell"]),
    )?;
    let (closure_sha256, roots) = nix::closure_digest(raw.as_bytes())?;
    let listed = fs::read_to_string(paths["closure"].join("store-paths"))?;
    let mut packaged = listed.lines().map(PathBuf::from).collect::<Vec<_>>();
    packaged.sort();
    ensure!(
        packaged == roots,
        "engine and shell closure differs from SquashFS input list"
    );
    ensure!(
        descriptor.package == pin.backend
            && descriptor.store_path == paths["engine"]
            && descriptor.device_profile == DeviceProfile::from(pin.platform)
            && descriptor.closure_sha256 == closure_sha256
            && info.mode == 0o444
            && metadata == serde_json::to_vec(&descriptor)?,
        "engine descriptor differs from verified closure or policy"
    );
    Ok(VerifiedVolume {
        descriptor,
        path: volume,
        info,
    })
}

fn check_setpriv_link(map: &str, roots: &[PathBuf]) -> Result<()> {
    let archive = map
        .lines()
        .find_map(|line| {
            let path = line.strip_suffix("(cap-ng.o)")?;
            let root = path.strip_suffix("/lib/libcap-ng.a")?;
            roots.iter().any(|p| p == Path::new(root)).then_some(path)
        })
        .context("missing approved libcap-ng archive member")?;
    ensure!(
        map.lines()
            .any(|line| line.strip_prefix("LOAD ") == Some(archive))
            && map.lines().any(|line| {
                let mut fields = line.split_whitespace();
                fields
                    .next()
                    .and_then(|s| s.strip_prefix("0x"))
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .is_some_and(|address| address != 0)
                    && fields.next() == Some("capng_apply")
                    && fields.next().is_none()
            }),
        "setpriv missing linked capability support"
    );
    Ok(())
}

fn system_files(tree: &mut Tree, c: &Captured, paths: &BTreeMap<String, PathBuf>) -> Result<()> {
    let target = c.identity.target;
    let profile = c.manifest.assembly.network_profile;
    for name in if target == Target::Ca {
        &["ca", "image"][..]
    } else {
        &["nodekit"][..]
    } {
        let binary = paths[*name].join("bin").join(name);
        let bytes = elf::verify_static_pie(&binary)?;
        let data = elf::embedded_data(&bytes)?;
        if *name == "image" {
            c.sources.verify_embedded(data)?;
        } else {
            c.source.verify_embedded(data)?;
        }
        tree.file(&format!("usr/bin/{name}"), 0o755, &bytes)?;
    }
    let setpriv = &paths["setpriv"];
    check_setpriv_link(
        &fs::read_to_string(setpriv.join("link-map.txt"))?,
        &crate::environment::inventory()?.roots,
    )?;
    executable(tree, "usr/bin/setpriv", &setpriv.join("setpriv"))?;
    busybox(tree, &paths["initTools"], Variant::Init(target))?;
    busybox(tree, &paths["ntpd"], Variant::Ntpd)?;
    if profile == NetworkProfile::Dhcp {
        let root = &paths["dhcpcd"];
        check_configuration(
            &fs::read_to_string(root.join("config.h"))?,
            &fs::read_to_string(root.join("config.mk"))?,
        )?;
        executable(tree, "usr/sbin/dhcpcd", &root.join("dhcpcd"))?;
        tree.file(
            "etc/dhcpcd.conf",
            0o644,
            include_bytes!("../config/dhcpcd.conf"),
        )?;
        tree.file(
            "usr/libexec/dhcpcd-hooks/20-resolv.conf",
            0o644,
            &fs::read(root.join("20-resolv.conf"))?,
        )?;
        tree.file(
            "usr/libexec/dhcpcd-run-hooks",
            0o755,
            &fs::read(root.join("dhcpcd-run-hooks"))?,
        )?;
        tree.add(
            "bin/sh",
            0o777,
            Content::Symlink("/usr/libexec/busybox-dhcp".into()),
        )?;
        busybox(tree, &paths["hooks"], Variant::Dhcp)?;
    }
    tree.add("lost+found", 0o700, Content::Directory)?;
    for directory in ["dev", "proc", "sys", "run", "tmp"] {
        tree.add(
            directory,
            if directory == "tmp" { 0o1777 } else { 0o755 },
            Content::Directory,
        )?;
    }
    tree.add("dev/console", 0o600, Content::Character(5, 1))?;
    tree.add("dev/null", 0o666, Content::Character(1, 3))?;

    network_files(tree, profile, NTP)?;
    tree.text("etc/hostname", "nodekit\n")?;
    tree.text("etc/hosts", "127.0.0.1 localhost nodekit\n")?;
    // Omit nsswitch.conf: use the pinned libc's default lookup policy.
    let passwd = match target {
        Target::Ca => {
            "root:x:0:0:root:/:/sbin/nologin\nca:x:10001:10001:ca:/tmp:/sbin/nologin\nntpd:x:10002:10002:ntpd:/run/ntpd:/sbin/nologin\n"
        }
        Target::Node => {
            "root:x:0:0:root:/:/sbin/nologin\nnodekit:x:10001:10001:nodekit:/run/nodekit:/sbin/nologin\nntpd:x:10002:10002:ntpd:/run/ntpd:/sbin/nologin\n"
        }
    };
    tree.text("etc/passwd", passwd)?;
    if target == Target::Ca {
        tree.text("etc/group", "root:x:0:\nca:x:10001:\nntpd:x:10002:\n")?;
    }

    Ok(())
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

fn network_files(tree: &mut Tree, profile: NetworkProfile, ntp: &str) -> Result<()> {
    ipv4(
        ntp.strip_suffix('\n')
            .ok_or_else(|| anyhow::anyhow!("NTP peer requires one canonical line"))?,
    )?;
    tree.text("etc/ntp.conf", ntp)?;
    // INIT or the pinned DHCP hook writes this inode in place at boot.
    tree.text("etc/resolv.conf", "")?;
    if profile == NetworkProfile::Dhcp {
        for command in ["cat", "chmod", "echo", "mkdir", "rm"] {
            tree.add(
                &format!("usr/libexec/dhcpcd-bin/{command}"),
                0o777,
                Content::Symlink("/usr/libexec/busybox-dhcp".into()),
            )?;
        }
    }
    Ok(())
}

fn index_bundle(
    root: &Path,
    dir: &Path,
    prefix: &str,
    files: &mut BTreeMap<String, FileInfo>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("non-UTF8 module bundle path")?;
        crate::tree::safe_path(relative)?;
        ensure!(
            relative.split('/').count() <= 16,
            "module bundle path too deep"
        );
        if entry.file_type()?.is_dir() {
            index_bundle(root, &path, prefix, files)?;
        } else {
            ensure!(
                matches!(relative, "bzImage" | "config" | "System.map" | "vmlinux")
                    || (relative.starts_with(prefix)
                        && path.extension() == Some(std::ffi::OsStr::new("ko")))
                    || relative.starts_with("payload/lib/firmware/"),
                "unexpected module bundle file: {relative}"
            );
            let artifact = file_hash(&path)?;
            ensure!(
                artifact.bytes > 0 && files.len() < 8192,
                "invalid module bundle inventory"
            );
            files.insert(relative.to_owned(), artifact);
        }
    }
    Ok(())
}

fn check_headers(elf: &[u8; 64], boot: &[u8; 0x238]) -> Result<()> {
    elf::x86_64_header(elf).context("vmlinux is not x86_64 ELF")?;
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
        let values = config_values(BASE).unwrap();
        assert_eq!(values["CONFIG_CMDLINE"], format!("\"{CMDLINE}\""));
        assert_eq!(values["CONFIG_INITRAMFS_SOURCE"], "\"\"");
        assert_eq!(values["CONFIG_CMDLINE_OVERRIDE"], "y");
        assert_eq!(values["CONFIG_BLK_DEV_RAM_SIZE"], "8388608");
        assert_eq!(values["CONFIG_UNIX98_PTYS"], "y");
        // Pinned OpenSSL's UDP fixture requires AF_INET6 socket creation even
        // when an isolated builder has no IPv6 uplink. Do not skip its tests.
        assert_eq!(values["CONFIG_IPV6"], "y");
        assert_eq!(values["CONFIG_IPV6_SIT"], "n");
        assert_eq!(values["CONFIG_IPV6_TUNNEL"], "n");
        assert_eq!(values["CONFIG_SWAP"], "n");
        assert_eq!(values["CONFIG_EXT4_FS"], "y");
        assert_eq!(values["CONFIG_EFI_PARTITION"], "y");
        assert_eq!(values["CONFIG_MISC_FILESYSTEMS"], "y");
        assert_eq!(values["CONFIG_CRYPTO_SHA256"], "y");
        assert!(!BASE.contains("CONFIG_INITRAMFS_FORCE=y"));
    }

    #[test]
    fn capability_support_requires_a_selected_archive_member_and_linked_symbol() {
        let roots = [PathBuf::from("/nix/store/selected")];
        let archive = "/nix/store/selected/lib/libcap-ng.a";
        let map = format!("{archive}(cap-ng.o)\nLOAD {archive}\n  0x1000  capng_apply\n");
        check_setpriv_link(&map, &roots).unwrap();
        for invalid in [
            map.replace("selected", "foreign"),
            map.replace("(cap-ng.o)", ""),
            map.replace("LOAD ", ""),
            map.replace("0x1000", "0x0"),
            map.replace("capng_apply", "capng_apply_caps"),
        ] {
            assert!(check_setpriv_link(&invalid, &roots).is_err());
        }
    }

    #[test]
    fn target_and_network_select_exactly_one_role_seed() {
        for profile in [NetworkProfile::Static, NetworkProfile::Dhcp] {
            for (target, platform, expected, excluded) in [
                (Target::Node, Platform::Cuda, NODE, CA),
                (Target::Node, Platform::None, NODE, CA),
                (Target::Ca, Platform::Cuda, CA, NODE),
                (Target::Ca, Platform::None, CA, NODE),
            ] {
                let kernel = seed(target, profile, platform, target == Target::Node);
                assert_eq!(
                    kernel.contains("CONFIG_FS_VERITY=y"),
                    target == Target::Node
                );
                assert!(kernel.as_str().contains(expected));
                assert!(!kernel.as_str().contains(excluded));
                let values = config_values(kernel.as_str()).unwrap();
                let cuda = target == Target::Node && platform == Platform::Cuda;
                assert_eq!(values["CONFIG_MODULES"], if cuda { "y" } else { "n" });
                assert_eq!(kernel.contains(CUDA), cuda);
                let (worker, engine) = match target {
                    Target::Node => ("n", "y"),
                    Target::Ca => ("y", "n"),
                };
                assert_eq!(values["CONFIG_USER_NS"], worker);
                assert_eq!(values["CONFIG_TUN"], "n");
                for key in [
                    "CONFIG_BLK_DEV_LOOP",
                    "CONFIG_SQUASHFS",
                    "CONFIG_SQUASHFS_ZSTD",
                ] {
                    assert_eq!(values[key], engine, "{target:?}: {key}");
                }
                assert_eq!(values["CONFIG_FILE_LOCKING"], "y");
                assert_eq!(
                    values.get("CONFIG_PACKET").map(String::as_str),
                    (profile == NetworkProfile::Dhcp).then_some("y")
                );
            }
        }
    }

    #[test]
    fn verification_links_must_match_the_exact_evaluated_producers() {
        for target in [Target::Ca, Target::Node] {
            let profile = NetworkProfile::Dhcp;
            let names = part_names(target, profile);
            let expected = names
                .clone()
                .into_iter()
                .map(|name| {
                    (
                        name.to_owned(),
                        PathBuf::from(format!("/nix/store/{}-{name}", "a".repeat(32))),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let farm = tempfile::tempdir().unwrap();
            for (name, path) in &expected {
                std::os::unix::fs::symlink(path, farm.path().join(name)).unwrap();
            }
            let check = |inputs| verify_producers(farm.path(), inputs, &names);
            check(&expected).unwrap();
            let mut swapped = expected.clone();
            swapped.insert("kernel".into(), expected["rootfs"].clone());
            swapped.insert("rootfs".into(), expected["kernel"].clone());
            assert!(check(&swapped).is_err());
            let mut missing = expected.clone();
            missing.remove("setpriv");
            assert!(check(&missing).is_err());
            let mut outside = expected.clone();
            outside.insert("init".into(), "/tmp/other-init".into());
            assert!(check(&outside).is_err());
            let extra = farm.path().join("extra");
            fs::write(&extra, "unknown").unwrap();
            assert!(check(&expected).is_err());
            fs::remove_file(extra).unwrap();
            let link = farm.path().join("kernel");
            fs::remove_file(&link).unwrap();
            assert!(check(&expected).is_err());
            fs::write(link, "not a symlink").unwrap();
            assert!(check(&expected).is_err());
        }
    }

    #[test]
    fn boot_release_requires_a_bounded_numeric_kernel_version() {
        let mut bytes = vec![0_u8; 0x240];
        assert!(kernel_release(&bytes).is_err());
        bytes[0x20e..0x210].copy_from_slice(&0x40_u16.to_le_bytes());
        bytes.extend_from_slice(b"6.18.67 (nixbld@localhost) #1");
        assert!(kernel_release(&bytes).is_err());
        bytes.push(0);
        assert_eq!(kernel_release(&bytes).unwrap(), "6.18.67");
        bytes[0x240] = b'/';
        assert!(kernel_release(&bytes).is_err());
    }

    #[test]
    fn module_payload_cannot_import_host_links_or_other_releases() {
        let root = tempfile::tempdir().unwrap();
        let prefix = "payload/lib/modules/6.18.60/";
        let dir = root.path().join(prefix);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("test.ko"), b"fixture").unwrap();
        let scan = || index_bundle(root.path(), root.path(), prefix, &mut BTreeMap::new());
        scan().unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("other.ko")).unwrap();
        assert!(scan().is_err());
        fs::remove_file(dir.join("other.ko")).unwrap();
        fs::rename(&dir, dir.parent().unwrap().join("6.18.61")).unwrap();
        assert!(scan().is_err());
    }

    #[test]
    fn rejects_non_kernel_binaries() {
        let mut elf = [0; 64];
        let mut boot = [0; 0x238];
        assert!(check_headers(&elf, &boot).is_err());
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[18] = 62;
        boot[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
        boot[0x202..0x206].copy_from_slice(b"HdrS");
        boot[0x236] = 1;
        check_headers(&elf, &boot).unwrap();
        elf[18] = 183;
        assert!(check_headers(&elf, &boot).is_err());
    }
}

#[cfg(test)]
#[path = "../../tests/image/dhcpcd.rs"]
mod dhcpcd;
#[cfg(test)]
#[path = "../../tests/image/kconfig.rs"]
mod kconfig;
#[cfg(test)]
#[path = "../../tests/image/network_assembly.rs"]
mod network;
#[cfg(test)]
#[path = "../../tests/image/network_build.rs"]
mod network_build;

#[cfg(test)]
mod engine_tests {
    use super::*;

    #[test]
    fn descriptor_preserves_producer_field_order() {
        let bytes = concat!(
            r#"{"schema":3,"package":"vllm","store_path":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-engine","#,
            r#""model_integrity":"fs-verity","closure_sha256":"0000000000000000000000000000000000000000000000000000000000000000","#,
            r#""sha256":"1111111111111111111111111111111111111111111111111111111111111111","bytes":4096,"#,
            r#""entrypoint":"/usr/bin/engine","device_profile":"dedicated-nvidia-v1"}"#,
        ).as_bytes();
        let descriptor: Descriptor = serde_json::from_slice(bytes).unwrap();
        descriptor.check().unwrap();
        assert_eq!(serde_json::to_vec(&descriptor).unwrap(), bytes);

        let cuda = crate::manifest::EnginePin {
            backend: "vllm".into(),
            platform: Platform::Cuda,
        };
        let mock = crate::manifest::EnginePin {
            backend: "mock".into(),
            platform: Platform::None,
        };
        assert!(EngineMount::selected(&cuda, &descriptor).is_ok());
        assert!(EngineMount::selected(&mock, &descriptor).is_err());
        let mut changed = descriptor;
        changed.package = "mock".into();
        assert!(EngineMount::selected(&cuda, &changed).is_err());
        assert!(EngineMount::selected(&mock, &changed).is_err());
        changed.device_profile = DeviceProfile::None;
        assert!(EngineMount::selected(&mock, &changed).is_ok());
    }

    #[test]
    fn descriptor_binds_entrypoint_and_exact_detached_volume() {
        let dir = tempfile::tempdir().unwrap();
        let volume = dir.path().join("engine.squashfs");
        let bytes = b"hsqs-fixture";
        fs::write(&volume, bytes).unwrap();
        let mut d = Descriptor {
            schema: 3,
            model_integrity: "fs-verity".into(),
            device_profile: DeviceProfile::None,
            package: "test.engine".into(),
            store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-engine".into(),
            closure_sha256: "0".repeat(64),
            sha256: crate::recipe::sha256(bytes),
            bytes: bytes.len() as u64,
            entrypoint: "/usr/bin/engine".into(),
        };
        d.verify_volume(&volume).unwrap();
        d.model_integrity = "unchecked".into();
        assert!(d.check().is_err());
        d.model_integrity = "fs-verity".into();
        fs::write(&volume, b"hsqs-CHANGED").unwrap();
        assert!(d.verify_volume(&volume).is_err());
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&volume, &link).unwrap();
        assert!(d.verify_volume(&link).is_err());
        d.entrypoint = "/bin/sh".into();
        assert!(d.check().is_err());
    }
}
