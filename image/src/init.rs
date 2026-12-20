#[cfg(test)]
use crate::{Target, recipe};
use crate::{
    assembly::{Descriptor, DeviceProfile},
    manifest::{EnginePin, NetworkProfile},
    runtime::RuntimeView,
};
use anyhow::{Context, Result, ensure};
#[cfg(test)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
const INIT: &[u8] = include_bytes!("../init/init.sh");
const NODE: &str = include_str!("../init/node.sh");
const CUDA: &str = include_str!("../init/platform/cuda.sh");
const CA: &str = include_str!("../init/ca.sh");
#[cfg(test)]
const CONFIG: &str = "init-abi=22\nnetwork=init-config-env\nengine=node-managed-single-generation-private-output\nsource-date-epoch=0\nscript-mode=0755\nroot=kernel-mounted-ext4-initrd\nshutdown=fail-stop-writers-then-tee-no-drain-wait\npreparation=init-internal-fixed-target-roles\nfd-abi=null-writeonly-fifo-node-only-kmsg3\nfd-extra=close-spares-reject-inheritable\npreparation-fds=5-7-readonly-close-before-service-exec\nservice-root=target-specific-private-readonly\nlog=pid1-and-services-busybox-tee-file-console\nlog-anchor=bootstrap-only-until-reader-ready\nkmsg=read-only-blocking-root-0600-node-only\ntools=source-built-util-linux-setpriv-static-pie\nnamespace-mount-tools=busybox-init\nservice-exec=fixed-target-and-ntpd-foreground\napplication-capabilities=net_bind_service\nengine-node-additional-capabilities=sys_admin,net_admin,setuid,setgid,setpcap\napplication-tsm=four-attribute-projection-inblob-writeonly\nntpd-capabilities=sys_time\nseccomp=not-applied-bringup\n";

#[derive(Clone, Copy)]
pub struct EngineMount {
    profile: DeviceProfile,
}

impl EngineMount {
    pub fn selected(pin: &EnginePin, engine: &Descriptor) -> Result<Self> {
        ensure!(
            pin.backend == engine.package
                && engine.device_profile == DeviceProfile::from(pin.platform),
            "engine selection differs from acquired engine"
        );
        Ok(Self {
            profile: engine.device_profile,
        })
    }
}

pub struct Init;
impl Init {
    pub fn render_node(profile: NetworkProfile, engine: EngineMount) -> Result<Vec<u8>> {
        render_for(
            std::str::from_utf8(INIT)?,
            profile,
            &node_fragment(engine.profile)?,
        )
    }

    #[cfg(test)]
    pub fn render(profile: NetworkProfile) -> Result<Vec<u8>> {
        render(std::str::from_utf8(INIT)?, profile)
    }

    pub fn render_ca(profile: NetworkProfile, runtime: &RuntimeView) -> Result<Vec<u8>> {
        render_for(std::str::from_utf8(INIT)?, profile, &ca_fragment(runtime)?)
    }
}
fn node_fragment(profile: DeviceProfile) -> Result<String> {
    let (functions, prepare, root, bind) = match profile {
        DeviceProfile::None => ("", "", "", ""),
        DeviceProfile::DedicatedNvidiaV1 => (CUDA, "gpu_prepare", "gpu_prepare_root", "gpu_bind"),
    };
    fill(
        NODE,
        &[
            ("PLATFORM_FUNCTIONS", functions),
            ("PLATFORM_PREPARE", prepare),
            ("PLATFORM_PREPARE_ROOT", root),
            ("PLATFORM_BIND", bind),
        ],
    )
}

#[cfg(test)]
fn render(template: &str, profile: NetworkProfile) -> Result<Vec<u8>> {
    render_for(template, profile, &node_fragment(DeviceProfile::None)?)
}

fn render_for(template: &str, profile: NetworkProfile, fragment: &str) -> Result<Vec<u8>> {
    let call = match profile {
        NetworkProfile::Static => "configure_static",
        NetworkProfile::Dhcp => "configure_dhcp",
    };
    Ok(fill(
        template,
        &[("NETWORK_SETUP_CALL", call), ("TARGET_FUNCTIONS", fragment)],
    )?
    .into_bytes())
}

fn ca_fragment(view: &RuntimeView) -> Result<String> {
    view.validate()?;
    // The validated path alphabet excludes quotes, colons and whitespace.
    let programs = view
        .programs
        .iter()
        .map(|(name, path)| format!("'{name}:{path}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let stores = view
        .stores
        .iter()
        .map(|path| format!("'{path}'"))
        .collect::<Vec<_>>()
        .join(" ");
    fill(
        CA,
        &[
            ("PROGRAM_PATHS", &programs),
            ("STORE_PATHS", &stores),
            ("CERTIFICATE", &view.certificate),
        ],
    )
}

// Match only template text: a validated Nix path may itself contain '@'.
fn fill(template: &str, fields: &[(&str, &str)]) -> Result<String> {
    let mut result = String::new();
    let mut seen = vec![false; fields.len()];
    let mut rest = template;
    while let Some((prefix, tail)) = rest.split_once('@') {
        result.push_str(prefix);
        let end = tail
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || *b == b'_')
            .count();
        if end == 0 || !tail[end..].starts_with('@') {
            result.push('@');
            rest = tail;
            continue;
        }
        let key = &tail[..end];
        let (i, &(_, value)) = fields
            .iter()
            .enumerate()
            .find(|(_, (name, _))| *name == key)
            .with_context(|| format!("unknown INIT marker: {key}"))?;
        ensure!(!seen[i], "duplicate INIT marker: {key}");
        seen[i] = true;
        result.push_str(value);
        rest = &tail[end + 1..];
    }
    result.push_str(rest);
    ensure!(seen.iter().all(|&found| found), "missing INIT marker");
    Ok(result)
}

#[cfg(test)]
fn policy(profile: NetworkProfile, target: Target) -> String {
    format!(
        "{CONFIG}network-profile={}\ntarget={}\n",
        profile.as_str(),
        target.as_str()
    )
}

#[cfg(test)]
fn stage_snapshot(root: &Path, script: &[u8], policy: &str) -> Result<()> {
    fs::create_dir_all(root.join("payload"))?;
    fs::set_permissions(root.join("payload"), fs::Permissions::from_mode(0o755))?;
    fs::write(root.join("init"), script)?;
    fs::set_permissions(root.join("init"), fs::Permissions::from_mode(0o755))?;
    fs::write(root.join("build-options.txt"), policy)?;
    fs::set_permissions(
        root.join("build-options.txt"),
        fs::Permissions::from_mode(0o644),
    )?;
    Ok(())
}

#[cfg(test)]
fn verify_snapshot(root: &Path, script: &[u8], policy: &str) -> Result<()> {
    let path = root.join("init");
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
        "invalid init script type/mode"
    );
    ensure!(
        fs::read(path)? == script,
        "init script differs from checked source"
    );
    ensure!(
        fs::read_to_string(root.join("build-options.txt"))? == policy,
        "init policy mismatch"
    );
    Ok(())
}

#[cfg(test)]
fn stage(root: &Path, profile: NetworkProfile) -> Result<()> {
    stage_snapshot(
        root,
        &Init::render(profile)?,
        &policy(profile, Target::Node),
    )
}

#[cfg(test)]
fn verify_files(root: &Path, profile: NetworkProfile) -> Result<()> {
    verify_snapshot(
        root,
        &Init::render(profile)?,
        &policy(profile, Target::Node),
    )
}

#[cfg(test)]
#[path = "../../tests/image/init.rs"]
mod tests;
