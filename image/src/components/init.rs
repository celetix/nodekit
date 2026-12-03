use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use super::{
    BuildContext, Component, Dependency, Payload, RecipeInput, SourceIdentity,
    busybox::{BusyBox, Variant},
    runtime::{Runtime, RuntimeView},
    setpriv::Setpriv,
};
use crate::{Target, elf, manifest::NetworkProfile, recipe};

mod ca;

const INIT: &[u8] = include_bytes!("../../init/init.sh");
const CONFIG: &str = "init-abi=8\nsource-date-epoch=0\nscript-mode=0755\nroot=kernel-mounted-ext4-initrd\nshutdown=fail-stop-writers-then-tee-no-drain-wait\npreparation=init-internal-fixed-target-roles\nfd-abi=null-writeonly-fifo-node-only-kmsg3\nfd-extra=close-spares-reject-inheritable\npreparation-fds=4-6-readonly-close-before-service-exec\nservice-root=target-specific-private-readonly\nlog=pid1-and-services-busybox-tee-file-console\nlog-anchor=bootstrap-only-until-reader-ready\nkmsg=read-only-blocking-root-0600-node-only\ntools=source-built-util-linux-setpriv-static-pie\nnamespace-mount-tools=busybox-init\nservice-exec=fixed-target-and-ntpd-foreground\napplication-capabilities=net_bind_service\napplication-tsm=four-attribute-projection-inblob-writeonly\nntpd-capabilities=sys_time\nseccomp=not-applied-bringup\n";

pub struct Init {
    setup_busybox: Dependency,
    setpriv: Dependency,
    runtime: Option<Dependency>,
    source_sha256: String,
    profile: NetworkProfile,
    target: Target,
    script: Vec<u8>,
}

impl Init {
    pub fn new(
        init: PathBuf,
        setpriv: PathBuf,
        profile: NetworkProfile,
        target: Target,
        runtime: Option<PathBuf>,
    ) -> Result<Self> {
        let setup_busybox = Dependency::open("busybox-init", init)?;
        let setpriv = Dependency::open("setpriv", setpriv)?;
        let runtime = runtime
            .map(|path| Dependency::open("runtime", path))
            .transpose()?;
        let view = runtime.as_ref().map(Runtime::view).transpose()?;
        let script = Self::render_target(profile, target, view.as_ref())?;
        let mut hash = Sha256::new();
        recipe::hash_field(&mut hash, b"nodekit:ext4-init-script:v8");
        recipe::hash_field(&mut hash, target.as_str().as_bytes());
        recipe::hash_field(&mut hash, &script);
        for dependency in [&setup_busybox, &setpriv].into_iter().chain(runtime.iter()) {
            recipe::hash_field(&mut hash, dependency.key().as_bytes());
            recipe::hash_field(&mut hash, dependency.payload_hash()?.as_bytes());
        }
        Ok(Self {
            setup_busybox,
            setpriv,
            runtime,
            source_sha256: format!("{:x}", hash.finalize()),
            profile,
            target,
            script,
        })
    }

    pub fn render(profile: NetworkProfile) -> Result<Vec<u8>> {
        render(std::str::from_utf8(INIT)?, profile)
    }

    pub fn render_target(
        profile: NetworkProfile,
        target: Target,
        runtime: Option<&RuntimeView>,
    ) -> Result<Vec<u8>> {
        render_for(std::str::from_utf8(INIT)?, profile, target, runtime)
    }

    pub fn payload(output: &Dependency) -> Result<Payload<'_>> {
        output.expect("init")?;
        Ok(output.payload("payload/"))
    }

    pub fn script(output: &Dependency) -> Result<Vec<u8>> {
        output.expect("init")?;
        output.read("init")
    }
}

impl Component for Init {
    type Pins = ();

    fn implementation_inputs() -> Vec<RecipeInput> {
        let mut inputs = vec![
            (
                "image/src/components/init.rs",
                include_bytes!("init.rs").as_slice(),
            ),
            (
                "image/src/components/init/ca.rs",
                include_bytes!("init/ca.rs").as_slice(),
            ),
        ];
        inputs.extend(BusyBox::implementation_inputs());
        inputs.extend(Setpriv::implementation_inputs());
        inputs.extend(Runtime::implementation_inputs());
        inputs
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[("image/init/init.sh", INIT)]
    }

    fn name(&self) -> &'static str {
        "init"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::components(env!("CARGO_PKG_VERSION").into(), self.source_sha256.clone())
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        &["init", "payload", "build-options.txt"]
    }

    fn compile(&self, context: &BuildContext, _: &Path, staging: &Path) -> Result<u64> {
        ensure!(
            context.target == self.target,
            "INIT target differs from build context"
        );
        stage_snapshot(staging, &self.script, &policy(self.profile, self.target))?;
        self.setup_busybox.recheck()?;
        self.setpriv.recheck()?;
        if let Some(runtime) = &self.runtime {
            runtime.recheck()?;
        }
        let destination = staging.join("payload/usr/bin/setpriv");
        fs::create_dir_all(destination.parent().unwrap())?;
        fs::copy(Setpriv::program(&self.setpriv)?, destination)?;
        elf::normalize_directories(&staging.join("payload"))?;
        Ok(0)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        verify_snapshot(root, &self.script, &policy(self.profile, self.target))?;
        BusyBox::check_script(&self.setup_busybox, Variant::Init, &root.join("init"))?;
        let binary = root.join("payload/usr/bin/setpriv");
        let metadata = fs::symlink_metadata(&binary)?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
            "invalid preparation tool type/mode"
        );
        ensure!(
            fs::read(&binary)? == self.setpriv.read("setpriv")?,
            "INIT changed the setpriv producer output"
        );
        elf::verify_static_pie(&binary)?;
        Ok(())
    }
}

fn render(template: &str, profile: NetworkProfile) -> Result<Vec<u8>> {
    render_for(template, profile, Target::Node, None)
}

fn render_for(
    template: &str,
    profile: NetworkProfile,
    target: Target,
    runtime: Option<&RuntimeView>,
) -> Result<Vec<u8>> {
    let call = match profile {
        NetworkProfile::Static => "configure_static",
        NetworkProfile::Dhcp => "configure_dhcp",
    };
    let (role, run_options, root_options, boot, setup, exec, functions) = match target {
        Target::Node => {
            ensure!(
                runtime.is_none(),
                "Node INIT cannot include a CA bootstrap runtime"
            );
            (
                "nodekit",
                "nosuid,nodev,noexec,size=16m,nr_inodes=1024,mode=0755",
                "mode=0755,nosuid,nodev",
                "",
                ":",
                "",
                String::new(),
            )
        }
        Target::Ca => {
            let runtime = runtime.context("CA INIT requires a verified bootstrap runtime")?;
            (
                "ca",
                ca::RUN_OPTIONS,
                ca::ROOT_OPTIONS,
                ca::BOOT,
                "prepare_ca_root",
                ca::EXEC,
                ca::functions(runtime)?,
            )
        }
    };
    let mut script = template.to_owned();
    for (marker, value, count) in [
        ("@NETWORK_SETUP_CALL@", call, 1),
        ("@APPLICATION_ROLE@", role, 3),
        ("@RUN_OPTIONS@", run_options, 1),
        ("@SERVICE_ROOT_OPTIONS@", root_options, 1),
        ("@APPLICATION_BOOT@", boot, 1),
        ("@APPLICATION_SETUP@", setup, 1),
        ("@APPLICATION_EXEC@", exec, 1),
        ("@CA_FUNCTIONS@", functions.as_str(), 1),
    ] {
        ensure!(
            script.matches(marker).count() == count,
            "incorrect INIT marker count: {marker}"
        );
        script = script.replace(marker, value);
    }
    ensure!(
        !script.split('@').any(|part| !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'_')),
        "unresolved INIT marker"
    );
    Ok(script.into_bytes())
}

fn policy(profile: NetworkProfile, target: Target) -> String {
    format!(
        "{CONFIG}network-profile={}\ntarget={}\n",
        profile.as_str(),
        target.as_str()
    )
}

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
#[path = "../../../tests/image/init.rs"]
mod tests;
