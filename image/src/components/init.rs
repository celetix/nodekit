use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

use super::{
    BuildContext, Component, Dependency, EnvironmentReport, Payload, RecipeInput, SourceIdentity,
    busybox::{BusyBox, Variant},
};
use crate::{
    elf,
    manifest::NetworkProfile,
    recipe,
    source::{capture, tool},
};

const INIT: &[u8] = include_bytes!("../../init/init.sh");
const TOOLS: &[(&str, &str)] = &[("/usr/bin/setpriv", "usr/bin/setpriv")];
const CONFIG: &str = "init-abi=4\nsource-date-epoch=0\nscript-mode=0755\nroot=initramfs\nshutdown=fail-stop-zero-service-grace-bounded-tee-drain\npreparation=init-internal-fixed-roles\nfd-abi=null-writeonly-fifo-nodekit-kmsg3\nfd-extra=close-spares-reject-inheritable\npreparation-fds=4-8-readonly-close-before-service-exec\nservice-root=no-init-tools-loader-libraries\nlog=busybox-tee-file-console\nkmsg=read-only-blocking-root-0600\ntools=image-util-linux-setpriv-dynamic-closure\nnamespace-mount-tools=busybox-init\nservice-exec=fixed-nodekit-idle-ntpd-foreground\nseccomp=not-applied-idle-bringup\n";

pub struct Init {
    setup_busybox: Dependency,
    profile: NetworkProfile,
    script: Vec<u8>,
}

impl Init {
    pub fn new(init: PathBuf, profile: NetworkProfile) -> Result<Self> {
        Ok(Self {
            setup_busybox: Dependency::open("busybox-init", init)?,
            profile,
            script: Self::render(profile)?,
        })
    }

    pub fn render(profile: NetworkProfile) -> Result<Vec<u8>> {
        render(std::str::from_utf8(INIT)?, profile)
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

    fn dependencies((): &()) -> Result<BTreeMap<String, String>> {
        Ok(BTreeMap::new())
    }

    fn implementation_inputs() -> Vec<RecipeInput> {
        let mut inputs = vec![(
            "image/src/components/init.rs",
            include_bytes!("init.rs").as_slice(),
        )];
        inputs.extend(BusyBox::implementation_inputs());
        inputs
    }

    fn config_inputs() -> &'static [RecipeInput] {
        &[("image/init/init.sh", INIT)]
    }

    fn check_environment(_compiler: &str) -> Result<EnvironmentReport> {
        let mut report = String::new();
        for (source, _) in TOOLS {
            report.push_str(&capture(tool(source).arg("--version"))?);
        }
        Ok(BTreeMap::from([("init-tools", report)]))
    }

    fn name(&self) -> &'static str {
        "init"
    }

    fn source(&self) -> SourceIdentity {
        let mut hash = Sha256::new();
        recipe::hash_field(&mut hash, b"nodekit:initramfs-script:v4");
        recipe::hash_field(&mut hash, &self.script);
        SourceIdentity::workspace(
            env!("CARGO_PKG_VERSION").into(),
            format!("{:x}", hash.finalize()),
        )
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        &["init", "payload", "build-options.txt"]
    }

    fn compile(&self, _: &BuildContext, _: &Path, staging: &Path) -> Result<u64> {
        stage(staging, self.profile)?;
        for (source, destination) in TOOLS {
            elf::package(Path::new(source), &staging.join("payload"), destination)?;
        }
        Ok(0)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        verify_files(root, self.profile)?;
        BusyBox::check_script(&self.setup_busybox, Variant::Init, &root.join("init"))?;

        for (_, destination) in TOOLS {
            let binary = root.join("payload").join(destination);
            let metadata = fs::symlink_metadata(&binary)?;
            ensure!(
                metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
                "invalid preparation tool type/mode"
            );
            elf::verify(&root.join("payload"), destination)?;
            capture(elf::command(&root.join("payload"), destination)?.arg("--version"))?;
        }

        Ok(())
    }
}

fn render(template: &str, profile: NetworkProfile) -> Result<Vec<u8>> {
    const MARKER: &str = "@NETWORK_SETUP_CALL@";
    ensure!(
        template.matches(MARKER).count() == 1,
        "init must contain exactly one network call marker"
    );
    let call = match profile {
        NetworkProfile::Static => "configure_static",
        NetworkProfile::Dhcp => "configure_dhcp",
    };
    Ok(template.replacen(MARKER, call, 1).into_bytes())
}

fn policy(profile: NetworkProfile) -> String {
    format!("{CONFIG}network-profile={}\n", profile.as_str())
}

fn stage(root: &Path, profile: NetworkProfile) -> Result<()> {
    fs::create_dir_all(root.join("payload"))?;
    fs::set_permissions(root.join("payload"), fs::Permissions::from_mode(0o755))?;
    fs::write(root.join("init"), Init::render(profile)?)?;
    fs::set_permissions(root.join("init"), fs::Permissions::from_mode(0o755))?;
    fs::write(root.join("build-options.txt"), policy(profile))?;
    fs::set_permissions(
        root.join("build-options.txt"),
        fs::Permissions::from_mode(0o644),
    )?;
    Ok(())
}

fn verify_files(root: &Path, profile: NetworkProfile) -> Result<()> {
    let script = root.join("init");
    let metadata = fs::symlink_metadata(&script)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
        "invalid init script type/mode"
    );
    ensure!(
        fs::read(script)? == Init::render(profile)?,
        "init script differs from checked source"
    );
    ensure!(
        fs::read_to_string(root.join("build-options.txt"))? == policy(profile),
        "init policy mismatch"
    );
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/image/init.rs"]
mod tests;
