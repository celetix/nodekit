mod apt;
mod assembly;
mod components;
mod docker;
mod elf;
mod environment;
// BEGIN TEMP GCP UEFI PROFILE
mod gcp_uefi;
// END TEMP GCP UEFI PROFILE
mod manifest;
mod recipe;
mod source;
mod tree;
mod uki;

use std::{collections::BTreeMap, env};

use anyhow::{Context, Result, bail};
use assembly::Assembly;
// BEGIN TEMP GCP UEFI PROFILE
use gcp_uefi::GcpUefiAssembly;
// END TEMP GCP UEFI PROFILE
use components::{
    BuildContext, Requirements,
    busybox::{BusyBox, Variant},
    dhcpcd::Dhcpcd,
    init::Init,
    kernel::Kernel,
    nodekit::Nodekit,
};
use manifest::{Manifest, NetworkProfile};

// Explicit product composition, not a dependency solver or a policy registry.
// All per-producer rules come from the Component implementation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Native,
    GcpUefi,
}

impl Profile {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "native" => Ok(Self::Native),
            "gcp-uefi" => Ok(Self::GcpUefi),
            _ => bail!("unknown image profile: {value}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::GcpUefi => "gcp-uefi",
        }
    }
}

#[cfg(test)]
fn prepare(manifest: &Manifest) -> Result<recipe::Recipe> {
    prepare_profile(manifest, Profile::Native)
}

fn prepare_profile(manifest: &Manifest, profile: Profile) -> Result<recipe::Recipe> {
    let mut requirements = vec![
        Requirements::of::<Kernel>(&manifest.components.kernel)?,
        Requirements::of::<BusyBox>(&manifest.components.busybox)?,
        Requirements::of::<Init>(&())?,
        Requirements::of::<Nodekit>(&())?,
        Requirements::of::<Assembly>(&manifest.assembly)?,
    ];
    if manifest.assembly.network_profile == NetworkProfile::Dhcp {
        requirements.push(Requirements::of::<Dhcpcd>(
            manifest
                .components
                .dhcpcd
                .as_ref()
                .context("missing dhcpcd pins")?,
        )?);
    }
    // BEGIN TEMP GCP UEFI PROFILE: native assembly remains the GCP input.
    if profile == Profile::GcpUefi {
        requirements.push(Requirements::of::<GcpUefiAssembly>(&())?);
    }
    // END TEMP GCP UEFI PROFILE
    recipe::Recipe::resolve(&manifest.build, &requirements)
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let (internal, profile) = match args.as_slice() {
        [] => (false, Profile::Native),
        [arg] if arg == "lock" => (false, Profile::Native),
        [arg, flag] if arg == "lock" && flag == "--format" => (false, Profile::Native),
        [flag, name] if flag == "--profile" => (false, Profile::parse(name)?),
        [arg] if arg == "--internal-build" => {
            let profile = Profile::parse(&env::var("NODEKIT_IMAGE_PROFILE")?)?;
            (true, profile)
        }
        _ => bail!("usage: image [--profile native|gcp-uefi] | [lock [--format]]"),
    };

    let root = env::current_dir().context("read workspace directory")?;
    let input = std::fs::read(root.join("manifest.toml"))
        .context("read manifest.toml; run from the nodekit workspace")?;
    let manifest = Manifest::parse(&input)?;
    let recipe = prepare_profile(&manifest, profile)?;
    recipe.sources.verify(&root)?;
    if args.first().is_some_and(|arg| arg == "lock") {
        if args.len() == 2 {
            return apt::format_manifest(&root, &input);
        }
        return docker::generate_lock(&root, &recipe, &input);
    }
    apt::locked(&manifest, &recipe)?;
    let nodekit = Nodekit::load(&root)?;

    if internal {
        anyhow::ensure!(
            env::var("NODEKIT_WORKSPACE_SHA256")? == nodekit.source_hash(),
            "nodekit workspace changed while preparing Docker"
        );
        environment::verify(&manifest, &recipe, &input)?;
        let context = BuildContext::new(&recipe, &input)?;
        let network = manifest.assembly.network_profile;
        let kernel = components::build(&Kernel(&manifest.components.kernel, network), &context)?;
        let build_busybox = |variant| {
            components::build(
                &BusyBox {
                    pin: &manifest.components.busybox,
                    variant,
                },
                &context,
            )
        };
        let init_tools = build_busybox(Variant::Init)?;
        let ntpd = build_busybox(Variant::Ntpd)?;
        let init = Init::new(init_tools.clone(), network)?;
        let init = components::build(&init, &context)?;
        let runtime = components::build(&nodekit, &context)?;
        let mut dependencies = BTreeMap::from([
            ("kernel".into(), kernel),
            ("busybox-init".into(), init_tools),
            ("busybox-ntpd".into(), ntpd),
            ("init".into(), init),
            ("nodekit".into(), runtime),
        ]);
        if network == NetworkProfile::Dhcp {
            let dhcpcd = components::build(
                &Dhcpcd(
                    manifest
                        .components
                        .dhcpcd
                        .as_ref()
                        .context("missing dhcpcd pins")?,
                ),
                &context,
            )?;
            dependencies.insert("dhcpcd".into(), dhcpcd);
            dependencies.insert("busybox-dhcp".into(), build_busybox(Variant::Dhcp)?);
        }
        let assembly = Assembly::new(dependencies, network)?;
        let output = components::build(&assembly, &context)?;
        println!("Native assembly built: {}", output.display());
        if profile == Profile::GcpUefi {
            // The GCP image is a separate final assembly consuming the immutable
            // native artifact; deleting this branch restores native-only output.
            let gcp = GcpUefiAssembly::new(output)?;
            let image = components::build(&gcp, &context)?;
            println!(
                "Temporary GCP UEFI disk: {}",
                image.join("disk.raw").display()
            );
        }
        println!(
            "Runtime incomplete: init executes nodekit idle and foreground ntpd. Service logs are mirrored to the console; kernel log reading, TSM access, seccomp, TLS, inference and attestation are not implemented; entrypoint checks are not readiness."
        );
        Ok(())
    } else {
        docker::build_and_run(
            &root,
            &manifest,
            &recipe,
            &input,
            nodekit.source_hash(),
            profile.as_str(),
        )
    }
}
