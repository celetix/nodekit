//! Existing native TDX recipe, shared by native output and the initial GCP
//! provider. This is not a platform-independent finished image: a future SNP
//! provider must select its own kernel, INIT and runtime configuration.

use std::{collections::BTreeMap, env};

use anyhow::{Context, Result, ensure};

use crate::{
    Target,
    assembly::Assembly,
    components::{
        self, BuildContext, Dependency, Requirements,
        busybox::{BusyBox, Variant},
        dhcpcd::Dhcpcd,
        init::Init,
        kernel::Kernel,
        nodekit::{Nodekit, Program},
        runtime::Runtime,
        setpriv::Setpriv,
        workspace::Workspace,
    },
    manifest::{Manifest, NetworkProfile},
};

pub fn requirements(manifest: &Manifest, target: Target) -> Result<Vec<Requirements>> {
    let mut requirements = vec![
        Requirements::of::<Kernel>(&manifest.components.kernel)?,
        Requirements::of::<BusyBox>(&manifest.components.busybox)?,
        Requirements::of::<Init>(&())?,
        Requirements::of::<Setpriv>(&manifest.components.setpriv)?,
        Requirements::of::<Nodekit>(&())?,
        Requirements::of::<Assembly>(&manifest.assembly)?,
    ];
    if target == Target::Ca {
        requirements.push(Requirements::of::<Runtime>(&())?);
        requirements.push(Requirements::of::<Workspace>(&())?);
    }
    if manifest.assembly.network_profile == NetworkProfile::Dhcp {
        requirements.push(Requirements::of::<Dhcpcd>(
            manifest
                .components
                .dhcpcd
                .as_ref()
                .context("missing dhcpcd pins")?,
        )?);
    }
    Ok(requirements)
}

pub fn native(manifest: &Manifest, context: &BuildContext, provider: &str) -> Result<Dependency> {
    let nodekit = Nodekit::load(&env::current_dir()?, provider, &context.revision)?;
    ensure!(
        context.workspace_sha256 == nodekit.source_hash(),
        "nodekit workspace changed while preparing the Nix environment"
    );

    let network = manifest.assembly.network_profile;
    let kernel = components::build(&Kernel(&manifest.components.kernel, network), context)?;
    let build_busybox = |variant| {
        components::build(
            &BusyBox {
                pin: &manifest.components.busybox,
                variant,
            },
            context,
        )
    };
    let init_tools = build_busybox(Variant::Init)?;
    let ntpd = build_busybox(Variant::Ntpd)?;
    let setpriv = components::build(&Setpriv(&manifest.components.setpriv), context)?;
    let bootstrap = if context.target == Target::Ca {
        Some(components::build(&Runtime::new(context)?, context)?)
    } else {
        None
    };
    let init = components::build(
        &Init::new(
            init_tools.clone(),
            setpriv,
            network,
            context.target,
            bootstrap.clone(),
        )?,
        context,
    )?;
    let program = match context.target {
        Target::Node => Program::Node,
        Target::Ca => Program::Ca,
    };
    let runtime = components::build(&nodekit.clone().select(program, &context.sources), context)?;
    let mut dependencies = BTreeMap::from([
        ("kernel".into(), kernel),
        ("busybox-init".into(), init_tools),
        ("busybox-ntpd".into(), ntpd),
        ("init".into(), init),
        (program.name().into(), runtime),
    ]);
    if context.target == Target::Ca {
        let image = components::build(
            &nodekit.clone().select(Program::Image, &context.sources),
            context,
        )?;
        let workspace =
            components::build(&Workspace::new(nodekit, context.sources.clone()), context)?;
        dependencies.insert("image".into(), image);
        dependencies.insert("workspace".into(), workspace);
        dependencies.insert(
            "runtime".into(),
            bootstrap.context("missing CA bootstrap runtime")?,
        );
    }
    if network == NetworkProfile::Dhcp {
        let dhcpcd = components::build(
            &Dhcpcd(
                manifest
                    .components
                    .dhcpcd
                    .as_ref()
                    .context("missing dhcpcd pins")?,
            ),
            context,
        )?;
        dependencies.insert("dhcpcd".into(), dhcpcd);
        dependencies.insert("busybox-dhcp".into(), build_busybox(Variant::Dhcp)?);
    }

    let output = components::build(
        &Assembly::new(dependencies, network, context.target)?,
        context,
    )?;
    let output = Dependency::open("assembly", output)?;
    println!("Native assembly built: {}", output.root().display());
    Ok(output)
}
