mod assembly;
mod build;
mod cache;
mod components;
mod efi;
mod elf;
mod environment;
mod ext4;
mod manifest;
mod nix;
pub mod providers;
mod recipe;
mod source;
mod target;
mod tree;
mod verify;

use std::{env, fs};

use anyhow::{Context, Result, bail, ensure};
use components::BuildContext;
use manifest::Manifest;
use providers::{Format, Provider, gcp::Gcp};
pub use target::Target;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    Native,
    Gcp,
}

impl Profile {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "native" => Ok(Self::Native),
            "gcp" => Ok(Self::Gcp),
            _ => bail!("unknown image profile: {value}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Gcp => "gcp",
        }
    }

    fn provider(self, format: Option<Format>) -> Result<Option<Gcp>> {
        match self {
            Self::Native => {
                ensure!(
                    format.is_none(),
                    "native output has no provider evidence format"
                );
                Ok(None)
            }
            Self::Gcp => Ok(Some(Gcp::new(format.unwrap_or(Format::IntelTdxV4))?)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    profile: Profile,
    target: Target,
    format: Option<Format>,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            profile: Profile::Native,
            target: Target::Node,
            format: None,
        }
    }
}

fn arguments(args: &[String]) -> Result<(bool, Selection)> {
    match args {
        [arg] if arg == "lock" => return Ok((false, Selection::default())),
        [arg, flag] if arg == "lock" && flag == "--unlock" => {
            return Ok((false, Selection::default()));
        }
        [arg, _job] if arg == "--internal-build" => return Ok((true, Selection::default())),
        _ => {}
    }
    let usage = "usage: image [--profile native|gcp] [--format <evidence-format>] [--target node|ca] | lock [--unlock]";
    let mut selection = Selection::default();
    let mut seen = std::collections::BTreeSet::new();
    let (pairs, remainder) = args.as_chunks::<2>();
    ensure!(remainder.is_empty(), "{usage}");
    for pair in pairs {
        ensure!(
            seen.insert(pair[0].as_str()),
            "duplicate option: {}",
            pair[0]
        );
        match pair[0].as_str() {
            "--profile" => selection.profile = Profile::parse(&pair[1])?,
            "--target" => selection.target = Target::parse(&pair[1])?,
            "--format" => selection.format = Some(Format::parse(&pair[1])?),
            _ => bail!("{usage}"),
        }
    }
    Ok((false, selection))
}

#[cfg(test)]
fn prepare(manifest: &Manifest) -> Result<recipe::Recipe> {
    recipe::Recipe::resolve(
        &manifest.build,
        &build::requirements(manifest, Target::Node)?,
    )
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args
        .first()
        .is_some_and(|command| command == "prepare-local")
    {
        return verify::command(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "prepare-ca") {
        return verify::ca_command(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "prepare") {
        return cache::command(&args[1..]);
    }
    let (internal, mut selection) = arguments(&args)?;
    let job: Option<nix::Job> = if internal {
        let job: nix::Job = serde_json::from_slice(&fs::read(&args[1])?)?;
        selection = job.selection()?;
        Some(job)
    } else {
        None
    };
    let provider = selection.profile.provider(selection.format)?;
    selection.format = provider.as_ref().map(Provider::format);
    let root = env::current_dir()?.canonicalize()?;
    let input = fs::read(root.join("manifest.toml"))
        .context("read manifest.toml; run from the nodekit workspace")?;
    let manifest = Manifest::parse(&input)?;
    let requirements = match &provider {
        Some(provider) => provider.requirements(&manifest, selection.target)?,
        None => build::requirements(&manifest, selection.target)?,
    };
    let recipe = recipe::Recipe::resolve(&manifest.build, &requirements)?;
    recipe.sources.verify(&root)?;
    if args.first().is_some_and(|arg| arg == "lock") {
        return nix::lock(&root, &manifest, &recipe, &input, args.len() == 2);
    }
    if let Some(job) = job {
        environment::verify(&manifest, &recipe, &input, &job)?;
        let context = BuildContext::new(&recipe, &input, &job)?;
        let image = match &provider {
            Some(provider) => {
                let image = provider.build(&manifest, &context)?;
                println!(
                    "GCP image built for {}: {} (measurements not reconstructed)",
                    provider.format().as_str(),
                    image.file("disk.raw")?.display()
                );
                image
            }
            None => build::native(&manifest, &context, "native")?,
        };
        image.recheck()?;
        fs::write(
            job.state.join("result.json"),
            serde_json::to_vec(&nix::BuildResult {
                target: selection.target,
                key: image.key().into(),
            })?,
        )?;
        println!("Build verification is not guest boot or hardware attestation verification.");
        Ok(())
    } else {
        nix::build(
            &root,
            &manifest,
            &recipe,
            &input,
            selection,
            components::nodekit::TEST_REVISION,
        )?;
        Ok(())
    }
}
