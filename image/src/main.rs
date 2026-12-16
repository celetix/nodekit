mod artifact;
mod assembly;
mod cache;
mod efi;
mod elf;
mod environment;
mod ext4;
mod init;
mod manifest;
mod measure;
mod nix;
pub mod providers;
mod recipe;
mod runtime;
mod stream_io;
mod target;
mod tree;
mod workspace;
use anyhow::{Result, bail, ensure};
use clap::Parser as _;
use providers::{Format, gcp::Gcp};
use std::env;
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
#[derive(clap::Parser, Debug)]
#[command(name = "image", disable_help_subcommand = true)]
enum Command {
    /// Produce a native or provider-specific image for the selected role.
    Build {
        #[arg(value_parser = Target::parse)]
        target: Target,
        #[arg(long, default_value = "native", value_parser = Profile::parse)]
        provider: Profile,
        #[arg(long, value_parser = Format::parse)]
        format: Option<Format>,
    },
    /// Reconstruct an approved peer image and emit its expected measurements.
    Measure(measure::Measure),
    /// Update the local manifest's build lock without building an image.
    Lock,
}

fn main() -> Result<()> {
    let root = env::current_dir()?.canonicalize()?;
    match Command::parse() {
        Command::Measure(args) => args.run(&root),
        Command::Lock => nix::lock(&root),
        Command::Build {
            target,
            provider,
            format,
        } => {
            let request = cache::Request {
                target,
                provider: provider.as_str().to_owned(),
                format: format.map(|f| f.as_str().to_owned()),
                revision: match env::var("NODEKIT_REVISION") {
                    Ok(pin) => pin,
                    Err(env::VarError::NotPresent) => workspace::TEST_REVISION.into(),
                    Err(error) => return Err(error.into()),
                },
                manifest: String::from_utf8(cache::read_bounded(
                    &root.join("manifest.toml"),
                    64 * 1024,
                )?)?,
            };
            let result = cache::prepare(
                &root,
                &request,
                request.manifest.as_bytes(),
                provider == Profile::Gcp,
                None,
            )?;
            if provider == Profile::Gcp {
                let archive = root
                    .join("target/image/cache/roots")
                    .join(format!("archive-{}", result.key));
                println!(
                    "GCP import archive: {}",
                    archive.join("disk.raw.tar.gz").display()
                );
            }
            println!(
                "{} {}: {} (not hardware qualification)",
                provider.as_str(),
                target.as_str(),
                result.image.root().display()
            );
            Ok(())
        }
    }
}
