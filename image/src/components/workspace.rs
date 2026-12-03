//! Fixed verification inputs, distinct from writable per-request build workspaces.
use std::{fs, path::Path};

use anyhow::{Result, ensure};
use serde::Serialize;

use super::{
    BuildContext, Component, Dependency, Payload, RecipeInput, SourceIdentity, nodekit::Nodekit,
};
use crate::{elf, recipe};

const CONFIG: &str = "workspace=declared-runtime-and-image-inputs\npath=/workspace/nodekit\nmutable-state=separate-target-image-mount\nsource-date-epoch=0\n";

pub struct Workspace {
    runtime: Nodekit,
    sources: recipe::Sources,
}

impl Workspace {
    pub fn new(runtime: Nodekit, sources: recipe::Sources) -> Self {
        Self { runtime, sources }
    }

    pub fn payload(output: &Dependency) -> Result<Payload<'_>> {
        output.expect("workspace")?;
        Ok(output.payload("payload/"))
    }

    fn record(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Record<'a> {
            runtime_sha256: &'a str,
            builder_sha256: String,
        }
        Ok(toml::to_string(&Record {
            runtime_sha256: self.runtime.source_hash(),
            builder_sha256: self.sources.hash(),
        })?)
    }
}

impl Component for Workspace {
    type Pins = ();

    fn implementation_inputs() -> Vec<RecipeInput> {
        let mut inputs = Nodekit::implementation_inputs();
        inputs.push((
            "image/src/components/workspace.rs",
            include_bytes!("workspace.rs"),
        ));
        inputs
    }

    fn name(&self) -> &'static str {
        "workspace"
    }

    fn source(&self) -> SourceIdentity {
        SourceIdentity::workspace(
            env!("CARGO_PKG_VERSION").into(),
            recipe::sha256(
                format!("{}\n{}", self.runtime.source_hash(), self.sources.hash()).as_bytes(),
            ),
        )
    }

    fn config(&self) -> &'static str {
        CONFIG
    }

    fn outputs(&self) -> &'static [&'static str] {
        &["payload", "sources.toml", "build-options.txt"]
    }

    fn compile(&self, context: &BuildContext, _: &Path, staging: &Path) -> Result<u64> {
        ensure!(
            context.target == crate::Target::Ca,
            "fixed workspace requires CA composition"
        );
        ensure!(
            context.sources.hash() == self.sources.hash(),
            "workspace builder source changed"
        );
        self.runtime
            .stage(&staging.join("payload/workspace/nodekit"), &self.sources)?;
        elf::normalize_directories(&staging.join("payload"))?;
        fs::write(staging.join("sources.toml"), self.record()?)?;
        fs::write(staging.join("build-options.txt"), CONFIG)?;
        Ok(0)
    }

    fn verify(&self, root: &Path) -> Result<()> {
        let workspace = root.join("payload/workspace/nodekit");
        ensure!(
            fs::read_to_string(root.join("sources.toml"))? == self.record()?
                && fs::read_to_string(root.join("build-options.txt"))? == CONFIG,
            "workspace input receipt mismatch"
        );
        self.sources.verify(&workspace)?;
        let captured = Nodekit::load(&workspace, "native", super::nodekit::TEST_REVISION)?;
        ensure!(
            captured.source_hash() == self.runtime.source_hash(),
            "workspace runtime inputs changed"
        );
        ensure!(
            !workspace.join("target").exists(),
            "mutable build state entered fixed workspace"
        );
        // Compare the complete tree, not just known files: extra image sources,
        // Cargo settings or a precreated writable subtree must not enter a guest.
        let expected = tempfile::tempdir()?;
        self.runtime.stage(expected.path(), &self.sources)?;
        compare(expected.path(), &workspace)
    }
}

fn compare(expected: &Path, actual: &Path) -> Result<()> {
    use std::collections::BTreeSet;
    let names = |root: &Path| -> Result<BTreeSet<_>> {
        Ok(fs::read_dir(root)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<_>>()?)
    };
    let expected_names = names(expected)?;
    ensure!(
        expected_names == names(actual)?,
        "unexpected fixed workspace entry"
    );
    for name in expected_names {
        let source = expected.join(&name);
        let target = actual.join(&name);
        let kind = fs::symlink_metadata(&target)?.file_type();
        if source.is_dir() {
            ensure!(kind.is_dir(), "workspace directory replaced");
            compare(&source, &target)?;
        } else {
            ensure!(
                kind.is_file() && fs::read(source)? == fs::read(target)?,
                "workspace file changed"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/image/workspace.rs"]
mod tests;
