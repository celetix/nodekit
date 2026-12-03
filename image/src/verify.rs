//! Assignment-owned artifact preparation only. The CA authenticates Quotes and
//! compares measurements; no report, collateral, clock or issuance verdict here.
use std::path::Path;

use anyhow::{Result, bail, ensure};

use crate::{
    cache::{self, Request},
    manifest::Manifest,
    providers::{Format, gcp::Gcp},
};

fn approve_local(source: &Path, request: &mut Request) -> Result<()> {
    ensure!(
        request.target == crate::Target::Node,
        "assignment preparation requires Node target"
    );
    approve_source(source, request)
}

fn approve_source(source: &Path, request: &mut Request) -> Result<()> {
    ensure!(
        request.manifest.len() <= 64 * 1024,
        "manifest exceeds limit"
    );
    ensure!(
        request.provider == "gcp",
        "local preparation supports GCP TDX only"
    );
    ensure!(
        request
            .format
            .as_deref()
            .is_none_or(|format| format == "intel-tdx-v4"),
        "format differs from selected provider"
    );
    request.format = Some("intel-tdx-v4".into());
    let approved = cache::read_bounded(&source.join("manifest.toml"), 64 * 1024)?;
    Manifest::parse(&approved)?;
    Manifest::parse(request.manifest.as_bytes())?;
    let approved: toml::Value = toml::from_str(std::str::from_utf8(&approved)?)?;
    let candidate: toml::Value = toml::from_str(&request.manifest)?;
    // Exact serialization/network variants are not permission to execute new
    // package or overlay code. Local source approval is not Git acquisition.
    for table in ["build", "components"] {
        ensure!(
            approved.get(table) == candidate.get(table),
            "unapproved local {table} inputs"
        );
    }
    Ok(())
}

pub fn command(args: &[String]) -> Result<()> {
    command_for_target(args, crate::Target::Node)
}

pub fn ca_command(args: &[String]) -> Result<()> {
    command_for_target(args, crate::Target::Ca)
}

fn command_for_target(args: &[String], target: crate::Target) -> Result<()> {
    let [
        source_flag,
        source,
        cache_flag,
        directory,
        request_flag,
        request,
        result_flag,
        result,
    ] = args
    else {
        bail!(
            "usage: image prepare-local --source <workspace> --cache <directory> --request <json> --result <fresh-json>"
        );
    };
    ensure!(
        source_flag == "--source"
            && cache_flag == "--cache"
            && request_flag == "--request"
            && result_flag == "--result",
        "invalid preparation arguments"
    );
    let mut request: Request =
        serde_json::from_slice(&cache::read_bounded(Path::new(request), 768 * 1024)?)?;
    ensure!(
        request.target == target,
        "preparation target differs from required role"
    );
    let (source, cache_path, result) =
        cache::paths(Path::new(source), Path::new(directory), Path::new(result))?;
    if target == crate::Target::Node {
        approve_local(&source, &mut request)?;
    } else {
        approve_source(&source, &mut request)?;
    }
    let prepared = cache::prepare(&source, &cache_path, &request)?;
    let _environment = prepared.environment()?;
    let expected = Gcp::new(Format::IntelTdxV4)?.expected(&prepared.image, &cache_path)?;
    prepared.write_expected(&result, &expected)
}

#[cfg(test)]
#[path = "../../tests/image/verify.rs"]
mod tests;
