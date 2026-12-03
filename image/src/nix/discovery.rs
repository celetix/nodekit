//! Existing Nix launcher discovery, shared with the CA's public mount selection.
use std::{env, io, path::PathBuf};

/// Locate the existing Nix executable, without installing tools.
/// # Errors
/// Fails when the configured/PATH executable cannot be canonicalized or found.
pub fn binary() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("NODEKIT_NIX") {
        return PathBuf::from(path).canonicalize();
    }
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|path| path.join("nix"))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Nix not found; install/provide Nix, or set NODEKIT_NIX",
            )
        })?
        .canonicalize()
}

/// Locate the existing bootstrap HTTPS trust bundle.
/// # Errors
/// Fails when the selected bundle cannot be canonicalized.
pub fn certificate() -> io::Result<PathBuf> {
    env::var_os("NODEKIT_BOOTSTRAP_CA")
        .map_or_else(
            || PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
            PathBuf::from,
        )
        .canonicalize()
}
