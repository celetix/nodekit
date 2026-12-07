//! Bounded artifact I/O. Chunk boundaries never change the digest.
use anyhow::{Result, ensure};
use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

pub fn regular(path: &Path) -> Result<File> {
    let f = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    ensure!(
        f.metadata()?.is_file(),
        "not a regular input: {}",
        path.display()
    );
    Ok(f)
}

pub fn pump(
    mut input: impl Read,
    mut output: impl Write,
    limit: u64,
    mut observe: impl FnMut(&[u8]),
) -> Result<u64> {
    let mut buf = vec![0; 1 << 20];
    let mut bytes = 0u64;
    loop {
        let n = match input.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => r?,
        };
        if n == 0 {
            break;
        }
        bytes = bytes
            .checked_add(n as u64)
            .filter(|&v| v <= limit)
            .ok_or_else(|| anyhow::anyhow!("artifact exceeds byte bound"))?;
        output.write_all(&buf[..n])?;
        observe(&buf[..n]);
    }
    Ok(bytes)
}

pub fn checked_copy(input: impl Read, output: impl Write, size: u64, digest: &str) -> Result<()> {
    let mut h = Sha256::new();
    let n = pump(input, output, size, |b| h.update(b))?;
    ensure!(
        n == size && format!("{:x}", h.finalize()) == digest,
        "artifact size or SHA-256 mismatch"
    );
    Ok(())
}

/// Always close the pipe and reap the tool, including on a consumer error.
pub fn stdout<T>(cmd: &mut Command, consume: impl FnOnce(&mut dyn Read) -> Result<T>) -> Result<T> {
    let mut child = cmd.stdout(Stdio::piped()).spawn()?;
    let mut pipe = child.stdout.take().expect("piped stdout");
    let result = consume(&mut pipe);
    drop(pipe);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let value = result?;
    ensure!(status.success(), "artifact reader failed: {status}");
    Ok(value)
}
