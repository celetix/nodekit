//! Kernel-backed read integrity for recipes that require fs-verity.
use super::Error;
use composefs_ioctls::fsverity::{fs_ioc_enable_verity, fs_ioc_measure_verity};
use rustix::fs::{AtFlags, StatxAttributes, StatxFlags, statx};
use std::fs::File;

const SHA256: u8 = 1;

pub(super) fn enabled(file: &File) -> Result<bool, Error> {
    let attrs = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS)?;
    if !attrs.stx_attributes_mask.contains(StatxAttributes::VERITY) {
        return Err("model disk does not report verity status".into());
    }
    Ok(attrs.stx_attributes.contains(StatxAttributes::VERITY))
}

pub(super) fn enable(file: &File) -> Result<(), Error> {
    fs_ioc_enable_verity(file, SHA256, 4096)?;
    measure(file)?;
    Ok(())
}

pub(super) fn measure(file: &File) -> Result<[u8; 32], Error> {
    Ok(fs_ioc_measure_verity::<32>(file, SHA256)?)
}
