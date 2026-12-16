//! Guest executables must be GNU static PIE. No dynamic closure fallback.
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use anyhow::{Context, Result, bail, ensure};
use object::{
    LittleEndian as Le, Object, ObjectSection, elf,
    read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader},
};

pub fn verify_static_pie(binary: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(binary)?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o7777 == 0o555,
        "expected regular mode-0555 store executable"
    );
    let bytes = fs::read(binary)?;
    check_static_pie(&bytes)?;
    Ok(bytes)
}

pub fn x86_64_header(bytes: &[u8]) -> Result<&elf::FileHeader64<Le>> {
    let header = elf::FileHeader64::<Le>::parse(bytes)?;
    ensure!(
        header.is_little_endian() && header.e_machine(Le) == elf::EM_X86_64,
        "not x86_64 ELF"
    );
    Ok(header)
}

// Inspect the loader's program headers, not a section name or localized tool output.
fn check_static_pie(bytes: &[u8]) -> Result<()> {
    let header = x86_64_header(bytes)?;
    ensure!(header.e_type(Le) == elf::ET_DYN, "expected ET_DYN");
    let entry = header.e_entry(Le);
    let mut executable = false;
    let mut dynamic = None;
    for segment in header.program_headers(Le, bytes)? {
        match segment.p_type(Le) {
            elf::PT_INTERP => bail!("unexpected ELF interpreter"),
            elf::PT_DYNAMIC => {
                ensure!(
                    dynamic.is_none() && segment.p_filesz(Le).is_multiple_of(16),
                    "invalid dynamic segment"
                );
                dynamic = segment.dynamic(Le, bytes)?;
            }
            elf::PT_LOAD => {
                ensure!(
                    segment.p_filesz(Le) <= segment.p_memsz(Le) && segment.data(Le, bytes).is_ok(),
                    "invalid load segment"
                );
                executable |= segment.p_flags(Le) & elf::PF_X != 0
                    && entry
                        .checked_sub(segment.p_vaddr(Le))
                        .is_some_and(|offset| offset < segment.p_filesz(Le));
            }
            _ => (),
        }
    }
    ensure!(
        entry != 0 && executable,
        "missing executable ELF entrypoint"
    );
    let mut pie = false;
    for item in dynamic.context("missing dynamic segment")? {
        let flags = item.d_val(Le);
        match item.tag32(Le).context("invalid dynamic tag")? {
            elf::DT_NULL => {
                ensure!(pie, "missing DF_1_PIE");
                return Ok(());
            }
            elf::DT_NEEDED
            | elf::DT_RPATH
            | elf::DT_RUNPATH
            | elf::DT_FILTER
            | elf::DT_AUXILIARY
            | elf::DT_TEXTREL => {
                bail!("unexpected runtime dependency, search path or text relocation")
            }
            elf::DT_FLAGS => ensure!(flags & u64::from(elf::DF_TEXTREL) == 0, "text relocation"),
            elf::DT_FLAGS_1 => pie = flags & u64::from(elf::DF_1_PIE) != 0,
            _ => (),
        }
    }
    bail!("unterminated dynamic segment")
}

/// Do not accept metadata appended to a binary, in debug sections or in mutable memory.
pub fn embedded_data(bytes: &[u8]) -> Result<&[u8]> {
    let file = ElfFile64::<Le>::parse(bytes)?;
    let section = file.section_by_name(".rodata").context("missing .rodata")?;
    let (offset, size) = section.file_range().context("missing embedded data")?;
    ensure!(
        size > 0
            && file.elf_program_headers().iter().any(|segment| {
                segment.p_type(Le) == elf::PT_LOAD
                    && segment.p_flags(Le) == elf::PF_R
                    && offset
                        .checked_sub(segment.p_offset(Le))
                        .is_some_and(|start| {
                            start
                                .checked_add(size)
                                .is_some_and(|end| end <= segment.p_filesz(Le))
                                && segment.p_vaddr(Le).checked_add(start) == Some(section.address())
                        })
            }),
        "embedded data outside read-only mapping"
    );
    Ok(section.data()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let mut data = vec![0; 224];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16] = 3;
        data[18] = 62;
        data[20] = 1;
        data[24] = 128;
        data[32] = 64;
        data[52] = 64;
        data[54] = 56;
        data[56] = 2;
        data[64] = 1; // PT_LOAD containing the entrypoint
        data[68] = 5;
        data[96] = 224;
        data[104] = 224;
        data[120] = 2; // PT_DYNAMIC: FLAGS_1, FLAGS, NULL
        data[128] = 176;
        data[152] = 48;
        data[160] = 48;
        data[176..180].copy_from_slice(&elf::DT_FLAGS_1.to_le_bytes());
        data[184..188].copy_from_slice(&elf::DF_1_PIE.to_le_bytes());
        data[192..196].copy_from_slice(&elf::DT_FLAGS.to_le_bytes());
        data
    }

    #[test]
    fn rejects_wrong_architecture_entrypoint_interpreter_and_malformed_dynamic_table() {
        check_static_pie(&fixture()).unwrap();
        for (index, value) in [
            (4, 1),
            (5, 2),
            (16, 2),
            (18, 183),
            (24, 0),
            (24, 225),
            (68, 4),
            (64, 3),
            (120, 1),
            (152, 47),
            (152, 64),
            (187, 0),
            (200, 4),
            (208, 1),
        ] {
            let mut bytes = fixture();
            bytes[index] = value;
            assert!(check_static_pie(&bytes).is_err(), "offset {index}");
        }
        let mut bytes = fixture();
        bytes.extend_from_slice(b".rodata\0fake manifest");
        assert!(embedded_data(&bytes).is_err());
    }

    #[test]
    fn rejects_runtime_dependencies_and_search_paths() {
        for tag in [
            elf::DT_NEEDED,
            elf::DT_RPATH,
            elf::DT_RUNPATH,
            elf::DT_FILTER,
            elf::DT_AUXILIARY,
            elf::DT_TEXTREL,
        ] {
            let mut bytes = fixture();
            bytes[192..196].copy_from_slice(&tag.to_le_bytes());
            assert!(check_static_pie(&bytes).is_err());
        }
    }

    #[test]
    fn packaging_rejects_permissions_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("binary");
        fs::write(&binary, fixture()).unwrap();
        for mode in [0o644, 0o4755, 0o777] {
            fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
            let error = verify_static_pie(&binary).unwrap_err();
            assert!(error.to_string().contains("regular mode-0555"));
            assert_eq!(
                fs::metadata(&binary).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o555)).unwrap();
        verify_static_pie(&binary).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&binary, &link).unwrap();
        assert!(verify_static_pie(&link).is_err());
    }
}
