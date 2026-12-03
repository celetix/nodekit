//! Guest executables must be static PIE. There is no dynamic closure fallback.
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use anyhow::{Context, Result, ensure};

use crate::source::{capture, tool};

/// Static PIE still has relocation metadata, but no external interpreter or
/// startup library closure. This does not establish runtime ASLR or rule out dlopen.
pub fn verify_static_pie(binary: &Path) -> Result<()> {
    check_static_pie_header(&fs::read(binary)?)?;
    let program = capture(
        tool("readelf")
            .args(["--program-headers", "--wide"])
            .arg(binary),
    )?;
    let dynamic = capture(tool("readelf").args(["--dynamic", "--wide"]).arg(binary))?;
    check_static_pie_metadata(&program, &dynamic)
}

fn check_static_pie_header(elf: &[u8]) -> Result<()> {
    ensure!(
        elf.len() >= 64 && &elf[..6] == b"\x7fELF\x02\x01" && elf[18..20] == [62, 0],
        "not x86_64 ELF"
    );
    ensure!(
        elf[16..18] == [3, 0],
        "executable must be an ET_DYN static PIE"
    );
    ensure!(
        elf[24..32].iter().any(|byte| *byte != 0),
        "static PIE must have an ELF entrypoint"
    );
    Ok(())
}

fn check_static_pie_metadata(program: &str, dynamic: &str) -> Result<()> {
    ensure!(
        !program.contains("INTERP")
            && ![
                "(NEEDED)",
                "(RPATH)",
                "(RUNPATH)",
                "(FILTER)",
                "(AUXILIARY)",
                "TEXTREL"
            ]
            .iter()
            .any(|tag| dynamic.contains(tag)),
        "static PIE has runtime dependencies, search paths or text relocations"
    );
    ensure!(
        program
            .lines()
            .any(|line| line.split_whitespace().next() == Some("DYNAMIC"))
            && dynamic.lines().any(|line| line.contains("(FLAGS_1)")
                && line.split_whitespace().any(|word| word == "PIE")),
        "executable lacks static PIE relocation metadata"
    );
    Ok(())
}

pub fn package_static_pie(binary: &Path, root: &Path, executable: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(binary)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o755,
        "guest executable must be a regular mode-0755 file"
    );
    verify_static_pie(binary)?;
    let destination = root.join(executable);
    fs::create_dir_all(destination.parent().context("artifact has no parent")?)?;
    fs::copy(binary, &destination)?;
    normalize_directories(root)?;
    verify_static_pie(&destination)
}

/// Construct owned payload directories; never repair executable/source modes.
pub fn normalize_directories(root: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        "not a regular payload directory"
    );
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            normalize_directories(&entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_pie_x86_64_elf_header_and_entrypoint() {
        let mut elf = vec![0; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16] = 3;
        elf[18] = 62;
        elf[25] = 16;
        check_static_pie_header(&elf).unwrap();
        assert!(check_static_pie_header(&elf[..63]).is_err());
        elf[16] = 2;
        assert!(check_static_pie_header(&elf).is_err());
        elf[16] = 3;
        elf[18] = 183;
        assert!(check_static_pie_header(&elf).is_err());
        elf[18] = 62;
        elf[25] = 0;
        assert!(check_static_pie_header(&elf).is_err());
    }

    #[test]
    fn static_pie_rejects_dynamic_pie_shared_objects_and_text_relocations() {
        let program = "  LOAD 0x0\n  DYNAMIC 0x1000\n";
        let dynamic = "  0x6ffffffb (FLAGS_1) Flags: PIE\n";
        check_static_pie_metadata(program, dynamic).unwrap();
        assert!(
            check_static_pie_metadata(&format!("{program}  INTERP 0x2000\n"), dynamic).is_err()
        );
        assert!(check_static_pie_metadata("LOAD 0x0\n", dynamic).is_err());
        assert!(check_static_pie_metadata(program, "(FLAGS_1) Flags: NOW\n").is_err());
        for tag in [
            "NEEDED",
            "RPATH",
            "RUNPATH",
            "FILTER",
            "AUXILIARY",
            "TEXTREL",
        ] {
            assert!(
                check_static_pie_metadata(program, &format!("{dynamic}  ({tag}) value\n")).is_err()
            );
        }
        assert!(
            check_static_pie_metadata(program, &format!("{dynamic} (FLAGS) TEXTREL\n")).is_err()
        );
    }

    #[test]
    fn packaging_rejects_permissions_and_symlinks_before_any_tool_runs() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("binary");
        fs::write(&binary, b"not yet an ELF").unwrap();
        for mode in [0o644, 0o4755, 0o777] {
            fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
            let error =
                package_static_pie(&binary, &root.path().join("payload"), "bin/tool").unwrap_err();
            assert!(error.to_string().contains("regular mode-0755"));
            assert_eq!(
                fs::metadata(&binary).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&binary, &link).unwrap();
        assert!(package_static_pie(&link, &root.path().join("payload"), "bin/tool").is_err());
        assert!(!root.path().join("payload").exists());
    }
}
