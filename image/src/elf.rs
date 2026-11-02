use std::{
    collections::{BTreeSet, VecDeque},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

use anyhow::{Context, Result, ensure};

use crate::source::{capture, tool};

const SYSTEM_LIB: &str = "/usr/lib/x86_64-linux-gnu";
const GUEST_LIB: &str = "lib/x86_64-linux-gnu";
const INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";

struct Elf {
    interpreter: Option<String>,
    needed: Vec<String>,
    soname: Option<String>,
}

fn inspect(path: &Path) -> Result<Elf> {
    let bytes = fs::read(path)?;
    ensure!(
        bytes.len() >= 64 && &bytes[..6] == b"\x7fELF\x02\x01" && bytes[18..20] == [62, 0],
        "not x86_64 ELF: {}",
        path.display()
    );
    let program = capture(
        tool("readelf")
            .args(["--program-headers", "--wide"])
            .arg(path),
    )?;
    let dynamic = capture(tool("readelf").args(["--dynamic", "--wide"]).arg(path))?;
    parse(&program, &dynamic)
}

fn parse(program: &str, dynamic: &str) -> Result<Elf> {
    ensure!(
        !dynamic.contains("(RPATH)")
            && !dynamic.contains("(RUNPATH)")
            && !dynamic.contains("(FILTER)")
            && !dynamic.contains("(AUXILIARY)"),
        "unsupported ELF runtime search/filter policy"
    );
    let interpreters = program
        .lines()
        .filter_map(|line| {
            line.split_once("[Requesting program interpreter: ")
                .map(|(_, value)| value.trim_end_matches(']').trim().to_owned())
        })
        .collect::<Vec<_>>();
    ensure!(interpreters.len() <= 1, "ambiguous ELF interpreter");
    let mut needed = Vec::new();
    let mut soname = None;
    for line in dynamic.lines() {
        if line.contains("(NEEDED)") || line.contains("(SONAME)") {
            let name = line
                .split_once('[')
                .and_then(|(_, s)| s.strip_suffix(']'))
                .context("invalid ELF dynamic name")?;
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                    && name != "."
                    && name != "..",
                "invalid ELF dependency name"
            );
            if line.contains("(NEEDED)") {
                needed.push(name.into());
            } else {
                ensure!(
                    soname.replace(name.into()).is_none(),
                    "duplicate ELF SONAME"
                );
            }
        }
    }
    Ok(Elf {
        interpreter: interpreters.into_iter().next(),
        needed,
        soname,
    })
}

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
    verify_static_pie(binary)?;
    install(binary, &root.join(executable), true)?;
    normalize_directories(root)?;
    verify_static_pie(&root.join(executable))
}

fn install(source: &Path, destination: &Path, executable: bool) -> Result<()> {
    let parent = destination.parent().context("artifact has no parent")?;
    fs::create_dir_all(parent)?;
    fs::copy(source, destination)?;
    fs::set_permissions(
        destination,
        fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
    )?;
    Ok(())
}

/// Materialize only `DT_NEEDED` closure from the pinned target environment. This
/// intentionally does not guess plugins, NSS, certificates or Python resources.
/// Symlink aliases are copied as regular files at the required guest names.
pub fn package(binary: &Path, root: &Path, executable: &str) -> Result<()> {
    let info = inspect(binary)?;
    ensure!(
        info.interpreter.as_deref() == Some(INTERPRETER),
        "unexpected GNU ELF interpreter"
    );
    install(binary, &root.join(executable), true)?;
    let loader = Path::new(SYSTEM_LIB).join("ld-linux-x86-64.so.2");
    install(
        &loader,
        &root.join(INTERPRETER.trim_start_matches('/')),
        true,
    )?;

    let mut queue = VecDeque::from(info.needed);
    queue.extend(inspect(&loader)?.needed);
    let mut visited = BTreeSet::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let source = Path::new(SYSTEM_LIB)
            .join(&name)
            .canonicalize()
            .with_context(|| format!("resolve target library {name}"))?;
        ensure!(
            source.starts_with(Path::new(SYSTEM_LIB)),
            "library escapes approved sysroot: {name}"
        );
        let library = inspect(&source)?;
        ensure!(
            library.soname.as_deref() == Some(&name),
            "SONAME mismatch for {name}"
        );
        queue.extend(library.needed);
        install(&source, &root.join(GUEST_LIB).join(name), false)?;
    }
    normalize_directories(root)?;
    verify(root, executable)
}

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

pub fn verify(root: &Path, executable: &str) -> Result<()> {
    let info = inspect(&root.join(executable))?;
    ensure!(
        info.interpreter.as_deref() == Some(INTERPRETER),
        "unexpected packaged interpreter"
    );
    let loader = root.join(INTERPRETER.trim_start_matches('/'));
    ensure!(
        fs::symlink_metadata(&loader)?.is_file(),
        "missing regular ELF loader"
    );
    let mut queue = VecDeque::from(info.needed);
    queue.extend(inspect(&loader)?.needed);
    let mut visited = BTreeSet::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let path = root.join(GUEST_LIB).join(&name);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "missing regular packaged library {name}"
        );
        let library = inspect(&path)?;
        ensure!(
            library.soname.as_deref() == Some(&name),
            "packaged SONAME mismatch for {name}"
        );
        queue.extend(library.needed);
    }
    Ok(())
}

/// Smoke execution uses the packaged loader/libraries, never host ldd. A real
/// empty-root test is additionally required: this alone is not chroot isolation.
pub fn command(root: &Path, executable: &str) -> Result<Command> {
    let root = root.canonicalize()?;
    let loader = root.join(INTERPRETER.trim_start_matches('/'));
    let mut command = tool(loader.to_str().context("non-UTF8 loader path")?);
    command
        .args(["--inhibit-cache", "--library-path"])
        .arg(root.join(GUEST_LIB))
        .arg(root.join(executable));
    Ok(command)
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
    fn parser_rejects_path_injection_and_ambient_search() {
        assert!(parse("", "  (NEEDED) Shared library: [../bad.so]").is_err());
        assert!(parse("", "  (RUNPATH) Library runpath: [/tmp]").is_err());
        assert!(parse("", "  (NEEDED) Shared library: [libc.so.6]").is_ok());
        assert!(
            parse(
                "",
                "  (SONAME) Library soname: [libc.so.6]\n  (SONAME) Library soname: [other.so]"
            )
            .is_err()
        );
    }
}
