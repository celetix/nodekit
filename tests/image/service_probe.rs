//! Static, read-only test replacement for the service executable. Not a payload.
use std::{collections::BTreeMap, env, fs, os::unix::fs::MetadataExt, path::Path};

fn tree(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    println!(
        "TREE {} {:o} {}:{}",
        path.display(),
        metadata.mode() & 0o7777,
        metadata.uid(),
        metadata.gid()
    );
    if metadata.is_dir() && path != Path::new("/proc") {
        let mut entries = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        entries.sort();
        for entry in entries {
            tree(&entry);
        }
    }
}

fn main() {
    let args = env::args().collect::<Vec<_>>();
    let nodekit = args[0] == "/usr/bin/nodekit";
    let role = if nodekit { "nodekit" } else { "ntpd" };
    let uid = if nodekit { 10001 } else { 10002 };
    let caps = if nodekit {
        "00000000002015c0"
    } else {
        "0000000002000000"
    };
    assert_eq!(
        &args[1..],
        if nodekit {
            vec![]
        } else {
            vec!["-n", "-p", "162.159.200.1"]
        }
    );
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let fields = status
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key, value.trim()))
        .collect::<BTreeMap<_, _>>();
    for key in ["Uid", "Gid"] {
        assert_eq!(
            fields[key].split_whitespace().collect::<Vec<_>>(),
            vec![uid.to_string(); 4]
        );
    }
    assert_eq!(fields["Groups"], "");
    assert_eq!(fields["NoNewPrivs"], "1");
    for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(fields[key], caps, "{key}");
    }
    let work = format!("/run/{role}");
    assert_eq!(env::current_dir().unwrap(), Path::new(&work));
    let expected = [
        ("PATH", "/bin:/sbin"),
        ("LC_ALL", "C"),
        ("LANG", "C"),
        ("TZ", "UTC"),
        ("HOME", work.as_str()),
        ("TMPDIR", work.as_str()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect::<BTreeMap<_, _>>();
    assert_eq!(env::vars().collect::<BTreeMap<_, _>>(), expected);
    for path in [
        "/sbin",
        "/lib",
        "/lib64",
        "/usr/libexec",
        "/run/log",
        "/dev/console",
        "/dev/kmsg",
        "/oldroot",
        "/etc/nsswitch.conf",
    ] {
        assert!(!Path::new(path).exists(), "unexpected service path: {path}");
    }
    assert!(!Path::new(if nodekit { "/run/ntpd" } else { "/run/nodekit" }).exists());
    // Only the manager receives the private launch tools. The workflow below
    // verifies that retained manager capabilities do not include SYS_PTRACE.
    assert!(fs::read_dir("/proc/1/root").is_err());
    assert!(fs::read_dir("/proc/1/cwd").is_err());
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let mounts = mounts
        .lines()
        .map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (fields[4], fields[5].split(',').collect::<Vec<_>>())
        })
        .collect::<BTreeMap<_, _>>();
    for path in [
        "/",
        args[0].as_str(),
        "/etc/passwd",
        "/etc/hosts",
        "/etc/resolv.conf",
    ] {
        for flag in ["ro", "nosuid", "nodev"] {
            assert!(mounts[path].contains(&flag), "{path}: {flag}");
        }
    }
    for path in [
        "/init",
        "/bin/busybox-init",
        "/usr/bin/setpriv",
        "/etc/ssl/certs/ca-certificates.crt",
        "/run/engine-image",
    ] {
        assert_eq!(Path::new(path).exists(), nodekit, "{path}");
    }
    if nodekit {
        for path in [
            "/init",
            "/usr/bin/setpriv",
            "/etc/ssl/certs/ca-certificates.crt",
            "/run/engine-image",
        ] {
            assert!(mounts[path].contains(&"ro"), "{path}");
        }
        let slot = fs::metadata("/attestation").unwrap();
        assert_eq!(
            (slot.uid(), slot.gid(), slot.mode() & 0o7777),
            (0, 10001, 0o750)
        );
        assert_eq!(fs::read_dir("/attestation").unwrap().count(), 4);
        for attribute in ["inblob", "outblob", "provider", "generation"] {
            let path = format!("/attestation/{attribute}");
            let metadata = fs::metadata(&path).unwrap();
            let input = attribute == "inblob";
            assert_eq!(
                (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
                (0, 10001, if input { 0o620 } else { 0o440 })
            );
            for flag in [if input { "rw" } else { "ro" }, "nosuid", "nodev", "noexec"] {
                assert!(mounts[path.as_str()].contains(&flag), "{path}: {flag}");
            }
        }
        assert!(fs::File::open("/attestation/inblob").is_err());
        assert!(
            fs::OpenOptions::new()
                .write(true)
                .open("/attestation/provider")
                .is_err()
        );
        assert!(fs::write("/attestation/new-slot", b"denied").is_err());
        assert_eq!(fs::read("/attestation/provider").unwrap(), b"tdx_guest\n");
    } else {
        for path in [
            "/attestation",
            "/sys",
            "/bin",
            "/run/engine",
            "/run/engine-cgroup",
        ] {
            assert!(!Path::new(path).exists(), "{path}");
        }
    }
    for path in [work.as_str(), "/tmp"] {
        for flag in ["rw", "nosuid", "nodev", "noexec"] {
            assert!(mounts[path].contains(&flag), "{path}: {flag}");
        }
    }
    for flag in ["ro", "nosuid", "nodev", "noexec"] {
        assert!(mounts["/proc"].contains(&flag));
    }
    assert!(
        !mounts
            .keys()
            .any(|path| *path == "/oldroot" || path.starts_with("/oldroot/"))
    );
    let tmp = fs::metadata("/tmp").unwrap();
    let workspace = fs::metadata(&work).unwrap();
    assert_eq!((tmp.dev(), tmp.ino()), (workspace.dev(), workspace.ino()));
    assert_eq!(
        (workspace.uid(), workspace.gid(), workspace.mode() & 0o7777),
        (uid, uid, 0o700)
    );
    for fd in 0..=2 {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:\t"))
            .unwrap();
        let flags = u32::from_str_radix(flags, 8).unwrap();
        assert_eq!(flags & 3, u32::from(fd != 0));
        assert_eq!(flags & (0o2000 | 0o4000 | 0o2000000), 0);
    }
    assert_eq!(Path::new("/proc/self/fd/3").exists(), nodekit);
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        let entry = entry.unwrap();
        let fd = entry.file_name().to_string_lossy().parse::<u32>().unwrap();
        if fd > 3 {
            assert_eq!(
                fs::read_link(entry.path()).unwrap(),
                Path::new(&format!("/proc/{}/fd", std::process::id())),
                "inherited setup FD {fd}"
            );
        }
    }
    println!(
        "PROBE {role} PID {} UID {uid} CAPS {caps} TOOL_FDS_CLOSED",
        std::process::id()
    );
    tree(Path::new("/"));
}
