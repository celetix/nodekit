use super::*;
use crate::components::busybox::{BusyBox, Variant};
use crate::manifest::{Manifest, NetworkProfile};

#[test]
fn reviewed_build_is_static_pie_without_plugins_or_privsep() {
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
    let pins = manifest.components.dhcpcd.as_ref().unwrap();
    assert!(Dhcpcd::dependencies(pins).unwrap().is_empty());
    assert!(LDFLAGS.contains("-static-pie"));
    for flag in [
        "--disable-privsep",
        "--disable-seccomp",
        "--without-dev",
        "--without-udev",
    ] {
        assert!(OPTIONS.contains(&flag));
    }
    assert!(!OPTIONS.contains(&"--enable-privsep"));
    assert!(!OPTIONS.contains(&"--enable-seccomp"));
    assert!(!OPTIONS.iter().any(|flag| flag.starts_with("--privsepuser")));
    assert_eq!(PAYLOAD.len(), 4);
    assert!(POLICY.contains("allowinterfaces eth0\n"));
    assert!(
        !POLICY
            .lines()
            .any(|line| line.starts_with("option ") && line.contains("ntp_servers"))
    );
}

#[test]
fn hook_tools_and_packet_sockets_are_profile_specific() {
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
    let busybox = |variant| BusyBox {
        pin: &manifest.components.busybox,
        variant,
    };
    let tools = busybox(Variant::Dhcp);
    for flag in [
        "CONFIG_CAT=y",
        "CONFIG_CHMOD=y",
        "CONFIG_ECHO=y",
        "CONFIG_MKDIR=y",
        "CONFIG_RM=y",
    ] {
        assert!(tools.config().contains(flag));
    }
    assert!(tools.config().contains("CONFIG_SH_IS_ASH=y"));
    for flag in [
        "CONFIG_ENV=y",
        "CONFIG_IP=y",
        "CONFIG_MOUNT=y",
        "CONFIG_TEE=y",
    ] {
        assert!(!tools.config().contains(flag));
    }
    let kernel = |profile| crate::components::kernel::Kernel(&manifest.components.kernel, profile);
    assert!(
        !kernel(NetworkProfile::Static)
            .config()
            .contains("CONFIG_PACKET=y")
    );
    for flag in ["CONFIG_PACKET=y", "CONFIG_FILE_LOCKING=y"] {
        assert!(kernel(NetworkProfile::Dhcp).config().contains(flag));
        assert!(!kernel(NetworkProfile::Static).config().contains(flag));
    }
}

#[test]
fn configuration_rejects_privsep_sources_defines_and_plugins() {
    check_configuration("", "PRIVSEP_SRCS=\t\n").unwrap();
    for make in [
        "",
        "PRIVSEP_SRCS=privsep.c\n",
        "PRIVSEP_SRCS=\nPRIVSEP_SRCS+=privsep-linux.c\n",
        "PRIVSEP_SRCS=\nCPPFLAGS+=-DPRIVSEP\n",
        "PRIVSEP_SRCS=\nLIBUDEV=-ludev\n",
    ] {
        assert!(check_configuration("", make).is_err());
    }
    for config in ["#define PRIVSEP_USER \"dhcpcd\"", "#define PLUGIN_DEV"] {
        assert!(check_configuration(config, "PRIVSEP_SRCS=\n").is_err());
    }
}

#[test]
fn payload_rejects_extra_hooks_and_symlinks() {
    let root = tempfile::tempdir().unwrap();
    for (name, mode) in PAYLOAD {
        let path = root.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"fixture").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(*mode)).unwrap();
    }
    check_layout(root.path()).unwrap();
    let extra = root.path().join("usr/libexec/dhcpcd-hooks/30-hostname");
    fs::write(&extra, "unwanted").unwrap();
    assert!(check_layout(root.path()).is_err());
    fs::remove_file(&extra).unwrap();
    std::os::unix::fs::symlink("20-resolv.conf", extra).unwrap();
    assert!(check_layout(root.path()).is_err());
}
