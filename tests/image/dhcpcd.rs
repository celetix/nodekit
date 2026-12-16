use super::*;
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
fn dhcp_keeps_its_private_shell_and_minimal_ipv4_policy() {
    assert_eq!(Variant::Dhcp.applets(), "cat\nchmod\necho\nmkdir\nrm\nsh\n");
    let recipe = include_str!("../../image/nix/components/dhcpcd.nix");
    assert!(recipe.contains("buildPhase = static +"));
    assert!(include_str!("../../image/nix/linux.nix").contains("-static-pie"));
    for option in [
        "--disable-privsep",
        "--disable-seccomp",
        "--without-dev",
        "--without-udev",
        "--disable-ipv6",
        "--with-hooks=resolv.conf",
    ] {
        assert!(recipe.contains(option));
    }
}
