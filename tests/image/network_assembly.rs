use super::*;

#[test]
fn only_dhcp_has_hook_tools_and_no_static_addresses() {
    let mut static_tree = Tree::default();
    network_files(&mut static_tree, NetworkProfile::Static, NETWORK, NTP).unwrap();
    assert!(static_tree.nodes.contains_key("etc/network.conf"));
    assert!(!static_tree.nodes.keys().any(|path| path.contains("dhcpcd")));

    let mut dhcp_tree = Tree::default();
    network_files(
        &mut dhcp_tree,
        NetworkProfile::Dhcp,
        "invalid static policy is not consumed",
        NTP,
    )
    .unwrap();
    assert!(!dhcp_tree.nodes.contains_key("etc/network.conf"));
    assert!(
        matches!(&dhcp_tree.nodes["etc/resolv.conf"].content, Content::File(data) if data.is_empty())
    );
    for command in ["cat", "chmod", "echo", "mkdir", "rm"] {
        assert!(matches!(
            &dhcp_tree.nodes[&format!("usr/libexec/dhcpcd-bin/{command}")].content,
            Content::Symlink(target) if target == "/usr/libexec/busybox-dhcp"
        ));
    }
    assert!(dhcp_tree.nodes.contains_key("etc/ntp.conf"));
    assert!(
        network_files(
            &mut Tree::default(),
            NetworkProfile::Dhcp,
            NETWORK,
            "pool.example\n"
        )
        .is_err()
    );
    assert!(
        network_files(
            &mut Tree::default(),
            NetworkProfile::Dhcp,
            NETWORK,
            "1.1.1.1\n8.8.8.8\n"
        )
        .is_err()
    );
    assert!(network_files(&mut Tree::default(), NetworkProfile::Static, "bad", NTP).is_err());
}

#[test]
fn static_addresses_affect_only_static_identity_and_ntp_is_separate() {
    let inputs = BTreeMap::new();
    let hash = |profile, network, ntp| source_hash(&inputs, profile, network, ntp).unwrap();
    assert_eq!(
        hash(NetworkProfile::Dhcp, NETWORK, NTP),
        hash(NetworkProfile::Dhcp, "changed addresses", NTP)
    );
    assert_ne!(
        hash(NetworkProfile::Static, NETWORK, NTP),
        hash(NetworkProfile::Static, "changed addresses", NTP)
    );
    assert_ne!(
        hash(NetworkProfile::Static, NETWORK, NTP),
        hash(NetworkProfile::Dhcp, NETWORK, NTP)
    );
    assert_ne!(
        hash(NetworkProfile::Dhcp, NETWORK, NTP),
        hash(NetworkProfile::Dhcp, NETWORK, "1.1.1.1\n")
    );
}

#[test]
fn targets_cannot_consume_each_others_dependency_sets() {
    for (names, target) in [(NAMES, Target::Ca), (CA_NAMES, Target::Node)] {
        let paths = names
            .iter()
            .map(|name| ((*name).into(), PathBuf::from("missing")))
            .collect();
        assert!(
            Assembly::new(paths, NetworkProfile::Static, target)
                .err()
                .unwrap()
                .to_string()
                .contains("wrong assembly dependency set")
        );
    }
    assert_eq!(
        ext4::Layout::for_target(Target::Node).bytes,
        64 * 1024 * 1024
    );
    assert_eq!(
        ext4::Layout::for_target(Target::Ca).bytes,
        256 * 1024 * 1024
    );
}

#[test]
fn profile_selects_exact_dependency_set_before_opening_artifacts() {
    let paths: BTreeMap<String, PathBuf> = NAMES
        .iter()
        .map(|name| ((*name).into(), PathBuf::from("missing")))
        .collect();
    assert!(
        Assembly::new(paths.clone(), NetworkProfile::Dhcp, crate::Target::Node)
            .err()
            .unwrap()
            .to_string()
            .contains("wrong assembly dependency set")
    );
    let mut with_dhcp = paths;
    with_dhcp.insert("dhcpcd".into(), PathBuf::from("missing"));
    // A daemon alone is not a complete DHCP payload: hooks need the tools too.
    assert!(
        Assembly::new(with_dhcp.clone(), NetworkProfile::Dhcp, crate::Target::Node)
            .err()
            .unwrap()
            .to_string()
            .contains("wrong assembly dependency set")
    );
    with_dhcp.insert("busybox-dhcp".into(), PathBuf::from("missing"));
    assert!(
        Assembly::new(with_dhcp, NetworkProfile::Static, crate::Target::Node)
            .err()
            .unwrap()
            .to_string()
            .contains("wrong assembly dependency set")
    );
}
