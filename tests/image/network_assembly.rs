use super::*;

#[test]
fn embedded_file_is_checked_while_copying_and_never_follows_a_link() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("source");
    let size = (1 << 20) + 17;
    fs::write(&src, vec![0x5a; size]).unwrap();
    let receipt = file_hash(&src).unwrap();
    let mut tree = Tree::default();
    tree.add(
        "opt/nodekit/engine.squashfs",
        0o444,
        Content::Artifact(src.clone(), receipt),
    )
    .unwrap();
    tree.materialize(&dir.path().join("good")).unwrap();
    assert_eq!(
        fs::metadata(dir.path().join("good/opt/nodekit/engine.squashfs"))
            .unwrap()
            .len(),
        size as u64
    );
    fs::write(&src, vec![0x5b; size]).unwrap();
    assert!(tree.materialize(&dir.path().join("tampered")).is_err());
    fs::remove_file(&src).unwrap();
    symlink(dir.path().join("good/opt/nodekit/engine.squashfs"), src).unwrap();
    assert!(tree.materialize(&dir.path().join("linked")).is_err());
}

#[test]
fn neither_profile_embeds_addresses_and_only_dhcp_has_hooks() {
    let mut static_tree = Tree::default();
    network_files(&mut static_tree, NetworkProfile::Static, NTP).unwrap();
    assert!(!static_tree.nodes.contains_key("etc/network.conf"));
    assert!(
        matches!(&static_tree.nodes["etc/resolv.conf"].content, Content::File(data) if data.is_empty())
    );
    assert!(!static_tree.nodes.keys().any(|path| path.contains("dhcpcd")));

    let mut dhcp_tree = Tree::default();
    network_files(&mut dhcp_tree, NetworkProfile::Dhcp, NTP).unwrap();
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
    assert!(network_files(&mut Tree::default(), NetworkProfile::Dhcp, "pool.example\n").is_err());
    assert!(
        network_files(
            &mut Tree::default(),
            NetworkProfile::Dhcp,
            "1.1.1.1\n8.8.8.8\n"
        )
        .is_err()
    );
    assert!(network_files(&mut Tree::default(), NetworkProfile::Static, "bad").is_err());
}

#[test]
fn producer_sets_are_exact_and_role_bound() {
    for network in [NetworkProfile::Dhcp, NetworkProfile::Static] {
        let node = part_names(Target::Node, network);
        let ca = part_names(Target::Ca, network);
        for part in ["workspace", "bootstrap", "ca", "image"] {
            assert!(ca.contains(&part));
            assert!(!node.contains(&part));
        }
        assert!(node.contains(&"nodekit") && !ca.contains(&"nodekit"));
        for part in ["engine", "closure", "engineShell", "volume"] {
            assert!(!ca.contains(&part) && !node.contains(&part));
        }
        for parts in [node, ca] {
            assert!(!parts.iter().any(|name| name.starts_with("drives-")));
            for tool in ["dhcpcd", "hooks"] {
                assert_eq!(parts.contains(&tool), network == NetworkProfile::Dhcp);
            }
        }
    }
}
