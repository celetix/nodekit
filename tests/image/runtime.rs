use super::*;

#[test]
fn closure_info_registration_requires_prefixed_canonical_nix32() {
    let zero = format!("sha256:{}", "0".repeat(52));
    assert!(registration_hash(&zero));
    assert!(registration_hash(&format!("sha256:1{}", "z".repeat(51))));
    for bad in [
        "0".repeat(64),
        "0".repeat(52),
        format!("sha256:{}", "0".repeat(51)),
        format!("sha256:2{}", "0".repeat(51)),
        format!("sha256:0{}", "e".repeat(51)),
        format!("sha256-{}=", "A".repeat(43)),
    ] {
        assert!(!registration_hash(&bad), "{bad}");
    }
}

fn fixture() -> Index {
    let root = format!("/nix/store/{}-fixture", "a".repeat(32));
    let program = format!("{root}/bin/tool");
    let certificate = format!("{root}/cert");
    let file = Entry::File {
        sha256: recipe::sha256(b"fixture"),
        bytes: 7,
        executable: true,
    };
    Index {
        view: RuntimeView {
            stores: vec![root.clone()],
            programs: PROGRAMS
                .iter()
                .map(|name| ((*name).into(), program.clone()))
                .collect(),
            certificate: certificate.clone(),
        },
        records: BTreeMap::from([(
            root.clone(),
            StoreRecord {
                nar_hash: format!("sha256-{}=", "A".repeat(43)),
                nar_size: 1,
                references: vec![root.clone()],
            },
        )]),
        entries: BTreeMap::from([
            (root.clone(), Entry::Directory),
            (format!("{root}/bin"), Entry::Directory),
            (program, file.clone()),
            (certificate, file),
        ]),
    }
}

#[test]
fn preserves_closed_relative_links_and_original_bytes() {
    let mut index = fixture();
    let root = index.view.stores[0].clone();
    index.entries.insert(
        format!("{root}/alias"),
        Entry::Symlink {
            target: "bin".into(),
        },
    );
    index.entries.insert(
        format!("{root}/bin/link"),
        Entry::Symlink {
            target: "../alias/tool".into(),
        },
    );
    index
        .view
        .programs
        .insert("sh".into(), format!("{root}/bin/link"));
    index.validate().unwrap();
    assert!(matches!(
        index.resolve(&format!("{root}/alias/tool")).unwrap(),
        Entry::File {
            executable: true,
            ..
        }
    ));
    let tree = index.tree(|_| Ok(b"fixture".to_vec())).unwrap();
    assert_eq!(
        tree.nodes[&format!("{}/bin/link", root.trim_start_matches('/'))].content,
        Content::Symlink("../alias/tool".into())
    );
    assert!(index.tree(|_| Ok(b"changed".to_vec())).is_err());
}

#[test]
fn rejects_escape_dangling_cycles_and_parent_link_entries() {
    for target in [
        "/etc/passwd",
        "../../../../etc/passwd",
        "missing",
        "link",
        "x\ncommand",
    ] {
        let mut index = fixture();
        let root = index.view.stores[0].clone();
        index.entries.insert(
            format!("{root}/bin/link"),
            Entry::Symlink {
                target: target.into(),
            },
        );
        assert!(index.validate().is_err(), "accepted {target}");
    }
    let mut index = fixture();
    let root = index.view.stores[0].clone();
    index.entries.insert(
        format!("{root}/alias"),
        Entry::Symlink {
            target: "bin".into(),
        },
    );
    index
        .entries
        .insert(format!("{root}/alias/injected"), Entry::Directory);
    assert!(index.validate().is_err());
}

#[test]
fn rejects_unclosed_records_missing_roots_and_wrong_program_types() {
    let mut index = fixture();
    index
        .records
        .values_mut()
        .next()
        .unwrap()
        .references
        .push("/nix/store/absent".into());
    assert!(index.validate().is_err());
    let mut index = fixture();
    index.entries.remove(&index.view.stores[0]);
    assert!(index.validate().is_err());
    let mut index = fixture();
    index.view.stores.push(index.view.stores[0].clone());
    assert!(index.validate().is_err());
    let mut index = fixture();
    index
        .view
        .programs
        .insert("nix-daemon".into(), index.view.programs["nix"].clone());
    assert!(index.validate().is_err());
    let mut index = fixture();
    index
        .view
        .programs
        .insert("nix".into(), index.view.stores[0].clone());
    assert!(index.validate().is_err());
}

#[test]
fn empty_files_need_no_empty_producer_artifact() {
    let mut index = fixture();
    let name = format!("{}/empty", index.view.stores[0]);
    index.entries.insert(
        name.clone(),
        Entry::File {
            sha256: recipe::sha256(&[]),
            bytes: 0,
            executable: false,
        },
    );
    index.validate().unwrap();
    let tree = index
        .tree(|hash| {
            assert_ne!(hash, recipe::sha256(&[]));
            Ok(b"fixture".to_vec())
        })
        .unwrap();
    assert_eq!(
        tree.nodes[name.trim_start_matches('/')].content,
        Content::File(Vec::new())
    );
}

#[test]
fn snapshot_never_follows_links_and_rejects_privileged_or_special_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("empty"), []).unwrap();
    std::os::unix::fs::symlink("missing", root.join("link")).unwrap();
    let mut entries = BTreeMap::new();
    snapshot(root, &mut entries).unwrap();
    assert!(matches!(
        entries[root.join("link").to_str().unwrap()],
        Entry::Symlink { .. }
    ));
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o4755)).unwrap();
    assert!(snapshot(root, &mut BTreeMap::new()).is_err());
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o644)).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(root.join("socket")).unwrap();
    assert!(snapshot(root, &mut BTreeMap::new()).is_err());
}
