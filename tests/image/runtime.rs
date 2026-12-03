use super::*;

#[test]
#[ignore = "disposable native builder with explicitly resolved pinned environment"]
fn pinned_runtime_packages_only_closed_verified_store_objects() {
    let root = std::path::PathBuf::from(
        std::env::var_os("NODEKIT_TEST_RUNTIME_WORKSPACE").expect("fixture workspace"),
    );
    let output = std::path::PathBuf::from(
        std::env::var_os("NODEKIT_TEST_RUNTIME_OUTPUT").expect("fresh fixture output"),
    );
    let manifest = crate::Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let lock = manifest.build.lock.unwrap();
    let state = root.join("target/image");
    let closure = fs::read(state.join("environment/closure.json")).unwrap();
    let (digest, paths) = nix::closure_digest(&closure).unwrap();
    assert_eq!(digest, lock.closure_sha256);
    let tools =
        serde_json::from_slice(&fs::read(state.join("environment/toolchain")).unwrap()).unwrap();
    environment::install(tools, paths, &state, false).unwrap();
    let runtime = Runtime::capture(&state, &digest).unwrap();
    fs::create_dir(&output).unwrap();
    runtime.stage(&output).unwrap();
    runtime.verify(&output).unwrap();
    let total_bytes: u64 = runtime
        .index
        .entries
        .values()
        .map(|entry| match entry {
            Entry::File { bytes, .. } => *bytes,
            _ => 0,
        })
        .sum();
    fs::write(
        output.join("fixture-measurement.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope": "runtime-producer-fixture-not-an-image",
            "store_paths": runtime.index.view.stores.len(), "entries": runtime.index.entries.len(),
            "file_bytes": total_bytes, "source_sha256": runtime.source_sha256,
        }))
        .unwrap(),
    )
    .unwrap();
    // No live source store is modified by the corruption regression.
    let blob = fs::read_dir(output.join("blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let original = fs::read(&blob).unwrap();
    fs::write(&blob, b"corrupted fixture").unwrap();
    assert!(runtime.verify(&output).is_err());
    fs::write(blob, original).unwrap();
    let tree = runtime
        .index
        .tree(|hash| Ok(fs::read(output.join("blobs").join(hash))?))
        .unwrap();
    tree.materialize(&output.join("fixture-root")).unwrap();
    for profile in [
        crate::manifest::NetworkProfile::Static,
        crate::manifest::NetworkProfile::Dhcp,
    ] {
        fs::write(
            output.join(format!("fixture-init-ca-{}.sh", profile.as_str())),
            super::super::init::Init::render_target(
                profile,
                crate::Target::Ca,
                Some(&runtime.index.view),
            )
            .unwrap(),
        )
        .unwrap();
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
