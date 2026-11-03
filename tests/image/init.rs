use super::*;

#[test]
fn only_one_call_is_selected_and_both_functions_remain() {
    let static_init = String::from_utf8(Init::render(NetworkProfile::Static).unwrap()).unwrap();
    let dhcp_init = String::from_utf8(Init::render(NetworkProfile::Dhcp).unwrap()).unwrap();
    for script in [&static_init, &dhcp_init] {
        assert!(script.contains("configure_static() {"));
        assert!(script.contains("configure_dhcp() {"));
        assert!(!script.contains("@NETWORK_SETUP_CALL@"));
    }
    assert_eq!(static_init.matches("\n    configure_static\n").count(), 1);
    assert!(!static_init.contains("\n    configure_dhcp\n"));
    assert_eq!(dhcp_init.matches("\n    configure_dhcp\n").count(), 1);
    assert_eq!(
        static_init.replace("\n    configure_static\n", "\n    configure_dhcp\n"),
        dhcp_init
    );
    assert!(render("no marker", NetworkProfile::Dhcp).is_err());
    assert!(
        render(
            "@NETWORK_SETUP_CALL@\n@NETWORK_SETUP_CALL@",
            NetworkProfile::Static
        )
        .is_err()
    );
}

#[test]
fn staged_init_rejects_other_profile_mutation_modes_and_links() {
    for profile in [NetworkProfile::Static, NetworkProfile::Dhcp] {
        let root = tempfile::tempdir().unwrap();
        stage(root.path(), profile).unwrap();
        verify_files(root.path(), profile).unwrap();
        let other = if profile == NetworkProfile::Static {
            NetworkProfile::Dhcp
        } else {
            NetworkProfile::Static
        };
        assert!(verify_files(root.path(), other).is_err());
        assert_eq!(
            fs::read(root.path().join("init")).unwrap(),
            Init::render(profile).unwrap()
        );
        assert_eq!(
            fs::read_dir(root.path().join("payload")).unwrap().count(),
            0
        );
        assert_eq!(TOOLS, &[("/usr/bin/setpriv", "usr/bin/setpriv")]);
        fs::write(root.path().join("init"), "#!/bin/sh\nexit 0\n").unwrap();
        assert!(verify_files(root.path(), profile).is_err());
        stage(root.path(), profile).unwrap();
        fs::set_permissions(root.path().join("init"), fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(verify_files(root.path(), profile).is_err());
        fs::remove_file(root.path().join("init")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.path().join("init")).unwrap();
        assert!(verify_files(root.path(), profile).is_err());
    }
}
