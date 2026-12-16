use super::*;

fn without_profile() -> toml::Value {
    let mut value: toml::Value = toml::from_str(include_str!("../../manifest.toml")).unwrap();
    value["assembly"]
        .as_table_mut()
        .unwrap()
        .remove("network_profile");
    value
}

fn parse(value: &toml::Value) -> anyhow::Result<Manifest> {
    Manifest::parse(toml::to_string(value).unwrap().as_bytes())
}

#[test]
fn optional_profile_defaults_static_and_rejects_unknown_values() {
    let mut value = without_profile();
    assert_eq!(
        parse(&value).unwrap().assembly.network_profile,
        NetworkProfile::Static
    );
    for (name, profile) in [
        ("static", NetworkProfile::Static),
        ("dhcp", NetworkProfile::Dhcp),
    ] {
        value["assembly"]
            .as_table_mut()
            .unwrap()
            .insert("network_profile".into(), toml::Value::String(name.into()));
        assert_eq!(parse(&value).unwrap().assembly.network_profile, profile);
    }
    for invalid in [
        toml::Value::String("auto".into()),
        toml::Value::String("DHCP".into()),
        toml::Value::Boolean(false),
        toml::Value::Integer(1),
    ] {
        value["assembly"]
            .as_table_mut()
            .unwrap()
            .insert("network_profile".into(), invalid);
        assert!(parse(&value).is_err());
    }
}

#[test]
fn dhcp_and_static_share_the_locked_environment_without_source_overrides() {
    let mut value = without_profile();
    let original = crate::nix::Inputs::new(&parse(&value).unwrap()).unwrap();
    value["assembly"]
        .as_table_mut()
        .unwrap()
        .insert("network_profile".into(), "dhcp".into());
    let other = crate::nix::Inputs::new(&parse(&value).unwrap()).unwrap();
    assert_eq!(original.digest, other.digest);
    value["components"]
        .as_table_mut()
        .unwrap()
        .insert("dhcpcd".into(), toml::toml! {version="10.3.1"}.into());
    assert!(parse(&value).is_err());
}
