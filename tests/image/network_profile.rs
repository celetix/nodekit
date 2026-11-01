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
fn dhcp_requires_source_pin_but_static_remains_backwards_compatible() {
    let mut value = without_profile();
    value["components"].as_table_mut().unwrap().remove("dhcpcd");
    assert!(parse(&value).is_ok());
    value["assembly"]
        .as_table_mut()
        .unwrap()
        .insert("network_profile".into(), toml::Value::String("dhcp".into()));
    assert!(parse(&value).is_err());
}

#[test]
fn dhcpcd_recipe_requirements_are_only_selected_for_dhcp() {
    let mut manifest = parse(&without_profile()).unwrap();
    let static_recipe = crate::prepare(&manifest).unwrap();
    manifest.assembly.network_profile = NetworkProfile::Dhcp;
    let dhcp_recipe = crate::prepare(&manifest).unwrap();
    assert_eq!(static_recipe.dependencies, dhcp_recipe.dependencies);
    manifest.components.dhcpcd.as_mut().unwrap().version = "10.3.0".into();
    assert!(crate::prepare(&manifest).is_err());
    manifest.assembly.network_profile = NetworkProfile::Static;
    assert!(crate::prepare(&manifest).is_ok());
}
