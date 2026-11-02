//! Opt-in unprivileged producer verification; never starts a DHCP client or guest.
use super::*;
use crate::{
    manifest::{Manifest, NetworkProfile},
    prepare,
};

#[test]
#[ignore = "Linux/amd64 pinned build image, offline archives and NODEKIT_NETWORK_TEST_ROOT required"]
fn build_network_components_and_check_reproducibility() {
    assert_eq!(std::env::consts::OS, "linux");
    assert_eq!(std::env::consts::ARCH, "x86_64");
    let root = PathBuf::from(
        std::env::var_os("NODEKIT_NETWORK_TEST_ROOT").expect("isolated output directory"),
    );
    let manifest = Manifest::parse(include_bytes!("../../manifest.toml")).unwrap();
    let recipe = prepare(&manifest).unwrap();
    let mut context = BuildContext {
        compiler: "gcc-14".into(),
        environment_sha256: "fixture-not-production-environment".into(),
        build_image: "fixture-not-production-environment".into(),
        provenance: Provenance {
            manifest_sha256: "fixture".into(),
            recipe_sha256: recipe.sources.hash(),
        },
        cache: root.join("cache"),
        sources: recipe.sources,
        artifacts: root.join("first"),
    };
    let producer = dhcpcd::Dhcpcd(manifest.components.dhcpcd.as_ref().unwrap());
    let first = build(&producer, &context).unwrap();
    context.artifacts = root.join("second-location");
    let archive = &manifest.components.dhcpcd.as_ref().unwrap().sha256;
    fs::create_dir_all(root.join("cache-second/downloads")).unwrap();
    fs::copy(
        context.cache.join("downloads").join(archive),
        root.join("cache-second/downloads").join(archive),
    )
    .unwrap();
    context.cache = root.join("cache-second");
    let second = build(&producer, &context).unwrap();
    assert_eq!(
        receipt("dhcpcd", &first).unwrap(),
        receipt("dhcpcd", &second).unwrap()
    );

    context.artifacts = root.join("first");
    context.cache = root.join("cache");
    let tools = build(
        &busybox::BusyBox {
            pin: &manifest.components.busybox,
            variant: busybox::Variant::Dhcp,
        },
        &context,
    )
    .unwrap();
    let dependency = Dependency::open("busybox-dhcp", tools).unwrap();
    for hook in [
        "usr/libexec/dhcpcd-run-hooks",
        "usr/libexec/dhcpcd-hooks/20-resolv.conf",
    ] {
        busybox::BusyBox::check_script(
            &dependency,
            busybox::Variant::Dhcp,
            &first.join("payload").join(hook),
        )
        .unwrap();
    }
    let setup = build(
        &busybox::BusyBox {
            pin: &manifest.components.busybox,
            variant: busybox::Variant::Init,
        },
        &context,
    )
    .unwrap();
    let init = build(
        &init::Init::new(setup, NetworkProfile::Dhcp).unwrap(),
        &context,
    )
    .unwrap();
    assert_eq!(
        fs::read(init.join("init")).unwrap(),
        init::Init::render(NetworkProfile::Dhcp).unwrap()
    );
    println!(
        "NETWORK_COMPONENT_FIXTURE={} (not a full assembly or guest boot)",
        root.display()
    );
}
