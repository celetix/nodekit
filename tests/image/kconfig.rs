use super::{check_config, config_values};

#[test]
fn tdx_seed_keeps_kvm_guest_x2apic_support_without_host_kvm() {
    let seed = config_values(include_str!("../../image/config/kernel/base.config")).unwrap();
    for name in [
        "CONFIG_HYPERVISOR_GUEST",
        "CONFIG_PARAVIRT",
        "CONFIG_KVM_GUEST",
        "CONFIG_X86_X2APIC",
        "CONFIG_INTEL_TDX_GUEST",
    ] {
        assert_eq!(seed.get(name).map(String::as_str), Some("y"), "{name}");
    }
    assert_eq!(seed.get("CONFIG_KVM").map(String::as_str), Some("n"));
}

#[test]
fn tdx_nvme_requires_the_coherent_dma_pool() {
    let seed = config_values(include_str!("../../image/config/kernel/base.config")).unwrap();
    for name in [
        "CONFIG_INTEL_TDX_GUEST",
        "CONFIG_BLK_DEV_NVME",
        "CONFIG_SWIOTLB",
        "CONFIG_DMA_COHERENT_POOL",
    ] {
        assert_eq!(seed.get(name).map(String::as_str), Some("y"), "{name}");
    }
}

#[test]
fn config_rejects_drops_modules_and_duplicate_symbols() {
    assert!(check_config("CONFIG_TEST=y", "CONFIG_TEST=m").is_err());
    assert!(check_config("CONFIG_TEST=y", "").is_err());
    assert!(check_config("CONFIG_TEST=n", "CONFIG_TEST=y").is_err());
    check_config("CONFIG_TEST=n", "# CONFIG_TEST is not set").unwrap();
    check_config("CONFIG_INVISIBLE=n", "").unwrap();
    assert!(config_values("CONFIG_A=y\nCONFIG_A=n").is_err());
    assert!(config_values("CONFIG_A=").is_err());
}
