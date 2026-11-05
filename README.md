# Nodekit appliance seed

Nodekit is an early CPU-only confidential-inference appliance prototype. The executable currently supports `nodekit idle`; `serve`, the inference service, attestation protocol, and production readiness are not implemented. The image manifest keeps `runtime_ready = false`.

## Workspace

- `src/main.rs` — Nodekit executable (workspace root package).
- `image/` — Linux/amd64 kernel, BusyBox, initramfs, and optional GCP UEFI image builder.
- `tests/` — source, build, packaging and isolated execution fixtures.
- `manifest.toml` — pinned sources, toolchain image, package versions, and generated APT archive lock.

The image builder receives the repository through its controlled source snapshot. Component inputs, recipes, and generated artifacts are content-addressed and verified before cache reuse.

## Build and checks

Run from `nodekit/`:

```sh
cargo fmt --check
cargo test --locked -p image
cargo clippy --locked -p image --all-targets -- -D warnings
```

Run actual builds on a temporary native x86_64 **DGL** builder, using Linux/amd64 Docker with access to the pinned Debian repositories and source archives:

```sh
cargo run --locked -p image
```

The default native assembly emits **`bzImage`, `initramfs.cpio.gz` and `nodekit.efi` (UKI)** together, plus the existing policy/receipt files. There is no separate UKI profile or invocation. An optional, temporary GCP packaging preview can be selected with `--profile gcp-uefi`; it copies the native UKI into a GPT/EFI disk as `/EFI/BOOT/BOOTX64.EFI`, without a separate systemd-boot. The GCP outputs are a whole-GiB `disk.raw` and its upload-ready `disk.raw.tar.gz`. Its metadata explicitly says `gcp_boot_verified=false`. This profile is not evidence of a successful firmware boot, network configuration, TDX quote, or measured-boot chain.

## Image shape

The native assembly contains one kernel and one gzip-compressed `newc` initramfs, also bundled with the command line and OS metadata into an unsigned systemd-stub UKI. The kernel starts `/init` directly from that archive; it contains the OS files, the single PID 1 script, the nodekit executable, BusyBox variants, NTP daemon, and the dynamic loader/library closure needed by `setpriv`. There is no guest data disk, filesystem image, hash-tree device, or device-mapper root.

PID 1 mounts runtime filesystems, applies the build-selected static or DHCP policy, creates the TDX configfs report slot, then supervises fixed nodekit and NTP roles. `[assembly] network_profile` is optional (default `"static"`); `"dhcp"` conditionally adds static-PIE dhcpcd and upstream DNS hooks without udev. See [NETWORK.md](NETWORK.md). The nodekit role parks rather than serving requests. `/etc/passwd` is present for account-name lookup; `/etc/group` is omitted. Processes still receive numeric primary GIDs, and service identity transitions clear supplementary groups.

BusyBox is split by ownership: INIT (setup/supervision/logging/shutdown), DHCP
(shell/hook utilities, conditional), and NTPD alone. There is no common RUNTIME.
Nodekit/NTPD final roots omit preparation tools and libraries while preserving
post-identity audits. See [BUSYBOX.md](BUSYBOX.md), [INIT.md](INIT.md), and the
complete static tree/process/root views in [ROOTS.md](ROOTS.md).

DHCP plan A selects one resident foreground UID-0 dhcpcd plus transient resolver
hooks, without upstream privsep/seccomp. It shares the global init root; no new
DHCP sandbox or capability restriction is implied. The obsolete DHCP account
and empty chroot are removed, leaving three root views. Guest os-release, mtab
and nsswitch.conf are omitted; UKI .osrel remains and NSS uses libc defaults. The DHCP kernel
includes FILE_LOCKING for PID-file flock. The 2026-11-05 native DGL build and
GCP TDX test acquired a DHCP lease and default route without the old flock error.
Full startup still fails at the kmsg permission audit and initial-rootfs pivot;
lease renewal and complete service startup are not verified. Evidence is under
`target/image/validation/dgl-gcp-20261105T080423Z` and
`target/image/validation/gcp-test-20261105T083937Z`.

This is a layout change, not an integrity guarantee. A RAM-backed root is not automatically immutable or hardware-measured. Initramfs bytes are not assumed to be covered by TDX MRTD or RTMRs. No verified bootloader-to-initramfs chain or report verifier is implemented. Do not use ordinary Linux/QEMU tests as TDX/SNP or appliance-boot evidence.

## Evidence boundaries

Shell and Rust tests check source policy, component receipts, archive contents, and build contracts. They do not establish that a complete image was built, booted, or attested. See [ASSEMBLY.md](ASSEMBLY.md), [INIT.md](INIT.md), [COMPONENTS.md](COMPONENTS.md), and [KERNEL.md](KERNEL.md) for the implementation boundaries.
