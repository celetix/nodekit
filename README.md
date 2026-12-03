# Nodekit appliance seed

An early CPU-only confidential-inference appliance. This public repository owns
**CA and Node**, their verification/certificate primitives, image pipeline and
proposed execution interfaces. A hosting platform's public inference API, SDK
adapters, scheduling implementation and customer policies are outside this repo's
documentation scope.

`nodekit` starts without a subcommand. Both binaries share TLS 1.3/H2 and native
nonce/key-bound [attestation](ATTESTATION.md). CA-owned independent Node verification
and certificate issuance/renewal are implemented. CA application session initialization
passed native regression tests; inference execution and KV offload are not. Artifact metadata remains
`runtime_ready=false`; native fixtures are not guest boots or hardware approval.

## Confirmed design and implementation boundary

| Area | Status / authoritative document |
| --- | --- |
| Native evidence and current HTTP wire | Base64url-only; native fixture verified; [ATTESTATION.md](ATTESTATION.md) |
| CA-owned reconstruction, `/node`, `/cert`, issued reconnect/renewal | Implemented, with development management and possession-only authorization limits; [CA.md](CA.md), [LOCAL_VERIFICATION.md](LOCAL_VERIFICATION.md) |
| CA-role TLS/SNI and independent consumer appraisal requirements | Current connection contract; [CLIENT.md](CLIENT.md) |
| CA session metadata/exporter state | Implemented, native fixture verified; [INFERENCE.md](INFERENCE.md) |
| CA `/assign`, Node `/bind`, `/task`, task cancellation | `/assign` implemented for direct loopback mTLS, `/bind` for the peer's own issuer namespace; `/task` implements opt-in ordinary text `generate`; protected tasks and cancellation not implemented; [INFERENCE.md](INFERENCE.md#endpoint-boundary) |
| KV reuse, encrypted offload and P/D | Design direction; detailed contracts and execution remain open |
| Service authorization and production qualification | Not established by certificates or documentation |

CA consumers authenticate the actual TLS key and independently reconstruct CA-role
expectations. Routing SNI is advisory, not a pin; reconnect and same-key certificate
renewal cannot slide attestation trust. No outer HTTPS/CONNECT, relayed certificate
JSON, static approval bypass or new client certificate issuance is required.
Local source reconstruction is not completed Git source approval.

The proposed inference contract separates retained session keys, reusable Node
bindings, individual tasks and KV lifetime. Assign/bind can be reused or refreshed;
they do not recreate session keys for every task. A verifying peer may be client-
operated or a trusted service. CA sends only the permitted session data key to a
verified Node, not the session root. Existing mTLS possession is not authority to
use these future control routes.

The public [CA/Node draft](INFERENCE.md) is self-contained and does not prescribe
an external provider's API headers or orchestration implementation. Native evidence
binding remains unchanged. Binary HTTP fields now use strict Base64url in source,
with no old-array fallback; matching deployments are required; native regression passed. Detailed gates remain in
[INFERENCE.md](INFERENCE.md#remaining-implementation-and-qualification-gates).

CA/Node resource paths are singular; [CA.md](CA.md#endpoint-naming) lists them.
`GET/PUT /node` still manages the entire `nodes` array. `GET /node/:id` reads verification status without changing that list's ETag; only a confirmed issued connection supplies certificates and its optional configured model. Both resources are loopback management, not public discovery. Old `/nodes` is not an alias.
Existing hardware/native evidence remains tied to its captured source; see the
[qualification record](CLIENT.md#qualification-record) and [VERIFICATION.md](VERIFICATION.md).
No serving or production approval follows from these documentation changes.

## CA appliance work

[CA_IMAGE.md](CA_IMAGE.md) records the agreed CA target, shared manifest/kernel,
Component pipeline, tmpfs-backed `/run/ca` working storage, `/run/root-ca` service
view and exact mount/process boundaries. It separates implementation gates from
native fixtures and fresh hardware qualification. Both target compositions now
build through the common pipeline. The retained diagnostic GCP run completed
CA-owned Node reconstruction/appraisal/issuance/issued-TLS confirmation; it did
not execute the CLI or qualify production management, retention or final budgets. See the
[implementation audit](CA_IMAGE.md#implementation-audit-against-the-accepted-plan),
[Node/CA root-view comparison](ROOTS.md#ca-target-root-views-packaged-qualification-open)
and [dated native checks](VERIFICATION.md#ca-target-foundation-native-only--2026-11-25).

## Image providers

`image/src/providers/` defines the common `Provider` contract and the initial GCP
implementation. Providers select a recipe before component builds and own final
packaging and the measurement interface; existing Component cache/receipt checks
are reused. `--profile gcp` selects the current TDX build; optional
`--format intel-tdx-v4|intel-tdx-v5` selects its evidence contract, not the host's
quote-generation version. GCP SNP recipes are rejected before building.
**GCP includes Google firmware and platform/ACPI provisioning in the TCB.**
`Gcp::bind_image` authenticates the native Quote and independently compares approved
firmware/MRTD and rebuilt image RTMR1/RTMR2, requiring RTMR3 zero for the reviewed
profile. RTMR0 is governed by trust in Google's platform provisioning, not
independent replay or AML inspection. The all-register `measurements()` interface
is not used by this policy; native `Verifier::verify` still compares every supplied
expectation and no values are fabricated. See [PROVIDERS.md](PROVIDERS.md).

## Shared client primitives

`src/verification.rs` contains strict evidence-envelope parsing, fixed-origin Intel
collateral acquisition and common authenticated GCP measurement/TCB checks, reused
by CA and external consumers of the `nodekit` crate. It owns no high-level CA
trust flow, assignments, preparation, cache or signing. `Certificate::verify_*`
continues to own certificate cryptography/profile checks. See
[client ownership and current limits](CA.md#client-verification-initialization).

## Binaries

The root Cargo package provides two executables; `crates/attestation` is its
HTTP-independent workspace path dependency:

- `src/main.rs` → `nodekit`, the default executable and the existing appliance payload.
- `src/bin/ca.rs` → `ca`, the CA-target payload (qualification remains open).

In server mode, each `main` generates one owned `KeyPair` and opens its native Attester before
runtime construction, then moves both into the application run function.
`https::run(key, handler_factory)` prepares TLS from that key before transferring
it to the factory. No second key is generated. Sharing lives inside the
application: callers do not manage individual key/Attester Arcs. The node uses
`nodekit::run`; CA owns its `Ca`, node map and routing directly in `src/bin/ca.rs`.
Responses use `Full<Bytes>`; `https::empty(status)` covers empty responses.
`nodekit::handle`/`handle_ca` in `src/lib.rs` share `/attestation` routing and borrow
the application's key and Attester. CA additionally receives and reconciles
whole assigned-node lists through loopback-only `GET/PUT /node` with ETags.
Assignments own cancellable outbound TLS/H2 workers. They prepare/cache approved
local source through isolated image workers, which return artifact identities and
expected measurements only. CA obtains official Intel collateral and authenticates
the fresh same-connection Quote, compares measurements and applies TCB/TD policy.
Paths derive from the workspace and `target/image/`; there is no external CA image
configuration, policy file, separate verification command or issuance switch.
See [execution boundaries](LOCAL_VERIFICATION.md). Git approval and service
authorization remain separate; caller identity authentication is deferred for CA
and Node together, not added as a Coordinator-only session prerequisite. Successful
verification proceeds to direct signing/installation, per-issuer SNI reconnect
and renewal.
See [CA.md](CA.md)
for the wire contract, explicit bootstrap trust boundary and transport limits.
`https.rs` owns transport and the issued-connect `HEAD /cert` confirmation,
not assignment/installation routing. It inserts the actual TCP peer context, applies
`Cache-Control: no-store`, and preserves endpoint headers, status and body.
It does not emit the HTTP/2-forbidden `Connection` header. No router framework,
application trait or key wrapper is introduced.

The common server transport connects tokio-rustls to Hyper's HTTP/2-only builder
with bounded headers, streams and connection deadlines. TLS is explicitly 1.3-only, KX is `X25519MLKEM768`-only and ALPN must negotiate `h2`;
TLS 1.2, HTTP/1.1 and missing ALPN are not served. CA requests an optional client certificate. Consumers need none; `/assign` requires an actual loopback control peer with possession mTLS. The node requires possession-only mTLS: a bounded, current,
self-signed P256 ClientAuth profile and valid TLS CertificateVerify, without a root/key
allowlist. Both prepare one-day in-memory self-signed certificates with SAN `nodekit`
and no CN, renewing with the same process key before expiry. Node bootstrap is
CA:false/ServerAuth; CA uses one CA:true/ServerAuth+ClientAuth certificate and the
same process key for its HTTPS server, outbound mTLS and direct leaf signing.
`POST /cert` accepts unpadded Base64url issuer/leaf DER strings and requires issuer SPKI to equal
the TLS-authenticated client SPKI. `HEAD /cert` confirms issued reconnects. Old
`/certificate` and installation-challenge routes/proofs are removed; the separate
`/attestation` nonce is unchanged. Both client and selected server certificate
expiry bound each connection without sliding on renewal. CA and node must upgrade
together; older certificate profiles/endpoints are incompatible. The dedicated CA-role bootstrap validator preserves signature/name/time/
usage/key-possession checks; standard WebPKI still validates issued node leaves.
Neither self-signing nor the name establishes trusted identity or authorization.
Peers must independently authenticate the server key/certificate;
client authentication does not replace server verification or hardware attestation. Each server binds evidence
to its own current TLS key. CA makes bounded bootstrap requests and, with local
source inputs configured, automatically builds/verifies through the image worker.
Git approval and general task authorization remain unimplemented; certificate issuance
requires successful configured verification and authenticated certificate policy,
not merely receiving evidence.
Neither application caller authorization nor deployment firewall
rules are implemented by this transport change. Possession-only mTLS does not
claim that only approved CAs can reach Nodekit or grant global management authority.

TLS process fixtures capture a public certificate in a deliberately rejected
handshake and then use normal Rustls validation with that exact fixture pin.
That test-only discovery is not a production trust policy. Tests cover client-free
CA TLS, node mTLS, unknown trust/wrong-name rejection, plaintext rejection and changed keys on
restart, alongside endpoint and shared-key behavior.

Running `nodekit` or `ca` with no arguments generates one P-256 key per process.
Both use `rcgen` with its `ring` backend and retain their key in memory for the
process lifetime. Each executable shares its own key across its connections;
keys are not shared between processes. No key files or private-key output are
created. TLS certificate preparation stays in memory. Both executables ignore
arguments, including non-UTF8 values: there are no subcommands, help/version
options or `--listen` override. Arguments do not bypass normal startup. Both
open their existing service-local `/attestation` slot before listening;
missing/inaccessible slots or the wrong build-selected provider fail with the
executable's stderr prefix and exit 1.
A process restart creates a fresh key; durable CA identity,
recovery and registration are not implemented. Memory-only does not prevent
swap, process dumps or VM snapshots by itself.

The shared listener is fixed at `0.0.0.0:443`, on all IPv4 interfaces, once TLS
credentials are prepared. CA and Nodekit require separate VMs/network namespaces;
they cannot share this port in one namespace. No address/port override, plaintext
fallback or occupied-port fallback exists. Startup is silent on stdout; errors
retain the executable's stderr prefix. There is no application authorization yet:
restrict access with deployment firewalls. INIT keeps its fixed no-argument
Nodekit launch. INIT passes only
`CAP_NET_BIND_SERVICE` to Nodekit (UID/GID 10001), retaining it across exec and
checking all five capability sets against `0x400`. NTPD retains only `CAP_SYS_TIME`.
No privileged-port sysctl or file capabilities are changed. The CA target now
packages its own fixed INIT role with UID/GID 10001, the same capability boundary
and restricted TSM projection; it is not a qualified CA appliance yet. See
[CA_IMAGE.md](CA_IMAGE.md) for native evidence and the remaining acceptance gates. Both binaries use the server logic in `src/lib.rs` for
`POST /attestation`: it validates bounded JSON, applies body/issuance deadlines,
and maps results to HTTP. It calls `src/attestation.rs` with the nonce and
process key to obtain bound native evidence; see [the wire contract](ATTESTATION.md#node-endpoint).
This shared protocol does not prove CA authority. Other methods on that
path return 405 (`Allow: POST`); unknown paths return 404. CA additionally exposes
`/node`, and Node exposes `/cert`, as described above. HTTP/2 connections support
multiple requests and concurrent streams; there is no forced per-response close.
Server limits are 64 connections, 16 concurrent streams per connection, 16 KiB
headers, five seconds for TLS and five seconds to the first complete request,
then a 45-second incoming-traffic idle deadline and a one-hour absolute lifetime.
Partial H2 prefaces/SETTINGS/headers cannot keep the initial deadline alive.
The former ten-second total lifetime is removed so CA–node connections can persist;
client H2 ping/ACKs detect broken idle connections. TLS tickets, resumption and
early data remain disabled. Attestation body reception and Quote issuance each
have their own five-second deadline; cancelling issuance cannot stop kernel I/O.
See [CA.md](CA.md) for outbound limits and explicit unverified-candidate semantics.

Select the executable with `--bin nodekit` or `--bin ca`. The image builder
selects the Node or CA composition with `--target node|ca` (default Node). The CA
composition includes its sibling `image` tool, fixed workspace and verified runtime
closure; construction does not grant CA approval.
`crates/attestation` owns `Attester`, `Verifier`, `ReportData`, `Evidence`, the TDX/SNP
implementations and their tests/fixtures. `nodekit::attestation::attest` is the
transport-independent application API: borrowed nonce/key/attester in,
`Result<Evidence, …>` out. Node and CA share evidence handling in `src/lib.rs`; the low-level API is `attestation::…`.
Both `attestation::tdx` and `attestation::snp` are available without platform Cargo
features. Their concrete types implement common `Attester` (`open`, `attest`) and
`Verifier` (`new`, `verify`, associated `Measurements`/`Claims`) traits. Callers
import the traits and select concrete module types; there is no Platform mapping
trait, generic wrapper or implicit TDX priority. The checked-in application names
`tdx::Attester` explicitly and the current GCP kernel/INIT recipe remains TDX-only.
An SNP implementation in the library does not create a supported SNP image.
The image builder snapshots the crate manifest and source tree alongside the
root runtime and exact root `manifest.toml`, excludes test fixtures, and still
packages only the Nodekit binary.

`src/lib.rs` exposes `MANIFEST` (`include_bytes!`), `PROVIDER` and `REVISION`
(`env!`). The runtime producer sets `NODEKIT_PROVIDER` from the selected recipe
(`gcp`, or the non-cloud `native` output label) and `NODEKIT_REVISION` from the
explicit build job. The normal image command retains the temporary test value
`00000000`; local `image prepare` accepts an explicit revision label. Neither
asserts that local sources are an approved repository commit. Both values and exact manifest bytes participate in runtime cache identity
and receipts; no runtime environment fallback exists. Entrypoints retain the
constant bytes and the producer checks the linked binary without executing it.
`POST /attestation` now returns the embedded `provider`, `revision` and exact
UTF-8 `manifest` text alongside Base64url-encoded `report`/`auxiliary` bytes, without
`format`. These are untrusted build candidates, not approval or permission to
execute arbitrary revisions. An approved Provider selects the verifier; native
headers determine supported versions. The nonce-only request and REPORTDATA are
unchanged. There is no guest metadata file or new CLI option.
Direct Cargo builds/tests of the root package must supply both compile-time values;
the normal image command supplies them itself.

## Build

Run actual builds and compiled checks on a temporary native x86_64 DGL builder,
not locally. From `nodekit/`:

```sh
cargo fmt --check
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo clippy --locked --workspace --all-targets -- -D warnings
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo test --locked --workspace
cargo run --locked -p image -- --profile gcp
```

[IMAGE_CACHE.md](IMAGE_CACHE.md) documents `image prepare`: operator-selected
local sources, exact candidate manifest bytes and explicit revision, with
receipt-checked, per-input atomic image caching. This does not enable automatic
CA execution, Git approval or certificate issuance.

HTTPS process tests need permission to bind 443 and an isolated/free network
namespace. Native validation runs each test executable in a temporary namespace
with privileged ports still enabled, granting only `CAP_NET_BIND_SERVICE` to its
non-root test process; it does not lower the host's port threshold. Both process
fixtures also require a private mount namespace and an ordinary-file `/attestation`
fixture with the selected provider, immutable generation `0`, and writable inblob.
SNP fixtures additionally need privlevel `0`. Only the fixture permits reading
inblob to compare the attempted binding against the TLS peer SPKI. These files
cannot commit generation or produce hardware evidence: valid requests must return
503, never a synthetic 200. Positive evidence issuance still needs real TEE testing.

Omit `--profile gcp` for native artifacts only. Builds use `nix develop` and a
writable local `/nix` store without a daemon, not Docker. The host Nix version is
recorded, not pinned; set `NODEKIT_NIX` to select its executable. HTTPS bootstrap
uses `NODEKIT_BOOTSTRAP_CA` or `/etc/ssl/certs/ca-certificates.crt`.

Normal builds and `image lock` are read-only with respect to `manifest.toml`.
Missing/stale locks fail. Only `image lock --unlock` structurally updates
`[build.lock]` for the explicit pins; it neither selects newer versions nor starts
an image build. Schema 3's `build.packages` is an ordered array of Nix attribute
names or `{ package = "libcap_ng", linkage = "static" }`. Generic pinned
`build.overlays` supply additional upstream definitions, including Rust 1.99.
There is no component/package role map or dependency-name precheck: missing link
inputs fail in the actual upstream configure/link. Only kernel, BusyBox, dhcpcd
and setpriv have component source pins. The image's static-PIE setpriv is built
from util-linux source, not copied from the builder's tools.
`environment.nix` is generated by `image/src/nix/renderer.rs`, not maintained in
the source tree. Nix metadata supplies package sources, dependencies and outputs;
no separate Rust SDK installer remains. Attribute paths allow quoted segments
but never arbitrary Nix expressions or shell commands. The generated Flake is
not a second configuration source. Static library variants keep the selected
GNU/glibc toolchain; unsupported requests fail instead of falling back.
Generated JSON object keys are explicitly sorted recursively before serialization
and hashing (array order is preserved). Transitive `serde_json/preserve_order`
feature activation cannot change those bytes; actual input changes still require
an explicit lock update.
Toolchain/NAR content, component keys, receipts and inventories are verified.
Source acquisition is separate from frozen/offline compilation, which runs in a
fresh user/mount/network namespace (Linux user namespace support is required).
Read-only tool mounts also keep source shebangs and `/bin/sh` on the pinned tools.
This is not Docker-equivalent filesystem isolation or a CA execution sandbox.

## Boot image

```
Kernel -> bzImage ----------------------+
Root   -> rootfs.ext4 -> initrd.gz ------+-> GPT/ESP -> GCP
```

The kernel producer builds once with Linux EFI stub and fixed boot options.
Assembly creates the 64 MiB ext4 initrd, and preserves the completed kernel's
bytes/configuration. It does not rebuild the kernel or embed the root. Schema-6
receipts bind both outputs. Host-only e2fsprogs creates and verifies the image.
There is no systemd-stub, ukify, new EFI loader or separate nodekit.efi artifact.

GCP packaging copies `bzImage` to `/EFI/BOOT/BOOTX64.EFI` and `initrd.gz` to
`/EFI/BOOT/initrd.gz` in a 128 MiB FAT ESP on a 1 GiB GPT disk. Both files remain
byte-identical to their producers. The Linux EFI stub reads the fixed initrd
path. The kernel loads RAM disk ram0, mounts ext4, and executes our `/init`.
See [ASSEMBLY.md](ASSEMBLY.md) and [KERNEL.md](KERNEL.md).

## Runtime

There is no user-space ramfs copy/bootstrap/switch_root step. The kernel still
uses its minimal initial rootfs internally; ext4 initrd is not cpio initramfs,
and this is not a zero-copy design or the only filesystem present during boot.

INIT verifies the ext4 RAM root, seals kmsg root:root 0600 and sets up bounded
runtime tmpfs/virtual filesystems, networking and FIFO/tee logging. BusyBox roles
remain INIT, DHCP and NTPD; INIT has 17 applets. DHCP plan A is a foreground root
dhcpcd plus transient resolver hooks, without privsep/seccomp. Static networking
remains the default when the manifest omits its profile.

Nodekit and NTPD retain private mount namespaces and read-only tmpfs roots,
service-local pivot_root/oldroot removal, numeric credentials, capability bounds,
locked securebits, NNP, post-transition audits and preparation-FD closure. The
common ext4 root remains rw for DHCP updates. Root authority can still modify it.
See [INIT.md](INIT.md), [ROOTS.md](ROOTS.md), [BUSYBOX.md](BUSYBOX.md) and
[NETWORK.md](NETWORK.md).

## Evidence boundaries

[VERIFICATION.md](VERIFICATION.md) records dated builds and boots separately.
Earlier embedded-cpio/ramfs results are not proof of this external-ext4 design.
Raw evidence is under ignored `target/image/validation/` directories.

Google firmware and platform provisioning are trusted TCB components. MRTD pins
the approved firmware; RTMR1/RTMR2 bind our kernel and external initrd. The selected
no-TCG2 profile uses the Linux EFI stub's existing CC/RTMR measurement path, with
independent expectations reconstructed from approved image artifacts. No kernel
patch is required for that path. CA request/issuance orchestration and deployment
qualification are separate from this verification policy. DHCP renewal, independent
clock-state checks and application readiness are not implied by successful boot.
