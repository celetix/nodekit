# Nodekit

This public repository owns **CA and Node**, their verification and certificate
primitives, the image pipeline and execution interfaces. The Node image selects
either vLLM with CUDA or a synthetic Mock engine without an accelerator. A hosting platform's public inference API, SDK
adapters, scheduling implementation and customer policies are outside this repo's
documentation scope. See [Build](#build) for host requirements and commands.

`nodekit` starts without a subcommand. Both binaries share TLS 1.3/H2 and native
nonce/key-bound attestation. CA-owned independent Node verification
and certificate issuance/renewal are implemented. CA session initialization, private state delivery, engine lifecycle and text
execution are implemented. Task cancellation and KV offload are not. A build or
native fixture is not evidence of hardware readiness or deployment approval.

## Design and implementation boundary

Upgrade the image builder, measurement worker and attestation clients together. Builds require the reviewed lock matching the Nix producer graph. Regenerate it
only when its inputs change; qualify each release separately. Do not use
these examples as evidence that a particular binary supports them, or deploy
mixed versions. Historical results apply only to their recorded source.

| Area | Contract |
| --- | --- |
| Native evidence | Versioned format and unpadded Base64url manifest |
| CA `/node`, Node `/cert` | Independent Node verification, certificate installation, issued reconnect and renewal |
| CA `/attestation` | Server-authenticated TLS, fresh evidence, session metadata and exporter state |
| Node `GET/PUT /state` | Private desired state, observations and generation control |
| CA `/assign`, Node `/bind`, `/task` | Issuer-scoped binding and ordinary or protected text generation over the same engine socket (JSON/SSE) |
| KV reuse, encrypted offload and P/D | Design direction; detailed contracts and execution remain open |
| Service authorization and production qualification | Not established by certificates or documentation |

CA consumers authenticate the actual TLS key and check live evidence against
independently approved CA-role expectations. The current local workflow reconstructs
those expectations from source. Routing SNI is advisory, not a pin; reconnect and same-key certificate
renewal cannot slide attestation trust. No outer HTTPS/CONNECT, relayed certificate
JSON, static approval bypass or new client certificate issuance is required.
Local source reconstruction is not completed Git source approval.

The inference contract separates retained session keys, reusable Node
bindings, individual tasks and KV lifetime. Assign/bind can be reused or refreshed;
they do not recreate session keys for every task. A verifying peer may be client-
operated or a trusted service. CA sends only the permitted session data key to a
verified Node, not the session root. Existing mTLS possession is not authority to
use these control routes.

Use matching Base64url writers and readers. There is no array or raw-manifest fallback.
CA and Node resource paths are singular.
`GET/PUT /node` still manages the entire `nodes` array. `GET /node/:id` reads verification status without changing that list's ETag; only a confirmed issued connection supplies certificates. Both resources are management operations without a source-IP guard, not public discovery. Isolate port 444 from external clients. Old `/nodes` is not an alias.
The CA and Node share a manifest but have distinct target identities. The CA
uses tmpfs-backed `/run/ca` for reconstruction and `/run/root-ca` as its service
view. See [CA startup](image/init/ca.sh) for the mount and process boundaries.

## Image providers

`--provider gcp` selects TDX packaging in `image/nix/providers/gcp.nix`. Rust checks the
artifact and derives independent expectations. `--format intel-tdx-v4` or
`--format intel-tdx-v5` selects an evidence contract, not the hardware's Quote
version. Build support does not expand verifier policy. Reject GCP SNP recipes.
**GCP includes Google firmware and platform/ACPI provisioning in the TCB.**
`Gcp::expected` derives firmware/MRTD and rebuilt image RTMR1/RTMR2, requiring
RTMR3 zero for the reviewed profile. The caller authenticates and compares the
live Quote; `Gcp::bind_image` is diagnostic only. RTMR0 is governed by trust in Google's platform provisioning, not
independent replay or AML inspection. The all-register `measurements()` interface
is not used by this policy; native `Verifier::verify` still compares every supplied
expectation and no values are fabricated. See the [GCP implementation](image/src/providers/gcp/mod.rs).

## Shared client primitives

`src/verification.rs` contains strict evidence-envelope parsing, fixed-origin Intel
collateral acquisition and common authenticated GCP measurement/TCB checks, reused
by CA and external consumers of the `nodekit` crate. It owns no high-level CA
trust flow, assignments, preparation, cache or signing. `Certificate::verify_*`
continues to own certificate cryptography and profile checks.

## Binaries

The root Cargo package provides two service binaries.
`crates/attestation` is its HTTP-independent workspace path dependency:

- `src/main.rs` → `nodekit`, the default executable and the existing appliance payload.
- `src/bin/ca.rs` → `ca`, the CA-target payload (qualification remains open).

### Config Drive

The build selects static networking or DHCP. For a static address, attach a
read-only ext4 Config Drive with GPT partition label `NODEKIT_CONFIG` and put
these literal settings in `config.env` at its root:

```dotenv
HOST=10.0.0.15/24
GATEWAY=10.0.0.1
DNS=1.1.1.1
```

`HOST` is the local IPv4 address with its prefix length. Replace the old `CIDR`
key when upgrading. DHCP rejects all three network keys and needs no Config Drive
unless overriding a setting. A Node can use either or both of these optional
settings with either network profile:

```dotenv
DISK_LABEL=INFERENCE_SSD
MODEL_HOST=models.example.com
```

`DISK_LABEL` defaults to `NODEKIT_DISK`. `MODEL_HOST` defaults to `huggingface.co`;
use a bare DNS name or IPv4 address, not a URL. The Node fetches missing LFS
objects from `https://<host>/<owner>/<repo>/resolve/<commit>/<path>` using HTTPS
port 443, with at most one 302/307 redirect. The configured host can direct a
transfer to another reachable HTTPS destination. Hugging Face remains the only
source of metadata, expected hashes and raw Git files. No mirror credentials,
custom trust roots or automatic fallback. Change the drive and reboot to switch
hosts; neither the model reference nor the image needs to change. These keys are
file data, not process environment variables.

### Service startup

In server mode, each `main` generates one owned `KeyPair` and opens its native Attester before
runtime construction, then moves both into the application run function.
`https::run(key, handler_factory)` prepares TLS from that key before transferring
it to the factory. No second key is generated. Sharing lives inside the
application: callers do not manage individual key/Attester Arcs. The Node binary
creates its idle engine manager and connects its serving and state handlers to
`nodekit::serve_node`; CA owns its `Ca`, node map and routing directly in `src/bin/ca.rs`.
Responses use `Full<Bytes>`; `https::empty(status)` covers empty responses.
`nodekit::handle`/`handle_ca` in `src/lib.rs` share `/attestation` routing and borrow
the application's key and Attester. CA additionally receives and reconciles
whole assigned-node lists through `GET/PUT /node` with ETags.
Assignments own cancellable outbound TLS/H2 workers. They prepare/cache approved
local source through trusted image workers, which return artifact identities and
expected measurements only. CA obtains official Intel collateral and authenticates
the fresh same-connection Quote, compares measurements and applies TCB/TD policy.
Paths derive from the workspace and `target/image/`; there is no external CA image
configuration, policy file, separate verification command or issuance switch.
Git approval and service
authorization remain separate; caller identity authentication is deferred for CA
and Node together, not added as a Coordinator-only session prerequisite. Successful
verification proceeds to direct signing/installation, per-issuer SNI reconnect
and renewal.
`https.rs` owns transport and the issued-connect `HEAD /cert` confirmation,
not assignment/installation routing. It inserts the actual TCP peer context, applies
`Cache-Control: no-store`, and preserves endpoint headers, status and body.
It does not emit the HTTP/2-forbidden `Connection` header. No router framework,
application trait or key wrapper is introduced.

The common server transport connects tokio-rustls to Hyper's HTTP/2-only builder
with bounded headers, streams and connection deadlines. TLS is explicitly 1.3-only, KX is `X25519MLKEM768`-only and ALPN must negotiate `h2`;
TLS 1.2, HTTP/1.1 and missing ALPN are not served. CA attestation requests no client certificate. CA management requires possession mTLS but does not authenticate an operator role. The node requires possession-only mTLS: a bounded, current,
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
created. TLS certificate preparation stays in memory. Neither service prepares the Config Drive. Arguments, including non-UTF8 values, are ignored; there are no help/version options or `--listen` override. Both services
open their existing service-local `/attestation` slot before listening;
missing/inaccessible slots or the wrong build-selected provider fail with the
executable's stderr prefix and exit 1.
A process restart creates a fresh key; durable CA identity,
recovery and registration are not implemented. Memory-only does not prevent
swap, process dumps or VM snapshots by itself.

Node binds `0.0.0.0:443`. CA binds `0.0.0.0:443` for attestation only and
`0.0.0.0:444` for `/node`, `/node/:id` and `/assign` only. Both CA sockets must
bind before serving; they share the same certificate and session registry.
Forward consumer traffic only to 443. CA and Nodekit require separate VMs/network namespaces;
they cannot share this port in one namespace. No address/port override, plaintext
fallback or occupied-port fallback exists. Startup is silent on stdout; errors
retain the executable's stderr prefix. There is no application authorization yet:
restrict access with deployment firewalls. INIT keeps its fixed no-argument
Nodekit launch. Every Node includes the engine and starts idle without a model. Its manager (UID/GID 10001) retains `CAP_NET_BIND_SERVICE` and the reviewed namespace and identity-transition capabilities. NTPD retains only `CAP_SYS_TIME`.
No privileged-port sysctl or file capabilities are changed. The CA target now
packages its own fixed INIT role with UID/GID 10001, only `CAP_NET_BIND_SERVICE`
and restricted TSM projection. Both binaries use the server logic in `src/lib.rs` for
`POST /attestation`: it validates bounded JSON, applies body/issuance deadlines,
and maps results to HTTP. It calls `src/attestation.rs` with the nonce and
process key to obtain bound native evidence.
This shared protocol does not prove CA authority. Other methods on that
path return 405 (`Allow: POST`); unknown paths return 404. CA additionally exposes
`/node`, and Node exposes `/cert`, as described above. HTTP/2 connections support
multiple requests and concurrent streams; there is no forced per-response close.
Server limits are 64 connections per process (32 per CA listener), 16 concurrent streams per connection, 16 KiB
headers, five seconds for TLS and five seconds to the first complete request,
then a 45-second incoming-traffic idle deadline and a one-hour absolute lifetime.
Partial H2 prefaces/SETTINGS/headers cannot keep the initial deadline alive.
The former ten-second total lifetime is removed so CA–node connections can persist;
client H2 ping/ACKs detect broken idle connections. TLS tickets, resumption and
early data remain disabled. Attestation body reception and Quote issuance each
have their own five-second deadline; cancelling issuance cannot stop kernel I/O.
Receiving a candidate report is not authorization to issue a certificate.

Select the executable with `--bin nodekit` or `--bin ca`. The image builder
requires the role explicitly: `image build node` or `image build ca`. The CA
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
root runtime and exact root `manifest.toml`, excludes test fixtures, and packages
the binaries appropriate to the requested role.

`src/lib.rs` exposes the exact `MANIFEST` (`include_bytes!`). The `nodekit` and
`ca` entry points capture their own `Build` labels with `env!` and pass them to
the shared attestation handler. The runtime producer sets `NODEKIT_PROVIDER` from the selected recipe
(`gcp`, or the non-cloud `native` output label) and `NODEKIT_REVISION` from the
explicit build inputs. `image build` defaults to the development label `00000000`.
For a release, supply an independently approved full commit in `NODEKIT_REVISION`
to `image build`; it checks the local HEAD and exact captured build inputs against
that commit without fetching.
`image measure` requires an explicit revision label, not a Git lookup or approval.
Both values and exact manifest bytes participate in runtime cache identity and
receipts; the running Node and CA do not consult environment fallbacks. Entrypoints retain the
constant bytes and the producer checks the linked binary without executing it.
`POST /attestation` requires a versioned `format` alongside `provider`, `revision`
and the Base64url-encoded `manifest`, `report` and `auxiliary`. Only CA adds
`session`. Approve build inputs locally, preserve exact decoded bytes and check
the format against authenticated native evidence; metadata is not authority to
execute arbitrary revisions. The nonce-only request and REPORTDATA are
unchanged. There is no guest metadata file or new CLI option.
Direct Cargo builds and tests that compile either service binary must supply both compile-time values;
the normal image command supplies them itself. Library-only builds and consumers do not require them. A direct `--bin nodekit` build also requires `--features fs-verity` for both current packages using the vLLM driver. Build `--bin ca` without that feature. The shared manifest always specifies `[components.engine]`, including when CA reconstructs a Node.

## Build

Use an isolated native x86_64 Linux build host. From the repository root:

```sh
cargo fmt --check
env -u NODEKIT_PROVIDER -u NODEKIT_REVISION cargo test --locked -p nodekit --lib
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo clippy --locked -p nodekit --lib --bin ca -- -D warnings
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo test --locked -p nodekit --lib --bin ca
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo clippy --locked --workspace --features nodekit/fs-verity --all-targets -- -D warnings
NODEKIT_PROVIDER=gcp NODEKIT_REVISION=00000000 cargo test --locked --workspace --features nodekit/fs-verity
cargo run --locked -p image -- build node --provider gcp --format intel-tdx-v4
cargo run --locked -p image -- build ca --provider gcp --format intel-tdx-v4
```

Use `image measure node` for CA-owned reconstruction of a Node and `image measure ca`
for independent CA appraisal. Each takes a private job's manifest path, followed by
`--provider gcp --format intel-tdx-v4 --revision <commit>`. Use the approved
workspace as the working directory and `target/image/jobs/<job>/manifest.toml`
as the job input, with directory mode `0700` and file mode `0600`.
Both commands use Nix to realize the same checked boot files as a GCP build,
without creating a disk or archive. Only `image build … --provider gcp` builds
the disk, compares its measured EFI events with the diskless expectations,
and verifies the separate import archive before printing its location.
Neither measurement command authenticates evidence, approves Git sources or signs certificates.

HTTPS process tests need permission to bind 443 (also 444 for CA) and an isolated/free network
namespace. Native validation runs each test executable in a temporary namespace
with privileged ports still enabled, granting only `CAP_NET_BIND_SERVICE` to its
non-root test process; it does not lower the host's port threshold. Both process
fixtures also require a private mount namespace and an ordinary-file `/attestation`
fixture with the selected provider, immutable generation `0`, and writable inblob.
SNP fixtures additionally need privlevel `0`. Only the fixture permits reading
inblob to compare the attempted binding against the TLS peer SPKI. These files
cannot commit generation or produce hardware evidence: valid requests must return
503, never a synthetic 200. Positive evidence issuance still needs real TEE testing.

For native artifacts use `image build node` or `image build ca` without a format.
Both roles use `nix build` with a writable local `/nix` store and no daemon. The
host Nix version is recorded, not pinned; `NODEKIT_NIX` selects its executable.
HTTPS bootstrap uses `NODEKIT_BOOTSTRAP_CA` or `/etc/ssl/certs/ca-certificates.crt`.
Run the trusted image executable directly. The Nix derivation sandbox
does not isolate the image launcher itself.

**Only `image lock` changes the manifest.** It refreshes the environment digests,
not dependency versions. Never call it from build or attestation automation.
The engine selection in [manifest.toml](manifest.toml) is an explicit pair:
`vllm` / `cuda` for the GPU stack or `mock` / `none` for synthetic tests only.
The platform selects any kernel modules and matching driver libraries. Both packages
use the existing vLLM protocol driver, not a runtime selector. Keep test manifests,
locks and image approvals separate from production.
The Node can start idle without an external model disk. A running Placement needs a dedicated writable verity-capable data partition for preparation. CA does not realize the engine.

## Boot image

```
Kernel -> bzImage ----------------------+
Root   -> rootfs.ext4 -> initrd.gz ------+-> GPT/ESP -> GCP
```

The kernel producer builds once with Linux EFI stub and fixed boot options.
Assembly sizes the ext4 RAM root for its payload and preserves the completed kernel's
bytes/configuration. It does not rebuild the kernel. Artifact receipts bind both outputs. Host-only e2fsprogs creates and verifies the image.
There is no systemd-stub, ukify, new EFI loader or separate nodekit.efi artifact.

GCP packaging puts `bzImage` and two ordered initrd slots (`initrd.gz`, `initrd.1`) in `/EFI/BOOT/` on a single FAT32 ESP. Small initrds keep the second file empty; oversized streams are split without recompression. The upstream EFI stub concatenates the slots and requests one initrd measurement. Size the guest for EFI allocation and RAM-root expansion; splitting is not memory compression. The kernel loads RAM disk ram0, mounts ext4, and executes our `/init`.
See [assembly](image/src/assembly.rs) and the [kernel configuration](image/config/kernel/).

## Runtime

There is no user-space ramfs copy/bootstrap/switch_root step. The kernel still
uses its minimal initial rootfs internally; ext4 initrd is not cpio initramfs,
and this is not a zero-copy design or the only filesystem present during boot.

INIT verifies the ext4 RAM root, seals kmsg root:root 0600 and sets up bounded
runtime tmpfs/virtual filesystems, networking and FIFO/tee logging. BusyBox roles
remain INIT, DHCP and NTPD; INIT's applet inventory depends on the target. DHCP plan A is a foreground root
dhcpcd plus transient resolver hooks, without privsep/seccomp. Static networking
remains the default when the manifest omits its profile.

Nodekit and NTPD retain private mount namespaces and read-only tmpfs roots,
service-local pivot_root/oldroot removal, numeric credentials, capability bounds,
locked securebits, NNP, post-transition audits and preparation-FD closure. The
common ext4 root remains rw for DHCP updates. Root authority can still modify it.
See [the shared initialization script](image/init/init.sh) for the preparation sequence.

## Evidence boundaries

Builds, successful guest boots and hardware appraisal are separate checks.
Earlier embedded-cpio/ramfs results do not qualify this external-ext4 design.

Google firmware and platform provisioning are trusted TCB components. MRTD pins
the approved firmware; RTMR1/RTMR2 bind our kernel and external initrd. The selected
no-TCG2 profile uses the Linux EFI stub's existing CC/RTMR measurement path, with
independent expectations reconstructed from approved image artifacts. No kernel
patch is required for that path. CA request/issuance orchestration and deployment
qualification are separate from this verification policy. DHCP renewal, independent
clock-state checks and application readiness are not implied by successful boot.
