# Historical GCP quote / CCEL binding fixtures

These fixtures are **not fresh evidence, a boot allowlist or a release approval**.
They come from `target/image/validation/tdx-tls-poc-20261107T172818Z/`:

- Archive `final-evidence.tar.gz`, SHA-256
  `f368cb672e15d89c702e7cb4522163d04548ec866c2b30784440cb05f9e140c7`.
- `ccel.bin`: exact `tls-results/connection-0/ccel-data.bin` (262144-byte allocation).
- `quote.bin`: exact historical `tls-results/connection-0/quote.bin`, SHA-256
  `e881d9be61bd950447a260b6a89e4f6dfe61b5511a331dde73a3c17e62f33751`.
  That issuer returned an 8000-byte padded TSM allocation. The test helper checks
  zero padding and trims only after the declared native quote extent. Current
  production issuance already normalizes at that boundary; verification remains
  strict and does not accept padded/trailing quote data.
- `intel-root.der`: existing independent Intel trust-root fixture from the
  attestation crate, not a root learned from the supplied quote.
- `collateral.json`: the four archived Intel responses converted to QVL's
  `QuoteCollateralV3` JSON. CRLs/signatures are hexadecimal, issuer chains are
  URL-decoded, and the exact signed tcbInfo/enclaveIdentity JSON slices are
  preserved, not reserialized. No fresh collateral fetching is performed.

The native tests reauthenticate the actual quote through the retained QVL engine
at Unix time 1794073654 (2026-11-07 17:47:34 UTC). Their fixed expected REPORTDATA
comes from the archived challenge, not from the quote under test. That PoC used
an older TLS binding construction: this is not a new current-protocol TLS-SPKI
handshake test. The production REPORTDATA domain and fresh nonce/process-SPKI
construction are unchanged. Wrong challenges and forged quotes fail verification.

All four replayed registers must match the authenticated quote. Original ACPI
fixtures live in the sibling `gcp-acpi/` directory and are checked in their fixed
RTMR0 roles; event labels alone are not authenticated provenance. The opt-in disk
regression independently reconstructs MRTD and RTMR1/2 before producing a binding.
`auxiliary-v1.bin` is the independently generated Python wire golden vector,
not a production snapshot or fallback. It is 39110 bytes, SHA-256
`45239208011fbef1bdf99f914c96ffeebe0608a8462e4fd7be1e3f1d2bcbf676`.
Its four payload lengths are 25134 / 2816 / 36 / 11096 bytes: only validated CCEL
allocation padding was removed from the original 262144-byte capture. The Rust
encoder must match every golden byte; decode/replay/original inspection and the
opt-in independent-image binding must still succeed through QVL authentication.
Native TDX verification of the enveloped Evidence must reject nonempty auxiliary.

Current-image hardware boot, automatic original-buffer collection/provisioning,
TCB/identity approval and CA certificate issuance remain separate work. The wire
bridge itself is implemented, but no captured fixture is served by the binaries.
