# Offline attestation test fixtures

Public signed vendor fixtures, not nodekit production approval values. No private
keys are included. Tests must not fetch certificates or perform hardware quote
generation. `SHA256SUMS` records the exact checked-in bytes.

## Intel TDX

From the crates.io `dcap-qvl` **0.7.1** source archive:

- `sample/tdx_quote` -> `tdx-buffer.bin` (5006 bytes).
- `tdx-quote.bin` is the first **4936** bytes of that allocation: the V4 header
  and fixed body, followed by the u32le-declared signature payload. The remaining
  70 bytes are all zero transport padding, not claimed to be signed.
- `sample/tdx_quote_collateral.json` -> `tdx-collateral.json`.
- `sample/tdx_quote_outdated` and its collateral -> `tdx-v5-quote.bin`
  (5006 bytes, already exact) and `tdx-v5-collateral.json`. This upstream
  V5/TD15 fixture is evaluated at 2026-02-19T00:00:00Z. Its reported TCB has no
  matching collateral level: verification must fail, not return authenticated
  claims. It is a negative fixture, not positive V5 verification evidence.
- `src/TrustedRootCA.der` -> `intel-root.der`.
- Upstream MIT license -> `DCAP-LICENSE`.

The collateral belongs to June/July 2025. Positive verification evaluates it at
2025-06-20T00:00:00Z in a private test helper, never by weakening the public API's
clock checks. Mutation tests cover authenticated quote fields, signature,
binding, trust root, collateral signatures and expiry. Not every transport or
redundant certificate-chain byte is necessarily covered by the quote signature.

## AMD SEV-SNP

Milan, Genoa and Turin report, ASK and VCEK fixtures are from
`microsoft/TEE-Attestation-Verification` tag `tav-1.0.8`, revision
`2bf79838084806523a8a1fbea88b05877e80e239`, under
`attestation/tests/test_data/`. Root PEMs come from
`attestation/src/pinned_arks/` and are decoded to DER without changing their
certificate contents. Upstream MIT license -> `TAV-LICENSE`.

ARK CRLs were downloaded as fixture inputs on 2026-11-12 from the official KDS:

- https://kdsintf.amd.com/vcek/v1/Milan/crl
- https://kdsintf.amd.com/vcek/v1/Genoa/crl
- https://kdsintf.amd.com/vcek/v1/Turin/crl

Each `snp-*-collateral.json` contains the corresponding ASK/VCEK PEM and the CRL
DER as a byte array. Tests verify signatures rather than trusting the download
transport. A fixed test-only CRL clock is 2026-11-12T18:00:00Z. The Microsoft
engine independently checks certificate validity using the real local clock;
these certificates have long validity windows, but this is not a current CRL
freshness claim and not evidence of a nodekit SNP guest boot.

The implementation uses the newer, explicitly pinned Microsoft revision
`c2562cb6a2995c18d088b92ab39801e6b444bbf0`, which strengthens root, signer,
mandatory HWID and TCB extension checks. The fixture source revision above is
retained separately for reproducible provenance.
