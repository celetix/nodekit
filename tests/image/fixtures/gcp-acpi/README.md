# Original GCP ACPI inputs — diagnostic fixtures, not an allowlist

Copied byte-for-byte from the retained diagnostic capture
`target/image/validation/gcp-live-inputs-20261117T131247Z/`.
The source archive SHA-256 is
`531f379ee5e1302fb27d788e9c4fb51790094d5b4ad39828ef5812539a3f3683`.

| File | Original fw_cfg key | Bytes | SHA-384 |
| --- | --- | ---: | --- |
| loader.bin | etc/table-loader | 2816 | ee0cc4f8fa34d548c7bad109ad5da7a7469c6a84967b919120b63bdfd9a50def29f37e0b7f0d40110304c70f1615998f |
| rsdp.bin | etc/vanadium/acpi/rsdp | 36 | 957129f88ef987bf483b2fd0b8b7fab43b5477e394a683f74fbf662217e8fa2279c2fed9b877ccea0c9b9be916b55cca |
| tables.bin | etc/vanadium/acpi/tables | 11096 | 70cb7693cd1bee8a9870f8ab7b049e06960196c7f3c1a486b771d8205446ede22d45b7bcc3bbc0e9ec44b5eb7df3b84d |

These are original measured buffers, **not** relocated Linux ACPI tables. Pointer
relocations, checksums and Google PCI Stage1/Stage2 patches have not been applied.
DSDT is at offset 64 (7661 bytes); SSDT at 8016 (2525 bytes). Their 36-byte ACPI
headers precede AML. The test parser resolves method signatures from both tables;
it does not use iasl's external-method guesses.

The firmware profile used to review vendor write envelopes is SHA-384
`624ac419f063f0d17a261e6ba512174cd174194ffd06e72531dce3514ec7e148aa876331b95dfa20cd4341004b280fb1`.
In its `QemuFwCfgAcpiPlatform` PE image, Stage1 is at RVA 0x6e7e and Stage2 at
0x72f3. The retained binary trace is described in `PROVIDERS.md`. This selects
reviewed handler semantics, not automatic firmware approval or trusted PCI values.

The capture used a disposable stock Ubuntu TDX VM and its existing firmware Shell.
Its three hashes match previously authenticated historical events. It did not
boot the current nodekit image or establish an independent Vanadium producer.
Passing these fixtures does not implement log transport/replay, prove a fresh
quote binding, authorize a certificate or establish general runtime integrity.
