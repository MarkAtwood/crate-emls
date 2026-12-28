# emls-crypto-rustcrypto

A RustCrypto backend for emls. `RustCryptoProvider` implements the seven
cipher suites of RFC 9420 §17.1, 0x0001 to 0x0007, with the RustCrypto
primitives and the `hpke` crate. It is `no_std` and draws all randomness
from the caller's `RandomSource`. `CryptoRngSource` makes one of a
`rand_core` cryptographic generator, such as `getrandom::SysRng`:
`CryptoRngSource(getrandom::SysRng)`.

Features, both on by default:

- `pq`: the eleven suites of draft-ietf-mls-pq-ciphersuites-09, 0x0010
  to 0x0017 and 0x0020 to 0x0022 (ML-KEM, X-Wing and the ML-KEM/ECDH
  hybrids through `hpke`, and ML-DSA through `ml-dsa`). These follow an
  Internet-Draft. Its code points are settled (identical in -08 and -09;
  IANA review "IANA OK - Actions Needed", 2026-12-23), but the key
  derivation is deferred to draft-ietf-hpke-pq, which is at -05 with no
  shepherd and no ballot, so a PQ group's wire bytes can still change.
  Checked 2026-12-25.
- `curve448`: the X448 and Ed448 suites, 0x0004 and 0x0006. They use
  RustCrypto prerelease crates, `x448` and `ed448-goldilocks`, pinned
  exactly; turn the feature off to keep those prereleases out of your
  dependency tree.

Part of [emls](https://github.com/MarkAtwood/crate-emls), a sans-IO
implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust. The crate
documentation is on [docs.rs](https://docs.rs/emls-crypto-rustcrypto).

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

Licensed under the Apache License, Version 2.0; see `LICENSE` and
`NOTICE`.
