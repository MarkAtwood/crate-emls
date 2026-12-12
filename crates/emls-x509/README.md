# emls-x509

The `x509` credential of RFC 9420 §5.3 as an emls add-on.

Features, off by default:

- `x509-cert-03`: `X509Credential::certificates`, `end_entity` and
  `subject_alt_names`, which return `x509-cert` 0.3 types, and the
  re-export of that crate. Turning it on ties your code to `x509-cert`
  0.3; a later `x509-cert` release will come as a new feature, not a
  breaking change. Without it, `der` and `end_entity_der` give the
  certificates as DER, `uris` the end entity's URIs as strings, and
  `identifiers` its names as DER-encoded `GeneralName`s.

Part of [emls](https://github.com/MarkAtwood/crate-emls), a sans-IO
implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust. The crate
documentation is on [docs.rs](https://docs.rs/emls-x509).

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

Licensed under the Apache License, Version 2.0; see `LICENSE` and
`NOTICE`.
