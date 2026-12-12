# emls-targeted

Targeted messages (draft-ietf-mls-targeted-messages-02) as an emls
add-on: application data sent to one member of a group, encrypted to
its leaf with HPKE in PSK mode under a PSK exported from the epoch,
and signed by the sender's leaf.

Part of [emls](https://github.com/MarkAtwood/crate-emls), a sans-IO
implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust. The crate
documentation is on [docs.rs](https://docs.rs/emls-targeted).

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

Licensed under the Apache License, Version 2.0; see `LICENSE` and
`NOTICE`.
