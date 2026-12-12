# emls-codec-derive

`#[derive(Encode, Decode)]` for [emls-codec](https://docs.rs/emls-codec):
a struct encodes as its fields in declaration order, as in the TLS
presentation language of RFC 9420 §2.1. Use it through emls-codec, which
re-exports both derives.

Part of [emls](https://github.com/MarkAtwood/crate-emls), a sans-IO
implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust.

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

Licensed under the Apache License, Version 2.0; see `LICENSE` and
`NOTICE`.
