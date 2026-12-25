# emls-codec

Encoding and decoding of the TLS presentation language as profiled by
MLS (RFC 9420 §2.1), including the variable-length integer of §2.1.2.

Part of [emls](https://github.com/MarkAtwood/crate-emls), a sans-IO
implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust. The crate
documentation is on [docs.rs](https://docs.rs/emls-codec).

The optional `tls-codec` feature adds a bounded `std::io::Read` boundary
for MIMI-style tls_codec 0.5 structures that embed an MLS value with
fields following it. It uses the strict decoder above and never
`DeserializeBytes`; see the crate documentation.

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

Licensed under the Apache License, Version 2.0; see `LICENSE` and
`NOTICE`.
