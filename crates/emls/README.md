# emls

The protocol core of [emls](https://github.com/MarkAtwood/crate-emls), a
sans-IO implementation of the Messaging Layer Security protocol
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in Rust.

**Status: early (0.x) and unaudited.** The API may change between minor
versions.

```toml
[dependencies]
emls = "0.2"
emls-crypto-rustcrypto = "0.2" # a crypto backend: every RFC 9420 suite
getrandom = { version = "0.4", features = ["sys_rng"] } # or bring your own randomness
```

This crate holds the MLS messages, the ratchet tree, the key schedule and
secret tree, the RFC 9420 §12 validation engine, and two roles built on
that one engine:

- **`group::Group`**, a member: holds private keys, creates, joins,
  sends, receives, commits and exports secrets.
- **`hub::HubGroup`**, a delivery service or hub that is not a member:
  validates PublicMessage handshakes, tracks the tree, context and
  proposals, and can send external proposals.

It is `#![no_std]` with `alloc`. It performs no I/O, reads no clock, has
no global randomness, takes no locks and does no logging. The caller
passes in:

- an `Env`: the `CryptoProvider` (for example
  [`emls-crypto-rustcrypto`](https://docs.rs/emls-crypto-rustcrypto)),
  the `Registry` of add-ons, and the time;
- a `RandomSource`;
- signatures, as answers to the `SignRequest`s that signing operations
  return (`step::drive` answers them with an in-process `Signer`).

Every operation that changes a group returns `Changes`: the parts of the
state to write and to erase. Erasing is required for forward secrecy.
`Group::from_parts` rebuilds a group from what was written. The
`prepare_*` forms return a `Transaction` to persist and then apply.
[`emls-driver`](https://docs.rs/emls-driver) does this bookkeeping over
an async store.

## Example

[`examples/quickstart.rs`](https://github.com/MarkAtwood/crate-emls/blob/main/crates/emls/examples/quickstart.rs)
creates a group, adds a member who joins from the Welcome, and sends that
member a message:

```sh
cargo run -p emls --example quickstart
```

[`examples/openmls_migration.rs`](https://github.com/MarkAtwood/crate-emls/blob/main/crates/emls/examples/openmls_migration.rs)
covers KeyPackages, external joins, two-phase processing, exporting and
reloading, and is the emls side of the
[guide for OpenMLS users](https://github.com/MarkAtwood/crate-emls/blob/main/docs/migrating-from-openmls.md).

## Add-ons

The drafts beyond RFC 9420 are separate crates that register handlers:
`emls-extensions` (draft-ietf-mls-extensions-11), `emls-semiprivate`,
`emls-targeted`, `emls-ratchet-tree-options`, the credential crates
`emls-x509` and `emls-didwebvh`, and the experimental `emls-zero-trust`. See the
[workspace README](https://github.com/MarkAtwood/crate-emls#readme) for the
feature matrix, interoperability and benchmark results.

## Minimum supported Rust version

Rust 1.95.

## License

Licensed under the Apache License, Version 2.0. Report security issues
privately, as
[`SECURITY.md`](https://github.com/MarkAtwood/crate-emls/blob/main/SECURITY.md)
describes.
