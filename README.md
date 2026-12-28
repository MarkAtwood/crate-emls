# emls

[![crates.io](https://img.shields.io/crates/v/emls.svg)](https://crates.io/crates/emls)
[![docs.rs](https://img.shields.io/docsrs/emls)](https://docs.rs/emls)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV: 1.95](https://img.shields.io/badge/MSRV-1.95-informational.svg)](Cargo.toml)
[![Repository](https://img.shields.io/badge/github-MarkAtwood%2Fcrate--emls-lightgrey.svg)](https://github.com/MarkAtwood/crate-emls)

emls is a Rust implementation of Messaging Layer Security, [RFC
9420](https://www.rfc-editor.org/rfc/rfc9420), the IETF protocol for
end-to-end encrypted group messaging.

The core does no I/O. You hand it the group state, a message or a command,
the current time and a source of randomness, and it hands back the new
state and a list of exactly which stored records to write or delete. It
never opens a socket or a file, never reads the clock, never spawns a
thread and never holds a lock. It builds as `no_std` with `alloc`, so the
same code runs in a phone app, on a server carrying thousands of groups, in
a browser through WebAssembly, and on a microcontroller.

It is young. Releases are 0.x, so the API can change between minor
versions, and nobody outside the project has reviewed it for security.
Don't use it to protect real people's messages yet.

## Using it

```toml
[dependencies]
emls = "0.4"
emls-crypto-rustcrypto = "0.4" # a crypto backend: every RFC 9420 suite
getrandom = { version = "0.4", features = ["sys_rng"] } # or bring your own randomness
```

The API documentation is on [docs.rs](https://docs.rs/emls). Drafts
beyond RFC 9420 are separate crates, listed [below](#crates). Coming
from OpenMLS? [`docs/migrating-from-openmls.md`](docs/migrating-from-openmls.md)
maps its calls to emls's and lists where the two behave differently.

## Why another one

There are good MLS libraries already: OpenMLS and mls-rs in Rust, MLSpp in
C++, ts-mls, Bouncy Castle's, and more. emls makes a few choices none of
them make all together:

- Your code owns every side effect. Crypto comes in through a trait you
  pass in. Storage is whatever you do with the change list. Signing is a
  step rather than a callback: when an operation needs a signature it
  stops and gives you the bytes, and you come back with the signature
  whenever you have it. The key can sit in an HSM, a phone's secure
  enclave, or a remote service behind an async call.
- Writes are small. A group is stored as many small records with stable
  keys: the group context, each tree node, each sender's ratchet. Each
  operation reports only the records it changed. Decrypting a message
  writes one 39-byte record whatever the size of the group.
- Nothing is stored until it has been checked. Every operation that sends
  or receives can be split in two: `prepare_*` runs all the checks and
  gives you a transaction; you persist its changes, then apply it, and the
  apply can't fail. Drop the transaction and the group is as it was.
- A server that relays a group without being in it (a delivery service,
  or a MIMI hub) gets the same validation code as a member, through
  `HubGroup`.
- Drafts beyond RFC 9420 live in their own crates and plug into open
  registries. Unknown extensions and code points pass through byte for
  byte instead of being rejected or dropped. A proposal, credential or
  wire format type needs its parser registered, since its body has no
  length prefix: until then a message, tree or Welcome holding one is
  refused as `Unsupported`, naming the type, so a hub registers every
  type its groups use.
- Your own signatures are checked before they take effect. If your signer
  returns a signature from the wrong key, you get `Error::Signer` and an
  unchanged group, not a commit that every other member refuses.

The longer argument is in [`docs/design/core-api.md`](docs/design/core-api.md)
and [`docs/openmls-critique.md`](docs/openmls-critique.md).

## Crates

| Crate | What it is |
|---|---|
| [`emls`](crates/emls) | The protocol: messages, ratchet tree, key schedule, validation, and the member (`Group`) and hub (`HubGroup`) roles |
| [`emls-codec`](crates/emls-codec) | The TLS presentation language codec from RFC 9420 §2.1 |
| [`emls-codec-derive`](crates/emls-codec-derive) | `#[derive(Encode, Decode)]` for structs, re-exported by `emls-codec` |
| [`emls-crypto`](crates/emls-crypto) | The traits you implement or pick a backend for: `CryptoProvider`, `SuiteOps`, `RandomSource` |
| [`emls-crypto-rustcrypto`](crates/emls-crypto-rustcrypto) | A backend on RustCrypto and `hpke`: all seven RFC 9420 cipher suites (the X448 and Ed448 ones behind the default `curve448` feature), plus the post-quantum suites behind the default `pq` feature |
| [`emls-driver`](crates/emls-driver) | Optional. Keeps groups in your async `Store`, with one atomic write per operation and an async signer |
| [`emls-extensions`](crates/emls-extensions) | draft-ietf-mls-extensions: components, app data, AppEphemeral, SelfRemove, safe AAD, the safe exporter, last-resort KeyPackages |
| [`emls-semiprivate`](crates/emls-semiprivate) | SemiPrivateMessage, so a hub can read handshake messages it isn't a member for |
| [`emls-targeted`](crates/emls-targeted) | Targeted messages: application data for one member of the group |
| [`emls-ratchet-tree-options`](crates/emls-ratchet-tree-options) | Ways to deliver the ratchet tree, and `PartialGroupInfo` |
| [`emls-x509`](crates/emls-x509) | X.509 credentials; you supply the chain verifier |
| [`emls-didwebvh`](crates/emls-didwebvh) | did:webvh credentials; you supply the log verifier |
| [`emls-tree-health`](crates/emls-tree-health) | Measures of a ratchet tree's shape: resolution sizes, commit costs, whose update would help most |
| [`emls-zero-trust`](crates/emls-zero-trust) | Experimental. Serverless zero-trust services: commit-reveal randomness, secure sum, ballots, vetoes, and shuffle and deal |

[`emls-didwebvh-verify`](crates/emls-didwebvh-verify) is published too: a
standalone did:webvh log verifier, used by `emls-didwebvh`'s tests and
usable on its own. `emls-test-vectors` supports testing and is not
published. Kotlin bindings, built with UniFFI, are in
[`bindings/uniffi`](bindings/uniffi).

## A first look

[`crates/emls/examples/quickstart.rs`](crates/emls/examples/quickstart.rs)
makes a group, adds a second member who joins from the Welcome, and sends
them a message, saving every change to an in-memory store:

```sh
cargo run -p emls --example quickstart
```

Trimmed down, it looks like this:

```rust
// Alice creates a group. `drive` answers signature requests with a local key.
let step = Group::create(&env, rng, CreateParams::new(group_id, suite, credential, key, lifetime))?;
let created = drive(step, &env, rng, &alice_signer)?;
let mut alice = created.group;
persist(&mut alice_store, &created.changes);

// She commits an Add of Bob's KeyPackage: stage it, send it, and merge it
// once the delivery service accepts it.
let step = alice.commit(&env, rng, CommitOptions::default()
    .with_proposals(vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))]),
    &NoPsks)?;
let out = drive(step, &env, rng, &alice_signer)?;
persist(&mut alice_store, &alice.stage(&out.staged)?);
// ... send out.message; the delivery service accepts it ...
let (_, changes) = alice.merge(out.staged)?;
persist(&mut alice_store, &changes);

// Bob joins from the Welcome.
let joined = Group::join(&env, &welcome, JoinInput {
    key_package: &bob_kp.key_package,
    private: &bob_kp.private,
    ratchet_tree: None,
    policy: Policy::default(),
}, &NoPsks)?;
let mut bob = joined.group;

// Alice sends, Bob reads.
let unsigned = alice.frame_application(&env, b"hello, Bob".to_vec(), Vec::new())?;
let signature = ops.sign(&alice_key, &unsigned.request().content)?;
let sent = alice.send(&env, rng, unsigned, signature, 0)?;
let (received, changes) = bob.process(&env, &sent.message, &NoPsks)?;
```

If you're moving from OpenMLS, read
[`docs/migrating-from-openmls.md`](docs/migrating-from-openmls.md).

## What's implemented

| Spec | Version | Crate | Notes |
|---|---|---|---|
| [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420), MLS | RFC | `emls` | Every proposal type, PSKs, ReInit, branching, external commits and proposals, GREASE |
| RFC 9420 §17.1, cipher suites | RFC | `emls-crypto-rustcrypto` | All seven, 0x0001 to 0x0007. Suites 0x0004 and 0x0006 use RustCrypto's prerelease X448 and Ed448 crates, pinned, until stable releases ship; they are behind the default `curve448` feature, which keeps those prereleases out of a dependency tree when off |
| RFC 9420 §5.3, X.509 credentials | RFC | `emls-x509` | |
| [draft-ietf-mls-extensions](https://datatracker.ietf.org/doc/draft-ietf-mls-extensions/) | -11 | `emls-extensions` | |
| [draft-ietf-mls-pq-ciphersuites](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/) | -09 | `emls-crypto-rustcrypto` | ML-KEM, X-Wing, the hybrids, ML-DSA. The code points are settled (IANA OK, 2026-12-23); the key derivation is deferred to draft-ietf-hpke-pq-05, so a PQ group's wire bytes can still change — see [`docs/threat-model.md`](docs/threat-model.md) §5.7 |
| [draft-ietf-mls-targeted-messages](https://datatracker.ietf.org/doc/draft-ietf-mls-targeted-messages/) | -02 | `emls-targeted` | Also reads -01 |
| [draft-ietf-mls-ratchet-tree-options](https://datatracker.ietf.org/doc/draft-ietf-mls-ratchet-tree-options/) | -02 | `emls-ratchet-tree-options` | |
| [draft-mahy-mls-semiprivatemessage](https://datatracker.ietf.org/doc/draft-mahy-mls-semiprivatemessage/) | -08 | `emls-semiprivate` | Where the draft is open, the crate docs say how it was read |
| [draft-atwood-mls-didwebvh-credential](https://datatracker.ietf.org/doc/draft-atwood-mls-didwebvh-credential/) | -01, not yet posted | `emls-didwebvh` | The datatracker carries -00 (2026-11-15). emls implements -01, which has not been submitted; its source is in [MarkAtwood/mls-didwebvh-credential](https://github.com/MarkAtwood/mls-didwebvh-credential) |
| draft-atwood-mls-zero-trust-services, with draft-atwood-mls-zt-randomness, -secure-sum, -ballot and -deal | -00, not yet posted | `emls-zero-trust` | Not on the datatracker. The source is in [MarkAtwood/mls-zero-trust-services](https://github.com/MarkAtwood/mls-zero-trust-services) |
| draft-ietf-mls-virtual-clients | -02 | not yet | Waiting for the draft to settle; notes in [`docs/design/virtual-clients.md`](docs/design/virtual-clients.md) |

The working group's test vectors run as part of `cargo test`.
[`docs/conformance.md`](docs/conformance.md) goes through RFC 9420
requirement by requirement and says which code enforces each one, which
test covers it, and where emls falls short.

The quality gate, `scripts/check.sh`, also builds the core, the RustCrypto
backend, the driver and the add-ons without `std`, for a microcontroller
(`thumbv7em-none-eabi`) and for the browser (`wasm32-unknown-unknown`).
It fails if any of them pulls in `getrandom` there: randomness is the
caller's, so a browser build never needs `getrandom`'s JavaScript
backend. And it runs the core's test suite as WebAssembly
(`wasm32-wasip1`, under [wasmtime](https://wasmtime.dev)), all but the
TreeKEM vectors, which are too slow there and run natively.

## Testing against other implementations

Agreeing with yourself proves little, so emls is tested against seven other
implementations: OpenMLS, mls-rs, MLSpp, ts-mls, Bouncy Castle, tmc/mls
(Go) and mls-kmp (Kotlin). The tests swap only encoded MLS messages. Each
side makes groups that the other joins, by Welcome and by external commit;
both add and remove members, commit, and send data; and after every step
every member has to arrive at the same epoch authenticator and exporter
output. emls also runs in the working group's gRPC interop harness.

When two implementations disagree, the RFC text decides, not a vote. That
has turned up bugs on both sides, emls included. They're all written down in
[`interop/README.md`](interop/README.md). Fixes for mls-kmp and tmc/mls
have been sent upstream as pull requests. `scripts/interop.sh` runs the
lot.

There is also a fuzzer that plays out random group histories (commits that
race, members that crash and reload, messages that arrive late, twice or
never) and checks after every step that all the members still agree. See
[`fuzz/`](fuzz).

[`docs/evidence.md`](docs/evidence.md) gathers the counts from all of
this, with the losses and gaps, and the command that reproduces each.

## Numbers

[`bench/`](bench) runs emls, OpenMLS and mls-rs through the same operations
at 2 to 1,000 members, timing them, counting the CPU instructions they
retire, and measuring memory and storage. The full tables are in
[`bench/README.md`](bench/README.md). The short version, at 1,000 members:

- Sending or reading a message writes 39 bytes to storage. OpenMLS writes
  23 to 25 kB; mls-rs, which saves a snapshot of the whole group, 341 kB.
- A commit writes about 2.6 kB, against 1.8 MB (OpenMLS) and 376 kB
  (mls-rs).
- The whole group takes about 183 kB in storage, against about 972 kB and
  341 kB.
- A commit allocates 3.9 MB of memory, against 16 MB and 13 MB.
- A loaded group holds 470 kB of memory, against 727 kB and 1.15 MB. At
  two members it is 2.6 kB, against 4.4 kB and 5.4 kB. Once it commits,
  it also keeps 17 kB of tree hashes so that the next commit need not
  recompute them.
- A commit takes 1,078 M CPU instructions, against 1,228 M and
  1,109 M; processing one takes 36 M, against 139 M and 44 M.

It isn't better everywhere. On the same RustCrypto primitives, mls-rs does
less CPU work in small groups: at two members emls retires 13% more
instructions to commit, 14% more to process a commit and 28% more to add a
member, mostly because emls checks every signature its signer hands back
before sending it. From 100 members on, emls commits, adds and processes
within 3% of mls-rs or better. mls-rs on AWS-LC halves its commit cost
again. And OpenMLS (and mls-rs with its default `rayon` feature) encrypts
a commit's path secrets on several threads, so on a multi-core machine
their large commits can finish sooner for the same work. emls stays on one thread on purpose, so
that the same code runs on a microcontroller and inside someone else's
async runtime.

## Versioning

The crates follow [Semantic Versioning](https://semver.org/) under the
0.x rule that a breaking change raises the minor version. Every
published crate moves together: at 0.4.0, `emls`, `emls-crypto` and all
the rest are 0.4.0, so one version names the whole set.
`emls-codec-derive` is pinned with `=` to the `emls-codec` that
re-exports it, because the two share a private interface.

Raising the minimum supported Rust version is a breaking change, so it
takes a minor bump. A patch release never needs a newer toolchain than
the minor release it belongs to: if `emls = "0.4"` builds for you
today, every 0.4.x will. There is no fixed hold period — the MSRV
moves when emls needs something newer, not on a schedule. It is
declared as `rust-version` in the workspace manifest, and is 1.95
today.

Until 1.0 the API will keep changing. [`CHANGELOG.md`](CHANGELOG.md)
lists each break under the release that made it.

## Security

emls has not been audited. [`docs/threat-model.md`](docs/threat-model.md)
says what it defends against, what it leaves to you, and what it gets wrong
today. If you find a vulnerability, please report it privately as
[`SECURITY.md`](SECURITY.md) describes, not in a public issue.

## License

Apache License 2.0; see [`LICENSE`](LICENSE). Contributions are taken
under the same license, and [`CONTRIBUTING.md`](CONTRIBUTING.md) says how.
