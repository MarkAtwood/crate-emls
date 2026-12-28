# Interoperability tests

Each directory is a cargo workspace of its own that tests emls against
another MLS implementation in-process, exchanging only encoded MLSMessages.
Run them all with `scripts/interop.sh` (add `--clean` to delete their build
output afterwards).

| Directory | Implementation | Version |
|-----------|----------------|---------|
| `mls-rs/` | mls-rs with `mls-rs-crypto-rustcrypto`, and `mls-rs-crypto-awslc` behind the `awslc` feature | 0.58 |
| `openmls/` | OpenMLS with `openmls_rust_crypto` | 0.9.2 |
| `openmls010/` | the same tests as `openmls/`, against OpenMLS 0.10, and targeted messages | 0.10.0 |
| `bcmls/` | Bouncy Castle's MLS client (Java), driven as a child process | 1.87 |
| `tsmls/` | ts-mls (TypeScript), driven as a child process under Node | 2.0.0 |
| `mlspp/` | Cisco's MLSpp (C++), driven as a child process | commit `fc724c3` |
| `tmcmls/` | tmc/mls (Go), driven as a child process | commit `4740c63` |
| `mlskmp/` | vitorpamplona/mls-kmp (Kotlin), its JVM jar driven as a child process | 1.6.0 |
| `grpc/` | the MLS WG interop framework's Go test runner, driving emls's gRPC client against itself, mls-rs 0.58.0 and OpenMLS 0.9.2 | pinned by `run.sh` |

Scenarios, for each implementation, with cipher suite 1:

- emls creates a group, the other implementation joins by Welcome;
  application data both ways; the other side commits a path update;
  emls commits a path update as a PrivateMessage; emls removes the other
  member.
- The other implementation creates a group and adds an emls member and one
  of its own; the emls member commits a path update; application data from
  the other side; the emls member removes the other side's member; the other
  side proposes an update the emls member commits by reference.
- Each side joins the other's group by external commit, and data flows
  afterwards.

For `mlspp/` and `tmcmls/` the first two scenarios also run in the X448
and Ed448 suites, 0x0004 and 0x0006. mls-rs's `mls-rs-crypto-rustcrypto`
and OpenMLS implement neither suite.

For `mls-rs/` the harness (`tests/common/mod.rs`) is generic over mls-rs's
crypto provider and client options, and every member of every group
checks the epoch authenticator and an exporter value after every step.
Beyond the three scenarios above and signature-key rotation both ways
(`interop.rs`):

- `suites.rs`: the round trip of `common::round_trip` (Welcome both
  ways, data, commits with paths, a PrivateMessage commit, an external
  join, a removal) in suites 2, 3 and 7 on RustCrypto.
- `awslc.rs`: the same round trip on mls-rs's stable backend,
  `mls-rs-crypto-awslc` 0.28, in suites 1, 2, 3, 5 and 7. Opt in with
  `cargo test --features awslc --test awslc`: aws-lc-sys 0.47 compiles
  AWS-LC's C sources with the `cc` crate and needs only a C compiler (CMake
  and Go only for `fips`), about a minute here. `scripts/interop.sh` runs
  the default features and so skips it.
- `psk.rs`: external PSKs by value (with an Add, so the joiner needs it
  from its Welcome) and by reference both ways; resumption PSKs of the
  current and the previous epoch, by value and by reference both ways;
  branching both ways (mls-rs's `branch`, and an emls subgroup with a
  branch PSK joined by `join_subgroup`); ReInit both ways with a suite
  change from 1 to 7.
- `proposals.rs`: Add, Remove and GroupContextExtensions by reference
  both ways; external proposals from mls-rs's `ExternalGroup` to emls,
  and from emls's `HubGroup` to mls-rs, each server role validating the
  other side's commits; GroupContextExtensions with a private-use
  extension type both list (0xF0B1) and `required_capabilities`, with
  both sides refusing to add a client lacking it; a custom proposal type
  both register, one committed without a path (0xF0A1) and one with
  (0xF0A2), by reference and by value both ways; emls Updates, public and
  private, one changing a leaf extension, committed by mls-rs, and leaf
  extension changes in each side's own commits (`set_leaf_node_extensions`,
  `CommitOptions::leaf`).
- `framing.rs`: mls-rs proposals and commits as PrivateMessages
  (`encrypt_control_messages`); padding both ways (emls's zero padding
  read by mls-rs, mls-rs's step-function padding read by emls), and
  emls's `Padding::StepFunction` giving the same ciphertext lengths as
  mls-rs's default for every data length from 0 to 600 bytes;
  application data out of order within an epoch, refused by emls 6
  generations back under its default tolerance of 5 and read 19 back
  under a raised one, and read 19 back by mls-rs; late data across an
  epoch change both ways, and emls refusing data 3 epochs old (it keeps
  2). mls-rs trims past epochs only when the group is written to storage,
  which these tests never do, so its bound is not exercised.
- `membership.rs`: a group of 51 (26 emls, 25 mls-rs) with mass removes
  then adds (24 removed across both sides, 14 added into the blanks,
  leaving unmerged leaves, a path through them, then the right half
  removed, truncating the tree from 64 leaves to 32); commits arriving
  while the receiver's own commit is pending (a commit, an external
  commit, and a removal of the receiver, each way); resync by external
  commit both ways; one Welcome per joiner with the tree out of band,
  an emls Welcome without the tree, and one emls Welcome per joiner;
  GREASE in both sides' KeyPackages, leaves and capabilities. mls-rs's GREASE is its compile-time `grease`
  feature, on by default here, so every mls-rs test runs greased;
  `--no-default-features` runs them without it.
- `x509.rs`: X.509 credentials from one test CA with an Ed25519 key, emls
  checking them with `emls-x509` and mls-rs with `mls-rs-identity-x509`
  and RustCrypto's validator: each side joins the other's group, commits
  and removes.

Not tested against mls-rs, as the two cannot interoperate: SelfRemove
(mls-rs 0.58 uses the private-use 0xF003, emls the draft's 0x000a) and
the post-quantum suites (mls-rs-crypto-awslc's `post-quantum` feature
numbers them 0xFDE9-0xFDEB and 0xFE4C, private-use points, where emls
follows draft-ietf-mls-pq-ciphersuites-09). mls-rs's padding modes other
than its default step function cannot be chosen: `PaddingMode` is in a
private module (see Findings).

For `openmls/` also SelfRemove (draft-ietf-mls-extensions-11 §6.3, proposal
type 0x000a): an OpenMLS member's SelfRemove is committed by reference by
the emls member, and the emls member's SelfRemove by an OpenMLS member,
which removes the emls member. Also, the emls member proposes an Update of its own
leaf, an OpenMLS member commits it by reference, and the emls member
follows the commit with the leaf key it kept for the Update.
Also for `openmls/`, the migration of `docs/migrating-from-openmls.md`,
the resync of RFC 9420 §12.4.3.2 (an external commit that removes the
joiner's old leaf): an OpenMLS member moves to emls, rejoining with fresh
keys and the same identity from an OpenMLS GroupInfo; an emls member
resyncs among OpenMLS members; and an OpenMLS member resyncs among emls
members, OpenMLS removing the leaf with its signature key. In each, every
member follows the commit, the old client finds itself removed, the new
leaf takes the old one's index, and data and a commit flow each way. Under
an emls successor rule that a member's identity may not change, an emls
joiner refuses to build a resync presenting another identity, and an emls
member refuses one built without the rule (see Findings for OpenMLS). A
rejoin with an X.509 credential is not tested: neither interop crate has
X.509 credentials, and the certificates, the capabilities of every OpenMLS
leaf and the emls key binding would have to be built for it.
Also for `openmls/`, the exporter tree (§4.4): both derive the same
component secrets; and SafeEncryptWithLabel (§4.2): each side opens the
other's ciphertext for a component and refuses it for another. And the post-quantum suites (feature
`draft-ietf-mls-pq-ciphersuites`): in the eight suites both implement,
each side creates a group the other joins by Welcome, both commit with
paths and send data. OpenMLS numbers them with provisional code points,
so the emls side answers to those with its -08 suites of the same
algorithms, and derives KEM key pairs as OpenMLS does (see Findings).
The HPKE and MLS layers are independent (hpke-rs against `hpke`); the
ML-KEM, X-Wing and ML-DSA primitives are the same RustCrypto crates on
both sides, so this does not check those.

`openmls010/` runs `openmls/`'s test files (its `[[test]]` targets point
at `../openmls/tests`) against OpenMLS 0.10.0, with
`openmls_rust_crypto` and `openmls_basic_credential` 0.7.0. It is a
workspace of its own because the two releases need versions of
`openmls_serialization_helpers` that cannot share a lock file. Its
feature `openmls-0-10`, on by default, switches the few places where the
releases differ: the PQ tests use emls's provider unchanged, since 0.10
numbers the suites and derives KEM keys as the drafts do, and also check
that the code points agree; and SafeEncryptWithLabel runs, where under
0.9.2 it is ignored (see Findings). 0.9.2 stays the pinned oracle in
`openmls/` until 0.10.0 is final. Every test passes against both, except
that one ignored under 0.9.2.

`openmls010/` also has a test of its own, `tests/targeted.rs`, for
draft-ietf-mls-targeted-messages-02, which OpenMLS 0.10 implements
behind its `targeted-messages-draft` feature: an OpenMLS member and an
emls member each open the other's targeted messages, with and without
authenticated data and padding, and each side's encoding re-encodes
byte for byte through the other's decoder. emls also opens an OpenMLS
message from a past epoch it keeps; OpenMLS opens only its current
epoch's, so the reverse is not tested.

For `bcmls/`, the Java client runs as a child process
(`java/Driver.java`, compiled by the test with `javac`) that takes one
command per line, binary values in hex. Its jars are fetched by
`scripts/fetch-test-vectors.sh` and checked against pinned SHA-256
digests; the host needs a JDK. Its API appears ported from MLSpp, so
agreement with bcmls is not independent of MLSpp. The scenarios: emls
creates and adds two bcmls members, who commit with paths as
PublicMessage and PrivateMessage while emls commits privately and
removes one; bcmls creates and adds an emls member, which adds a bcmls
member and commits a bcmls Update and a bcmls Remove proposal by
reference; external joins both ways. Also `VerifyWithLabel` on its own,
with no group, to put the same Ed25519 signature to both verification
rules and the two encodings of one ECDSA signature to both sides (see
Findings). Also the post-quantum suites: bcmls
implements all eleven of draft-ietf-mls-pq-ciphersuites-09 under
private-use code points 0xf001-0xf00b, in the draft's order, and the
emls side answers to each with its suite of the same algorithms. In
each, each side creates a group the other joins by Welcome, both commit
with paths and send data. Bouncy Castle's ML-KEM, X-Wing, ML-DSA and
HPKE are its own, so this checks emls's post-quantum suites against
primitives independent of RustCrypto's; bcmls derives KEM key pairs as
draft-ietf-hpke-pq does, as emls does.

For `tsmls/`, ts-mls runs under Node as a child process (`driver.mjs`)
speaking the same line protocol as the bcmls driver. The test installs
it with `npm ci --ignore-scripts` into `tsmls/node_modules` (git-ignored)
from the committed `package-lock.json`, whose integrity hashes pin ts-mls
2.0.0 and its dependencies; the host needs Node.js 20+ and npm, and the
tests fail without them. Its leaves carry GREASE values (RFC 9420 §13.5) in every
capabilities list and in KeyPackage extensions, always rather than at
random. The scenarios: emls creates and adds two ts-mls members, who
commit with paths as PublicMessage and PrivateMessage while emls commits
privately and removes one; ts-mls creates and adds an emls member without
a path, the emls member adds a ts-mls member, and each side commits the
other's Update proposal and Remove proposal by reference; ts-mls adds a
member without a path and finally removes the emls member; external
joins both ways, with data both ways after each. Also ts-mls's X-Wing
suite, 0xf013 (X-Wing, AES-128-GCM, SHA-256, Ed25519), the algorithms of
draft-ietf-mls-pq-ciphersuites-09's 0x0010: each side creates a group
the other joins by Welcome, both commit with paths and send data. Its
X-Wing is `@hpke/hybridkem-x-wing` 0.7.1 over noble, independent of
RustCrypto, and like hpke-rs 0.7 it derives a key pair from the seed
`SHAKE256(ikm)` rather than by draft-ietf-hpke-pq's `LabeledDerive`
(see Findings), so the emls side uses that derivation in this test.
ts-mls's other post-quantum suites mix algorithms no -08 suite has.

For `mlspp/`, MLSpp runs as a child process (`driver/driver.cpp`)
speaking the same line protocol. `scripts/fetch-test-vectors.sh` clones
MLSpp at a pinned commit of its main branch (fc724c3100ce, 2026-09-21;
its only tag, v0.1.0, predates RFC 9420) and fetches the nlohmann/json
3.12.0 header its build requires, checked against a pinned SHA-256
digest. The test builds MLSpp's libraries (tests off) and the driver once
per run with CMake, and Ninja when installed, into `CARGO_TARGET_TMPDIR`;
the host needs CMake 3.13+, a C++17 compiler and OpenSSL 1.1.1+ headers,
and the tests fail without them. MLSpp's leaves carry its random GREASE
values (§13.5). The scenarios are those of `tsmls/`: emls creates and
adds two MLSpp members, who commit with paths as PublicMessage and
PrivateMessage while emls commits privately and removes one; MLSpp
creates and adds an emls member without a path, the emls member adds an
MLSpp member, and each side commits the other's Update proposal and
Remove proposal by reference; MLSpp adds a member without a path and
finally removes the emls member; external joins both ways, with data
both ways after each. Two more tests send an MLSpp member a commit that
names, by reference, an Update or a Remove proposal it never received
(see Findings). The driver covers every command of the bcmls and ts-mls
drivers; MLSpp's API supports them all. MLSpp has no proposal types
beyond RFC 9420's, so the SelfRemove and extension scenarios run against
OpenMLS do not apply.

For `tmcmls/`, tmc/mls runs as a child process (`driver/main.go`)
speaking the same line protocol as the MLSpp driver, with the same
commands. `scripts/fetch-test-vectors.sh` clones tmc/mls at a pinned
commit of its main branch (4740c6381be6, 2026-11-27; it has no tags).
The test builds the driver once per run with `go build` into
`CARGO_TARGET_TMPDIR`, in workspace mode (`driver/go.work`) against that
checkout, so tmc/mls's own go.sum checks its two dependencies
(`golang.org/x/crypto` and `golang.org/x/sys`), which the first build
downloads; `-mod=readonly` refuses any change to the module files. GOPATH,
GOCACHE, GOMODCACHE, GOTMPDIR and the go command's configuration
directory (`XDG_CONFIG_HOME`, where it keeps its settings and telemetry)
all lie under that directory, `-modcacherw` keeps the module cache
deletable by `cargo clean`, `-buildvcs=false` keeps `go build` from
running `git status` in this repository, and cgo is off; the host needs
Go 1.27+, and the tests fail without it. The scenarios are those of
`mlspp/`, except that tmc/mls accepts a Remove proposal naming the
receiving member and follows the commit that removes it, which the tests
assert where the MLSpp tests assert a refusal: emls creates and adds two
tmc/mls members, who commit with paths as PublicMessage and
PrivateMessage while emls commits privately and removes one; tmc/mls
creates and adds an emls member, the emls member adds a tmc/mls member,
and each side commits the other's Update proposal and Remove proposal by
reference, the removed tmc/mls member seeing its removal; tmc/mls adds a
member and finally removes the emls member; external joins both ways,
with data both ways after each. Two more tests send a tmc/mls member a
commit that names, by reference, an Update or a Remove proposal it never
received (see Findings), while the member the Remove names accepts it and
follows the commit. tmc/mls always commits with a path, so its Add
commits carry one too (§12.4 allows it). Its leaves carry no GREASE
values. As for `mlskmp/`, further tests inject a shared external PSK
both ways (the driver's `psk` and `commit-psk`; tmc/mls asks
`Client.PSK` for external PSKs), resync each side's member among the
other's, send a commit injecting a PSK the tmc/mls members lack to one it
removes and one it keeps, a resync by another identity, and altered
copies of application messages; and the tests ignored below (see
Findings) show tmc/mls's departures, with the driver's extra commands
(`create` and `keypackage` with extensions, `commit-gce`,
`forged-keypackage`, `update ... badsig`). tmc/mls implements no proposal
type of draft-ietf-mls-extensions (it fails to decode a SelfRemove), so
the SelfRemove scenarios do not apply.

tmc/mls was chosen among the RFC 9420 Go implementations surveyed in
December 2026 as the most complete. By its README it implements all
seven RFC 9420 cipher suites (and draft-ietf-mls-pq-ciphersuites-06's)
and every RFC 9420 mechanism, including external proposals, ReInit and
branching, and its tests pass all sixteen WG test-vector files on all
seven suites.
Its API exposes everything the scenarios need: proposals by reference,
the wire format of handshake messages, Update proposals with a
caller-made leaf, and a distinct `ErrRemoved`. thomas-vilte/mls-go
(v1.6.0) is older, tagged and also active, and runs the WG vectors, but
implements only suites 1, 2, 3 and 5, and its README describes
validation against MLSpp, which would make agreement with it less
independent of the `mlspp/` oracle. emersion/go-mls describes itself as
a work in progress (no commits since 2025-12), Deln0r/mls-go is small
(about 5,000 lines) and dormant since 2026-06, and cisco/go-mls follows
draft-09. tmc/mls is young (created in September 2026) and has a single
author, so its pin is a commit, not a release.

For `mlskmp/`, mls-kmp runs on the JVM as a child process
(`java/Driver.java`, compiled by the test with `javac` into
`CARGO_TARGET_TMPDIR`) speaking the same line protocol as the tmc/mls
driver, with the same commands. `scripts/fetch-test-vectors.sh` clones
mls-kmp at its release tag v1.6.0 (c6efcae4eda4, 2026-12-06) into
`testdata/mls-kmp`, to read and adjudicate against, and fetches the jars
Maven Central publishes for that release into `testdata/mls-kmp-jars`:
`mls-jvm` 1.6.0, its primitives `crypto-jvm` 2.1.2 (crypto-kmp) and
`kotlin-stdlib` 2.4.21, each checked against a pinned SHA-256 digest.
mls-jvm's sources jar matched the tag's `mls/src/commonMain` when it was
pinned. The library is a Kotlin Multiplatform Gradle build (with the
Android plugin and a settings plugin that fetches crypto-kmp from Nostr),
so the test drives the published jars rather than building it; the driver
is plain Java against mls-kmp's JVM API, so no Kotlin compiler is needed.
To test a local build of mls-kmp instead (`./gradlew :mls:jvmJar`, which
writes `mls/build/libs/mls-jvm.jar`), set `MLSKMP_JAR` to that jar. The
driver is still compiled against the pinned 1.6.0 jar and only run on
the build, so the build must stay binary compatible with 1.6.0, and the
other two jars stay the pinned ones, so it must use the same crypto-kmp
and Kotlin versions.
The JVM's temporary directory lies in the build directory and its
`hsperfdata` file is turned off (`-XX:-UsePerfData`); an strace of a run
showed no write outside the target directory. The host needs a JDK 17+,
and the tests fail without it. The scenarios are those of `tmcmls/`, all
at suite 1, the only suite mls-kmp implements: emls creates and adds two
mls-kmp members, who commit with paths as PublicMessage and
PrivateMessage while emls commits privately and removes one; mls-kmp
creates and adds an emls member, the emls member adds an mls-kmp member,
and each side commits the other's Update proposal and Remove proposal by
reference, the removed mls-kmp member accepting the Remove proposal that
names it and seeing its removal; mls-kmp adds a member and finally removes
the emls member; external joins both ways (into epoch 0 of each side's
group), with data both ways after each. Two more tests send an mls-kmp
member a commit that names, by reference, an Update or a Remove proposal
it never received (see Findings), while the member the Remove names
accepts it and follows the commit. mls-kmp commits with a path whenever
the commit holds anything but a SelfRemove, so its Add commits carry one
(§12.4 allows it), and it puts its own proposals in a commit by value and
everyone else's by reference. Its only Update proposal
(`proposeSigningKeyRotation`) replaces the leaf's signature key as well as
its encryption key; the test checks that the member then signs data with
the new key. Its leaves carry one random GREASE value (§13.5) in each
capabilities list.

mls-kmp was chosen among the Kotlin MLS implementations surveyed in
December 2026. It is active (several releases a month, the latest on
2026-12-06), published on Maven Central, and implements RFC 9420 at suite
1 with proposals by reference, external joins and resyncs, PSKs, ReInit
and branches, and the `app_data_dictionary` and SelfRemove of
draft-ietf-mls-extensions; its test suite replays all sixteen WG
test-vector files at suite 1, and its README describes passive-client vectors it writes being
replayed by ts-mls, OpenMLS and mls-rs. It is its own Kotlin code (moved
out of Amethyst's Quartz; most of its commits are by an AI coding agent),
not a port: its API borrows OpenMLS's vocabulary (`stageCommit`,
`mergePendingCommit`, `ProcessedMessage`, `StagedWelcome`,
`PublicGroup`), but its engine is one `MlsGroup` class unlike OpenMLS's
or MLSpp's structure, and its primitives come from crypto-kmp, not
RustCrypto. Traderjoe95/mls-kotlin also implements RFC 9420 in Kotlin,
with some WG vectors, but has had no commit since March 2024, is not
published and needs a Gradle build of Kotlin 1.9 with Arrow and Bouncy
Castle; zeroxv6/kotlin-mls is a UniFFI wrapper around OpenMLS, and the
other Kotlin repositories named MLS are unrelated (machine learning) or
applications built on these.

bcmls appears to be a port of MLSpp: the same API shape
(`commit(leafSecret, CommitOptions, MessageOptions, CommitParameters)`,
`mustResolve`, `NORMAL_COMMIT_PARAMS`, `LeafNodeOptions`) and the same
habit of caching a member's own proposal only from the delivery
service's echo. Agreement between bcmls and MLSpp is therefore one
lineage, not two independent votes.

After every step every member asserts the same epoch, epoch authenticator
and exporter output.

## Policy

Neither implementation is treated as the reference. A disagreement is
adjudicated against RFC 9420 (and the relevant drafts), and a suspected
deviation by the other implementation is recorded below as a finding
rather than matched.

## Findings

- An ECDSA signature can be re-encoded by whoever relays it, and emls
  and bcmls 1.87 both accept either form. ECDSA is unforgeable but not
  strongly unforgeable: `(r, s)` and `(r, n - s)` both satisfy the
  verification equation, and neither implementation has a rule about
  `s`. RFC 9420 §8.2 puts the signature in
  `ConfirmedTranscriptHashInput`, so a member given the re-encoded copy
  of a commit derives a different epoch than the committer confirmed and
  refuses the commit. `emls/tests/signature_reencoding.rs` follows that
  through a group: a member's own PublicMessage is caught by the
  membership tag first (`Check::MembershipTag`), while an external
  commit, which carries no membership tag (§6.1), passes the signature
  check and is caught by the confirmation tag
  (`Check::ConfirmationTag`). So a relay holding no key material can
  partition a group, leaving the member it fed the copy at its old epoch
  until it is given the bytes that were signed; it cannot fork the group
  into two live states. Unlike the Ed25519 case below this needs no
  disagreement between implementations, and emls does it to emls.
  `ecdsa_signatures_are_malleable_and_both_sides_accept_both_forms`
  shows both sides accepting both encodings in suite 0x0002. emls
  normalizes what it signs, so it never produces the second encoding
  itself; RustCrypto leaves `s` as produced for the NIST curves, which
  would make about half of them the high one, and the backend flips
  those (`emls-crypto-rustcrypto/tests/ecdsa_low_s.rs`). That is the
  "signers emit `s <= n/2`" half of the mitigation proposed on the MLS
  list; the other half is a rule on the verifying side, which emls does
  not have, because RFC 9420 states none and because the working group's
  own test vectors are reported to carry high-`s` signatures, which a
  verifier refusing them would fail (Ronald Peters on the MLS list,
  2026-11-30; not yet checked against `testdata/`). Nothing is reported upstream: the RFC
  asks for neither low-s signing nor high-s refusal.
- bcmls 1.87 accepts an Ed25519 signature that emls refuses, and the
  difference can split a group. RFC 8032 §5.1.7 lets a verifier check
  either `[S]B = R + [k]A` (cofactorless) or `[8][S]B = [8]R + [8][k]A`
  (cofactored); the two differ exactly when the difference is a
  non-identity point of small order. emls verifies through
  ed25519-dalek's `verify_strict`, which is cofactorless; Bouncy Castle
  is cofactored. `bcmls_accepts_an_ed25519_signature_emls_refuses`
  crafts the case: a public key that is an honest key plus a point of
  order 8, with `S` computed for that key, so the verification
  difference is `-[k]T`. Neither the key nor `R` is itself of small
  order, so refusing small-order points does not settle it, and the test
  checks both equations itself before either implementation sees the
  signature. A member that signs this way has one half of a group accept
  its commit and the other refuse, so the two halves confirm different
  transcripts. Both behaviours are permitted by RFC 9420, which names no
  rule, so this is recorded rather than reported upstream: it is the
  working group's to settle, and is under discussion on the MLS list as
  "Signature verification can split an MLS group: ECDSA malleability and
  divergent EdDSA verification rules" (Ronald Peters, 2026-11-24 onward,
  no consensus as of 2026-12-24). The test verifies an ordinary emls
  signature through bcmls first, so a failure cannot be the two building
  different `SignContent`.

  Bouncy Castle is alone in this. Every implementation here was put the
  same signature, so that which rule is the common one is settled by
  measurement and not by reading the libraries:

  | Implementation | Verifies | The signature |
  |----------------|----------|---------------|
  | emls | cofactorless | refused |
  | OpenMLS 0.9.2 | cofactorless | refused |
  | OpenMLS 0.10 | cofactorless | refused |
  | mls-rs 0.58 | cofactorless | refused |
  | MLSpp | cofactorless | refused |
  | tmc/mls | cofactorless | refused |
  | ts-mls 2.0.0 | cofactorless | refused |
  | mls-kmp 1.6.0 | cofactorless | refused |
  | bcmls 1.87 | cofactored | **accepted** |

  The vector is one key and one signature, reused by every test: an
  honest key plus a point of order 8, with `S` computed for it, over a
  `LeafNodeTBS`. Each test first puts an ordinary signature over the
  same content to the same code path, so a refusal is a judgement on
  the signature rather than a mis-built request. The Rust peers are
  asked through their own crypto providers
  (`interop/{openmls,mls-rs}/tests/ed25519_cofactor.rs`) and the rest
  through their drivers' `verify-label`, which is
  `VerifyWithLabel` with no client and no group.

  Two things follow. A fork needs a cofactored verifier in the group,
  so the exposure is smaller than the bare divergence suggests; and if
  the working group picks a rule, cofactorless is what the field
  already does. mls-kmp carries its own Ed25519
  (`com.vitorpamplona.crypto.curve25519`) rather than Bouncy Castle's,
  which is why it does not follow bcmls.
- bcmls 1.87 applies a Commit without the proposals it refers to by
  reference but the member never received: `Group.mustResolve` skips a
  reference it cannot resolve. A member that missed a ReInit proposal
  follows the ReInit Commit (with a path) as an ordinary epoch change and
  keeps using the group; a missed Remove or Update fails later with an
  unrelated error ("Malformed UpdatePath", "Commit path has invalid
  parent hash"). RFC 9420 §12.4.2 applies the Commit's list of proposals;
  emls refuses an unresolved reference (`Check::UnknownProposal`).
  Reported upstream as bcgit/bc-java#2596. bcmls also caches a member's
  own proposal only from the delivery service's echo, so its sender must
  process that echo (as in MLSpp); the driver does.
- MLSpp (fc724c3) does not have bcmls's bug above: `State::must_resolve`
  takes each resolved reference with `opt::get`, which throws
  ("bad_optional_access") for a reference not in the cache, so a Commit
  naming a proposal the member never received is refused and the member
  stays in its epoch. The `mlspp/` tests check this for a missed Update
  and a missed Remove. The skip in bcmls's `mustResolve` is therefore a
  divergence of the port, not inherited from MLSpp. MLSpp's error names
  no reference, but the outcome is what §12.4.2 requires.
- MLSpp refuses a Remove proposal that names the receiving member
  (`handle` throws "Invalid proposal") and a Commit that removes the
  receiving member ("Invalid proposal list"), whether the Remove is by
  value or by reference. `State::valid(const Remove&)` requires
  `removed != _index`, `_index` being the member checking it, and is
  used both when caching a received proposal and, through
  `valid_normal`'s per-proposal check, when validating a received
  Commit. Its comment says it is meant to rule out a committer removing
  itself, which `valid_normal` checks separately against the committer's
  index (§12.2). RFC 9420 makes such a Remove valid (§12.1.3: invalid
  only if `removed` is not a non-blank leaf), says a verified proposal
  should be cached (§12.1), and rejects a Commit only for the §12.2
  reasons (§12.4.2). The effect is that a removed MLSpp member cannot
  tell its removal from a bad Commit: it gets an error either way. emls
  accepts both. The `mlspp/` driver keeps such a proposal itself so it
  can report "removed", and the tests assert MLSpp's refusal. Reported
  as cisco/mlspp#482. bcmls, ported from MLSpp, has the same
  check in `validateRemove`: it refuses to cache a Remove proposal that
  names the receiving member ("Invalid proposal") and refuses a Commit
  that removes it ("Invalid proposal list"); the bcmls test asserts the
  latter. Reported as bcgit/bc-java#2597.
- MLSpp keeps the key and nonce it used to encrypt each of its own
  PrivateMessages (`HashRatchet::next` caches them) until it decrypts
  that message itself; its comment on `HashRatchet::get` says this
  deliberately gives up forward secrecy so that a member can decrypt
  its own messages. RFC 9420 §9.2 requires deleting a key and nonce as
  soon as they are used to encrypt. Read in the source, not exercised by the tests (the driver
  relies on it to process the echo of its own PrivateMessage proposals).
- MLSpp (fc724c3) joins a subgroup branch or a reinitialized group
  whatever its members: `State::handle_branch` and
  `State::Tombstone::handle_welcome` check only the cipher suite and that
  the new group is at epoch 1, and offer the application no hook to
  check members. For a branch, RFC 9420 §11.3 says "Each LeafNode in a
  new subgroup MUST match some LeafNode in the original group", and
  §12.4.3.1 that "the members of the new group compose a subset of the
  members of the old group"; for a ReInit, §12.4.3.1 says to "verify
  that all the members of the old group are also members of the new
  group". In the tests, emls's Alice builds both Welcomes from the real
  old group's resumption PSK, with a stand-in PSK store so that emls's
  own commit-time check lets them through: a branch of Alice, MLSpp's
  Bob, emls's Carol and Mallory, who was never in the old group
  (`mlspp_accepts_branch_with_a_non_member`), and a reinitialized group
  that leaves out the old member Dave
  (`mlspp_accepts_reinit_without_an_old_member`). Bob joins both and
  agrees with Alice on the new epoch; emls's Carol refuses both
  (`Check::ResumptionMembers`). The controls
  (`mlspp_joins_branch_of_old_members`,
  `mlspp_joins_reinit_of_every_old_member`) are joined by both.
- bcmls 1.87 has the same gap, ported from MLSpp: `Group.handleBranch` and
  `Group.Tombstone.handleWelcome` check only the suite and epoch 1. The
  same Welcomes as above are joined by bcmls's Bob and refused by emls
  (`bcmls_accepts_branch_with_a_non_member`,
  `bcmls_accepts_reinit_without_an_old_member`; controls
  `bcmls_joins_branch_of_old_members`,
  `bcmls_joins_reinit_of_every_old_member`).
- tmc/mls (4740c63) agrees with emls in every scenario above, and has
  neither of the MLSpp lineage's findings: a commit naming a proposal
  the member never received is refused (`Group.resolve` returns
  `ErrUnknownProposal`, "mls: unknown proposal") and the member stays in
  its epoch, as §12.4.2 requires; and a Remove proposal naming the
  receiving member is cached like any other (§12.1, §12.1.3), and the
  commit that removes the member yields `ErrRemoved` from
  `Group.ApplyCommit`, checked after the commit's signature or membership
  tag (and, for a PrivateMessage, its decryption) and its proposal list,
  rather than a generic error. Read in the source, not exercised by the
  tests: tmc/mls does not keep the key and nonce of its own
  PrivateMessages (`ratchet.Next` advances past them), so it does not
  share MLSpp's §9.2 departure; instead it keeps its own proposals when
  it sends them (`Group.Propose`), so its driver needs no delivery
  service echo. Its README notes that secrets are not zeroed in memory,
  so §9.2's deletion holds logically only.
  `tmcmls_deletes_sent_application_keys` exercises the first point
  with the tampered-copy trick of `mlskmp/`: tmc/mls refuses an altered
  copy of each of its own messages as an already consumed generation.
  And `tmcmls_tampered_copy_keeps_generation` shows that it consumes a
  generation only once the message decrypts and its signature verifies
  (`ratchet.Key` returns the consuming function), unlike mls-kmp 1.6.0.
- tmc/mls (4740c63) exempts a member that a commit removes from the
  commit's PSK check, as mls-kmp 1.6.0 does: `Group.ApplyCommit`
  returns `ErrRemoved` as soon as the proposals leave the member's leaf
  blank (group.go:737), before it resolves the PSKs (group.go:785), and
  before it merges and validates the UpdatePath (group.go:764-769).
  RFC 9420 §12.4.2 lists "Verify that all PreSharedKey proposals in the
  proposals vector are available" among the steps for any commit, with
  no exception; the PSK check is a violation, while skipping the path,
  which the removed member cannot decrypt, is read in the source only.
  `tmcmls_removed_member_refuses_commit_with_unknown_psk` reproduces it
  and is ignored; `tmcmls_remaining_member_refuses_commit_with_unknown_psk`
  checks that a member who stays refuses the commit ("mls: unknown
  pre-shared key") and keeps its epoch.
- tmc/mls (4740c63) sends application data when it must not.
  `Group.Protect` (group.go:457) checks neither condition below, while
  `Propose`, `Commit` and `GroupInfo` do refuse a reinitialized group
  (`ErrReinitialized`, create.go:121, create.go:413, external.go:207):
  - with valid proposals pending in its epoch, against §12.4: "A group
    member that has observed one or more valid proposals within an epoch
    MUST send a Commit message before sending application data"
    (`tmcmls_refuses_to_send_with_pending_proposals`);
  - after following a commit that carries a ReInit, against §12.4.2: "If
    the Commit included a ReInit proposal, the client MUST NOT use the
    group to send messages anymore" (`tmcmls_stops_sending_after_reinit`).

  emls refuses both (`Check::CommitRequired`, `Check::Reinitialized`).
  Both tests are ignored.
- tmc/mls (4740c63) checks the group context extensions only through
  `required_capabilities` (`validateLeafInGroup`, validate.go:80-85), so
  it misses both of §13.4's checks of the other extensions:
  - "A client adding a new member to a group MUST verify that the
    LeafNode for the new member is compatible with the group's
    extensions. The capabilities field MUST indicate support for each
    extension in the GroupContext." A tmc/mls member adds an emls client
    whose capabilities do not list the group's extension 0xff00
    (`tmcmls_refuses_add_lacking_group_context_extension`).
  - "A client joining a group MUST verify that it supports every
    extension in the GroupContext for the group. Otherwise, it MUST
    treat the enclosing GroupInfo message as invalid and not join the
    group." A tmc/mls client joins such a group from that Welcome
    (`Client.Join`, group.go:157;
    `tmcmls_joiner_refuses_unsupported_group_context_extension`); emls
    refuses the same Welcome (`Check::ExtensionNotSupported`).

  Both tests are ignored.
- tmc/mls (4740c63) commits, and accepts, a GroupContextExtensions
  proposal that puts external_pub, an extension §17.3 registers for
  GroupInfo only, in the group context (the proposal check,
  validate.go:274-302, looks only at `required_capabilities`). §17.3's
  column is "The messages in which the extension may appear" in an IANA
  registry template, with no MUST of its own, so this is a deviation
  from the registry rather than from a numbered processing step; §11
  lets a creator choose "Any values" for the first epoch, so creation is
  not counted. emls refuses such a context (`Check::ExtensionPlacement`).
  `tmcmls_refuses_group_info_extension_in_group_context` is ignored.
- Hardening, not RFC 9420 violations, each with an ignored test:
  - tmc/mls signs and adds a KeyPackage whose `extensions` holds a type
    its capabilities do not list (`KeyPackage.Sign`, `KeyPackage.Validate`
    at validate.go:26). §10 says "Extensions included in the extensions
    or leaf_node.extensions fields MUST be included in the
    leaf_node.capabilities field", but §10.1's receiver steps check only
    the leaf node's (through §7.3), which tmc/mls does. emls also admits
    such a KeyPackage on receipt (it refuses to build one).
    `tmcmls_refuses_key_package_extension_not_in_capabilities`.
  - tmc/mls verifies Ed25519 with `crypto/ed25519.Verify` (suite.go:367),
    which accepts the small-order identity key with the signature R =
    identity, s = 0 for every message, as RFC 8032 §5.1.7 does. A member
    adds a KeyPackage forged that way, with no private key. emls refuses
    that KeyPackage (its leaf signature).
    `tmcmls_refuses_small_order_signature_key`.
  - `Group.ProposeUpdate` (create.go:224) checks the new encryption key
    and the caller's possession of the signature key, but not the
    signature on the caller-made leaf, so it sends an Update every
    receiver must refuse (§7.3), the counterpart of OpenMLS #1981. emls
    caches such a proposal and leaves it out of its commit.
    `tmcmls_refuses_to_send_update_with_bad_leaf_signature`.
- Read in the source, not exercised: a resync's new leaf must meet "the
  same criteria as would the LeafNode in an Update for the removed leaf"
  (§12.4.3.2), which include §7.3's "encryption_key represents a
  different public key than the encryption_key in the leaf node being
  replaced". tmc/mls checks the identity (`externalProposalsOK`,
  external.go:171, through `Client.SameIdentity`, by default the
  credential's bytes; `tmcmls_refuses_resync_of_another_identity`
  passes), but compares the path's keys only with the tree after the
  Remove (treekem.go:248-261), so a resync may reuse the removed leaf's
  encryption key. Minor; emls's builder cannot produce such a commit.
- Checked in tmc/mls (4740c63) and correct: §7.6's ciphertext count at
  every UpdatePath node (treekem.go:302-309); §12.4.2's new-key checks,
  including the committer's old leaf key (treekem.go:243-261); the §12.2
  list rules, duplicate references included (validate.go:212-315); §12.4's
  path-required types (commit.go:151); the KeyPackage version (§10.1;
  `Validate` refuses any but 1.0, and the API takes a decoded
  KeyPackage, so the MLSMessage version check of §10 is the caller's);
  sorted unmerged leaves (§7.1); proposals bound to their epoch and
  bounded in number; a Welcome usable once (`Client.InitPriv` cleared);
  and the resync identity rule. Of the OpenMLS ordering findings, none
  applies: a commit returns a new `Group` and leaves the old one usable.
- ts-mls 2.0.0 agrees with emls in every scenario above. Its API leaves
  an outstanding Update proposal's new leaf key with the application
  (`createUpdateProposal` returns `newLeafKeypair`); a commit that
  includes the Update gives the proposer that leaf and blanks its direct
  path (§12.1.2), so the committer can encrypt a path secret to the new
  leaf key (§7.5): the proposer must install it with `updateLeafKey`
  before processing the commit, or decryption fails. The driver tries
  the commit with the new key and keeps the result only if the new tree
  carries it, else processes it with the old key. This is API usage,
  not a finding.

- mls-kmp 1.6.0 agrees with emls in every scenario above, and has
  neither of the MLSpp lineage's findings: a commit naming a proposal
  the member never received is refused (`MlsGroup.applyCommit` resolves
  each reference with `findPendingProposal` and throws "Commit references
  unknown proposal") and, as `applyCommit` runs inside `atomically`, the
  member stays in its epoch, as §12.4.2 requires; and a Remove proposal
  naming the receiving member is staged like any other
  (`receiveProposal` only checks that the leaf is not blank, §12.1.3),
  and the commit that removes the member comes back as an
  `AppliedCommit` with `removedSelf` set, after the commit's signature
  and membership tag (or decryption), its proposal list (§12.2) and its
  path's parent hash are checked; the confirmation tag, which needs the
  new epoch's key schedule, is not. mls-kmp keeps its own proposals when
  it sends them (`proposalMessage`), so its driver needs no delivery
  service echo.
- mls-kmp 1.6.0 keeps the key and nonce of each application message it
  encrypts (`MlsGroup.encrypt` stores them in `sentKeys`, up to 10,000,
  in memory only; `saveState` does not include them) until it opens that message itself
  (`openPrivateMessage` with `allowOwnSentKeys`) or the epoch ends, so
  that it can read the delivery service's echo. RFC 9420 §9.2 counts a
  key and nonce as consumed once "used to encrypt or (successfully)
  decrypt a message" and requires deleting them immediately.
  `mlskmp_deletes_sent_application_keys` has a member encrypt three
  messages and then handle an altered copy of each (its AEAD tag
  changed): a member that deleted the keys refuses each copy as a
  consumed generation, while 1.6.0 tries the kept key and fails the
  AEAD. The echo itself cannot tell, since a member may recognize it by
  its bytes. The test is ignored.
  Its own handshake messages are not kept that way: their echoes are
  recognized by their bytes (`sentProposalMessages`,
  `mergeIfOwnStagedCommit`).
- mls-kmp 1.6.0 exempts a member that a commit removes from the commit's
  PSK check, by design: a comment in `MlsGroup.validateProposalList`
  says it "need not hold its PSKs", and `applyCommit` skips the PSK
  secret when `removesUs`. The exemption is defensible, since a removed
  member cannot follow the key schedule or check the confirmation tag
  either, but RFC 9420 §12.4.2 lists the PSK check among the steps for
  processing any commit and makes no exception. A commit that removes
  the member and injects a PSK it lacks is therefore reported as
  `removedSelf`, while every remaining member refuses it. emls had the
  same exemption until this was found.
  `mlskmp_removed_member_refuses_commit_with_unknown_psk` reproduces it
  and is ignored; `mlskmp_remaining_member_refuses_commit_with_unknown_psk`
  checks a member who stays.
- Against draft-ietf-mls-extensions-11 §6.3.1, mls-kmp 1.6.0:
  - sends a SelfRemove in its policy's wire format
    (`buildSelfRemoveProposalMessage`), so as a PrivateMessage under the
    ciphertext policies, where the draft says "these proposals MUST be
    sent in an MLS PublicMessage". emls refuses such a message; mls-kmp
    accepts one, though the draft states the rule for the sender only.
  - with a Remove and a SelfRemove pending for one leaf, commits
    whichever arrived first (`selectProposalsForCommit`), where the
    draft makes the Remove invalid. Its receiver correctly refuses a
    commit carrying both.
  - refuses an external commit carrying a SelfRemove by reference ("An
    external commit cannot reference proposals"), which the draft
    allows and asks joiners to send. emls builds and accepts one.

  `mlskmp_sends_self_remove_as_public_message`,
  `mlskmp_refuses_self_remove_as_private_message`,
  `mlskmp_commits_self_remove_over_remove_of_same_leaf` and
  `mlskmp_accepts_external_commit_with_self_remove` show each and are
  ignored.
- mls-kmp 1.6.0 uses up a message's ratchet key before checking its
  AEAD (`openPrivateMessage`, `SecretTree.applicationKeyNonceForGeneration`).
  The sender data is keyed by the ciphertext's first KDF.Nh bytes, so
  anyone who sees a message can alter a later byte and deliver the copy
  first. mls-kmp then refuses the copy, and then the genuine message as
  already consumed. `mlskmp_tampered_copy_keeps_generation` asserts the
  robust behaviour, the genuine message still opening after the copy,
  and is ignored. RFC 9420 §9.2 lets a member delete values it has not
  consumed ("Members MAY keep unconsumed values around"), so this is a
  robustness weakness, not a violation.
- mls-kmp keeps no storage: a group is an in-memory object, `saveState()`
  returns one full snapshot that includes a staged commit, and commits
  apply all or nothing. Of the OpenMLS ordering findings
  (`docs/audit/ordering-openmls.md`), none of those about atomicity,
  stale merges, epoch binding, the §12.2 receive rules or own-message
  echoes applies to it.
Otherwise no protocol disagreement has been found in these scenarios.
Settings the tests adjust, none of them compliance issues:

- ts-mls caps a leaf's total lifetime at four months by default
  (`maximumTotalLifetime`), as §7.2 requires an application to choose
  some maximum, and checks its own leaves against the system clock. The
  driver lifts the cap and both sides use leaves valid from 0 to
  2^64 - 1, so no outcome depends on a clock.
- MLSpp reads the system clock in one place: `State::add_proposal`
  refuses to add an expired KeyPackage. It does not check lifetimes
  on receipt (a TODO in `State::valid(const LeafNode&)`; §7.3 only
  recommends the check). The driver gives every leaf MLSpp's default
  lifetime, 0 to 2^64 - 1, as emls's leaves have, so no outcome depends
  on a clock.
- tmc/mls reads the system clock when it commits: `Group.commit` checks
  the lifetimes of the KeyPackages its commit adds by value, and
  `Group.staged` (through `Group.usable`) those of Add proposals it
  commits by reference, as §7.3 and §12.2 require of a sender
  (create.go). It does not check lifetimes on receipt (`KeyPackage.Validate`
  with a zero time; §7.3 only recommends it). `mls.NewClient` stamps a
  KeyPackage's lifetime from the clock, so the driver builds its
  KeyPackages itself, each leaf valid from 0 to 2^64 - 1, as emls's
  leaves are, and no outcome depends on a clock. Its handshake wire
  format is a per-client setting (`Client.PublicHandshake`, encrypted by
  default), which the driver sets before each proposal or commit.
- mls-kmp reads the system clock in two places (`TimeUtils.now`). Each
  group's lifetime clock (`MlsGroup.clock`) defaults to it; the group
  uses it as a sender only, for the KeyPackages it adds (`proposeAdd`,
  `selectProposalsForCommit`, and `applyProposalList` when it is the
  committer), as §7.3 and §12.2 require, and does not check lifetimes on
  receipt (§7.3 only recommends it). The driver replaces that clock with
  a constant as soon as it holds a group (the property is marked
  `@InternalMlsApi`, for mls-kmp's own tests). And `buildLeafNode`
  stamps a KeyPackage-sourced leaf built without a lifetime with 84 days
  from the clock, backdated an hour: the driver passes a lifetime from 0
  to 2^64 - 1 to `createKeyPackage`, but `MlsGroup.create` takes none, so
  a creator's leaf carries a clock-derived lifetime until its first
  commit replaces it. emls does not check the lifetimes of a tree it
  joins (§7.3 recommends it), so in the external join into an mls-kmp
  group at epoch 0, the one scenario where emls sees such a leaf, no
  outcome depends on the clock. mls-kmp sends handshake messages as
  PublicMessages by default and accepts both; the driver chooses per
  proposal or commit.
- OpenMLS by default refuses handshake messages sent as PublicMessages (its
  `PURE_CIPHERTEXT` wire-format policy). RFC 9420 leaves this to the
  application; the tests use `MIXED_CIPHERTEXT`, so OpenMLS accepts emls's
  public commits and sends its own commits encrypted.
- A resync's new leaf must be acceptable to the application as the
  removed member's successor (RFC 9420 §12.4.3.2). OpenMLS 0.9.2 and
  0.10.0 leave the check to the application
  (`validate_external_commit`) and stage a resync whose new leaf presents
  another identity; emls runs the registry's `validate_successor`. The
  RFC leaves the rule to the application, so both conform; the test
  checks only that the staged commit shows an OpenMLS application what it
  needs to refuse it. OpenMLS builds a resync only for a joiner that keeps
  its signature key (it removes the leaf with that key); emls names the
  leaf in `ExternalJoinParams::resync`, so a migrating member can change
  keys. Each side accepts the other's resyncs.
- OpenMLS stamps KeyPackage lifetimes from the system clock, and mls-rs
  checks lifetimes against it unless given a time. emls never reads a clock:
  the mls-rs tests pass a fixed time to both sides, and the OpenMLS tests
  turn off emls's lifetime check.
- SemiPrivateMessage encodings the draft leaves open (the nonce in
  `partial_context_hash` as `opaque<V>`, an unlabelled hash for
  `ExternalReceiverRef`, `external_receivers` as an `app_data_dictionary`
  component, and 0x0011 inside `FramedContentTBS`) follow another
  implementation's reading;
  `crates/emls-semiprivate` documents them. They are interpretations, not
  disagreements, and need confirming against the draft's next revision.
- Targeted messages: OpenMLS 0.9.2 (and MarkAtwood/openmls rev 1b4b64a)
  implements draft-ietf-mls-targeted-messages-01's HPKE encryption, not
  -02's. Draft-02 carries the recipient and sender leaf
  indices in the HPKE info (`TargetedMessageContext`) and uses
  `authenticated_data` as the HPKE AAD; draft-01 has an empty info context
  and the encoded `TargetedMessageTBM` as AAD. Everything else matches.
  Its known-answer vectors (`test_vectors/targeted-messages.json`) are
  therefore draft-01 messages. emls sends -02 and also reads -01
  (`emls_targeted::open_revision`); both the draft-01 vectors and
  draft-02's own Appendix A vectors are checked in
  `crates/emls-targeted/tests/vectors.rs`. OpenMLS 0.10.0 implements
  -02 and interoperates with emls (`openmls010/tests/targeted.rs`).
- did:webvh code points: draft -01's IANA section suggests credential type
  0x0008 to IANA but says implementations use 0xF013 until a value is
  assigned. emls-didwebvh defaults to 0xF013 for both the credential
  and the `did_webvh_heads` component (`CodePoints::DRAFT`), and
  `CodePoints` also takes 0x0008. The draft now says the interim
  credential type is 0xF013 and that 0x0008 is not used before IANA
  assigns it.
- SelfRemove code points: OpenMLS 0.9.2 uses the draft's suggested 0x000a;
  mls-rs 0.58 uses the private-use 0xF003, behind its
  `self_remove_proposal` feature, so the two do not interoperate on
  SelfRemove. emls uses 0x000a.
- External commits by reference: RFC 9420 §12.4.3.2 forbids an external
  commit from naming proposals by reference, and emls accepted such
  commits until this was found while adding SelfRemove, which
  draft-ietf-mls-extensions-11 exempts.
- Safe Application Interface labels: OpenMLS 0.9.2 (feature
  `extensions-draft`) builds `ComponentOperationLabel` with base label
  `"Application"`, the value before draft-ietf-mls-extensions-09 renamed it
  to `"MLS Component"`; emls follows -11, so the two do not agree on safe
  encryption or signatures, and `safe_encryption_agrees` is ignored under
  0.9.2. OpenMLS 0.10 uses `"MLS Component"` (#2291), and the test passes
  in `openmls010/`. Both prefix the encoded label with
  `"MLS 1.0 "`, as RFC 9420's labeled operations do (OpenMLS notes the
  draft is imprecise here, mls-extensions issue 79).
- AppAck: OpenMLS 0.9.2 (feature `extensions-draft`) defines an `AppAck`
  whose `MessageRange.sender` is a `KeyPackageRef`, as in early drafts
  where AppAck was its own proposal type; draft-ietf-mls-extensions-11
  carries it in an AppEphemeral proposal with a `uint32` sender, the
  sender's leaf index. OpenMLS does not use the structure, so there is
  nothing to run against; emls follows -11. Neither OpenMLS nor mls-rs
  0.58 implements multi-credentials or content advertisement.
- Post-quantum KEM key derivation: OpenMLS 0.9.2 takes HPKE from
  hpke-rs 0.7, which derives an ML-KEM or X-Wing key pair from the seed
  `SHAKE256(ikm)`. draft-ietf-hpke-pq, cited by
  draft-ietf-mls-pq-ciphersuites-09, specifies
  `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk)`, as emls and
  hpke-rs 0.8 implement it, and emls passes the draft's vectors. Every
  path secret, and so every Welcome, depends on it, so OpenMLS 0.9.2 and
  emls cannot share a PQ group as specified; the interop test swaps in
  hpke-rs 0.7's derivation on the emls side to check the rest. OpenMLS's
  code points (0x004E, 0x004F, 0x0050-0x0052, 0x0042, 0xF042, 0x0907)
  are also not -08's (0x0010-0x0017, 0x0020-0x0022). OpenMLS 0.10.0, the
  release of 2026-12-22, fixes both: `openmls_rust_crypto` 0.7.0 takes
  hpke-rs 0.8, and the code points are the ones -08 assigned and -09
  keeps. In `openmls010/` emls
  shares groups with it in all eight suites as specified, with no
  stand-in derivation: `Legacy` is compiled out under the
  `openmls-0-10` feature and the emls side is `RustCryptoProvider`.
  openmls#2282 asked for the old derivation to stay on the shipped code
  points, with the labelled one behind new ones; 0.7.0 ships no such
  opt-out, so the labelled form is what the published points compute.
  ts-mls 2.0.0's X-Wing, `@hpke/hybridkem-x-wing` 0.7.1, derives keys the
  same way as hpke-rs 0.7, so it cannot share a PQ group with emls as
  specified either; its code points are 0xf007-0xf018. bcmls 1.87
  derives keys as the draft does and shares groups with emls in all
  eleven suites, under code points 0xf001-0xf00b.

- mls-rs 0.58's `Group::branch` and `ReinitClient::commit` take a
  timestamp but do not pass it to the commit that adds the new group's
  KeyPackages (`mls-rs/src/group/resumption.rs:272-278`), which then
  checks their lifetimes against the system clock (`MlsTime::now()`,
  `mls-rs/src/group/commit.rs:521`). RFC 9420 §7.2 leaves the clock to the
  application, so this is an API defect, not a deviation; but a caller
  that supplies its own time, as these tests do, gets KeyPackages refused
  or accepted by a clock it did not choose. The tests work around it by
  giving the emls KeyPackages those commits add a lifetime that also
  covers the real time (`Emls::outlive_the_clock`). A draft upstream
  issue, not filed:

  > **`branch` and `ReinitClient::commit` ignore their timestamp when
  > validating KeyPackages.** `Group::branch(.., timestamp)` and
  > `ReinitClient::commit(.., timestamp)` set the timestamp on the
  > `GroupBuilder` but build the commit that adds the KeyPackages without
  > `commit_time`, so `commit_internal` validates the KeyPackage lifetimes
  > with `MlsTime::now()` (resumption.rs, `ResumptionGroupBuilder::create`;
  > commit.rs `commit_internal`). With a timestamp outside a KeyPackage's
  > lifetime the call succeeds or fails by the system clock instead.
  > Passing the builder's `now_time` to `commit_builder().commit_time(..)`
  > in `ResumptionGroupBuilder::create` would fix it.

- mls-rs 0.58's `EncryptionOptions::padding_mode` is a public field of
  type `PaddingMode`, a public enum in the private module `group::padding`
  that no path re-exports, so a caller can keep the default
  (`StepFunction`) but cannot choose `Padme` or `None`. Not an RFC 9420
  matter (§6.3.1 leaves padding to the sender). A draft upstream issue,
  not filed:

  > **`PaddingMode` cannot be named outside the crate.**
  > `EncryptionOptions::new(encrypt_control_messages, padding_mode)` takes
  > a `PaddingMode`, but `mls_rs::group::padding` is `pub(crate)` and the
  > type is not re-exported, so only `EncryptionOptions::default()`'s
  > `StepFunction` is reachable. Re-exporting it, for example from
  > `mls_rs::mls_rules`, would let applications pick `Padme` or `None`.

- Every scenario of `interop/mls-rs` passes: no disagreement with mls-rs
  0.58 on RFC 9420 was found in PSKs, branching, ReInit with a suite
  change, external proposals, proposals by reference, custom proposals and
  extensions, encrypted handshakes, padding, out-of-order and late data,
  large and truncated trees, concurrent commits, resync, Welcome variants,
  GREASE or X.509 credentials.

## WG interop framework (`grpc/`)

`grpc/` runs emls in the MLS WG interop framework (mlswg/mls-implementations,
at the commit the fetch script pins). `emls-interop-client` serves the
framework's `MLSClient` gRPC service, and the framework's Go test runner
drives it through every script config. `cargo test` there runs emls
against itself in every config. It needs Go and protoc, and fails without
them. `grpc/run.sh` also builds mls-rs 0.58.0's harness and OpenMLS
0.9.2's interop client from pinned commits and runs the mixed matrix.
The client offers all seven RFC 9420 suites; mls-rs's harness offers the
same seven, so suites 4, 5 and 6 are crossed with mls-rs there, and
OpenMLS's client offers 1, 2 and 3.
- Against mls-rs, every script both sides implement passes in every
  suite, except `branch/with_extensions` when emls creates the branch:
  mls-rs refuses a branch whose group context extensions differ from the
  old group's, a check RFC 9420 §11.3 does not list.
- Against OpenMLS, every script its client implements passes, except
  PreSharedKey proposals from external senders, which OpenMLS refuses
  against RFC 9420 §12.1.8. OpenMLS 0.10's changelog says it now accepts
  them (#2127); `run.sh` still pins 0.9.2's client, so this is unchecked.

The framework found one emls bug, now fixed: a reinit PSK's nonce was
sized for the old group's suite, not the new one's (§8.4); and one gap,
now closed: PSKs in an external commit. See `grpc/README.md` for the full
results and the harness bugs found in the runner, mls-rs and OpenMLS.
