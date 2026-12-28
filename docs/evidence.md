# Is emls real? The evidence

This page collects what has been checked about emls, with the numbers and
the command that reproduces each. It links to the documents with the
detail. It is written for someone deciding whether to spend time on emls,
so the losses and gaps are here too.

The short version: emls is a pre-release RFC 9420 implementation. It runs
every MLS working-group test vector in all seven RFC 9420 cipher suites,
interoperates with seven other implementations plus the working group's
gRPC harness, and maps each normative sentence of the RFC to a check and a
test. Nobody outside the project has audited it, it does more CPU work
than mls-rs in small groups, and its fuzzing campaigns have been short.

The test and interop counts on this page were taken on 2026-12-10, with
emls's code at commit `4a245d8`, and partly again on 2026-12-11, as the
sections say; the benchmark section says where its
numbers come from. Commands are run from the repository root, after
`scripts/fetch-test-vectors.sh` (which clones and pins the test data).

## Working-group test vectors

All sixteen files of the MLS WG test vectors (mlswg/mls-implementations,
pinned at 2034fe7) run in `cargo test`, with no case skipped and no test
ignored. 785 cases in all, by cipher suite:

| Suite | Cases |
|---|---|
| 1 (X25519, AES-128-GCM, Ed25519) | 71 |
| 2 (P-256, AES-128-GCM) | 65 |
| 3 (X25519, ChaCha20-Poly1305, Ed25519) | 65 |
| 4 (X448, AES-256-GCM, Ed448) | 65 |
| 5 (P-521, AES-256-GCM) | 65 |
| 6 (X448, ChaCha20-Poly1305, Ed448) | 65 |
| 7 (P-384, AES-256-GCM) | 65 |
| no suite (codec, tree math, messages) | 324 |

Suite 1 has six more because `tree-operations` (5 cases) and
`passive-client-random` (1) exist only for it.

```sh
jq -r '.[] | .cipher_suite // "-"' testdata/mls-implementations/test-vectors/*.json | sort | uniq -c
```

The tests that load them are in `crates/emls/tests/` (`tree_math`,
`secret_tree`, `messages`, `passive_client`, `protection`, `treekem`,
`ratchet_tree`, `ratchet_tree_checks`, `welcome`, `key_schedule`),
`crates/emls-crypto-rustcrypto/tests/crypto_basics.rs` and
`crates/emls-codec/tests/vectors.rs`. The passive-client tests assert the
number of cases they ran (56, 91 and 1). The RustCrypto backend also runs
NIST ACVP vectors for ML-KEM and ML-DSA, the draft-ietf-hpke-pq vectors
and RFC 9180's DHKEM(X448) vectors; see
[`docs/threat-model.md`](threat-model.md) §7.1.

### What the vectors' ECDSA signatures look like

The vectors are not signed with the low `s`. At the pin, 567 of the 1203
distinct ECDSA signatures in them carry `s > n/2` — 47%, which is what a
signer that does not normalize produces. This is why emls signs with the
low `s` but does not refuse a high one when verifying: making the
backend's ECDSA verification strict fails seven tests, over
`crypto-basics`, `message-protection`, `welcome`, `tree-validation` and
both `passive-client` files.
[`docs/threat-model.md`](threat-model.md) §6.2 says what that costs, and
`emls-crypto-rustcrypto/tests/ecdsa_low_s.rs` keeps a check that the
constraint still binds.

Signatures are found by scanning each case's hex fields for a DER
`SEQUENCE` of two `INTEGER`s preceded by its MLS `opaque<V>` length, and
counted once per `(suite, signature)`:

```python
import json, glob
N = {2: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
     5: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
     7: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973}
SIZE = {2: 32, 5: 66, 7: 48}

def der(b, i):                      # SEQUENCE of two positive INTEGERs at b[i:]
    if i + 2 > len(b) or b[i] != 0x30: return None
    if b[i + 1] & 0x80:
        if b[i + 1] != 0x81 or i + 3 > len(b): return None
        ln, hdr = b[i + 2], 3
    else:
        ln, hdr = b[i + 1], 2
    end, j, out = i + hdr + ln, i + hdr, []
    if end > len(b): return None
    for _ in range(2):
        if j + 2 > end or b[j] != 0x02 or b[j + 1] == 0: return None
        v = b[j + 2:j + 2 + b[j + 1]]
        if len(v) != b[j + 1] or v[0] & 0x80: return None
        if v[0] == 0 and (len(v) < 2 or not v[1] & 0x80): return None
        out.append(int.from_bytes(v, 'big')); j += 2 + b[j + 1]
    return (*out, end - i) if j == end else None

def blobs(x):
    if isinstance(x, str):
        try: yield bytes.fromhex(x)
        except ValueError: pass
    elif isinstance(x, dict):
        for v in x.values(): yield from blobs(v)
    elif isinstance(x, list):
        for v in x: yield from blobs(v)

seen = {}
for f in glob.glob('testdata/mls-implementations/test-vectors/*.json'):
    d = json.load(open(f))
    for case in (d if isinstance(d, list) else [d]):
        cs = case.get('cipher_suite')
        if cs not in N: continue
        for b in blobs(case):
            for i in range(len(b)):
                p = der(b, i)
                if not p: continue
                r, s, total = p
                if not (0 < r < N[cs] and 0 < s < N[cs]): continue
                if not (2 * SIZE[cs] + 4 <= total <= 2 * SIZE[cs] + 9): continue
                if i < 2: continue
                hdr = (b[i - 2] << 8) | b[i - 1]     # the opaque<V> length
                if hdr >> 14 == 1 and hdr & 0x3fff == total:
                    seen[cs, b[i:i + total]] = s > N[cs] // 2
print(sum(seen.values()), 'high of', len(seen))
```

The three `crypto-basics` `sign_with_label` signatures are not in that
count: they are bare hex, with no length prefix to match. One of the
three, P-384's, carries the high `s`.

The scan sees only what is in the clear, so it is a floor. A `GroupInfo`
signature travels inside an encrypted `Welcome`, and a signature inside
a `PrivateMessage` is likewise out of reach, while a client replaying
the vectors decrypts both and verifies them. That is the likely reason
Ronald Peters reports 481 distinct high-`s` signatures from replaying
the `welcome`, `tree-validation` and `passive-client` vectors where this
scan finds 397 in the same three: his count is of signatures a verifier
meets, this one of signatures a reader can see. His other figure, 5 of
the 9 that can be checked standalone — 1 of 3 in `crypto-basics` and 4
of 6 in `message-protection` — this reproduces exactly.

Test vectors check that emls computes the same bytes as the
implementations that generated them. They do not check that emls refuses
what it must refuse; the next two sections cover that.

## RFC 9420 conformance matrix

[`docs/conformance.md`](conformance.md) takes every sentence of RFC 9420
with an uppercase MUST, SHALL, REQUIRED or SHOULD (and their negations),
plus the unkeyworded processing steps of §12.4.2 and §12.4.3.1, and names
the code that enforces each and a test that fails if the check is removed.
Part 2 does the same for draft-ietf-mls-extensions-11.

| Status | RFC 9420 | of which bind the client | Extensions draft |
|---|---|---|---|
| Enforced and tested | 202 | 194 | 38 |
| Enforced, no test | 2 | 2 | 0 |
| Partial | 1 | 1 | 0 |
| Not enforced | 0 | 0 | 0 |
| Not emls's to enforce | 45 | 11 | 8 |
| Total | 250 | 208 | 46 |

The 45 rows that are not emls's to enforce mostly bind the application,
the delivery service, the crypto backend or IANA. The matrix was written
against commit `62c4c8a`; it is maintained by hand, so a newer check may
be missing from it, and a row's test can be weaker than its status
suggests. Spot-check a few rows before relying on it.

```sh
awk -F' \\| ' '/^## Part 1/{p="RFC"} /^## Part 2/{p="draft"} /^\| X?§/{print p, $6}' docs/conformance.md | sort | uniq -c
```

(The six "see sub-rows" lines that command also prints are parents of
lettered rows and are not counted.)

## Interoperability

Agreement with yourself proves little. emls is tested in-process against
seven other implementations, exchanging only encoded MLS messages, and
after every step every member must agree on the epoch, the epoch
authenticator and an exporter value. When two implementations disagree,
the RFC text decides; the findings, on both sides, are in
[`interop/README.md`](../interop/README.md).

### In-process tests

Each directory under `interop/` is its own cargo workspace. The common
scenarios, in suite 1: emls creates a group the other side joins by
Welcome; the other side creates one emls joins; both commit with paths,
send data and remove each other; each side joins the other's group by
external commit.

| Peer | Version | Beyond the common scenarios | Passed | Ignored |
|---|---|---|---|---|
| mls-rs | 0.58 (RustCrypto) | Suites 2, 3, 7; PSKs, branch, ReInit with a suite change; external proposals both ways; proposals by reference; custom proposals and extensions; encrypted handshakes, padding, out-of-order and late data; a 51-member group with mass removes and tree truncation; concurrent commits; resync; GREASE; X.509 | 29 | 0 |
| OpenMLS | 0.9.2 | SelfRemove; migrating a member from OpenMLS (resync); the exporter tree; the eight post-quantum suites both implement, with 0.9.2's pre-draft KEM key derivation swapped in on the emls side | 12 | 1 |
| OpenMLS | 0.10.0 | The same tests, with the post-quantum suites as the drafts specify them | 16 | 0 |
| Bouncy Castle (Java) | 1.87 | All eleven post-quantum suites, on Bouncy Castle's own primitives; the member check of branch and ReInit joins | 8 | 0 |
| ts-mls (TypeScript) | 2.0.0 | Proposals by reference both ways; its X-Wing suite | 4 | 0 |
| MLSpp (C++) | commit `fc724c3` | Suites 4 and 6 (X448, Ed448); commits naming proposals the member never received; the member check of branch and ReInit joins | 11 | 0 |
| tmc/mls (Go) | commit `4740c63` | Suites 4 and 6; external PSKs; resync; altered and replayed messages | 13 | 9 |
| mls-kmp (Kotlin) | 1.6.0 | Resync; altered messages; SelfRemove | 6 | 7 |

Counted on 2026-12-10 by running `cargo test` in each directory (the
counts are the sums of its `test result` lines); mls-rs, OpenMLS 0.10,
Bouncy Castle and MLSpp were counted again on 2026-12-11. `scripts/interop.sh`
runs them all, with fmt and clippy. Not counted above: the opt-in
`awslc` tests against mls-rs on AWS-LC (5 tests, suites 1, 2, 3, 5
and 7; `cargo test --features awslc --test awslc` in `interop/mls-rs`).

Every ignored test asserts the RFC behaviour that the other
implementation lacks, and names the section it departs from; each is
written up in `interop/README.md`'s Findings. The one ignored against
OpenMLS 0.9.2 is SafeEncryptWithLabel, where 0.9.2 uses a label the
extensions draft has since renamed; it passes against 0.10.

What these tests found, adjudicated against the RFC: three emls bugs
(an external commit naming proposals by reference was accepted; a
reinit PSK nonce was sized for the old suite; a removed member skipped
the PSK check), all fixed; and departures in other implementations, some
reported upstream (bcgit/bc-java#2596 and #2597, cisco/mlspp#482) and
fixes sent as pull requests to tmc/mls and mls-kmp.

Coverage is uneven. mls-rs gets the deepest testing; MLSpp, Bouncy
Castle, ts-mls and mls-kmp get the common scenarios plus a few targeted
tests; the X448 and P-521 suites are crossed only with MLSpp and tmc/mls
in-process and with mls-rs (P-521 on AWS-LC, and all three in the gRPC
matrix below). Bouncy Castle's MLS appears to be a port of MLSpp, so the
two are one lineage rather than two independent checks.

### The working group's gRPC harness

`interop/grpc/` runs emls in the MLS WG interop framework: emls serves the
framework's `MLSClient` gRPC service and the framework's own Go test
runner drives it through every script of its eight configs (40 scripts:
Welcome joins, application data, every commit type, external joins,
external proposals, ReInit, branching, and a long random script). The
peers are mls-rs 0.58.0's harness (on OpenSSL) and OpenMLS 0.9.2's
interop client, built from pinned commits. Every assignment of the two
implementations to a script's actors is run, in every suite both offer,
with handshakes both public and encrypted.

| Pairing | Suites crossed | Runs with both sides acting | Passed |
|---|---|---|---|
| emls alone | 1 to 7 | 560 | 560 |
| emls + mls-rs | 1 to 7 | 12166 | 11942 |
| emls + OpenMLS | 1 to 3 | 5214 | 2406 |

Against mls-rs every run passes except one script,
`branch/with_extensions`, when emls creates the branch (224 runs, the
same in every suite): mls-rs refuses a branch whose group context
extensions differ from the old group's, a check RFC 9420 §11.3 does not
list; the WG's own script expects it to work. Suites 4, 5 and 6 (X448
and P-521) pass against mls-rs exactly as suites 1, 2, 3 and 7 do.
Against OpenMLS the failures are almost all RPCs its interop client does
not implement (GroupContextExtensions proposals, ReInit, branching,
external signers), plus a bug in that client; the one protocol
disagreement is that OpenMLS 0.9.2 refuses PreSharedKey proposals from
external senders, which RFC 9420 §12.1.8 allows. The per-script table
and the adjudication of each failure are in
[`interop/grpc/README.md`](../interop/grpc/README.md).

```sh
interop/grpc/run.sh emls emls+mls-rs emls+openmls   # needs Go, protoc, OpenSSL headers; over an hour
cat interop/grpc/results/summary.txt
```

`cargo test` in `interop/grpc` runs the emls-alone column (the long
random script in suite 1 only) and asserts its counts.

## Fuzzing

Seven cargo-fuzz targets in [`fuzz/`](../fuzz):

| Target | What it checks |
|---|---|
| `decode` | Arbitrary bytes never panic the decoder, and whatever decodes re-encodes to exactly the input (the encoding is canonical): messages with no add-on and with emls-extensions, emls-semiprivate, emls-targeted and emls-ratchet-tree-options registered, and the structures add-ons carry in opaque fields, X.509 and did:webvh credentials included. A decoded ratchet tree is also loaded and validated. |
| `process` | A member processing a corrupted message never panics; it refuses the message and stays unchanged, or the corruption did not change the decoded message. |
| `hub` | A hub validating a corrupted message never panics, and accepts a PublicMessage only if its content and signature are unchanged. |
| `welcome` | Joining from a corrupted Welcome never panics, and an accepted Welcome yields exactly the group the original does. |
| `parts` | Loading a group from arbitrary stored parts never panics, and a state that loads round-trips through its parts. |
| `didwebvh` | emls-didwebvh-verify never panics on an arbitrary did:webvh log and witness file (its JSON, JCS, base58 and proof handling). |
| `group` | Random histories of two to six members and a hub behind a simulated delivery service that reorders, delays, duplicates and drops messages, with concurrent commits, restarts from storage and two-phase transactions. After every operation: no panic, every member and the hub agree on the group context, tree, epoch authenticator, exporter and member list, a refusal changes nothing, a member rebuilt from what it persisted equals the live one, and application data opens with the sender, epoch and generation that were sent. |

```sh
./scripts/fuzz.sh 60        # every target for 60 s each; needs nightly and cargo-fuzz
```

Every target but `process`, `hub` and `welcome`, which mutate the
fixture's valid messages, starts from curated seeds in `fuzz/seeds/`:
valid stored parts, messages and a ratchet tree from the fixture, and the
DIF did:webvh logs. The fuzz crate's tests, which `scripts/check.sh`
runs, check that the seeds are current and reach what their target is
for.

The first runs found three emls defects (an unchecked protocol version, a
stored tree size trusted before allocation, and a wrong expectation about
hub confirmation tags), each now fixed with a regression test. Be clear
about the limits: campaigns so far have been minutes per target, not
days; run durations and coverage are not recorded; there is no OSS-Fuzz
or continuous fuzzing; and every group the targets build uses cipher
suite 1 only.

## Benchmarks

[`bench/`](../bench) runs emls, OpenMLS 0.9.2 and mls-rs 0.58 (on
RustCrypto, and on AWS-LC) through the same operations at 2 to 1,000
members, one thread each, and measures time, instructions retired
(callgrind), allocation, peak heap and bytes written to storage. The
numbers below are copied from [`bench/README.md`](../bench/README.md),
which says which run and which emls commit each table comes from. The
time medians there were taken on a shared, loaded machine and moved by
up to 2x between neighbouring rows, so the instruction counts are the
CPU comparison to read. Work on emls's commit path and heap is ongoing;
`bench/README.md` is the place for the current run.

```sh
cd bench && ./run.sh        # about 25 minutes; needs valgrind for the instruction counts
```

Instructions per operation at 1,000 members, in millions (all on
RustCrypto primitives unless marked):

| Operation | emls | OpenMLS | mls-rs | mls-rs (AWS-LC) |
|---|---|---|---|---|
| encrypt a message | 0.58 | 0.79 | 12 | 12 |
| decrypt a message | 0.50 | 0.76 | 12 | 12 |
| commit | 1078 | 1228 | 1109 | 617 |
| process someone else's commit | 36 | 139 | 44 | 39 |
| add a member | 1137 | 1272 | 1123 | 627 |
| join from a Welcome | 546 | 614 | 534 | 597 |

mls-rs's message cost is the cost of persisting: it re-encodes and writes
the whole group after each message. Storage and memory at 1,000 members:

| | emls | OpenMLS | mls-rs |
|---|---|---|---|
| bytes written per message | 39 B | 23 to 25 kB | 341 kB |
| bytes written per commit | 2.6 kB | 1.81 MB | 376 kB |
| one member's group in storage | 183 kB | 972 kB | 341 kB |
| bytes allocated per commit | 3.9 MB | 15.8 MB | 13.5 MB |
| one member's group in memory, loaded | 470 kB | 727 kB | 1.15 MB |

Where emls loses:

- **Small groups, CPU.** At two members emls retires 13% more
  instructions than mls-rs to commit (4.33 M against 3.86 M), 14% more to
  process a commit and 28% more to add a member; at ten members 2%, 9%
  and 13%. Most of it is fixed work: emls verifies the signatures its
  signer returns before sending them, which mls-rs does not.
- **Join** at two members: mls-rs is 24% cheaper.
- **AWS-LC.** mls-rs on AWS-LC commits and adds in about half emls's
  instructions or less, at every size. emls has no AWS-LC backend yet.
- **Allocation.** At two members mls-rs allocates less than emls to add a
  member (75 kB against 80 kB).
- **Threads.** OpenMLS, and mls-rs with its default `rayon` feature,
  encrypt a large commit's path secrets on several threads, so on a
  multi-core machine they can finish a large commit sooner for the same
  work. emls stays on one thread by design. The benchmark pins every side
  to one thread, so it does not show this.

From 100 members up, emls commits, adds and processes commits within 3%
of mls-rs on RustCrypto or better. That is recent: until the tree-hash
cache and the X25519 encapsulation change (both in `bench/README.md`'s
work counts), emls retired 18 to 36% more than mls-rs to commit or add.

## Security status

emls has **not been audited**. No external review of the code or the
design has taken place; an audit is tracked but not scheduled. Most of
the code, tests and documentation were written by AI coding agents
directed by the maintainer, without an independent human review of every
line. There is no continuous integration: `scripts/check.sh` and
`scripts/fuzz.sh` are run by hand.

The post-quantum suites are the one part of emls whose wire format is
not yet fixed. draft-ietf-mls-pq-ciphersuites is at -09 and its code
points are settled (IANA review “IANA OK - Actions Needed”,
2026-12-23), but it defines no key derivation: it defers the KEMs to
draft-ietf-hpke-pq, at -05 with no shepherd and no ballot, whose seed
length already changed once. The RFC 9420 suites, 0x0001 to 0x0007, are
not affected. Checked 2026-12-25; see
[`docs/threat-model.md`](threat-model.md) §5.7.

[`docs/threat-model.md`](threat-model.md) says what emls defends against
(network and delivery-service attackers, malicious members, external
joiners, removed members, malformed input), what it leaves to the caller
(the random source, storage that rolls back, credential validation, the
clock), what it does not try to do (constant-time code beyond what the
RustCrypto crates give, side channels, metadata privacy), and the known
limitations. [`SECURITY.md`](../SECURITY.md) says how to report a
vulnerability.

## Reproducing everything

| What | Command |
|---|---|
| Fetch the pinned test data | `./scripts/fetch-test-vectors.sh` |
| Unit tests, WG vectors, no_std and wasm builds, docs, `cargo deny` | `./scripts/check.sh` |
| In-process interop against the seven implementations, and the gRPC client against itself | `./scripts/interop.sh` |
| The gRPC matrix with mls-rs and OpenMLS | `interop/grpc/run.sh emls emls+mls-rs emls+openmls` |
| Fuzzing | `./scripts/fuzz.sh [seconds]` |
| Benchmarks | `cd bench && ./run.sh` |
