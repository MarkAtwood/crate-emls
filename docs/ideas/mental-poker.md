# Mental poker over an MLS group

Status: idea. Code points are from the table in [README.md](README.md).
[baize-over-mls.md](baize-over-mls.md) applies this to a whole game
engine; this note is the cryptographic layer underneath.

## Problem

Card games with hidden information (poker, bridge, hearts, rummy) need
a shuffled deck that no player knows the order of, cards dealt so that
only their holder sees them, and public reveals that everyone can check.
Online, a server does this and everyone trusts it. "Mental poker" is the
problem of doing it among the players alone, with no trusted dealer.

MLS does not solve mental poker. It supplies the setting the protocols
in the literature assume and usually leave abstract: an authenticated
broadcast channel among a known set of players. This note says what
MLS gives, what card cryptography is needed on top, and what the
smallest useful add-on crate (`emls-cardgame`) would expose.

## History, briefly

**Shamir, Rivest and Adleman (1979)** introduced the problem and a
two-player protocol based on commutative encryption: Alice encrypts each
card under her key and shuffles; Bob picks cards, encrypts some under
his key, and the two strip their layers in turn. With an exponentiation
cipher (`E_k(m) = m^k mod p`) encryption commutes. The scheme is
elegant and leaky: **Lipton (1981)** observed that exponentiation
preserves whether a value is a quadratic residue mod p (for the odd
exponents the scheme needs), so if the card encodings differ in
quadratic residuosity, an encrypted card reveals one bit about which
card it is. Fixes (encoding all cards as residues) exist, but the
scheme also offers no way to prove a step was done correctly; cheating
shows up, if at all, only when keys are revealed at the end.
Coppersmith (1985) gave further attacks on careless instantiations.

**The modern approach** replaces commutative encryption with
**ElGamal over a prime-order group** (an elliptic-curve group in
practice), which is re-randomizable and has a natural threshold form,
and adds zero-knowledge proofs to every step:

- **Joint key generation.** Each player i picks `x_i`, publishes
  `h_i = x_i·G` with a proof of knowledge of `x_i`; the joint public key
  is `H = Σ h_i`. Nobody knows `Σ x_i`. (Pedersen 1991 gives a threshold
  version; Gennaro, Jarecki, Krawczyk and Rabin 1999 showed its key can
  be biased by a participant and gave a fix. For encryption keys the
  bias is usually tolerable; I have not checked whether it matters for
  a card game.)
- **Verifiable shuffles.** A player re-randomizes every ciphertext
  (`(a, b) -> (a + r·G, b + r·H)`) and permutes them, then proves in
  zero knowledge that the output is a re-encrypted permutation of the
  input without revealing the permutation. Neff (CCS 2001) gave an
  efficient proof with size linear in the deck; Bayer and Groth
  (EUROCRYPT 2012) reduced the proof size to roughly the square root of
  the deck size; Terelius and Wikström (2010) is another line, used in
  Verificatum.
- **Threshold decryption with proofs.** To decrypt `(a, b)`, each player
  publishes a share `d_i = x_i·a` with a **Chaum-Pedersen** proof (CRYPTO
  1992) that `log_G(h_i) = log_a(d_i)`, so a wrong share is caught and
  attributed at once. The card is `b - Σ d_i`.

**Barnett and Smart, "Mental Poker Revisited" (2003)** put these pieces
together as a card-game framework: a key protocol, masking, shuffling,
dealing to one player, opening publicly, all with proofs. Most later
systems, including the Rust library mentioned below, follow its shape.

## What MLS supplies

- **Authenticated broadcast.** Every application message is signed by
  its sender's leaf key and encrypted to the group. A player cannot deny
  having sent a shuffle, and the delivery service cannot alter one.
- **Agreed membership and identity.** The tree and credentials say who
  the players are; the GroupContext can hold the table's parameters.
- **Confidentiality from outsiders.** The delivery service sees sizes
  and timing, not cards or proofs.
- **Total order for handshake messages.** Commits are totally ordered,
  so anything put in a commit (AppEphemeral, AppDataUpdate) is agreed.
  Application messages are not ordered across senders; the game
  supplies its own order (below).
- **Dispute evidence**: signed messages. A player keeps another's
  signed shuffle or share with `Group::application_evidence` and shows
  it to an arbiter (or a settlement signer, see zcash-settlement.md),
  who checks it with `protect::verify_application_evidence`.
- **Shared randomness**, through [shared-random-coin.md](shared-random-coin.md),
  for seat order and dealer choice. The shuffle itself needs no coin.
- **Targeted delivery** through `emls-targeted`, for the few values that
  must reach one player only.

## What MLS does not supply

All the card cryptography: the group arithmetic, ElGamal, shuffle
proofs, decryption proofs, key generation. These are separate
primitives on a separate group, with nothing to do with the MLS cipher
suite. emls's `SuiteOps` exposes hashes, KDFs, AEAD, HPKE and
signatures; it has no prime-order group operations and should not grow
them for this.

## The primitive set

The smallest useful `emls-cardgame` crate, as operations. Notation: `G`
the group generator, `H` the joint key, `Ct = (a, b)` an ElGamal
ciphertext, `M_c` the group element encoding card c.

| Operation | Input | Output | Proof |
|---|---|---|---|
| `key_share` | rng | secret `x_i`, public `h_i` | Schnorr proof of knowledge of `x_i` |
| `verify_key_share` | `h_i`, proof | ok | - |
| `joint_key` | all `h_i` | `H` | - |
| `encode_deck` | deck size, label | `M_0 .. M_{n-1}` (hash-to-group) | - (public, deterministic) |
| `open_deck` | encodings | `(0, M_c)` for each card | - (public) |
| `shuffle` | `H`, deck, rng | deck', proof | shuffle argument |
| `verify_shuffle` | `H`, deck, deck', proof | ok | - |
| `decrypt_share` | `x_i`, `Ct`, rng | `d_i`, proof | Chaum-Pedersen |
| `verify_share` | `h_i`, `Ct`, `d_i`, proof | ok | - |
| `unmask` | `Ct`, all shares | card index | - |
| `verify_transcript` | the hand's messages | outcome or the first faulty step and its sender | - |

Card operations are compositions:

- **Encrypt the deck:** `open_deck` then each player's `shuffle` in seat
  order. After the first shuffle every card is a real encryption under
  `H`.
- **Deal to one player P:** every other player publishes `decrypt_share`
  for P's cards. P adds its own share privately and unmasks. Broadcasting
  the others' shares is safe, since without `x_P` they decrypt nothing.
- **Reveal publicly:** every player publishes a share.
- **Show a card to one player Q** (Clue, a challenge): the holder sends
  its own share, with proof, to Q only, through `emls-targeted`. That
  share is the only secret piece, so it must be targeted.
- **Reveal to everyone but the holder** (Hanabi): the holder sends its
  own share, targeted, to each other player, and each other player sends
  its share targeted to every player except the holder. Everyone but the
  holder ends up with all n shares; the holder never receives the
  others' shares for its own cards.
- **Burn, set aside, pass:** move the ciphertext to another zone in the
  game state; decrypt nothing.
- **Showdown:** each player reveals its share for its own cards, with
  proof.
- **Mucking** is free: a folded hand's cards are never decrypted, and
  nothing in the audit requires it.

`verify_transcript` replays every message of a hand: checks every key
proof, every shuffle, every share, and that every revealed card follows
from the shares. Because every step carries its proof, a hand can be
audited without anyone revealing a secret key, which is what lets
mucked hands stay hidden. (Revealing per-hand keys at the end, as
SRA-style protocols must, would expose every folded hand.)

## Messages

Table parameters go in the `card_game` component (0x8007) of the
GroupContext, set by AppDataUpdate, so that every member agrees on them
and a joiner sees them:

```
struct {
    uint8 version;               /* 1 */
    uint16 curve;                /* 1 = ristretto255; private registry */
    uint16 deck_encoding;        /* 1 = 52-card French deck, hash-to-group v1 */
    uint16 shuffle_proof;        /* 1 = Bayer-Groth v1 */
    opaque seats<V><V>;          /* credential identities in seat order */
} TableParams;
```

Hand traffic travels as application messages, framed under a private
media type with `emls_extensions::content::frame`, so it costs no epoch
per step:

```
enum {
    key_share(1), shuffle(2), deal_shares(3), reveal_shares(4),
    targeted_share(5), action(6), showdown(7), fold(8),
    abort_claim(9), checkpoint(10), (255)
} CardMsgType;

struct {
    opaque table_id<V>;
    uint32 hand;
    uint32 seq;                  /* position in the hand's chain */
    opaque prev<V>;              /* Hash of the previous CardMessage */
    CardMsgType type;
    opaque body<V>;
} CardMessage;

struct { opaque h<V>; opaque pok<V>; } KeyShareBody;
struct { opaque deck<V>; opaque proof<V>; } ShuffleBody;   /* deck = n * Ct */
struct {
    uint16 positions<V>;         /* deck positions */
    opaque shares<V>;            /* one d_i per position */
    opaque proofs<V>;            /* one Chaum-Pedersen proof per position */
} SharesBody;                    /* deal_shares, reveal_shares, targeted_share */
```

`prev` chains the hand's messages, as Baize's event chain does. In
steps where exactly one player may act (shuffles in seat order, betting
in turn), honest members see one chain, and a delivery service that
shows different members different chains is caught at the next message.
Decryption shares for one card commute, so their order does not matter.
At the end of each hand, a commit carrying an AppDataUpdate of 0x8007
(or an AppEphemeral) with the hand's final chain hash puts the hand into
the MLS transcript, so every member who moves on has agreed on it; see
[transcript-checkpoints.md](transcript-checkpoints.md).

Key shares can be per table (one DKG, cheaper) or per hand (a fresh
`x_i` each hand, so a key leak exposes one hand). Per hand is the safer
default; key generation is one message per player.

## Problems

### Player dropout mid-hand

With n-of-n keys, every card needs every player's share. A player who
leaves (or is removed from the MLS group, or simply stops) takes `x_i`
along, and no undealt card can be decrypted. Options:

- **Abandon the hand.** Void it, return stakes, start a fresh hand with
  the remaining players. Simple and safe; the dropout loses nothing,
  which invites strategic dropping on a bad hand. Pair with a forfeit
  rule (the dropout loses what it has bet), which needs a timeout, which
  needs a time source (see the coin note and baize-over-mls.md §6).
- **Threshold keys (t-of-n).** Generate the key with a threshold DKG, so
  any t players can decrypt. Play continues past n - t dropouts. The cost
  is privacy: any t colluding players can decrypt every card.
- **Escrow.** Each player secret-shares `x_i` among the others with a
  verifiable secret sharing scheme at the start; if it drops, a quorum
  reconstructs `x_i` and finishes its obligations (its hand is folded).
  Equivalent to the threshold option in what colluders can do.

### Collusion

- **Deck order:** hidden as long as one shuffler is honest.
- **A face-down card in the deck:** with n-of-n keys, readable only if
  all n collude. With t-of-n, any t.
- **Another player's hole cards:** with n-of-n, the n - 1 others together
  cannot read P's cards without `x_P`. With t-of-n, t colluders can,
  including P's cards.
- **Players sharing their own cards** out of band ("collusion" in the
  poker sense) is not something cryptography can stop. A server cannot
  stop it either; it can only detect patterns afterwards.

### Cost

Approximate, for ristretto255 (32-byte elements and scalars):

- A ciphertext is 64 bytes; a 52-card deck is about 3.3 KB.
- A decryption share with a Chaum-Pedersen proof in its compact
  (challenge, response) form is about 96 bytes per card per player.
- A Bayer-Groth shuffle argument grows with roughly `sqrt(n)` group
  elements for n ciphertexts (EUROCRYPT 2012). For n = 52 that is a few
  dozen elements and scalars: my estimate is a few kilobytes, not a
  figure from the paper. Neff's proof is linear in n.
- Verification of a shuffle is dominated by multi-exponentiations
  linear in n; for 52 cards I would expect milliseconds per proof on a
  current laptop, but that is an estimate, not a measurement or a cited
  figure. Benchmark before relying on it.
- Per hand with k players: k sequential shuffles (each verified by k - 1
  others), one share per card per player for each card decrypted. A
  9-player Texas Hold'em hand decrypts 18 hole cards (8 shares each) and
  5 board cards (9 shares each), about 190 shares, around 18 KB.
- Latency: shuffles are sequential, so k round trips through the
  delivery service before the first deal.

### Rust crates

None of these has been reviewed for this note.

- `curve25519-dalek` (ristretto255; usable without std) for the group,
  `merlin` for Fiat-Shamir transcripts.
- `elastic-elgamal` (0.3.1 when checked): ElGamal over Ristretto and
  other curves, Chaum-Pedersen (`LogEqualityProof`), Feldman-VSS-based
  threshold decryption (`sharing`) and Pedersen DKG (`dkg`). Its
  documentation lists no shuffle proof, and it states it has not been
  independently verified.
- `geometryxyz/mental-poker` on GitHub: a Barnett-Smart implementation
  with a Bayer-Groth shuffle argument, MIT or Apache-2.0, 2022. No
  releases; maintenance status unknown; no audit claimed.

### The no_std, caller-supplied-crypto tension

emls's core is `no_std` and reaches for no cryptography of its own: the
caller supplies it through `emls-crypto`'s traits. A card-game add-on
should follow the same rule, which means it cannot simply depend on a
curve crate. The shape that fits:

- `emls-cardgame` (no_std): the protocol logic, message encodings and
  proof *verification and generation logic*, generic over a
  caller-supplied `CardGroup` trait (scalar and point arithmetic,
  multi-scalar multiplication, hash-to-group, encodings) and taking
  randomness from `emls_crypto::RandomSource`.
- `emls-cardgame-ristretto`: a backend implementing `CardGroup` on
  `curve25519-dalek`.

The tension is that a shuffle argument is a large, subtle piece of
code, and the trait boundary is where constant-time obligations and
performance (multi-exponentiation) live. Writing the argument ourselves
is a real audit burden; wrapping an existing library ties the add-on to
its group type and its std assumptions. My recommendation is to keep it
outside emls's core and its add-on set until a reviewed shuffle
implementation exists to wrap.

## Settlement

The transcript proves who won each hand: every step is signed and
proved, and `verify_transcript` gives the same answer to every player.
It does not move money. Paying out without an operator who holds the
stakes is a separate problem, with its own trade-offs between privacy,
enforceability and who can freeze or steal the pot.
[zcash-settlement.md](zcash-settlement.md) compares the options for
Zcash.

## Hooks used

- `emls_extensions::register` with a `Component` for 0x8007
  (`TableParams` decodes; seats change only between hands).
- `emls_extensions::content::frame` and `unframe` for `CardMessage`s.
- `emls-targeted` (`seal_in_group`, `open_in_group`) for targeted
  shares.
- `Received::Application { sender, .. }` to attribute messages;
  `Received::Commit::proposals` for hand checkpoints.
- The coin note for seat order and the button.

**needs:**

- A caller-supplied prime-order group trait, which does not exist in
  `emls-crypto` and probably belongs in the add-on rather than there.

## What every member must enforce, and disagreement

Nothing in a hand refuses an MLS commit except the format checks of the
0x8007 component. Every game rule is application-level and
deterministic: a message whose proof fails is void, and its sender is at
fault. Members cannot fork the MLS group over a card game; they can only
disagree about a hand, which the end-of-hand checkpoint commit makes
visible.

## Threat model

- **Cheating player:** a bad shuffle or share is caught at once by its
  proof and attributed. Aborting is not prevented, only made costly.
- **Colluding players:** as above.
- **Delivery service:** can delay or drop, and so cause timeouts that
  look like aborts; cannot read or forge cards.
- **Spectators** (observer members): see public reveals and moves, never
  hole cards, unless they are sent shares, which they are not.
- **Implementation bugs in proofs** are the realistic risk. A shuffle
  argument that verifies a bad shuffle breaks everything silently.

## Interop

Clients without the add-on cannot play; nothing about the MLS group
changes for them, and the 0x8007 component need not be required unless
seat changes ride on commits.

## Open questions

- Per-hand or per-table keys, measured.
- Is t-of-n worth it for any real game, given what it gives colluders?
- Where the time source for timeouts comes from (shared with the coin
  note and baize-over-mls.md).

## References

- A. Shamir, R. L. Rivest, L. M. Adleman, "Mental Poker", MIT/LCS/TM-125,
  1979; also in The Mathematical Gardner, 1981.
- R. J. Lipton, "How to Cheat at Mental Poker", Proc. AMS Short Course on
  Cryptography, 1981.
- D. Coppersmith, "Cheating at Mental Poker", CRYPTO 1985.
- T. P. Pedersen, "A Threshold Cryptosystem without a Trusted Party",
  EUROCRYPT 1991.
- R. Gennaro, S. Jarecki, H. Krawczyk, T. Rabin, "Secure Distributed Key
  Generation for Discrete-Log Based Cryptosystems", EUROCRYPT 1999.
- D. Chaum, T. P. Pedersen, "Wallet Databases with Observers", CRYPTO
  1992.
- C. A. Neff, "A Verifiable Secret Shuffle and its Application to
  E-Voting", ACM CCS 2001.
- A. Barnett, N. P. Smart, "Mental Poker Revisited", Cryptography and
  Coding 2003, LNCS 2898.
- B. Terelius, D. Wikström, "Proofs of Restricted Shuffles",
  AFRICACRYPT 2010.
- S. Bayer, J. Groth, "Efficient Zero-Knowledge Argument for Correctness
  of a Shuffle", EUROCRYPT 2012.
- `elastic-elgamal` documentation, docs.rs, version 0.3.1;
  github.com/geometryxyz/mental-poker.
