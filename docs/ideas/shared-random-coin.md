# A shared random coin over MLS

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

Groups sometimes need randomness every member agrees on and no member
controls: who deals first, the order of turns, which member leads a
task, a dice roll in a game, a random sample for a review. "Agrees on"
is easy in MLS. "No member controls" is not, and the obvious source,
the epoch's exporter, fails it.

## Why the exporter is not a fair coin

`Group::export(env, "coin", ctx, 32)` gives every member of the epoch
the same 32 bytes, unpredictable to outsiders. It is not fair among
members:

- **The committer chooses the epoch.** The epoch secret is derived from
  the commit secret, which comes from the path secret the committer
  picks (RFC 9420 §8, §7.4), plus the commit's contents. The committer
  computes the new epoch's exporter value before anyone else sees the
  commit. It can make a commit, look at the coin, discard it, and make
  another with fresh randomness, as often as it likes; each try costs an
  UpdatePath computation, milliseconds. To bias a coin toward one of two
  outcomes it needs about two tries; to pick one of 52 cards, about 52.
- **A commit without a path does not help.** Without an UpdatePath the
  commit secret is zero, but the epoch secret still depends on the
  GroupContext, which includes the commit's proposals and the committer
  can vary those (padding, `authenticated_data`, a PSK nonce).
- **Races.** Any member may commit, and the delivery service picks which
  of competing commits wins. The delivery service does not know the
  exporter values, so it cannot steer by itself, but a member colluding
  with it can submit many commits and have the best one win.

The exporter is fine as a source of keys and as unpredictability against
outsiders. For fairness among members, it needs a protocol on top.

## The basic protocol: commit, then reveal

Blum's coin flipping by telephone (1981), for n parties:

1. Each participant i picks a random 32-byte `r_i` and publishes a
   commitment `c_i = Hash(r_i, context)`.
2. Once all commitments are fixed, each participant publishes `r_i`.
3. Everyone checks each `r_i` against `c_i` and computes
   `R = Hash(all r_i, context)`.

As long as one participant picks `r_i` honestly at random and keeps it
secret until all commitments are fixed, nobody can predict R before the
reveals. What commit-reveal does not give is resistance to **abort**: the
last participant to reveal sees everyone else's `r_j` first, computes R,
and can refuse to reveal if it does not like R. That is the
"last-revealer" problem, and it is fundamental: Cleve (STOC 1986) showed
that with a dishonest majority, no r-round coin-flipping protocol can
keep the bias below about 1/r. Every fix below either assumes an honest
majority, a trusted clock, or a penalty outside the protocol.

## Over MLS

MLS contributes three things commit-reveal needs and normally gets from
a blockchain or a server:

- **Authentication.** Every proposal and application message is signed
  by its sender's leaf, so "participant i committed `c_i`" is not
  disputable inside the group.
- **A total order for handshake messages.** Commits are totally ordered
  (each moves the group from one epoch to the next, and the transcript
  hash chains them). A proposal committed in commit N is fixed in the
  transcript for everyone who reaches epoch N+1. Application messages
  are **not** totally ordered across senders; only handshake messages
  are. So the phase boundaries ride on commits.
- **Agreed membership.** The tree says who the participants can be.

### State

The `shared_coin` component (0x8006) in the `app_data_dictionary`, set by
AppDataUpdate:

```
struct {
    uint8 version;                   /* 1 */
    Round rounds<V>;                 /* open rounds, bounded */
} CoinState;

struct {
    opaque round_id<V>;              /* Hash("emls coin round" || group_id || epoch_opened || nonce) */
    opaque participants<V><V>;       /* credential identities, fixed at opening */
    uint64 commit_deadline_epoch;    /* commitments must be committed by this epoch */
    uint64 reveal_deadline_epoch;
    uint8 abort_rule;                /* see "Handling aborts" */
} Round;
```

Deadlines are counted in epochs, not seconds: every member agrees on the
epoch number, and nobody agrees on the time. (emls reads no clock; an
`env.now` comparison that refused commits would fork members whose
clocks differ.)

### Messages

Commitments and reveals are AppEphemeral proposals for 0x8006:

```
struct {
    uint8 kind;                      /* 1 = commitment, 2 = reveal */
    opaque round_id<V>;
    select (CoinMessage.kind) {
        case commitment: opaque c<V>;   /* Nh bytes */
        case reveal:     opaque r<V>;   /* 32 bytes */
    };
} CoinMessage;

c_i = Hash("emls coin commit" || group_id || round_id || identity_i || r_i)
R   = Hash("emls coin output" || group_id || round_id ||
           r_1 || ... || r_n          /* in participant-list order */
           [|| X])                     /* optional, below */
```

Binding `identity_i` into `c_i` stops a copying attack: Eve cannot
publish Alice's commitment as her own and later replay Alice's reveal.
Binding `group_id` and `round_id` stops replay across groups and rounds.
`r_i` is 256 bits of fresh randomness, so it needs no separate salt.

A participant sends its commitment as a proposal (by reference) or puts
it by value in its own commit. Both carry its authenticated identity:
by reference through `CommittedProposal::sender`, by value because the
committer is the sender. A by-value proposal from anyone else does not
count, so a committer cannot commit on someone else's behalf.

### Processing

When a commit is processed, each member, at the application level and
in the same deterministic way, walks `Received::Commit::proposals`:

- a commitment for an open round from a participant who has none yet:
  record it (in the application's state, or in group state through an
  accompanying AppDataUpdate);
- a reveal from a participant whose commitment is recorded: check it
  against `c_i`. A reveal that does not match is treated as no reveal
  (an abort by that participant), not as a reason to refuse the commit;
- after the reveal deadline epoch, or once all reveals are in, compute R
  or apply the abort rule.

The checks that can refuse a commit are only the cheap, local ones in
`Component::ephemeral` (the message decodes) and
`CommitPolicy::check_proposal` (the sender is a participant of the
round). The hash check is after the fact because `Component` gets no
crypto (see "needs"), and because treating a bad reveal as an abort is
just as deterministic and cannot fork the group.

### Censorship by committers

A committer chooses which cached proposals to include. It can leave out
an honest participant's reveal and push the round past its deadline
with empty commits, turning the honest participant into an "aborter".
Two defences:

- Every participant who can commit can commit its own reveal by value;
  nobody else can stop that, except the delivery service.
- Deadlines are generous (many epochs), and an abort rule that does not
  punish (exporter fallback, below) is used when the delivery service is
  not trusted for liveness. A penalty rule punishes whoever the delivery
  service chooses to silence.

### Membership changes during a round

- **Added members** are not participants in rounds already open.
- **Removed participants** who have revealed are fine; R uses their
  `r_i`. Those who have not revealed are aborters.
- **A leaf reused** by a new member is irrelevant: participants are named
  by identity.
- **Commits for unrelated reasons** do not disturb a round; round state
  lives in the GroupContext and deadlines are in epochs.

## Handling aborts

| Option | Unbiased if | Cost | Fits MLS? |
|---|---|---|---|
| Forfeit / penalty | aborting costs the aborter more than a bad outcome | none in crypto; needs something to lose | yes, for games with stakes or reputation; unfair under delivery-service censorship |
| Exporter fallback | never fully; an aborter chooses between two outcomes | one exporter call | yes, simple |
| Threshold (PVSS or threshold signature) | fewer than t participants collude and at least t are honest and online | O(n^2) data per round (PVSS), or a DKG per membership change | yes, but heavy; needs its own keys |
| VDF | the slowest honest evaluation is longer than the time an attacker has before the input closes | one slow computation per round; a trusted bound on time | poorly; MLS has no clock |

**Forfeit.** The game, not the coin, decides what an abort costs: the
aborter loses the hand, its turn, its stake, or is removed. Then
aborting is a choice between a bad outcome and a worse one. This is what
most deployed commit-reveal schemes do. It is only fair if aborts are
attributable, and in MLS the delivery service can drop a participant's
reveal, so "aborted" may mean "was silenced".

**Exporter fallback.** For a participant who does not reveal, use
`X_i = MLS-Exporter("emls coin fallback", round_id || identity_i, 32)`
from the epoch in which the commitments were fixed, in place of `r_i`.
Every member computes the same value and nobody outside the group can.
The aborter still sees two outcomes (reveal, or not) and picks one, so
with k colluding aborters the coalition chooses among 2^k outcomes. The
committer of the commitments' epoch knew X but not the other `r_i`, so it
cannot steer R through X. Including the exporter value X in R even when
everyone reveals has a separate benefit: R stays secret from the
delivery service if reveals travel as PublicMessages.

**Threshold.** Each participant deals `r_i` to the others with a
publicly verifiable secret sharing scheme (Schoenmakers 1999; SCRAPE,
Cascudo and David 2017) along with its commitment. If it then refuses to
reveal, any t participants reconstruct `r_i`. Aborting gains nothing, so
R is unbiased as long as fewer than t participants collude and t honest
ones are online. With t = floor(n/2) + 1 that is an honest majority,
which matches Cleve's bound. Alternatively, a distributed key generation
for a threshold signature scheme once per membership, then R = the
unique threshold signature on `round_id` (the drand approach); cheap per
round, but the DKG must be redone whenever participants change, which in
an MLS group is often. Both need keys and proofs that the MLS cipher
suite's operations do not provide.

**VDF.** Boneh, Bonneau, Bünz and Fisch (CRYPTO 2018) propose verifiable
delay functions for exactly this: R = VDF(Hash(contributions)), where
the delay is longer than the window in which the last contributor could
decide. It needs no reveal phase at all. But it needs a window the last
contributor cannot stretch: on a blockchain the next block closes it.
In MLS the window closes when someone commits, and the committer
chooses when; it can evaluate the VDF privately before committing. A
VDF works here only with an external time anchor (a public beacon, a
blockchain's block height as in [zcash-settlement.md](zcash-settlement.md),
or a delivery service trusted to timestamp), which brings back some of
the trust the coin was meant to remove. Wesolowski (2019) and Pietrzak (2019) are
the practical constructions.

## Fewer rounds: precommitted hash chains

Commit-reveal costs two rounds per coin, and every participant must be
online for both. For games with many rolls, each participant can
instead commit once, at setup, to the end of a hash chain:
`s_{i,m}` random, `s_{i,k-1} = Hash("emls coin chain" || round_id ||
identity_i || s_{i,k})`, publishing `s_{i,0}` as its commitment. Roll k
then needs one round: each participant reveals `s_{i,k}`, which everyone
checks hashes to the previous one. All future outcomes are fixed at
setup but unknown to anyone until revealed. The last-revealer problem is
unchanged (each roll still has a last revealer, who may abort), and a
participant who loses its chain state can never contribute again, so
the chain must be persisted as carefully as MLS state.

## Private random values

Some games need a random value that one participant learns now and the
others learn later, if at all: hidden dice under a cup, a secret draw
the owner must not choose. A public coin shows the value to everyone,
and the owner's own randomness lets the owner choose. Combine the two:

1. The owner commits to a secret seed `s` (as in the commitment above,
   bound to its identity and the round).
2. Once the commitment is fixed in a commit, the table runs a public
   coin round and gets R.
3. The private value is `v = KDF(s, R, "emls private draw" || label)`.
   The owner computes it at once; nobody else can until the owner opens
   `s`, which it does when the rules call for it (a challenge, the end
   of the game).

The owner cannot choose `v`, because `s` was fixed before R was known;
the others cannot predict or learn `v`, because they do not know `s`.
The owner can refuse to open `s` later; that is an abort, handled like
any other. This gives a private value that is checked later, not one
anyone can verify at the time it is used.

## How many must be honest

- **Unpredictability** before the reveals: one honest participant
  suffices, with any abort rule.
- **No bias at all**: impossible with a dishonest majority (Cleve). With
  an honest majority and t-of-n threshold reveals, achievable.
- **Bounded bias**: with exporter fallback, each colluding aborter adds
  one bit of choice. With forfeit, bias is bounded by what the aborter
  is willing to lose.

## Use cases

- **Fair draws**: a winner among entrants; R mod n with rejection
  sampling to avoid modulo bias.
- **Turn order and dealer choice**: a permutation from R by a
  Fisher-Yates shuffle driven by a KDF stream from R.
- **Leader election**: who commits next, who runs a task. Pairs well
  with the fact that committers can bias the exporter: choose the
  committer with the coin, not the other way round.
- **Games**: dice, card cuts, the initial seat order in
  [mental-poker.md](mental-poker.md). A shuffled deck needs more than a
  coin: a public R lets everyone compute the shuffle, so hidden cards
  need mental poker, not this.

## Hooks used

- `emls_extensions::register` with a `Component` for 0x8006 (`update`
  for round state, `ephemeral` for message format).
- `Registry::set_commit_policy`: `check_proposal` (sender is a
  participant), `check_commit`.
- `Received::Commit::proposals`, `CommittedProposal::sender` for
  application-level processing.
- `Group::export_in` for the fallback value from the commitments' epoch.

**needs:**

- `Component::update` and `Component::ephemeral` get no crypto and no
  tree, so the commitment check cannot run where the round state is
  updated. It can run at commit time in `validate_epoch` instead, which
  gets the suite's operations (`EpochCheck::ops`), the new round state,
  and the commit's AppEphemeral reveals (`EpochSource::Commit`).
- Threshold variants need prime-order group arithmetic and proofs, which
  `SuiteOps` does not offer; they belong in an add-on with its own
  caller-supplied crypto trait (as in mental-poker).

## What every member must enforce, and disagreement

At commit time: only message format and "sender is a participant", both
functions of the old state and the commit. Everything else (checking
reveals, computing R, applying the abort rule) is deterministic
application-level processing of agreed inputs, so members compute the
same R without any of it being able to refuse a commit. A client
without the extension cannot process a commit carrying AppEphemeral
0x8006, so list 0x8006 in required `app_components` once any round is
open.

## Threat model

- **Malicious participant**: can abort after seeing others' reveals
  (bias as above). Cannot choose its `r_i` after seeing others', thanks
  to the commitment. Cannot copy others' commitments.
- **Malicious committer**: can grind the exporter (irrelevant unless the
  fallback is used, and then only before reveals), can omit others'
  proposals (censorship), can delay closing a phase.
- **Delivery service**: can drop reveals and make honest participants
  look like aborters; can see commitments and reveals if they are
  PublicMessages (fixed by mixing in X).
- **Outsiders**: learn nothing of R if reveals are PrivateMessages or X
  is mixed in.

## Open questions

- Is there a cheap threshold scheme that reuses the members' MLS leaf
  HPKE keys for PVSS? HPKE ciphertexts do not support the proofs PVSS
  needs, so probably not.
- Should the round state be a component at all, or should rounds live
  entirely in the application, with only the messages in commits?

## References

- M. Blum, "Coin Flipping by Telephone", 1981 (CRYPTO 1981 / SIGACT
  News 1983).
- R. Cleve, "Limits on the Security of Coin Flips when Half the
  Processors Are Faulty", STOC 1986.
- D. Boneh, J. Bonneau, B. Bünz, B. Fisch, "Verifiable Delay
  Functions", CRYPTO 2018.
- B. Wesolowski, "Efficient Verifiable Delay Functions", EUROCRYPT 2019;
  K. Pietrzak, "Simple Verifiable Delay Functions", ITCS 2019.
- B. Schoenmakers, "A Simple Publicly Verifiable Secret Sharing Scheme
  and Its Application to Electronic Voting", CRYPTO 1999.
- I. Cascudo, B. David, "SCRAPE: Scalable Randomness Attested by Public
  Entities", ACNS 2017.
- RFC 9420, §7.4, §8, §8.5, §12.4.
- `crates/emls/src/group.rs` (`export`, `export_in`, `Received`),
  `crates/emls/src/registry.rs`.
