# Settling card-game stakes with Zcash, without an operator

Status: idea, and a survey of what is and is not possible. Read the
legal note at the end before anything else.

## Problem

[mental-poker.md](mental-poker.md) gives a hand whose result every
player can verify from a signed, proved transcript. It does not move
money. With an operator, the operator holds the stakes and pays the
winner. Without one, someone or something must hold each player's stake
so that:

- a loser cannot walk away without paying (**enforceability**);
- no player or coalition can take the stakes against the result
  (**safety**);
- nobody outside the table learns who played, for how much, or who won
  (**privacy**).

Zcash is an obvious candidate for the third. This note compares three
ways to get the first two, and finds that none gives all three without
trusting a majority of the players.

Facts about Zcash below are marked where I checked them against a
source, and "unverified" where I did not.

## Option A: a shielded pot under a FROST threshold key

### The pieces

- **FROST** is a two-round threshold Schnorr signature scheme,
  standardized as RFC 9591 (2024). A t-of-n FROST key produces ordinary
  Schnorr signatures; any t of the n holders can sign.
- **Re-randomized FROST** (Gouvea and Komlo, IACR ePrint 2024/436)
  adapts FROST to the re-randomized signatures Zcash uses for spend
  authorization (RedJubjub for Sapling, RedPallas for Orchard), so that
  spends signed by a threshold key are unlinkable like ordinary ones.
- **ZIP 312**, "FROST for Spend Authorization Multisignatures" (Gouvea,
  Komlo, Connolly), specifies FROST(Jubjub, BLAKE2b-512) and
  FROST(Pallas, BLAKE2b-512) with re-randomization. Status: **Draft**
  (checked on zips.z.cash). It states that the coordinator and the key
  share holders are trusted with transaction privacy and unlinkability,
  though not with funds: a rogue coordinator cannot sign without
  MIN_PARTICIPANTS approving. Key generation is out of its scope.
- The Zcash Foundation's Rust implementation is in the
  `ZcashFoundation/frost` crates (including RedPallas support via its
  `reddsa` crate) and the `frost-tools` repository (`frostd`, a server
  that relays messages between participants, and `frost-client`, a CLI
  that switches to re-randomized FROST when RedPallas is selected).
  Checked on GitHub.
- Status beyond that: a community forum post says the Foundation
  declared FROST production-ready in 2024, and an October 2026
  `frost-tools` pull request discusses a change to how the RedPallas
  randomizer is handled. **I could not confirm either from an official
  Foundation release note, and I found no confirmation that any
  mainstream wallet (Zashi in particular) supports FROST spending.**
  Treat wallet support as unverified.

### The design

1. At table setup, the players run a FROST DKG over the MLS group for a
   key with threshold t. The DKG's broadcast round goes as group
   application messages; its second round needs confidential
   point-to-point delivery, which `emls-targeted` provides (encrypted to
   one member's leaf, signed by the sender). The resulting Orchard
   address is the pot. Every player holds the full viewing key, so every
   player can see deposits arrive.
2. Each player sends its buy-in to the pot from its own shielded wallet.
3. Play proceeds. At a settlement point (end of session, or end of each
   hand), a coordinator, any player, builds a transaction paying each
   player its balance per the transcripts, and asks for signature
   shares.
4. Each signer runs `verify_transcript` on every hand since the last
   settlement and signs only a transaction that matches the result.
   **This check is off-chain.** Zcash consensus verifies a signature, not
   a card game; the pot is "authorized by the transcript" only in the
   sense that honest signers refuse to sign anything else.

### The threshold dilemma

- **n-of-n:** nobody can steal, but any one player can freeze the pot
  by refusing to sign. A sore loser freezes it, and the winners' and
  the loser's own stakes are stuck. A pre-signed refund (below) turns a
  freeze into "undo the session", which is exactly what the loser wants.
- **t < n:** play continues past a non-signer, but any t players
  together can sign any transaction: a colluding majority steals the
  pot. In a two-player game the only choices are 2-of-2 (freeze) and
  1-of-2 (either player steals), so heads-up has no middle ground at all.

### Pre-signed transactions and timelocks

A Zcash transaction has an `nLockTime`, and a pot whose players
pre-sign a transaction with a future lock time can recover from a
freeze. With successive state transactions whose lock times *decrease*
(the invalidation pattern of Decker and Wattenhofer's duplex
micropayment channels, 2015), the latest agreed split confirms before
older ones can, and the pot's notes can only be spent once, so a stale
split cannot follow. That would give per-hand settlement without
on-chain traffic per hand. **Unverified for shielded Zcash:** whether
`nLockTime` is enforced for v5 transactions with only Orchard actions,
whether a pre-signed Orchard spend stays valid for long (its anchor and
`nExpiryHeight`), and whether any wallet or library builds such
transactions. Nobody should build on this without checking the protocol
specification and testing on testnet.

### Privacy

Good, against outsiders: shielded notes hide amounts, addresses and
linkage. Not against the table: all players hold the viewing key, and
ZIP 312 notes that key share holders can link a signing operation to
its transaction.

## Option B: transparent Zcash script

### What Zcash script has

Zcash's transparent pool inherits Bitcoin's script language (zcashd
forked from Bitcoin Core). Checked in zcashd's source
(`src/script/interpreter.cpp`, `src/main.cpp` at master):

- **OP_CHECKLOCKTIMEVERIFY (BIP 65) is consensus.** Block validation
  uses `SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY`.
- **OP_CHECKSEQUENCEVERIFY (BIP 112) is not deployed.** The
  interpreter treats OP_NOP3 as a no-op, and ZIP 112 ("CHECKSEQUENCEVERIFY")
  and ZIP 68 (relative lock time) are both Draft. So only absolute
  timelocks are available, not relative ones.
- **Transaction IDs are non-malleable for v5 transactions** (ZIP 244,
  Final), which is what pre-signed refund transactions spending an
  unconfirmed parent need. (I believe ZIP 244's txid excludes transparent
  signatures; check before relying on it.)
- Zebra validates script through the same `zcash_script` code.

### Claim-or-refund and penalties

Bentov and Kumaresan (CRYPTO 2014) define **claim-or-refund**: a sender
deposits coins that a receiver can claim before time τ by publishing a
witness (for example a preimage or a signature on a statement), and that
otherwise return to the sender. With CLTV and a hash or signature check
it is a script like:

```
OP_IF
    <hash> OP_EQUALVERIFY <receiver_pubkey> OP_CHECKSIG     /* claim with witness */
OP_ELSE
    <tau> OP_CHECKLOCKTIMEVERIFY OP_DROP <sender_pubkey> OP_CHECKSIG   /* refund */
OP_ENDIF
```

Kumaresan, Moran and Bentov, **"How to Use Bitcoin to Play Decentralized
Poker"** (ACM CCS 2015), build on it: a multistage protocol in which any
party that aborts must pay a penalty to all the others, which they
describe as realizable in "(a variant of)" Bitcoin. **I have not checked
which script features beyond claim-or-refund their construction needs,
and so whether transparent Zcash, with CLTV but without CSV, suffices.**
The earlier **Andrychowicz, Dziembowski, Malinowski and Mazurek,
"Secure Multiparty Computations on Bitcoin"** (IEEE S&P 2014) is relevant
for the same reason: deposits that pay out to the others if a party
fails to open a commitment by a deadline, used for a fair lottery. They
also discuss the problem transaction malleability caused them, which
ZIP 244 removes for v5 Zcash transactions. Bentov, Kumaresan and
Miller's "Instantaneous Decentralized Poker" (ASIACRYPT 2017) needs a
more expressive contract platform and does not apply to Zcash.

### Fit

- **Enforceable:** yes, by consensus, for whatever the scripts can
  express. A player who does not reveal by τ loses the deposit to the
  others, with no majority trust.
- **Private:** no. Transparent addresses, amounts, scripts (revealed on
  spend) and timing are public and linkable on-chain. Anyone can see
  that these addresses played a multi-party game for these stakes.
- **Cost:** several on-chain transactions per game, and the latency of
  block confirmations for every deposit; per-hand settlement this way is
  impractical.

## Option C: per-hand settlement with collateral

Bound what a walk-away can gain instead of preventing it:

- Settle every hand (or every few hands) as it ends, by ordinary
  shielded payments from losers to winners, or by a new split of a pot
  as in option A.
- Size each player's collateral, held as in A or B, at least as large
  as the most a player can lose in one hand. Then walking away from a
  losing hand forfeits the collateral, which costs at least as much as
  paying. Limit betting structures make "the most a player can lose in
  one hand" a fixed number; no-limit play makes it the whole stack.

This does not remove the custody question; it shrinks it. Collateral
still sits somewhere, with option A's freeze-or-steal dilemma or option
B's lack of privacy. What it changes is the amount at risk and how long
it is at risk. With plain shielded payments and no collateral at all,
it degrades to "honour system with one hand at risk", which is how many
private games already work.

## The gap

| | Private (shielded) | Enforceable without trusting a majority |
|---|---|---|
| A. FROST pot, n-of-n | yes | no: any one player freezes |
| A. FROST pot, t < n | yes | no: t players steal |
| B. Transparent script | no | yes, for what script can express |
| C. Per-hand, collateral | as A or B | as A or B, with less at stake |

I know of no construction that is both shielded and enforceable without
trusting a majority. Closing the gap would need the chain to enforce a
condition on shielded funds: a timelocked, condition-dependent spend of
a shielded note. I found no Zcash proposal for that. What exists:

- **ZIP 222, Transparent Zcash Extensions** (Draft): a framework for new
  transparent spend conditions. Transparent, so no privacy.
- **ZIPs 226 and 227, Zcash Shielded Assets** (Draft): issuance and
  transfer of shielded assets, not programmable spending conditions.
- **ZIP 300, Cross-chain Atomic Transactions** (Proposed): I have not
  read it, and do not know whether it covers shielded funds.

Outside Zcash, research systems for private programmable transactions
exist (Zexe: Bowe, Chiesa, Green, Miers, Mishra, Wu, IEEE S&P 2020, is
the best-known design). Whether any deployed chain offers shielded
claim-or-refund today is outside what I checked.

## Riding on the MLS group

Settlement traffic is more application messages on the same group,
framed under its own private media type:

```
enum {
    dkg_round1(1), dkg_round2(2),          /* round 2 via emls-targeted */
    deposit_seen(3),                       /* a player reports a deposit by txid */
    settlement_proposal(4),                /* transaction to sign, and the hands it settles */
    signing_commitments(5), signature_share(6),
    abort_claim(7), (255)
} SettlementMsgType;

struct {
    opaque table_id<V>;
    SettlementMsgType type;
    opaque last_hand_hash<V>;   /* the chain hash of the last hand settled */
    opaque body<V>;
} SettlementMessage;
```

The `settlement_proposal` names the hands' chain hashes, so each signer
knows exactly which transcripts it is attesting to; a checkpoint commit
at the end of the session (see mental-poker.md) puts the final hash in
the MLS transcript first, so all players agree on what is being settled.

### Timeouts and the coin note's abort handling

[shared-random-coin.md](shared-random-coin.md) found that abort rules
need a deadline, and that MLS has no clock: deadlines in epochs can be
forced by anyone who commits, and deadlines in seconds fork members
whose clocks differ. A blockchain adds a clock every player can read:
**block height**. That helps in two ways and leaves one problem:

- In option B, height deadlines are enforced by consensus (CLTV): "did
  not reveal by height h" is a fact on-chain, not a judgment.
- In options A and C, players can agree in advance that "no reveal by
  height h" means forfeit, and signers apply it when signing. It is
  still off-chain: a signer that disagrees about whether h passed (or
  pretends to) refuses to sign, which in n-of-n is the freeze again.
- The delivery service can still make an honest player miss a deadline
  by delaying its messages; a chain clock does not fix that, it only
  makes the deadline unambiguous.

## Threat model

- **Sore loser:** freezes an n-of-n pot; forfeits a deposit in option B;
  loses collateral in C.
- **Colluding majority:** steals a t-of-n pot. Nothing on-chain stops it.
- **Coordinator (A):** sees the transaction and, per ZIP 312, can break
  its privacy; cannot sign alone.
- **Delivery service:** sees MLS traffic timing; can cause timeouts.
- **Outsiders:** learn nothing in A beyond a shielded transaction; learn
  the whole game's money flow in B.

## Legal note

Playing for real money with no operator is, in most jurisdictions,
unlicensed gambling, and the people who bear that are the players and
the authors and distributors of the client software. This note is not
legal advice beyond that fact. Play money, research and demonstrations
on test networks avoid the issue, and are the only uses this note
contemplates.

## Open questions

- Does Kumaresan-Moran-Bentov's construction fit Zcash's CLTV-only
  script? Needs a careful read of the paper.
- Are pre-signed, timelocked Orchard transactions practical (lock time
  enforcement, anchor validity, expiry)? Needs the protocol
  specification and testnet.
- Is a FROST pot with a trusted, named referee as an extra signer (for
  example 2-of-3 for heads-up: two players and a referee) an acceptable
  middle ground? It reintroduces a trusted party, but a visible one.

## References

- RFC 9591, The Flexible Round-Optimized Schnorr Threshold (FROST)
  Protocol for Two-Round Schnorr Signatures, 2024.
- C. Gouvea, C. Komlo, "Re-Randomized FROST", IACR ePrint 2024/436.
- ZIP 312, FROST for Spend Authorization Multisignatures (Draft);
  ZIP 244, Transaction Identifier Non-Malleability (Final); ZIP 112,
  CHECKSEQUENCEVERIFY (Draft); ZIP 68 (Draft); ZIP 222, Transparent Zcash
  Extensions (Draft); ZIPs 226 and 227, Zcash Shielded Assets (Draft);
  ZIP 300, Cross-chain Atomic Transactions (Proposed). https://zips.z.cash/
- github.com/ZcashFoundation/frost, github.com/ZcashFoundation/frost-tools,
  github.com/ZcashFoundation/reddsa.
- zcashd source, `src/script/interpreter.cpp`, `src/main.cpp`,
  `src/script/standard.h` (master, read 2026-12-10).
- I. Bentov, R. Kumaresan, "How to Use Bitcoin to Design Fair Protocols",
  CRYPTO 2014.
- R. Kumaresan, T. Moran, I. Bentov, "How to Use Bitcoin to Play
  Decentralized Poker", ACM CCS 2015.
- M. Andrychowicz, S. Dziembowski, D. Malinowski, Ł. Mazurek, "Secure
  Multiparty Computations on Bitcoin", IEEE S&P 2014.
- I. Bentov, R. Kumaresan, A. Miller, "Instantaneous Decentralized
  Poker", ASIACRYPT 2017.
- C. Decker, R. Wattenhofer, "A Fast and Scalable Payment Network with
  Bitcoin Duplex Micropayment Channels", SSS 2015.
- S. Bowe, A. Chiesa, M. Green, I. Miers, P. Mishra, H. Wu, "Zexe:
  Enabling Decentralized Private Computation", IEEE S&P 2020.
