# Baize over MLS

Status: idea, not a plan. Written 2026-12-10.

Baize ([github.com/MarkAtwood/project-baize](https://github.com/MarkAtwood/project-baize)) is a declarative
language for turn-based card and board games. Its README describes the
server it needs as "a sequencer and hidden-state oracle". This note asks
how a Baize table could run inside an MLS group built on emls, and how
much of the Baize server MLS plus mental-poker techniques could remove.

Related notes in this directory: [README.md](README.md) (shared
conventions, the private code-point table and the collected "needs:"
list), [transcript-checkpoints.md](transcript-checkpoints.md) and
[room-policy.md](room-policy.md). These were read for this note. The
README also lists `shared-random-coin.md`, `mental-poker.md` and
`scoped-members.md`, which were not yet in the directory when this was
written. Where this note leans on them, it says what it assumes they
cover. Check those assumptions once they land.

Citations: Baize files are relative to the Baize repository root, emls
files to this repository's root. "DESIGN §X" means the section headed X
in Baize's `DESIGN.md`.

## Summary

- Perfect-information games without chance (26 of Baize's 64 games) need
  nothing from MLS beyond what it already gives, plus one thing it does
  not: an agreed order of moves. The order comes from turn structure and Baize's
  own BLAKE3 event chain.
- Public randomness (dice, public draws from a hidden pile) needs a
  shared coin. That is cheap, but someone has to stop the last revealer
  from aborting.
- Simultaneous moves are already commit-reveal in Baize. Over MLS they
  only lose the server's buffer, and a timeout is still needed.
- Private hands dealt from a shuffled deck need mental poker. Baize
  already has an SRA library, but it is not wired into the engine or the
  server. It also checks nothing until the end of the game, and its audit
  then reveals every key and so every card. An ElGamal design with
  verifiable shuffles and proved decryption shares fits MLS better.
- Games whose hidden state is a player's own secret choice (Stratego,
  Battleship, Mastermind, Scotland Yard, Fury of Dracula) need
  commitments, not mental poker. Their hidden moves can only be checked
  after the fact, when the commitments are opened.
- What still needs a trusted party, or ZK proofs nobody has built for
  Baize: checking moves that depend on a hidden hand at the time they are
  made (follow suit, "I cannot disprove", moving a bomb), fog of war,
  clocks and timeouts, and spectator broadcast delay.
- MLS gives Baize authenticated seats, agreed membership, confidentiality
  from the delivery service, and transferable signatures for disputes.
  It does not give agreement on the order of application messages: emls's
  threat model says a delivery service can split views and withhold
  (`docs/threat-model.md` §3.1). Baize must supply agreement with its
  event chain, or by putting moves or checkpoints into commits.

## 1. Baize's trust model today

### What the documents say the server is for

DESIGN "Core Insight" lists the server's irreducible role:

> - Maintaining hidden state (shuffled deck order, fog-of-war truth)
> - Providing randomness (dice rolls, card draws)
> - Sequencing moves (who moved first in simultaneous games)
> - Resolving conflicts that depend on hidden state

DESIGN "Tier 3: Server Authority (irreducible minimum - or is it?)"
repeats this. For perfect-information games "Tier 3 is just a sequencer".
For imperfect-information games it "holds the hidden state and reveals it
according to the schema's visibility rules".

Each game declares its needs in an `authority` block (DESIGN "Authority
Declaration"): `server_only`, `client_verifiable` and `wasm_required`
lists of action strings, plus an optional `trust_mode` of
`"trusted_server"` or `"mental_poker"`
(`schema/game-definition.schema.json`, the `trust_mode` property;
`engine/src/definition.rs` `Authority`). DESIGN "Serverless Play" claims
that "every `server_only` operation has a known cryptographic
replacement", and that the game definition does not change between
transports.

Visibility has three tiers (DESIGN "Visibility Model (from GDL-II)"):
public, `{"private": "owner"}` and hidden. Zones may also set
`draw_visibility`, change visibility at runtime (`visibility_transitions`),
or enable per-cell, per-player `fog_of_war`
(`schema/game-definition.schema.json`). Hanabi uses `{"private": "others"}`
(`games/hanabi.json`).

The server is trusted for more than the four roles above:

- **Rules enforcement.** The PRFAQ ("What about cheating?") says "the
  server independently validates every move against the full state
  (including hidden information the client doesn't have)". The server
  runs the whole engine (`server/src/protocol.rs` `handle_submit_move`
  calls `apply_action`), and it computes `legal_moves` for each player
  (AI-PLAYER-GUIDE "Game State Format").
- **Seat authentication.** A 128-bit token issued in `welcome`
  (AI-PLAYER-GUIDE "Message Reference"), and a seat check on every
  message (`protocol.rs`, "seat mismatch").
- **Clocks.** "Server owns clock state and enforcement" (DESIGN Decided
  Questions 9). Claim windows (Mahjong chi/pon/ron) have server deadlines
  (`server/src/room.rs` `claim_deadline`).
- **Undo** ("Server enforces", DESIGN Decided Questions 6) and
  **spectator filtering and delay** (Decided Questions 5).

### What the server sees

Everything. The server holds a full `GameSession`, filters it per seat
(`engine/src/visibility.rs` `filter_for_viewer_with_fog`; the comment says
"server (`"__server__"`) sees everything"), and sends each seat its own
`MoveConfirmed` (`HandleResult::FilteredBroadcast`). Simultaneous-phase
actions are buffered in the clear until all players have submitted
(`engine/src/transition.rs` `apply_simultaneous`). The server also learns
every connection's IP and timing. The AGPL licence on the server is
justified by exactly this: "the server holds hidden state and enforces
trust, so players deserve to verify it" (README "License").

### Randomness and shuffling as implemented

From reading the code. Mark should correct this where I have misread it.

- **Dice.** `server/src/vault.rs` holds a `ChaCha20Rng` seeded from the
  OS. `roll_dice` uses `random_range`, which is unbiased. A
  `request_random` from the current player gets a `random_result`
  broadcast to the table (`protocol.rs` `handle_request_random`).
- **Decks.** The vault has `register_deck`, `shuffle_zone`
  (Fisher-Yates) and `draw_cards`, but nothing outside tests calls
  `register_deck` (`server/tests/server_guards.rs` only). So in the Rust
  server, `draw` and `shuffle` requests find no deck and return an error
  value. The Rust engine parses phase `server_action`s but does not
  execute them. The Python engine does (`python/baize/transition.py`
  `execute_server_action`: `deal`, `burn`, `reveal`), by popping the
  engine's own stack, which nothing shuffles.
- **Draw results are broadcast.** `random_result` goes to every seat,
  including for `draw` (`HandleResult::Broadcast`). That is wrong for a
  private draw, which suggests private draws were meant to go through
  phases instead.
- **Commit-reveal.** The engine verifies player commitments as
  `SHA-256("{value}|{nonce}")` (`engine/src/transition.rs`,
  `ActionType::Reveal`). DESIGN "Commit-reveal for randomness" also
  describes the *server* committing to its random values first. I found
  no server code for that, and `roll_dice` returns values directly.
- **Mental poker.** `engine/src/mental_poker.rs` implements SRA over RFC
  3526 group 14 (2048-bit MODP). Cards are encoded as `(i + 2)^2` to
  defeat Lipton's quadratic-residue attack. Up to 256 cards and 10
  players. The N-player shuffle is chained with BLAKE3 deck hashes, and
  `verify_game` checks everything after all players reveal their keys.
  There are `ShuffleDeck` and decryption-share action types
  (`engine/src/action.rs`) and a `TrustMode::MentalPoker` variant
  (`engine/src/runtime.rs`). But `GameSession` always starts with
  `TrustMode::TrustedServer`, `mental_poker_data` is always `None` where
  actions are built, and no transition handles the shuffle events. The
  README's "authority-aware trust mode dispatch" describes a library and
  a wire slot, not a working flow.

### Message flow today

AI-PLAYER-GUIDE Part 2 gives the flow: `POST /rooms`, WebSocket,
`hello`/`welcome` (seat and token), `state_sync`, then `submit_move` →
`move_confirmed` (filtered per seat) or `move_rejected` (to the sender
only), `request_random` → `random_result`, `acknowledge_state` (a BLAKE3
state hash) → `state_sync` if it differs, and claims and ready-up. Every
move must carry a sequence number that does not go backwards. Every state
transition is appended to a BLAKE3 hash-chained JSONL event log (DESIGN
"Event Logging").

## 2. What MLS gives a Baize table

Model: **one MLS group is one table.** Players are members, and an emls
`Group` per player client replaces the WebSocket session. Here is what
MLS supplies, stated as narrowly as emls's own documents state it.

**Authenticated messages.** Every application message is signed by the
sender's leaf key and encrypted under the epoch's secret tree. The
delivery service (DS) cannot read, forge or alter them, and replays are
refused (`docs/threat-model.md` §3.1). This replaces Baize's seat tokens
and the `seat_mismatch` check: a seat is a leaf, bound to a credential.

**Agreed membership.** Every member computes the same tree and
GroupContext for an epoch, and a fork is detectable (`ConflictingCommit`,
`epoch_authenticator`). That is the table's seating.

**Per-epoch secrets.** These are shared by every member, so they are not
private to any player. They can key table-level material
(`Group::safe_export` per component, mls-extensions §4.4). They cannot be
a fair coin. The committer of an epoch chooses its path secret, so it can
try many commits and keep one whose exported secret it likes. Spectators
who are members would also know the value. Game randomness must come from
a protocol among the players. The README's entry for
`shared-random-coin.md` makes the same point about the raw exporter.

**Signed transcripts.** A move's signature is the sender's
SignWithLabel over content that includes the GroupContext. Given the
signed content, the context and the leaf's credential, a third party can
verify it. A player could then prove to an arbiter what an opponent
sent, and could not later deny their own moves. For games this is
wanted. An emls member keeps it with `Group::application_evidence`,
which returns the signed `FramedContent`, its wire format and the
sender's signature; an arbiter checks it with
`protect::verify_application_evidence`, the sender's signature key and
the epoch's group context (`Group::context_in`).

**Not agreed order.** emls's threat model is explicit:

> MLS protects confidentiality and integrity against the delivery service
> (DS), but not availability or agreement (RFC 9420 §16.9, RFC 9750 §5).

The DS may reorder application messages (tolerated within a window),
"send different commits to different members (fork, split view)", and
"withhold commits or messages, or block a member". Loss detection "is the
application's" (`docs/threat-model.md` §3.1). Commits are ordered per
epoch. Application messages within an epoch have only per-sender
generation numbers, with no order across senders and no guarantee that
two members saw the same set. So "the DS sequences" is true only in the
sense that it chooses an order. Members must check that they agree on it.

### Mapping each server role

| Baize server role | Over MLS | How |
|---|---|---|
| Seat authentication, reconnect token | MLS | Leaf credential; credential identity → seat map agreed in GroupContext |
| Sequencing (who moved, in what order) | MLS + Baize | DS delivers; each move names the previous event hash (Baize's chain); members compare chain heads |
| Rules enforcement on public state | Every client | Same engine and Tier 2 WASM on each client; a move that fails is ignored by all and is evidence |
| Legal-move generation for bots | Every client | `AgentSession` already enumerates locally (AI-PLAYER-GUIDE "Using the SDK") |
| Dice, public random draws | Crypto | Shared coin among players |
| Shuffle and private deal | Crypto | Mental poker: joint shuffle, decryption shares sent to the recipient |
| Public reveal (flop, discard flip) | Crypto | Decryption shares broadcast |
| Simultaneous moves (sealed orders) | Crypto | Commit-reveal, which Baize already has |
| A player's own hidden choice (Stratego ranks, Battleship fleet, Mastermind code, Mr X's position) | Crypto, delayed check | Commitments; open the relevant ones as the rules demand; open all at the end to audit |
| Checking a move that depends on a hidden hand, when it is made | Trusted party, or ZK proof | See §3.5 |
| Fog of war | Trusted party, or heavy ZK | See §3.5 |
| Clocks, claim-window deadlines, abort and stall handling | Trusted party (weak) | DS timestamps or a referee member; see §6 |
| Spectators with delay | Trusted party (weak) | A relay into a second group |
| Undo | Players | Undo needs the opponent's agreement; nothing revealed can be un-revealed |
| Tamper-evident log | MLS + Baize | Baize's BLAKE3 chain, with signed MLS messages as the evidence |

## 3. Which Baize games fit which approach

This classification uses each game's `game.information`, zone
`visibility` and `authority` in `games/*.json`, and the game's real rules
where the definition is thin. Several `server_only` strings are not trust
operations at all: `score_calculation`, `resolve_side_pots`,
`determine_player_order`, `auction_resolution(bids)`, `scoring` in Go.
They are deterministic functions of public state, and every client can
compute them. Section 7 comes back to this.

### 3.1 MLS alone: perfect information, no chance

Tic-Tac-Toe, Chess, Go, Infinite Go, Checkers, Hex, Reversi, Connect Four,
Abalone, Bao, Mancala, Oware, Nim, Nine Men's Morris, Quarto, Hive, Shogi,
Xiangqi, Chinese Checkers, Polyomino and Polyiamond Placement, Dots and
Boxes, Ogre, Rubik's Cube, and both Colossal Caves (single player).

Every client runs the rules. Turn order decides who may send, so in
alternating games there is never a race to order. The only work is
agreeing on the move chain and handling a player who stops moving. Go's
`life_death_determination` and Infinite Go's `bounding_box_agreement` are
agreements between players, done as messages that both players sign.

### 3.2 Shared coin: public randomness

- Dice with a public result: Backgammon, Senet, Pig, Snakes & Ladders,
  Yahtzee, Risk, Hex Wargame (`roll_dice`, `resolve_combat` from a public
  table), Settlers of Catan (`roll(2d6)`), and Global Thermonuclear War
  (`roll_intercept`).
- Draws whose result is public at once: Carcassonne and Tile Kingdoms
  (`draw_visibility: public` on the tile pile), Azul's `fill_factories`
  (factories are public), and Pandemic's infection draws. When the drawn
  item is shown at once, nobody needs a pre-shuffled hidden deck. A draw
  is a uniform choice among the remaining items, made with a fresh coin.
  This is far cheaper than mental poker.
- Converting coin bytes to a die face or an index must avoid modulo bias,
  for example by rejection sampling as `vault.rs` does with
  `random_range`. A plain XOR of nonces taken modulo 6 is biased.

### 3.3 Commit-reveal: simultaneous moves

Rock Paper Scissors (`simultaneous` phase `choose`), Diplomacy, Global
Thermonuclear War (four simultaneous phases), and the simultaneous setup
or discard phases of Stratego, Battleship, Hearts (`pass`) and Cribbage
(`discard`). Baize already uses commit-reveal here
(AI-PLAYER-GUIDE "Commit-Reveal Games"). Today the server holds the
commitments. Over MLS, everyone does: all commits must be received before
any reveal counts. A player who commits and never reveals needs a rule
(§6).

The Hearts pass and the Cribbage discard are not purely commit-reveal.
The passed cards come from a mental-poker hand and go to one other player
(Hearts) or into a hidden crib (Cribbage). So they need the mental-poker
"transfer" operation of §3.4.

### 3.4 Mental poker: hidden hands and decks

Texas Hold'em, Bridge, Hearts, Gin Rummy, Cribbage, Uno, Ticket to Ride,
High Card, Dominoes, Chickenfoot, Triangle Dominoes, Scrabble (tile bag),
Mahjong (wall and dead wall), Skip-Bo, Pandemic (player deck), Clue, and
Hanabi.

The operations these need, in Baize's terms (`server_action` strings in
the definitions):

| Operation | Baize examples | Mental-poker form |
|---|---|---|
| shuffle | `shuffle(deck)` everywhere | Each player re-encrypts and permutes, with a shuffle proof |
| private deal | `deal(deck, hand, count:13, to:each_player)` | Every other player sends a decryption share to the recipient |
| public reveal | `reveal(deck, community, count:3)`, Uno's first discard | Every player broadcasts a share |
| burn | `burn(deck, discard, count:1)` | Move the ciphertext; decrypt nothing |
| hidden set-aside | Clue's `select_envelope`, Mahjong's `reserve(wall, dead_wall, count:14)`, the Cribbage crib | Move ciphertexts to a zone nobody decrypts yet |
| return and reshuffle | Scrabble `return_tiles`, Uno `reshuffle(discard_pile, draw_pile)`, Azul `refill_bag` | Re-randomize and shuffle a subset again |
| reveal to everyone but the holder | Hanabi `{"private": "others"}` | The holder sends its share to everyone else, not to itself |
| show one card to one player | Clue `show_card`, Uno's Wild Draw Four challenge | Shares to that player only, sent as a targeted message |

All of these exist in the Barnett-Smart style of mental poker
(threshold ElGamal, verifiable shuffles, Chaum-Pedersen proofs of
decryption shares). The README describes `mental-poker.md` as "the
primitive set an `emls-cardgame` add-on would need", which presumably
means this family.
Baize's SRA code can do shuffle, private deal and public reveal. It has
three problems for play without a server:

1. **No proofs during play.** A shuffle step is accepted if its hash
   chains and its length is right (`apply_shuffle_step`). A wrong
   decryption share shows up only as a garbled card, and nobody can tell
   who sent it. Everything is checked only in `verify_game`, after every
   player has revealed their keys.
2. **The audit reveals every card.** Revealing keys decrypts the whole
   deck: folded poker hands, the undealt stub, the Clue envelope of a
   game abandoned early. In poker, mucked hands are not shown on purpose,
   and the only escape is to skip the audit.
3. **All players or nothing.** One key per player encrypts the whole
   deck, so every card needs every player's layer. If a player leaves,
   every undealt card is lost (§6).

DESIGN "Serverless Play" also says a shuffle costs "O(n²) rounds for n
cards". With one shuffle step per player, Baize's own code takes N
sequential steps for N players, whatever the deck size. The same table
calls dealing "threshold decryption" with "all parties must cooperate",
which is N-of-N, not a threshold.

Information that is "private" but computable from public moves cannot be
hidden from clients that run the rules. Power Grid's `money` is
`{"private": "owner"}`, but it changes only through public bids,
purchases and income. Settlers of Catan's `hand` is private, but
resources come from public rolls, and only the robber's random steal is
hidden. Over MLS these zones are private by UI convention only, unless
the hidden parts (the steal) go through mental poker. This is not a
regression: Baize's own clients receive the same public events today.

### 3.5 Hard without a trusted party

**Hidden choices by one player, checked later.** Stratego
(`store_hidden_ranks`, `resolve_combat`), Battleship (`resolve_fire`,
`validate_placement`), Mastermind (`store_secret_code`,
`compute_feedback`), Scotland Yard (`mr_x_position` hidden), and Fury of
Dracula (`dracula_position`, `dracula_trail` hidden). No deck is involved:
the secret is the player's own choice. The player commits per item, for
example a Merkle root over per-piece or per-cell commitments. Rules that
reveal (Stratego combat, a Battleship shot, Mr X on turns 3, 8, 13 and
18) open the relevant commitment. That catches lies about what is
revealed. It does not stop an illegal hidden move when it is made: a
Stratego bomb that moves, Mr X travelling along an edge he has no ticket
for, a Battleship fleet that overlaps, a Mastermind score that does not
match the code. Those surface only in an end-of-game audit that opens
everything. For casual play, "caught at the end, loses the game" may be
enough. For a rated game it is a weaker guarantee than the server gives
today.

**Moves whose legality depends on the mover's hidden hand.** Following
suit in Bridge and Hearts, Uno's `wild_draw_four_eligibility`, Clue's
"I cannot disprove", Gin Rummy's knock deadwood (the hand is shown at the
knock, so that one is fine). The server checks these at once today
(PRFAQ, "What about cheating?"). Over MLS, the choices are:

- audit after the hand: the player opens their hand at the end, like a
  revoke penalty at a real bridge table;
- a ZK proof with each such move ("no card of the led suit remains in the
  ciphertexts dealt to me"). This is possible over ElGamal ciphertexts,
  but Baize would need a proof per rule, and no general mechanism exists;
- a trusted referee member that the cards are also dealt to. This is a
  server again, though one that can be named and audited in the group.

**Fog of war.** The engine's per-cell, per-player fog (`fog_of_war`,
`engine/src/transition.rs` `recompute_player_fog`) assumes one party
holds the whole map and computes each player's vision. No reference game
turns it on. Without a trusted party, each player would have to reveal
their units in cells the opponent can see, and nobody can check that
they did until the end. Doing it properly needs ZK proofs of the kind
built for on-chain hidden-information games. Treat fog of war as
"trusted referee required".

**Private random values.** Liar's Dice has per-player hidden dice
(`cup`, `{"private": "owner"}`, `roll_dice` server-only). A public coin
would show everyone's dice. One construction: the player commits to a
seed, the table then flips a public coin, and the dice are
`H(seed, coin)`. The player learns them at once. Nobody else learns them
until the seed is opened at a challenge. The player cannot choose the
dice, because the seed was fixed before the coin.
shared-random-coin.md covers this as "Private random values".

**Clocks.** See §6.

## 4. AI players as scoped members

AI-PLAYER-GUIDE describes a bot as an ordinary WebSocket client. It sends
`hello` with `client_type: "bot"`, gets a seat, and reads `legal_moves`
that the server computed. Over MLS:

- **A bot that holds a seat is a full player** in the cryptographic
  sense. It holds its own mental-poker key share, sends decryption shares,
  takes part in every shuffle and coin flip, and its liveness blocks
  everyone else exactly as a human's does. "Scoped" cannot mean "fewer
  protocol duties" for a seated bot.
- **Scope is about authority, not secrecy.** Any member gets the epoch
  secrets and reads every application message. What scoping can limit is
  what the others accept from it. A bot leaf may send moves for its own
  seat and protocol messages, and may not propose Add, Remove or
  GroupContextExtensions. emls's `CommitPolicy` can refuse such
  proposals and commits (`docs/design/core-api.md` §7). Baize's adapter
  ignores game messages from leaves with no seat. The README assigns
  `scoped-members.md` a `member_scopes` component (0x8004), so a seat
  role there would be "post game messages for seat S". room-policy.md's
  permission bits (`post`, `add`, `remove_other`, `commit`) already
  cover "may not add or remove".
- **The bot computes its own legal moves.** It no longer gets
  `legal_moves` from a server. `baize.sdk.AgentSession` already
  enumerates moves from a definition and a state (AI-PLAYER-GUIDE "Using
  the SDK for Local Move Enumeration"). The `Agent` loop's "wait for your
  turn" becomes "wait until the agreed chain says it is my turn".
- **A hosted model sees what its seat sees.** A bot run by a third party
  learns its seat's private cards and the whole public table. That is no
  worse than a human player, but the table should know the seat is a bot.
  The credential, or the role component, should say so.
- **Advisers and kibitzers.** A model that advises a human but does not
  play should not be a member. Once inside the group it would read the
  table, but not the human's hand. It would also be one more party that
  must be online for nothing. It belongs on the human's side of the
  connection. A commentator bot is a spectator (§5.5).
- **Bots make good referees.** For the "trusted party" items of §3.5 and
  §6, a referee bot member that the players choose, and that is listed in
  the group, is a more honest arrangement than an invisible server. It
  can hold clocks, send `Remove` as a member or as an
  `external_senders` hub (`docs/threat-model.md` §3.6), and act as an
  audit escrow. It is still trusted.

## 5. Integration sketch

### 5.1 Layering

```
 Baize client UI (<baize-game>, terminal, Agent)
 Baize engine (Rust or Python; CEL, perturbers, Tier 2 WASM)
 baize-mls table adapter      <- new: seats, chain, trust services
   coin | mental poker | commitments   <- per the sibling notes
 emls Group (+ emls-extensions, emls-targeted), emls-driver store
 delivery service (any; it sees ciphertext and AAD)
```

The adapter is std code. emls is `no_std` and sans-IO and reads no clock
(`crates/emls/README.md`). The adapter supplies `Env::now`, randomness and
signatures, and drives timeouts itself. This matches Baize's split, where
the engine is pure and the transport owns time.

### 5.2 Where state lives

**GroupContext (an `app_data_dictionary` component, emls-extensions):**
small facts that every member must agree on and that a joiner needs from
the GroupInfo.

- `baize.table`: game-definition digest, Tier 2 module digest (as
  BINDING-SCENE "WASM Module" already does with `sha256`), trust-mode
  parameters (group, curve, deck encoding), and the map from credential
  identity to seat and role. Use identities, not leaf indices, because
  leaf indices are reused after a Remove (room-policy.md "State").
  This needs its own private component ID in the README's table. If
  `mental-poker.md`'s `card_game` component (0x8007) ends up holding
  per-table parameters, the trust-mode part belongs there.
- `baize.checkpoint`: the event-chain head and state hash at the last
  checkpoint (§5.4).

The component's handler (`emls_extensions::Component`) can enforce rules
such as "seats change only while the table is in setup". The
GroupContext goes into every epoch's key schedule and is sent whole in
every GroupInfo and Welcome, so keep it to hashes and small maps, never
game state.

**Application messages:** the moves and the protocol traffic. Everything
in §5.3 is a PrivateMessage. Put
`(table id, sequence, previous event hash)` in `authenticated_data` (as
SafeAAD if the group uses it). The AAD is in the clear, so a DS can
sequence and detect forks of the chain without reading moves. It already
sees message count and timing anyway.

**Targeted messages (`emls-targeted`):** anything meant for one player:
decryption shares for a private deal, a Clue `show_card`, a Hearts pass.
They are encrypted to the recipient's leaf and signed by the sender
(`crates/emls-targeted/src/lib.rs`). With mental poker the share is
useless to anyone else anyway. Targeting also hides from the rest of the
table *which* positions went to whom, and it keeps the shares out of
spectators' hands.

**Each client:** the full engine state for its own view, the Baize event
log, and its private keys (mental-poker key share, commitment openings).
These keys must be persisted as carefully as MLS state. A player who
loses them can never contribute their share again.

### 5.3 Message types

A first cut, in Baize's own vocabulary. Encoding: Baize's JSON with its
canonical serialization, since hashes are taken over it (PRFAQ "biggest
technical risks" item 2).

| Message | Sent by | To | Replaces |
|---|---|---|---|
| `move {seq, prev, action}` | seat whose turn it is | group | `submit_move` / `move_confirmed` |
| `claim {seq, prev, claim}` | eligible seat | group | `submit_claim` |
| `commit {seq, prev, hash}` / `reveal {..., value, nonce}` | seat | group | the same Baize actions, without the server's buffer |
| `coin_commit` / `coin_reveal` | every seat | group | `request_random` / `random_result` |
| `shuffle_step {deck, proof}` | each seat in turn | group | `shuffle_deck` (`mental_poker_data`) |
| `share {positions, shares, proofs}` | each other seat | recipient (targeted) or group (public reveal) | the server's `deal` / `reveal` |
| `ack {seq, state_hash}` | every seat | group | `acknowledge_state` |
| `audit {keys or openings}` | every seat, at the end | group | `verify_game` input |
| `resign`, `timeout_claim`, `abort` | seat or referee | group | server-side clock and disconnect handling |

`move_rejected` disappears. Every client validates every move. An invalid
move is ignored by all honest clients, and because it is signed it is
evidence. `state_sync` becomes "replay the chain". A member that lost
state rejoins (external commit, or re-add plus Welcome) and fetches the
log from peers. Every entry is signed and chained, so peers cannot alter
it, though they can withhold it.

### 5.4 Agreement on the move order

Two designs, which can be combined:

1. **Chain in application messages.** Each move names its predecessor's
   event hash. In turn-based phases only one seat may move, so honest
   members see one chain. A DS that splits the view must show members
   different chains. They notice when any `ack` arrives, or when the next
   mover's `prev` does not match. This is cheap and needs no epoch
   churn, but detection waits for the next message from another member.
2. **Moves or checkpoints in commits.** An `AppEphemeral` proposal
   carrying the move (or an `AppDataUpdate` of `baize.checkpoint`),
   committed without an UpdatePath (emls-extensions: "AppDataUpdate and
   AppEphemeral proposals need no UpdatePath"). The move then enters the
   transcript hash. A member on a different fork cannot decrypt anything
   from the next epoch, so a split view fails loudly and at once. The
   cost is one epoch per move, with one signature and a key schedule
   for everyone. Concurrent senders (claim windows, coin flips) would
   also contend for the epoch, so this suits turn moves, not protocol
   chatter.

Suggested: design 1 for every message, plus a checkpoint commit at hand,
round or phase boundaries. That bounds how long a split view can go
unnoticed without paying an epoch per move.

[transcript-checkpoints.md](transcript-checkpoints.md) covers the
generic half of this: per-sender hash chains, gap detection, and
detection of a *sender* who equivocates. Every member can derive every
ratchet key, so a player could sign two different moves under one
generation and send one to each opponent. That note says it gives no
order across senders. Baize supplies that order itself: turn structure
says who may send next, and `prev` says what the move follows. Claim
windows and coin rounds, where several seats send at once, need a
deterministic tie rule over the set of messages, for example "all claims
that name the same `prev`, resolved by the trigger's `priority` list"
(`engine/src/runtime.rs` `ClaimWindow`), not over arrival order.

### 5.5 Spectators

A `HubGroup` cannot read PrivateMessages (`docs/design/core-api.md` §6;
`docs/threat-model.md` §3.6), so it cannot watch a game played in
application messages. A spectator therefore has to be a member: a
scoped, read-only leaf that may send nothing. It sees every public move.
It cannot see private cards, because they reach only their owners through
decryption shares and targeted messages. What it cannot have is Baize's
"broadcast delay" (DESIGN Decided Questions 5): a member reads in real
time. Delay needs a relay member that republishes public events, late,
into a second "gallery" group. The relay is a trusted party, but only for
timing.

## 6. Costs and limits

**Latency.** Over a DS, a "round" is one message through the DS to
everyone (roughly one RTT).

- Perfect-information move: one round, as today.
- Dice: commit-reveal is two rounds, and every player must be online for
  every roll, not just the mover. Committing up front to a hash chain of
  nonces (reveal one preimage per roll) cuts this to one round per roll
  after setup. That is the coin note's business.
- Shuffle: N sequential steps for N players, each with its proof. A
  4-player Bridge deal is 4 sequential rounds, then one round of shares
  for the deal.
- Private deal: one round, but it needs shares from all other players.
- Simultaneous phase: two rounds, against one through a trusted buffer.

**Sizes.** SRA over a 2048-bit group: 256 bytes per card per message, so
a 52-card shuffle step is about 13 KB, and Skip-Bo's 162 cards about
41 KB. DESIGN "Server Security Model" caps WebSocket messages at 64 KB,
and AI-PLAYER-GUIDE "Server Limits" says 1 MB. The two documents
disagree. EC ElGamal over a 32-byte group: 64 bytes per card, so a
52-card deck is about 3.3 KB, plus a shuffle proof. Shuffle proofs of
the Bayer-Groth kind grow with roughly the square root of the deck size,
a few kilobytes here. A decryption share with a Chaum-Pedersen proof is
about 96 bytes per card per player. emls sets no size limit beyond what
the caller's DS accepts. Large messages are reasonable to send as
ordinary application messages.

**Computation.** SRA needs a 2048-bit modular exponentiation per card per
step, and verification means redoing them at the end. ElGamal with proofs
moves that cost into each step but makes every step checkable at once.
Either is small next to human thinking time and large next to an RNG
call on a server. The PRFAQ's "a single commodity server can host
thousands of concurrent games" was not written with this in mind, but
here the cost falls on the clients.

**Dropouts.** This is the hardest limit. With N-of-N keys (Baize's SRA),
a player who leaves takes their key layer with them. No undealt card can
ever be decrypted, and the hand cannot continue. Options:

- t-of-N threshold keys: play continues, but any t colluders can read
  every card;
- escrow each player's share with a referee bot, which is trust again;
- end the hand and replay it from a fresh shuffle, keeping only public
  results.

MLS membership adds a second question: does `Remove` of a stalled player
end their seat? Baize's `timeout_result` (`loss`/`draw`/`none`, DESIGN
Decided Questions 9) is the obvious hook, but it needs a time source.

**Stalling and aborts.** emls reads no clock, and DS delivery is not
guaranteed (`docs/threat-model.md` §5.5). Someone must decide "too late":

- the DS, trusted for liveness only: it timestamps receipt and signs a
  timeout notice, for example as an `external_senders` hub that proposes
  a Remove;
- a referee member;
- the waiting players, by a signed claim, accepted if a quorum agrees.
  This fails in two-player games.

Every commit-reveal step has a last-revealer problem. The last player to
reveal knows the result first and can refuse to reveal. That can bias a
coin, or stop a hand they are losing. So the protocol needs an abort
rule (refusing to reveal counts as a loss or forfeit), and an abort rule
needs a timeout, which needs a clock. Baize's server owns this today.
Without a server it is the most important thing to decide.

**Collusion.** No cryptography stops players sharing their own cards out
of band. That is the same as with a trusted server. Mental poker stops
outsiders and non-colluding players from learning cards. With N-of-N
keys no coalition short of everyone can read undealt cards. With t-of-N,
any t can. Commit-reveal and coins are safe against any coalition that
does not include everyone, except for the abort bias above.

**What the DS still learns.** Who is at the table (from the tree, if
commits are PublicMessages, which is the emls default;
`docs/threat-model.md` §3.6), message timing and sizes, and the AAD chain
counters. Timing leaks something in some games: a long pause before a
poker call. The DS sees the same timing today.

## 7. Gaps

### In Baize

1. **A closed vocabulary for trust operations.** `server_only` entries
   are free text: `roll_dice`, `roll(dice)`, `roll(2d6)`,
   `roll_dice(die)` and `roll_intercept` all mean "public dice". Others,
   like `score_calculation`, `determine_player_order` and
   `life_death_determination`, are not trust operations at all. A
   transport cannot map these to protocols mechanically. DESIGN's claim
   that "the game definition does not change between transports" needs
   a small fixed set (shuffle, deal-private, reveal-public, set-aside,
   transfer, roll-public, roll-private, commit, open), with everything
   else moved to `client_verifiable` or `wasm_required`.
2. **Wire mental poker into a trust mode, or replace it.** `TrustMode::
   MentalPoker` is never selected, and no transition consumes shuffle
   steps or shares. If the transport is MLS, ElGamal with shuffle and
   share proofs fits better than SRA: errors are caught at each step,
   the end-of-game audit reveals nothing extra, and t-of-N is possible.
   The ROADMAP's "Adopt WASI-Crypto" item is the same backend change.
3. **Committed hidden zones.** A trust mode for "the owner's own secret,
   opened by rule": Stratego ranks, Battleship cells, Mastermind code,
   Mr X's and Dracula's positions. Plus a defined audit phase and a rule
   for what an audit failure does to the result.
4. **Private randomness** (Liar's Dice), as §3.5 describes.
5. **Abort and timeout semantics in the schema.** `timeout_result`
   exists in DESIGN Decided Questions 9. I found no `time_control` in
   `schema/game-definition.schema.json`. An `abort_result` is needed for
   refusing to reveal or to share.
6. **Hidden-hand legality.** Decide, per rule, between "audit later",
   "prove now" and "referee". Rules like follow-suit would carry a flag
   that says which.
7. **Fix the code-versus-document mismatches found while reading:**
   - The Rust filter treats Hanabi's `{"private": "others"}` as visible
     to nobody (`engine/src/visibility.rs` checks only `"owner"`).
   - Rust does not execute `server_action`s or populate the vault, as §1
     describes.
   - `draw` results are broadcast to every seat.
   - DESIGN says "O(n²) rounds" and "threshold decryption".
   - The commit preimage `"{value}|{nonce}"` is ambiguous if a value
     contains `|`. A length-prefixed, domain-separated encoding is safer
     once commitments go between untrusting peers rather than through a
     server.
8. **Determinism across clients.** Every client is now the referee, so
   any divergence is a fork. Rust and Python already share test vectors.
   Felt has `Float` (`FELT.md` "Primitive Types"), and WASM float NaN bit
   patterns are not deterministic, so either ban floats in game logic or
   canonicalize NaNs.
9. **A transport binding document,** like BINDING-SCENE.md: "Baize over
   MLS", covering the seat component, the message set, and checkpoint
   rules.

### In emls

1. **Agreement.** emls rightly leaves application-message ordering to
   the application. transcript-checkpoints.md would give per-sender
   completeness and equivocation detection. A Baize table also needs
   cross-sender order, which it can define itself (§5.4). A reusable
   "chained application messages" helper (previous hash in SafeAAD) would
   serve any replicated state machine, not only Baize.
2. **Transferable evidence.** Now provided: `Group::application_evidence`
   and `protect::verify_application_evidence` let signed moves be shown
   to an arbiter.
3. **Scoped roles.** A role marker and the `CommitPolicy` that enforces
   it (`scoped-members.md`, room-policy.md).
4. **Read-only observers.** A `HubGroup` cannot read application messages.
   Spectators need either a member role that sends nothing, or a defined
   relay pattern.
5. **Time.** The core is right not to read a clock. But a table needs a
   documented pattern for DS-attested or referee-attested timeouts that
   end in a Remove.
6. **The coin and mental-poker libraries themselves.** Whether they live
   in emls (as add-ons that use exporter secrets for domain separation
   and targeted messages for shares) or outside it is a decision for the
   sibling notes.

## 8. Recommendations

1. **Start with the perfect-information games.** Seats as leaves,
   `baize.table` in the GroupContext, moves as chained application
   messages, checkpoint commits per game. This exercises the adapter,
   the agreement check and replay-from-log, with no new cryptography.
   The 26 games of §3.1 run this way.
2. **Add the shared coin next,** with an abort rule and a timeout
   source decided up front. Backgammon and the tile-drawing games follow.
   Do not use MLS exporter secrets as the coin.
3. **Build mental poker on ElGamal with proofs rather than porting SRA**
   (or alongside it). Start with High Card and Texas Hold'em, which
   exercise deal, burn, public reveal and mucking.
4. **Add committed hidden zones with an end-of-game audit** for Stratego,
   Battleship, Mastermind and Scotland Yard. Say plainly that hidden
   moves are checked late.
5. **Keep a referee option.** Fog of war, immediate hidden-hand checks,
   clocks and spectator delay are simpler with a named referee member
   than with ZK. Being a listed member it can audit and be audited, which
   is still better than today's unseen server.
6. **Normalize `server_only`** in Baize before any of this, since the
   transport dispatches on it.

### Where the Baize documents agree or conflict with these notes

- **Agree:** DESIGN "Serverless Play" and PRFAQ ("Do games require a
  central server?") already frame the authority block as a
  transport-independent interface, with commit-reveal first and mental
  poker later. Baize's commit-reveal-first rule ("Why does commit-reveal
  ship before mental poker?") fits the order recommended here.
- **Conflict, sequencing:** DESIGN lists "Consensus protocol or
  designated-verifier ordering" for move sequencing. MLS is neither. Its
  DS chooses an order, and members only detect disagreement. For
  turn-based games that is enough. For claim windows and coin rounds the
  chain and a timeout rule must settle ties.
- **Conflict, randomness:** DESIGN's commit-reveal has a *server*
  committing to its own value. Over MLS every player contributes, which
  DESIGN also describes ("XOR of all nonces"), but it says nothing of the
  last-revealer abort or of modulo bias.
- **Conflict, mental-poker claims:** README and ROADMAP describe mental
  poker as implemented with "authority-aware trust mode dispatch". The
  code has the SRA primitives but no dispatch (§1). The sibling note
  should not assume Baize's mental poker is usable as is.
- **Conflict, auditing:** Baize's `verify_game` audits by revealing all
  keys. In poker that discloses mucked hands. If `mental-poker.md`
  proposes per-step proofs, it removes the need for that audit.
- **Complement, the event log:** Baize's BLAKE3 hash-chained, signed-by-
  MLS log is the natural agreement and dispute record. With the signed
  content emls exposes (§7, emls item 2), a dispute can present signed
  MLS plaintexts plus the chain. The PRFAQ's "verify game integrity after
  the fact without trusting any single server" then becomes true, where
  today the log is written by the server it is meant to check.
- **Complement, the scene binding:** BINDING-SCENE.md's rule, "Never
  write a hidden value into Scene", is the same rule as "never put hidden
  values in GroupContext or in cleartext AAD". Its module digest in
  `worldState.wasmModule` is the same idea as `baize.table`.
- **Complement, licensing:** the reference server is AGPL because
  "players deserve to verify it" (README "License"). An MLS table with
  no server, or with only a listed referee, moves that verification from
  reading server source to checking signed messages.

## Open questions

1. What guarantee should a rated Baize game give? "Cheating is caught at
   the end of the hand" is enough for casual play. Is it enough for
   tournaments, or do rated games keep a referee?
2. Who supplies the clock: the DS, a referee member, or a quorum of
   players? And what counts as an abort?
3. Is the SRA code worth keeping once there is an ElGamal path, or is it
   a stepping stone?
4. Are Power Grid's money and Catan's hand meant to be secret, or only
   undisplayed? Over MLS only the second is possible without mental
   poker.
5. Should spectators be members at all, or always sit behind a relay?
6. Does a move belong in a commit (agreement now, one epoch per move) or
   in an application message with periodic checkpoint commits? This note
   suggests the latter, but it is a guess until someone measures it.
