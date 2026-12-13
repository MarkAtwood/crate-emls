# Design notes: private MLS extensions on emls

Status: ideas, 2026-12-10. Nothing here is implemented. Each note
sketches an extension a deployment could build on emls's add-on hooks
without changing the core, and says plainly where the core lacks a hook
("needs:").

| Note | Pitch |
|---|---|
| [governance-k-of-n.md](governance-k-of-n.md) | Removes and admin changes take effect only with k approvals from n voters, checked by every member's `CommitPolicy`. |
| [room-policy.md](room-policy.md) | Roles, permissions, retention and "who may add" as agreed GroupContext state that a server cannot show differently to different members. |
| [transcript-checkpoints.md](transcript-checkpoints.md) | Members publish per-sender hash chains over the application messages they received, so drops, withholding and sender equivocation show up. |
| [exporter-side-channels.md](exporter-side-channels.md) | Keys for calls, attachments, backups and capability URLs from the exporters, and what retaining epochs costs in FS and PCS. |
| [scoped-members.md](scoped-members.md) | Bots and AI agents as members whose rights are granted by group state, never by their own leaf. |
| [provable-threads.md](provable-threads.md) | Sub-groups that prove, through a branch resumption PSK, that they descend from a room and that their members were in it. |
| [shared-random-coin.md](shared-random-coin.md) | Commit-reveal randomness over MLS, why the raw exporter is not a fair coin, and the options for the last-revealer problem. |
| [mental-poker.md](mental-poker.md) | The primitive set an `emls-cardgame` add-on would need, and what MLS does and does not give a card game. |
| [zcash-settlement.md](zcash-settlement.md) | Paying out card-game stakes with Zcash and no custodian: FROST pots, transparent script, per-hand collateral, and the gap none of them closes. |
| [baize-over-mls.md](baize-over-mls.md) | How a Baize game table could run inside an MLS group, and which of Baize's server roles MLS, the coin and mental poker can replace. |

## Shared conventions

### Private code points

RFC 9420 §17 reserves 0xF000-0xFFFF for private use in the extension,
proposal and credential type registries. draft-ietf-mls-extensions-11
§7.5 reserves 0x8000-0xFFFF of the component ID registry for private
use. Private values are not coordinated with anyone, so a deployment
that uses them must make sure no other private extension in the same
groups reuses them. The notes draw from one table so they do not
collide with each other:

| Code point | Kind | Used by |
|---|---|---|
| component 0x8001 | `room_policy` (AppDataUpdate state) | room-policy, scoped-members |
| component 0x8002 | `governance` (state and votes) | governance-k-of-n |
| component 0x8003 | `transcript_checkpoint` (AppEphemeral, application data) | transcript-checkpoints |
| component 0x8004 | `member_scopes` (AppDataUpdate state) | scoped-members |
| component 0x8005 | `thread_link` (AppDataUpdate state) | provable-threads |
| component 0x8006 | `shared_coin` (state and AppEphemeral) | shared-random-coin |
| component 0x8007 | `card_game` (state and application data) | mental-poker |
| component 0x8008 | `baize_table` (seats, roles, definition digests) | baize-over-mls |
| component 0x8009 | `baize_checkpoint` (event-chain head) | baize-over-mls |
| components 0x8010-0x801F | safe-exporter consumers (calls, blobs, capability URLs) | exporter-side-channels |
| extension type 0xF001 | `scope_claim` leaf extension (informational only) | scoped-members |
| credential type 0xF001 | `agent` credential (optional) | scoped-members |

Component IDs of the form 0x?A?A (0x8A8A, 0x9A9A, ..., 0xEAEA) are
GREASE values (RFC 9420 §13.5, which the extensions draft applies to
component IDs in §5.2), and `emls_extensions::grease_leaf_support` puts
them in leaves. None of the IDs above has that form; any added later must
avoid it too. The 0xF000 range contains no GREASE value
(`emls::grease::VALUES` ends at 0xEAEA).

Where possible the notes carry their data in the extensions draft's
AppDataUpdate (group state) and AppEphemeral (one-commit data)
proposals, and in application messages framed with
`emls_extensions::content::frame`, rather than in new private proposal
types. That keeps the number of code points every member must support
small, and lets the `app_components` requirement do the capability
negotiation. The draft's AppDataUpdate (0x0008), AppEphemeral (0x0009)
and `app_data_dictionary` (0x0006) code points are still "suggested"
and may change before IANA assigns them.

### The hooks

All of these are in `crates/emls/src/registry.rs` or
`crates/emls-extensions/src/lib.rs`:

- `CommitPolicy::check_proposal(&ProposalCheck)` and
  `CommitPolicy::check_commit(&CommitCheck)`: refuse, never rewrite. One
  per `Registry` (`Registry::set_commit_policy` replaces any earlier
  one); a deployment that uses several of these notes registers a
  `CommitPolicies` listing each note's policy, which all must accept,
  the first refusal giving the reason.
- `ExtensionHandler::validate_leaf` (with `LeafCheck`),
  `validate_group`, `validate_change`, `validate_epoch` (with
  `EpochCheck`), `validate_successor`, `validate_authenticated_data`.
- `ProposalHandler` for private proposal types, if one is ever needed.
- `emls_extensions::Component::{update, ephemeral, remove, validate_epoch}`, registered
  with `emls_extensions::register`.
- `Group::export`, `Group::export_in`, `Group::safe_export`,
  `Group::epoch_authenticator`, `Group::resumption_psk_id`,
  `PskStore`.
- `Received::Application { epoch, sender, generation, .. }`,
  `Sent::generation`, `Received::Commit { proposals, .. }`.

### A rule that runs through every note

MLS forks a group when members disagree on whether a commit is valid:
those who refuse it stay in the old epoch. So every rule that can refuse
a commit must be a pure function of what every member sees identically:
the old GroupContext, the old tree, the commit's proposals and senders,
and the new epoch's extensions. Never local time, local settings, or
messages some members may not have received. Rules that do depend on
those things belong after the commit, at the application level, and
must treat a bad input as void rather than refuse the commit. The notes
mark which of their checks are which.

### needs: (hooks emls lacks), collected

- Mostly done: `CommitCheck`, `ProposalCheck` and `EpochCheck` carry
  the group's suite operations (`ops`). `ExtensionHandler::validate_leaf`
  and `Component::update` and `Component::ephemeral` still get none, and
  the components no context or tree; a component that verifies a
  signature or a hash does it in `validate_epoch`, which sees the new
  state and the commit's proposals. (governance, coin, scoped-members)
- Done: `EpochSource::Commit` gives `validate_epoch` the commit that
  produced the epoch, as the `CommitPolicy` saw it (old context and
  tree, committer, proposals with their senders, authenticated data),
  next to the new extensions and tree. A rule that needs both the old
  state and the new, such as "a committer may not grant a role higher
  than its own", is one check there. (room-policy, scoped-members)
- No role marker: emls has no notion of a member's role or scope. Every
  note that needs one defines it as application state (`member_scopes`,
  `room_policy`) and enforces it in its own `CommitPolicy`.
  (scoped-members, room-policy, baize-over-mls)
- No read-only observer: a `HubGroup` reads no application messages, and
  a member that reads them can always send. A spectator is a member
  whose posts others ignore by convention; emls has no mode in which a
  member's client refuses to send, nor a defined relay pattern.
  (scoped-members, baize-over-mls)
- Done: `Component::validate_epoch` is the per-component group
  validation hook. `emls-extensions` runs it for every registered
  component on every settled epoch, with the component's state and the
  `EpochCheck` (new tree and extensions, the commit, the suite's
  operations). (room-policy)
