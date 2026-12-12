# Virtual clients (draft-ietf-mls-virtual-clients-02): what the core provides

Under the draft, several *emulator clients* share an emulation group
and act in higher-level groups as one *virtual client*. Every emulator
must be able to reproduce what any other did on the virtual client's
behalf. Every secret behind a virtual-client operation is therefore
derived from the emulation group, not drawn at random. That covers:
KeyPackage init and encryption keys, leaf encryption keys, the first
path secret of a commit, the external init secret, and the
PrivateMessage reuse guard. The derivation inputs travel encrypted in a
`DerivationInfo` component of the virtual client's LeafNode.

## Decision

An add-on (`emls-virtual-clients`) can do the derivations, the operation
secret tree, the `DerivationInfo` component, the FF1 reuse guard,
generation IDs and the state transfer, on top of the core hooks below.
The hooks are draft-independent and are in the core. The add-on waits
for an interop peer or the draft's working-group last call: the draft
(-02) still changes its derivations and state-transfer structures
between revisions.

## What the core already provides

- **The creator's leaf source:** `Group::create` gives the creator's
  leaf the `key_package` source, as §5.4 requires.
- **Persistent state an emulator can hand over:** a group's state is its
  keyed parts (`Changes`, `GroupState::from_parts`). That is the
  material §6.1.2's state transfer needs for each higher-level group.
- **Leaf extensions:** a caller that chooses a leaf's key material knows
  its encryption key, so it can build the `DerivationInfo` component and
  pass it as an ordinary leaf extension.

## Hooks the core provides

1. **Caller-chosen key material** (§5.2, §5.3), in place of the RNG, as
   explicit parameters (module `emls::seed`):
   - `create_key_package_with_seeds` takes `KeyPackageSeeds`, the init
     and encryption key seeds, and draws no randomness;
   - a commit with a path takes the leaf key seed in
     `LeafChange::encryption_key_seed` and the first path secret
     (`path_generation_secret`) in `CommitOptions::first_path_secret`;
   - `frame_update` takes the new leaf's key seed in
     `LeafChange::encryption_key_seed`;
   - `join_external` takes the leaf key seed and first path secret in
     `ExternalJoinParams`.

   A `RandomSource` that replays derived bytes would also work, but it
   depends on the order in which the core draws randomness. That order
   is not API, so the hooks are explicit parameters. A `KeySeed` must be
   at least the suite's `Nsk` bytes and a `FirstPathSecret` exactly
   `Nh`. Neither is `Clone`, nor are the options that carry them: a seed
   used twice is a key used twice.
2. **Following one's own leaf's commit without a `StagedCommit`**:
   `Group::follow_own_commit` takes the `PathSeeds` (leaf key seed and
   first path secret, re-derived from the `DerivationInfo`), checks that
   the path's public keys are the ones they derive, then applies the
   commit. Without them, a commit with a path is still refused with
   `Check::OwnCommit`.
3. **External commits by the virtual client** (§5.3, §5.5.2). The
   emulator that commits makes an `ExternalInit` from the GroupInfo
   first, so it knows the `external_init_secret` before it builds the
   leaf whose `DerivationInfo` carries it, and passes it in
   `ExternalJoinParams::external_init`. Another emulator follows with
   `Group::follow_external_commit`, from the same GroupInfo, the commit,
   the init secret and the `PathSeeds`, whether or not it is already a
   member; a member can then take over its old group's past epochs with
   `adopt_past_epochs`.
4. **A caller-computed reuse guard** (§5.6.2). A `ReuseGuard` wraps a
   function of the message's key-schedule nonce and the sender's leaf;
   `Unsigned::with_reuse_guard` and `CommitOptions::reuse_guard` use it
   for a PrivateMessage instead of four random bytes.
   `Received::Application::guard` gives a receiver the reuse guard and
   the nonce, to attribute the message to an emulator.
   A computed guard is deterministic, so it gives up the random guard's
   protection after a storage rollback: an emulator restored to an
   earlier ratchet state repeats key, nonce and guard exactly (threat
   model §4.2).
5. **The generation of a sent PrivateMessage** (§5.6.3), for the
   generation ID a sender may give the DS: `Sent::generation`. The
   ratchet type follows from the content type.

Sending application messages from the virtual client's leaf needs no
further hook: each emulator holds the virtual client's group state and
encrypts with its own reuse guard. The draft's generation coordination
through the DS is the application's.
