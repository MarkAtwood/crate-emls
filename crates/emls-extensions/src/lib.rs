//! draft-ietf-mls-extensions-11 as an emls add-on: application
//! components, the `app_data_dictionary` extension, the AppDataUpdate,
//! AppEphemeral and SelfRemove proposals, safe AAD and last-resort
//! KeyPackages.
//!
//! The [`safe`] module has the Safe Application Interface's labeled HPKE
//! and signature operations (§4.2, §4.3).
//! The [`content`] module has AppAck (§6.1) and content advertisement
//! (§6.2): media type lists, the `application_data` framing, and the
//! members a group's required media types would leave out.
//!
//! [`register`] installs the extension's rules in a [`Registry`] together
//! with the application's [`Component`]s, the logic that decides what each
//! component's state may become. An application whose logic is one rule
//! for every component, rather than a handler per component, gives
//! [`register_with`] a [`ComponentRules`] in [`Registration::other`]
//! instead; it serves every component ID the registry does not name.
//! Both are registered once for a group and shared by its members: a
//! component's new state goes into the next GroupContext, so members
//! that compute it differently derive different epoch secrets. The core then enforces the draft's rules
//! through its add-on hooks; it needs no other change:
//!
//! - A leaf whose `app_data_dictionary` has an entry its `app_components`
//!   does not list is invalid, as is a leaf that lacks a component the
//!   group's `app_components` or `safe_aad` requires (§5).
//! - A group context whose dictionary has an entry its `app_components`
//!   does not list is invalid, when created, joined, observed or produced
//!   by a commit (§5).
//! - A GroupContextExtensions proposal must carry the current
//!   `app_data_dictionary` unchanged (§4.7).
//! - AppDataUpdate proposals are applied per component after the
//!   built-in proposals, so after any GroupContextExtensions, and after
//!   any AppEphemeral wherever the commit lists them (§4.8), and a list
//!   with both an update and a remove for a component, two removes, or a
//!   remove of absent state is invalid (§4.7).
//! - AppDataUpdate and AppEphemeral proposals need no UpdatePath and may
//!   come from external senders and in external commits (§4.7, §4.8).
//! - A leaf in a group whose `required_wire_formats` names a wire format
//!   must list it in its `supported_wire_formats`, whether the leaf is
//!   checked on its own or the group's tree is checked against new
//!   context extensions (§5). The wire formats of RFC 9420 itself are
//!   supported by every client and need not be listed.
//! - In a group whose `app_data_dictionary` has `safe_aad`, every
//!   message's `authenticated_data` must be a SafeAAD, its items sorted
//!   and each for a component `safe_aad` lists, an empty list when no
//!   component has data (§4.9): members refuse to frame or accept
//!   anything else, and hubs to accept it. [`SafeAad::for_group`] reads
//!   the items.
//! - A SelfRemove removes its sender with the commit's Removes, needs an
//!   UpdatePath, comes only from members as a PublicMessage, and is
//!   committed only by reference, including by external commits; a
//!   Remove of the same leaf in one commit is invalid, as is a commit by
//!   the leaving member (§6.3). [`self_remove`] makes one, and an
//!   external joiner passes pending SelfRemoves to
//!   [`Group::join_external`](emls::group::Group::join_external) in
//!   `pending`.
//!
//! The components this document defines, `app_components`, `safe_aad`
//! and `content_media_types`, are updated by whole value as §5.1
//! describes, without application logic.
//!
//! Four of those checks read a corner the draft leaves open, where
//! another implementation reads it differently;
//! [`register_with`] takes a [`ValidationPolicy`] that relaxes them one
//! by one, for a deployment that must interoperate with such a peer.
//! [`register`] relaxes none.
//!
//! # Limits
//!
//! - The exporter tree (§4.4) and application PSKs (§4.5) change the key
//!   schedule, so the core implements them: `Group::safe_export`,
//!   `Group::safe_export_in` and `Psk::Application`.
//! - The [`multi`] module has the multi-credentials (§6.5), registered
//!   separately with [`multi::register`], since checking bindings needs
//!   the application's crypto provider and credential validation.
#![no_std]

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

pub mod content;
pub mod multi;
pub mod safe;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls::Result;
use emls::error::Check;
use emls::messages::{
    Bytes, Extension, ExtensionMessages, ExtensionType, Extensions, GroupContext, KeyPackage,
    LeafNode, ProposalType, Sender, WireFormat,
};
use emls::registry::{
    EpochCheck, EpochSource, ExtensionHandler, LeafCheck, ProposalHandler, Registry,
};
use emls::tree::PublicTree;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

pub use emls::messages::ComponentId;

/// The `app_data_dictionary` extension type (suggested value).
pub const APP_DATA_DICTIONARY: ExtensionType = emls::key_package::APP_DATA_DICTIONARY;
/// The AppDataUpdate proposal type (suggested value).
pub const APP_DATA_UPDATE: ProposalType = ProposalType(0x0008);
/// The `supported_wire_formats` leaf extension type (suggested value).
pub const SUPPORTED_WIRE_FORMATS: ExtensionType = ExtensionType(0x0007);
/// The `required_wire_formats` group context extension type (suggested
/// value).
pub const REQUIRED_WIRE_FORMATS: ExtensionType = ExtensionType(0x0008);
/// The AppEphemeral proposal type (suggested value).
pub const APP_EPHEMERAL: ProposalType = ProposalType(0x0009);
/// The SelfRemove proposal type (suggested value; OpenMLS uses it).
pub const SELF_REMOVE: ProposalType = ProposalType(0x000a);

/// The `app_components` component: supported (leaf) or required (group)
/// components.
pub const APP_COMPONENTS: ComponentId = ComponentId::APP_COMPONENTS;
/// The `safe_aad` component: supported or required Safe AAD components.
pub const SAFE_AAD: ComponentId = ComponentId::SAFE_AAD;
/// The `content_media_types` component.
pub const CONTENT_MEDIA_TYPES: ComponentId = ComponentId::CONTENT_MEDIA_TYPES;
/// The `last_resort_key_package` component, which marks a KeyPackage.
pub const LAST_RESORT_KEY_PACKAGE: ComponentId = emls::key_package::LAST_RESORT_KEY_PACKAGE;

/// An `AppDataDictionary` (§4.6): component data keyed by component,
/// which keeps it sorted with one entry per component as the draft
/// requires.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppDataDictionary(pub BTreeMap<ComponentId, Bytes>);

impl Encode for AppDataDictionary {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        encode_dictionary(&self.0, w)
    }
}

/// Appends `entries` as an `AppDataDictionary`, the form a Safe AAD
/// shares: a vector of components in increasing order, each with its
/// data.
fn encode_dictionary(
    entries: &BTreeMap<ComponentId, Bytes>,
    w: &mut Writer,
) -> Result<(), EncodeError> {
    w.vector(|w| {
        for (id, data) in entries {
            w.u16(id.0);
            w.opaque(data)?;
        }
        Ok(())
    })
}

impl Decode for AppDataDictionary {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut entries = r.vector()?;
        let mut out = BTreeMap::new();
        while !entries.is_empty() {
            let id = ComponentId(entries.u16()?);
            if out.last_key_value().is_some_and(|(last, _)| id <= *last) {
                return Err(entries.invalid("app_data_dictionary order"));
            }
            out.insert(id, entries.opaque()?.to_vec());
        }
        Ok(Self(out))
    }
}

/// Reads the `app_components` and `safe_aad` lists, in that order, of the
/// `app_data_dictionary` in `extensions` in place: `None` if there is no
/// dictionary, and for each list `None` if it has no such entry, else its
/// components but those two. Other entries, a component's state that may
/// grow with the group among them, are passed over by their length
/// rather than copied, so a check made per leaf or per message costs
/// what the two lists cost.
///
/// # Errors
///
/// Returns a decode error if the dictionary is malformed or unsorted, or
/// either list is not a `ComponentsList`.
fn required_lists(extensions: &Extensions) -> Result<Option<[Option<Vec<ComponentId>>; 2]>> {
    let Some(ext) = extensions
        .0
        .iter()
        .find(|e| e.extension_type == APP_DATA_DICTIONARY)
    else {
        return Ok(None);
    };
    let mut r = Reader::new(&ext.extension_data);
    let mut entries = r.vector()?;
    r.finish()?;
    let mut last = None;
    let mut lists = [None, None];
    while !entries.is_empty() {
        let id = ComponentId(entries.u16()?);
        if last.is_some_and(|l| id <= l) {
            return Err(entries.invalid("app_data_dictionary order").into());
        }
        last = Some(id);
        let data = entries.opaque()?;
        let slot = match id {
            APP_COMPONENTS => &mut lists[0],
            SAFE_AAD => &mut lists[1],
            _ => continue,
        };
        let list: ComponentsList = emls_codec::decode_exact(data)?;
        *slot = Some(
            list.0
                .into_iter()
                .filter(|c| *c != APP_COMPONENTS && *c != SAFE_AAD)
                .collect(),
        );
    }
    Ok(Some(lists))
}

impl AppDataDictionary {
    /// Returns the dictionary in `extensions`, if there is one.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the extension is malformed or unsorted.
    pub fn from_extensions(extensions: &Extensions) -> Result<Option<Self>> {
        extensions
            .0
            .iter()
            .find(|e| e.extension_type == APP_DATA_DICTIONARY)
            .map(|e| Ok(emls_codec::decode_exact(&e.extension_data)?))
            .transpose()
    }

    /// Returns the dictionary as an extension.
    ///
    /// # Errors
    ///
    /// Returns an encode error if an entry is too large.
    pub fn to_extension(&self) -> Result<Extension> {
        Ok(Extension {
            extension_type: APP_DATA_DICTIONARY,
            extension_data: self.to_bytes()?,
        })
    }

    /// Returns a component's `ComponentsList` entry: empty if absent, as
    /// §5 specifies, with `app_components` and `safe_aad` ignored.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the entry is not a `ComponentsList`.
    pub fn components(&self, which: ComponentId) -> Result<Vec<ComponentId>> {
        let Some(data) = self.0.get(&which) else {
            return Ok(Vec::new());
        };
        let list: ComponentsList = emls_codec::decode_exact(data)?;
        Ok(list
            .0
            .into_iter()
            .filter(|c| *c != APP_COMPONENTS && *c != SAFE_AAD)
            .collect())
    }

    /// Checks that every entry but `app_components` and `safe_aad` is
    /// listed in `app_components`. With `empty_on_malformed`, an
    /// `app_components` that does not decode is read as an empty list
    /// instead of refusing the dictionary; every other entry is then
    /// unlisted, so only a dictionary with no other entry passes.
    fn check_listed(
        &self,
        empty_on_malformed: bool,
    ) -> core::result::Result<(), emls::error::Refusal> {
        // A set: a leaf's own dictionary sets the length of both sides.
        let listed: BTreeSet<ComponentId> = match self.components(APP_COMPONENTS) {
            Ok(list) => list,
            Err(_) if empty_on_malformed => Vec::new(),
            Err(_) => return Err("a malformed app_components".into()),
        }
        .into_iter()
        .collect();
        if self
            .0
            .keys()
            .any(|c| *c != APP_COMPONENTS && *c != SAFE_AAD && !listed.contains(c))
        {
            return Err("an app_data_dictionary entry not listed in app_components".into());
        }
        Ok(())
    }
}

/// A `ComponentsList` (§5): the value of `app_components` and `safe_aad`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComponentsList(pub Vec<ComponentId>);

impl Encode for ComponentsList {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.vector(|w| {
            for c in &self.0 {
                w.u16(c.0);
            }
            Ok(())
        })
    }
}

impl Decode for ComponentsList {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut list = r.vector()?;
        let mut out = Vec::new();
        while !list.is_empty() {
            out.push(ComponentId(list.u16()?));
        }
        Ok(Self(out))
    }
}

/// Checks that `bytes` is exactly one non-empty `MediaTypeList` (§6.2.2).
fn check_media_type_list(bytes: &[u8]) -> Result<(), DecodeError> {
    emls_codec::decode_exact::<content::MediaTypeList>(bytes).map(|_| ())
}

/// Application logic for one component (§4.7, §4.8).
///
/// Components are registered with [`register`] as `Arc`s, which the
/// registry's handlers share, so a registry is cheap to clone and can
/// be dropped like any value.
pub trait Component: core::fmt::Debug + Send + Sync {
    /// Returns the component's new state in the group context from its
    /// `current` state (`None` if it has none) and the `updates` of a
    /// commit's AppDataUpdate proposals for it, with their senders, in
    /// commit order.
    ///
    /// The core calls [`update_in`](Self::update_in), whose default calls
    /// this; a component that overrides `update_in` need not implement
    /// it. The default refuses every update.
    ///
    /// # Errors
    ///
    /// Returns the reason the updates are invalid, which rejects the
    /// commit.
    fn update(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
    ) -> core::result::Result<Bytes, emls::error::Refusal> {
        let _ = (current, updates);
        Err("an update to a component that accepts none".into())
    }

    /// [`update`](Self::update), for a component whose new state depends
    /// on the group before the commit: `before` gives its context and
    /// ratchet tree, for example to record a member's signature key. The
    /// default ignores `before` and calls `update`.
    ///
    /// # Errors
    ///
    /// Returns the reason the updates are invalid, which rejects the
    /// commit.
    fn update_in(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> core::result::Result<Bytes, emls::error::Refusal> {
        let _ = before;
        self.update(current, updates)
    }

    /// Checks the data of an AppEphemeral proposal for the component. The
    /// default refuses ephemeral data.
    ///
    /// # Errors
    ///
    /// Returns the reason the data is invalid, which rejects the commit.
    fn ephemeral(
        &self,
        sender: Sender,
        data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = (sender, data);
        Err("the component takes no ephemeral data".into())
    }

    /// Checks a remove of the component's state by `sender`. The default
    /// allows it.
    ///
    /// # Errors
    ///
    /// Returns the reason the removal is invalid.
    fn remove(&self, sender: Sender) -> core::result::Result<(), emls::error::Refusal> {
        let _ = sender;
        Ok(())
    }

    /// Checks the component's `state` in a settled epoch (`None` if the
    /// group has none for it), with the rest of the epoch:
    /// [`EpochCheck`] gives its extensions and tree, the group's suite
    /// operations, and, for an epoch a commit produces, that commit with
    /// the previous epoch's state. It runs whenever
    /// [`ExtensionHandler::validate_epoch`] does: when a group is
    /// created, joined or observed, and once per commit, after all its
    /// proposals. It runs whether or not the group has state for the
    /// component, so a component can require its state, or check
    /// invariants that join its state to the members, such as every
    /// member having a role, or verify a signature or commitment that
    /// [`update`](Self::update) has no crypto for. The default accepts
    /// every epoch.
    ///
    /// # Errors
    ///
    /// Returns the reason the epoch is invalid, which rejects the commit,
    /// or the group being created, joined or observed.
    fn validate_epoch(
        &self,
        state: Option<&[u8]>,
        epoch: &EpochCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = (state, epoch);
        Ok(())
    }
}

/// Application logic for every component the registry does not name
/// one by one (§4.7, §4.8): one set of rules serving many component
/// IDs, each method taking the ID it is called for.
///
/// A [`Component`] is the rules of one component, registered under its
/// ID. Some applications instead have one rule for every component they
/// carry, decided by the ID rather than by a handler chosen per ID, and
/// some accept components whose IDs they do not know in advance. Give
/// [`Registration::other`] such an application's rules; the components
/// named in [`Registration::components`] keep their own, and
/// `app_components`, `safe_aad` and `content_media_types` keep the
/// ones this document defines.
///
/// The rules must be the same at every member. A component's new state
/// goes into the next GroupContext, which feeds the key schedule and
/// the confirmation tag, so two members that compute different bytes
/// for one AppDataUpdate do not disagree about the component: they
/// derive different epoch secrets and the group splits. What is
/// computed here must therefore be a function of the arguments alone,
/// the same in every build of the application that shares a group.
/// Nothing in emls can check that, which is why these rules are
/// registered once for a group rather than passed per operation.
///
/// Accepting an unknown component is narrower than it sounds: §5 makes
/// a GroupContext invalid if its `app_data_dictionary` has an entry for
/// a component its `app_components` does not list, and emls enforces
/// that, so state can only appear for a component the group agreed to
/// carry.
pub trait ComponentRules: core::fmt::Debug + Send + Sync {
    /// Returns the new state of component `id` in the group context,
    /// from its `current` state (`None` if it has none), the `updates`
    /// of a commit's AppDataUpdate proposals for it with their senders
    /// in commit order, and the group `before` the commit.
    ///
    /// This is [`Component::update_in`] with the component's ID, since
    /// one implementation serves many.
    ///
    /// # Errors
    ///
    /// Returns the reason the updates are invalid, which rejects the
    /// commit.
    fn update(
        &self,
        id: ComponentId,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> core::result::Result<Bytes, emls::error::Refusal>;

    /// Checks the data of an AppEphemeral proposal for component `id`.
    /// The default refuses ephemeral data, as [`Component::ephemeral`]
    /// does.
    ///
    /// # Errors
    ///
    /// Returns the reason the data is invalid, which rejects the commit.
    fn ephemeral(
        &self,
        id: ComponentId,
        sender: Sender,
        data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = (id, sender, data);
        Err("the component takes no ephemeral data".into())
    }

    /// Checks a remove of component `id`'s state by `sender`. The
    /// default allows it, as [`Component::remove`] does.
    ///
    /// # Errors
    ///
    /// Returns the reason the removal is invalid.
    fn remove(
        &self,
        id: ComponentId,
        sender: Sender,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = (id, sender);
        Ok(())
    }

    /// Checks component `id`'s `state` in a settled epoch, as
    /// [`Component::validate_epoch`] does for a named component.
    ///
    /// It runs for every entry of the epoch's `app_data_dictionary`
    /// these rules serve, so, unlike a named component's, it does not
    /// run for a component the group has no state for: there is no list
    /// of the IDs these rules might serve. A rule that must hold even
    /// when a component is absent belongs in a [`Component`] registered
    /// for that ID.
    ///
    /// # Errors
    ///
    /// Returns the reason the epoch is invalid, which rejects the
    /// commit, or the group being created, joined or observed.
    fn validate_epoch(
        &self,
        id: ComponentId,
        state: &[u8],
        epoch: &EpochCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = (id, state, epoch);
        Ok(())
    }
}

/// The group before the commit whose AppDataUpdate proposals a
/// [`Component::update_in`] applies.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Before<'a> {
    /// The group context of the epoch the commit ends.
    pub context: &'a GroupContext,
    /// That epoch's ratchet tree.
    pub tree: &'a PublicTree,
}

impl<'a> Before<'a> {
    /// Returns the group before a commit, from the context and ratchet
    /// tree of the epoch it ends: for an application that applies a
    /// component's updates itself, with the group state it kept from
    /// before processing the commit.
    #[must_use]
    pub const fn new(context: &'a GroupContext, tree: &'a PublicTree) -> Self {
        Self { context, tree }
    }
}

/// An AppDataUpdate's operation (§4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppDataOperation {
    /// Replace the component's state with what its logic makes of this.
    Update(Bytes),
    /// Remove the component's state.
    Remove,
}

/// An AppDataUpdate proposal body (§4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDataUpdate {
    /// The component whose state changes.
    pub component_id: ComponentId,
    /// The change.
    pub op: AppDataOperation,
}

impl Encode for AppDataUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u16(self.component_id.0);
        match &self.op {
            AppDataOperation::Update(data) => {
                w.u8(1);
                w.opaque(data)
            }
            AppDataOperation::Remove => {
                w.u8(2);
                Ok(())
            }
        }
    }
}

impl Decode for AppDataUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let component_id = ComponentId(r.u16()?);
        let op = match r.u8()? {
            1 => AppDataOperation::Update(r.opaque()?.to_vec()),
            2 => AppDataOperation::Remove,
            _ => return Err(r.invalid("AppDataUpdateOperation")),
        };
        Ok(Self { component_id, op })
    }
}

/// An AppEphemeral proposal body (§4.8).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct AppEphemeral {
    /// The component the data is for.
    pub component_id: ComponentId,
    /// The data.
    pub data: Bytes,
}

/// The extension's configuration: the application's components and
/// which of the draft's checks are relaxed.
#[derive(Debug)]
struct Config {
    /// The application's components by identifier.
    components: BTreeMap<ComponentId, Arc<dyn Component>>,
    /// The rules for every component `components` does not name.
    other: Option<Arc<dyn ComponentRules>>,
    /// Which checks are relaxed; [`ValidationPolicy::default`] relaxes
    /// none.
    policy: ValidationPolicy,
}

impl Config {
    /// Whether a component is known: defined by this document or
    /// registered by the application.
    fn knows(&self, id: ComponentId) -> bool {
        matches!(id, APP_COMPONENTS | SAFE_AAD | CONTENT_MEDIA_TYPES)
            || self.components.contains_key(&id)
            || self.other.is_some()
    }

    /// Returns a component's new state after `updates` (§4.7, §5.1).
    fn update(
        &self,
        id: ComponentId,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> Result<Bytes> {
        let last = updates.last().map(|(_, u)| *u).unwrap_or_default();
        match id {
            APP_COMPONENTS | SAFE_AAD => {
                for (_, u) in updates {
                    emls_codec::decode_exact::<ComponentsList>(u)?;
                }
                Ok(last.to_vec())
            }
            CONTENT_MEDIA_TYPES => {
                for (_, u) in updates {
                    check_media_type_list(u)?;
                }
                Ok(last.to_vec())
            }
            _ => match self.components.get(&id) {
                Some(component) => component.update_in(current, updates, before).map_err(rule),
                None => self
                    .other
                    .as_ref()
                    .ok_or(rule("an unknown component"))?
                    .update(id, current, updates, before)
                    .map_err(rule),
            },
        }
    }
}

/// Returns a [`Check::AddOnRule`] error.
fn rule(reason: impl Into<emls::error::Refusal>) -> emls::Error {
    emls::Error::Check(Check::AddOnRule(reason.into()))
}

/// The component IDs reserved for GREASE (§5.2 and Table 1 of §7.4):
/// 0x0A0A to 0x7A7A. The MLS registry's other GREASE values, 0x8A8A and
/// up, are Private Use in the component registry, so they are not
/// GREASE for a component and this list is shorter than
/// [`emls::grease::VALUES`].
pub const GREASE_COMPONENTS: [ComponentId; 8] = [
    ComponentId(0x0A0A),
    ComponentId(0x1A1A),
    ComponentId(0x2A2A),
    ComponentId(0x3A3A),
    ComponentId(0x4A4A),
    ComponentId(0x5A5A),
    ComponentId(0x6A6A),
    ComponentId(0x7A7A),
];

/// Whether `id` is one of [`GREASE_COMPONENTS`].
#[must_use]
pub fn is_grease_component(id: ComponentId) -> bool {
    GREASE_COMPONENTS.contains(&id)
}

/// Which of the draft's checks on leaves and messages are relaxed.
///
/// Every field relaxes one check. Each exists because the draft leaves a
/// corner open that another implementation reads the other way, and two
/// members that disagree there refuse each other's leaves or messages
/// instead of interoperating.
///
/// [`Default`] turns all four on, and [`register`] uses it. Every one
/// is a corner draft-ietf-mls-extensions-11 leaves open rather than
/// settled text emls declines to follow, so the default is to accept
/// what a peer sends and let the working group settle the reading.
/// Each is one `false` away from the strict reading, and the flip
/// costs nothing emls sends.
///
/// Set a check the same way in every member of the group: a group whose
/// members disagree about a check is a group where some members accept a
/// leaf or a message the others refuse, which splits it.
///
/// Relaxing a check never makes emls send anything the draft does not
/// allow; it only widens what emls accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationPolicy {
    /// Ignores GREASE component IDs in the group's required
    /// `app_components` and `safe_aad` lists, rather than requiring every
    /// leaf to list them.
    ///
    /// §5 says a leaf is invalid if the group's list names a component
    /// the leaf's does not, with no exception for GREASE, and §5.2 lists
    /// GREASE locations in leaves, KeyPackages and GroupInfos only, not
    /// in a GroupContext. A group context that requires a GREASE
    /// component is therefore ill-formed rather than something the draft
    /// says to ignore, and emls refuses a leaf that does not list it.
    /// Implementations that put GREASE in the required lists expect
    /// every receiver to ignore it there, and against those a member
    /// whose own GREASE value differs can never join.
    pub ignore_required_grease: bool,
    /// Accepts a SafeAAD item for a component the group's `safe_aad`
    /// does not list, rather than refusing the message.
    ///
    /// §4.9 frames `authenticated_data` as a SafeAAD whenever the group
    /// has `safe_aad`, and says what the items are, but not whether an
    /// item for an unlisted component is an error. emls refuses it, so
    /// that the components a group carries in its AAD are the ones it
    /// agreed on. An implementation that only checks the framing will
    /// send items this refuses.
    pub allow_unlisted_safe_aad: bool,
    /// Does not require a leaf to list the group's
    /// `required_wire_formats` in its `supported_wire_formats`.
    ///
    /// §7.1.3 says the required formats are "mandatory for all MLS
    /// members of the group to support", and §7.1.2 gives the leaf
    /// extension that says so, but no rule spells out the leaf check the
    /// way §5 does for components, so emls does not make it. mimid does
    /// not send `supported_wire_formats` at all, while still writing
    /// `required_wire_formats` into the groups it creates, so making the
    /// check refuses every one of its leaves. Set this `false` to make
    /// it, and a group cannot then require a format one of its members
    /// never claimed.
    pub skip_leaf_wire_formats: bool,
    /// Reads a leaf's `app_components` or `safe_aad` that does not decode
    /// as an empty list, rather than refusing the leaf.
    ///
    /// §5 makes a leaf invalid for what its lists say, and says nothing
    /// about a list that is not a `ComponentsList` at all. mimid reads
    /// one as empty and records the silence as its own choice, and emls
    /// follows it. Read as empty, such a leaf supports nothing: it still
    /// fails every requirement the group has, and an entry in its
    /// dictionary is still unlisted, so this admits only a leaf that
    /// claims nothing and is required to support nothing. Set this
    /// `false` to refuse the leaf instead, on the ground that a leaf
    /// whose own advertisement cannot be read cannot be checked against
    /// the group's requirements. A malformed `app_data_dictionary` is
    /// refused either way.
    pub empty_malformed_leaf_lists: bool,
}

impl Default for ValidationPolicy {
    /// Accepts what draft-ietf-mls-extensions-11 leaves open, and
    /// enforces what it settles.
    ///
    /// All four start on. Each is a corner the draft does not settle,
    /// and a receiver that guesses the strict reading refuses a peer
    /// that guessed the other one. GREASE is defined to be ignored, and
    /// refusing a message for one unlisted AAD item throws away the
    /// application payload with it. For the other two, mimid is the
    /// only other implementation that makes these leaf checks, and it
    /// reads both the way these defaults do.
    fn default() -> Self {
        Self {
            ignore_required_grease: true,
            allow_unlisted_safe_aad: true,
            skip_leaf_wire_formats: true,
            empty_malformed_leaf_lists: true,
        }
    }
}

impl ValidationPolicy {
    /// Sets [`Self::ignore_required_grease`], ignores GREASE component IDs
    /// in the group's required `app_components` and `safe_aad` lists,
    /// rather than requiring every leaf to list them.
    #[must_use]
    pub const fn with_ignore_required_grease(mut self, ignore_required_grease: bool) -> Self {
        self.ignore_required_grease = ignore_required_grease;
        self
    }

    /// Sets [`Self::allow_unlisted_safe_aad`], accepts a SafeAAD item for a
    /// component the group's `safe_aad` does not list, rather than refusing
    /// the message.
    #[must_use]
    pub const fn with_allow_unlisted_safe_aad(mut self, allow_unlisted_safe_aad: bool) -> Self {
        self.allow_unlisted_safe_aad = allow_unlisted_safe_aad;
        self
    }

    /// Sets [`Self::skip_leaf_wire_formats`], does not require a leaf to
    /// list the group's `required_wire_formats` in its
    /// `supported_wire_formats`.
    #[must_use]
    pub const fn with_skip_leaf_wire_formats(mut self, skip_leaf_wire_formats: bool) -> Self {
        self.skip_leaf_wire_formats = skip_leaf_wire_formats;
        self
    }

    /// Sets [`Self::empty_malformed_leaf_lists`], reads a leaf's
    /// `app_components` or `safe_aad` that does not decode as an empty
    /// list, rather than refusing the leaf.
    #[must_use]
    pub const fn with_empty_malformed_leaf_lists(
        mut self,
        empty_malformed_leaf_lists: bool,
    ) -> Self {
        self.empty_malformed_leaf_lists = empty_malformed_leaf_lists;
        self
    }
}

/// What [`register_with`] installs: the application's components, its
/// rules for the rest, and which of the draft's checks are relaxed.
///
/// [`Default`] names no component, gives no rules for the rest, and
/// relaxes nothing, so a value built with `..Registration::default()`
/// keeps every default.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Registration {
    /// The components the application names one by one, each with its
    /// own rules: its own and those of other add-ons, such as
    /// `emls-didwebvh`'s heads component, which that add-on's `register`
    /// passes on here.
    pub components: Vec<(ComponentId, Arc<dyn Component>)>,
    /// The rules for every other component, if the application has one
    /// set of them; without it an AppDataUpdate or AppEphemeral for a
    /// component `components` does not name is refused.
    pub other: Option<Arc<dyn ComponentRules>>,
    /// Which of the draft's checks are relaxed.
    pub policy: ValidationPolicy,
}

impl Registration {
    /// Sets [`Self::components`], the components the application names one
    /// by one, each with its own rules: its own and those of other add-ons,
    /// such as `emls-didwebvh`'s heads component, which that add-on's
    /// `register` passes on here.
    #[must_use]
    pub fn with_components(mut self, components: Vec<(ComponentId, Arc<dyn Component>)>) -> Self {
        self.components = components;
        self
    }

    /// Sets [`Self::other`], the rules for every other component, if the
    /// application has one set of them; without it an AppDataUpdate or
    /// AppEphemeral for a component `components` does not name is refused.
    #[must_use]
    pub fn with_other(mut self, other: Option<Arc<dyn ComponentRules>>) -> Self {
        self.other = other;
        self
    }

    /// Sets [`Self::policy`], which of the draft's checks are relaxed.
    #[must_use]
    pub fn with_policy(mut self, policy: ValidationPolicy) -> Self {
        self.policy = policy;
        self
    }
}

/// Registers the extension with `registry`, with every component the
/// application uses: its own and those of other add-ons, such as
/// `emls-didwebvh`'s heads component, which that add-on's `register`
/// passes on here. Register it once per registry, with the complete
/// list.
///
/// # Panics
///
/// Panics if the extension is already registered with `registry`: a
/// second call would replace the first one's components, and updates to
/// those would then be refused as unknown.
pub fn register(
    registry: &mut Registry,
    components: impl IntoIterator<Item = (ComponentId, Arc<dyn Component>)>,
) {
    register_with(
        registry,
        Registration {
            components: components.into_iter().collect(),
            ..Registration::default()
        },
    );
}

/// [`register`] with everything [`Registration`] holds: the
/// application's named components, its [`ComponentRules`] for the rest,
/// and a [`ValidationPolicy`] in place of the draft's own checks where
/// it relaxes them. Every member of a group should register the same
/// rules and the same policy.
///
/// # Panics
///
/// As [`register`].
pub fn register_with(registry: &mut Registry, registration: Registration) {
    assert!(
        registry.proposal_handler(APP_DATA_UPDATE).is_none(),
        "emls_extensions::register was already called for this registry; \
         pass every component in one call"
    );
    let Registration {
        components,
        other,
        policy,
    } = registration;
    let config = Arc::new(Config {
        components: components.into_iter().collect(),
        other,
        policy,
    });
    registry.register_proposal(APP_DATA_UPDATE, |r| AppDataUpdate::decode(r).map(|_| ()));
    registry.register_proposal_handler(APP_DATA_UPDATE, Arc::new(UpdateHandler(config.clone())));
    registry.register_proposal(APP_EPHEMERAL, |r| AppEphemeral::decode(r).map(|_| ()));
    registry.register_proposal_handler(APP_EPHEMERAL, Arc::new(EphemeralHandler(config.clone())));
    registry.register_proposal(SELF_REMOVE, |_| Ok(()));
    registry.register_proposal_handler(SELF_REMOVE, Arc::new(SelfRemoveHandler));
    registry.register_extension_handler(APP_DATA_DICTIONARY, Arc::new(DictionaryRules(config)));
    registry.register_extension_handler(
        REQUIRED_WIRE_FORMATS,
        Arc::new(WireFormatRules {
            skip_leaves: policy.skip_leaf_wire_formats,
        }),
    );
    registry.register_extension_handler(SUPPORTED_WIRE_FORMATS, Arc::new(LeafNodeOnly));
}

/// Returns a SelfRemove proposal (§6.3), whose body is empty. Send it as
/// a PublicMessage; another member commits it by reference.
#[must_use]
pub const fn self_remove() -> emls::messages::Proposal {
    emls::messages::Proposal::Other {
        proposal_type: SELF_REMOVE,
        body: Vec::new(),
    }
}

/// The rules of §4.7 and §5 about dictionaries in leaves and contexts,
/// and the registered components' own epoch checks.
#[derive(Debug)]
struct DictionaryRules(Arc<Config>);

impl DictionaryRules {
    /// Checks a leaf against the group's required components, as
    /// [`ValidationPolicy`] relaxes the check.
    fn check_leaf(
        &self,
        leaf: &LeafNode,
        group: Option<&Extensions>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let policy = self.0.policy;
        let own = AppDataDictionary::from_extensions(&leaf.extensions)
            .map_err(|_| "a malformed app_data_dictionary")?
            .unwrap_or_default();
        own.check_listed(policy.empty_malformed_leaf_lists)?;
        let Some(group) = group
            .map(required_lists)
            .transpose()
            .map_err(|_| "a malformed group app_data_dictionary")?
            .flatten()
        else {
            return Ok(());
        };
        for (which, required) in [APP_COMPONENTS, SAFE_AAD].into_iter().zip(group) {
            let required = required.unwrap_or_default();
            // A set: the leaf sets its length, and the group the other's.
            let supported: BTreeSet<ComponentId> = match own.components(which) {
                Ok(list) => list,
                Err(_) if policy.empty_malformed_leaf_lists => Vec::new(),
                Err(_) => return Err("a malformed supported list".into()),
            }
            .into_iter()
            .collect();
            if required
                .iter()
                .filter(|c| !(policy.ignore_required_grease && is_grease_component(**c)))
                .any(|c| !supported.contains(c))
            {
                return Err("a leaf lacks a component the group requires".into());
            }
        }
        Ok(())
    }
}

impl ExtensionHandler for DictionaryRules {
    /// §7.1.1: KeyPackages, leaf nodes, group contexts and GroupInfos.
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(
            ExtensionMessages::KEY_PACKAGE
                .union(ExtensionMessages::LEAF_NODE)
                .union(ExtensionMessages::GROUP_CONTEXT)
                .union(ExtensionMessages::GROUP_INFO),
        )
    }

    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.check_leaf(leaf, check.extensions)
    }

    fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        if let Some(d) = AppDataDictionary::from_extensions(extensions)? {
            // The group's own lists, which no policy relaxes: a group
            // context that cannot be read is not one to join.
            d.check_listed(false).map_err(rule)?;
        }
        tree.leaves()
            .try_for_each(|(_, leaf)| self.check_leaf(leaf, Some(extensions)))
            .map_err(rule)
    }

    /// Runs each registered component's
    /// [`Component::validate_epoch`] on its state in the epoch, after
    /// checking each leaf a commit brought in (by an Add, an Update or its
    /// path) against the epoch before it too: §5 checks "a LeafNode in a
    /// proposal or in the UpdatePath of a Commit ... against the
    /// GroupContext before the Commit", besides the resulting one, which
    /// [`validate_group`](ExtensionHandler::validate_group) checks.
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> Result<()> {
        match &epoch.source {
            EpochSource::Commit(commit) => {
                for (i, leaf) in epoch.tree.leaves() {
                    if commit.tree.leaf(i) != Some(leaf) {
                        self.check_leaf(leaf, Some(&commit.context.extensions))
                            .map_err(rule)?;
                    }
                }
            }
            EpochSource::Created | EpochSource::Received => {}
            // An epoch a later emls version adds may have a predecessor
            // whose context its leaves were not checked against.
            _ => return Err(rule("an epoch source this handler does not know")),
        }
        let dictionary = AppDataDictionary::from_extensions(epoch.extensions)?.unwrap_or_default();
        self.0.components.iter().try_for_each(|(id, component)| {
            component
                .validate_epoch(dictionary.0.get(id).map(Vec::as_slice), epoch)
                .map_err(rule)
        })?;
        // The rules for the rest run on the state the epoch has, since
        // the IDs they serve are not listed anywhere.
        let Some(other) = &self.0.other else {
            return Ok(());
        };
        dictionary
            .0
            .iter()
            .filter(|(id, _)| {
                !matches!(**id, APP_COMPONENTS | SAFE_AAD | CONTENT_MEDIA_TYPES)
                    && !self.0.components.contains_key(id)
            })
            .try_for_each(|(id, state)| other.validate_epoch(*id, state, epoch).map_err(rule))
    }

    fn validate_authenticated_data(
        &self,
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        let read = if self.0.policy.allow_unlisted_safe_aad {
            SafeAad::framed_for_extensions(extensions, authenticated_data)
        } else {
            SafeAad::for_extensions(extensions, authenticated_data)
        };
        read.map(|_| ()).map_err(|e| match e {
            emls::Error::Check(Check::AddOnRule(reason)) => reason,
            _ => "authenticated_data that is not a SafeAAD".into(),
        })
    }

    fn validate_change(&self, old: &Extensions, new: &Extensions) -> Result<()> {
        let find = |e: &Extensions| {
            e.0.iter()
                .find(|x| x.extension_type == APP_DATA_DICTIONARY)
                .map(|x| x.extension_data.clone())
        };
        if find(old) != find(new) {
            return Err(rule("GroupContextExtensions changes app_data_dictionary"));
        }
        Ok(())
    }
}

/// The AppDataUpdate handler.
#[derive(Debug)]
struct UpdateHandler(Arc<Config>);

impl ProposalHandler for UpdateHandler {
    fn requires_path(&self) -> bool {
        false
    }

    /// Last of the add-on types: "AppDataUpdate proposals are processed
    /// after any default proposals ..., and any AppEphemeral proposals"
    /// (§4.7), which keep the default order.
    fn processing_order(&self) -> u8 {
        u8::MAX
    }

    fn external_sender_allowed(&self) -> bool {
        true
    }

    fn external_commit_allowed(&self) -> bool {
        true
    }

    fn validate(
        &self,
        _sender: Sender,
        body: &[u8],
        _context: &GroupContext,
        _tree: &PublicTree,
    ) -> Result<()> {
        let u: AppDataUpdate = emls_codec::decode_exact(body)?;
        if !self.0.knows(u.component_id) {
            return Err(rule("an AppDataUpdate for an unknown component"));
        }
        Ok(())
    }

    /// The core applies AppDataUpdates only as a commit's list, through
    /// [`apply_all`](ProposalHandler::apply_all), which has the group
    /// before the commit that [`Component::update_in`] needs; this refuses.
    fn apply(
        &self,
        _sender: Sender,
        _body: &[u8],
        _tree: &mut PublicTree,
        _extensions: &mut Extensions,
    ) -> Result<()> {
        Err(rule("AppDataUpdates apply only as a commit's list"))
    }

    fn apply_all(
        &self,
        proposals: &[(Sender, &[u8])],
        context: &GroupContext,
        old: &PublicTree,
        _tree: &mut PublicTree,
        extensions: &mut Extensions,
    ) -> Result<()> {
        for (sender, body) in proposals {
            self.validate(*sender, body, context, old)?;
        }
        apply_updates(
            &self.0,
            proposals,
            &Before { context, tree: old },
            extensions,
        )
    }
}

/// Applies a commit's AppDataUpdate proposals to the staged extensions,
/// a component at a time in order of first appearance (§4.7).
fn apply_updates(
    config: &Config,
    proposals: &[(Sender, &[u8])],
    before: &Before<'_>,
    extensions: &mut Extensions,
) -> Result<()> {
    let mut by_component: Vec<(ComponentId, Vec<(Sender, AppDataOperation)>)> = Vec::new();
    for (sender, body) in proposals {
        let u: AppDataUpdate = emls_codec::decode_exact(body)?;
        match by_component.iter_mut().find(|(c, _)| *c == u.component_id) {
            Some((_, ops)) => ops.push((*sender, u.op)),
            None => by_component.push((u.component_id, alloc::vec![(*sender, u.op)])),
        }
    }
    let mut dictionary = AppDataDictionary::from_extensions(extensions)?.unwrap_or_default();
    for (id, ops) in &by_component {
        match ops.as_slice() {
            [(sender, AppDataOperation::Remove)] => {
                match (config.components.get(id), &config.other) {
                    (Some(c), _) => c.remove(*sender).map_err(rule)?,
                    (None, Some(other)) => other.remove(*id, *sender).map_err(rule)?,
                    (None, None) => {}
                }
                dictionary
                    .0
                    .remove(id)
                    .ok_or(rule("an AppDataUpdate removes absent state"))?;
            }
            ops if ops
                .iter()
                .all(|(_, op)| matches!(op, AppDataOperation::Update(_))) =>
            {
                let updates: Vec<(Sender, &[u8])> = ops
                    .iter()
                    .filter_map(|(s, op)| match op {
                        AppDataOperation::Update(u) => Some((*s, u.as_slice())),
                        AppDataOperation::Remove => None,
                    })
                    .collect();
                let new = config.update(
                    *id,
                    dictionary.0.get(id).map(Vec::as_slice),
                    &updates,
                    before,
                )?;
                dictionary.0.insert(*id, new);
            }
            _ => {
                return Err(rule(
                    "AppDataUpdates both update and remove, or remove twice, one component",
                ));
            }
        }
    }
    let ext = dictionary.to_extension()?;
    match extensions
        .0
        .iter_mut()
        .find(|e| e.extension_type == APP_DATA_DICTIONARY)
    {
        Some(e) => *e = ext,
        None => extensions.0.push(ext),
    }
    Ok(())
}

/// The AppEphemeral handler.
#[derive(Debug)]
struct EphemeralHandler(Arc<Config>);

impl ProposalHandler for EphemeralHandler {
    fn requires_path(&self) -> bool {
        false
    }

    fn external_sender_allowed(&self) -> bool {
        true
    }

    fn external_commit_allowed(&self) -> bool {
        true
    }

    fn validate(
        &self,
        sender: Sender,
        body: &[u8],
        _context: &GroupContext,
        _tree: &PublicTree,
    ) -> Result<()> {
        let e: AppEphemeral = emls_codec::decode_exact(body)?;
        match (self.0.components.get(&e.component_id), &self.0.other) {
            (Some(component), _) => component.ephemeral(sender, &e.data).map_err(rule),
            (None, Some(other)) => other
                .ephemeral(e.component_id, sender, &e.data)
                .map_err(rule),
            (None, None) => Err(rule("an AppEphemeral for an unknown component")),
        }
    }

    fn apply(
        &self,
        _sender: Sender,
        _body: &[u8],
        _tree: &mut PublicTree,
        _extensions: &mut Extensions,
    ) -> Result<()> {
        Ok(())
    }
}

/// A `SafeAAD` (§4.9): a message's `authenticated_data` framed as items
/// per component, sorted by component.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SafeAad(pub BTreeMap<ComponentId, Bytes>);

impl SafeAad {
    /// Encodes the items as a message's `authenticated_data`, for a
    /// group whose context is `extensions`.
    ///
    /// Refuses an item for a component the group's `safe_aad` does not
    /// list, which is the message a receiver reading §4.9 strictly
    /// throws away whole. [`ValidationPolicy::allow_unlisted_safe_aad`]
    /// decides whether emls accepts such a message; this decides
    /// whether emls sends one, and it does not.
    ///
    /// Use [`Self::to_authenticated_data_unchecked`] to send one on
    /// purpose, to exercise a peer.
    ///
    /// # Errors
    ///
    /// Returns a rule error if an item is for a component the group's
    /// `safe_aad` does not list, or an encode error if an item is too
    /// large or the group's lists do not decode.
    pub fn to_authenticated_data(&self, extensions: &Extensions) -> Result<Bytes> {
        let listed: BTreeSet<ComponentId> = match required_lists(extensions)? {
            Some([_, Some(aad)]) => aad.into_iter().collect(),
            // No `safe_aad` in the group context: §4.9 does not frame
            // `authenticated_data` as a SafeAAD at all, so any item here
            // is one no receiver will read as one.
            _ => BTreeSet::new(),
        };
        if self.0.iter().any(|(id, _)| !listed.contains(id)) {
            return Err(rule("a SafeAAD item the group's safe_aad does not list"));
        }
        self.to_authenticated_data_unchecked()
    }

    /// [`Self::to_authenticated_data`] without the check that the
    /// group's `safe_aad` lists every item's component: the encoding of
    /// whatever items this holds.
    ///
    /// A receiver reading §4.9 strictly refuses the whole message, so
    /// send one of these only to exercise that.
    ///
    /// # Errors
    ///
    /// Returns an encode error if an item is too large.
    pub fn to_authenticated_data_unchecked(&self) -> Result<Bytes> {
        let mut w = Writer::new();
        encode_dictionary(&self.0, &mut w)?;
        Ok(w.into_bytes())
    }

    /// Reads a message's `authenticated_data` in a group with context
    /// `context`: `None` if the group does not require Safe AAD, and
    /// otherwise its items, each for a component the group's `safe_aad`
    /// lists.
    ///
    /// # Errors
    ///
    /// Returns an error if the group requires Safe AAD and the data is not
    /// a sorted SafeAAD, or has an item for a component `safe_aad` does
    /// not list.
    pub fn for_group(context: &GroupContext, authenticated_data: &[u8]) -> Result<Option<Self>> {
        Self::for_extensions(&context.extensions, authenticated_data)
    }

    /// [`Self::for_extensions`] without the check that every item is for
    /// a component the group's `safe_aad` lists: the items of a
    /// well-framed SafeAAD, whichever components they are for. This is
    /// what [`ValidationPolicy::allow_unlisted_safe_aad`] reads a
    /// message's `authenticated_data` with.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the group requires Safe AAD and the
    /// data is not a sorted SafeAAD.
    pub fn framed_for_extensions(
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> Result<Option<Self>> {
        if !matches!(required_lists(extensions)?, Some([_, Some(_)])) {
            return Ok(None);
        }
        Ok(Some(Self(
            emls_codec::decode_exact::<AppDataDictionary>(authenticated_data)?.0,
        )))
    }

    /// [`Self::for_group`] for a group context with `extensions`.
    ///
    /// # Errors
    ///
    /// As [`Self::for_group`].
    pub fn for_extensions(
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> Result<Option<Self>> {
        let Some([_, Some(safe_aad)]) = required_lists(extensions)? else {
            return Ok(None);
        };
        let listed: BTreeSet<ComponentId> = safe_aad.into_iter().collect();
        let AppDataDictionary(items) = emls_codec::decode_exact(authenticated_data)?;
        if items.keys().any(|c| !listed.contains(c)) {
            return Err(rule(
                "a SafeAAD item for a component safe_aad does not list",
            ));
        }
        Ok(Some(Self(items)))
    }
}

/// Marks KeyPackage extensions as those of a last-resort KeyPackage
/// (§6.4), adding the `last_resort_key_package` component to their
/// `app_data_dictionary`.
///
/// # Errors
///
/// Returns an error if the extensions hold a malformed dictionary.
pub fn mark_last_resort(extensions: &mut Extensions) -> Result<()> {
    let mut dictionary = AppDataDictionary::from_extensions(extensions)?.unwrap_or_default();
    dictionary.0.insert(LAST_RESORT_KEY_PACKAGE, Vec::new());
    let ext = dictionary.to_extension()?;
    match extensions
        .0
        .iter_mut()
        .find(|e| e.extension_type == APP_DATA_DICTIONARY)
    {
        Some(e) => *e = ext,
        None => extensions.0.push(ext),
    }
    Ok(())
}

/// Whether a KeyPackage is marked as a last-resort KeyPackage (§6.4):
/// [`emls::key_package::is_last_resort`], the mark `Group::join` honours
/// when it reports a KeyPackage consumed. A malformed dictionary, or the
/// component with data, marks nothing.
#[must_use]
pub fn is_last_resort(key_package: &KeyPackage) -> bool {
    emls::key_package::is_last_resort(key_package)
}

/// A leaf's `app_data_dictionary` advertising support for `components`
/// (and, through `safe_aad`, for the Safe AAD ones), ready for a
/// KeyPackage's leaf extensions.
///
/// # Errors
///
/// Returns an encode error if the lists are too large.
pub fn leaf_support(components: &[ComponentId], safe_aad: &[ComponentId]) -> Result<Extension> {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(components.to_vec()).to_bytes()?,
    );
    if !safe_aad.is_empty() {
        d.0.insert(SAFE_AAD, ComponentsList(safe_aad.to_vec()).to_bytes()?);
    }
    d.to_extension()
}

/// [`leaf_support`] with GREASE component IDs (§5.2: "A random selection
/// of GREASE values SHOULD be included in any of these fields that would
/// otherwise be present"), drawn from `rng`: an `app_data_dictionary`
/// entry of a GREASE component with up to 16 random bytes, whose ID
/// `app_components` lists too, as §5.2 requires of a leaf, and a GREASE
/// ID in `safe_aad` if `safe_aad` is not empty.
///
/// # Errors
///
/// Returns [`emls::Error::Crypto`] if `rng` fails, or an encode error if
/// the lists are too large.
pub fn grease_leaf_support(
    rng: &mut dyn emls_crypto::RandomSource,
    components: &[ComponentId],
    safe_aad: &[ComponentId],
) -> Result<Extension> {
    let mut d = AppDataDictionary::default();
    let entry = grease_entry(rng, &mut d)?;
    let mut listed = components.to_vec();
    listed.push(entry);
    d.0.insert(APP_COMPONENTS, ComponentsList(listed).to_bytes()?);
    if !safe_aad.is_empty() {
        let mut aad = safe_aad.to_vec();
        aad.push(grease_component(rng, safe_aad)?);
        d.0.insert(SAFE_AAD, ComponentsList(aad).to_bytes()?);
    }
    d.to_extension()
}

/// Returns one of [`GREASE_COMPONENTS`], drawn from `rng` and none of
/// `taken`; the first of them if every one is taken.
///
/// [`emls::grease::value`] draws from the MLS registry's 15 GREASE
/// values, of which only the 8 below 0x8A8A are GREASE for a component.
///
/// # Errors
///
/// Returns [`emls::Error::Crypto`] if `rng` fails.
pub fn grease_component(
    rng: &mut dyn emls_crypto::RandomSource,
    taken: &[ComponentId],
) -> Result<ComponentId> {
    let free: Vec<ComponentId> = GREASE_COMPONENTS
        .into_iter()
        .filter(|c| !taken.contains(c))
        .collect();
    if free.is_empty() {
        return Ok(GREASE_COMPONENTS[0]);
    }
    let mut b = [0u8; 1];
    rng.fill(&mut b).map_err(emls_crypto::CryptoError::from)?;
    Ok(free[usize::from(b[0]) % free.len()])
}

/// Adds an entry of a GREASE component with up to 16 random bytes,
/// drawn from `rng`, to `dictionary`, and returns its ID: for the
/// `app_data_dictionary` of a KeyPackage's extensions or a GroupInfo's
/// (§5.2), which need not list it. A leaf's must, so for a leaf use
/// [`grease_leaf_support`].
///
/// # Errors
///
/// Returns [`emls::Error::Crypto`] if `rng` fails.
pub fn grease_entry(
    rng: &mut dyn emls_crypto::RandomSource,
    dictionary: &mut AppDataDictionary,
) -> Result<ComponentId> {
    let id = grease_component(rng, &dictionary.0.keys().copied().collect::<Vec<_>>())?;
    let mut len = [0u8; 1];
    rng.fill(&mut len).map_err(emls_crypto::CryptoError::from)?;
    let mut data = alloc::vec![0u8; usize::from(len[0] % 17)];
    rng.fill(&mut data)
        .map_err(emls_crypto::CryptoError::from)?;
    dictionary.0.insert(id, data);
    Ok(id)
}

/// The SelfRemove handler (§6.3). The core removes the sender's leaf;
/// the handler only declares the proposal's rules.
#[derive(Debug)]
struct SelfRemoveHandler;

impl ProposalHandler for SelfRemoveHandler {
    fn external_commit_allowed(&self) -> bool {
        true
    }

    fn removes_sender(&self) -> bool {
        true
    }

    fn by_reference_only(&self) -> bool {
        true
    }

    fn public_message_only(&self) -> bool {
        true
    }

    fn validate(
        &self,
        _sender: Sender,
        body: &[u8],
        _context: &GroupContext,
        _tree: &PublicTree,
    ) -> Result<()> {
        if body.is_empty() {
            Ok(())
        } else {
            Err(rule("a SelfRemove with a body"))
        }
    }

    fn apply(
        &self,
        _sender: Sender,
        _body: &[u8],
        _tree: &mut PublicTree,
        _extensions: &mut Extensions,
    ) -> Result<()> {
        Ok(())
    }
}

/// The body of `supported_wire_formats` and `required_wire_formats`
/// (§5): a list of non-default wire formats.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireFormats(pub Vec<WireFormat>);

impl Encode for WireFormats {
    fn encode(&self, w: &mut Writer) -> core::result::Result<(), EncodeError> {
        w.vector(|w| self.0.iter().try_for_each(|f| f.encode(w)))
    }
}

impl Decode for WireFormats {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let mut list = r.vector()?;
        let mut out = Vec::new();
        while !list.is_empty() {
            out.push(WireFormat::decode(&mut list)?);
        }
        Ok(Self(out))
    }
}

impl WireFormats {
    /// Returns the extension of type `extension_type`
    /// ([`SUPPORTED_WIRE_FORMATS`] or [`REQUIRED_WIRE_FORMATS`]) carrying
    /// the list.
    ///
    /// # Errors
    ///
    /// Returns an error if the list is too long to encode.
    pub fn to_extension(&self, extension_type: ExtensionType) -> Result<Extension> {
        Ok(Extension {
            extension_type,
            extension_data: self.to_bytes()?,
        })
    }

    /// Whether the list names `wire_format`, or `wire_format` is one of
    /// RFC 9420's own, which every client supports.
    #[must_use]
    pub fn supports(&self, wire_format: WireFormat) -> bool {
        is_default_wire_format(wire_format) || self.0.contains(&wire_format)
    }
}

/// Whether `wire_format` is one RFC 9420 defines (§17.2), which needs no
/// listing.
const fn is_default_wire_format(wire_format: WireFormat) -> bool {
    matches!(wire_format.0, 1..=5)
}

/// Returns the group's `required_wire_formats`, empty if it has none.
///
/// # Errors
///
/// Returns a [`DecodeError`] for a malformed extension.
pub fn required_wire_formats(
    extensions: &Extensions,
) -> core::result::Result<WireFormats, DecodeError> {
    Ok(extensions
        .decode_ext(REQUIRED_WIRE_FORMATS)?
        .unwrap_or_default())
}

/// Returns a leaf's `supported_wire_formats`, empty if it has none.
///
/// # Errors
///
/// Returns a [`DecodeError`] for a malformed extension.
pub fn supported_wire_formats(leaf: &LeafNode) -> core::result::Result<WireFormats, DecodeError> {
    Ok(leaf
        .extensions
        .decode_ext(SUPPORTED_WIRE_FORMATS)?
        .unwrap_or_default())
}

/// The rules of §5 about wire formats: every leaf supports every wire
/// format the group requires, unless
/// [`ValidationPolicy::skip_leaf_wire_formats`] drops that check.
#[derive(Debug)]
struct WireFormatRules {
    /// Whether leaves are not checked against the group's required
    /// formats.
    skip_leaves: bool,
}

/// Places an extension type in leaf nodes only, so the core refuses it
/// elsewhere: `supported_wire_formats` (§7.1.2), which in a group context
/// would have no effect, likely mistaken for `required_wire_formats`.
#[derive(Debug)]
struct LeafNodeOnly;

impl ExtensionHandler for LeafNodeOnly {
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(ExtensionMessages::LEAF_NODE)
    }
}

impl WireFormatRules {
    /// Checks one leaf against a group's required wire formats.
    fn check(
        leaf: &LeafNode,
        required: &WireFormats,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let supported =
            supported_wire_formats(leaf).map_err(|_| "a malformed supported_wire_formats")?;
        if required.0.iter().all(|f| supported.supports(*f)) {
            Ok(())
        } else {
            Err("a leaf lacks a wire format the group requires".into())
        }
    }
}

impl ExtensionHandler for WireFormatRules {
    /// §7.1.3: group contexts only.
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(ExtensionMessages::GROUP_CONTEXT)
    }

    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if self.skip_leaves {
            return Ok(());
        }
        let required = check
            .extensions
            .map(required_wire_formats)
            .transpose()
            .map_err(|_| "a malformed required_wire_formats")?
            .unwrap_or_default();
        Self::check(leaf, &required)
    }

    fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        if self.skip_leaves {
            return Ok(());
        }
        let required = required_wire_formats(extensions)?;
        for (_, leaf) in tree.leaves() {
            Self::check(leaf, &required).map_err(rule)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dictionary with `entries`, encoded as given, in an extension list.
    fn with(entries: &[(u16, &[u8])]) -> Extensions {
        let mut w = Writer::new();
        w.vector(|w| {
            entries.iter().try_for_each(|(id, data)| {
                w.u16(*id);
                w.opaque(data)
            })
        })
        .expect("encodes");
        Extensions(alloc::vec![Extension {
            extension_type: APP_DATA_DICTIONARY,
            extension_data: w.into_bytes(),
        }])
    }

    /// `ComponentsList` bytes for `ids`.
    fn list(ids: &[u16]) -> Vec<u8> {
        ComponentsList(ids.iter().copied().map(ComponentId).collect())
            .to_bytes()
            .expect("encodes")
    }

    /// Reading the two lists in place agrees with decoding the whole
    /// dictionary: absent lists, present ones (without app_components and
    /// safe_aad themselves), and a large other entry passed over; and it
    /// refuses an unsorted dictionary or a malformed list, as decoding
    /// does.
    #[test]
    fn required_lists_agree_with_the_full_decode() {
        let state = alloc::vec![9u8; 100_000];
        let apps = list(&[1, 0x10, 0x20]);
        let safe = list(&[0x20]);
        for entries in [
            alloc::vec![],
            alloc::vec![(0x30, state.as_slice())],
            alloc::vec![(1, apps.as_slice()), (0x30, state.as_slice())],
            alloc::vec![
                (1, apps.as_slice()),
                (2, safe.as_slice()),
                (0x30, state.as_slice())
            ],
        ] {
            let extensions = with(&entries);
            let full = AppDataDictionary::from_extensions(&extensions)
                .expect("decodes")
                .expect("a dictionary");
            let lists = required_lists(&extensions)
                .expect("reads")
                .expect("a dictionary");
            for (which, read) in [APP_COMPONENTS, SAFE_AAD].into_iter().zip(lists) {
                assert_eq!(read.is_some(), full.0.contains_key(&which));
                assert_eq!(
                    read.unwrap_or_default(),
                    full.components(which).expect("a list")
                );
            }
        }
        assert_eq!(required_lists(&Extensions::default()).expect("reads"), None);
        for bad in [
            with(&[(2, safe.as_slice()), (1, apps.as_slice())]),
            with(&[(1, &[0xff][..])]),
        ] {
            assert!(required_lists(&bad).is_err());
            assert!(
                AppDataDictionary::from_extensions(&bad).is_err() || {
                    let d = AppDataDictionary::from_extensions(&bad)
                        .expect("decodes")
                        .expect("some");
                    d.components(APP_COMPONENTS).is_err()
                }
            );
        }
    }
}
