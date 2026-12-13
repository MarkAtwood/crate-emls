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
//! component's state may become. The core then enforces the draft's rules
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
    /// listed in `app_components`.
    fn check_listed(&self) -> core::result::Result<(), emls::error::Refusal> {
        // A set: a leaf's own dictionary sets the length of both sides.
        let listed: BTreeSet<ComponentId> = self
            .components(APP_COMPONENTS)
            .map_err(|_| "a malformed app_components")?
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

/// The extension's configuration: the application's components.
#[derive(Debug)]
struct Config {
    /// The application's components by identifier.
    components: BTreeMap<ComponentId, Arc<dyn Component>>,
}

impl Config {
    /// Whether a component is known: defined by this document or
    /// registered by the application.
    fn knows(&self, id: ComponentId) -> bool {
        matches!(id, APP_COMPONENTS | SAFE_AAD | CONTENT_MEDIA_TYPES)
            || self.components.contains_key(&id)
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
            _ => {
                let component = self
                    .components
                    .get(&id)
                    .ok_or(rule("an unknown component"))?;
                component.update_in(current, updates, before).map_err(rule)
            }
        }
    }
}

/// Returns a [`Check::AddOnRule`] error.
fn rule(reason: impl Into<emls::error::Refusal>) -> emls::Error {
    emls::Error::Check(Check::AddOnRule(reason.into()))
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
    assert!(
        registry.proposal_handler(APP_DATA_UPDATE).is_none(),
        "emls_extensions::register was already called for this registry; \
         pass every component in one call"
    );
    let config = Arc::new(Config {
        components: components.into_iter().collect(),
    });
    registry.register_proposal(APP_DATA_UPDATE, |r| AppDataUpdate::decode(r).map(|_| ()));
    registry.register_proposal_handler(APP_DATA_UPDATE, Arc::new(UpdateHandler(config.clone())));
    registry.register_proposal(APP_EPHEMERAL, |r| AppEphemeral::decode(r).map(|_| ()));
    registry.register_proposal_handler(APP_EPHEMERAL, Arc::new(EphemeralHandler(config.clone())));
    registry.register_proposal(SELF_REMOVE, |_| Ok(()));
    registry.register_proposal_handler(SELF_REMOVE, Arc::new(SelfRemoveHandler));
    registry.register_extension_handler(APP_DATA_DICTIONARY, Arc::new(DictionaryRules(config)));
    registry.register_extension_handler(REQUIRED_WIRE_FORMATS, Arc::new(WireFormatRules));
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
    /// Checks a leaf against the group's required components.
    fn check_leaf(
        leaf: &LeafNode,
        group: Option<&Extensions>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let own = AppDataDictionary::from_extensions(&leaf.extensions)
            .map_err(|_| "a malformed app_data_dictionary")?
            .unwrap_or_default();
        own.check_listed()?;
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
            let supported: BTreeSet<ComponentId> = own
                .components(which)
                .map_err(|_| "a malformed supported list")?
                .into_iter()
                .collect();
            if required.iter().any(|c| !supported.contains(c)) {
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
        Self::check_leaf(leaf, check.extensions)
    }

    fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        if let Some(d) = AppDataDictionary::from_extensions(extensions)? {
            d.check_listed().map_err(rule)?;
        }
        tree.leaves()
            .try_for_each(|(_, leaf)| Self::check_leaf(leaf, Some(extensions)))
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
                        Self::check_leaf(leaf, Some(&commit.context.extensions)).map_err(rule)?;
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
        })
    }

    fn validate_authenticated_data(
        &self,
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        SafeAad::for_extensions(extensions, authenticated_data)
            .map(|_| ())
            .map_err(|e| match e {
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
                if let Some(c) = config.components.get(id) {
                    c.remove(*sender).map_err(rule)?;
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
        let component = self
            .0
            .components
            .get(&e.component_id)
            .ok_or(rule("an AppEphemeral for an unknown component"))?;
        component.ephemeral(sender, &e.data).map_err(rule)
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
    /// Encodes the items as a message's `authenticated_data`.
    ///
    /// # Errors
    ///
    /// Returns an encode error if an item is too large.
    pub fn to_authenticated_data(&self) -> Result<Bytes> {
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
        let taken: Vec<u16> = safe_aad.iter().map(|c| c.0).collect();
        aad.push(ComponentId(emls::grease::value(rng, &taken)?));
        d.0.insert(SAFE_AAD, ComponentsList(aad).to_bytes()?);
    }
    d.to_extension()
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
    let taken: Vec<u16> = dictionary.0.keys().map(|c| c.0).collect();
    let id = ComponentId(emls::grease::value(rng, &taken)?);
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
/// format the group requires.
#[derive(Debug)]
struct WireFormatRules;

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
        let required = check
            .extensions
            .map(required_wire_formats)
            .transpose()
            .map_err(|_| "a malformed required_wire_formats")?
            .unwrap_or_default();
        Self::check(leaf, &required)
    }

    fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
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
