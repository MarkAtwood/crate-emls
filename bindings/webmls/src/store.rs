//! The polyfill's storage: a flat key-value mirror of the origin's
//! records, and the journal of writes the page's backend (IndexedDB, or
//! memory in tests) applies after each operation.
//!
//! Firefox keeps one MLS state per origin, shared by every `MLS` object
//! of the origin: signature keys by client identifier, unused
//! KeyPackages, and each group's state under the client that holds it
//! (two clients of one origin may both be members of the same group;
//! Firefox's own tests put both ends of a conversation in one page). The
//! mirror holds the same, as records:
//!
//! | Key | Value |
//! |---|---|
//! | `1 ‖ client` | the client's signature key pair ([`Identity`]) |
//! | `2 ‖ client ‖ KeyPackageRef` | an unused KeyPackage and its private keys ([`HeldKeyPackage`]) |
//! | `3 ‖ client ‖ group ‖ PartKey` | one part of a group's state, as emls's [`Changes`] name it |
//! | `4 ‖ client ‖ group` | the client's pending commit in the group, an `MLSMessage` |
//!
//! where `‖` joins fields, each variable-length one prefixed with its
//! length as a 16-bit big-endian integer, so that no key is a prefix of
//! another's fields and a group's records form one key range.
//!
//! Every operation changes the mirror through [`Store::put`] and
//! [`Store::delete`], which also record the write in the journal and the
//! old value in an undo log. The caller either [`commit`](Store::commit)s,
//! taking the journal to persist, or [`rollback`](Store::rollback)s, so a
//! failed operation leaves the mirror as it was.
//!
//! Record values hold private keys and epoch secrets, so they are kept
//! as [`Secret`]s, wiped when the mirror drops them: when an operation
//! replaces or erases a record, when the undo log or journal is cleared,
//! and when the mirror itself is dropped. The secrets emls erases for
//! forward secrecy do not survive in freed wasm memory.

use emls::{
    key_package::KeyPackagePrivate,
    messages::{Bytes, KeyPackage},
    registry::Registry,
    state::{Changes, PartKey},
};
use emls_codec::{Encode, Reader, Writer};
use emls_crypto::{HpkePrivateKey, SignaturePrivateKey};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::{Error, Write};

/// The tag of an identity record.
const IDENTITY: u8 = 1;
/// The tag of a KeyPackage record.
const KEY_PACKAGE: u8 = 2;
/// The tag of a group part record.
const GROUP_PART: u8 = 3;
/// The tag of a pending commit record.
const PENDING_COMMIT: u8 = 4;

/// A client's signature key pair, as `generateIdentity` made it.
pub(crate) struct Identity {
    /// The cipher suite whose signature scheme the key is for.
    pub(crate) cipher_suite: u16,
    /// The private key, in the backend's encoding.
    pub(crate) private_key: SignaturePrivateKey,
    /// The public key; its hash is the client identifier.
    pub(crate) public_key: Bytes,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("cipher_suite", &self.cipher_suite)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// A KeyPackage this client published and has not yet joined with.
pub(crate) struct HeldKeyPackage {
    /// The KeyPackage.
    pub(crate) key_package: KeyPackage,
    /// Its init and leaf encryption private keys.
    pub(crate) private: KeyPackagePrivate,
}

impl core::fmt::Debug for HeldKeyPackage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldKeyPackage")
            .field("key_package", &self.key_package)
            .finish_non_exhaustive()
    }
}

/// A record value, wiped when dropped.
pub(crate) type Secret = Zeroizing<Bytes>;

/// The origin's records, the journal of writes not yet taken, and the
/// undo log of those since the last commit.
#[derive(Default)]
pub(crate) struct Store {
    /// Every record, by key.
    records: BTreeMap<Bytes, Secret>,
    /// The writes not yet taken, in order: those of committed operations,
    /// then those since the last commit.
    journal: Vec<Write>,
    /// How many of the journal's writes were committed.
    committed: usize,
    /// Each written key's value before its first write since the last
    /// commit, `None` if it had none.
    undo: BTreeMap<Bytes, Option<Secret>>,
}

impl core::fmt::Debug for Store {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Store")
            .field("records", &self.records.len())
            .field("journal", &self.journal.len())
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Puts a record read back from the backend, outside any journal.
    pub(crate) fn restore(&mut self, key: Bytes, value: Bytes) {
        self.records.insert(key, Zeroizing::new(value));
    }

    /// Keeps the writes since the last commit, forgetting their undo log.
    pub(crate) fn commit(&mut self) {
        self.undo.clear();
        self.committed = self.journal.len();
    }

    /// Returns the committed writes not yet taken, in order, for the
    /// caller to persist.
    pub(crate) fn take_writes(&mut self) -> Vec<Write> {
        let taken = self.journal.drain(..self.committed).collect();
        self.committed = 0;
        taken
    }

    /// Undoes every write since the last commit.
    pub(crate) fn rollback(&mut self) {
        for (key, old) in core::mem::take(&mut self.undo) {
            match old {
                Some(value) => self.records.insert(key, value),
                None => self.records.remove(&key),
            };
        }
        self.journal.truncate(self.committed);
    }

    /// Stores `value` under `key`.
    fn put(&mut self, key: Bytes, value: Bytes) {
        let value = Zeroizing::new(value);
        let old = self.records.insert(key.clone(), value.clone());
        self.undo.entry(key.clone()).or_insert(old);
        self.journal.push(Write {
            key,
            value: Some(value),
        });
    }

    /// Deletes the record under `key`, if any.
    fn delete(&mut self, key: &[u8]) {
        if let Some(old) = self.records.remove(key) {
            self.undo.entry(key.to_vec()).or_insert(Some(old));
            self.journal.push(Write {
                key: key.to_vec(),
                value: None,
            });
        }
    }

    /// Returns the records whose keys start with `prefix`, with the rest
    /// of each key.
    fn range<'a>(
        &'a self,
        prefix: &[u8],
    ) -> impl Iterator<Item = (&'a [u8], &'a Secret)> + use<'a> {
        let prefix = prefix.to_vec();
        let len = prefix.len();
        self.records
            .range(prefix.clone()..)
            .take_while(move |(k, _)| k.starts_with(&prefix))
            .map(move |(k, v)| (&k[len..], v))
    }

    /// Deletes every record whose key starts with `prefix`.
    fn delete_range(&mut self, prefix: &[u8]) {
        let keys: Vec<Bytes> = self
            .range(prefix)
            .map(|(rest, _)| [prefix, rest].concat())
            .collect();
        for key in keys {
            self.delete(&key);
        }
    }

    /// Deletes every record: `MLS.deleteState()`.
    pub(crate) fn clear(&mut self) {
        // Every key starts with the empty prefix.
        self.delete_range(&[]);
    }

    /// Returns the identity of `client`, if it has one.
    pub(crate) fn identity(&self, client: &[u8]) -> Result<Option<Identity>, Error> {
        let Some(value) = self.records.get(&key(IDENTITY, &[client])?) else {
            return Ok(None);
        };
        let mut r = Reader::new(value);
        let identity = Identity {
            cipher_suite: r.u16()?,
            private_key: SignaturePrivateKey::from(r.opaque()?.to_vec()),
            public_key: r.opaque()?.to_vec(),
        };
        r.finish()?;
        Ok(Some(identity))
    }

    /// Stores the identity of `client`.
    pub(crate) fn put_identity(&mut self, client: &[u8], identity: &Identity) -> Result<(), Error> {
        let mut w = Writer::new();
        w.u16(identity.cipher_suite);
        w.opaque(identity.private_key.as_bytes())?;
        w.opaque(&identity.public_key)?;
        self.put(key(IDENTITY, &[client])?, w.into_bytes());
        Ok(())
    }

    /// Returns the unused KeyPackage of `client` whose reference is
    /// `reference`, if it holds one.
    pub(crate) fn key_package(
        &self,
        registry: &Registry,
        client: &[u8],
        reference: &[u8],
    ) -> Result<Option<HeldKeyPackage>, Error> {
        let Some(value) = self.records.get(&key(KEY_PACKAGE, &[client, reference])?) else {
            return Ok(None);
        };
        let mut r = Reader::new(value);
        let key_package = registry.decode::<KeyPackage>(r.opaque()?)?;
        let private = KeyPackagePrivate {
            init_key: HpkePrivateKey::from(r.opaque()?.to_vec()),
            encryption_key: HpkePrivateKey::from(r.opaque()?.to_vec()),
        };
        r.finish()?;
        Ok(Some(HeldKeyPackage {
            key_package,
            private,
        }))
    }

    /// Stores an unused KeyPackage of `client` under its reference.
    pub(crate) fn put_key_package(
        &mut self,
        client: &[u8],
        reference: &[u8],
        held: &HeldKeyPackage,
    ) -> Result<(), Error> {
        let mut w = Writer::new();
        w.opaque(&held.key_package.to_bytes()?)?;
        w.opaque(held.private.init_key.as_bytes())?;
        w.opaque(held.private.encryption_key.as_bytes())?;
        self.put(key(KEY_PACKAGE, &[client, reference])?, w.into_bytes());
        Ok(())
    }

    /// Deletes a KeyPackage of `client`, once a join used it.
    pub(crate) fn delete_key_package(
        &mut self,
        client: &[u8],
        reference: &[u8],
    ) -> Result<(), Error> {
        self.delete(&key(KEY_PACKAGE, &[client, reference])?);
        Ok(())
    }

    /// Returns the parts of `group` as `client` holds them; empty if it
    /// holds none.
    pub(crate) fn group_parts(
        &self,
        client: &[u8],
        group: &[u8],
    ) -> Result<Vec<(PartKey, &[u8])>, Error> {
        let prefix = key(GROUP_PART, &[client, group])?;
        self.range(&prefix)
            .map(|(part, value)| Ok((PartKey::from_bytes(part)?, value.as_slice())))
            .collect()
    }

    /// Applies emls's `changes` to the parts of `group` that `client`
    /// holds. The base version needs no check: every operation loads the
    /// group from this mirror, so the changes are always over the stored
    /// version.
    pub(crate) fn write_group(
        &mut self,
        client: &[u8],
        group: &[u8],
        changes: &Changes,
    ) -> Result<(), Error> {
        let prefix = key(GROUP_PART, &[client, group])?;
        if changes.replace {
            self.delete_range(&prefix);
        }
        for (part, value) in &changes.put {
            self.put(
                [prefix.as_slice(), &part.to_bytes()].concat(),
                value.clone(),
            );
        }
        for part in &changes.erase {
            self.delete(&[prefix.as_slice(), &part.to_bytes()].concat());
        }
        Ok(())
    }

    /// Deletes every record of `group` that `client` holds: its parts
    /// and its pending commit.
    pub(crate) fn delete_group(&mut self, client: &[u8], group: &[u8]) -> Result<(), Error> {
        self.delete_range(&key(GROUP_PART, &[client, group])?);
        self.delete(&key(PENDING_COMMIT, &[client, group])?);
        Ok(())
    }

    /// Deletes the cached proposals of `group` that `client` holds, by
    /// deleting their parts.
    pub(crate) fn delete_proposals(&mut self, client: &[u8], group: &[u8]) -> Result<(), Error> {
        let prefix = key(GROUP_PART, &[client, group])?;
        let proposals: Vec<Bytes> = self
            .range(&prefix)
            .filter(|(part, _)| matches!(PartKey::from_bytes(part), Ok(PartKey::Proposal(_))))
            .map(|(part, _)| [prefix.as_slice(), part].concat())
            .collect();
        for key in proposals {
            self.delete(&key);
        }
        Ok(())
    }

    /// Returns the pending commit of `client` in `group`, if any.
    pub(crate) fn pending_commit(
        &self,
        client: &[u8],
        group: &[u8],
    ) -> Result<Option<&[u8]>, Error> {
        Ok(self
            .records
            .get(&key(PENDING_COMMIT, &[client, group])?)
            .map(|v| v.as_slice()))
    }

    /// Stores `commit` as the pending commit of `client` in `group`,
    /// replacing any earlier one.
    pub(crate) fn put_pending_commit(
        &mut self,
        client: &[u8],
        group: &[u8],
        commit: Bytes,
    ) -> Result<(), Error> {
        self.put(key(PENDING_COMMIT, &[client, group])?, commit);
        Ok(())
    }

    /// Deletes the pending commit of `client` in `group`, if any.
    pub(crate) fn delete_pending_commit(
        &mut self,
        client: &[u8],
        group: &[u8],
    ) -> Result<(), Error> {
        self.delete(&key(PENDING_COMMIT, &[client, group])?);
        Ok(())
    }
}

/// Returns the key made of `tag` and `fields`, each field prefixed with
/// its 16-bit length.
///
/// # Errors
///
/// Returns [`Error::InvalidArgument`] for a field longer than 65 535
/// bytes, such as an oversized group ID from a peer's message.
fn key(tag: u8, fields: &[&[u8]]) -> Result<Bytes, Error> {
    let mut key = vec![tag];
    for field in fields {
        let len = u16::try_from(field.len())
            .map_err(|_| Error::InvalidArgument("an identifier is longer than 65535 bytes"))?;
        key.extend_from_slice(&len.to_be_bytes());
        key.extend_from_slice(field);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group's key range holds its own records only, though another
    /// group's ID extends this one's.
    #[test]
    fn group_ranges_do_not_overlap() {
        let mut store = Store::default();
        let short = Changes {
            put: vec![(PartKey::Core, vec![1])],
            ..Changes::default()
        };
        let long = Changes {
            put: vec![(PartKey::Core, vec![2])],
            ..Changes::default()
        };
        store
            .write_group(b"c", b"g", &short)
            .expect("group g is written");
        store
            .write_group(b"c", b"gg", &long)
            .expect("group gg is written");
        let parts = store.group_parts(b"c", b"g").expect("group g's parts read");
        assert_eq!(parts, vec![(PartKey::Core, &[1][..])]);
        store.delete_group(b"c", b"g").expect("group g is deleted");
        assert!(
            store
                .group_parts(b"c", b"g")
                .expect("group g's parts read")
                .is_empty()
        );
        assert_eq!(
            store
                .group_parts(b"c", b"gg")
                .expect("group gg's parts read")
                .len(),
            1
        );
    }

    /// A rollback restores every record a failed operation wrote or
    /// deleted, and the journal then holds nothing to persist.
    #[test]
    fn rollback_restores_records() {
        let mut store = Store::default();
        store.restore(b"a".to_vec(), b"1".to_vec());
        store.put(b"a".to_vec(), b"2".to_vec());
        store.put(b"b".to_vec(), b"3".to_vec());
        store.delete(b"a");
        store.rollback();
        assert_eq!(
            store.records.get(b"a".as_slice()).map(|v| v.as_slice()),
            Some(b"1".as_slice())
        );
        assert_eq!(store.records.get(b"b".as_slice()), None);
        store.commit();
        assert!(store.take_writes().is_empty());
    }

    /// The committed writes are taken in order, deletions included; a
    /// later rollback leaves the committed records alone, and the writes
    /// of a rolled-back operation are never taken.
    #[test]
    fn commit_returns_the_journal() {
        let mut store = Store::default();
        store.put(b"a".to_vec(), b"1".to_vec());
        store.delete(b"a");
        store.put(b"b".to_vec(), b"2".to_vec());
        store.commit();
        store.put(b"c".to_vec(), b"3".to_vec());
        store.rollback();
        let journal: Vec<(Bytes, Option<Bytes>)> = store
            .take_writes()
            .into_iter()
            .map(|w| (w.key, w.value.map(|v| v.to_vec())))
            .collect();
        assert_eq!(
            journal,
            vec![
                (b"a".to_vec(), Some(b"1".to_vec())),
                (b"a".to_vec(), None),
                (b"b".to_vec(), Some(b"2".to_vec())),
            ]
        );
        store.rollback();
        assert_eq!(
            store.records.get(b"b".as_slice()).map(|v| v.as_slice()),
            Some(b"2".as_slice())
        );
    }

    /// A field too long for its length prefix is refused, not truncated.
    #[test]
    fn oversized_field_is_refused() {
        let long = vec![0; 65_536];
        assert!(matches!(
            key(GROUP_PART, &[b"c", &long]),
            Err(Error::InvalidArgument(_))
        ));
    }
}
