//! emls through [`Driver<MemoryStore>`]: every operation writes its
//! changes to an in-memory store before the group in memory moves on.
//!
//! Each member has its own driver and store. The store's futures are
//! always ready, so [`pollster::block_on`] runs them without a runtime.

use emls::Env;
use emls::group::{Group, NoPsks, Received};
use emls::key_package::NewKeyPackage;
use emls::messages::{MlsMessageBody, Proposal};
use emls::tree::LeafIndex;
use emls_driver::{Driver, MemoryStore};
use pollster::block_on;

use crate::emls_core::{
    GROUP_ID, Identity, add_proposal, commit_options, decode, encode, encode_key_package, env,
    initial_key_packages, join_input, welcome,
};
use crate::{ChaRng, PAYLOAD, Side, StoreView, Who};

/// A view of the benchmark group in `driver`'s store.
fn store_view(driver: &Driver<MemoryStore>) -> StoreView {
    let store = driver.store();
    StoreView {
        entries: store
            .group(GROUP_ID)
            .map(|parts| {
                parts
                    .iter()
                    .map(|(k, v)| (k.to_bytes(), v.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        bytes_written: Some(store.bytes_written()),
    }
}

/// The emls driver fixture.
pub struct EmlsDriver {
    /// The environment.
    env: Env<'static>,
    /// The randomness source of every emls member.
    rng: ChaRng,
    /// A's identity.
    a: Identity,
    /// A's driver and store.
    da: Driver<MemoryStore>,
    /// A's group.
    ga: Group,
    /// B's driver and store.
    db: Driver<MemoryStore>,
    /// B's group.
    gb: Group,
    /// The number of members.
    n: usize,
    /// The joiners created so far, for unique names.
    joiners: usize,
}

impl EmlsDriver {
    /// A commits `proposals` through its driver and merges; returns the
    /// commit and the Welcome, if any.
    fn commit_with(
        &mut self,
        proposals: Vec<Proposal>,
    ) -> (
        emls::messages::MlsMessage,
        Option<emls::messages::MlsMessage>,
    ) {
        let signer = self.a.signer();
        let out = block_on(self.da.commit(
            &self.env,
            &mut self.rng,
            &mut self.ga,
            commit_options(proposals),
            &NoPsks,
            &signer,
        ))
        .expect("commits");
        let _ = block_on(self.da.merge(&mut self.ga, out.staged)).expect("merges");
        (out.message, out.welcome)
    }
}

/// A joiner: its KeyPackage and an empty store of its own.
pub struct Joiner {
    /// The KeyPackage and its private keys.
    kp: NewKeyPackage,
    /// The joiner's driver.
    driver: Driver<MemoryStore>,
}

impl Side for EmlsDriver {
    type Joiner = Joiner;
    type Joined = (Group, Driver<MemoryStore>);

    const NAME: &'static str = "emls-driver";

    fn build(n: usize) -> Self {
        let env = env();
        let mut rng = ChaRng::new(1);
        let a = Identity::new(&mut rng, "a".into());
        let b = Identity::new(&mut rng, "b".into());
        let mut da = Driver::new(MemoryStore::new());
        let ga =
            block_on(da.create(&env, &mut rng, a.create_params(), &a.signer())).expect("creates");
        let (b_kp, adds) = initial_key_packages(&env, &mut rng, &b, n);
        // B's group is replaced once B joins below.
        let gb = crate::copy(&env, &ga);
        let mut s = Self {
            env,
            rng,
            a,
            da,
            ga,
            db: Driver::new(MemoryStore::new()),
            gb,
            n,
            joiners: 0,
        };
        let (_, w) = s.commit_with(adds);
        let w = welcome(w.expect("a Welcome"));
        s.gb = block_on(s.db.join(&env, &w, join_input(&b_kp), &NoPsks))
            .expect("B joins")
            .0;
        s
    }

    fn encrypt(&mut self) -> Vec<u8> {
        let signer = self.a.signer();
        let (m, _) = block_on(self.da.send_application(
            &self.env,
            &mut self.rng,
            &mut self.ga,
            PAYLOAD.to_vec(),
            vec![],
            0,
            &signer,
        ))
        .expect("sends");
        encode(&m)
    }

    fn decrypt(&mut self, message: &[u8]) {
        let m = decode(message);
        let received =
            block_on(self.db.process(&self.env, &mut self.gb, &m, &NoPsks)).expect("decrypts");
        assert!(matches!(received, Received::Application { .. }));
    }

    fn commit(&mut self) -> Vec<u8> {
        let (c, _) = self.commit_with(vec![]);
        encode(&c)
    }

    fn process(&mut self, commit: &[u8]) {
        let m = decode(commit);
        let received =
            block_on(self.db.process(&self.env, &mut self.gb, &m, &NoPsks)).expect("processes");
        assert!(matches!(received, Received::Commit { .. }));
    }

    fn new_joiner(&mut self) -> (Vec<u8>, Joiner) {
        self.joiners += 1;
        let id = Identity::new(&mut self.rng, format!("joiner-{}", self.joiners));
        let kp = id.key_package(&self.env, &mut self.rng);
        (
            encode_key_package(&kp),
            Joiner {
                kp,
                driver: Driver::new(MemoryStore::new()),
            },
        )
    }

    fn add(&mut self, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (c, w) = self.commit_with(vec![add_proposal(key_package)]);
        (encode(&c), encode(&w.expect("a Welcome")))
    }

    fn join(&mut self, joiner: Joiner, welcome_bytes: &[u8]) -> (Group, Driver<MemoryStore>) {
        let Joiner { kp, mut driver } = joiner;
        let m = decode(welcome_bytes);
        assert!(matches!(m.body, MlsMessageBody::Welcome(_)));
        let w = welcome(m);
        let (g, _) = block_on(driver.join(&self.env, &w, join_input(&kp), &NoPsks)).expect("joins");
        (g, driver)
    }

    fn remove_last(&mut self) -> Vec<u8> {
        let leaf = LeafIndex(u32::try_from(self.n).expect("small"));
        let (c, _) = self.commit_with(vec![Proposal::Remove(leaf)]);
        encode(&c)
    }

    fn view(&self, who: Who) -> Option<StoreView> {
        Some(store_view(match who {
            Who::A => &self.da,
            Who::B => &self.db,
        }))
    }

    fn joiner_view(joiner: &Joiner) -> Option<StoreView> {
        Some(store_view(&joiner.driver))
    }

    fn joined_view(joined: &(Group, Driver<MemoryStore>)) -> Option<StoreView> {
        Some(store_view(&joined.1))
    }

    fn load_b(&mut self) -> Box<dyn std::any::Any> {
        Box::new(block_on(self.db.load(self.env.registry, GROUP_ID)).expect("loads"))
    }
}
