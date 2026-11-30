//! An in-memory [`StorePort`] for tests and for a three-node witness.
//!
//! It keeps the port's rules honestly: bytes come back unchanged, a held row
//! is kept and released when what it names arrives, a refused row is not
//! kept, and a row's audience can be narrowed later.
//!
//! Rows are programmed by id or by a predicate over the bytes. A second
//! different byte string of a known id is kept as a variant. A held row that
//! gets a variant stays held (the answer is `Held` again); an admitted row
//! answers `Admitted`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use super::{
    Audience, Cursor, MayReceive, Page, PeerKey, PortError, PutOutcome, RefusalName, Statement,
    StatementId, StorePort, WaitKind,
};

/// How [`MemStore`] derives an id from bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdRule {
    /// The id is the SHA-256 of all the bytes.
    Sha256,
    /// The id is the SHA-256 of the first `n` bytes, so two different byte
    /// strings can share an id (models an unprotected-header variant).
    Prefix(usize),
}

/// A predicate that holds a row until its wait is met.
pub type HoldFn = Arc<dyn Fn(&[u8]) -> Option<WaitKind> + Send + Sync>;
/// A predicate that refuses a row: a name and whether it is retryable.
pub type RefuseFn = Arc<dyn Fn(&[u8]) -> Option<(RefusalName, bool)> + Send + Sync>;
/// A predicate that picks a row's audience.
pub type AudienceFn = Arc<dyn Fn(&[u8]) -> Option<Audience> + Send + Sync>;

/// Counters a test can read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Calls to `put`.
    pub puts: u64,
    /// Calls to `apply`.
    pub applies: u64,
    /// Offers answered `AlreadyHeld`.
    pub already_held: u64,
    /// Offers answered `Held`.
    pub held: u64,
    /// Offers answered `Refused`.
    pub refused: u64,
    /// Held rows later admitted.
    pub released: u64,
    /// Different byte strings kept under a known id.
    pub variants: u64,
}

#[derive(Debug)]
enum State {
    Admitted,
    Held(WaitKind),
}

struct Entry {
    variants: Vec<Arc<[u8]>>,
    state: State,
    audience: Audience,
}

#[derive(Default)]
struct Inner {
    rows: HashMap<StatementId, Entry>,
    feed: Vec<StatementId>,
    keys: HashSet<String>,
    hold_ids: HashMap<StatementId, WaitKind>,
    refuse_ids: HashMap<StatementId, (RefusalName, bool)>,
    audience_ids: HashMap<StatementId, Audience>,
    hold_fns: Vec<HoldFn>,
    refuse_fns: Vec<RefuseFn>,
    audience_fns: Vec<AudienceFn>,
    counters: Counters,
}

/// The in-memory store. See the module docs.
pub struct MemStore {
    rule: IdRule,
    inner: Mutex<Inner>,
}

fn derive(rule: IdRule, bytes: &[u8]) -> Option<StatementId> {
    if bytes.is_empty() {
        return None;
    }
    let cut = match rule {
        IdRule::Sha256 => bytes.len(),
        IdRule::Prefix(n) => n.min(bytes.len()),
    };
    let digest = Sha256::digest(&bytes[..cut]);
    Some(StatementId::from_bytes(digest.as_slice().to_vec()))
}

impl Inner {
    fn satisfied(&self, wait: &WaitKind) -> bool {
        match wait {
            WaitKind::MissingRow(id) => self
                .rows
                .get(id)
                .is_some_and(|e| matches!(e.state, State::Admitted)),
            WaitKind::MissingKey(k) => self.keys.contains(k),
            WaitKind::Other(_) => false,
        }
    }

    /// Admit every held row whose wait is now met, until none changes.
    fn release_fixpoint(&mut self) {
        loop {
            let ready: Vec<StatementId> = self
                .feed
                .iter()
                .filter(|id| {
                    matches!(
                        self.rows.get(*id),
                        Some(Entry { state: State::Held(w), .. }) if self.satisfied(w)
                    )
                })
                .cloned()
                .collect();
            if ready.is_empty() {
                return;
            }
            for id in ready {
                if let Some(e) = self.rows.get_mut(&id) {
                    e.state = State::Admitted;
                    self.counters.released += 1;
                }
            }
        }
    }

    fn ingest(&mut self, rule: IdRule, bytes: Arc<[u8]>) -> PutOutcome {
        let Some(id) = derive(rule, &bytes) else {
            self.counters.refused += 1;
            return PutOutcome::Refused {
                name: RefusalName::new("malformed"),
                retryable: false,
            };
        };
        if let Some(e) = self.rows.get_mut(&id) {
            if e.variants.iter().any(|v| **v == *bytes) {
                self.counters.already_held += 1;
                return PutOutcome::AlreadyHeld;
            }
            e.variants.push(bytes);
            self.counters.variants += 1;
            return match &e.state {
                State::Admitted => PutOutcome::Admitted,
                State::Held(w) => {
                    self.counters.held += 1;
                    PutOutcome::Held {
                        waiting_on: w.clone(),
                    }
                }
            };
        }
        let refusal = self
            .refuse_ids
            .get(&id)
            .cloned()
            .or_else(|| self.refuse_fns.iter().find_map(|f| f(&bytes)));
        if let Some((name, retryable)) = refusal {
            self.counters.refused += 1;
            return PutOutcome::Refused { name, retryable };
        }
        let wait = self
            .hold_ids
            .get(&id)
            .cloned()
            .or_else(|| self.hold_fns.iter().find_map(|f| f(&bytes)))
            .filter(|w| !self.satisfied(w));
        let audience = self
            .audience_ids
            .get(&id)
            .cloned()
            .or_else(|| self.audience_fns.iter().find_map(|f| f(&bytes)))
            .unwrap_or(Audience::Everyone);
        let (state, outcome) = match wait {
            Some(w) => {
                self.counters.held += 1;
                (State::Held(w.clone()), PutOutcome::Held { waiting_on: w })
            }
            None => (State::Admitted, PutOutcome::Admitted),
        };
        self.rows.insert(
            id.clone(),
            Entry {
                variants: vec![bytes],
                state,
                audience,
            },
        );
        self.feed.push(id);
        self.release_fixpoint();
        outcome
    }
}

impl MemStore {
    /// An empty store that derives ids by `rule`.
    pub fn new(rule: IdRule) -> Self {
        Self {
            rule,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The id this store gives these bytes (test helper; `None` for empty).
    pub fn id_for(&self, bytes: &[u8]) -> Option<StatementId> {
        derive(self.rule, bytes)
    }

    /// Hold the row `id` until the row `waits_on` is admitted.
    pub fn hold_until(&self, id: StatementId, waits_on: StatementId) {
        self.lock()
            .hold_ids
            .insert(id, WaitKind::MissingRow(waits_on));
    }

    /// Hold any row for which `f` names a wait.
    pub fn hold_when(&self, f: HoldFn) {
        self.lock().hold_fns.push(f);
    }

    /// Refuse the row `id` by name.
    pub fn refuse_id(&self, id: StatementId, name: &str, retryable: bool) {
        self.lock()
            .refuse_ids
            .insert(id, (RefusalName::new(name), retryable));
    }

    /// Refuse any row for which `f` returns a refusal.
    pub fn refuse_when(&self, f: RefuseFn) {
        self.lock().refuse_fns.push(f);
    }

    /// Set the audience of the row `id`, held now or arriving later. On a
    /// held row this is a revocation or narrowing.
    pub fn set_audience(&self, id: StatementId, audience: Audience) {
        let mut g = self.lock();
        if let Some(e) = g.rows.get_mut(&id) {
            e.audience = audience.clone();
        }
        g.audience_ids.insert(id, audience);
    }

    /// Pick the audience of any arriving row for which `f` returns one.
    pub fn audience_when(&self, f: AudienceFn) {
        self.lock().audience_fns.push(f);
    }

    /// Say that a key has arrived, releasing rows that wait on it.
    pub fn provide_key(&self, key: &str) {
        let mut g = self.lock();
        g.keys.insert(key.to_string());
        g.release_fixpoint();
    }

    /// Admit a held row by hand (for an `Other` wait). `false` when the id
    /// is not held.
    pub fn release(&self, id: &StatementId) -> bool {
        let mut g = self.lock();
        let held = matches!(
            g.rows.get(id),
            Some(Entry {
                state: State::Held(_),
                ..
            })
        );
        if held {
            if let Some(e) = g.rows.get_mut(id) {
                e.state = State::Admitted;
            }
            g.counters.released += 1;
            g.release_fixpoint();
        }
        held
    }

    /// Every byte string kept under `id`, in arrival order.
    pub fn variants(&self, id: &StatementId) -> Vec<Arc<[u8]>> {
        self.lock()
            .rows
            .get(id)
            .map(|e| e.variants.clone())
            .unwrap_or_default()
    }

    /// A copy of the counters.
    pub fn counters(&self) -> Counters {
        self.lock().counters
    }
}

#[async_trait]
impl StorePort for MemStore {
    async fn put(&self, bytes: Arc<[u8]>) -> Result<PutOutcome, PortError> {
        let mut g = self.lock();
        g.counters.puts += 1;
        Ok(g.ingest(self.rule, bytes))
    }

    async fn apply(&self, _from: &PeerKey, bytes: Arc<[u8]>) -> Result<PutOutcome, PortError> {
        let mut g = self.lock();
        g.counters.applies += 1;
        Ok(g.ingest(self.rule, bytes))
    }

    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
        Ok(self.lock().rows.get(id).and_then(|e| {
            e.variants.first().map(|b| Statement {
                id: id.clone(),
                bytes: b.clone(),
            })
        }))
    }

    async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
        Ok(self.lock().rows.contains_key(id))
    }

    async fn ids_since(&self, cursor: Cursor, limit: usize) -> Result<Page, PortError> {
        let g = self.lock();
        let start = usize::try_from(cursor.0)
            .unwrap_or(usize::MAX)
            .min(g.feed.len());
        let end = start.saturating_add(limit).min(g.feed.len());
        Ok(Page {
            ids: g.feed[start..end].to_vec(),
            next: Cursor(end as u64),
            more: end < g.feed.len(),
        })
    }

    async fn held_reason(&self, id: &StatementId) -> Result<Option<WaitKind>, PortError> {
        Ok(self.lock().rows.get(id).and_then(|e| match &e.state {
            State::Held(w) => Some(w.clone()),
            State::Admitted => None,
        }))
    }

    async fn may_receive(&self, peer: &PeerKey, id: &StatementId) -> Result<MayReceive, PortError> {
        let g = self.lock();
        Ok(match g.rows.get(id) {
            None => MayReceive::No(RefusalName::new("not-held")),
            Some(Entry {
                state: State::Held(w),
                ..
            }) => MayReceive::Waiting(w.clone()),
            Some(e) => match &e.audience {
                Audience::Everyone => MayReceive::Yes,
                Audience::Keys(k) if k.contains(peer) => MayReceive::Yes,
                Audience::Keys(_) => MayReceive::No(RefusalName::new("not-in-audience")),
            },
        })
    }

    async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError> {
        Ok(self.lock().rows.get(id).map(|e| e.audience.clone()))
    }

    async fn id_of(&self, bytes: &[u8]) -> Result<Option<StatementId>, PortError> {
        Ok(derive(self.rule, bytes))
    }
}

#[cfg(test)]
mod store_port_tests {
    use std::collections::BTreeSet;

    use super::*;

    fn b(v: &[u8]) -> Arc<[u8]> {
        Arc::from(v)
    }

    fn peer(s: &str) -> PeerKey {
        PeerKey(s.to_string())
    }

    /// Rule 1. Breaks if the store copies, trims, pads or re-encodes bytes.
    #[tokio::test]
    async fn store_port_bytes_put_are_the_bytes_got() {
        let s = MemStore::new(IdRule::Sha256);
        for n in [1usize, 1024, 64 * 1024] {
            let bytes: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap_or(0))
                .collect();
            let bytes: Arc<[u8]> = Arc::from(bytes);
            assert_eq!(s.put(bytes.clone()).await.unwrap(), PutOutcome::Admitted);
            let id = s.id_of(&bytes).await.unwrap().unwrap();
            let got = s.get(&id).await.unwrap().unwrap();
            assert_eq!(got.id, id);
            assert_eq!(&*got.bytes, &*bytes);
        }
    }

    /// Rule 4. Breaks if a repeat is admitted again or stored twice.
    #[tokio::test]
    async fn store_port_identical_bytes_put_twice_are_already_held_and_stored_once() {
        let s = MemStore::new(IdRule::Sha256);
        let x = b(b"row-one");
        assert_eq!(s.put(x.clone()).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s.put(x.clone()).await.unwrap(), PutOutcome::AlreadyHeld);
        let from = peer("p");
        assert_eq!(
            s.apply(&from, x.clone()).await.unwrap(),
            PutOutcome::AlreadyHeld
        );
        let id = s.id_for(&x).unwrap();
        assert_eq!(s.variants(&id).len(), 1);
        assert_eq!(s.ids_since(Cursor::START, 10).await.unwrap().ids.len(), 1);
        let c = s.counters();
        assert_eq!((c.puts, c.applies, c.already_held), (2, 1, 2));
    }

    /// Rule 4. Breaks if a different byte string of a known id is dropped.
    #[tokio::test]
    async fn store_port_a_different_byte_string_of_a_held_id_is_kept_as_a_variant() {
        let s = MemStore::new(IdRule::Prefix(4));
        let first = b(b"IDID-header-a");
        let second = b(b"IDID-header-b");
        assert_eq!(s.put(first.clone()).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(
            s.apply(&peer("p"), second.clone()).await.unwrap(),
            PutOutcome::Admitted
        );
        let id = s.id_for(&first).unwrap();
        assert_eq!(s.id_for(&second).unwrap(), id);
        let v = s.variants(&id);
        assert_eq!(v.len(), 2);
        assert_eq!(&*v[1], &*second);
        assert_eq!(&*s.get(&id).await.unwrap().unwrap().bytes, &*first);
        assert_eq!(s.counters().variants, 1);
        assert_eq!(s.ids_since(Cursor::START, 10).await.unwrap().ids.len(), 1);
    }

    /// Rule 3. Breaks if a held row is dropped, hidden from the feed, given
    /// no reason, or not released when what it waits on arrives (either
    /// arrival order).
    #[tokio::test]
    async fn store_port_a_held_row_is_kept_listed_explained_and_released() {
        let s = MemStore::new(IdRule::Sha256);
        let parent = b(b"parent");
        let child = b(b"child");
        let pid = s.id_for(&parent).unwrap();
        let cid = s.id_for(&child).unwrap();
        s.hold_until(cid.clone(), pid.clone());

        // Child first.
        let out = s.apply(&peer("p"), child.clone()).await.unwrap();
        assert_eq!(
            out,
            PutOutcome::Held {
                waiting_on: WaitKind::MissingRow(pid.clone())
            }
        );
        assert!(s.has(&cid).await.unwrap());
        assert_eq!(
            s.ids_since(Cursor::START, 10).await.unwrap().ids,
            vec![cid.clone()]
        );
        assert_eq!(
            s.held_reason(&cid).await.unwrap(),
            Some(WaitKind::MissingRow(pid.clone()))
        );
        assert_eq!(
            s.may_receive(&peer("q"), &cid).await.unwrap(),
            MayReceive::Waiting(WaitKind::MissingRow(pid.clone()))
        );
        assert_eq!(s.put(parent.clone()).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s.held_reason(&cid).await.unwrap(), None);
        assert_eq!(
            s.may_receive(&peer("q"), &cid).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(s.counters().released, 1);
        assert_eq!(&*s.get(&cid).await.unwrap().unwrap().bytes, &*child);

        // Parent first: the child is admitted straight away.
        let s2 = MemStore::new(IdRule::Sha256);
        s2.hold_until(cid.clone(), pid.clone());
        assert_eq!(s2.put(parent).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s2.put(child).await.unwrap(), PutOutcome::Admitted);
        assert_eq!(s2.counters().held, 0);

        // A key wait is released by the key.
        let s3 = MemStore::new(IdRule::Sha256);
        s3.hold_when(Arc::new(|bytes: &[u8]| {
            (bytes == b"needs-key").then(|| WaitKind::MissingKey("k1".into()))
        }));
        let r = b(b"needs-key");
        let rid = s3.id_for(&r).unwrap();
        assert!(matches!(s3.put(r).await.unwrap(), PutOutcome::Held { .. }));
        s3.provide_key("k1");
        assert_eq!(s3.held_reason(&rid).await.unwrap(), None);
    }

    /// Rule 3 (the other half). Breaks if a refused row is kept or listed.
    #[tokio::test]
    async fn store_port_a_refused_row_is_not_kept_and_not_in_the_feed() {
        let s = MemStore::new(IdRule::Sha256);
        s.refuse_when(Arc::new(|bytes: &[u8]| {
            bytes
                .starts_with(b"bad")
                .then(|| (RefusalName::new("bad-row"), false))
        }));
        let bad = b(b"bad-row-bytes");
        let id = s.id_for(&bad).unwrap();
        assert_eq!(
            s.put(bad).await.unwrap(),
            PutOutcome::Refused {
                name: RefusalName::new("bad-row"),
                retryable: false
            }
        );
        assert!(!s.has(&id).await.unwrap());
        assert!(s.get(&id).await.unwrap().is_none());
        assert!(s.ids_since(Cursor::START, 10).await.unwrap().ids.is_empty());
        assert_eq!(s.counters().refused, 1);
        // Empty bytes are malformed, and have no id.
        assert!(s.id_of(&[]).await.unwrap().is_none());
        assert!(matches!(
            s.put(b(b"")).await.unwrap(),
            PutOutcome::Refused { .. }
        ));
    }

    /// Rule 2. Breaks if the answer ignores the audience or is cached past a
    /// narrowing.
    #[tokio::test]
    async fn store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it() {
        let store = MemStore::new(IdRule::Sha256);
        let row = b(b"audience-row");
        let id = store.id_for(&row).unwrap();
        let (alice, carol) = (peer("a"), peer("c"));
        store.set_audience(
            id.clone(),
            Audience::Keys(BTreeSet::from([alice.clone(), carol.clone()])),
        );
        store.put(row).await.unwrap();
        assert_eq!(
            store.may_receive(&alice, &id).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(
            store.may_receive(&peer("z"), &id).await.unwrap(),
            MayReceive::No(RefusalName::new("not-in-audience"))
        );
        // A revocation of carol.
        store.set_audience(id.clone(), Audience::Keys(BTreeSet::from([alice.clone()])));
        assert_eq!(
            store.may_receive(&carol, &id).await.unwrap(),
            MayReceive::No(RefusalName::new("not-in-audience"))
        );
        assert_eq!(
            store.may_receive(&alice, &id).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(
            store.audience(&id).await.unwrap(),
            Some(Audience::Keys(BTreeSet::from([alice])))
        );
        // Default is Everyone; an unknown id has no audience.
        let dflt = b(b"default-row");
        let dflt_id = store.id_for(&dflt).unwrap();
        store.put(dflt).await.unwrap();
        assert_eq!(
            store.audience(&dflt_id).await.unwrap(),
            Some(Audience::Everyone)
        );
        let unknown = store.id_for(b"nope").unwrap();
        assert_eq!(store.audience(&unknown).await.unwrap(), None);
        assert!(matches!(
            store.may_receive(&carol, &unknown).await.unwrap(),
            MayReceive::No(_)
        ));
    }

    /// Feed order. Breaks if paging loses or repeats an id while rows
    /// arrive from several tasks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn store_port_ids_since_pages_without_loss_or_repeat_across_concurrent_puts() {
        let s = Arc::new(MemStore::new(IdRule::Sha256));
        let mut writers = Vec::new();
        for t in 0..6u8 {
            let s = s.clone();
            writers.push(tokio::spawn(async move {
                for i in 0..40u8 {
                    s.put(Arc::from(vec![t, i, 9])).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }));
        }
        let reader = {
            let s = s.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut cur = Cursor::START;
                for _ in 0..200 {
                    let p = s.ids_since(cur, 7).await.unwrap();
                    seen.extend(p.ids);
                    cur = p.next;
                    tokio::task::yield_now().await;
                }
                (seen, cur)
            })
        };
        for w in writers {
            w.await.unwrap();
        }
        let (mut seen, mut cur) = reader.await.unwrap();
        loop {
            let p = s.ids_since(cur, 7).await.unwrap();
            seen.extend(p.ids);
            cur = p.next;
            if !p.more {
                break;
            }
        }
        assert_eq!(seen.len(), 240);
        let unique: HashSet<_> = seen.iter().cloned().collect();
        assert_eq!(unique.len(), 240);
    }

    /// Rule 5. Breaks if the trait stops being object-safe.
    #[tokio::test]
    async fn store_port_the_trait_is_object_safe() {
        let s: Arc<dyn StorePort> = Arc::new(MemStore::new(IdRule::Sha256));
        let bytes = b(b"through-the-object");
        assert_eq!(s.put(bytes.clone()).await.unwrap(), PutOutcome::Admitted);
        let id = s.id_of(&bytes).await.unwrap().unwrap();
        assert!(s.has(&id).await.unwrap());
        assert_eq!(&*s.get(&id).await.unwrap().unwrap().bytes, &*bytes);
        assert_eq!(
            s.ids_since(Cursor::START, 5).await.unwrap().ids,
            vec![id.clone()]
        );
        assert_eq!(
            s.may_receive(&PeerKey("p".into()), &id).await.unwrap(),
            MayReceive::Yes
        );
        assert_eq!(format!("{id}").len(), 64);
    }
}
