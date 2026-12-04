//! The MLS runtime over a store double whose rows several runtimes share (one
//! ledger: a row one node puts, every node holds, unless a test hides it), with
//! real openmls groups, a real Welcome seal and the leaf door of J7's tests.
//!
//! The double keeps the row facts each draft named, so its readings answer
//! from them as the Kernel does: a KeyPackage is spent once a held Commit
//! cites it; a Commit stands where it is held, names a roster head, every
//! Commit it names stands and this node states its tree (validity: a branch
//! decided against still stands); the head is the standing Commits no
//! standing Commit names. Every row reaches every node unless a test hides it
//! (placement is persist's, witnessed in `store_port::persist::live_mls`).

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::*;
use crate::rooms::mls::test_support::{room_ref, spec, TestDoor, NOW};
use crate::rooms::store::MemoryRoomStateStore;
use crate::store_port::mls::{
    CommitHeadAnswer, MlsBlindDraft, MlsDraft, MlsPage, MlsPen, WelcomeRow,
};
use crate::store_port::{RefusalName, StatementId, WaitKind};

const NODE: [u8; 32] = [9; 32];

#[derive(Clone, Debug)]
enum Facts {
    Vouch {
        iss: String,
        key: [u8; 32],
        room: String,
        from: u64,
        until: u64,
    },
    Kp(KeyPackageRow, String),
    Commit(CommitRow, String),
    Welcome(WelcomeRow),
}

#[derive(Default)]
pub(crate) struct Ledger {
    next: u64,
    drafted: HashMap<[u8; 16], Facts>,
    held: BTreeMap<[u8; 32], Facts>,
    /// The held rows in the order they were first put: the store's order.
    order: Vec<[u8; 32]>,
    /// Commit rows the double refuses, by count of puts left to refuse.
    refuse_commits: usize,
    /// Commit rows the double answers `Waiting` to, by count.
    wait_commits: usize,
    /// Store reads the runtime made (Welcomes, Commits, KeyPackages).
    pub(crate) reads: u64,
}

/// The store one node sees: the shared ledger, less the rows hidden from it.
pub(crate) struct World {
    ledger: Arc<Mutex<Ledger>>,
    pub(crate) door: Arc<TestDoor>,
}

pub(crate) struct Store {
    ledger: Arc<Mutex<Ledger>>,
    door: Arc<TestDoor>,
    hidden: Mutex<HashSet<[u8; 32]>>,
    /// When set, the rows this node's own store holds: its readings see only
    /// those (rows reach it by replication), not the whole ledger.
    holds: Option<Holds>,
}

/// Whether a node's own store holds a row.
pub(crate) type Holds = Arc<dyn Fn(&RowId) -> bool + Send + Sync>;

fn token_of(bytes: &[u8], drafted: &HashMap<[u8; 16], Facts>) -> Option<[u8; 16]> {
    drafted
        .keys()
        .find(|t| bytes.windows(16).any(|w| w == t.as_slice()))
        .copied()
}

fn row_of_token(t: &[u8; 16]) -> [u8; 32] {
    sha(t)
}

impl Store {
    fn draft(&self, f: Facts) -> MlsDraft {
        let mut l = self.ledger.lock().unwrap();
        l.next += 1;
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(b"mlsrow::");
        t[8..].copy_from_slice(&l.next.to_be_bytes());
        l.drafted.insert(t, f);
        MlsDraft {
            protected: b"p".to_vec(),
            payload: t.to_vec(),
            sig_structure: t.to_vec(),
        }
    }

    fn rows(&self) -> Vec<([u8; 32], Facts)> {
        let hidden = self.hidden.lock().unwrap().clone();
        let l = self.ledger.lock().unwrap();
        l.order
            .iter()
            .filter(|r| !hidden.contains(*r))
            .filter(|r| self.holds.as_ref().is_none_or(|h| h(&RowId(**r))))
            .map(|r| (*r, l.held[r].clone()))
            .collect()
    }

    fn spent(&self, kp: &RowId) -> bool {
        self.rows()
            .iter()
            .any(|(_, f)| matches!(f, Facts::Commit(c, _) if c.spends.contains(kp)))
    }

    fn commit(&self, row: &RowId) -> Option<CommitRow> {
        self.rows().into_iter().find_map(|(r, f)| match f {
            Facts::Commit(c, _) if r == row.0 => Some(c),
            _ => None,
        })
    }

    /// The Kernel's standing, over the rows this node holds: a Commit stands
    /// where it is held, names a roster head, every Commit it names (`prev`,
    /// `further_prev`) stands, and this node states its tree. A branch decided
    /// against still stands; the head decides ([`Self::head`]).
    fn stands(&self, row: &RowId, trees: MlsTrees<'_>, depth: usize) -> MlsRead<bool> {
        let Some(c) = self.commit(row) else {
            return MlsRead::Waits(*row);
        };
        if depth > 64 {
            return MlsRead::Answer(false);
        }
        for n in c.prev.iter().chain(&c.further_prev) {
            match self.stands(n, trees, depth + 1) {
                MlsRead::Answer(true) => {}
                other => return other,
            }
        }
        let stated = matches!(trees, MlsTrees::Stated(s) if s.trees.contains_key(row));
        MlsRead::Answer(stated && c.head.is_some())
    }

    /// The Kernel's head: the standing Commits of the group no standing Commit
    /// names.
    fn head(&self, room: &str, want: [u8; 32], trees: MlsTrees<'_>) -> CommitHeadAnswer {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        }
        .group_id()
        .expect("a group ref");
        let mut up = Vec::new();
        let mut waits = BTreeSet::new();
        for (r, f) in self.rows() {
            if let Facts::Commit(c, croom) = f {
                if croom == room && c.group.unwrap_or(chat) == want {
                    match self.stands(&RowId(r), trees, 0) {
                        MlsRead::Answer(true) => up.push(RowId(r)),
                        MlsRead::Answer(false) => {}
                        MlsRead::Waits(w) => {
                            waits.insert(w);
                        }
                    }
                }
            }
        }
        if up.is_empty() {
            return waits
                .into_iter()
                .next()
                .map_or(CommitHeadAnswer::Empty, CommitHeadAnswer::Waits);
        }
        let shadowed: HashSet<RowId> = up
            .iter()
            .filter_map(|r| self.commit(r))
            .flat_map(|c| c.prev.into_iter().chain(c.further_prev))
            .collect();
        let heads: BTreeSet<RowId> = up.into_iter().filter(|r| !shadowed.contains(r)).collect();
        match heads.len() {
            0 => CommitHeadAnswer::Empty,
            1 => CommitHeadAnswer::One(*heads.iter().next().unwrap()),
            _ => CommitHeadAnswer::Fork(heads),
        }
    }
}

#[async_trait]
impl StorePort for Store {
    async fn put(
        &self,
        statement: Arc<[u8]>,
        _offered: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        let mut l = self.ledger.lock().unwrap();
        let Some(t) = token_of(&statement, &l.drafted) else {
            return Ok(PutOutcome::Admitted);
        };
        let f = l.drafted.get(&t).cloned().expect("drafted");
        let row = row_of_token(&t);
        if let Facts::Commit(..) = f {
            if l.refuse_commits > 0 {
                l.refuse_commits -= 1;
                return Ok(PutOutcome::Refused {
                    name: RefusalName::new("test_refusal"),
                    retryable: true,
                });
            }
            if l.wait_commits > 0 {
                l.wait_commits -= 1;
                return Ok(PutOutcome::Waiting {
                    on: WaitKind::Other("test".into()),
                });
            }
        }
        if let Facts::Vouch {
            iss,
            key,
            room,
            from,
            until,
        } = &f
        {
            let mut s = spec(iss, room, *key);
            s.from = *from;
            s.until = *until;
            self.door
                .register(&LeafPresentation::new(statement.to_vec()), s);
        }
        if l.held.insert(row, f).is_some() {
            return Ok(PutOutcome::AlreadyHeld);
        }
        l.order.push(row);
        Ok(PutOutcome::Admitted)
    }

    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
        let l = self.ledger.lock().unwrap();
        Ok(token_of(bytes, &l.drafted).map(|t| (StatementId(sha(bytes)), RowId(row_of_token(&t)))))
    }

    async fn mls_node_kid(&self) -> Result<[u8; 32], PortError> {
        Ok(NODE)
    }

    async fn mls_draft_key_package(
        &self,
        pen: &MlsPen,
        req: &KeyPackageDraft,
    ) -> Result<MlsDraft, PortError> {
        req.check_welcome_key()
            .map_err(|t| PortError::Unavailable(t.to_owned()))?;
        // The row id is only known at put; the facts carry a placeholder.
        let k = KeyPackageRow {
            row: RowId([0; 32]),
            member: pen.iss.clone(),
            message: req.message.clone(),
            kem_xwing_pubkey: req.kem_xwing_pubkey.clone(),
        };
        Ok(self.draft(Facts::Kp(k, req.room.group.clone())))
    }

    async fn mls_draft_commit(
        &self,
        pen: &MlsPen,
        req: &CommitDraft,
    ) -> Result<MlsDraft, PortError> {
        let c = CommitRow {
            row: RowId([0; 32]),
            committer: pen.iss.clone(),
            message: req.message.clone(),
            group: Some(req.group),
            head: Some(req.head),
            prev: req.prev,
            further_prev: req.further_prev.clone(),
            spends: req.spends.clone(),
        };
        Ok(self.draft(Facts::Commit(c, req.room.group.clone())))
    }

    async fn mls_draft_welcome(
        &self,
        pen: &MlsPen,
        req: &WelcomeDraft,
    ) -> Result<MlsDraft, PortError> {
        Ok(self.draft(Facts::Welcome(WelcomeRow {
            row: RowId([0; 32]),
            committer: pen.iss.clone(),
            joiner: req.joiner.clone(),
            commit: req.commit,
            message: req.message.clone(),
        })))
    }

    async fn mls_draft_leaf_vouch(
        &self,
        pen: &MlsPen,
        req: &LeafVouchDraft,
    ) -> Result<MlsBlindDraft, PortError> {
        req.check_bounds()
            .map_err(|t| PortError::Unavailable(t.to_owned()))?;
        let (key, room) = req.rooms[0].clone();
        let draft = self.draft(Facts::Vouch {
            iss: pen.iss.clone(),
            key,
            room,
            from: req.valid_from_ms,
            until: req.valid_until_ms,
        });
        Ok(MlsBlindDraft {
            draft,
            disclosures: vec![b"one-disclosure".to_vec()],
        })
    }

    async fn mls_commit_head(
        &self,
        room: &str,
        group: MlsGroupSel,
        trees: MlsTrees<'_>,
    ) -> Result<CommitHeadAnswer, PortError> {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        }
        .group_id()
        .expect("a group ref");
        let want = match group {
            MlsGroupSel::Chat => chat,
            MlsGroupSel::Of(g) => g,
        };
        Ok(self.head(room, want, trees))
    }

    async fn mls_branch_standing(
        &self,
        _room: &str,
        commit: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        Ok(self.stands(commit, trees, 0))
    }

    async fn mls_unspent_key_packages(
        &self,
        room: &str,
        member: &str,
        _trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<KeyPackageRow>>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let mut out = Vec::new();
        for (r, f) in self.rows() {
            if let Facts::Kp(mut k, kroom) = f {
                if kroom == room && k.member == member && !self.spent(&RowId(r)) {
                    k.row = RowId(r);
                    out.push(k);
                }
            }
        }
        Ok(MlsRead::Answer(out))
    }

    async fn mls_welcomes_for(
        &self,
        joiner: &str,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<WelcomeRow>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let items = self
            .rows()
            .into_iter()
            .filter_map(|(r, f)| match f {
                Facts::Welcome(mut w) if w.joiner == joiner => {
                    w.row = RowId(r);
                    Some(w)
                }
                _ => None,
            })
            .collect();
        Ok(MlsPage { items, next: None })
    }

    async fn mls_commits_after(
        &self,
        room: &str,
        group: MlsGroupSel,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<CommitRow>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        }
        .group_id()
        .expect("a group ref");
        let want = match group {
            MlsGroupSel::Chat => chat,
            MlsGroupSel::Of(g) => g,
        };
        let items = self
            .rows()
            .into_iter()
            .filter_map(|(r, f)| match f {
                Facts::Commit(mut c, croom) if croom == room && c.group.unwrap_or(chat) == want => {
                    c.row = RowId(r);
                    Some(c)
                }
                _ => None,
            })
            .collect();
        Ok(MlsPage { items, next: None })
    }
}

/// A member's signer: its identity reference is its name.
pub(crate) struct Signer {
    pub(crate) name: String,
    pub(crate) kid: [u8; 32],
}

#[async_trait]
impl MlsRowSigner for Signer {
    fn pen(&self) -> MlsPen {
        MlsPen {
            kid: self.kid,
            iss: self.name.clone(),
        }
    }
    async fn sign_composite(&self, _: &[u8]) -> Result<Vec<u8>, String> {
        Ok(vec![0xAA; 4])
    }
}

/// One node of the world: its runtime, its store view and its sealed state.
pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) wire: MlsWire,
    pub(crate) store: Arc<Store>,
    pub(crate) kv: Arc<MemoryRoomStateStore>,
    pub(crate) secret: Arc<XWingSecretKey>,
}

const ROOM: &str = "wire";

pub(crate) fn room() -> String {
    room_ref(ROOM)
}

pub(crate) fn world() -> World {
    World {
        ledger: Arc::default(),
        door: TestDoor::new_in(&room()),
    }
}

static SEED: AtomicU64 = AtomicU64::new(1);

impl World {
    /// The store reads made so far, by every node.
    pub(crate) fn reads(&self) -> u64 {
        self.ledger.lock().unwrap().reads
    }

    pub(crate) fn store(&self) -> Arc<Store> {
        Arc::new(Store {
            ledger: Arc::clone(&self.ledger),
            door: Arc::clone(&self.door),
            hidden: Mutex::default(),
            holds: None,
        })
    }

    /// A node's view of the ledger that reads only the rows `holds` says its
    /// own store holds: the ledger decodes and judges rows as the Kernel
    /// does, and replication decides which rows a node has.
    pub(crate) fn store_holding(&self, holds: Holds) -> Arc<Store> {
        Arc::new(Store {
            ledger: Arc::clone(&self.ledger),
            door: Arc::clone(&self.door),
            hidden: Mutex::default(),
            holds: Some(holds),
        })
    }

    pub(crate) async fn node(&self, name: &str, voice: MlsVoice) -> Node {
        let store = self.store();
        let kv = Arc::new(MemoryRoomStateStore::new());
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&SEED.fetch_add(1, Ordering::SeqCst).to_be_bytes());
        let secret = Arc::new(XWingSecretKey::from_seed(seed));
        let n = Node {
            name: name.to_owned(),
            wire: self.open(&store, &kv).await,
            store,
            kv,
            secret,
        };
        n.seat(voice).await;
        n
    }

    async fn open(&self, store: &Arc<Store>, kv: &Arc<MemoryRoomStateStore>) -> MlsWire {
        MlsWire::open(
            Arc::clone(store) as Arc<dyn StorePort>,
            Arc::clone(kv) as Arc<dyn RoomStateStore>,
            MlsWireConfig::new(Arc::clone(&self.door) as Arc<dyn LeafDoorPort>),
            Arc::new(|_| {}),
        )
        .await
        .unwrap()
    }

    /// The node restarted: a fresh runtime over the same sealed state.
    async fn restart(&self, n: &mut Node, voice: MlsVoice) {
        n.wire = self.open(&n.store, &n.kv).await;
        n.seat(voice).await;
    }

    pub(crate) fn set_now(&self, world_ms: u64) {
        self.door.now.store(world_ms, Ordering::SeqCst);
    }

    pub(crate) fn commits(&self) -> Vec<CommitRow> {
        self.ledger
            .lock()
            .unwrap()
            .held
            .iter()
            .filter_map(|(r, f)| match f {
                Facts::Commit(c, _) => {
                    let mut c = c.clone();
                    c.row = RowId(*r);
                    Some(c)
                }
                _ => None,
            })
            .collect()
    }

    fn drafted_commits(&self) -> usize {
        self.ledger
            .lock()
            .unwrap()
            .drafted
            .values()
            .filter(|f| matches!(f, Facts::Commit(..)))
            .count()
    }

    fn welcomes(&self) -> Vec<WelcomeRow> {
        self.ledger
            .lock()
            .unwrap()
            .held
            .values()
            .filter_map(|f| match f {
                Facts::Welcome(w) => Some(w.clone()),
                _ => None,
            })
            .collect()
    }
}

impl Node {
    fn seat_of(&self, voice: MlsVoice) -> MlsSeat {
        MlsSeat {
            kind: MlsRoomKind::Community,
            voice,
            signer: Arc::new(Signer {
                name: self.name.clone(),
                kid: sha(self.name.as_bytes()),
            }),
            welcome_secret: Arc::clone(&self.secret),
        }
    }

    async fn seat(&self, voice: MlsVoice) {
        self.wire
            .install_seat(&room(), self.seat_of(voice), NOW)
            .await
            .unwrap();
    }

    pub(crate) async fn chat(&self) -> Option<RoomGroup> {
        self.wire
            .group(&GroupRef::Chat { room: room() })
            .await
            .unwrap()
    }

    pub(crate) async fn epoch(&self) -> Option<u64> {
        match self.chat().await {
            Some(g) => Some(g.epoch().await),
            None => None,
        }
    }

    pub(crate) async fn members(&self) -> Vec<String> {
        let mut m = self.chat().await.unwrap().member_key_ids().await;
        m.sort();
        m
    }

    pub(crate) async fn tick(&self, now: u64) -> Vec<MlsOut> {
        self.wire.on_tick(now, NOW).await
    }
}

pub(crate) fn head() -> RowId {
    RowId([0x11; 32])
}

pub(crate) fn roster(proposer: &str, joined: &[&str], removed: &[&str]) -> RosterNote {
    RosterNote {
        head: head(),
        proposer: proposer.to_owned(),
        joined: joined
            .iter()
            .map(|m| MlsJoiner {
                member: (*m).to_owned(),
                welcome_key: None,
            })
            .collect(),
        removed: removed.iter().map(|m| (*m).to_owned()).collect(),
    }
}

/// `a` founds the room's chat group; each of `others` accepts an invitation,
/// `a` (the proposer) adds them, and each joins from its Welcome.
pub(crate) async fn seated(w: &World, others: &[&str]) -> (Node, Vec<Node>) {
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let mut out = Vec::new();
    for name in others {
        let n = w.node(name, MlsVoice::Public).await;
        n.wire.accept_invitation(&room(), NOW).await.unwrap();
        a.wire
            .note_roster(&room(), roster("alice", &[name], &[]), 0)
            .await
            .unwrap();
        a.tick(0).await;
        n.tick(0).await;
        assert!(n.chat().await.is_some(), "{name} joined from its Welcome");
        out.push(n);
    }
    // Everyone applies every Commit made since it joined.
    for n in &out {
        n.tick(0).await;
    }
    (a, out)
}

// ---- joining ------------------------------------------------------------

/// Would catch: a runtime that makes no Commit for a seated joiner, or a
/// joiner that cannot open its Welcome (wrong group id, joiner, commit row
/// or key), or a Welcome sealed to anything but the KeyPackage's X-Wing key
/// in a public room.
#[tokio::test]
async fn wire_a_founder_adds_a_joiner_who_opens_its_welcome_and_both_hold_one_epoch() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    assert_eq!(a.wire.start_chat_group(&room(), NOW).await.unwrap(), 0);
    let b = w.node("bob", MlsVoice::Public).await;
    let kp = b.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let commits = w.commits();
    assert_eq!(commits.len(), 1, "one Add");
    assert_eq!(
        commits[0].spends,
        vec![kp.row],
        "the Add cites the joiner's package"
    );
    assert_eq!(
        commits[0].prev, None,
        "the group's first Commit names no prev"
    );
    assert_eq!(commits[0].head, Some(head()));
    assert_eq!(a.wire.counted(MLS_WELCOME_SENT), 1);
    let out = b.tick(0).await;
    assert_eq!(b.wire.counted(MLS_WELCOME_OPENED), 1);
    assert!(out
        .iter()
        .any(|o| matches!(o, MlsOut::Joined { epoch: 1, .. })));
    assert_eq!(a.epoch().await, Some(1));
    assert_eq!(b.epoch().await, Some(1));
    assert_eq!(a.members().await, vec!["alice", "bob"]);
    assert_eq!(b.members().await, vec!["alice", "bob"]);
    // The joiner extends the Commit its Welcome cites.
    assert_eq!(
        b.chat().await.unwrap().head_row().await,
        Some(commits[0].row.0)
    );
}

/// Would catch: a public-room Welcome sealed to any key but the X-Wing key
/// its KeyPackage states (the joiner's device static key).
#[tokio::test]
async fn wire_a_public_room_welcome_is_sealed_to_the_key_packages_xwing_key() {
    let w = world();
    let (_a, others) = seated(&w, &["bob"]).await;
    let b = &others[0];
    let wel = w.welcomes().pop().unwrap();
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    assert!(
        unwrap_welcome(&b.secret, &gid, "bob", &wel.commit.0, &wel.message).is_ok(),
        "opens under the joiner's device key"
    );
    let other = XWingSecretKey::from_seed([0xEE; 32]);
    assert!(unwrap_welcome(&other, &gid, "bob", &wel.commit.0, &wel.message).is_err());
}

/// Would catch: a Welcome that does not open being treated as a refusal or
/// retried for ever; it is counted once and waited past.
#[tokio::test]
async fn wire_a_welcome_that_does_not_open_is_counted_once_and_waited_past() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    // A Welcome row for bob that is not sealed to bob.
    let s = w.store();
    let d = s.draft(Facts::Welcome(WelcomeRow {
        row: RowId([0; 32]),
        committer: "mallory".into(),
        joiner: "bob".into(),
        commit: RowId([5; 32]),
        message: vec![1, 2, 3],
    }));
    s.put(Arc::from(d.payload.clone()), None).await.unwrap();
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.wire.counted(MLS_WELCOME_UNOPENED), 1);
    assert!(b.chat().await.is_none());
    // The real Welcome still joins.
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(1));
}

// ---- removals -----------------------------------------------------------

/// Would catch: one Commit per removal instead of one per window, or a
/// Commit made before the window ends.
#[tokio::test]
async fn wire_three_removals_in_one_window_make_one_commit() {
    let w = world();
    let (a, _o) = seated(&w, &["bob", "carol", "dave"]).await;
    let before = w.commits().len();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 100)
        .await
        .unwrap();
    a.tick(100).await;
    a.wire
        .note_roster(&room(), roster("alice", &[], &["carol"]), 900)
        .await
        .unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["dave"]), 1_900)
        .await
        .unwrap();
    a.tick(2_099).await;
    assert_eq!(w.commits().len(), before, "nothing before the window ends");
    a.tick(2_100).await;
    assert_eq!(w.commits().len(), before + 1, "one Commit for the window");
    assert_eq!(a.wire.counted(MLS_REMOVAL_COALESCED), 3);
    assert_eq!(a.members().await, vec!["alice"]);
}

/// Would catch: a member that did not propose the roster head committing at
/// once (two Commits on one predecessor: a fork), or never committing when
/// the proposer does not.
#[tokio::test]
async fn wire_the_proposer_of_the_roster_head_commits_first() {
    let w = world();
    let (a, o) = seated(&w, &["bob", "carol"]).await;
    let b = &o[0];
    let before = w.commits().len();
    // carol proposed removing... carol is removed by bob's reading too.
    for n in [&a, b] {
        n.wire
            .note_roster(&room(), roster("alice", &[], &["carol"]), 0)
            .await
            .unwrap();
    }
    // bob did not propose: at the window's end it defers one window.
    b.tick(2_000).await;
    assert_eq!(w.commits().len(), before);
    assert_eq!(b.wire.counted(MLS_COMMIT_DEFERRED_TO_PROPOSER), 1);
    // alice proposed: she commits at the window's end.
    a.tick(2_000).await;
    assert_eq!(w.commits().len(), before + 1);
    // bob applies alice's Commit and makes none of his own.
    b.tick(4_000).await;
    assert_eq!(w.commits().len(), before + 1, "no second Commit: no fork");
    assert_eq!(b.members().await, vec!["alice", "bob"]);

    // When the proposer is silent, the other commits after its one window.
    let w = world();
    let (a, o) = seated(&w, &["bob", "carol"]).await;
    let b = &o[0];
    let before = w.commits().len();
    b.wire
        .note_roster(&room(), roster("alice", &[], &["carol"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    b.tick(3_999).await;
    assert_eq!(w.commits().len(), before);
    b.tick(4_000).await;
    assert_eq!(w.commits().len(), before + 1, "the deferral is one window");
    a.tick(4_000).await;
    assert_eq!(a.members().await, vec!["alice", "bob"]);
}

// ---- KeyPackages at use ---------------------------------------------------

/// Publish a KeyPackage row for `member` whose message is `message`.
async fn publish(w: &World, member: &str, message: Vec<u8>, kem: Option<Vec<u8>>) -> RowId {
    let s = w.store();
    let d = s.draft(Facts::Kp(
        KeyPackageRow {
            row: RowId([0; 32]),
            member: member.into(),
            message,
            kem_xwing_pubkey: kem,
        },
        room(),
    ));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    s.put(Arc::clone(&st), None).await.unwrap();
    s.id_of(&st).await.unwrap().unwrap().1
}

/// A KeyPackage of `member` whose leaf names `vouch_member` as its vouch's
/// signer (so the door refuses it as not by the member when they differ).
fn foreign_package(w: &World, member_of_vouch: &str) -> Vec<u8> {
    let signer = mint_leaf_signer().unwrap();
    let key: [u8; 32] = signer.to_public_vec().try_into().unwrap();
    let p = LeafPresentation::new(
        format!("foreign-{member_of_vouch}-{}", hex::encode(key)).into_bytes(),
    );
    w.door.register(&p, spec(member_of_vouch, &room(), key));
    let (_m, kp) = mint_key_package(&p, signer, false).unwrap();
    key_package_to_bytes(kp).unwrap()
}

/// Would catch: a package that fails either check at use being committed or
/// cited, or tried a second time.
#[tokio::test]
async fn wire_a_key_package_failing_either_check_is_never_committed_or_cited() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    let kem = Some(b.secret.public_key().as_bytes().to_vec());
    // (i) not a KeyPackage whose signature verifies; (ii) a leaf vouched by
    // another member.
    let bad_sig = publish(&w, "bob", vec![0, 1, 2, 3], kem.clone()).await;
    let bad_vouch = publish(&w, "bob", foreign_package(&w, "mallory"), kem.clone()).await;
    let good = b.wire.accept_invitation(&room(), NOW).await.unwrap().row;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let add = w.commits().pop().unwrap();
    assert_eq!(
        add.spends,
        vec![good],
        "only the package that passed is cited"
    );
    assert!(!add.spends.contains(&bad_sig) && !add.spends.contains(&bad_vouch));
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_SIGNATURE_INVALID), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_VOUCH_ABSENT), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 2);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_NEXT_TRIED), 2);
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(a.epoch().await.unwrap()));
}

/// Would catch: a package that failed at use tried again on a later Add, or
/// a member left without its Add once a package that passes arrives.
#[tokio::test]
async fn wire_a_failed_key_package_is_never_tried_again() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    let kem = Some(b.secret.public_key().as_bytes().to_vec());
    publish(&w, "bob", vec![9, 9], kem).await;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    let before = w.commits().len();
    a.tick(0).await;
    assert_eq!(w.commits().len(), before, "no package passed: no Add");
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_SIGNATURE_INVALID), 1);
    assert_eq!(a.wire.counted(MLS_ADD_NO_USABLE_KEY_PACKAGE), 1);
    // bob's device publishes one that passes; the failed one is passed over
    // without a second check.
    let good = b.wire.accept_invitation(&room(), NOW).await.unwrap().row;
    a.tick(0).await;
    assert_eq!(w.commits().pop().unwrap().spends, vec![good]);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_SIGNATURE_INVALID), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 1);
    b.tick(0).await;
    assert_eq!(b.epoch().await, a.epoch().await);
}

/// Would catch: a failed package counted as an unspent one, so the device's
/// last resort is never used.
#[tokio::test]
async fn wire_a_device_whose_only_unspent_packages_failed_is_served_its_last_resort() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    let kem = Some(b.secret.public_key().as_bytes().to_vec());
    publish(&w, "bob", vec![1], kem.clone()).await;
    publish(&w, "bob", vec![2], kem.clone()).await;
    let lr = {
        let mut rt = b.wire.rt.lock().await;
        b.wire
            .mint_package(&mut rt, &room(), true, NOW)
            .await
            .unwrap()
            .row
    };
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let add = w.commits().pop().unwrap();
    assert_eq!(add.spends, vec![lr]);
    assert_eq!(
        a.wire
            .counted(MLS_KEY_PACKAGE_LAST_RESORT_SERVED_OVER_FAILED),
        1
    );
    b.tick(0).await;
    assert_eq!(b.epoch().await, a.epoch().await);
}

/// Would catch: an Add made with no usable package, or one not counted, or
/// the host not asked for fresh packages.
#[tokio::test]
async fn wire_an_add_with_no_usable_key_package_is_not_made_and_is_counted() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let before = w.commits().len();
    publish(&w, "bob", vec![1], None).await;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    let out = a.tick(0).await;
    let out2 = a.tick(0).await;
    assert_eq!(w.commits().len(), before, "no Add");
    assert_eq!(
        a.wire.counted(MLS_ADD_NO_USABLE_KEY_PACKAGE),
        1,
        "counted once"
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, MlsOut::KeyPackagesWanted { member, .. } if member == "bob")));
    assert!(out2.is_empty());
}

/// Would catch: a vouch that waits on a key read as a pass (an Add made on
/// it) or as a failure (the package never tried again).
#[tokio::test]
async fn wire_a_key_package_whose_vouch_waits_is_skipped_not_failed() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    let kp = b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let pres = b.wire.rt.lock().await.rooms[&room()]
        .leaf
        .as_ref()
        .unwrap()
        .presentation
        .clone();
    w.door.wait_on(&pres);
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    let before = w.commits().len();
    a.tick(0).await;
    assert_eq!(w.commits().len(), before, "a wait is no pass");
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_VOUCH_WAITING), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 0);
    w.door.unwait(&pres);
    a.tick(0).await;
    assert_eq!(w.commits().pop().unwrap().spends, vec![kp.row]);
}

/// Would catch: a Commit the store refused swallowed (not counted by name,
/// the host not told) or given up although the refusal may pass later.
#[tokio::test]
async fn wire_a_refused_commit_is_counted_by_name_told_and_offered_again() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    let before = w.commits().len();
    w.ledger.lock().unwrap().refuse_commits = 1;
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    let out = a.tick(0).await;
    assert_eq!(a.wire.counted(MLS_COMMIT_PUT_REFUSED), 1);
    assert!(out.iter().any(|o| matches!(
        o,
        MlsOut::CommitRefused { name, .. } if name == "test_refusal"
    )));
    assert_eq!(w.commits().len(), before);
    // Retryable: the next round offers the same statement again.
    a.tick(0).await;
    assert_eq!(w.commits().len(), before + 1);
    c.tick(0).await;
    assert_eq!(c.epoch().await, a.epoch().await);
}

// ---- restart, renewal, pool ----------------------------------------------

/// Would catch: a Commit made and persisted but never placed after a put
/// that was not kept and a restart; or a replay that re-signs (a second row
/// for one Commit).
#[tokio::test]
async fn wire_a_restart_replays_an_unplaced_commit() {
    let w = world();
    let (mut a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    let before = w.commits().len();
    let drafted = w.drafted_commits();
    w.ledger.lock().unwrap().wait_commits = 1;
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    assert_eq!(w.commits().len(), before, "the store did not keep it");
    let epoch = a.epoch().await.unwrap();
    w.restart(&mut a, MlsVoice::Public).await;
    assert_eq!(a.wire.counted(MLS_OUTBOX_REPLAYED), 1);
    assert_eq!(w.commits().len(), before + 1, "placed once");
    assert_eq!(a.epoch().await, Some(epoch), "the group did not move again");
    // The replayed Commit carries its Welcome and its spend.
    c.tick(0).await;
    b.tick(0).await;
    assert_eq!(c.epoch().await, Some(epoch));
    assert_eq!(b.epoch().await, Some(epoch));
    // One Commit signed for the epoch: the replay offered the bytes it kept.
    assert_eq!(w.drafted_commits(), drafted + 1);
}

/// Would catch: a leaf never renewed, renewed before half term, or renewed
/// without an Update that the other members apply.
#[tokio::test]
async fn wire_a_vouch_is_renewed_at_half_term_by_an_update() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    a.wire
        .note_roster(&room(), roster("alice", &[], &[]), 0)
        .await
        .unwrap();
    let term = VOUCH_MAX_TERM_MS;
    let before = w.commits().len();
    let e0 = a.epoch().await.unwrap();
    a.wire.on_tick(0, NOW + term / 2 - 1).await;
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 0);
    w.set_now(NOW + term / 2);
    a.wire.on_tick(0, NOW + term / 2).await;
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 1);
    assert_eq!(w.commits().len(), before + 1, "one Update");
    assert_eq!(a.epoch().await, Some(e0 + 1));
    b.wire.on_tick(0, NOW + term / 2).await;
    assert_eq!(b.epoch().await, Some(e0 + 1), "bob applies the Update");
}

/// Would catch: a pool that is not kept at its target, or a spent package not
/// replaced, or no last-resort package.
#[tokio::test]
async fn wire_a_spent_room_key_package_is_replenished() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    a.tick(0).await;
    let held = |w: &World| {
        w.ledger
            .lock()
            .unwrap()
            .held
            .values()
            .filter(|f| matches!(f, Facts::Kp(k, _) if k.member == "alice"))
            .count()
    };
    assert_eq!(held(&w), MLS_KP_POOL_TARGET + 1, "four and a last resort");
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_REPLENISHED), 0);
    // Another member spends one of alice's packages.
    let s = w.store();
    let spent = s
        .mls_unspent_key_packages(&room(), "alice", MlsTrees::Unstated)
        .await
        .unwrap();
    let MlsRead::Answer(list) = spent else {
        panic!()
    };
    let one = list
        .iter()
        .find(|k| !key_package_from_bytes(&k.message).unwrap().last_resort())
        .unwrap()
        .row;
    let d = s.draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: "x".into(),
            message: vec![],
            group: Some([7; 32]),
            head: None,
            prev: None,
            further_prev: vec![],
            spends: vec![one],
        },
        room(),
    ));
    s.put(Arc::from(d.payload.clone()), None).await.unwrap();
    a.tick(0).await;
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_REPLENISHED), 1);
    assert_eq!(held(&w), MLS_KP_POOL_TARGET + 2);
}

// ---- Commits read from the store ------------------------------------------

/// Would catch: a Commit row whose stated group is not its message's group
/// being applied (or counted more than once).
#[tokio::test]
async fn wire_a_commit_whose_group_differs_from_its_message_is_not_applied() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let e = b.epoch().await.unwrap();
    // A real Commit of the group whose message names another group id.
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let mut msg = rc.commit().to_vec();
    let at = msg
        .windows(32)
        .position(|x| x == gid)
        .expect("framed in the group");
    msg[at] ^= 1;
    let d = w.store().draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: "alice".into(),
            message: msg,
            group: Some(gid),
            head: Some(head()),
            prev: rc.prev().map(RowId),
            further_prev: vec![],
            spends: vec![],
        },
        room(),
    ));
    w.store()
        .put(Arc::from(d.payload.clone()), None)
        .await
        .unwrap();
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(
        b.wire
            .counted(crate::store_port::mls::MLS_COMMIT_GROUP_MISMATCH),
        1
    );
    assert_eq!(b.epoch().await, Some(e));
}

// ---- forks ------------------------------------------------------------------

/// Place `rc`, authored on `n`'s group by hand, as a Commit row, and tell the
/// group its row.
async fn place_by_hand(n: &Node, rc: &RoomCommit) -> RowId {
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let d = n.store.draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: n.name.clone(),
            message: rc.commit().to_vec(),
            group: Some(gid),
            head: Some(head()),
            prev: rc.prev().map(RowId),
            further_prev: rc.further_prev().iter().copied().map(RowId).collect(),
            spends: vec![],
        },
        room(),
    ));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    n.store.put(Arc::clone(&st), None).await.unwrap();
    let row = n.store.id_of(&st).await.unwrap().unwrap().1;
    n.chat()
        .await
        .unwrap()
        .mark_placed(rc, row.0)
        .await
        .unwrap();
    row
}

/// alice (the founder) and bob each commit an Update on one head: two
/// branches, each node holding the other's as a sibling.
async fn forked(w: &World) -> (Node, Node, Node, RowId, RowId) {
    let (a, mut o) = seated(w, &["bob", "dave"]).await;
    let d = o.pop().unwrap();
    let b = o.pop().unwrap();
    let ra = a.chat().await.unwrap().rotate().await.unwrap();
    let rb = b.chat().await.unwrap().rotate().await.unwrap();
    let row_a = place_by_hand(&a, &ra).await;
    let row_b = place_by_hand(&b, &rb).await;
    a.tick(0).await;
    b.tick(0).await;
    assert_eq!(a.chat().await.unwrap().fork_heads().await, vec![row_b.0]);
    assert_eq!(b.chat().await.unwrap().fork_heads().await, vec![row_a.0]);
    (a, b, d, row_a, row_b)
}

/// Would catch: a fork settled by anything but the next Commit that names
/// both branches (an arrival order, a digest, the Kernel's per-Commit
/// validity read as a decision); or a node on the branch decided against that
/// does not follow the deciding line.
#[tokio::test]
async fn wire_a_fork_is_decided_by_the_next_commit_naming_both_and_the_other_branch_follows_it() {
    let w = world();
    let (a, b, _d, row_a, row_b) = forked(&w).await;
    // Undecided: both branches stand, the head is a Fork; nothing moves.
    let ea = a.epoch().await;
    a.tick(0).await;
    assert_eq!(a.epoch().await, ea);
    assert_eq!(a.chat().await.unwrap().head_row().await, Some(row_a.0));
    // bob (proposing) removes dave: his Commit names alice's branch.
    b.wire
        .note_roster(&room(), roster("bob", &[], &["dave"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    let c3 = w
        .commits()
        .into_iter()
        .find(|c| c.further_prev == vec![row_a])
        .expect("the next Commit names the other branch");
    assert_eq!(c3.prev, Some(row_b));
    // alice states bob's line from her fork point and follows it.
    let out = a.tick(2_000).await;
    assert_eq!(a.chat().await.unwrap().head_row().await, Some(c3.row.0));
    assert_eq!(a.epoch().await, b.epoch().await);
    assert_eq!(a.members().await, vec!["alice", "bob"]);
    assert!(a.chat().await.unwrap().fork_heads().await.is_empty());
    assert!(out.iter().any(|o| matches!(o, MlsOut::Epoch { .. })));
    assert_eq!(a.wire.counted(MLS_REJOIN_REQUESTED), 0);
    // bob's own reading drops alice's branch.
    b.tick(2_000).await;
    assert!(b.chat().await.unwrap().fork_heads().await.is_empty());
}

/// Would catch: a member that the deciding line removes being told to rejoin
/// (or left driving a group it is not in).
#[tokio::test]
async fn wire_a_member_the_deciding_line_removes_has_left() {
    let w = world();
    let (a, b, _d, row_a, _row_b) = forked(&w).await;
    b.wire
        .note_roster(&room(), roster("bob", &[], &["alice"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    assert!(w.commits().iter().any(|c| c.further_prev == vec![row_a]));
    let out = a.tick(2_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    assert_eq!(a.wire.counted(MLS_GROUP_LEFT), 1);
    assert_eq!(a.wire.counted(MLS_REJOIN_REQUESTED), 0);
    a.tick(4_000).await;
    assert_eq!(a.wire.counted(MLS_GROUP_LEFT), 1, "told once");
}

/// Would catch: a member whose fork point is gone reading its own branch as
/// the one that stands (it cannot state the other line) instead of asking a
/// standing member to re-add it.
#[tokio::test]
async fn wire_a_member_that_cannot_follow_the_deciding_line_asks_to_rejoin() {
    let w = world();
    let (a, b, _d, row_a, row_b) = forked(&w).await;
    // alice loses the state she kept at the fork point.
    let fork_epoch = a.epoch().await.unwrap() - 1;
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    RoomState::new(Arc::clone(&a.kv) as Arc<dyn RoomStateStore>)
        .group_state_delete(&slot, fork_epoch)
        .await
        .unwrap();
    // Before any Commit names her branch, nothing is asked of the host, and
    // a reading without bob's line decides nothing: his branch stays.
    a.tick(0).await;
    assert_eq!(a.wire.counted(MLS_REJOIN_REQUESTED), 0);
    assert_eq!(
        a.chat().await.unwrap().fork_heads().await,
        vec![row_b.0],
        "a one-sided reading drops no branch"
    );
    b.wire
        .note_roster(&room(), roster("bob", &[], &["dave"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    assert!(w.commits().iter().any(|c| c.further_prev == vec![row_a]));
    let ea = a.epoch().await;
    let out = a.tick(2_000).await;
    assert!(
        out.iter()
            .any(|o| matches!(o, MlsOut::RejoinRequested { .. })),
        "{out:?}"
    );
    assert_eq!(
        a.epoch().await,
        ea,
        "nothing moved on a line it cannot state"
    );
    a.tick(4_000).await;
    assert_eq!(a.wire.counted(MLS_REJOIN_REQUESTED), 1, "told once");
}

/// Would catch: a stranded device never brought back. Bob (standing) re-adds
/// alice's stale leaf when his host asks: one of her packages, both checks at
/// use, one Commit with the removal and the add, and a Welcome. Alice's
/// stranded group gives way to the one the Welcome joins, at bob's epoch and
/// with his keys. A member does not re-add itself.
#[tokio::test]
async fn wire_a_standing_member_readds_a_stranded_members_leaf_on_request() {
    let w = world();
    let (a, b, _d, _row_a, _row_b) = forked(&w).await;
    let fork_epoch = a.epoch().await.unwrap() - 1;
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    RoomState::new(Arc::clone(&a.kv) as Arc<dyn RoomStateStore>)
        .group_state_delete(&slot, fork_epoch)
        .await
        .unwrap();
    b.wire
        .note_roster(&room(), roster("bob", &[], &["dave"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    let out = a.tick(2_000).await;
    assert!(
        out.iter()
            .any(|o| matches!(o, MlsOut::RejoinRequested { .. })),
        "{out:?}"
    );
    // Bob's host relays the request.
    b.wire.readd(&room(), "alice").await.unwrap();
    let eb = b.epoch().await.unwrap();
    b.tick(4_000).await;
    assert_eq!(b.epoch().await, Some(eb + 1), "one Commit");
    assert_eq!(b.wire.counted(MLS_READD_REQUESTED), 1);
    let out = a.tick(4_000).await;
    assert!(
        out.iter()
            .any(|o| matches!(o, MlsOut::Joined { epoch, .. } if *epoch == eb + 1)),
        "{out:?}"
    );
    assert_eq!(a.wire.counted(MLS_STRANDED_GROUP_REPLACED), 1);
    let ga = a.chat().await.unwrap();
    assert!(!ga.stranded().await, "she follows the group again");
    let (ea, sa) = ga.stream_key_seed().await.unwrap();
    let (eb2, sb) = b.chat().await.unwrap().stream_key_seed().await.unwrap();
    assert_eq!(
        (ea, sa.as_bytes()),
        (eb2, sb.as_bytes()),
        "one group, one key"
    );
    // A member does not re-add itself.
    assert!(b.wire.readd(&room(), "bob").await.is_err());
}

/// Would catch: a held group this node still follows (not stranded, never
/// asked to rejoin) given up for a second Welcome: a re-add it did not ask
/// for, whose Commit has not reached it, must not replace the group it holds.
#[tokio::test]
async fn wire_a_held_group_not_stranded_refuses_a_second_welcome() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let before: HashSet<[u8; 32]> = w.commits().iter().map(|c| c.row.0).collect();
    let welcomes_before = w.welcomes().len();
    let eb = b.epoch().await.unwrap();
    let (_, seed_before) = b.chat().await.unwrap().stream_key_seed().await.unwrap();
    // alice re-adds bob, who never asked; bob does not hold that Commit.
    a.wire.readd(&room(), "bob").await.unwrap();
    a.tick(4_000).await;
    let fresh: Vec<[u8; 32]> = w
        .commits()
        .iter()
        .map(|c| c.row.0)
        .filter(|r| !before.contains(r))
        .collect();
    assert_eq!(fresh.len(), 1, "alice made the re-add Commit");
    assert_eq!(w.welcomes().len(), welcomes_before + 1, "and its Welcome");
    b.store.hidden.lock().unwrap().extend(fresh);
    let out = b.tick(4_000).await;
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    let gb = b.chat().await.unwrap();
    assert!(!gb.stranded().await);
    assert_eq!(b.epoch().await, Some(eb), "bob keeps the group he holds");
    let (_, seed_after) = gb.stream_key_seed().await.unwrap();
    assert_eq!(seed_after.as_bytes(), seed_before.as_bytes());
}

/// Would catch: a last-resort KeyPackage that does not read back (its
/// extension not in its leaf's capabilities, which openmls refuses at read),
/// or reads back as an ordinary one.
#[test]
fn wire_a_last_resort_key_package_reads_back_as_one() {
    let signer = mint_leaf_signer().unwrap();
    let key: [u8; 32] = signer.to_public_vec().try_into().unwrap();
    let p = LeafPresentation::new(format!("lr-{}", hex::encode(key)).into_bytes());
    let (_m, kp) = mint_key_package(&p, signer, true).unwrap();
    let back = key_package_from_bytes(&key_package_to_bytes(kp).unwrap()).unwrap();
    assert!(back.last_resort());
    let signer = mint_leaf_signer().unwrap();
    let (_m, kp) = mint_key_package(&p, signer, false).unwrap();
    let back = key_package_from_bytes(&key_package_to_bytes(kp).unwrap()).unwrap();
    assert!(!back.last_resort());
}

#[test]
fn the_wire_tokens_are_distinct() {
    let all = [
        MLS_REMOVAL_COALESCED,
        MLS_COMMIT_DEFERRED_TO_PROPOSER,
        MLS_VOUCH_RENEWED,
        MLS_KEY_PACKAGE_MINTED,
        MLS_KEY_PACKAGE_REPLENISHED,
        MLS_KEY_PACKAGE_LAST_RESORT_SERVED,
        MLS_KEY_PACKAGE_LAST_RESORT_SERVED_OVER_FAILED,
        MLS_WELCOME_SENT,
        MLS_WELCOME_OPENED,
        MLS_REJOIN_REQUESTED,
        MLS_OUTBOX_REPLAYED,
        MLS_KEY_PACKAGE_NO_WELCOME_KEY,
        MLS_KEY_PACKAGE_SIGNATURE_INVALID,
        MLS_KEY_PACKAGE_VOUCH_ABSENT,
        MLS_KEY_PACKAGE_FAILED_AT_USE,
        MLS_KEY_PACKAGE_NEXT_TRIED,
        MLS_ADD_NO_USABLE_KEY_PACKAGE,
        MLS_KEY_PACKAGE_VOUCH_WAITING,
        MLS_FAILED_KEY_PACKAGE_EVICTED,
        MLS_COMMIT_WAITS_ROSTER_HEAD,
        MLS_COMMIT_PUT_REFUSED,
        MLS_COMMIT_APPLY_FAILED,
        MLS_COMMIT_WAITS_PREV,
        MLS_WIRE_STORE_UNAVAILABLE,
        MLS_KEY_PACKAGE_MATERIAL_DROPPED,
        MLS_GROUP_LEFT,
    ];
    let set: HashSet<_> = all.iter().collect();
    assert_eq!(set.len(), all.len());
}
