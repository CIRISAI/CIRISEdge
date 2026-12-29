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

use super::model;
use super::*;
use crate::rooms::mls::leaf::{VouchEnd, MLS_LEAF_REFUSED, MLS_LEAF_VOUCH_ENDED};
use crate::rooms::mls::test_support::{member_of, room_ref, spec, TestDoor, NOW};
use crate::rooms::store::MemoryRoomStateStore;
use crate::store_port::mls::{
    CommitHeadAnswer, MlsBlindDraft, MlsDraft, MlsHeadsDraft, MlsPage, MlsPen, MlsRosterHead,
    MlsRosterHeads, MlsSignerSeat, MlsVersion, MlsVouchEnd, WelcomeRow,
};
use crate::store_port::{RefusalName, StatementId, VoiceKey, VoiceKeys, WaitKind};

#[path = "mls_calls_tests.rs"]
mod calls_tests;
#[path = "mls_ends_tests.rs"]
mod ends_tests;
#[path = "mls_leave_tests.rs"]
mod leave_tests;

const NODE: [u8; 32] = [9; 32];

/// The sealed key of a group's ledger slot (`LEDGER_SLOT`, `u64::MAX - 1`).
const LEDGER_KEY: [u8; 8] = (u64::MAX - 1).to_be_bytes();

#[derive(Clone, Debug)]
enum Facts {
    Vouch {
        /// The device that signed it.
        iss: String,
        key: [u8; 32],
        room: String,
        from: u64,
        until: u64,
    },
    /// A KeyPackage row, its room, and the Commit it cites (a join row).
    Kp(KeyPackageRow, String, Option<RowId>),
    Commit(CommitRow, String),
    Welcome(WelcomeRow),
    /// A `withdraws` row: `iss` withdraws its row `target` (a vouch).
    Withdraw {
        iss: String,
        target: [u8; 32],
    },
    /// The end of the key `iss`, by `by` (itself, or the person whose device it
    /// is), ending its rows `ends`. The
    /// Kernel's reading ends a vouch by it (CC M13 item 6); edge's leaf door
    /// reads withdrawals only, so in this double only the model reads it.
    Revoke {
        by: String,
        iss: String,
        ends: Vec<[u8; 32]>,
    },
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
    /// KeyPackage rows the double answers `Waiting` to, by count.
    wait_packages: usize,
    /// Standing reads the double answers `Waits` to, by count (a store read
    /// that waits once, as a busy store can).
    wait_standing: usize,
    /// Store reads the runtime made (Welcomes, Commits, KeyPackages).
    pub(crate) reads: u64,
    /// The statement bytes of every vouch row put, and its row: a node's door
    /// reads a vouch only where its own store holds that row.
    vouch_statements: HashMap<Vec<u8>, [u8; 32]>,
    /// Each drafted row's asserted instant, by row (the row id is known at
    /// draft: it is the digest of the draft's token).
    instants: HashMap<[u8; 32], u64>,
    /// Members no roster head seats (a test's plant): the double reads every
    /// other member as seated at every Commit's head.
    unseated: HashSet<String>,
    /// Rows whose signer speaks for no party (a test's plant: a roster key's
    /// row that names no voice head).
    no_party: HashSet<[u8; 32]>,
    /// The devices that hold a seat now, where a test states them; unstated,
    /// the double cannot say, and no device asks or is added for an ask.
    seats: Option<HashSet<String>>,
    /// The X-Wing key each device states in its room key record, by device.
    key_records: BTreeMap<String, Box<[u8; WELCOME_KEY_LEN]>>,
    /// The roster heads asked for or planted, by row: one no test planted seats
    /// everybody and states no group.
    heads: BTreeMap<[u8; 32], PlantedHead>,
    /// The roster heads each drafted Commit names, in the order drafted.
    named_heads: Vec<Vec<RowId>>,
    /// Every other row the last drafted Commit names.
    named_rows: BTreeSet<[u8; 32]>,
    /// The rows beside the heads that the roster's heads were last read over.
    read_over: BTreeSet<[u8; 32]>,
    /// `read_over` as it stood when the last Commit was drafted: a later
    /// round's reading for another add does not stand in for it.
    read_for_commit: BTreeSet<[u8; 32]>,
    /// Members the heads seat only where the Commit names a package of this device
    /// (its past holds what seats them), by member.
    seated_by: BTreeMap<String, String>,
}

/// A roster head as a test plants it.
#[derive(Clone, Default)]
struct PlantedHead {
    without: BTreeSet<String>,
    states: Option<(u64, u64)>,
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
    /// Vouch rows this node puts from now on are hidden from its own view
    /// (its door reads them as absent).
    hide_own_vouches: std::sync::atomic::AtomicBool,
    /// When set, the next read of a member's KeyPackages says that it began and
    /// waits: a round that takes its time.
    slow: Mutex<Option<Arc<Slow>>>,
    /// When set, the rows this node's own store holds: its readings see only
    /// those (rows reach it by replication), not the whole ledger.
    holds: Option<Holds>,
}

/// One read that waits to be let go.
#[derive(Default)]
struct Slow {
    began: tokio::sync::Notify,
    go: tokio::sync::Notify,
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
        let at = self.door.now.load(Ordering::SeqCst);
        self.draft_at(f, at)
    }

    /// [`Self::draft`], asserted at `at_ms`.
    fn draft_at(&self, f: Facts, at_ms: u64) -> MlsDraft {
        let mut l = self.ledger.lock().unwrap();
        l.next += 1;
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(b"mlsrow::");
        t[8..].copy_from_slice(&l.next.to_be_bytes());
        l.drafted.insert(t, f);
        l.instants.insert(row_of_token(&t), at_ms);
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

    /// As persist reads it (`mls_key_package_spent`): spent where a Commit
    /// that stands over `trees` spends it; a spend whose standing waits makes
    /// the read wait. With no trees stated nothing stands, so nothing is
    /// spent.
    fn spent(&self, kp: &RowId, trees: MlsTrees<'_>) -> MlsRead<bool> {
        let (m, me) = self.model(trees);
        let starts = m.starts(&me);
        for (r, f) in self.rows() {
            if let Facts::Commit(c, _) = f {
                if c.spends.contains(kp) {
                    match from_model(m.stands_with(&hex::encode(r), &starts, 0)) {
                        MlsRead::Answer(true) => return MlsRead::Answer(true),
                        MlsRead::Answer(false) => {}
                        MlsRead::Waits(w) => return MlsRead::Waits(w),
                    }
                }
            }
        }
        MlsRead::Answer(false)
    }

    /// The rows this node holds as the Kernel's model reads them
    /// ([`super::model`], checked against the Kernel's fixture), and the
    /// reader (`me`, none where `trees` states none). A Commit's tree is the
    /// one `trees` states for it, and only where it names a roster head; a
    /// vouch is for its signer's leaf; everyone is seated (the double states
    /// no seats) and every Commit is of generation 0.
    fn model(&self, trees: MlsTrees<'_>) -> (model::Model, BTreeSet<String>) {
        use model::{Kind, Row};
        let state = match trees {
            MlsTrees::Stated(s) => Some(s),
            MlsTrees::Unstated => None,
        };
        let instants = self.ledger.lock().unwrap().instants.clone();
        let mut m = model::Model::default();
        for (r, f) in self.rows() {
            let id = hex::encode(r);
            let (signer, names, kind) = match f {
                Facts::Commit(c, room) => {
                    let leaves = state
                        .and_then(|s| s.trees.get(&RowId(r)))
                        .filter(|_| c.head.is_some())
                        .cloned();
                    let kind = Kind::Commit {
                        group: format!("{room}/{}", hex::encode(c.group.unwrap_or([0; 32]))),
                        gen: 0,
                        prev: c.prev.map(|p| hex::encode(p.0)),
                        further: c.further_prev.iter().map(|p| hex::encode(p.0)).collect(),
                        cites: c.spends.iter().map(|p| hex::encode(p.0)).collect(),
                        leaves,
                        at: instants.get(&r).copied().unwrap_or(0),
                    };
                    (
                        c.device,
                        c.head.iter().map(|h| hex::encode(h.0)).collect(),
                        kind,
                    )
                }
                Facts::Welcome(w) => (
                    w.device,
                    Vec::new(),
                    Kind::Welcome {
                        sub: w.joiner,
                        cites: hex::encode(w.commit.0),
                    },
                ),
                Facts::Kp(k, _, cites) => (
                    k.device,
                    cites.iter().map(|c| hex::encode(c.0)).collect(),
                    Kind::KeyPackage,
                ),
                Facts::Vouch {
                    iss, from, until, ..
                } => (
                    iss.clone(),
                    Vec::new(),
                    Kind::Vouch {
                        leaf: iss,
                        from,
                        until,
                    },
                ),
                Facts::Withdraw { iss, target } => (
                    iss,
                    Vec::new(),
                    Kind::Withdraw {
                        target: hex::encode(target),
                    },
                ),
                Facts::Revoke { by, iss, ends } => (
                    by,
                    Vec::new(),
                    Kind::Revoke {
                        key: iss,
                        ends: ends.iter().map(hex::encode).collect(),
                    },
                ),
            };
            m.add(Row {
                id,
                signer,
                names,
                kind,
            });
        }
        let unseated = self.ledger.lock().unwrap().unseated.clone();
        if !unseated.is_empty() {
            let mut everyone: BTreeSet<String> = BTreeSet::new();
            let mut commits = Vec::new();
            for (r, f) in self.rows() {
                match f {
                    Facts::Commit(c, _) => {
                        everyone.insert(c.device);
                        commits.push(hex::encode(r));
                    }
                    Facts::Welcome(w) => {
                        everyone.insert(w.joiner);
                    }
                    Facts::Kp(k, _, _) => {
                        everyone.insert(k.device);
                    }
                    _ => {}
                }
            }
            let unseated: BTreeSet<String> = unseated.into_iter().collect();
            let keys: BTreeSet<String> = everyone.difference(&unseated).cloned().collect();
            for c in commits {
                m.seated.insert(c, model::Seated::Keys(keys.clone()));
            }
        }
        let me = state.and_then(|s| s.me.clone()).into_iter().collect();
        (m, me)
    }

    /// The Kernel's standing, over the rows this node holds ([`super::model`]):
    /// a Commit stands where it is held, names a roster head, this node states
    /// its tree, and every Commit it names stands; a start of the reader is
    /// read against its own tree alone. A branch decided against still
    /// stands; the head decides ([`Self::head`]).
    fn stands(&self, row: &RowId, trees: MlsTrees<'_>) -> MlsRead<bool> {
        let (m, me) = self.model(trees);
        from_model(m.stands(&hex::encode(row.0), &me))
    }

    /// The Kernel's `welcome_starts` (0.6.22) for the reader `trees` states.
    fn welcome_starts(&self, welcome: &RowId, trees: MlsTrees<'_>) -> MlsRead<bool> {
        let (m, me) = self.model(trees);
        from_model(m.welcome_starts(&hex::encode(welcome.0), &me))
    }

    /// The Kernel's head over the group's Commits this node holds.
    fn head(&self, room: &str, want: [u8; 32], trees: MlsTrees<'_>) -> CommitHeadAnswer {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        }
        .group_id()
        .expect("a group ref");
        let ids: Vec<String> = self
            .rows()
            .into_iter()
            .filter_map(|(r, f)| match f {
                Facts::Commit(c, croom) if croom == room && c.group.unwrap_or(chat) == want => {
                    Some(hex::encode(r))
                }
                _ => None,
            })
            .collect();
        let (m, me) = self.model(trees);
        match m.head(&ids, &me) {
            model::Head::Empty => CommitHeadAnswer::Empty,
            model::Head::One(r) => CommitHeadAnswer::One(row_of_hex(&r)),
            model::Head::Fork(s) => {
                CommitHeadAnswer::Fork(s.iter().map(|r| row_of_hex(r)).collect())
            }
            model::Head::Wait(r) => CommitHeadAnswer::Waits(row_of_hex(&r)),
        }
    }
}

fn row_of_hex(s: &str) -> RowId {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b).expect("a model row id is a row id");
    RowId(b)
}

fn from_model(r: model::Read<bool>) -> MlsRead<bool> {
    match r {
        model::Read::Answer(b) => MlsRead::Answer(b),
        model::Read::Wait(w) => MlsRead::Waits(row_of_hex(&w)),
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
        // As persist admits it: a KeyPackage whose cited row is not held
        // waits.
        if let Facts::Kp(..) = f {
            if l.wait_packages > 0 {
                l.wait_packages -= 1;
                return Ok(PutOutcome::Waiting {
                    on: WaitKind::Other("test".into()),
                });
            }
        }
        if let Facts::Kp(_, _, Some(c)) = &f {
            if !l.held.contains_key(&c.0) {
                return Ok(PutOutcome::Waiting {
                    on: WaitKind::Other("cited row".into()),
                });
            }
        }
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
            l.vouch_statements.insert(statement.to_vec(), row);
            if self
                .hide_own_vouches
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.hidden.lock().unwrap().insert(row);
            }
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

    async fn room_voices(&self, _room: &[u8; 32]) -> Result<RoomVoices, PortError> {
        // As persist reads it: each device is a key of its person's voice.
        let mut by_voice: BTreeMap<String, Vec<VoiceKey>> = BTreeMap::new();
        for (device, kem) in &self.ledger.lock().unwrap().key_records {
            by_voice
                .entry(member_of(device).to_owned())
                .or_default()
                .push(VoiceKey {
                    key: device.clone(),
                    kem_xwing: Some(kem.clone()),
                    roster: Vec::new(),
                });
        }
        Ok(RoomVoices::Seated(
            by_voice
                .into_iter()
                .map(|(voice, keys)| VoiceKeys { voice, keys })
                .collect(),
        ))
    }

    async fn mls_signer_seat(&self, device: &str) -> Result<MlsSignerSeat, PortError> {
        // As persist reads it: a second device's person seats it, at a head.
        let identity = member_of(device).to_owned();
        let head = (identity != device).then(|| RowId(sha(identity.as_bytes())));
        Ok(MlsSignerSeat { identity, head })
    }

    async fn mls_row_voice(&self, row: &RowId) -> Result<MlsRead<Option<String>>, PortError> {
        let Some((_, f)) = self.rows().into_iter().find(|(r, _)| *r == row.0) else {
            return Ok(MlsRead::Waits(*row));
        };
        if self.ledger.lock().unwrap().no_party.contains(&row.0) {
            return Ok(MlsRead::Answer(None));
        }
        let device = match f {
            Facts::Kp(k, ..) => k.device,
            Facts::Commit(c, _) => c.device,
            Facts::Welcome(w) => w.device,
            Facts::Vouch { iss, .. } => iss,
            Facts::Withdraw { .. } | Facts::Revoke { .. } => {
                return Err(PortError::Corrupt("not an mls:* row".to_owned()))
            }
        };
        Ok(MlsRead::Answer(Some(member_of(&device).to_owned())))
    }

    async fn mls_key_package_message(
        &self,
        row: &RowId,
    ) -> Result<MlsRead<Option<Vec<u8>>>, PortError> {
        Ok(match self.rows().into_iter().find(|(r, _)| *r == row.0) {
            None => MlsRead::Waits(*row),
            Some((_, Facts::Kp(k, _, _))) => MlsRead::Answer(Some(k.message)),
            Some(_) => MlsRead::Answer(None),
        })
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
            device: pen.device.clone(),
            message: req.message.clone(),
            kem_xwing_pubkey: req.kem_xwing_pubkey.clone(),
            cited: false,
        };
        Ok(self.draft(Facts::Kp(k, req.room.group.clone(), req.cites_commit)))
    }

    async fn mls_draft_commit(
        &self,
        pen: &MlsPen,
        req: &CommitDraft,
    ) -> Result<MlsDraft, PortError> {
        let mut named = vec![req.head];
        named.extend(&req.further_heads);
        {
            let mut l = self.ledger.lock().unwrap();
            l.named_heads.push(named);
            l.read_for_commit = l.read_over.clone();
            l.named_rows = req
                .prev
                .iter()
                .chain(&req.further_prev)
                .chain(&req.spends)
                .chain(&req.follows)
                .copied()
                .chain(req.voice.row())
                .map(|r| r.0)
                .collect();
        }
        let c = CommitRow {
            row: RowId([0; 32]),
            committer: pen.iss.clone(),
            device: pen.device.clone(),
            message: req.message.clone(),
            group: Some(req.group),
            head: Some(req.head),
            prev: req.prev,
            further_prev: req.further_prev.clone(),
            // One list in this double, as one `refs.also.cites` on the row.
            spends: req.spends.iter().chain(&req.follows).copied().collect(),
            suite: Some(77),
        };
        Ok(self.draft_at(Facts::Commit(c, req.room.group.clone()), req.asserted_at_ms))
    }

    async fn mls_draft_welcome(
        &self,
        pen: &MlsPen,
        req: &WelcomeDraft,
    ) -> Result<MlsDraft, PortError> {
        Ok(self.draft(Facts::Welcome(WelcomeRow {
            row: RowId([0; 32]),
            device: pen.device.clone(),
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
            iss: pen.device.clone(),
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

    /// As persist reads it: a withdrawal in the past of the rows the Commit
    /// will name, a key ended there, or a term over at its instant. `parents[0]`
    /// is the roster head, which is not a row here.
    async fn mls_draft_ends(
        &self,
        _room: &str,
        commit: MlsEndsDraft<'_>,
    ) -> Result<MlsRead<Vec<MlsVouchEnd>>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let held: HashMap<[u8; 32], Facts> = self.rows().into_iter().collect();
        let mut past = HashSet::new();
        let heads = self.ledger.lock().unwrap().heads.clone();
        for p in &commit.parents[1..] {
            if heads.contains_key(&p.0) {
                continue;
            }
            if let Some(r) = self.unheld_in_past(p.0) {
                return Ok(MlsRead::Waits(RowId(r)));
            }
            past.extend(self.past_of(p.0));
        }
        let mut out = Vec::new();
        for p in commit.presented {
            // A vouch a test registered with the door has no row to end.
            let Some(v) = self.vouch_row(p) else { continue };
            let Some(Facts::Vouch { iss, until, .. }) = held.get(&v) else {
                return Ok(MlsRead::Waits(RowId(v)));
            };
            let by = past.iter().find(|r| {
                matches!(held.get(*r), Some(Facts::Withdraw { iss: i, target })
                    if *target == v && i == iss)
            });
            let revoked = past.iter().any(
                |r| matches!(held.get(r), Some(Facts::Revoke { ends, .. }) if ends.contains(&v)),
            );
            let how = if by.is_some() {
                MlsEndHow::Withdrawn
            } else if revoked {
                MlsEndHow::KeyEnded
            } else if *until <= commit.at_ms {
                MlsEndHow::Lapsed
            } else {
                continue;
            };
            out.push(MlsVouchEnd {
                vouch: RowId(v),
                device: iss.clone(),
                how,
                by: by.copied().map(RowId),
            });
        }
        out.sort_by_key(|e| e.vouch.0);
        Ok(MlsRead::Answer(out))
    }

    /// The withdrawals the Commit `on` does not have in its past (CC 5.1), of
    /// vouches of a device in `adds` or in a tip Commit's stated tree. `on` is
    /// the committer's own line, which stands for it.
    async fn mls_uncited_withdrawals(
        &self,
        _room: &str,
        _group: MlsGroupSel,
        on: Option<RowId>,
        adds: &[String],
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<MlsWithdrawal>>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let rows = self.rows();
        let commits: Vec<([u8; 32], &CommitRow)> = rows
            .iter()
            .filter_map(|(r, f)| match f {
                Facts::Commit(c, _) => Some((*r, c)),
                _ => None,
            })
            .collect();
        let mut devices: HashSet<String> = adds.iter().cloned().collect();
        if let MlsTrees::Stated(state) = trees {
            for (r, _) in &commits {
                let named = commits
                    .iter()
                    .any(|(_, c)| c.prev.iter().chain(&c.further_prev).any(|p| p.0 == *r));
                if !named {
                    devices.extend(state.trees.get(&RowId(*r)).into_iter().flatten().cloned());
                }
            }
        }
        let past = on.map(|c| self.past_of(c.0)).unwrap_or_default();
        Ok(MlsRead::Answer(
            self.withdrawals()
                .into_iter()
                .filter(|w| !past.contains(&w.row.0))
                .filter(|w| devices.contains(&w.device))
                .collect(),
        ))
    }

    async fn mls_roster_heads(
        &self,
        _room: &str,
        ask: MlsHeadsDraft<'_>,
    ) -> Result<MlsRead<MlsRosterHeads>, PortError> {
        let mut l = self.ledger.lock().unwrap();
        l.reads += 1;
        l.read_over = ask.past.iter().map(|r| r.0).collect();
        let packages: BTreeSet<String> = ask
            .past
            .iter()
            .filter_map(|r| match l.held.get(&r.0) {
                Some(Facts::Kp(k, ..)) => Some(k.device.clone()),
                _ => None,
            })
            .collect();
        let mut out = MlsRosterHeads::default();
        for row in ask.heads {
            let h = l.heads.entry(row.0).or_default().clone();
            // Together they seat whom any of them does.
            for m in ask.members.iter().filter(|m| !h.without.contains(*m)) {
                if !l.unseated.contains(m) {
                    out.seats.insert(m.clone());
                }
            }
            out.heads.push(MlsRosterHead {
                row: *row,
                gen: h.states.map(|(gen, _)| gen),
            });
            out.versions.extend(h.states.map(|(gen, suite)| MlsVersion {
                row: *row,
                gen,
                suite,
            }));
        }
        out.seats
            .retain(|m| l.seated_by.get(m).is_none_or(|d| packages.contains(d)));
        Ok(MlsRead::Answer(out))
    }

    /// The held ends of a key of a tip's stated tree, or of `adds`, that no tip
    /// has in its past.
    async fn mls_uncited_key_endings(
        &self,
        _room: &str,
        _group: MlsGroupSel,
        adds: &[String],
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<RowId>>, PortError> {
        self.ledger.lock().unwrap().reads += 1;
        let rows = self.rows();
        let named: HashSet<[u8; 32]> = rows
            .iter()
            .filter_map(|(_, f)| match f {
                Facts::Commit(c, _) => Some(c.prev.iter().chain(&c.further_prev).map(|p| p.0)),
                _ => None,
            })
            .flatten()
            .collect();
        let mut devices: HashSet<String> = adds.iter().cloned().collect();
        let mut past = HashSet::new();
        for (r, _) in rows
            .iter()
            .filter(|(r, f)| matches!(f, Facts::Commit(..)) && !named.contains(r))
        {
            past.extend(self.past_of(*r));
            if let MlsTrees::Stated(state) = trees {
                devices.extend(state.trees.get(&RowId(*r)).into_iter().flatten().cloned());
            }
        }
        let mut out: Vec<RowId> = rows
            .iter()
            .filter(|(r, _)| !past.contains(r))
            .filter(|(_, f)| {
                matches!(f, Facts::Revoke { iss, ends, .. }
                    if !ends.is_empty() && devices.contains(iss))
            })
            .map(|(r, _)| RowId(*r))
            .collect();
        out.sort_by_key(|r| r.0);
        Ok(MlsRead::Answer(out))
    }

    async fn mls_device_seated(
        &self,
        _room: &str,
        device: &str,
    ) -> Result<MlsRead<bool>, PortError> {
        match &self.ledger.lock().unwrap().seats {
            Some(s) => Ok(MlsRead::Answer(s.contains(device))),
            None => Err(PortError::Unavailable("no seats stated".to_owned())),
        }
    }

    async fn mls_draft_vouch_withdrawal(
        &self,
        pen: &MlsPen,
        presentation: &[u8],
        _room: &MlsRoomRef,
        _asserted_at_ms: u64,
    ) -> Result<MlsWithdrawalDraft, PortError> {
        let cited: HashSet<RowId> = self
            .rows()
            .into_iter()
            .filter_map(|(_, f)| match f {
                Facts::Commit(c, _) => Some(c.spends),
                _ => None,
            })
            .flatten()
            .collect();
        if let Some(w) = self
            .withdrawals()
            .into_iter()
            .find(|w| w.device == pen.device && !cited.contains(&w.row))
        {
            return Ok(MlsWithdrawalDraft::Unanswered(w.row));
        }
        let target = self
            .vouch_row(presentation)
            .ok_or_else(|| PortError::Corrupt("the presentation is of no vouch".to_owned()))?;
        Ok(MlsWithdrawalDraft::Draft(self.draft(Facts::Withdraw {
            iss: pen.device.clone(),
            target,
        })))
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
        {
            let mut l = self.ledger.lock().unwrap();
            if l.wait_standing > 0 {
                l.wait_standing -= 1;
                return Ok(MlsRead::Waits(*commit));
            }
        }
        Ok(self.stands(commit, trees))
    }

    async fn mls_welcome_starts(
        &self,
        _room: &str,
        _group: MlsGroupSel,
        welcome: &WelcomeRow,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        if !matches!(trees, MlsTrees::Stated(MlsState { me: Some(_), .. })) {
            return Err(PortError::Unavailable(
                "a start is read for a stated reader".to_owned(),
            ));
        }
        Ok(self.welcome_starts(&welcome.row, trees))
    }

    async fn mls_welcome_counts(
        &self,
        welcome: &WelcomeRow,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let (m, _) = self.model(trees);
        Ok(from_model(m.welcome_counts(&hex::encode(welcome.row.0))))
    }

    async fn mls_unspent_key_packages(
        &self,
        room: &str,
        member: &str,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<KeyPackageRow>>, PortError> {
        let slow = self.slow.lock().unwrap().take();
        if let Some(slow) = slow {
            slow.began.notify_one();
            slow.go.notified().await;
        }
        self.ledger.lock().unwrap().reads += 1;
        let mut out = Vec::new();
        let mut spent_last_resort = Vec::new();
        for (r, f) in self.rows() {
            if let Facts::Kp(mut k, kroom, cites) = f {
                // As persist holds it: a package whose cited row this node
                // does not hold waits, unlisted.
                if cites.is_some_and(|c| !self.rows().iter().any(|(h, _)| *h == c.0)) {
                    continue;
                }
                if kroom == room && k.member == member {
                    k.row = RowId(r);
                    match self.spent(&RowId(r), trees) {
                        // As edge's adapter lists them (CC M12, interim).
                        MlsRead::Answer(true) => {
                            if crate::store_port::mls::message_is_last_resort(&k.message) {
                                spent_last_resort.push(k);
                            }
                        }
                        MlsRead::Answer(false) => {
                            k.cited = self.rows().iter().any(|(_, f)| {
                                matches!(f, Facts::Commit(c, _) if c.spends.contains(&k.row))
                            });
                            out.push(k);
                        }
                        // As persist: one waiting spend makes the list wait.
                        MlsRead::Waits(w) => return Ok(MlsRead::Waits(w)),
                    }
                }
            }
        }
        // As persist lists them (`rows_about_in_family`): by row id.
        out.sort_by_key(|k| k.row.0);
        spent_last_resort.sort_by_key(|k| k.row.0);
        Ok(MlsRead::Answer(
            crate::store_port::mls::unspent_with_last_resort(out, spent_last_resort),
        ))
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

/// One node's reading of presented vouches: the world's door, less every vouch
/// row this node's store does not hold (a vouch not held is absent, as at a
/// node whose store has not received it; the door re-runs when it arrives).
pub(crate) struct NodeDoor {
    pub(crate) door: Arc<TestDoor>,
    pub(crate) store: Arc<Store>,
}

impl Store {
    /// Whether this node's own view lacks the vouch whose statement is
    /// `statement`: a vouch row put somewhere that this node does not hold
    /// (yet), or a presentation of no vouch at all (neither a row's nor one a
    /// test registered with the door).
    fn lacks_vouch(&self, statement: &[u8]) -> bool {
        let row = self
            .ledger
            .lock()
            .unwrap()
            .vouch_statements
            .get(statement)
            .copied();
        match row {
            Some(r) => !self.rows().iter().any(|(h, _)| *h == r),
            None => !self.door.registered(statement),
        }
    }

    /// The vouch row whose statement is `statement`, where one was put.
    fn vouch_row(&self, statement: &[u8]) -> Option<[u8; 32]> {
        self.ledger
            .lock()
            .unwrap()
            .vouch_statements
            .get(statement)
            .copied()
    }

    /// The withdrawals of vouches by their own signers this node holds, in the
    /// store's order.
    fn withdrawals(&self) -> Vec<MlsWithdrawal> {
        let rows = self.rows();
        let vouched: HashMap<[u8; 32], &String> = rows
            .iter()
            .filter_map(|(r, f)| match f {
                Facts::Vouch { iss, .. } => Some((*r, iss)),
                _ => None,
            })
            .collect();
        rows.iter()
            .filter_map(|(r, f)| match f {
                Facts::Withdraw { iss, target } if vouched.get(target) == Some(&iss) => {
                    Some(MlsWithdrawal {
                        row: RowId(*r),
                        vouch: RowId(*target),
                        device: iss.clone(),
                        member: member_of(iss).to_owned(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// Whether this node holds a withdrawal of the vouch whose statement is
    /// `statement`.
    fn holds_withdrawal(&self, statement: &[u8]) -> bool {
        let Some(v) = self.vouch_row(statement) else {
            return false;
        };
        self.rows()
            .iter()
            .any(|(_, f)| matches!(f, Facts::Withdraw { target, .. } if *target == v))
    }
}

impl Store {
    /// The rows in the causal past of `at`, `at` included, over every ref a
    /// row of this double states (`prev`, `further_prev`, `refs.head`,
    /// `refs.also.cites`, a withdrawal's target), as this node holds them.
    fn past_of(&self, at: [u8; 32]) -> HashSet<[u8; 32]> {
        let held: HashMap<[u8; 32], Facts> = self.rows().into_iter().collect();
        let mut seen = HashSet::new();
        let mut todo = vec![at];
        while let Some(r) = todo.pop() {
            if !seen.insert(r) {
                continue;
            }
            match held.get(&r) {
                Some(Facts::Commit(c, _)) => todo.extend(
                    c.prev
                        .iter()
                        .chain(&c.further_prev)
                        .chain(c.head.iter())
                        .chain(&c.spends)
                        .map(|x| x.0),
                ),
                Some(Facts::Withdraw { target, .. }) => todo.push(*target),
                _ => {}
            }
        }
        seen
    }

    /// The first row the causal past of `at` names that this node does not
    /// hold (CC pre17: a row waits for every row its refs name, `also.cites`
    /// included). The roster head is not a row of this double (it holds no
    /// roster rows), so it is not asked for.
    fn unheld_in_past(&self, at: [u8; 32]) -> Option<[u8; 32]> {
        let held: HashMap<[u8; 32], Facts> = self.rows().into_iter().collect();
        let mut seen = HashSet::new();
        let mut todo = vec![at];
        while let Some(r) = todo.pop() {
            if !seen.insert(r) {
                continue;
            }
            let Some(f) = held.get(&r) else {
                return Some(r);
            };
            match f {
                Facts::Commit(c, _) => todo.extend(
                    c.prev
                        .iter()
                        .chain(&c.further_prev)
                        .chain(&c.spends)
                        .map(|x| x.0),
                ),
                Facts::Withdraw { target, .. } => todo.push(*target),
                _ => {}
            }
        }
        None
    }

    /// The end of the vouch whose statement is `statement`, read at `at` as
    /// persist's `mls_leaf_vouches(room, leaf_key, at)` reads it: a
    /// withdrawal of it, or a later vouch by its signer for the same room,
    /// in the past of `at`; its term at `at`'s asserted instant. At
    /// [`DoorAt::Now`]: the withdrawals this node holds, at `now`.
    fn vouch_end(&self, statement: &[u8], at: DoorAt, now: u64) -> Option<VouchEnd> {
        let at_ms = match at {
            DoorAt::Now => now,
            DoorAt::Commit(c) => *self.ledger.lock().unwrap().instants.get(&c)?,
        };
        let Some(v) = self.vouch_row(statement) else {
            // A vouch a test registered with the door, with no row.
            return Some(VouchEnd {
                ended: false,
                at_ms,
            });
        };
        match at {
            DoorAt::Now => Some(VouchEnd {
                ended: self.holds_withdrawal(statement),
                at_ms,
            }),
            DoorAt::Commit(c) => {
                // A Commit whose past names a row not held is not read yet.
                if self.unheld_in_past(c).is_some() {
                    return None;
                }
                let past = self.past_of(c);
                let held: HashMap<[u8; 32], Facts> = self.rows().into_iter().collect();
                let mine = held.get(&v).cloned();
                let ended = past.iter().any(|r| match (held.get(r), &mine) {
                    // Only its signer withdraws a row (persist's rule).
                    (Some(Facts::Withdraw { iss, target }), Some(Facts::Vouch { iss: i0, .. })) => {
                        *target == v && iss == i0
                    }
                    (
                        Some(Facts::Vouch {
                            iss, room, from, ..
                        }),
                        Some(Facts::Vouch {
                            iss: i0,
                            room: r0,
                            from: f0,
                            ..
                        }),
                    ) => *r != v && iss == i0 && room == r0 && from > f0,
                    _ => false,
                });
                Some(VouchEnd { ended, at_ms })
            }
        }
    }
}

#[async_trait]
impl LeafDoorPort for NodeDoor {
    fn verified(
        &self,
        presentation: &[u8],
        at: DoorAt,
    ) -> Result<
        (
            ciris_verify_core::edition2::VerifiedRow,
            VouchEnd,
            crate::rooms::mls::leaf::VouchSigner,
        ),
        crate::rooms::mls::leaf::DoorRead,
    > {
        if self.store.lacks_vouch(presentation) {
            return Err(crate::rooms::mls::leaf::DoorRead::Refused(
                ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal::Absent,
            ));
        }
        let (row, _, signer) = self.door.verified(presentation, at)?;
        let now = self.door.now.load(Ordering::SeqCst);
        // A Commit whose instant this node does not hold is not read yet.
        let mut end = self
            .store
            .vouch_end(presentation, at, now)
            .ok_or(crate::rooms::mls::leaf::DoorRead::Waiting)?;
        // A withdrawal a test told the door of directly is held everywhere.
        end.ended |= self.door.withdrawn_directly(presentation);
        Ok((row, end, signer))
    }
    fn count(&self, token: &'static str) {
        self.door.count(token);
    }
    fn counted(&self, token: &str) -> usize {
        LeafDoorPort::counted(self.door.as_ref(), token)
    }
    async fn prime(&self) -> bool {
        self.door.prime().await
    }
}

/// A device's signer: its reference is its name, and it signs as the member
/// its name says ([`member_of`]).
pub(crate) struct Signer {
    pub(crate) name: String,
    pub(crate) kid: [u8; 32],
}

#[async_trait]
impl MlsRowSigner for Signer {
    fn pen(&self) -> MlsPen {
        MlsPen {
            kid: self.kid,
            iss: member_of(&self.name).to_owned(),
            device: self.name.clone(),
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
            hide_own_vouches: std::sync::atomic::AtomicBool::new(false),
            slow: Mutex::default(),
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
            hide_own_vouches: std::sync::atomic::AtomicBool::new(false),
            slow: Mutex::default(),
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
        self.key_record(name, &n.secret);
        n.seat(voice).await;
        n
    }

    /// `device`'s room key record states `secret`'s public key; every node holds
    /// it from now on.
    pub(crate) fn key_record(&self, device: &str, secret: &XWingSecretKey) {
        let key = <[u8; WELCOME_KEY_LEN]>::try_from(&secret.public_key().as_bytes()[..]).unwrap();
        self.ledger
            .lock()
            .unwrap()
            .key_records
            .insert(device.to_owned(), Box::new(key));
    }

    /// Nobody holds `device`'s room key record.
    fn no_key_record(&self, device: &str) {
        self.ledger.lock().unwrap().key_records.remove(device);
    }

    async fn open(&self, store: &Arc<Store>, kv: &Arc<MemoryRoomStateStore>) -> MlsWire {
        MlsWire::open(
            Arc::clone(store) as Arc<dyn StorePort>,
            Arc::clone(kv) as Arc<dyn RoomStateStore>,
            MlsWireConfig::new(Arc::new(NodeDoor {
                door: Arc::clone(&self.door),
                store: Arc::clone(store),
            }) as Arc<dyn LeafDoorPort>),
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

    /// Every KeyPackage row put so far, by anybody.
    pub(crate) fn key_package_rows(&self) -> Vec<RowId> {
        let l = self.ledger.lock().unwrap();
        l.held
            .iter()
            .filter(|(_, f)| matches!(f, Facts::Kp(..)))
            .map(|(r, _)| RowId(*r))
            .collect()
    }

    /// The devices that hold a seat in the room from now on.
    pub(crate) fn seat_devices(&self, devices: &[&str]) {
        self.ledger.lock().unwrap().seats = Some(devices.iter().map(|d| (*d).to_owned()).collect());
    }

    /// The roster heads the last drafted Commit names.
    pub(crate) fn last_named_heads(&self) -> Vec<RowId> {
        let l = self.ledger.lock().unwrap();
        l.named_heads.last().cloned().unwrap_or_default()
    }

    /// The rows beside the roster heads: those the heads were last read over, and
    /// those the last drafted Commit names.
    pub(crate) fn last_pasts(&self) -> (BTreeSet<[u8; 32]>, BTreeSet<[u8; 32]>) {
        let l = self.ledger.lock().unwrap();
        (l.read_for_commit.clone(), l.named_rows.clone())
    }

    /// The heads seat `member` only for a Commit that names a package of `device`.
    pub(crate) fn seated_by_package_of(&self, member: &str, device: &str) {
        let mut l = self.ledger.lock().unwrap();
        l.seated_by.insert(member.to_owned(), device.to_owned());
    }

    /// The next `n` standing reads, by any node, wait.
    pub(crate) fn standing_waits(&self, n: usize) {
        self.ledger.lock().unwrap().wait_standing = n;
    }

    /// The roster head `row` does not seat `members`.
    pub(crate) fn head_without(&self, row: RowId, members: &[&str]) {
        let mut l = self.ledger.lock().unwrap();
        l.heads.entry(row.0).or_default().without =
            members.iter().map(|m| (*m).to_owned()).collect();
    }

    /// The roster head `row` states the room's MLS group itself.
    pub(crate) fn head_states(&self, row: RowId, gen: u64, suite: u64) {
        let mut l = self.ledger.lock().unwrap();
        l.heads.entry(row.0).or_default().states = Some((gen, suite));
    }

    /// No roster head seats `member` from now on (the double's plant).
    pub(crate) fn unseat(&self, member: &str) {
        self.ledger
            .lock()
            .unwrap()
            .unseated
            .insert(member.to_owned());
    }

    /// `iss` places a `withdraws` row of its row `target`; every node holds
    /// it.
    pub(crate) fn withdraw(&self, iss: &str, target: [u8; 32]) -> RowId {
        let mut l = self.ledger.lock().unwrap();
        l.next += 1;
        let row = sha(&[b"withdraws::".as_slice(), &l.next.to_be_bytes()].concat());
        l.held.insert(
            row,
            Facts::Withdraw {
                iss: iss.to_owned(),
                target,
            },
        );
        l.order.push(row);
        RowId(row)
    }

    /// `iss` revokes its own key, ending every vouch row it put; every node
    /// holds the revocation.
    pub(crate) fn revoke(&self, iss: &str) -> RowId {
        let mut l = self.ledger.lock().unwrap();
        let ends: Vec<[u8; 32]> = l
            .order
            .iter()
            .filter(|r| matches!(&l.held[*r], Facts::Vouch { iss: i, .. } if i == iss))
            .copied()
            .collect();
        l.next += 1;
        let row = sha(&[b"revoke::".as_slice(), &l.next.to_be_bytes()].concat());
        l.held.insert(
            row,
            Facts::Revoke {
                by: iss.to_owned(),
                iss: iss.to_owned(),
                ends,
            },
        );
        l.order.push(row);
        RowId(row)
    }

    /// `by`, a person, ends the key `key` of one of its devices, and with it
    /// every vouch that key signed; every node holds the row.
    pub(crate) fn evict(&self, by: &str, key: &str) -> RowId {
        assert_ne!(by, key);
        let row = self.revoke(key);
        let mut l = self.ledger.lock().unwrap();
        if let Some(Facts::Revoke { by: b, .. }) = l.held.get_mut(&row.0) {
            by.clone_into(b);
        }
        row
    }

    /// The last vouch row `iss` put.
    pub(crate) fn last_vouch_of(&self, iss: &str) -> [u8; 32] {
        let l = self.ledger.lock().unwrap();
        *l.order
            .iter()
            .rev()
            .find(|r| matches!(&l.held[*r], Facts::Vouch { iss: i, .. } if i == iss))
            .expect("a vouch row")
    }

    pub(crate) fn set_now(&self, world_ms: u64) {
        self.door.now.store(world_ms, Ordering::SeqCst);
    }

    /// The Commits placed, in the order they were placed (never by row id).
    pub(crate) fn commits(&self) -> Vec<CommitRow> {
        let l = self.ledger.lock().unwrap();
        l.order
            .iter()
            .filter_map(|r| l.held.get(r).map(|f| (r, f)))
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

    /// The first Welcome row for `joiner`, with its row id.
    fn welcome_of(&self, joiner: &str) -> WelcomeRow {
        let l = self.ledger.lock().unwrap();
        l.order
            .iter()
            .find_map(|r| match &l.held[r] {
                Facts::Welcome(x) if x.joiner == joiner => Some(WelcomeRow {
                    row: RowId(*r),
                    ..x.clone()
                }),
                _ => None,
            })
            .expect("a Welcome")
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
        heads: vec![head()],
        proposer: proposer.to_owned(),
        joined: joined.iter().map(|m| (*m).to_owned()).collect(),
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

/// Every record `kv` keeps of the room's chat group, made unreadable.
pub(crate) async fn break_group_state(kv: &MemoryRoomStateStore) {
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    let ns = format!("mls/{slot}/group_state");
    let kept = kv.list(&ns, b"").await.unwrap();
    assert!(!kept.is_empty(), "a group was kept");
    for (k, _) in kept {
        kv.put(&ns, &k, b"unreadable").await.unwrap();
    }
}

/// How many records [`break_group_state`] broke are still kept as they were.
pub(crate) async fn broken_records_kept(kv: &MemoryRoomStateStore) -> usize {
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    let kept = kv
        .list(&format!("mls/{slot}/group_state"), b"")
        .await
        .unwrap();
    assert!(kept.iter().all(|(_, v)| v == b"unreadable"));
    kept.len()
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
        device: "mallory".into(),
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
            device: member.into(),
            message,
            kem_xwing_pubkey: kem,
            cited: false,
        },
        room(),
        None,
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
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    // Both are tried (the store's order decides which first) and both fail.
    let before = w.commits().len();
    a.tick(0).await;
    assert_eq!(w.commits().len(), before, "no package passed: no Add");
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_SIGNATURE_INVALID), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_VOUCH_ABSENT), 1);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 2);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_NEXT_TRIED), 1);
    let good = b.wire.accept_invitation(&room(), NOW).await.unwrap().row;
    a.tick(0).await;
    let add = w.commits().pop().unwrap();
    assert_eq!(
        add.spends,
        vec![good],
        "only the package that passed is cited"
    );
    assert!(!add.spends.contains(&bad_sig) && !add.spends.contains(&bad_vouch));
    assert_eq!(
        a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE),
        2,
        "not tried again"
    );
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
            .mint_package(&mut rt, &room(), true, NOW, None)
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
            device: "alice".into(),
            message: msg,
            group: Some(gid),
            head: Some(head()),
            prev: rc.prev().map(RowId),
            further_prev: vec![],
            spends: vec![],
            suite: Some(77),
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

// ---- the member's door on apply (W3, CC 5.1 P5:93 and P5:97) -------------

/// A Commit row signed by `committer`, carrying `message`, stating `suite`.
async fn commit_row_as(
    w: &World,
    committer: &str,
    message: &[u8],
    prev: Option<RowId>,
    spends: Vec<RowId>,
    suite: u64,
) -> RowId {
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let d = w.store().draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: member_of(committer).to_owned(),
            device: committer.to_owned(),
            message: message.to_vec(),
            group: Some(gid),
            head: Some(head()),
            prev,
            further_prev: vec![],
            spends,
            suite: Some(suite),
        },
        room(),
    ));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    w.store().put(Arc::clone(&st), None).await.unwrap();
    w.store().id_of(&st).await.unwrap().unwrap().1
}

/// W3 (R22): alice's Commit carried in bob's row does not stand at carol:
/// the MLS sender is a leaf vouched by the member the row's signer speaks
/// for. Nothing changes at carol. Would catch: a runtime that reads the
/// committer from the message alone.
#[tokio::test]
async fn wire_a_commit_carried_in_another_members_row_does_not_stand() {
    let w = world();
    let (a, o) = seated(&w, &["bob", "carol"]).await;
    let c = &o[1];
    let e = c.epoch().await.unwrap();
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let _ = commit_row_as(&w, "bob", rc.commit(), rc.prev().map(RowId), vec![], 77).await;
    c.tick(0).await;
    c.tick(0).await;
    assert_eq!(c.epoch().await, Some(e), "carol applied nothing");
    assert_eq!(
        w.door
            .counted(crate::rooms::mls::leaf::MLS_LEAF_VOUCH_NOT_BY_MEMBER),
        1
    );
    assert_eq!(c.wire.counted(MLS_COMMIT_APPLY_FAILED), 1);
    // The same message in alice's own row stands.
    let _ = commit_row_as(&w, "alice", rc.commit(), rc.prev().map(RowId), vec![], 77).await;
    c.tick(0).await;
    assert_eq!(
        c.epoch().await,
        Some(e + 1),
        "in its signer's row it applies"
    );
}

/// W2 (CC 5.1 P5:93): "a second device of one person may carry that person's
/// Commit": alice's message in a row signed by alice's other device applies
/// at carol, and the same message in a row whose signer speaks for no party (a
/// roster key's that names no voice head) is refused by name and changes
/// nothing. Would catch: a sender check on the signing key, or one on the
/// `iss` a row states without the voice that backs it.
#[tokio::test]
async fn wire_a_second_device_carries_its_persons_commit_and_a_voiceless_row_is_refused() {
    let w = world();
    let (a, o) = seated(&w, &["bob", "carol"]).await;
    let c = &o[1];
    let e = c.epoch().await.unwrap();
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let prev = rc.prev().map(RowId);
    let voiceless = commit_row_as(&w, "alice#2", rc.commit(), prev, vec![], 77).await;
    w.ledger.lock().unwrap().no_party.insert(voiceless.0);
    c.tick(0).await;
    c.tick(0).await;
    assert_eq!(c.epoch().await, Some(e), "carol applied nothing");
    assert_eq!(c.wire.counted(MLS_ROW_SPEAKS_FOR_NO_PARTY), 1);
    assert_eq!(c.wire.counted(MLS_COMMIT_APPLY_FAILED), 0);
    let _ = commit_row_as(&w, "alice#2", rc.commit(), prev, vec![], 77).await;
    c.tick(0).await;
    assert_eq!(
        c.epoch().await,
        Some(e + 1),
        "her second device's row applies"
    );
}

/// W2: a KeyPackage whose row speaks for no party is never spent, and the
/// member is told its packages are wanted. Would catch: a pick that reads the
/// row's `sub` and never asks who signed it.
#[tokio::test]
async fn wire_a_voiceless_key_package_is_never_spent() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    let kp = b.wire.accept_invitation(&room(), NOW).await.unwrap();
    w.ledger.lock().unwrap().no_party.insert(kp.row.0);
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    let out = a.tick(0).await;
    assert_eq!(a.members().await, vec!["alice"]);
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_NOT_BY_MEMBER), 1);
    assert!(
        out.iter()
            .any(|o| matches!(o, MlsOut::KeyPackagesWanted { member, .. } if member == "bob")),
        "{out:?}"
    );
}

/// W3 (R27): an Add of a KeyPackage the row does not cite does not stand,
/// and changes nothing; the same message in a row citing the package
/// applies. Would catch: an Add checked against the door only, so a
/// committer could add a package no row names.
#[tokio::test]
async fn wire_an_add_of_an_uncited_key_package_does_not_stand() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let e = b.epoch().await.unwrap();
    let carol = w.node("carol", MlsVoice::Public).await;
    let kp = carol.wire.accept_invitation(&room(), NOW).await.unwrap();
    let message = match w.store().mls_key_package_message(&kp.row).await.unwrap() {
        MlsRead::Answer(Some(m)) => m,
        other => panic!("the package row reads {other:?}"),
    };
    let package = key_package_from_bytes(&message).unwrap();
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member("carol", package)
        .await
        .unwrap();
    let _ = commit_row_as(&w, "alice", rc.commit(), rc.prev().map(RowId), vec![], 77).await;
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(e), "bob applied nothing");
    assert_eq!(
        b.wire
            .counted(crate::rooms::mls::group::MLS_COMMIT_ADD_NOT_CITED),
        1
    );
    assert_eq!(b.wire.counted(MLS_COMMIT_APPLY_FAILED), 0);
    let _ = commit_row_as(
        &w,
        "alice",
        rc.commit(),
        rc.prev().map(RowId),
        vec![kp.row],
        77,
    )
    .await;
    b.tick(0).await;
    assert_eq!(
        b.epoch().await,
        Some(e + 1),
        "the row citing the package applies"
    );
}

/// W3 (R21): a message framed in the room's generation-1 group, in a row of
/// the generation-0 group, does not stand. Would catch: a group id read from
/// the message instead of derived from the row's `mls.gen`.
#[tokio::test]
async fn wire_a_message_for_gen_1_in_a_gen_0_row_does_not_stand() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let e = b.epoch().await.unwrap();
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let gen0 = GroupRef::Chat { room: room() }.group_id().unwrap();
    let gen1 = ciris_verify_core::edition2::room::mls_group_id(&room(), 1).unwrap();
    let mut msg = rc.commit().to_vec();
    let at = msg
        .windows(32)
        .position(|x| x == gen0)
        .expect("framed in gen 0");
    msg[at..at + 32].copy_from_slice(&gen1);
    let _ = commit_row_as(&w, "alice", &msg, rc.prev().map(RowId), vec![], 77).await;
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(e));
    assert_eq!(
        b.wire
            .counted(crate::store_port::mls::MLS_COMMIT_GROUP_MISMATCH),
        1
    );
}

/// W3 (R21): a 0x004D message in a row stating suite 61517 does not stand.
/// Would catch: a row's `mls.suite` never compared with its group's.
#[tokio::test]
async fn wire_a_0x004d_message_in_a_row_stating_61517_does_not_stand() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let e = b.epoch().await.unwrap();
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let _ = commit_row_as(
        &w,
        "alice",
        rc.commit(),
        rc.prev().map(RowId),
        vec![],
        61517,
    )
    .await;
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.epoch().await, Some(e));
    assert_eq!(
        b.wire
            .counted(crate::store_port::mls::MLS_COMMIT_SUITE_MISMATCH),
        1
    );
}

// ---- forks ------------------------------------------------------------------

/// Place `rc`, authored on `n`'s group by hand, as a Commit row, and tell the
/// group its row.
async fn place_by_hand(n: &Node, rc: &RoomCommit) -> RowId {
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let d = n.store.draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: member_of(&n.name).to_owned(),
            device: n.name.clone(),
            message: rc.commit().to_vec(),
            group: Some(gid),
            head: Some(head()),
            prev: rc.prev().map(RowId),
            further_prev: rc.further_prev().iter().copied().map(RowId).collect(),
            spends: vec![],
            suite: Some(77),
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

/// A Welcome row by hand: `from` seals `welcome` (MLS bytes) to `joiner`'s
/// device key, citing `commit`.
async fn welcome_by_hand(from: &Node, joiner: &Node, commit: RowId, welcome: &[u8]) -> RowId {
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let message = wrap_welcome(
        &joiner.secret.public_key(),
        &gid,
        member_of(&joiner.name),
        &commit.0,
        welcome,
    )
    .unwrap();
    let d = from.store.draft(Facts::Welcome(WelcomeRow {
        row: RowId([0; 32]),
        device: from.name.clone(),
        joiner: member_of(&joiner.name).to_owned(),
        commit,
        message,
    }));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    from.store.put(Arc::clone(&st), None).await.unwrap();
    from.store.id_of(&st).await.unwrap().unwrap().1
}

/// `member`'s last-resort KeyPackage (its material is kept after use), as
/// the store lists it.
async fn unspent_package(n: &Node, member: &str) -> KeyPackage {
    last_resort_package(n, member).await.0
}

/// [`unspent_package`], with its row.
async fn last_resort_package(n: &Node, member: &str) -> (KeyPackage, RowId) {
    let MlsRead::Answer(list) = n
        .store
        .mls_unspent_key_packages(&room(), member, MlsTrees::Unstated)
        .await
        .unwrap()
    else {
        panic!("the double answers");
    };
    list.iter()
        .map(|k| (key_package_from_bytes(&k.message).unwrap(), k.row))
        .find(|(p, _)| p.last_resort())
        .expect("a last-resort package")
}

/// Would catch: a held group this node follows (not stranded, on no line
/// that moved on without it, still a member) given up for a second Welcome.
/// Alice, a member, founds a second group under the room's group id, adds
/// bob's last-resort package and seals the Welcome to bob, citing her real
/// head; she also commits in the room's group. Bob keeps his group, is not
/// told `Joined`, and applies her Commit.
#[tokio::test]
async fn wire_a_held_group_followed_refuses_a_second_welcome() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let signer = mint_leaf_signer().unwrap();
    let p = crate::rooms::mls::test_support::pres("alice", &signer.to_public_vec());
    let second = RoomGroup::create(
        RoomState::new(Arc::new(MemoryRoomStateStore::new()) as Arc<dyn RoomStateStore>),
        &GroupRef::Chat { room: room() },
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>,
        &p,
        signer,
        4,
    )
    .await
    .unwrap();
    let rc2 = second
        .add_member("bob", unspent_package(&a, "bob").await)
        .await
        .unwrap();
    let cited = RowId(a.chat().await.unwrap().head_row().await.unwrap());
    welcome_by_hand(&a, &b, cited, rc2.welcome().unwrap()).await;
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let row = place_by_hand(&a, &rc).await;
    let mut out = b.tick(0).await;
    out.extend(b.tick(0).await);
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    let gb = b.chat().await.unwrap();
    assert!(gb.is_active().await);
    assert_eq!(gb.head_row().await, Some(row.0), "bob followed the Commit");
    let (e1, s1) = gb.stream_key_seed().await.unwrap();
    let (e2, s2) = a.chat().await.unwrap().stream_key_seed().await.unwrap();
    assert_eq!(
        (e1, s1.as_bytes()),
        (e2, s2.as_bytes()),
        "one group, one key"
    );
}

/// The world of `wire_a_standing_member_readds_a_stranded_members_leaf_on_request`
/// with bob, a joiner, as the stranded member, after enough epochs that his
/// own first Welcome cites a Commit his ledger no longer retains.
async fn bob_stranded(w: &World) -> (Node, Node) {
    let (a, mut o) = seated(w, &["bob", "dave"]).await;
    let d = o.pop().unwrap();
    let b = o.pop().unwrap();
    for _ in 0..DEFAULT_RETAINED_EPOCHS {
        let rc = a.chat().await.unwrap().rotate().await.unwrap();
        place_by_hand(&a, &rc).await;
        b.tick(0).await;
        d.tick(0).await;
    }
    let ra = a.chat().await.unwrap().rotate().await.unwrap();
    let rb = b.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&a, &ra).await;
    place_by_hand(&b, &rb).await;
    a.tick(0).await;
    b.tick(0).await;
    let fork_epoch = b.epoch().await.unwrap() - 1;
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    RoomState::new(Arc::clone(&b.kv) as Arc<dyn RoomStateStore>)
        .group_state_delete(&slot, fork_epoch)
        .await
        .unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["dave"]), 0)
        .await
        .unwrap();
    a.tick(2_000).await;
    let out = b.tick(2_000).await;
    assert!(
        out.iter()
            .any(|o| matches!(o, MlsOut::RejoinRequested { .. })),
        "{out:?}"
    );
    (a, b)
}

/// Would catch (F2): a Welcome that does not join destroying the group held.
/// After a restart, bob (stranded, asked to rejoin) reads his own first
/// Welcome again: it cites a Commit his ledger no longer retains and its
/// material was spent at his join. It joins nothing, and his group, its
/// sealed state and its epoch stay as they were; a real re-add then replaces
/// it.
#[tokio::test]
async fn wire_a_stranded_members_own_old_welcome_after_a_restart_leaves_its_group() {
    let w = world();
    let (_a, mut b) = bob_stranded(&w).await;
    let eb = b.epoch().await.unwrap();
    w.restart(&mut b, MlsVoice::Public).await;
    b.tick(4_000).await;
    b.tick(4_000).await;
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb), "the group bob holds is kept");
    // A restart reads it back from the sealed state.
    w.restart(&mut b, MlsVoice::Public).await;
    assert_eq!(b.epoch().await, Some(eb), "and so is its sealed state");
    // TODO(J11 item C): the re-add bob asks for (rejoin: a withdrawal and a
    // fresh package) replaces it; the witness returns with C.
}

/// Bob seated, then removed by alice's Commit: the group he holds is no
/// longer active, so it may give way to a Welcome that gives him a start (CC
/// pre16 5.1, the replace rule). Alice's removal Commit's row is returned.
async fn bob_removed(w: &World) -> (Node, Node, RowId) {
    let (a, mut o) = seated(w, &["bob"]).await;
    let b = o.pop().unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    a.tick(2_000).await;
    let out = b.tick(2_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    assert!(!b.chat().await.unwrap().is_active().await);
    let removal = w
        .commits()
        .into_iter()
        .find(|c| c.committer == "alice" && c.spends.is_empty() && c.prev.is_some())
        .expect("alice's removal")
        .row;
    (a, b, removal)
}

/// Would catch (F2): a Welcome sealed to a member's device key by a party
/// whose leaf has no vouch in the room replacing the group the member holds.
/// Mallory founds her own group under the room's group id, adds one of bob's
/// published KeyPackages, places that Commit's row and seals the Welcome to
/// bob citing it; bob (removed, so his group may give way) refuses it and
/// keeps his group.
#[tokio::test]
async fn wire_a_welcome_sealed_by_a_non_member_changes_nothing() {
    let w = world();
    let (_a, b, _removal) = bob_removed(&w).await;
    let eb = b.epoch().await.unwrap();
    let mallory = w.node("mallory", MlsVoice::Public).await;
    // Her own door reads her leaf as vouched; no node of the room holds a
    // vouch row for it.
    let signer = mint_leaf_signer().unwrap();
    let p = crate::rooms::mls::test_support::pres("mallory", &signer.to_public_vec());
    let mstore = RoomState::new(Arc::new(MemoryRoomStateStore::new()) as Arc<dyn RoomStateStore>);
    let mg = RoomGroup::create(
        mstore,
        &GroupRef::Chat { room: room() },
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>,
        &p,
        signer,
        4,
    )
    .await
    .unwrap();
    let kp = unspent_package(&b, "bob").await;
    let rc = mg.add_member("bob", kp).await.unwrap();
    let cited = commit_by_hand(&mallory, rc.commit(), None, vec![]).await;
    welcome_by_hand(&mallory, &b, cited, rc.welcome().unwrap()).await;
    let out = b.tick(4_000).await;
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
    assert_eq!(b.epoch().await, Some(eb), "bob's group is kept");
}

/// A founder's Add of `b` (from the package `b` placed when it accepted),
/// made by hand and placed by nobody: its Commit and Welcome bytes, and the
/// KeyPackage row it spends.
async fn add_by_hand(a: &Node, b: &Node) -> (RoomCommit, RowId) {
    let MlsRead::Answer(list) = b
        .store
        .mls_unspent_key_packages(&room(), &b.name, MlsTrees::Unstated)
        .await
        .unwrap()
    else {
        panic!("the double answers");
    };
    let first = list.first().expect("a package");
    let kp = key_package_from_bytes(&first.message).unwrap();
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member(&b.name, kp)
        .await
        .unwrap();
    (rc, first.row)
}

/// Would catch (R5): a Welcome row not signed by the committer of the Commit
/// it cites being opened. Alice's real Add of bob is placed under her name;
/// mallory places its Welcome citing it. Bob joins nothing and the refusal is
/// counted under its own name, for good.
#[tokio::test]
async fn wire_a_welcome_not_by_the_cited_committer_is_refused() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let mallory = w.node("mallory", MlsVoice::Public).await;
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand_spending(&a, rc.commit(), None, vec![], vec![kp]).await;
    welcome_by_hand(&mallory, &b, cited, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(b.wire.counted(MLS_WELCOME_NOT_BY_COMMITTER), 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
}

/// Would catch (R5): a GroupInfo signed by a leaf another member vouched
/// being taken from a row whose committer is someone else. Mallory relays
/// alice's real Add of bob as her own: she places its Commit row and its
/// Welcome row. The rows agree on their committer, but the leaf that signed
/// the GroupInfo is alice's, so bob's door refuses it under Verify's token.
#[tokio::test]
async fn wire_a_welcome_whose_group_info_leaf_another_member_vouched_is_refused() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let mallory = w.node("mallory", MlsVoice::Public).await;
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand_spending(&mallory, rc.commit(), None, vec![], vec![kp]).await;
    welcome_by_hand(&mallory, &b, cited, rc.welcome().unwrap()).await;
    let token = ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal::NotByMember.token();
    let before = TestDoor::counted(&w.door, token);
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(TestDoor::counted(&w.door, token), before + 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_NOT_BY_COMMITTER), 0);
}

/// Would catch (R5): a Welcome opened before the Commit it cites is listed.
/// Bob does not hold alice's Add row yet: her Welcome waits, counted once, and
/// joins nothing; when the row arrives, it joins.
#[tokio::test]
async fn wire_a_welcome_waits_for_the_commit_it_cites() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand_spending(&a, rc.commit(), None, vec![], vec![kp]).await;
    b.store.hidden.lock().unwrap().insert(cited.0);
    welcome_by_hand(&a, &b, cited, rc.welcome().unwrap()).await;
    for _ in 0..3 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(b.wire.counted(MLS_WELCOME_WAITS_COMMIT), 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 0);
    b.store.hidden.lock().unwrap().remove(&cited.0);
    let out = b.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
}

/// Would catch (F2): a Welcome that may replace the group held but does not
/// join destroying that group. Bob was removed, so his group may give way;
/// alice's Welcome row cites her removal Commit (a Commit by her), but what
/// it carries is mallory's Welcome, whose GroupInfo leaf no member vouched.
/// It is refused, and bob's group, its sealed state and its epoch stay as
/// they were.
#[tokio::test]
async fn wire_a_welcome_that_may_replace_but_does_not_join_keeps_the_group() {
    let w = world();
    let (a, b, deciding) = bob_removed(&w).await;
    let eb = b.epoch().await.unwrap();
    let signer = mint_leaf_signer().unwrap();
    let p = crate::rooms::mls::test_support::pres("mallory", &signer.to_public_vec());
    let mstore = RoomState::new(Arc::new(MemoryRoomStateStore::new()) as Arc<dyn RoomStateStore>);
    let mg = RoomGroup::create(
        mstore,
        &GroupRef::Chat { room: room() },
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>,
        &p,
        signer,
        4,
    )
    .await
    .unwrap();
    let kp = unspent_package(&b, "bob").await;
    let rc = mg.add_member("bob", kp).await.unwrap();
    welcome_by_hand(&a, &b, deciding, rc.welcome().unwrap()).await;
    let out = b.tick(4_000).await;
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb), "bob's group is kept");
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    assert!(
        RoomState::new(Arc::clone(&b.kv) as Arc<dyn RoomStateStore>)
            // The head pointer's slot.
            .group_state_get(&slot, u64::MAX)
            .await
            .unwrap()
            .is_some(),
        "and so is its sealed state"
    );
}

/// Would catch (Kernel 0.6.21 seam): a joiner's reading of the Commit its
/// Welcome cites needing the trees of that Commit's ancestors. Carol joined
/// at alice's second Add; stating only that Commit's tree, it stands for her
/// as reader, and not for a reader with no start.
#[tokio::test]
async fn wire_a_joiners_cited_commit_stands_for_it_on_its_own_tree() {
    let w = world();
    let (_a, o) = seated(&w, &["bob", "carol"]).await;
    let c = &o[1];
    let joined = w
        .welcomes()
        .into_iter()
        .find(|x| x.joiner == "carol")
        .expect("carol's Welcome")
        .commit;
    let members = c.chat().await.unwrap().stated_trees().await[&joined.0].clone();
    let mut st = MlsState::default();
    st.trees.insert(joined, members);
    let reads = |st: MlsState| async move {
        c.store
            .mls_branch_standing(&room(), &joined, MlsTrees::Stated(&st))
            .await
            .unwrap()
    };
    assert_eq!(reads(st.clone()).await, MlsRead::Answer(false), "no start");
    st.me = Some("carol".into());
    assert_eq!(reads(st).await, MlsRead::Answer(true), "carol's start");
}

/// Would catch (M13 item 3, W4 / R34): a Welcome joined though the Commit it
/// cites does not cite the joiner's KeyPackage. Alice's Add of bob is placed
/// citing no package; the Kernel's `welcome_counts` (through the store) says
/// it does not count, and bob refuses it for good and holds no group.
#[tokio::test]
async fn wire_a_welcome_whose_commit_cites_not_the_joiners_package_is_refused() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let (rc, _kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand(&a, rc.commit(), None, vec![]).await;
    welcome_by_hand(&a, &b, cited, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(b.wire.counted(MLS_WELCOME_DOES_NOT_COUNT), 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
}

/// Would catch (W4 / R34, CC 5.1 "the joiner is seated at that head"): a
/// Welcome joined by a member no roster head seats. The store's
/// `welcome_counts` says it does not count; bob refuses it for good and
/// holds no group.
#[tokio::test]
async fn wire_a_welcome_to_a_joiner_not_seated_at_the_cited_head_does_not_count() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand_spending(&a, rc.commit(), None, vec![], vec![kp]).await;
    welcome_by_hand(&a, &b, cited, rc.welcome().unwrap()).await;
    w.unseat("bob");
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(b.wire.counted(MLS_WELCOME_DOES_NOT_COUNT), 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
}

/// Would catch (W4 / R34, CC M11''): a Welcome joined into a tree carrying a
/// leaf whose vouch's withdrawal is in the cited Commit's past. Zed is added,
/// withdraws its vouch, and alice's Add of bob cites that withdrawal; bob's
/// door reads zed's vouch as ended at the cited Commit and refuses.
#[tokio::test]
async fn wire_a_welcome_into_a_tree_with_a_leaf_withdrawn_in_its_past_is_refused() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let zed = w.node("zed", MlsVoice::Public).await;
    let zkp = zed.wire.accept_invitation(&room(), NOW).await.unwrap();
    let zmsg = match w.store().mls_key_package_message(&zkp.row).await.unwrap() {
        MlsRead::Answer(Some(m)) => m,
        other => panic!("zed's package reads {other:?}"),
    };
    let zpackage = key_package_from_bytes(&zmsg).unwrap();
    let zpres = crate::rooms::mls::leaf::presentation_of(zpackage.leaf_node().credential())
        .expect("a presented vouch");
    let zvouch = w
        .store()
        .vouch_row(zpres.as_bytes())
        .expect("zed's vouch row");
    let rz = a
        .chat()
        .await
        .unwrap()
        .add_member("zed", zpackage)
        .await
        .unwrap();
    let row_z = place_by_hand(&a, &rz).await;
    let withdrawn = w.withdraw("zed", zvouch);
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited =
        commit_by_hand_spending(&a, rc.commit(), Some(row_z), vec![], vec![kp, withdrawn]).await;
    welcome_by_hand(&a, &b, cited, rc.welcome().unwrap()).await;
    let ended = TestDoor::counted(&w.door, MLS_LEAF_VOUCH_ENDED);
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(TestDoor::counted(&w.door, MLS_LEAF_VOUCH_ENDED), ended + 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
}

/// Would catch (M13 item 7): a Welcome joined into a tree carrying a leaf
/// whose vouch is not in force for the room at the joiner. Alice adds zed
/// (his vouch then read as in force), then bob; by the time bob reads his
/// Welcome, zed's vouch reads as another room's. Bob refuses it under
/// Verify's token and holds no group.
#[tokio::test]
async fn wire_a_welcome_into_a_tree_with_a_leaf_not_vouched_for_the_room_is_refused() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    let (zed_material, zed_kp) = crate::rooms::mls::test_support::t_mint("zed").unwrap();
    drop(zed_material);
    let zed_pres = crate::rooms::mls::leaf::presentation_of(zed_kp.leaf_node().credential())
        .expect("a presented vouch");
    let zed_key: [u8; 32] = zed_kp
        .leaf_node()
        .signature_key()
        .as_slice()
        .try_into()
        .unwrap();
    w.door.register(&zed_pres, spec("zed", &room(), zed_key));
    let rz = a
        .chat()
        .await
        .unwrap()
        .add_member("zed", zed_kp)
        .await
        .unwrap();
    let row_z = place_by_hand(&a, &rz).await;
    let (rc, kp) = add_by_hand(&a, &b).await;
    let cited = commit_by_hand_spending(&a, rc.commit(), Some(row_z), vec![], vec![kp]).await;
    welcome_by_hand(&a, &b, cited, rc.welcome().unwrap()).await;
    w.door
        .register(&zed_pres, spec("zed", &room_ref("another"), zed_key));
    let token = ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal::OtherRoom.token();
    let before = TestDoor::counted(&w.door, token);
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(b.chat().await.is_none(), "bob holds no group");
    assert_eq!(TestDoor::counted(&w.door, token), before + 1);
    assert_eq!(b.wire.counted(MLS_WELCOME_REFUSED), 1);
}

/// A Commit row by hand: `message` as `n` signs it, extending `prev` and
/// naming `further_prev` as decided against.
async fn commit_by_hand(
    n: &Node,
    message: &[u8],
    prev: Option<RowId>,
    further_prev: Vec<RowId>,
) -> RowId {
    commit_by_hand_spending(n, message, prev, further_prev, vec![]).await
}

/// [`commit_by_hand`], citing the KeyPackage rows `spends`.
async fn commit_by_hand_spending(
    n: &Node,
    message: &[u8],
    prev: Option<RowId>,
    further_prev: Vec<RowId>,
    spends: Vec<RowId>,
) -> RowId {
    let gid = GroupRef::Chat { room: room() }.group_id().unwrap();
    let d = n.store.draft(Facts::Commit(
        CommitRow {
            row: RowId([0; 32]),
            committer: member_of(&n.name).to_owned(),
            device: n.name.clone(),
            message: message.to_vec(),
            group: Some(gid),
            head: Some(head()),
            prev,
            further_prev,
            spends,
            suite: Some(77),
        },
        room(),
    ));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    n.store.put(Arc::clone(&st), None).await.unwrap();
    n.store.id_of(&st).await.unwrap().unwrap().1
}

/// Would catch (F3): a row nothing checked recorded as a fork (and named in
/// every later Commit's `further_prev`), or a made-up deciding row doing more
/// than tell the host once. Carol, seated, places a Commit under the room's
/// group id that no line of the group processes (her own group's), extending
/// a row bob applied, and a second row extending it that names bob's head as
/// decided against. Bob records no fork, keeps his group as it was, is told
/// `RejoinRequested` exactly once and nothing else, and his next Commit names
/// nothing in `further_prev`.
#[tokio::test]
async fn wire_rows_naming_a_made_up_fork_leave_a_member_following_its_group() {
    let w = world();
    let (_a, mut o) = seated(&w, &["bob", "carol"]).await;
    let c = o.pop().unwrap();
    let b = o.pop().unwrap();
    let gb = b.chat().await.unwrap();
    let applied: Vec<GRowId> = gb.stated_trees().await.into_keys().collect();
    let head_b = gb.head_row().await.expect("bob's head");
    let behind = applied
        .into_iter()
        .find(|r| *r != head_b)
        .expect("a row bob applied behind his head");
    let signer = mint_leaf_signer().unwrap();
    let p = crate::rooms::mls::test_support::pres("carol", &signer.to_public_vec());
    let own = RoomGroup::create(
        RoomState::new(Arc::new(MemoryRoomStateStore::new()) as Arc<dyn RoomStateStore>),
        &GroupRef::Chat { room: room() },
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>,
        &p,
        signer,
        4,
    )
    .await
    .unwrap();
    let made_up = own.rotate().await.unwrap();
    let g = commit_by_hand(&c, made_up.commit(), Some(RowId(behind)), vec![]).await;
    commit_by_hand(&c, made_up.commit(), Some(g), vec![RowId(head_b)]).await;
    let eb = gb.epoch().await;
    let mut out = b.tick(2_000).await;
    out.extend(b.tick(2_000).await);
    out.extend(b.tick(4_000).await);
    let g = GroupRef::Chat { room: room() };
    assert_eq!(
        out,
        vec![MlsOut::RejoinRequested { group: g }],
        "told once, nothing else"
    );
    assert_eq!(b.wire.counted(MLS_REJOIN_REQUESTED), 1);
    assert_eq!(gb.epoch().await, eb, "the group is as it was");
    assert_eq!(gb.head_row().await, Some(head_b));
    assert!(gb.is_active().await);
    assert!(gb.fork_heads().await.is_empty(), "no fork recorded");
    assert!(!gb.stranded().await);
    let next = gb.rotate().await.unwrap();
    assert!(next.further_prev().is_empty(), "{:?}", next.further_prev());
}

/// Would catch (F3, narrowed): a member asking to be re-added while the line
/// that moved on without it is merely pending, or not asking when it cannot
/// follow that line itself. Alice and bob fork; bob does not hold alice's
/// branch while he commits past the retained window, so the fork point's
/// state is gone. Alice's next Commit extends her branch and names bob's as
/// decided against. While bob does not hold her branch's first row, he is
/// told nothing; once he holds it (refused: its fork point is gone), he is
/// told `RejoinRequested` exactly once, and his group is otherwise unchanged.
#[tokio::test]
async fn wire_a_line_past_the_retained_window_asks_once_and_a_pending_one_never() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let ra = a.chat().await.unwrap().rotate().await.unwrap();
    let rb = b.chat().await.unwrap().rotate().await.unwrap();
    let row_a = place_by_hand(&a, &ra).await;
    b.store.hidden.lock().unwrap().insert(row_a.0);
    let row_b = place_by_hand(b, &rb).await;
    a.tick(0).await;
    assert_eq!(a.chat().await.unwrap().fork_heads().await, vec![row_b.0]);
    b.tick(0).await;
    for _ in 0..=DEFAULT_RETAINED_EPOCHS {
        let rc = b.chat().await.unwrap().rotate().await.unwrap();
        place_by_hand(b, &rc).await;
        b.tick(0).await;
    }
    let deciding = a.chat().await.unwrap().rotate().await.unwrap();
    assert_eq!(deciding.prev(), Some(row_a.0));
    assert_eq!(deciding.further_prev(), [row_b.0]);
    place_by_hand(&a, &deciding).await;
    let gb = b.chat().await.unwrap();
    let eb = gb.epoch().await;
    let head_b = gb.head_row().await;
    // Pending: bob holds the deciding row but not the branch it extends.
    let mut out = b.tick(2_000).await;
    out.extend(b.tick(2_000).await);
    assert!(
        !out.iter()
            .any(|o| matches!(o, MlsOut::RejoinRequested { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_REJOIN_REQUESTED), 0);
    // Held: the branch's first row cannot be read at bob.
    b.store.hidden.lock().unwrap().remove(&row_a.0);
    let mut out = b.tick(2_000).await;
    out.extend(b.tick(2_000).await);
    out.extend(b.tick(4_000).await);
    let g = GroupRef::Chat { room: room() };
    assert_eq!(
        out,
        vec![MlsOut::RejoinRequested { group: g }],
        "told once, nothing else"
    );
    assert_eq!(b.wire.counted(MLS_REJOIN_REQUESTED), 1);
    assert_eq!(gb.epoch().await, eb, "the group is as it was");
    assert_eq!(gb.head_row().await, head_b);
    assert!(gb.is_active().await);
    assert!(gb.fork_heads().await.is_empty(), "no fork recorded");
    assert!(!gb.stranded().await);
}

/// Would catch (F4): a Commit whose leaf's vouch has not reached this node
/// refused for good. Alice renews her leaf; bob holds the Update before the
/// vouch row. He does not apply it, and applies it once the vouch arrives.
#[tokio::test]
async fn wire_a_commit_whose_vouch_arrives_later_is_applied_when_it_arrives() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    a.wire
        .note_roster(&room(), roster("alice", &[], &[]), 0)
        .await
        .unwrap();
    let vouches = |w: &World| -> HashSet<[u8; 32]> {
        w.ledger
            .lock()
            .unwrap()
            .held
            .iter()
            .filter(|(_, f)| matches!(f, Facts::Vouch { .. }))
            .map(|(r, _)| *r)
            .collect()
    };
    let before = vouches(&w);
    let at = NOW + VOUCH_MAX_TERM_MS / 2;
    w.set_now(at);
    let e0 = a.epoch().await.unwrap();
    a.wire.on_tick(0, at).await;
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 1);
    let fresh: Vec<[u8; 32]> = vouches(&w).difference(&before).copied().collect();
    let [fresh] = fresh.as_slice() else {
        panic!("one vouch row: {fresh:?}")
    };
    b.store.hidden.lock().unwrap().insert(*fresh);
    b.wire.on_tick(0, at).await;
    assert_eq!(b.epoch().await, Some(e0), "not applied without its vouch");
    assert_eq!(b.wire.counted(MLS_COMMIT_WANTS_VOUCH), 1);
    assert_eq!(b.wire.counted(MLS_COMMIT_APPLY_FAILED), 0);
    b.store.hidden.lock().unwrap().remove(fresh);
    b.wire.on_tick(0, at).await;
    assert_eq!(
        b.epoch().await,
        Some(e0 + 1),
        "applied once the vouch arrives"
    );
}

/// Alice, bob and (unless `with_carol` is false) a carol who accepted her
/// seat but is not in the group yet; alice adds carol at [`NOW`].
async fn alice_adds_carol(w: &World) -> (Node, Vec<Node>, Node, u64) {
    let (a, o) = seated(w, &["bob"]).await;
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    let e0 = o[0].epoch().await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    assert_eq!(a.epoch().await, Some(e0 + 1), "alice added carol");
    (a, o, c, e0)
}

/// Would catch (F4, CC M11″): a vouch's withdrawal read as held instead of
/// in the past of the Commit being applied. Alice adds carol while her vouch
/// is in force, then withdraws that vouch; bob holds the withdrawal before he
/// reads the Commit. It is not in the Commit's past: bob applies it, and the
/// door refuses nothing.
#[tokio::test]
async fn wire_a_withdrawal_not_in_a_commits_past_leaves_it_applied() {
    let w = world();
    let (_a, o, _c, e0) = alice_adds_carol(&w).await;
    let b = &o[0];
    w.withdraw("alice", w.last_vouch_of("alice"));
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(w.door.counted(MLS_LEAF_VOUCH_ENDED), 0, "nothing refused");
    assert_eq!(
        b.epoch().await,
        Some(e0 + 1),
        "applied: the withdrawal is not in its past"
    );
}

/// Would catch (F4, CC M11″): a vouch's term read at the reader's clock
/// instead of at the Commit's own instant. Alice adds carol at NOW and renews
/// her leaf at half term; bob, offline until after her first vouch's term
/// ran out, reads both. Both apply.
#[tokio::test]
async fn wire_a_commit_read_after_its_vouchs_term_applies_at_its_own_instant() {
    let w = world();
    let (a, o, _c, e0) = alice_adds_carol(&w).await;
    let b = &o[0];
    let half = NOW + VOUCH_MAX_TERM_MS / 2;
    w.set_now(half);
    a.wire.on_tick(0, half).await;
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 1);
    assert_eq!(a.epoch().await, Some(e0 + 2));
    let late = NOW + VOUCH_MAX_TERM_MS + 1;
    w.set_now(late);
    b.wire.on_tick(0, late).await;
    b.wire.on_tick(0, late).await;
    assert_eq!(w.door.counted(MLS_LEAF_VOUCH_ENDED), 0, "nothing refused");
    assert!(
        b.epoch().await >= Some(e0 + 2),
        "both applied: {:?}",
        b.epoch().await
    );
}

/// Would catch (CC M11″, the converse): a Commit with a vouch's withdrawal
/// in its causal past standing while its tree still carries that leaf. Carol
/// withdraws her vouch; alice's next Commit cites the withdrawal and keeps
/// carol's leaf. Bob does not apply it, the door refuses nothing, and it is
/// counted once under its own name.
#[tokio::test]
async fn wire_a_commit_whose_past_withdraws_a_leaf_it_keeps_is_not_applied() {
    let w = world();
    let (a, o) = seated(&w, &["bob", "carol"]).await;
    let b = &o[0];
    let e0 = b.epoch().await.unwrap();
    let ga = a.chat().await.unwrap();
    let prev = RowId(ga.head_row().await.expect("alice's head"));
    let wc = w.withdraw("carol", w.last_vouch_of("carol"));
    let rc = ga.rotate().await.unwrap();
    commit_by_hand_spending(&a, rc.commit(), Some(prev), vec![], vec![wc]).await;
    for _ in 0..3 {
        b.tick(0).await;
    }
    assert_eq!(b.epoch().await, Some(e0), "not applied");
    assert_eq!(b.wire.counted(MLS_COMMIT_CARRIES_ENDED_LEAF), 1);
    assert_eq!(w.door.counted(MLS_LEAF_REFUSED), 0, "not a refusal");
}

/// The vouch rows the ledger holds.
fn vouch_rows(w: &World) -> usize {
    w.ledger
        .lock()
        .unwrap()
        .held
        .values()
        .filter(|f| matches!(f, Facts::Vouch { .. }))
        .count()
}

/// Would catch (F6): a renewal that cannot be made placing a vouch row on
/// every timer round. Alice's head Commit is not placed (its put waits); at
/// half term, twenty timer rounds place no vouch row.
#[tokio::test]
async fn wire_a_renewal_waiting_on_its_head_places_no_vouch_row() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    w.ledger.lock().unwrap().wait_commits = usize::MAX;
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    a.tick(2_000).await;
    assert!(
        !a.chat().await.unwrap().head_placed().await,
        "the head waits"
    );
    let before = vouch_rows(&w);
    let at = NOW + VOUCH_MAX_TERM_MS / 2;
    w.set_now(at);
    for i in 0..20u64 {
        a.wire.on_timer(2_000 + i * 250, at + i * 250).await;
    }
    assert_eq!(vouch_rows(&w), before, "no vouch row while the head waits");
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWAL_WAITS_HEAD), 1);
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 0);
}

/// Would catch (F6): a renewal that fails after its vouch row is placed
/// placing another on every timer round. Alice's door cannot read her own
/// fresh vouch, so the Update is refused: one vouch row is placed, each try
/// after it waits a doubling backoff and reuses that vouch.
#[tokio::test]
async fn wire_a_failed_renewal_backs_off_and_places_one_vouch_row() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    a.wire
        .note_roster(&room(), roster("alice", &[], &[]), 0)
        .await
        .unwrap();
    a.store
        .hide_own_vouches
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let before = vouch_rows(&w);
    let at = NOW + VOUCH_MAX_TERM_MS / 2;
    w.set_now(at);
    // 40 rounds a quarter second apart: ten seconds of the world clock.
    for i in 0..40u64 {
        a.wire.on_timer(i * 250, at + i * 250).await;
    }
    assert_eq!(vouch_rows(&w), before + 1, "one vouch row for every try");
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 0);
    // Tries at 0, 1 s, 3 s, 7 s: backoffs of 1, 2 and 4 seconds.
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWAL_FAILED), 4);
}

/// Would catch (F10): a private room's joiner whose room key record is not held
/// yet charged to its KeyPackages (failed, never tried again). The join waits
/// without failing a package, and goes ahead once the store holds the record.
#[tokio::test]
async fn wire_a_private_joiner_waits_for_its_key_record_and_joins_once_it_is_held() {
    let w = world();
    let voice = MlsVoice::Private(RowId([0x77; 32]));
    let a = w.node("alice", voice).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", voice).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    w.no_key_record("bob");
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    a.tick(4_000).await;
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 0);
    assert!(a.wire.counted(MLS_JOIN_WAITS_WELCOME_KEY) >= 1);
    assert!(b.chat().await.is_none(), "no Welcome without a key");
    w.key_record("bob", &b.secret);
    a.tick(8_000).await;
    let out = b.tick(8_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
}

/// Would catch (F13): materials past the bound dropped in key order, which
/// can take the newest spent package's material while its Welcome is on its
/// way. Key order here is the reverse of mint order; the oldest go.
#[tokio::test]
async fn wire_materials_past_the_bound_are_dropped_oldest_first() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    let n = MLS_KP_MATERIAL_MAX + 4;
    for i in 0..n {
        let row = RowId([u8::try_from(n - i).unwrap(); 32]);
        let at = 1_000 + u64::try_from(i).unwrap();
        a.kv.put(
            NS_KP,
            &kp_key(&room(), &row),
            &material_blob(false, at, b"m"),
        )
        .await
        .unwrap();
    }
    a.wire.prune_materials(&room(), &[]).await;
    let prefix = kp_key(&room(), &RowId([0; 32]));
    let left = a.kv.list(NS_KP, &prefix[..=room().len()]).await.unwrap();
    assert_eq!(left.len(), MLS_KP_MATERIAL_MAX);
    assert!(
        left.iter()
            .all(|(_, b)| material_read(b).is_some_and(|(_, at, _)| at >= 1_004)),
        "the four oldest were dropped"
    );
}

/// Would catch (F12): a package that only waited counted as passed over
/// (`mls_key_package_next_tried`). Every package of bob's waits on his
/// leaf's vouch: none is passed over.
#[tokio::test]
async fn wire_packages_that_only_wait_are_not_counted_as_passed_over() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    {
        let mut rt = b.wire.rt.lock().await;
        for _ in 0..2 {
            b.wire
                .mint_package(&mut rt, &room(), false, NOW, None)
                .await
                .unwrap();
        }
    }
    let MlsRead::Answer(list) = a
        .store
        .mls_unspent_key_packages(&room(), "bob", MlsTrees::Unstated)
        .await
        .unwrap()
    else {
        panic!("the double answers")
    };
    assert!(list.len() >= 2, "bob has packages to try: {}", list.len());
    let kp = key_package_from_bytes(&list[0].message).unwrap();
    let p = presentation_of(kp.leaf_node().credential()).unwrap();
    w.door.wait_on(&p);
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    assert!(
        a.wire.counted(MLS_KEY_PACKAGE_VOUCH_WAITING) >= 2,
        "two or more waited"
    );
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_NEXT_TRIED), 0);
}

/// Would catch (F12): a last resort served over ordinary packages that
/// failed in an earlier pick counted as served plainly.
#[tokio::test]
async fn wire_a_last_resort_served_over_earlier_failures_is_counted_so() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let b = w.node("bob", MlsVoice::Public).await;
    let kem = Some(b.secret.public_key().as_bytes().to_vec());
    publish(&w, "bob", vec![1], kem).await;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_FAILED_AT_USE), 1);
    {
        let mut rt = b.wire.rt.lock().await;
        b.wire
            .mint_package(&mut rt, &room(), true, NOW, None)
            .await
            .unwrap();
    }
    a.tick(0).await;
    assert_eq!(
        a.wire
            .counted(MLS_KEY_PACKAGE_LAST_RESORT_SERVED_OVER_FAILED),
        1
    );
    assert_eq!(a.wire.counted(MLS_KEY_PACKAGE_LAST_RESORT_SERVED), 0);
}

/// Would catch (F12): a room round that ended on an error counted nowhere.
/// Alice's sealed store fails once on the ledger as her removal Commit is
/// authored; the round is counted failed.
#[tokio::test]
async fn wire_a_failed_room_round_is_counted() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    a.kv.fail_put_once_after(&LEDGER_KEY, 0);
    a.tick(2_000).await;
    a.kv.disarm_puts();
    assert!(a.wire.counted(MLS_ROOM_ROUND_FAILED) >= 1);
}

/// Would catch (F1): a Commit whose row is recorded but whose mark did not
/// finish never being marked placed (every later Commit then waits on it).
/// The mark's sealed write fails once; the next round finishes it, and the
/// host hears of the epoch only then.
#[tokio::test]
async fn wire_a_commit_whose_mark_failed_is_marked_placed_on_the_next_round() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let _b = o.pop().unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    // The authoring writes the ledger once; the mark is the next write.
    a.kv.fail_put_once_after(&LEDGER_KEY, 1);
    let out = a.tick(2_000).await;
    let g = a.chat().await.unwrap();
    assert_eq!(g.unplaced_commits().await.len(), 1, "the mark failed");
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Epoch { .. })),
        "no epoch is told before its Commit is placed: {out:?}"
    );
    let out = a.tick(2_000).await;
    assert!(g.unplaced_commits().await.is_empty(), "placed on replay");
    assert!(g.head_row().await.is_some());
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Epoch { .. })),
        "{out:?}"
    );
}

/// Would catch (F8): the host told an epoch whose Commit the store has not
/// taken. The Commit's put waits; nothing is told until it is placed.
#[tokio::test]
async fn wire_an_epoch_is_told_only_once_its_commit_is_placed() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    w.ledger.lock().unwrap().wait_commits = 1;
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    let out = a.tick(2_000).await;
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Epoch { .. })),
        "{out:?}"
    );
    let out = a.tick(2_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Epoch { .. })),
        "{out:?}"
    );
}

/// Would catch (F9): a join whose cited row was not recorded with it. The
/// joined group's ledger write after the join fails once; the group still
/// holds the cited Commit as its head, so its next Commit names it.
#[tokio::test]
async fn wire_a_join_records_its_cited_commit_with_the_group() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let add = w.commits().pop().unwrap().row;
    // The join's own ledger write succeeds; any second one fails once.
    b.kv.fail_put_once_after(&LEDGER_KEY, 1);
    let out = b.tick(0).await;
    b.kv.disarm_puts();
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.chat().await.unwrap().head_row().await, Some(add.0));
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
        MLS_ADD_WAITS_ROSTER_HEADS,
        MLS_COMMIT_WAITS_ROSTER_HEADS,
        MLS_COMMIT_WAITS_ROSTER_VERSIONS,
        MLS_COMMIT_WAITS_ROSTER_READ,
        MLS_COMMIT_PUT_REFUSED,
        MLS_COMMIT_APPLY_FAILED,
        MLS_COMMIT_WAITS_PREV,
        MLS_WIRE_STORE_UNAVAILABLE,
        MLS_KEY_PACKAGE_MATERIAL_DROPPED,
        MLS_GROUP_LEFT,
        MLS_READD_REQUESTED,
        MLS_COMMIT_WAITS_ENDS,
        MLS_COMMIT_OWN_LEAF_ENDED,
        MLS_ENDED_LEAF_REMOVED,
        MLS_ASK_ANSWERED,
        MLS_ASK_NO_KEY_PACKAGE,
        MLS_ASK_PLACED,
        MLS_ASK_PUT_NOT_KEPT,
        MLS_ASK_WAITS_ANSWER,
        MLS_ASK_WAITS_SEAT,
        MLS_STRANDED_GROUP_REPLACED,
        MLS_WELCOME_REFUSED,
        MLS_COMMIT_WAITS_LEAF,
        MLS_COMMIT_WANTS_VOUCH,
        MLS_COMMIT_APPLY_DEFERRED,
        MLS_VOUCH_RENEWAL_FAILED,
        MLS_VOUCH_RENEWAL_WAITS_HEAD,
        MLS_JOIN_WAITS_WELCOME_KEY,
        MLS_VOUCH_PUT_NOT_KEPT,
        MLS_KEY_PACKAGE_PUT_NOT_KEPT,
        MLS_WELCOME_PUT_NOT_KEPT,
        MLS_ROOM_ROUND_FAILED,
        MLS_COMMIT_PUT_WAITS,
        MLS_WELCOME_WAITS_COMMIT,
        MLS_WELCOME_NO_START,
        MLS_WELCOME_WAITS_START,
        MLS_WELCOME_WAITS_PREV,
        MLS_WELCOME_NOT_BY_COMMITTER,
        MLS_COMMIT_CARRIES_ENDED_LEAF,
        MLS_JOIN_ROW_PLACED,
        MLS_JOIN_ROW_NOT_PLACED,
        MLS_JOIN_ROW_MARK_DROPPED,
        MLS_WELCOME_SECOND_START,
        MLS_FOREIGN_LINE,
        MLS_SENDS_RELEASED,
    ];
    let set: HashSet<_> = all.iter().collect();
    assert_eq!(set.len(), all.len());
}

// ---- a device's start (CC v1.0-rc23-pre16 5.1) ------------------------------

/// The join rows `member` placed: (KeyPackage row, the Commit it cites), in
/// the store's order.
fn join_rows(w: &World, member: &str) -> Vec<(RowId, RowId)> {
    let l = w.ledger.lock().unwrap();
    l.order
        .iter()
        .filter_map(|r| match &l.held[r] {
            Facts::Kp(k, _, Some(c)) if k.member == member => Some((RowId(*r), *c)),
            _ => None,
        })
        .collect()
}

/// The rows `member` placed, in the store's order.
fn rows_by(w: &World, member: &str) -> Vec<RowId> {
    let l = w.ledger.lock().unwrap();
    l.order
        .iter()
        .filter(|r| match &l.held[*r] {
            Facts::Kp(k, ..) => k.member == member,
            Facts::Commit(c, _) => c.committer == member,
            Facts::Welcome(x) => x.device == member,
            Facts::Vouch { iss, .. }
            | Facts::Withdraw { iss, .. }
            | Facts::Revoke { by: iss, .. } => iss == member,
        })
        .map(|r| RowId(*r))
        .collect()
}

/// Would catch: a device that joins from a Welcome placing no join row, one
/// that names anything but the joined Commit, more than one, or one that
/// comes after another row of its in the room (CC pre16 5.1: a fresh
/// KeyPackage naming the joined Commit, in the same round, before anything
/// else). Never an Update Commit.
#[tokio::test]
async fn wire_a_joiner_places_one_join_row_naming_its_joined_commit_first() {
    let w = world();
    let (_a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let joined = w
        .welcomes()
        .into_iter()
        .find(|x| x.joiner == "bob")
        .expect("bob's Welcome")
        .commit;
    let rows = join_rows(&w, "bob");
    assert_eq!(rows.len(), 1, "one join row: {rows:?}");
    assert_eq!(rows[0].1, joined, "it names the joined Commit");
    assert_eq!(b.wire.counted(MLS_JOIN_ROW_PLACED), 1);
    // Bob's rows after the join: the join row comes first.
    let mine = rows_by(&w, "bob");
    let at = mine.iter().position(|r| *r == rows[0].0).unwrap();
    let pkg = w
        .commits()
        .into_iter()
        .find(|c| c.row == joined)
        .unwrap()
        .spends[0];
    let joined_from = mine.iter().position(|r| *r == pkg).unwrap();
    assert_eq!(at, joined_from + 1, "nothing of bob's between: {mine:?}");
    assert!(
        !w.commits().iter().any(|c| c.committer == "bob"),
        "never an Update Commit"
    );
}

/// Would catch: a join row owed at a stop never placed, or placed twice (CC
/// pre16 5.1: a persisted mark lasts until the row is placed). Bob's join
/// row waits at the store; he restarts; his first round places it, once, and
/// he still reads from his start.
#[tokio::test]
async fn wire_a_join_row_owed_at_a_restart_is_placed_once_and_the_start_still_reads() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let mut b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    // Both tries of the join round wait: at the adopt, and first in the
    // room's round.
    w.ledger.lock().unwrap().wait_packages = 2;
    let out = b.tick(0).await;
    assert!(out.iter().any(|o| matches!(o, MlsOut::Joined { .. })));
    assert_eq!(b.wire.counted(MLS_JOIN_ROW_NOT_PLACED), 2);
    assert!(join_rows(&w, "bob").is_empty(), "it waited");
    w.restart(&mut b, MlsVoice::Public).await;
    b.tick(0).await;
    b.tick(0).await;
    assert_eq!(b.wire.counted(MLS_JOIN_ROW_PLACED), 1);
    let rows = join_rows(&w, "bob");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let welcome = w.welcome_of("bob");
    assert_eq!(rows[0].1, welcome.commit);
    let mut st = MlsState::default();
    for (row, m) in b.chat().await.unwrap().stated_trees().await {
        st.trees.insert(RowId(row), m);
    }
    st.me = Some("bob".into());
    assert_eq!(
        b.store
            .mls_welcome_starts(&room(), MlsGroupSel::Chat, &welcome, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        MlsRead::Answer(true),
        "bob's Welcome still gives him his start (Acknowledged)"
    );
    assert_eq!(
        b.store
            .mls_branch_standing(&room(), &welcome.commit, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        MlsRead::Answer(true)
    );
}

/// Would catch: a Welcome that answers no ask, read after the join row,
/// replacing the group (CC pre16 5.1: no start). Bob joined and placed his
/// join row; alice removes him, then adds him again by hand from one of his
/// packages with no ask of his. The Welcome is kept and not applied, counted
/// once; his group is untouched.
#[tokio::test]
async fn wire_a_welcome_after_the_join_row_that_answers_no_ask_gives_no_start() {
    let w = world();
    let (a, b, _removal) = bob_removed(&w).await;
    let eb = b.epoch().await.unwrap();
    let (kp, kp_row) = last_resort_package(&b, "bob").await;
    let rc = a.chat().await.unwrap().add_member("bob", kp).await.unwrap();
    let row = commit_by_hand_spending(
        &a,
        rc.commit(),
        rc.prev().map(RowId),
        rc.further_prev().iter().copied().map(RowId).collect(),
        vec![kp_row],
    )
    .await;
    welcome_by_hand(&a, &b, row, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = b.tick(4_000).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(b.wire.counted(MLS_WELCOME_NO_START), 1, "counted once");
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb), "bob's group is untouched");
}

/// Would catch: a Welcome's group applied before the device holds the rows
/// its cited Commit names in `prev` (CC pre16 5.1, the device's wait: a wait,
/// never a refusal). Carol does not hold alice's Add of bob, which alice's
/// Add of carol names; carol's Welcome waits, counted once, and she sends
/// nothing; once the row arrives, she joins.
#[tokio::test]
async fn wire_a_welcome_whose_commit_names_an_unheld_prev_waits_until_it_is_held() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let cited = w
        .welcomes()
        .into_iter()
        .find(|x| x.joiner == "carol")
        .expect("carol's Welcome")
        .commit;
    let prev = w
        .commits()
        .into_iter()
        .find(|x| x.row == cited)
        .unwrap()
        .prev
        .expect("alice's Add of carol extends her Add of bob");
    c.store.hidden.lock().unwrap().insert(prev.0);
    let sent = rows_by(&w, "carol").len();
    for _ in 0..3 {
        let out = c.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert!(c.chat().await.is_none(), "carol holds no group");
    assert_eq!(c.wire.counted(MLS_WELCOME_WAITS_PREV), 1, "counted once");
    assert_eq!(c.wire.counted(MLS_WELCOME_REFUSED), 0, "never a refusal");
    assert_eq!(rows_by(&w, "carol").len(), sent, "she sends nothing");
    c.store.hidden.lock().unwrap().remove(&prev.0);
    let out = c.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
}

/// Would catch: an adder putting into an Add a package that still waits on
/// the row it cites. Carol's only package cites a row alice does not hold:
/// alice lists none, makes no Add and counts it; once she holds the row, she
/// adds carol from it.
#[tokio::test]
async fn wire_an_adder_does_not_pick_a_package_waiting_on_its_cited_row() {
    let w = world();
    let (a, _o) = seated(&w, &[]).await;
    let c = w.node("carol", MlsVoice::Public).await;
    let cited = w.withdraw("carol", [7; 32]);
    a.store.hidden.lock().unwrap().insert(cited.0);
    {
        let mut rt = c.wire.rt.lock().await;
        c.wire
            .mint_package(&mut rt, &room(), false, NOW, Some(cited))
            .await
            .unwrap();
    }
    let before = w.commits().len();
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    a.tick(0).await;
    assert_eq!(w.commits().len(), before, "no Add");
    assert_eq!(a.wire.counted(MLS_ADD_NO_USABLE_KEY_PACKAGE), 1);
    a.store.hidden.lock().unwrap().remove(&cited.0);
    a.tick(0).await;
    assert_eq!(w.commits().len(), before + 1, "the Add, once it is held");
}

/// Would catch (review, Mallory A): a member's forged line swapping the group
/// of a member that follows its own. Mallory, a member, founds her own group
/// under the room's group id with her vouched leaf, adds one of bob's
/// packages, and places the Commit D naming a `prev` no one holds and bob's
/// head in `further_prev`, with a Welcome to bob citing D. Bob follows his
/// group: it is untouched (CC pre16 5.1, the replace rule), and D waits at
/// bob exactly as it waits at alice.
#[tokio::test]
async fn wire_a_forged_line_naming_a_following_members_head_leaves_its_group() {
    let w = world();
    let (a, o) = seated(&w, &["bob", "mallory"]).await;
    let (b, m) = (&o[0], &o[1]);
    let eb = b.epoch().await.unwrap();
    let bob_head = RowId(b.chat().await.unwrap().head_row().await.unwrap());
    let leaf = m
        .wire
        .rt
        .lock()
        .await
        .rooms
        .get(&room())
        .and_then(|r| r.leaf.clone())
        .expect("mallory's leaf");
    let mstore = RoomState::new(Arc::new(MemoryRoomStateStore::new()) as Arc<dyn RoomStateStore>);
    let mg = RoomGroup::create(
        mstore,
        &GroupRef::Chat { room: room() },
        Arc::clone(&w.door) as Arc<dyn LeafDoorPort>,
        &leaf.presentation,
        leaf.signer,
        4,
    )
    .await
    .unwrap();
    let (kp, kp_row) = last_resort_package(b, "bob").await;
    let rc = mg.add_member("bob", kp).await.unwrap();
    let d = commit_by_hand_spending(
        m,
        rc.commit(),
        Some(RowId([0xEE; 32])),
        vec![bob_head],
        vec![kp_row],
    )
    .await;
    welcome_by_hand(m, b, d, rc.welcome().unwrap()).await;
    let wa = a.wire.counted(MLS_COMMIT_WAITS_PREV);
    let wb = b.wire.counted(MLS_COMMIT_WAITS_PREV);
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
        a.tick(0).await;
    }
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb), "bob's group is untouched");
    assert_eq!(b.chat().await.unwrap().head_row().await, Some(bob_head.0));
    assert!(b.wire.counted(MLS_COMMIT_WAITS_PREV) > wb, "D waits at bob");
    assert_eq!(
        b.wire.counted(MLS_COMMIT_WAITS_PREV) - wb,
        a.wire.counted(MLS_COMMIT_WAITS_PREV) - wa,
        "as it waits at alice"
    );
}

// ---- the narrowed second start (CC v1.0-rc23-pre16 5.1) -----------------------

/// Would catch: a device's sends held on an honest join (only a second start
/// or a foreign line holds them). Bob joins a quiet room last: he is told no
/// fork, his sends are not held, and his Commit duties run at once (he
/// commits the removal his roster asks for).
#[tokio::test]
async fn wire_an_honest_join_into_a_quiet_room_sends_at_once() {
    let w = world();
    let (_a, o) = seated(&w, &["dave", "bob"]).await;
    let b = &o[1];
    assert_eq!(b.chat().await.unwrap().sends_held().await, None);
    assert_eq!(b.wire.counted(MLS_WELCOME_SECOND_START), 0);
    assert_eq!(b.wire.counted(MLS_FOREIGN_LINE), 0);
    let by_bob = |w: &World| w.commits().iter().filter(|c| c.committer == "bob").count();
    let before = by_bob(&w);
    b.wire
        .note_roster(&room(), roster("bob", &[], &["dave"]), 0)
        .await
        .unwrap();
    b.tick(2_000).await;
    assert_eq!(by_bob(&w), before + 1, "bob commits the removal");
}

/// Would catch: a device that reads two Welcomes which each give it a start
/// before its join row adopting both (a swap), neither, or not telling the
/// host. Alice and dave each add bob on the same parent (dave has not read
/// alice's Add); bob reads both in one round. Both cited Commits' prev rows
/// are held and neither is named by another's Commit, so the store's order
/// decides: he adopts alice's, places one join row for it, holds his sends,
/// and is told once; dave's stays unread.
#[tokio::test]
async fn wire_a_second_start_in_the_window_adopts_one_and_tells_the_host_once() {
    let w = world();
    let (a, o) = seated(&w, &["dave"]).await;
    let d = &o[0];
    let b = w.node("bob", MlsVoice::Public).await;
    b.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let alices = w.welcome_of("bob");
    d.store.hidden.lock().unwrap().insert(alices.commit.0);
    d.store.hidden.lock().unwrap().insert(alices.row.0);
    d.wire
        .note_roster(&room(), roster("dave", &["bob"], &[]), 0)
        .await
        .unwrap();
    d.tick(0).await;
    assert_eq!(
        w.welcomes().iter().filter(|x| x.joiner == "bob").count(),
        2,
        "two Welcomes for bob"
    );
    let mut told = Vec::new();
    for _ in 0..2 {
        told.extend(
            b.tick(0)
                .await
                .into_iter()
                .filter(|o| matches!(o, MlsOut::StartsForked { .. })),
        );
    }
    assert_eq!(
        told,
        vec![MlsOut::StartsForked {
            group: GroupRef::Chat { room: room() },
            cause: StartsForkedCause::SecondStart,
        }],
        "told once"
    );
    assert_eq!(b.wire.counted(MLS_WELCOME_SECOND_START), 1);
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(
        b.chat().await.unwrap().head_row().await,
        Some(alices.commit.0),
        "alice's, first in the store's order"
    );
    assert!(b.chat().await.unwrap().sends_held().await.is_some());
    let rows = join_rows(&w, "bob");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1, alices.commit);
}

/// Would catch: a device holding Commits of its group by another committer
/// off its line, that it cannot open, going on sending; told more than once;
/// or never released. Carol joins at alice's Add; dave, not having read it,
/// commits on the same parent. Carol holds dave's Commit, which neither
/// descends from her start nor lies in its past: she is told once and holds
/// her sends (no call key). Alice decides the fork on her line; carol
/// applies that Commit, by another committer, and her sends are released.
#[tokio::test]
async fn wire_a_foreign_line_holds_sends_once_and_another_committers_commit_releases_them() {
    let w = world();
    let (a, o) = seated(&w, &["dave"]).await;
    let d = &o[0];
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let carols = w.welcome_of("carol");
    d.store.hidden.lock().unwrap().insert(carols.commit.0);
    let rc = d.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(d, &rc).await;
    let mut told = Vec::new();
    for _ in 0..2 {
        told.extend(
            c.tick(0)
                .await
                .into_iter()
                .filter(|o| matches!(o, MlsOut::StartsForked { .. })),
        );
    }
    assert_eq!(
        told,
        vec![MlsOut::StartsForked {
            group: GroupRef::Chat { room: room() },
            cause: StartsForkedCause::ForeignLine,
        }],
        "told once"
    );
    assert_eq!(c.wire.counted(MLS_FOREIGN_LINE), 1);
    let g = c.chat().await.unwrap();
    assert!(g.sends_held().await.is_some());
    assert!(!g.call_key_allowed().await, "no application key");
    // Alice reads dave's Commit and decides the fork on her line.
    a.tick(0).await;
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    assert!(!rc.further_prev().is_empty(), "alice's Commit names dave's");
    place_by_hand(&a, &rc).await;
    c.tick(0).await;
    assert_eq!(c.wire.counted(MLS_SENDS_RELEASED), 1);
    assert_eq!(c.chat().await.unwrap().sends_held().await, None);
    c.tick(0).await;
    assert_eq!(c.wire.counted(MLS_FOREIGN_LINE), 1, "told once");
}

/// Would catch (review, the merely pending line): a line read as moved on
/// while this node does not yet hold the branch it extends making the group
/// it follows give way to a Welcome. Bob holds alice's deciding row but not
/// her branch (pending); alice offers him a Welcome citing her Commit that
/// re-adds him. Bob follows his group: it is untouched (CC pre16 5.1, the
/// replace rule).
#[tokio::test]
async fn wire_a_merely_pending_line_lets_no_welcome_replace_the_group() {
    let w = world();
    let (a, o) = seated(&w, &["bob"]).await;
    let b = &o[0];
    let ra = a.chat().await.unwrap().rotate().await.unwrap();
    let rb = b.chat().await.unwrap().rotate().await.unwrap();
    let row_a = place_by_hand(&a, &ra).await;
    b.store.hidden.lock().unwrap().insert(row_a.0);
    place_by_hand(b, &rb).await;
    a.tick(0).await;
    b.tick(0).await;
    let deciding = a.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&a, &deciding).await;
    let (kp, kp_row) = last_resort_package(b, "bob").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .readd_member("bob", kp)
        .await
        .unwrap();
    let z = commit_by_hand_spending(
        &a,
        rc.commit(),
        rc.prev().map(RowId),
        rc.further_prev().iter().copied().map(RowId).collect(),
        vec![kp_row],
    )
    .await;
    welcome_by_hand(&a, b, z, rc.welcome().unwrap()).await;
    let gb = b.chat().await.unwrap();
    let eb = gb.epoch().await;
    let head_b = gb.head_row().await;
    for _ in 0..2 {
        let out = b.tick(2_000).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    let gb = b.chat().await.unwrap();
    assert_eq!(gb.epoch().await, eb, "bob's group is untouched");
    assert_eq!(gb.head_row().await, head_b);
}

/// Would catch (review, the replace check's own red): a group this node
/// follows giving way to a Welcome that does give it a start. Bob joined from
/// his last-resort package (its material is kept); a second Welcome row for
/// his start, the same sealed Welcome, gives him a start (Acknowledged: his
/// join row names that Commit) and would open. Bob follows his group: it is
/// untouched (CC pre16 5.1: a start AND a group he failed to follow).
#[tokio::test]
async fn wire_a_followed_group_gives_way_to_no_welcome_even_one_that_starts() {
    let w = world();
    let a = w.node("alice", MlsVoice::Public).await;
    a.wire.start_chat_group(&room(), NOW).await.unwrap();
    let b = w.node("bob", MlsVoice::Public).await;
    {
        let mut rt = b.wire.rt.lock().await;
        b.wire
            .mint_package(&mut rt, &room(), true, NOW, None)
            .await
            .unwrap();
    }
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    let out = b.tick(0).await;
    assert!(out.iter().any(|o| matches!(o, MlsOut::Joined { .. })));
    let first = w.welcome_of("bob");
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&a, &rc).await;
    b.tick(0).await;
    let eb = b.epoch().await;
    let d = a.store.draft(Facts::Welcome(WelcomeRow {
        row: RowId([0; 32]),
        ..first.clone()
    }));
    let st: Arc<[u8]> = Arc::from(d.payload.clone());
    a.store.put(Arc::clone(&st), None).await.unwrap();
    let again = WelcomeRow {
        row: a.store.id_of(&st).await.unwrap().unwrap().1,
        ..first
    };
    let mut state = MlsState::default();
    for (row, m) in b.chat().await.unwrap().stated_trees().await {
        state.trees.insert(RowId(row), m);
    }
    state.me = Some("bob".into());
    assert_eq!(
        b.store
            .mls_welcome_starts(&room(), MlsGroupSel::Chat, &again, MlsTrees::Stated(&state))
            .await
            .unwrap(),
        MlsRead::Answer(true),
        "it gives bob a start"
    );
    for _ in 0..2 {
        let out = b.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, eb, "bob's group is untouched");
}

/// Witness (CC pre16 5.1, the device's wait: a start not applied is never
/// named in its own `prev`/`further_prev`): this node's Commit never names
/// in `further_prev` a Commit it has not applied. Alice holds dave's Commit
/// whose `prev` she does not hold (it waits); her next Commit names it
/// nowhere. Held by construction: the runtime feeds no row whose `prev` it
/// does not hold, and a Commit names only the fork table's checked rows.
#[tokio::test]
async fn wire_a_commit_never_names_a_waiting_commit() {
    let w = world();
    let (a, o) = seated(&w, &["dave"]).await;
    let d = &o[0];
    let rd = d.chat().await.unwrap().rotate().await.unwrap();
    let waiting = commit_by_hand(d, rd.commit(), Some(RowId([0xEE; 32])), vec![]).await;
    a.tick(0).await;
    assert_eq!(
        a.wire.counted(MLS_COMMIT_WAITS_PREV),
        1,
        "it waits at alice"
    );
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    assert!(!rc.further_prev().contains(&waiting.0));
    assert_ne!(rc.prev(), Some(waiting.0));
    assert!(rc.further_prev().is_empty(), "{:?}", rc.further_prev());
}

// ---- the witnesses a readd without an ask moved (CC pre16/pre17 5.1) --------

/// Carol, a device that has never been in the group, seated, with her pool
/// kept (the runtime keeps a pool once it holds the group; here it is filled
/// before her join, as her host's acceptance flow leaves it).
async fn joiner_with_pool(w: &World) -> Node {
    let c = w.node("carol", MlsVoice::Public).await;
    c.wire.accept_invitation(&room(), NOW).await.unwrap();
    let mut rt = c.wire.rt.lock().await;
    c.wire.keep_pool(&mut rt, &room(), NOW).await.unwrap();
    drop(rt);
    c
}

/// `member`'s KeyPackage rows held, in the store's order.
fn packages_by(w: &World, member: &str) -> Vec<RowId> {
    let l = w.ledger.lock().unwrap();
    l.order
        .iter()
        .filter(|r| matches!(&l.held[*r], Facts::Kp(k, ..) if k.member == member))
        .map(|r| RowId(*r))
        .collect()
}

/// `member`'s last-resort KeyPackage rows held.
fn last_resorts_of(w: &World, member: &str) -> usize {
    w.ledger
        .lock()
        .unwrap()
        .held
        .values()
        .filter(|f| {
            matches!(f, Facts::Kp(k, ..) if k.member == member
                && key_package_from_bytes(&k.message).is_ok_and(|p| p.last_resort()))
        })
        .count()
}

/// Place `rc`, authored on `n`'s group by hand, as a Commit row spending
/// `spends`, and tell the group its row.
async fn place_spending(n: &Node, rc: &RoomCommit, spends: Vec<RowId>) -> RowId {
    let row = commit_by_hand_spending(
        n,
        rc.commit(),
        rc.prev().map(RowId),
        rc.further_prev().iter().copied().map(RowId).collect(),
        spends,
    )
    .await;
    n.chat()
        .await
        .unwrap()
        .mark_placed(rc, row.0)
        .await
        .unwrap();
    row
}

/// Would catch: a spent package not refilled, or refilled twice, or its
/// refill counted as replenished. Carol (never in the group) is added from
/// one of her packages; the join row she places is the one KeyPackage row
/// that refills the slot: after her join her pool places nothing else, and
/// nothing is counted replenished.
#[tokio::test]
async fn wire_a_spent_room_key_package_is_refilled_by_the_join_row_alone() {
    let w = world();
    let (a, _) = seated(&w, &[]).await;
    let c = joiner_with_pool(&w).await;
    let h0 = packages_by(&w, "carol");
    let r0 = c.wire.counted(MLS_KEY_PACKAGE_REPLENISHED);
    a.wire
        .note_roster(&room(), roster("alice", &["carol"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    c.tick(0).await;
    c.tick(0).await;
    c.tick(0).await;
    let after = packages_by(&w, "carol");
    assert_eq!(
        after.len(),
        h0.len() + 1,
        "exactly one KeyPackage row placed"
    );
    let placed: Vec<RowId> = after.into_iter().filter(|r| !h0.contains(r)).collect();
    let joins = join_rows(&w, "carol");
    assert_eq!(joins.len(), 1);
    assert_eq!(placed, vec![joins[0].0], "the join row, carrying its cite");
    assert_eq!(c.wire.counted(MLS_KEY_PACKAGE_REPLENISHED), r0);
}

/// Would catch (pool rule): a node Added from its last-resort package not
/// minting fresh ones. The store cannot read that use at the joiner (C1), so
/// the pool counts it on its own knowledge: alice adds carol (never in the
/// group) from her last resort; on her next read round carol places a fresh
/// last-resort package beside it, counted replenished, and a restart mints
/// no other.
#[tokio::test]
async fn wire_a_node_added_from_its_last_resort_mints_a_fresh_one() {
    let w = world();
    let (a, _) = seated(&w, &[]).await;
    let mut c = joiner_with_pool(&w).await;
    assert_eq!(last_resorts_of(&w, "carol"), 1);
    let (lr, lr_row) = last_resort_package(&c, "carol").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member("carol", lr)
        .await
        .unwrap();
    let row = place_spending(&a, &rc, vec![lr_row]).await;
    welcome_by_hand(&a, &c, row, rc.welcome().unwrap()).await;
    let r0 = c.wire.counted(MLS_KEY_PACKAGE_REPLENISHED);
    let mut out = c.tick(0).await;
    out.extend(c.tick(0).await);
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(
        last_resorts_of(&w, "carol"),
        2,
        "a fresh last resort beside the used one"
    );
    assert_eq!(c.wire.counted(MLS_KEY_PACKAGE_REPLENISHED), r0 + 1);
    w.restart(&mut c, MlsVoice::Public).await;
    c.tick(0).await;
    c.tick(0).await;
    assert_eq!(last_resorts_of(&w, "carol"), 2, "a restart mints no other");
}

/// Would catch (F12): a refill after a restart not counted as one (the pool's
/// "filled before" held only in memory). Carol (never in the group) is added
/// from her last resort; she restarts before she reads it, and the fresh
/// last resort her first rounds place is counted replenished.
#[tokio::test]
async fn wire_a_pool_refilled_after_a_restart_is_counted_replenished() {
    let w = world();
    let (a, _) = seated(&w, &[]).await;
    let mut c = joiner_with_pool(&w).await;
    let (lr, lr_row) = last_resort_package(&c, "carol").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member("carol", lr)
        .await
        .unwrap();
    let row = place_spending(&a, &rc, vec![lr_row]).await;
    welcome_by_hand(&a, &c, row, rc.welcome().unwrap()).await;
    w.restart(&mut c, MlsVoice::Public).await;
    c.tick(4_000).await;
    c.tick(4_000).await;
    assert_eq!(c.wire.counted(MLS_KEY_PACKAGE_REPLENISHED), 1);
}

/// Would catch (R1, W4 / R34; Kernel M13.3, `Stands::core`): a Welcome's
/// tree not stated to the store's readings, so its tree checks are skipped at
/// a joiner. Bob revokes his key, ending his vouches; alice's Add of carol
/// cites the revocation and still carries bob's leaf. Edge's leaf door reads
/// withdrawals, not a key revocation, so carol's door passes; the Kernel's
/// `welcome_counts`, told the staged candidate's tree, says the Welcome does
/// not count. Carol refuses it once, adopts nothing, and places no join row.
#[tokio::test]
async fn wire_a_welcome_into_a_tree_carrying_a_removed_members_leaf_does_not_count() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let c = joiner_with_pool(&w).await;
    let rv = w.revoke("bob");
    let (lr, lr_row) = last_resort_package(&c, "carol").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member("carol", lr)
        .await
        .unwrap();
    let row = place_spending(&a, &rc, vec![lr_row, rv]).await;
    welcome_by_hand(&a, &c, row, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = c.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(
        c.wire.counted(MLS_WELCOME_DOES_NOT_COUNT),
        1,
        "once for that row {:?}",
        c.wire.counts()
    );
    assert_eq!(c.wire.counted(MLS_WELCOME_REFUSED), 1);
    assert_eq!(
        w.door.counted(MLS_LEAF_REFUSED),
        0,
        "the door refused nothing"
    );
    assert_eq!(c.epoch().await, None, "nothing adopted");
    assert!(join_rows(&w, "carol").is_empty(), "no join row");
}

/// Would catch (CC 5.1, pre17: a device that has signed a Commit of the group
/// starts again only on its own ask): an Add of such a device without its
/// withdrawal giving it a start. Bob committed in the group, then alice's
/// roster Commit removed him (his group no longer active, so it may give
/// way). Alice adds him back from one of his packages (test-only: no ask is
/// held) with its Welcome. The Commit stands: alice's head, and dave applies
/// it. Bob counts `mls_welcome_no_start` once for that row, keeps it unread,
/// adopts nothing, and places no row.
#[tokio::test]
async fn wire_an_add_without_its_ask_of_a_device_that_committed_stands_and_gives_it_no_start() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob", "dave"]).await;
    let d = o.pop().unwrap();
    let b = o.pop().unwrap();
    let rb = b.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&b, &rb).await;
    a.tick(0).await;
    d.tick(0).await;
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    a.tick(2_000).await;
    d.tick(2_000).await;
    let out = b.tick(2_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    let eb = b.epoch().await.unwrap();
    let (kp, kp_row) = last_resort_package(&b, "bob").await;
    let rc = a.chat().await.unwrap().add_member("bob", kp).await.unwrap();
    let row = place_spending(&a, &rc, vec![kp_row]).await;
    welcome_by_hand(&a, &b, row, rc.welcome().unwrap()).await;
    assert_eq!(a.chat().await.unwrap().head_row().await, Some(row.0));
    d.tick(4_000).await;
    assert_eq!(d.epoch().await, a.epoch().await, "dave applies it");
    let rows = rows_by(&w, "bob").len();
    for _ in 0..2 {
        let out = b.tick(4_000).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(
        b.wire.counted(MLS_WELCOME_NO_START),
        1,
        "once for that row {:?}",
        b.wire.counts()
    );
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb), "nothing adopted");
    assert_eq!(rows_by(&w, "bob").len(), rows, "nothing sent");
}

/// Would catch: a stranded device's group given up, after a restart, to a
/// Remove+Add made without its ask (test-only). Bob, on a line he cannot
/// state (told to rejoin) and restarted, holds alice's re-add of his leaf
/// and its Welcome: his group, which he has not failed to follow by J8's
/// reading, does not give way, so the Welcome is left unread (no Welcome
/// count at all) and his group stays as it was. (J8's stranded mark is not
/// reached at the wire on this path: item C's own red; once it is, this
/// Welcome reads as no start.)
#[tokio::test]
async fn wire_a_restarted_device_on_an_unstated_line_keeps_its_group_against_a_readd_without_its_ask(
) {
    let w = world();
    let (a, mut b) = bob_stranded(&w).await;
    let eb = b.epoch().await.unwrap();
    w.restart(&mut b, MlsVoice::Public).await;
    let (kp, kp_row) = last_resort_package(&b, "bob").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .readd_member("bob", kp)
        .await
        .unwrap();
    let row = place_spending(&a, &rc, vec![kp_row]).await;
    welcome_by_hand(&a, &b, row, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = b.tick(6_000).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    let counts = b.wire.counts();
    assert!(
        !counts.keys().any(|k| k.starts_with("mls_welcome")),
        "{counts:?}"
    );
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
    assert_eq!(b.epoch().await, Some(eb));
}

/// Would catch (F5, at B: CC pre16 5.1): a re-add the device never asked for
/// giving it a start. Alice's host asks her to re-add bob; her Commit removes
/// his leaf and adds it back, and stands at her; bob, who placed his join row
/// and asked nothing, reads no start from its Welcome (counted once), adopts
/// nothing and is told `Left`. (At item C the host's readd only waits for the
/// device's ask; this witness is rewritten there.)
#[tokio::test]
async fn wire_a_readd_of_a_member_that_never_asked_gives_it_no_start() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let ea = a.epoch().await.unwrap();
    a.wire.readd(&room(), "bob").await.unwrap();
    a.tick(4_000).await;
    assert_eq!(a.epoch().await, Some(ea + 1), "alice's Commit");
    let mut out = b.tick(4_000).await;
    out.extend(b.tick(4_000).await);
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_WELCOME_NO_START), 1);
    assert_eq!(b.wire.counted(MLS_STRANDED_GROUP_REPLACED), 0);
}

/// Would catch (F5, at B): a removed member added back by a plain Add (no ask
/// of its in the Commit's past) given a start. Bob is removed and told
/// `Left`; the roster seats him again and alice adds him; he reads no start
/// from the new Welcome (counted once) and joins nothing. (At item C this
/// becomes the T1 flow: he asks, and the Add names his withdrawal.)
#[tokio::test]
async fn wire_a_removed_member_added_back_without_its_ask_gets_no_start() {
    let w = world();
    let (a, b, _removal) = bob_removed(&w).await;
    a.wire
        .note_roster(&room(), roster("alice", &["bob"], &[]), 0)
        .await
        .unwrap();
    let ea = a.epoch().await.unwrap();
    a.tick(2_000).await;
    assert_eq!(a.epoch().await, Some(ea + 1), "alice's Add");
    let mut out = b.tick(2_000).await;
    out.extend(b.tick(2_000).await);
    assert!(
        !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?}"
    );
    assert_eq!(b.wire.counted(MLS_WELCOME_NO_START), 1);
    assert!(!b.chat().await.unwrap().is_active().await);
}

// ---- A1: a Commit waits for every row its refs name (CC pre17) -------------

/// Would catch (A1; CC pre17: a row waits for every row its refs name,
/// `also.cites` included): a Commit naming a withdrawal the reader does not
/// hold applied as if nothing had ended. Alice's Commit keeps bob's leaf and
/// names, under cites, bob's withdrawal of his vouch; dave does not hold the
/// withdrawal: the Commit waits at him (counted once), and once the
/// withdrawal arrives it is not applied (it carries an ended leaf).
#[tokio::test]
async fn wire_a_commit_naming_an_unheld_withdrawal_waits_until_it_is_held() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob", "dave"]).await;
    let d = o.pop().unwrap();
    let ed = d.epoch().await.unwrap();
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    let v = w.last_vouch_of("bob");
    let wd = w.withdraw("bob", v);
    d.store.hidden.lock().unwrap().insert(wd.0);
    commit_by_hand_spending(
        &a,
        rc.commit(),
        rc.prev().map(RowId),
        rc.further_prev().iter().copied().map(RowId).collect(),
        vec![wd],
    )
    .await;
    d.tick(0).await;
    d.tick(0).await;
    assert_eq!(d.epoch().await, Some(ed), "it waits");
    assert_eq!(
        d.wire
            .counted(crate::store_port::mls::MLS_COMMIT_WAITS_CITED),
        1,
        "counted once"
    );
    assert_eq!(d.wire.counted(MLS_COMMIT_CARRIES_ENDED_LEAF), 0);
    d.store.hidden.lock().unwrap().remove(&wd.0);
    d.tick(0).await;
    assert_eq!(d.epoch().await, Some(ed), "not applied");
    assert_eq!(d.wire.counted(MLS_COMMIT_CARRIES_ENDED_LEAF), 1);
}

/// Would catch: a founder's standing reading going false once its room holds
/// more Commits than the trees the group keeps. The Kernel reads a Commit as
/// standing only where every Commit it names stands, each over a stated
/// tree, back to the group's first; a reader that states only its newest
/// trees reads its own head as not standing, and with it nothing is spent
/// and no call key is given. Alice commits past the old record bound and
/// still reads her head as standing over the trees her group states.
#[tokio::test]
async fn wire_a_founders_head_stands_past_the_old_record_bound() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let mut head = None;
    for _ in 0..(DEFAULT_RETAINED_EPOCHS * 8 + 4) {
        let rc = a.chat().await.unwrap().rotate().await.unwrap();
        head = Some(place_by_hand(&a, &rc).await);
        a.tick(0).await;
    }
    let head = head.expect("a head");
    let g = a.chat().await.unwrap();
    assert_eq!(g.head_row().await, Some(head.0));
    let mut st = MlsState::default();
    for (row, members) in g.stated_trees().await {
        st.trees.insert(RowId(row), members);
    }
    st.me = Some("alice".into());
    assert_eq!(
        a.store
            .mls_branch_standing(&room(), &head, MlsTrees::Stated(&st))
            .await
            .unwrap(),
        MlsRead::Answer(true),
        "the head stands over {} stated trees",
        st.trees.len()
    );
}
