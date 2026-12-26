//! The MLS verbs of the real adapter (J10): drafts from
//! `ask::produce::mls`, readings from `Engine::mls_*`. Edge reads no MLS row.
//!
//! Every bound edge states is checked before the store is called
//! ([`MlsPort`](crate::store_port::mls) tokens), so a refusal from the store
//! cannot come from edge. A reading that waits on a row not held is
//! [`MlsRead::Waits`], never a "no".

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ciris_persist::ask::mls::{
    MlsError, MlsGroup, MlsState as EngineState, PresentedVouch, Trees, VouchEndHow,
};
use ciris_persist::ask::produce::mls::{
    self as pm, CommitFacts, CommitMls, KeyPackageFacts, LeafVouchFacts, MlsRoom, VouchPlacement,
    WelcomeFacts,
};
use ciris_persist::ask::produce::{GroupKind, Pen, RoomVoice};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::types::identity_type;
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;

use super::{EngineRowId, PersistStore, PortError, RowId};
use crate::store_port::mls::{read_vouch, split_presentation, MlsDoorAt, MlsDoorRead, MlsDoorRow};
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, CommitRow, KeyPackageDraft, KeyPackageRow, LeafVouchDraft,
    MlsBlindDraft, MlsCursor, MlsDelta, MlsDraft, MlsGroupSel, MlsPage, MlsPen, MlsRead,
    MlsRoomKind, MlsRoomRef, MlsSignerSeat, MlsTrees, MlsVoice, MlsVouchPlacement, WelcomeDraft,
    WelcomeRow,
};
use crate::store_port::mls::{
    MlsEndHow, MlsEndsDraft, MlsHeadsDraft, MlsRosterHead, MlsRosterHeads, MlsVersion, MlsVouchEnd,
    MlsWithdrawal, MlsWithdrawalDraft,
};
use crate::store_port::room_group_id;

fn unavailable(what: impl std::fmt::Display) -> PortError {
    PortError::Unavailable(format!("mls: {what}"))
}

fn pen_of(p: &MlsPen) -> Pen {
    Pen {
        kid: p.kid,
        iss: p.iss.clone(),
    }
}

fn kind_of(k: MlsRoomKind) -> GroupKind {
    match k {
        MlsRoomKind::Family => GroupKind::Family,
        MlsRoomKind::Community => GroupKind::Community,
    }
}

fn room_of(r: &MlsRoomRef) -> MlsRoom<'_> {
    MlsRoom {
        kind: kind_of(r.kind),
        group: &r.group,
    }
}

fn voice_digest(v: &MlsVoice) -> Option<[u8; 32]> {
    match v {
        MlsVoice::Public => None,
        MlsVoice::Private(r) | MlsVoice::Roster(r) => Some(r.0),
    }
}

/// The one suite edge's room groups run (`rooms::mls::CIPHERSUITE_ID`,
/// 0x004D = 77). Scratch pin: every MLS row states it.
const SUITE: u64 = 77;

/// The group generation edge states. Scratch pin: edge has no successor
/// group, so every group is generation 0.
const GEN: u64 = 0;

/// Persist's voice for a row edge drafts: the head `vd` (of [`voice_digest`])
/// under the voice's own kind.
fn room_voice<'a>(v: &MlsVoice, vd: Option<&'a [u8; 32]>) -> RoomVoice<'a> {
    match (v, vd) {
        (MlsVoice::Private(_), Some(h)) => RoomVoice::Private(h),
        // The answers its place landed through are not cited yet: a place that
        // landed by a window is read as at its own past only (CIRISEdge#1168).
        (MlsVoice::Roster(_), Some(h)) => RoomVoice::Roster(h, &[]),
        _ => RoomVoice::Public,
    }
}

/// The reference of the key with thumbprint `kid`: a device's own name.
fn device_ref(kid: &[u8; 32]) -> String {
    ciris_verify_core::edition2::identity_ref(kid)
}

fn draft_of(d: &Draft) -> MlsDraft {
    MlsDraft {
        protected: d.protected.clone(),
        payload: d.payload.clone(),
        sig_structure: d.sig_structure.clone(),
    }
}

/// The reader's state as persist takes it. `s.me` goes beside it, as the
/// reads' `me: &[Key]` ([`me_of`]).
fn state_of(s: &crate::store_port::mls::MlsState) -> EngineState {
    EngineState {
        trees: s
            .trees
            .iter()
            .map(|(r, ks)| (EngineRowId(r.0), ks.clone()))
            .collect::<BTreeMap<_, _>>(),
        vouches: s.vouches.iter().map(|r| EngineRowId(r.0)).collect(),
    }
}

/// The reader's device keys (`me`), as persist's `_from` reads take them: the
/// one device edge states, or none.
fn me_of(t: MlsTrees<'_>) -> Vec<String> {
    match t {
        MlsTrees::Stated(s) => s.me.iter().cloned().collect(),
        MlsTrees::Unstated => Vec::new(),
    }
}

/// The row a read waits on, in either shape persist gives a wait: the asked
/// row or one it names is not held ([`MlsError::Waiting`]), or a row the
/// read gathers names one that is not held (the seat lane's
/// `AskError::Waiting`, the least id it lacks). On persist 62.0.5 most reads
/// gather the whole room, so the lacked row can be outside the asked row's
/// past (edge #1074); it is a wait all the same, never a refusal.
fn lacked(e: &MlsError) -> Option<RowId> {
    match e {
        MlsError::Waiting(row) => Some(RowId(row.0)),
        MlsError::Ask(ciris_persist::ask::seats::AskError::Waiting { lacks, .. }) => {
            lacks.iter().map(|r| r.0).min().map(RowId)
        }
        _ => None,
    }
}

/// The store's answer, a wait turned into [`MlsRead::Waits`].
fn read<T>(r: Result<T, MlsError>) -> Result<MlsRead<T>, PortError> {
    match r {
        Ok(v) => Ok(MlsRead::Answer(v)),
        Err(e) => match lacked(&e) {
            Some(row) => Ok(MlsRead::Waits(row)),
            None => Err(unavailable(e)),
        },
    }
}

impl PersistStore {
    fn mls_room(room: &str) -> Result<[u8; 32], PortError> {
        room_group_id(room).ok_or_else(|| unavailable("the room is not a group reference"))
    }

    pub(super) async fn mls_node_kid_impl(&self) -> Result<[u8; 32], PortError> {
        let signer = self
            .engine
            .composite_signer("mls_node_kid")
            .map_err(unavailable)?;
        signer_identity(signer)
            .await
            .map(|(kid, _)| kid)
            .map_err(unavailable)
    }

    pub(super) async fn mls_signer_seat_impl(
        &self,
        device: &str,
    ) -> Result<MlsSignerSeat, PortError> {
        use ciris_persist::ask::seats::AskError;
        let key = device.to_owned();
        let dir = self.dir();
        // Not `party::bound_identity`: it reads a seat that waits on a row as
        // no seat, and the key would then sign as itself.
        let identity = match ciris_persist::ask::seats::person_of_key(
            dir.as_ref(),
            &key,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(person) => person.unwrap_or_else(|| key.clone()),
            // No roster read here decides the key: it signs as itself.
            Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => key.clone(),
            Err(e) => return Err(unavailable(e)),
        };
        let head = self
            .engine
            .mls_signer_voice(&key)
            .await
            .map_err(unavailable)?
            .map(|r| RowId(r.head));
        Ok(MlsSignerSeat { identity, head })
    }

    pub(super) async fn mls_row_voice_impl(
        &self,
        row: &RowId,
    ) -> Result<MlsRead<Option<String>>, PortError> {
        use ciris_persist::ask::party::statement_voice_at;
        use ciris_persist::ask::rows::{load_row, Loaded};
        use ciris_persist::ask::seats::AskError;
        use ciris_persist::present::k5::seat::StatementVoice;
        let dir = self.dir();
        let id = EngineRowId(row.0);
        let held = match load_row(dir.as_ref(), &id).await.map_err(unavailable)? {
            Loaded::Row(r) => r,
            Loaded::Absent | Loaded::NotPresentable { .. } => return Ok(MlsRead::Waits(*row)),
            _ => return Err(unavailable("the row is not presentable as one row")),
        };
        let Some(by) = held.voices.first() else {
            return Ok(MlsRead::Answer(None));
        };
        match statement_voice_at(dir.as_ref(), &id, &by.key, &by.iss, false).await {
            Ok(StatementVoice::SpeaksFor(p)) => Ok(MlsRead::Answer(Some(p))),
            Ok(_) | Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => {
                Ok(MlsRead::Answer(None))
            }
            Err(AskError::Waiting { lacks, .. }) => {
                Ok(MlsRead::Waits(lacks.first().map_or(*row, |r| RowId(r.0))))
            }
            Err(e) => Err(unavailable(e)),
        }
    }

    pub(super) fn mls_draft_key_package_impl(
        pen: &MlsPen,
        req: &KeyPackageDraft,
    ) -> Result<MlsDraft, PortError> {
        req.check_welcome_key()
            .map_err(|t| PortError::Unavailable(t.to_owned()))?;
        let vd = voice_digest(&req.voice);
        let joined = req.cites_commit.map(|r| r.0);
        let facts = KeyPackageFacts {
            room: room_of(&req.room),
            message: &req.message,
            voice: room_voice(&req.voice, vd.as_ref()),
            suite: SUITE,
            last_resort: crate::store_port::mls::message_is_last_resort(&req.message),
            kem_xwing_pubkey: req.kem_xwing_pubkey.as_deref(),
            joined_at: joined.as_ref(),
            asserted_at_ms: req.asserted_at_ms,
        };
        pm::key_package(&pen_of(pen), &facts)
            .map(|d| draft_of(&d))
            .map_err(unavailable)
    }

    pub(super) fn mls_draft_commit_impl(
        pen: &MlsPen,
        req: &CommitDraft,
    ) -> Result<MlsDraft, PortError> {
        let head = req.head.0;
        let further_heads: Vec<[u8; 32]> = req.further_heads.iter().map(|r| r.0).collect();
        let prev = req.prev.map(|r| r.0);
        let further: Vec<[u8; 32]> = req.further_prev.iter().map(|r| r.0).collect();
        let spends: Vec<[u8; 32]> = req.spends.iter().map(|r| r.0).collect();
        let follows: Vec<[u8; 32]> = req.follows.iter().map(|r| r.0).collect();
        let vd = voice_digest(&req.voice);
        let facts = CommitFacts {
            room: room_of(&req.room),
            message: &req.message,
            head: &head,
            further_heads: &further_heads,
            prev: prev.as_ref(),
            further_prev: &further,
            spends: &spends,
            follows: &follows,
            mls: CommitMls {
                gen: GEN,
                suite: SUITE,
            },
            call: req.call.as_ref(),
            tree: None,
            voice: room_voice(&req.voice, vd.as_ref()),
            asserted_at_ms: req.asserted_at_ms,
        };
        pm::commit(&pen_of(pen), &facts)
            .map(|d| draft_of(&d))
            .map_err(unavailable)
    }

    pub(super) fn mls_draft_welcome_impl(
        pen: &MlsPen,
        req: &WelcomeDraft,
    ) -> Result<MlsDraft, PortError> {
        let commit = req.commit.0;
        let vd = voice_digest(&req.voice);
        let facts = WelcomeFacts {
            member: &req.joiner,
            message: &req.message,
            commit: &commit,
            voice: room_voice(&req.voice, vd.as_ref()),
            asserted_at_ms: req.asserted_at_ms,
        };
        pm::welcome(&pen_of(pen), &facts)
            .map(|d| draft_of(&d))
            .map_err(unavailable)
    }

    pub(super) fn mls_draft_leaf_vouch_impl(
        pen: &MlsPen,
        req: &LeafVouchDraft,
    ) -> Result<MlsBlindDraft, PortError> {
        req.check_bounds()
            .map_err(|t| PortError::Unavailable(t.to_owned()))?;
        let rooms: Vec<(&[u8], &str)> = req
            .rooms
            .iter()
            .map(|(k, r)| (k.as_slice(), r.as_str()))
            .collect();
        let vd = voice_digest(&req.voice);
        let facts = LeafVouchFacts {
            suite: SUITE,
            rooms: &rooms,
            valid_from_ms: req.valid_from_ms,
            valid_until_ms: req.valid_until_ms,
            placement: match &req.placement {
                MlsVouchPlacement::SelfCollective => VouchPlacement::SelfCollective,
                MlsVouchPlacement::Room(r) => VouchPlacement::Room(room_of(r)),
            },
            voice: room_voice(&req.voice, vd.as_ref()),
            asserted_at_ms: req.asserted_at_ms,
        };
        let b = pm::leaf_vouch(&pen_of(pen), &facts).map_err(unavailable)?;
        Ok(MlsBlindDraft {
            draft: draft_of(&b.draft),
            disclosures: b.disclosures.disclosures,
        })
    }

    pub(super) async fn mls_commit_head_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        trees: MlsTrees<'_>,
    ) -> Result<CommitHeadAnswer, PortError> {
        use ciris_persist::present::k5::mls::CommitHead as H;
        let room = Self::mls_room(room)?;
        let owned = stated(trees);
        let me = me_of(trees);
        let t = trees_of(trees, owned.as_ref());
        let sel = match &group {
            MlsGroupSel::Chat => MlsGroup::Chat { gen: GEN },
            MlsGroupSel::Of(id) => MlsGroup::Of(id),
        };
        let r = self
            .gathers("mls_commit_head")
            .mls_commit_head(&room, &me, sel, t)
            .await;
        match r {
            Ok(H::Empty) => Ok(CommitHeadAnswer::Empty),
            Ok(H::One(r)) => Ok(CommitHeadAnswer::One(RowId(r.0))),
            Ok(H::Fork(s)) => Ok(CommitHeadAnswer::Fork(
                s.iter().map(|r| RowId(r.0)).collect(),
            )),
            Ok(H::Waits(r)) => Ok(CommitHeadAnswer::Waits(RowId(r.0))),
            Err(e) => match lacked(&e) {
                Some(row) => Ok(CommitHeadAnswer::Waits(row)),
                None => Err(unavailable(e)),
            },
        }
    }

    pub(super) async fn mls_branch_standing_impl(
        &self,
        room: &str,
        commit: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let room = Self::mls_room(room)?;
        let owned = stated(trees);
        let me = me_of(trees);
        read(
            self.gathers("mls_branch_standing")
                .mls_branch_standing(
                    &room,
                    &me,
                    &EngineRowId(commit.0),
                    trees_of(trees, owned.as_ref()),
                )
                .await,
        )
    }

    pub(super) async fn mls_commit_delta_impl(
        &self,
        room: &str,
        commit: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<MlsDelta>, PortError> {
        let room = Self::mls_room(room)?;
        let owned = stated(trees);
        let me = me_of(trees);
        read(
            self.gathers("mls_commit_delta")
                .mls_commit_delta(
                    &room,
                    &me,
                    &EngineRowId(commit.0),
                    trees_of(trees, owned.as_ref()),
                )
                .await
                .map(|d| MlsDelta {
                    adds: d.adds,
                    removes: d.removes,
                }),
        )
    }

    pub(super) async fn mls_key_package_spent_by_impl(
        &self,
        room: &str,
        package: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<std::collections::BTreeSet<RowId>>, PortError> {
        let room = Self::mls_room(room)?;
        let owned = stated(trees);
        read(
            self.gathers("mls_key_package_spent_by")
                .mls_key_package_spent_by(
                    &room,
                    &EngineRowId(package.0),
                    trees_of(trees, owned.as_ref()),
                )
                .await
                .map(|s| s.iter().map(|r| RowId(r.0)).collect()),
        )
    }

    pub(super) async fn mls_key_package_servable_impl(
        &self,
        package: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let owned = stated(trees);
        read(
            self.gathers("mls_key_package_servable")
                .mls_key_package_servable(&EngineRowId(package.0), trees_of(trees, owned.as_ref()))
                .await,
        )
    }
}

// ---- The runtime's reads, by scan until persist 62.1 (J11) ---------------
//
// Persist 62.1 brings `mls_unspent_key_packages`, `mls_welcomes_for` and
// `mls_commits_after` as indexed reads. Until then these read the held rows of
// the family (`edition2_statements_about` by `sub`; for a room's Commits every
// Commit row held, as persist has no read of them by room or group) and ask
// `mls_key_package_spent` per package. A cursor is not kept: every page is the
// whole held set with `next: None`, and the runtime is idempotent over a row it
// has seen (an applied Commit is `AlreadyApplied`, a sibling recorded once).

use ciris_persist::ask::rows::{self as prow, Loaded};
use ciris_persist::present::mls::{derive as mls_derive, P_COMMIT, P_KEY_PACKAGE, P_WELCOME};
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

fn text_of(row: &PRow, key: &str) -> Option<String> {
    row.payload
        .as_ref()
        .and_then(|p| p.get_text(key))
        .and_then(Value::as_text)
        .map(str::to_owned)
}

fn bytes_of(row: &PRow, key: &str) -> Option<Vec<u8>> {
    row.payload
        .as_ref()
        .and_then(|p| p.get_text(key))
        .and_then(Value::as_bytes)
        .map(<[u8]>::to_vec)
}

/// A room and an MLS group of it.
type GroupAt = (String, [u8; 32]);

/// The room and the MLS group of each Commit row read so far, `None` for a row that
/// states no group. A row never changes, so a read for one group loads its own rows
/// and those not seen before, however many calls the rooms have had.
#[derive(Default)]
pub(super) struct CommitGroups {
    of: std::sync::Mutex<HashMap<[u8; 32], Option<GroupAt>>>,
    /// The Commit rows loaded, in all.
    pub(super) loaded: std::sync::atomic::AtomicU64,
}

impl CommitGroups {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Option<GroupAt>>> {
        self.of
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// How many of a device's cited packages, the newest first, the engine is asked of
/// where the device has no other.
const CITED_ASKED: usize = 8;

/// What is remembered of a KeyPackage row. A row never changes, and a package a Commit
/// held here cites stays cited.
#[derive(Clone)]
enum Package {
    /// Its room; not known to be cited.
    In(String),
    /// An ordinary package a Commit cites.
    Cited {
        room: String,
        device: String,
        at: i64,
    },
}

/// A KeyPackage row as read: its room, when it was stated, whether it is a last resort.
struct PackageRead {
    room: String,
    row: KeyPackageRow,
    at: i64,
    last_resort: bool,
}

/// The KeyPackage rows that need not be loaded again to say who has an unspent one.
#[derive(Default)]
pub(super) struct Packages(std::sync::Mutex<HashMap<[u8; 32], Package>>);

impl Packages {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Package>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The room a Commit row is placed at and the MLS group it is of; `None` where it
/// names none.
fn commit_group(p: &PRow) -> Option<GroupAt> {
    let m = p.mls.commit_mls.filter(|_| is_assertion(p))?;
    let room = room_text_of(p)?;
    let group = match &p.mls.call {
        Some(c) => pm::mls_call_group_id(&room, c, m.gen),
        None => pm::mls_group_id(&room, m.gen),
    }
    .ok()?;
    Some((room, group))
}

/// The room a row is placed at (`community_id` or `family_id`).
fn room_text_of(row: &PRow) -> Option<String> {
    text_of(row, "community_id").or_else(|| text_of(row, "family_id"))
}

fn named(row: &PRow, role: &str) -> Vec<RowId> {
    row.refs
        .iter()
        .filter(|n| n.role == role)
        .map(|n| RowId(n.row.0))
        .collect()
}

/// A row that is not a withdrawal or a recant of its family.
fn is_assertion(row: &PRow) -> bool {
    row.row_type != "withdraws" && row.row_type != "recants"
}

impl PersistStore {
    /// The engine, for a question it answers by reading every MLS row it holds.
    /// Tests count these: what a call costs must not grow with the calls before it.
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    fn gathers(&self, what: &'static str) -> &ciris_persist::Engine {
        #[cfg(test)]
        {
            *self.mls_asked.lock().unwrap().entry(what).or_default() += 1;
        }
        let _ = what;
        &self.engine
    }

    async fn load_prow(&self, id: &EngineRowId) -> Result<Option<PRow>, PortError> {
        match prow::load_row(&*self.dir(), id).await {
            Ok(Loaded::Row(p)) => Ok(Some(*p)),
            Ok(_) => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }

    /// Whether a Commit row held here cites the KeyPackage `id`.
    async fn cited_by_a_commit(&self, id: &EngineRowId) -> Result<bool, PortError> {
        let by = prow::rows_naming_role(&*self.dir(), id, "also:cites")
            .await
            .map_err(unavailable)?;
        let commit = family_id(P_COMMIT);
        for r in by {
            if self
                .load_prow(&r)
                .await?
                .is_some_and(|p| is_assertion(&p) && p.family == commit)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A device's packages, judged with as few questions to the engine as the rule
    /// allows: a last resort is never spent and neither is a package no Commit cites
    /// (Kernel `key_package_spent_by`). The engine is asked only of cited ones, and
    /// only for a device that has nothing else: each question reads every MLS row held.
    pub(super) async fn mls_unspent_key_packages_impl(
        &self,
        room: &str,
        member: &str,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<KeyPackageRow>>, PortError> {
        let room_id = Self::mls_room(room)?;
        let ids = prow::rows_about_in_family(&*self.dir(), &family_id(P_KEY_PACKAGE), member)
            .await
            .map_err(unavailable)?;
        let mut out = Vec::new();
        let mut cited: BTreeMap<String, Vec<(i64, EngineRowId)>> = BTreeMap::new();
        for id in ids {
            let known = self.packages.lock().get(&id.0).cloned();
            match known {
                Some(Package::Cited {
                    room: r,
                    device,
                    at,
                }) => {
                    if r == room {
                        cited.entry(device).or_default().push((at, id));
                    }
                    continue;
                }
                Some(Package::In(r)) if r != room => continue,
                _ => {}
            }
            // Not kept: a row whose proof is not here yet may be one later.
            let Some(PackageRead {
                room: of,
                mut row,
                at,
                last_resort,
            }) = self.package_row(&id).await?
            else {
                continue;
            };
            let ours = of == room;
            if ours {
                row.cited = self.cited_by_a_commit(&id).await?;
            }
            let known = if row.cited && !last_resort {
                let device = row.device.clone();
                cited.entry(device.clone()).or_default().push((at, id));
                Package::Cited {
                    room: of,
                    device,
                    at,
                }
            } else {
                if ours {
                    out.push(row);
                }
                Package::In(of)
            };
            self.packages.lock().insert(id.0, known);
        }
        let have: BTreeSet<String> = out.iter().map(|k| k.device.clone()).collect();
        let owned = stated(trees);
        let mut spent_last_resort = Vec::new();
        for (_, mut of) in cited.into_iter().filter(|(d, _)| !have.contains(d)) {
            of.sort_unstable_by(|a, b| b.cmp(a));
            for (_, id) in of.into_iter().take(CITED_ASKED) {
                let spent = match self
                    .gathers("mls_key_package_spent")
                    .mls_key_package_spent(&room_id, &id, trees_of(trees, owned.as_ref()))
                    .await
                {
                    Ok(spent) => spent,
                    Err(e) => {
                        return match lacked(&e) {
                            Some(row) => Ok(MlsRead::Waits(row)),
                            None => Err(unavailable(e)),
                        }
                    }
                };
                let Some(PackageRead { mut row, .. }) = self.package_row(&id).await? else {
                    continue;
                };
                row.cited = !spent;
                if !spent {
                    out.push(row);
                } else if crate::store_port::mls::message_is_last_resort(&row.message) {
                    spent_last_resort.push(row);
                }
            }
        }
        Ok(MlsRead::Answer(
            crate::store_port::mls::unspent_with_last_resort(out, spent_last_resort),
        ))
    }

    /// The KeyPackage row `id`; `None` where it is none, or is not proven here.
    async fn package_row(&self, id: &EngineRowId) -> Result<Option<PackageRead>, PortError> {
        let Some(mut p) = self.load_prow(id).await?.filter(is_assertion) else {
            return Ok(None);
        };
        mls_derive(&mut p);
        let (Some(room), Some(message)) = (room_text_of(&p), bytes_of(&p, "message")) else {
            return Ok(None);
        };
        let row = KeyPackageRow {
            row: RowId(p.id.0),
            member: p.sub.clone(),
            device: p.signer.clone(),
            kem_xwing_pubkey: bytes_of(&p, "kem_xwing_pubkey"),
            message,
            cited: false,
        };
        Ok(Some(PackageRead {
            room,
            row,
            at: p.asserted_at_ms,
            last_resort: p.mls.last_resort,
        }))
    }

    pub(super) async fn mls_welcomes_for_impl(
        &self,
        joiner: &str,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<WelcomeRow>, PortError> {
        let (_, items) = self
            .mls_welcomes_unread_impl(joiner, &HashSet::new())
            .await?;
        Ok(MlsPage { items, next: None })
    }

    /// The ids of all Welcomes held for `joiner`, and the rows of those not in `read`.
    pub(super) async fn mls_welcomes_unread_impl(
        &self,
        joiner: &str,
        read: &HashSet<RowId>,
    ) -> Result<(Vec<RowId>, Vec<WelcomeRow>), PortError> {
        let ids = prow::rows_about_in_family(&*self.dir(), &family_id(P_WELCOME), joiner)
            .await
            .map_err(unavailable)?;
        let mut unread = Vec::new();
        for id in ids.iter().filter(|id| !read.contains(&RowId(id.0))) {
            let Some(p) = self.load_prow(id).await?.filter(is_assertion) else {
                continue;
            };
            let cites = named(&p, "also:cites");
            let (Some(message), [commit]) = (bytes_of(&p, "message"), cites.as_slice()) else {
                continue;
            };
            unread.push(WelcomeRow {
                row: RowId(p.id.0),
                device: p.signer.clone(),
                joiner: p.sub.clone(),
                commit: *commit,
                message,
            });
        }
        Ok((ids.iter().map(|id| RowId(id.0)).collect(), unread))
    }

    pub(super) async fn mls_commits_after_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<CommitRow>, PortError> {
        // The chat group's MLS id at edge's generation (CC 5.1, Verify's
        // `mls_group_id(room, gen)`), not the room's own id. A Commit's group
        // is derived from its `mls.gen` and, on a call group's, its `call`.
        let chat: [u8; 32] = pm::mls_group_id(room, GEN).map_err(unavailable)?;
        let want = match group {
            MlsGroupSel::Chat => chat,
            MlsGroupSel::Of(g) => g,
        };
        let dir = self.dir();
        let mut held = prow::rows_by_family(&*dir, &family_id(P_COMMIT))
            .await
            .map_err(unavailable)?;
        held.sort_unstable();
        let here = (room.to_owned(), want);
        // Rows known to be of another group are not loaded again.
        held.retain(|id| {
            self.commit_groups
                .lock()
                .get(&id.0)
                .is_none_or(|g| g.as_ref() == Some(&here))
        });
        let mut items = Vec::new();
        for id in &held {
            self.commit_groups
                .loaded
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(mut p) = self.load_prow(id).await? else {
                continue;
            };
            mls_derive(&mut p);
            let of = commit_group(&p);
            let ours = of.as_ref() == Some(&here);
            self.commit_groups.lock().insert(id.0, of);
            let Some(m) = p.mls.commit_mls.filter(|_| ours) else {
                continue;
            };
            let stated = p.mls.call.is_some().then_some(want);
            let Some(message) = bytes_of(&p, "message") else {
                continue;
            };
            items.push(CommitRow {
                row: RowId(p.id.0),
                committer: p.sub.clone(),
                device: p.signer.clone(),
                message,
                group: stated,
                head: named(&p, "head").first().copied(),
                prev: p.mls.prev.map(|r| RowId(r.0)),
                further_prev: p.mls.further_prev.iter().map(|r| RowId(r.0)).collect(),
                spends: p.mls.cites.iter().map(|r| RowId(r.0)).collect(),
                suite: Some(m.suite),
            });
        }
        Ok(MlsPage { items, next: None })
    }

    /// Whether `welcome` gives this reader a start: persist's
    /// `Engine::mls_welcome_starts` (Kernel 0.6.22 `welcome_starts`, CC 5.1),
    /// asked for the reader's device keys over the stated trees, answers the
    /// Commits that are its starts; the Welcome starts where its Commit is
    /// one. No `me` stated is no reader: the read waits. An unstated tree
    /// answers no start (the Kernel: no tree, the Commit does not stand).
    pub(super) async fn mls_welcome_starts_impl(
        &self,
        room: &str,
        _group: MlsGroupSel,
        welcome: &WelcomeRow,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let MlsTrees::Stated(crate::store_port::mls::MlsState { me: Some(_), .. }) = trees else {
            return Err(unavailable("a start is read for a stated reader"));
        };
        let room = Self::mls_room(room)?;
        let owned = stated(trees);
        let me = me_of(trees);
        let t = trees_of(trees, owned.as_ref());
        read(
            self.gathers("mls_welcome_starts")
                .mls_welcome_starts(&room, &me, t)
                .await
                .map(|starts| starts.contains(&EngineRowId(welcome.commit.0))),
        )
    }

    /// Whether `welcome` counts: persist's `Engine::mls_welcome_counts` (the
    /// Kernel's `welcome_counts`) over the stated trees. Edge reads none of
    /// its rules itself (CC #280 Q9: the Kernel is the reading).
    pub(super) async fn mls_welcome_counts_impl(
        &self,
        welcome: &WelcomeRow,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let owned = stated(trees);
        let t = trees_of(trees, owned.as_ref());
        read(
            self.gathers("mls_welcome_counts")
                .mls_welcome_counts(&EngineRowId(welcome.row.0), t)
                .await,
        )
    }
}

fn stated(t: MlsTrees<'_>) -> Option<EngineState> {
    match t {
        MlsTrees::Stated(s) => Some(state_of(s)),
        MlsTrees::Unstated => None,
    }
}

fn trees_of<'a>(t: MlsTrees<'_>, owned: Option<&'a EngineState>) -> Trees<'a> {
    match (t, owned) {
        (MlsTrees::Stated(_), Some(s)) => Trees::Stated(s),
        _ => Trees::Unstated,
    }
}

// ---- the leaf door's read (W1) ---------------------------------------------

/// A persist vouch read's error as the door takes it: a wait (a row not held,
/// the vouch row among them) is [`MlsDoorRead::Waits`]; a presented vouch
/// persist cannot open is `leaf_vouch_presentation_invalid`.
fn door_of(e: &MlsError) -> Option<MlsDoorRead> {
    if lacked(e).is_some() {
        return Some(MlsDoorRead::Waits);
    }
    match e {
        MlsError::PresentedVouch { why, .. } if why.contains("not held") => {
            Some(MlsDoorRead::Waits)
        }
        MlsError::PresentedVouch { .. } | MlsError::LeafKeyWidth(_) => {
            Some(MlsDoorRead::Refused(LeafVouchRefusal::PresentationInvalid))
        }
        _ => None,
    }
}

impl PersistStore {
    /// The presented statement under the key records persist holds, and, for
    /// a key that signs as another identity (a person's further device, a
    /// voice's further room key), under that identity's occurrence rows of it
    /// (CC 2.6.1.7, a statement's key is a key of its `iss`). Persist's
    /// `key_directory_over` holds no occurrence. This proves the signature
    /// only: whether the seat stands for this row is the Kernel's voice
    /// reading, asked after.
    async fn read_presented_vouch(
        &self,
        presentation: &[u8],
    ) -> Result<
        Result<
            (
                ciris_verify_core::edition2::VerifiedRow,
                ciris_crypto::composite::CompositePublicKey,
            ),
            MlsDoorRead,
        >,
        PortError,
    > {
        use ciris_persist::ask::admit::key_directory_over;
        use ciris_persist::ask::seats::devices_of;
        let dir = self.dir();
        let mut kd = key_directory_over(dir.as_ref(), &[presentation])
            .await
            .map_err(unavailable)?;
        let first = read_vouch(presentation, &kd);
        let Ok(stated) = ciris_persist::ask::rows::decode_statement(presentation) else {
            return Ok(first);
        };
        let device = device_ref(&stated.kid);
        if !matches!(first, Err(MlsDoorRead::Waits)) || device == stated.iss {
            return Ok(first);
        }
        let devices = devices_of(
            dir.as_ref(),
            &stated.iss,
            true,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        .map_err(unavailable)?;
        for occurrence in devices
            .iter()
            .filter(|d| d.key == device)
            .filter_map(|d| d.occurrence_row.as_ref())
        {
            for st in dir.edition2_voices(occurrence).await.map_err(unavailable)? {
                kd.insert_occurrence(st);
            }
        }
        Ok(read_vouch(presentation, &kd))
    }

    /// What the vouch's signer alone refuses (or waits on), before the vouch's
    /// end is read: `None` where it is a member's.
    async fn vouch_signer_refused(
        &self,
        row: &ciris_verify_core::edition2::VerifiedRow,
    ) -> Result<Option<MlsDoorRead>, PortError> {
        use ciris_persist::ask::admit::identity_types_of;
        let dir = self.dir();
        // A node key never vouches (CC 5.1; formal leaf_vouch `NODE`): the
        // leaf it names is no member's. Verify's door has no node refusal of
        // its own, so the store's reading of the signer's identity types
        // refuses it under `leaf_vouch_not_by_member` (CIRISAI/CIRISConstitution#280:
        // the token is edge's reading).
        if identity_types_of(dir.as_ref(), &row.iss)
            .await
            .map_err(unavailable)?
            .is_some_and(|t| t.iter().any(|x| x == identity_type::NODE))
        {
            return Ok(Some(MlsDoorRead::Refused(LeafVouchRefusal::NotByMember)));
        }
        // Who the vouch's signer speaks for at the vouch's own row (CC 5.1
        // P5:93). One that speaks for no party (a person's roster key whose
        // row names no voice head among them) is read as not in force: no
        // vouch is in force for the leaf, `leaf_vouch_absent`. A vouch row not
        // held (or withdrawn, which persist reads as not held) is left to the
        // end's reading below.
        Ok(match self.mls_row_voice_impl(&RowId(row.row_id)).await? {
            MlsRead::Answer(Some(p)) if p == row.iss => None,
            MlsRead::Answer(_) => Some(MlsDoorRead::Refused(LeafVouchRefusal::Absent)),
            MlsRead::Waits(w) if w.0 == row.row_id => None,
            MlsRead::Waits(_) => Some(MlsDoorRead::Waits),
        })
    }

    pub(super) async fn mls_door_read_impl(
        &self,
        presentation: &[u8],
        at: MlsDoorAt,
    ) -> Result<MlsDoorRead, PortError> {
        use ciris_verify_core::edition2::leaf_vouch::read_leaf_vouch_entry;
        let dir = self.dir();
        let (row, signer) = match self.read_presented_vouch(presentation).await? {
            Ok(v) => v,
            Err(d) => return Ok(d),
        };
        if let Some(d) = self.vouch_signer_refused(&row).await? {
            return Ok(d);
        }
        let room_key = self.room_of_key_impl(&row.kid).await?.is_some();
        // The anchor's instant.
        let at_ms = match at {
            MlsDoorAt::Now(ms) => ms,
            MlsDoorAt::Commit(c) => match self.load_prow(&EngineRowId(c.0)).await? {
                Some(p) => u64::try_from(p.asserted_at_ms).unwrap_or(0),
                None => return Ok(MlsDoorRead::Waits),
            },
        };
        let read = |withdrawn: bool| {
            Ok(MlsDoorRead::Read(Box::new(MlsDoorRow {
                row: row.clone(),
                signer: signer.clone(),
                device: device_ref(&row.kid),
                room_key,
                withdrawn,
                at_ms,
            })))
        };
        // Not a presentation of one entry of a room: Verify's door refuses it
        // (`leaf_vouch_presentation_invalid`, `_other_room`); no end to read.
        let Some(room) = (match row.disclosures.as_slice() {
            [d] if d.key.is_none() => read_leaf_vouch_entry(&d.value).map(|e| e.room),
            _ => None,
        }) else {
            return read(false);
        };
        let (Some(gid), Some((statement, opening))) =
            (room_group_id(&room), split_presentation(presentation))
        else {
            return read(false);
        };
        let presented = [PresentedVouch { statement, opening }];
        let vouch = EngineRowId(row.row_id);
        let ends = match at {
            MlsDoorAt::Commit(c) => {
                self.gathers("mls_vouch_ends")
                    .mls_vouch_ends(&gid, &EngineRowId(c.0), &presented)
                    .await
            }
            MlsDoorAt::Now(ms) => {
                // Now: the withdrawals this node holds of the vouch, read as
                // the past of a draft naming the vouch, each of them and the
                // room's roster heads (the seat the vouch is live from is in
                // a head's past; without it the vouch is never live, so never
                // read as withdrawn).
                let mut parents = vec![vouch];
                match ciris_persist::ask::withdrawals::withdrawals_naming(dir.as_ref(), &vouch)
                    .await
                {
                    Ok(w) => parents.extend(w.iter().map(|r| r.id)),
                    Err(e) => return Err(unavailable(e)),
                }
                match ciris_persist::ask::seats::roster_heads(dir.as_ref(), &gid).await {
                    Ok(h) => parents.extend(h.heads),
                    Err(e) => return Err(unavailable(e)),
                }
                parents.sort();
                parents.dedup();
                self.gathers("mls_vouch_ends_draft")
                    .mls_vouch_ends_draft(
                        &gid,
                        &parents,
                        i64::try_from(ms).unwrap_or(i64::MAX),
                        &presented,
                    )
                    .await
            }
        };
        match ends {
            Ok(ends) => read(
                ends.iter()
                    .any(|e| e.vouch == vouch && e.how == VouchEndHow::Withdrawn),
            ),
            // Persist 63.0 cuts a vouch row once its withdrawal is admitted,
            // and then reads the presented vouch as not held. Now, a held
            // withdrawal by the vouch's own signer ends it; at a Commit it
            // stays a wait until persist reads a withdrawn vouch at an anchor.
            Err(MlsError::PresentedVouch { why, .. })
                if why.contains("not held") && matches!(at, MlsDoorAt::Now(_)) =>
            {
                let withdrawn =
                    ciris_persist::ask::withdrawals::withdrawals_naming(dir.as_ref(), &vouch)
                        .await
                        .map_err(unavailable)?
                        .iter()
                        .any(|w| w.signer == device_ref(&row.kid));
                if withdrawn {
                    read(true)
                } else {
                    Ok(MlsDoorRead::Waits)
                }
            }
            Err(e) => door_of(&e).map_or_else(|| Err(unavailable(e)), Ok),
        }
    }
}

impl PersistStore {
    pub(super) async fn mls_key_package_message_impl(
        &self,
        row: &RowId,
    ) -> Result<MlsRead<Option<Vec<u8>>>, PortError> {
        let Some(p) = self.load_prow(&EngineRowId(row.0)).await? else {
            return Ok(MlsRead::Waits(*row));
        };
        if p.family != family_id(P_KEY_PACKAGE) {
            return Ok(MlsRead::Answer(None));
        }
        Ok(MlsRead::Answer(bytes_of(&p, "message")))
    }
}

// ---- the end of a vouch (W5) -----------------------------------------------

impl PersistStore {
    /// The withdrawal this node holds of `vouch` by the device that signed
    /// it, the oldest by row id.
    async fn held_withdrawal(
        &self,
        vouch: &EngineRowId,
        device: &str,
    ) -> Result<Option<RowId>, PortError> {
        Ok(
            ciris_persist::ask::withdrawals::withdrawals_naming(self.dir().as_ref(), vouch)
                .await
                .map_err(unavailable)?
                .iter()
                .filter(|w| w.signer == device)
                .map(|w| w.id.0)
                .min()
                .map(RowId),
        )
    }

    /// Persist's `mls_vouch_ends_draft` over the Commit's own parents.
    ///
    /// A withdrawn vouch row reads there as "not held" (persist 63.2 at
    /// c99cf889 cuts it), and one such vouch fails the whole read. Until
    /// persist reads it, a vouch it cannot read whose own device's withdrawal
    /// this node holds is at its end by that row, and the rest are asked
    /// again without it.
    pub(super) async fn mls_draft_ends_impl(
        &self,
        room: &str,
        commit: MlsEndsDraft<'_>,
    ) -> Result<MlsRead<Vec<MlsVouchEnd>>, PortError> {
        let gid = Self::mls_room(room)?;
        let parents: Vec<EngineRowId> = commit
            .parents
            .iter()
            .chain(&commit.voice)
            .map(|r| EngineRowId(r.0))
            .collect();
        let at_ms = i64::try_from(commit.at_ms).unwrap_or(i64::MAX);
        let mut ask = Vec::with_capacity(commit.presented.len());
        for p in commit.presented {
            let (statement, opening) = split_presentation(p)
                .ok_or_else(|| unavailable("a leaf of the tree presents no vouch"))?;
            ask.push(PresentedVouch { statement, opening });
        }
        let mut out = Vec::new();
        loop {
            match self
                .gathers("mls_vouch_ends_draft")
                .mls_vouch_ends_draft(&gid, &parents, at_ms, &ask)
                .await
            {
                Ok(ends) => {
                    for e in ends {
                        let by = match e.how {
                            VouchEndHow::Withdrawn => {
                                self.held_withdrawal(&e.vouch, &e.signer).await?
                            }
                            VouchEndHow::Lapsed => None,
                            // The key's own revocation; none for a removal
                            // from its person's list.
                            VouchEndHow::KeyEnded => e.by.map(|r| RowId(r.0)),
                        };
                        out.push(MlsVouchEnd {
                            vouch: RowId(e.vouch.0),
                            device: e.signer,
                            how: match e.how {
                                VouchEndHow::Withdrawn => MlsEndHow::Withdrawn,
                                VouchEndHow::Lapsed => MlsEndHow::Lapsed,
                                VouchEndHow::KeyEnded => MlsEndHow::KeyEnded,
                            },
                            by,
                        });
                    }
                    out.sort_by_key(|e| e.vouch.0);
                    return Ok(MlsRead::Answer(out));
                }
                Err(MlsError::PresentedVouch {
                    index,
                    vouch: Some(vouch),
                    why,
                }) if why.contains("not held") && index < ask.len() => {
                    let stated =
                        ciris_persist::ask::rows::decode_statement(&ask.remove(index).statement)
                            .map_err(unavailable)?;
                    let device = device_ref(&stated.kid);
                    let Some(by) = self.held_withdrawal(&vouch, &device).await? else {
                        return Ok(MlsRead::Waits(RowId(vouch.0)));
                    };
                    out.push(MlsVouchEnd {
                        vouch: RowId(vouch.0),
                        device,
                        how: MlsEndHow::Withdrawn,
                        by: Some(by),
                    });
                }
                Err(e) => {
                    return match lacked(&e) {
                        Some(row) => Ok(MlsRead::Waits(row)),
                        None => Err(unavailable(e)),
                    }
                }
            }
        }
    }

    /// Persist takes no `on`: it lists what no held Commit of the
    /// room names, whether that Commit stands or not, so a withdrawal only a
    /// lost Commit names is not listed until persist reads the branch.
    pub(super) async fn mls_uncited_withdrawals_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        _on: Option<RowId>,
        adds: &[String],
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<MlsWithdrawal>>, PortError> {
        let gid = Self::mls_room(room)?;
        let owned = stated(trees);
        let sel = match &group {
            MlsGroupSel::Chat => MlsGroup::Chat { gen: GEN },
            MlsGroupSel::Of(id) => MlsGroup::Of(id),
        };
        read(
            self.gathers("mls_uncited_withdrawals")
                .mls_uncited_withdrawals(&gid, adds, sel, trees_of(trees, owned.as_ref()))
                .await
                .map(|ws| {
                    ws.into_iter()
                        .map(|w| MlsWithdrawal {
                            row: RowId(w.id.0),
                            vouch: RowId(w.vouch.0),
                            device: w.vouch_signer,
                            member: w.member,
                        })
                        .collect()
                }),
        )
    }

    /// The heads by the crate's own reading of a Commit's members
    /// (`seat::members_at`), over the past a Commit naming them and `ask.past` has.
    /// The same steps as the crate takes for a placed Commit
    /// (`mls::members_for_commit`), which asks by the Commit's row and so cannot be
    /// asked here: the roster at the heads, less the keys revoked in that past, read as
    /// persons, less the nodes.
    pub(super) async fn mls_roster_heads_impl(
        &self,
        room: &str,
        ask: MlsHeadsDraft<'_>,
    ) -> Result<MlsRead<MlsRosterHeads>, PortError> {
        use ciris_persist::present::k5::cut::CutSpec as _;
        use ciris_persist::present::k5::graph::Graph;
        use ciris_persist::present::k5::key_end;
        use ciris_persist::present::k5::layers::{Concluded, Past};
        use ciris_persist::present::k5::seat::{self, Obj, Persons, Seats};

        let gid = Self::mls_room(room)?;
        let engine = |r: &RowId| EngineRowId(r.0);
        let named: Vec<EngineRowId> = ask.heads.iter().chain(ask.past).map(engine).collect();
        let dir = self.dir();
        let cr = match ciris_persist::ask::seats::concluded_room_with(&*dir, &gid, named).await {
            Ok(cr) => cr,
            Err(e) => return read(Err(MlsError::Ask(e))),
        };
        let stated: BTreeMap<EngineRowId, (u64, u64)> = cr
            .presented()
            .rows()
            .iter()
            .filter(|r| r.family == family_id("group:roster"))
            .filter_map(|r| {
                let mut r = r.clone();
                mls_derive(&mut r);
                r.mls.version_mls.map(|m| (r.id, (m.gen, m.suite)))
            })
            .collect();
        let obj = Obj::Row(cr.room());
        Ok(cr.ask(|c, spec, law| {
            let g = &c.g;
            let concluded = |q: &usize| c.cs().binary_search(q).is_ok();
            // A row the Commit names that is not held: the placed Commit waits on it.
            if let Some(r) = ask.past.iter().find(|&r| g.idx(&engine(r)).is_none()) {
                return MlsRead::Waits(*r);
            }
            // The concluded rows at and under row `i`.
            let under = |i: usize| g.ancestors(i).iter().chain([i]).filter(concluded);
            let mut at: std::collections::BTreeSet<usize> = ask
                .past
                .iter()
                .filter_map(|r| g.idx(&engine(r)))
                .flat_map(under)
                .collect();
            let mut out = MlsRosterHeads::default();
            let mut versions: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
            let mut last = None;
            for head in ask.heads {
                let id = engine(head);
                let Some(i) = g.idx(&id).filter(concluded) else {
                    return MlsRead::Waits(*head);
                };
                at.extend(under(i));
                versions.extend(under(i).filter(|&q| stated.contains_key(&g.row(q).id)));
                out.heads.push(MlsRosterHead {
                    row: *head,
                    gen: stated.get(&id).map(|(gen, _)| *gen),
                });
                last = last.max(Some(i));
            }
            let Some(last) = last else {
                return MlsRead::Answer(out);
            };
            let at: Vec<usize> = at.into_iter().collect();
            let past = Past::new(g, last, &at);
            let ids: Vec<EngineRowId> = ask.heads.iter().map(engine).collect();
            let mut roster = seat::members_at(&past, law, spec, &obj, &ids, "member");
            roster.extend(seat::members_at(&past, law, spec, &obj, &ids, seat::AGENT));
            let gone = key_end::revoked_among(c, &roster, &at);
            roster.retain(|k| !gone.contains(k));
            let rows: Vec<&PRow> = at.iter().map(|&q| g.row(q)).collect();
            let keys = spec.key_view().unwrap_or(key_end::none());
            let persons = Persons::over(&rows, law, spec, None, keys).base(&roster);
            let sub = Concluded::with(Graph::new(rows.iter().copied()), None);
            let nodes = Seats::new(&sub, law, spec, None).holders(seat::NODE, &obj, None);
            out.seats = ask
                .members
                .iter()
                .filter(|m| persons.contains(*m) && !nodes.contains(*m))
                .cloned()
                .collect();
            out.versions = versions
                .iter()
                .filter(|&&v| !versions.iter().any(|&o| o != v && g.in_past(v, o)))
                .filter_map(|&v| {
                    let row = g.row(v).id;
                    stated.get(&row).map(|&(gen, suite)| MlsVersion {
                        row: RowId(row.0),
                        gen,
                        suite,
                    })
                })
                .collect();
            MlsRead::Answer(out)
        }))
    }

    pub(super) async fn mls_uncited_key_endings_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        adds: &[String],
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<RowId>>, PortError> {
        let gid = Self::mls_room(room)?;
        let owned = stated(trees);
        let sel = match &group {
            MlsGroupSel::Chat => MlsGroup::Chat { gen: GEN },
            MlsGroupSel::Of(id) => MlsGroup::Of(id),
        };
        read(
            self.gathers("mls_uncited_key_endings")
                .mls_uncited_key_endings(&gid, adds, sel, trees_of(trees, owned.as_ref()))
                .await
                .map(|ends| {
                    let rows: std::collections::BTreeSet<[u8; 32]> =
                        ends.iter().flat_map(|e| &e.cite).map(|r| r.0).collect();
                    rows.into_iter().map(RowId).collect()
                }),
        )
    }

    pub(super) async fn mls_device_seated_impl(
        &self,
        room: &str,
        device: &str,
    ) -> Result<MlsRead<bool>, PortError> {
        let gid = Self::mls_room(room)?;
        let kid = ciris_verify_core::edition2::identity_ref_thumbprint(device)
            .ok_or_else(|| unavailable("the device is not a key reference"))?;
        match self.room_member_impl(&gid, &kid).await? {
            // The person holds the seat; the device leafs for it only while it
            // is on the person's list now. A removal keeps the person's seat
            // (Kernel R3a), never the removed key's place in a group: a
            // Welcome to it would hand the group's key to a removed phone.
            crate::store_port::RoomMember::Member { identity, .. } if identity != device => {
                let dir = self.dir();
                let devices = ciris_persist::ask::seats::devices_of(
                    dir.as_ref(),
                    &identity,
                    false,
                    ciris_persist::ask::seats::Reader::Everyone,
                )
                .await;
                match devices {
                    Ok(ds) => Ok(MlsRead::Answer(
                        ds.iter().any(|d| d.live && d.key == device),
                    )),
                    Err(e) => Err(unavailable(e)),
                }
            }
            crate::store_port::RoomMember::Member { .. } => Ok(MlsRead::Answer(true)),
            crate::store_port::RoomMember::NotMember => Ok(MlsRead::Answer(false)),
            crate::store_port::RoomMember::Waiting(_) => {
                Err(unavailable("the device's seat waits on a row"))
            }
        }
    }

    pub(super) async fn mls_draft_vouch_withdrawal_impl(
        &self,
        pen: &MlsPen,
        presentation: &[u8],
        room: &MlsRoomRef,
        asserted_at_ms: u64,
    ) -> Result<MlsWithdrawalDraft, PortError> {
        let (statement, _) = split_presentation(presentation)
            .ok_or_else(|| unavailable("the presentation is of no vouch"))?;
        match self
            .engine
            .mls_leaf_vouch_withdrawal(&pen_of(pen), &statement, room_of(room), asserted_at_ms)
            .await
        {
            Ok(d) => Ok(MlsWithdrawalDraft::Draft(draft_of(&d))),
            Err(MlsError::WithdrawalUnanswered(row)) => {
                Ok(MlsWithdrawalDraft::Unanswered(RowId(row.0)))
            }
            Err(e) => Err(unavailable(e)),
        }
    }
}
