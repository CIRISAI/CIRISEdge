//! The MLS verbs of the real adapter (J10): drafts from
//! `ask::produce::mls`, readings from `Engine::mls_*`. Edge reads no MLS row.
//!
//! Every bound edge states is checked before the store is called
//! ([`MlsPort`](crate::store_port::mls) tokens), so a refusal from the store
//! cannot come from edge. A reading that waits on a row not held is
//! [`MlsRead::Waits`], never a "no".

use std::collections::BTreeMap;

use ciris_persist::ask::mls::{MlsError, MlsGroup, MlsState as EngineState, Trees};
use ciris_persist::ask::produce::mls::{
    self as pm, CommitFacts, KeyPackageFacts, LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{GroupKind, Pen, RoomVoice};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_identity;

use super::{EngineRowId, PersistStore, PortError, RowId};
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, CommitRow, KeyPackageDraft, KeyPackageRow, LeafVouchDraft,
    MlsBlindDraft, MlsCursor, MlsDelta, MlsDraft, MlsGroupSel, MlsPage, MlsPen, MlsRead,
    MlsRoomKind, MlsRoomRef, MlsTrees, MlsVoice, MlsVouchPlacement, WelcomeDraft, WelcomeRow,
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
        MlsVoice::Private(r) => Some(r.0),
    }
}

fn draft_of(d: &Draft) -> MlsDraft {
    MlsDraft {
        protected: d.protected.clone(),
        payload: d.payload.clone(),
        sig_structure: d.sig_structure.clone(),
    }
}

/// The reader's state as persist takes it. `s.me` is not passed: persist's
/// reads take the reader's device once its head is built on Kernel 0.6.21
/// (`branch_standing_from`, `commit_head_from`, `commit_delta_from`).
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

/// The store's answer, a wait turned into [`MlsRead::Waits`].
fn read<T>(r: Result<T, MlsError>) -> Result<MlsRead<T>, PortError> {
    match r {
        Ok(v) => Ok(MlsRead::Answer(v)),
        Err(MlsError::Waiting(row)) => Ok(MlsRead::Waits(RowId(row.0))),
        Err(e) => Err(unavailable(e)),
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

    pub(super) fn mls_draft_key_package_impl(
        pen: &MlsPen,
        req: &KeyPackageDraft,
    ) -> Result<MlsDraft, PortError> {
        req.check_welcome_key()
            .map_err(|t| PortError::Unavailable(t.to_owned()))?;
        if req.cites_commit.is_some() {
            // The join row's cite: persist's producer takes it from 62.0.5
            // (the roll's pin); 62.0.4 has no field for it.
            return Err(unavailable("a KeyPackage's cite needs persist 62.0.5"));
        }
        let vd = voice_digest(&req.voice);
        let facts = KeyPackageFacts {
            room: room_of(&req.room),
            message: &req.message,
            voice: vd.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
            kem_xwing_pubkey: req.kem_xwing_pubkey.as_deref(),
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
        if !req.cites.is_empty() {
            // The withdrawals a re-add answers: persist's producer names them
            // under `refs.also.cites` from 62.0.5 (the roll's pin).
            return Err(unavailable(
                "a Commit's withdrawal cites need persist 62.0.5",
            ));
        }
        let head = req.head.0;
        let prev = req.prev.map(|r| r.0);
        let further: Vec<[u8; 32]> = req.further_prev.iter().map(|r| r.0).collect();
        let spends: Vec<[u8; 32]> = req.spends.iter().map(|r| r.0).collect();
        let facts = CommitFacts {
            room: room_of(&req.room),
            message: &req.message,
            head: &head,
            prev: prev.as_ref(),
            further_prev: &further,
            spends: &spends,
            group: Some(&req.group),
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
        let facts = WelcomeFacts {
            joiner: &req.joiner,
            message: &req.message,
            commit: &commit,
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
        let rooms: Vec<([u8; 32], &str)> =
            req.rooms.iter().map(|(k, r)| (*k, r.as_str())).collect();
        let vd = voice_digest(&req.voice);
        let facts = LeafVouchFacts {
            rooms: &rooms,
            valid_from_ms: req.valid_from_ms,
            valid_until_ms: req.valid_until_ms,
            placement: match &req.placement {
                MlsVouchPlacement::SelfCollective => VouchPlacement::SelfCollective,
                MlsVouchPlacement::Room(r) => VouchPlacement::Room(room_of(r)),
            },
            voice: vd.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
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
        let t = trees_of(trees, owned.as_ref());
        let r = match &group {
            MlsGroupSel::Chat => self.engine.mls_commit_head(&room, MlsGroup::Chat, t).await,
            MlsGroupSel::Of(id) => {
                self.engine
                    .mls_commit_head(&room, MlsGroup::Of(id), t)
                    .await
            }
        };
        match r {
            Ok(H::Empty) => Ok(CommitHeadAnswer::Empty),
            Ok(H::One(r)) => Ok(CommitHeadAnswer::One(RowId(r.0))),
            Ok(H::Fork(s)) => Ok(CommitHeadAnswer::Fork(
                s.iter().map(|r| RowId(r.0)).collect(),
            )),
            Ok(H::Waits(r)) | Err(MlsError::Waiting(r)) => Ok(CommitHeadAnswer::Waits(RowId(r.0))),
            Err(e) => Err(unavailable(e)),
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
        read(
            self.engine
                .mls_branch_standing(
                    &room,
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
        read(
            self.engine
                .mls_commit_delta(
                    &room,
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
            self.engine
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
            self.engine
                .mls_key_package_servable(&EngineRowId(package.0), trees_of(trees, owned.as_ref()))
                .await,
        )
    }
}

// ---- The runtime's reads, by scan until persist 62.1 (J11) ---------------
//
// Persist 62.1 brings `mls_unspent_key_packages`, `mls_welcomes_for` and
// `mls_commits_after` as indexed reads. Until then these read the held rows of
// the family (`edition2_statements_about` by `sub`, or a scan for a room's
// Commits, as persist's own `ask::mls` gathers them) and ask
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
    async fn load_prow(&self, id: &EngineRowId) -> Result<Option<PRow>, PortError> {
        match prow::load_row(&*self.dir(), id).await {
            Ok(Loaded::Row(p)) => Ok(Some(*p)),
            Ok(_) => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }

    async fn rows_of_family_about(&self, prefix: &str, sub: &str) -> Result<Vec<PRow>, PortError> {
        let ids = prow::rows_about_in_family(&*self.dir(), &family_id(prefix), sub)
            .await
            .map_err(unavailable)?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(p) = self.load_prow(&id).await? {
                out.push(p);
            }
        }
        Ok(out)
    }

    pub(super) async fn mls_unspent_key_packages_impl(
        &self,
        room: &str,
        member: &str,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<Vec<KeyPackageRow>>, PortError> {
        let room_id = Self::mls_room(room)?;
        let owned = stated(trees);
        let mut out = Vec::new();
        let mut spent_last_resort = Vec::new();
        for p in self.rows_of_family_about(P_KEY_PACKAGE, member).await? {
            if !is_assertion(&p) || room_text_of(&p).as_deref() != Some(room) {
                continue;
            }
            let Some(message) = bytes_of(&p, "message") else {
                continue;
            };
            let spent = match self
                .engine
                .mls_key_package_spent(&room_id, &p.id, trees_of(trees, owned.as_ref()))
                .await
            {
                Ok(spent) => spent,
                Err(MlsError::Waiting(r)) => return Ok(MlsRead::Waits(RowId(r.0))),
                Err(e) => return Err(unavailable(e)),
            };
            let row = KeyPackageRow {
                row: RowId(p.id.0),
                member: p.sub.clone(),
                kem_xwing_pubkey: bytes_of(&p, "kem_xwing_pubkey"),
                message,
            };
            if !spent {
                out.push(row);
            } else if crate::store_port::mls::message_is_last_resort(&row.message) {
                spent_last_resort.push(row);
            }
        }
        Ok(MlsRead::Answer(
            crate::store_port::mls::unspent_with_last_resort(out, spent_last_resort),
        ))
    }

    pub(super) async fn mls_welcomes_for_impl(
        &self,
        joiner: &str,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<WelcomeRow>, PortError> {
        let mut items = Vec::new();
        for p in self.rows_of_family_about(P_WELCOME, joiner).await? {
            if !is_assertion(&p) {
                continue;
            }
            let cites = named(&p, "also:cites");
            let (Some(message), [commit]) = (bytes_of(&p, "message"), cites.as_slice()) else {
                continue;
            };
            items.push(WelcomeRow {
                row: RowId(p.id.0),
                committer: p.author.clone().unwrap_or_else(|| p.sub.clone()),
                joiner: p.sub.clone(),
                commit: *commit,
                message,
            });
        }
        Ok(MlsPage { items, next: None })
    }

    pub(super) async fn mls_commits_after_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        _cursor: Option<&MlsCursor>,
    ) -> Result<MlsPage<CommitRow>, PortError> {
        // The chat group's MLS id (CC 5.1: SHA-256 over
        // `["CEG-mls-group/2", room]`), not the room's own id: a Commit row
        // that states no group is the chat group's.
        let chat: [u8; 32] = ciris_verify_core::edition2::room::mls_group_id(room)
            .map_err(|e| PortError::Unavailable(format!("not a room: {e:?}")))?;
        let want = match group {
            MlsGroupSel::Chat => chat,
            MlsGroupSel::Of(g) => g,
        };
        let dir = self.dir();
        let scan = prow::Scan::of(&*dir).await.map_err(unavailable)?;
        let fc = family_id(P_COMMIT);
        let mut items = Vec::new();
        for (id, r) in &scan.rows {
            if r.family != fc {
                continue;
            }
            let Some(mut p) = self.load_prow(id).await? else {
                continue;
            };
            if !is_assertion(&p) || room_text_of(&p).as_deref() != Some(room) {
                continue;
            }
            let stated = bytes_of(&p, "group").and_then(|b| <[u8; 32]>::try_from(b).ok());
            if stated.unwrap_or(chat) != want {
                continue;
            }
            let Some(message) = bytes_of(&p, "message") else {
                continue;
            };
            mls_derive(&mut p);
            items.push(CommitRow {
                row: RowId(p.id.0),
                committer: p.sub.clone(),
                message,
                group: stated,
                head: named(&p, "head").first().copied(),
                prev: p.mls.prev.map(|r| RowId(r.0)),
                further_prev: p.mls.further_prev.iter().map(|r| RowId(r.0)).collect(),
                spends: p.mls.cites.iter().map(|r| RowId(r.0)).collect(),
                // 62.0.4 names no withdrawal under a Commit's cites (its
                // producer takes none); every cite reads as a spend.
                cites: Vec::new(),
            });
        }
        Ok(MlsPage { items, next: None })
    }

    /// Interim, until persist 62.0.5 (Kernel 0.6.22 `welcome_starts`): only
    /// the first half of the Joiner arm (CC pre16 5.1). A Welcome gives a start
    /// where the reader signed no Commit of the group; any other reader gets
    /// "no start" (the Asked and Acknowledged arms, and the second half of
    /// Joiner, need the join row's cite, which 62.0.4 does not carry). No `me`
    /// stated is no reader: the read waits. Replaced by persist's reading at
    /// the roll's persist pin (62.0.5).
    pub(super) async fn mls_welcome_starts_impl(
        &self,
        room: &str,
        group: MlsGroupSel,
        welcome: &WelcomeRow,
        trees: MlsTrees<'_>,
    ) -> Result<MlsRead<bool>, PortError> {
        let MlsTrees::Stated(crate::store_port::mls::MlsState { me: Some(me), .. }) = trees else {
            return Err(unavailable("a start is read for a stated reader"));
        };
        if welcome.joiner != *me {
            return Ok(MlsRead::Answer(false));
        }
        let page = self.mls_commits_after_impl(room, group, None).await?;
        if !page.items.iter().any(|c| c.row == welcome.commit) {
            return Ok(MlsRead::Waits(welcome.commit));
        }
        Ok(MlsRead::Answer(
            !page.items.iter().any(|c| c.committer == *me),
        ))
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
