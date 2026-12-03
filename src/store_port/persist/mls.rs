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
    CommitDraft, CommitHeadAnswer, KeyPackageDraft, LeafVouchDraft, MlsBlindDraft, MlsDelta,
    MlsDraft, MlsGroupSel, MlsPen, MlsRead, MlsRoomKind, MlsRoomRef, MlsTrees, MlsVoice,
    MlsVouchPlacement, WelcomeDraft,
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
