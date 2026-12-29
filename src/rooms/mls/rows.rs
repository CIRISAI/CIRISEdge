//! MLS rows: sign with the member's key, offer to the store, and the
//! store-backed [`Standing`] (J10).
//!
//! A row is drafted by the store ([`StorePort::mls_draft_commit`] and its
//! siblings), signed here with the **member's** signer, assembled, and offered
//! through [`StorePort::put`]. Never the node key: a Commit signed by it is
//! admitted but never stands, so a signer whose thumbprint is the node key's is
//! refused before anything is signed ([`MLS_SIGNER_IS_NODE_KEY`]).
//!
//! [`PortStanding`] answers J8's [`Standing`] from the store's readings. The
//! trait is synchronous and the store's readings are not, so the answers are
//! read ahead ([`PortStanding::refresh_branch`], [`PortStanding::note_removal`])
//! and `branch` / `removal_pending` read what was last asked: a Commit not asked
//! yet is `Waits` (never `Stands`), and a removal not asked yet is pending (no
//! key is derived on a guess).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::erasable::{BlindDraft, DisclosureSet};
use openmls::prelude::{ContentType, MlsMessageIn, ProtocolMessage};
use tls_codec::Deserialize as _;

use super::group::{Standing, StandingAnswer};
use super::ids::GroupRef;
#[cfg(test)]
use super::state::RoomState;
use crate::store_port::mls::{
    CommitDraft, CommitHeadAnswer, KeyPackageDraft, LeafVouchDraft, MlsBlindDraft, MlsDraft,
    MlsGroupSel, MlsPen, MlsRead, MlsRoomRef, MlsTrees, MlsVoice, MlsWithdrawalDraft, WelcomeDraft,
    MLS_COMMIT_GROUP_MISMATCH, MLS_KEY_PACKAGE_NOT_SERVABLE, MLS_KEY_PACKAGE_NOT_SERVED_UNSTATED,
    MLS_ROW_DRAFTED, MLS_ROW_PUT, MLS_SIGNER_IS_NODE_KEY, MLS_SIGNER_NOT_AS_IDENTITY,
    MLS_STORE_WAITS, MLS_VOUCH_OUT_OF_BOUNDS,
};
use crate::store_port::{NewRow, PortError, PutOutcome, RowId, StorePort};

/// A signer of MLS rows: the member's key, never the node's.
#[async_trait]
pub trait MlsRowSigner: Send + Sync {
    /// The signing key's thumbprint and reference, and the member it signs as.
    fn pen(&self) -> MlsPen;
    /// The composite signature of `message`.
    async fn sign_composite(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// A member signer over a persist [`LocalSigner`](ciris_persist::signing::LocalSigner).
pub struct LocalMlsSigner {
    signer: Arc<ciris_persist::signing::LocalSigner>,
    pen: MlsPen,
}

impl LocalMlsSigner {
    /// The member signer over a key that signs as itself: an agent's, a
    /// person's first key, a room key that is its voice's first.
    ///
    /// # Errors
    /// The signer has no PQC half, so no composite identity.
    pub async fn new(signer: Arc<ciris_persist::signing::LocalSigner>) -> Result<Self, String> {
        let (kid, device) = signer_identity(&signer).await.map_err(|e| e.to_string())?;
        Ok(Self {
            signer,
            pen: MlsPen {
                kid,
                iss: device.clone(),
                device,
            },
        })
    }

    /// The member signer over a roster key: it signs as the person whose
    /// roster seats it in `store` (CC 2.6.1.7), or as itself where none does.
    ///
    /// # Errors
    /// As [`Self::new`]; the store could not read the key's seat.
    pub async fn seated(
        signer: Arc<ciris_persist::signing::LocalSigner>,
        store: &dyn StorePort,
    ) -> Result<Self, String> {
        let mut s = Self::new(signer).await?;
        s.pen.iss = store
            .mls_signer_seat(&s.pen.device)
            .await
            .map_err(|e| e.to_string())?
            .identity;
        Ok(s)
    }
}

#[async_trait]
impl MlsRowSigner for LocalMlsSigner {
    fn pen(&self) -> MlsPen {
        self.pen.clone()
    }

    async fn sign_composite(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.signer
            .sign_composite(message)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Why a row was not put.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MlsRowError {
    /// The signer is the node key; named by its token.
    #[error("{0}")]
    Refused(&'static str),
    /// The store could not draft or take the row.
    #[error("store: {0}")]
    Store(String),
    /// The signer failed.
    #[error("sign: {0}")]
    Sign(String),
}

impl MlsRowError {
    /// The counter token of the refusal, where it has one.
    #[must_use]
    pub fn token(&self) -> Option<&'static str> {
        match self {
            Self::Refused(t) => Some(t),
            _ => None,
        }
    }
}

impl From<PortError> for MlsRowError {
    fn from(e: PortError) -> Self {
        match e {
            PortError::Unavailable(m) | PortError::Corrupt(m) => {
                // A bound edge states comes back as its token.
                match [
                    MLS_VOUCH_OUT_OF_BOUNDS,
                    crate::store_port::mls::MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH,
                ]
                .into_iter()
                .find(|t| *t == m)
                {
                    Some(t) => Self::Refused(t),
                    None => Self::Store(m),
                }
            }
        }
    }
}

/// A row signed and offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Put {
    /// The signed statement, as put.
    pub statement: Arc<[u8]>,
    /// What the store said.
    pub outcome: PutOutcome,
    /// A leaf vouch's disclosures (the one for a room goes with its presentation).
    pub disclosures: Vec<Vec<u8>>,
}

/// Drafts, signs and puts the MLS rows.
pub struct MlsRows {
    store: Arc<dyn StorePort>,
    count: Arc<dyn Fn(&'static str) + Send + Sync>,
    /// Rows the store took (admitted or held): what replication has to offer.
    placed: std::sync::atomic::AtomicU64,
    /// Whom each of them is told to at once ([`Self::tell`]).
    told: std::sync::OnceLock<tokio::sync::broadcast::Sender<NewRow>>,
}

impl MlsRows {
    /// Rows over `store`, counting through `count`.
    pub fn new(store: Arc<dyn StorePort>, count: Arc<dyn Fn(&'static str) + Send + Sync>) -> Self {
        Self {
            store,
            count,
            placed: std::sync::atomic::AtomicU64::new(0),
            told: std::sync::OnceLock::new(),
        }
    }

    /// Each row the store takes from now on is told to `sessions` as well, which offer it
    /// before all else: a call or a room waits for it.
    pub fn tell(&self, sessions: tokio::sync::broadcast::Sender<NewRow>) {
        let _ = self.told.set(sessions);
    }

    /// Tell the sessions of a row the store took.
    async fn say(&self, statement: &Arc<[u8]>) {
        let Some(told) = self.told.get().filter(|t| t.receiver_count() > 0) else {
            return;
        };
        if let Ok(Some((id, row))) = self.store.id_of(statement).await {
            let facts = self.store.row_facts(statement);
            let family = facts.map_or_else(|| Arc::from("mls:"), |f| Arc::clone(&f.family));
            let size = statement.len();
            let _ = told.send(NewRow {
                id,
                row,
                family,
                size,
            });
        }
    }

    /// How many rows the store has taken from these rows (admitted, or held
    /// on a wait): when it moves, replication has a row to offer.
    #[must_use]
    pub fn placed(&self) -> u64 {
        self.placed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Who signs the next row and the voice it names. A signer that is the
    /// node key is refused before anything is signed. In a private room the
    /// room key names its voice roster's head (`voice`, the seat's). Any other
    /// signer's voice is the store's: the newest head of its person's key
    /// roster that seats it, or none for a key in no roster (an agent). A
    /// signer whose stated identity is not the one its key signs as is
    /// refused: its row would speak for no party.
    async fn member_pen(
        &self,
        signer: &dyn MlsRowSigner,
        voice: MlsVoice,
    ) -> Result<(MlsPen, MlsVoice), MlsRowError> {
        let pen = signer.pen();
        let node = self.store.mls_node_kid().await?;
        if node == pen.kid {
            (self.count)(MLS_SIGNER_IS_NODE_KEY);
            return Err(MlsRowError::Refused(MLS_SIGNER_IS_NODE_KEY));
        }
        if matches!(voice, MlsVoice::Private(_)) {
            return Ok((pen, voice));
        }
        let seat = self.store.mls_signer_seat(&pen.device).await?;
        if seat.identity != pen.iss {
            (self.count)(MLS_SIGNER_NOT_AS_IDENTITY);
            return Err(MlsRowError::Refused(MLS_SIGNER_NOT_AS_IDENTITY));
        }
        let voice = seat.head.map_or(MlsVoice::Public, MlsVoice::Roster);
        Ok((pen, voice))
    }

    async fn sign_put(
        &self,
        signer: &dyn MlsRowSigner,
        draft: &MlsDraft,
        disclosures: Vec<Vec<u8>>,
    ) -> Result<Put, MlsRowError> {
        let statement = self.sign(signer, draft, &disclosures).await?;
        self.put_signed(statement, disclosures).await
    }

    /// Offer a statement this node signed (a Commit kept for a replay).
    ///
    /// # Errors
    /// [`MlsRowError::Store`].
    pub async fn put_signed(
        &self,
        statement: Arc<[u8]>,
        disclosures: Vec<Vec<u8>>,
    ) -> Result<Put, MlsRowError> {
        let outcome = self.store.put(Arc::clone(&statement), None).await?;
        (self.count)(MLS_ROW_PUT);
        if matches!(
            outcome,
            PutOutcome::Admitted | PutOutcome::Held { .. } | PutOutcome::Waiting { .. }
        ) {
            self.placed
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.say(&statement).await;
        }
        if matches!(
            outcome,
            PutOutcome::Waiting { .. } | PutOutcome::Held { .. }
        ) {
            (self.count)(MLS_STORE_WAITS);
        }
        Ok(Put {
            statement,
            outcome,
            disclosures,
        })
    }

    /// Draft and sign a Commit without offering it: the runtime keeps the
    /// statement before the store sees it, so a replay after a crash offers
    /// the very same bytes ([`Self::put_signed`]). The group check and the
    /// node-key refusal are [`Self::put_commit`]'s.
    ///
    /// # Errors
    /// [`MlsRowError`].
    pub async fn sign_commit(
        &self,
        signer: &dyn MlsRowSigner,
        req: &CommitDraft,
    ) -> Result<Arc<[u8]>, MlsRowError> {
        if !commit_group_matches(&req.message, &req.group) {
            (self.count)(MLS_COMMIT_GROUP_MISMATCH);
            return Err(MlsRowError::Refused(MLS_COMMIT_GROUP_MISMATCH));
        }
        let (pen, voice) = self.member_pen(signer, req.voice).await?;
        let req = CommitDraft {
            voice,
            ..req.clone()
        };
        let d = self.store.mls_draft_commit(&pen, &req).await?;
        self.sign(signer, &d, &[]).await
    }

    async fn sign(
        &self,
        signer: &dyn MlsRowSigner,
        draft: &MlsDraft,
        disclosures: &[Vec<u8>],
    ) -> Result<Arc<[u8]>, MlsRowError> {
        (self.count)(MLS_ROW_DRAFTED);
        let sig = signer
            .sign_composite(&draft.sig_structure)
            .await
            .map_err(MlsRowError::Sign)?;
        let d = Draft {
            protected: draft.protected.clone(),
            payload: draft.payload.clone(),
            sig_structure: draft.sig_structure.clone(),
        };
        Ok(if disclosures.is_empty() {
            Arc::from(d.assemble(sig))
        } else {
            let blind = BlindDraft {
                draft: d,
                disclosures: DisclosureSet {
                    disclosures: disclosures.to_vec(),
                },
            };
            Arc::from(blind.assemble(sig))
        })
    }

    /// Whether a KeyPackage may be served: only when this node holds the
    /// room's MLS state (`Stated`: without trees no Commit stands, so a spent
    /// package could not be told), and never a spent one. A wait is not a
    /// serve.
    ///
    /// # Errors
    /// The store cannot answer now.
    pub async fn may_serve_key_package(
        &self,
        package: &RowId,
        trees: MlsTrees<'_>,
    ) -> Result<bool, PortError> {
        if matches!(trees, MlsTrees::Unstated) {
            (self.count)(MLS_KEY_PACKAGE_NOT_SERVED_UNSTATED);
            return Ok(false);
        }
        match self.store.mls_key_package_servable(package, trees).await? {
            MlsRead::Answer(true) => Ok(true),
            MlsRead::Answer(false) => {
                (self.count)(MLS_KEY_PACKAGE_NOT_SERVABLE);
                Ok(false)
            }
            MlsRead::Waits(_) => {
                (self.count)(MLS_STORE_WAITS);
                Ok(false)
            }
        }
    }

    /// Draft, sign and put a KeyPackage.
    ///
    /// # Errors
    /// [`MlsRowError`].
    pub async fn put_key_package(
        &self,
        signer: &dyn MlsRowSigner,
        req: &KeyPackageDraft,
    ) -> Result<Put, MlsRowError> {
        let (pen, voice) = self.member_pen(signer, req.voice).await?;
        let req = KeyPackageDraft {
            voice,
            ..req.clone()
        };
        let d = self.store.mls_draft_key_package(&pen, &req).await?;
        self.sign_put(signer, &d, Vec::new()).await
    }

    /// Draft, sign and put a Commit. The `group` it states must be its MLS
    /// message's group id: a mismatch is refused before drafting.
    ///
    /// # Errors
    /// [`MlsRowError`].
    pub async fn put_commit(
        &self,
        signer: &dyn MlsRowSigner,
        req: &CommitDraft,
    ) -> Result<Put, MlsRowError> {
        if !commit_group_matches(&req.message, &req.group) {
            (self.count)(MLS_COMMIT_GROUP_MISMATCH);
            return Err(MlsRowError::Refused(MLS_COMMIT_GROUP_MISMATCH));
        }
        let (pen, voice) = self.member_pen(signer, req.voice).await?;
        let req = CommitDraft {
            voice,
            ..req.clone()
        };
        let d = self.store.mls_draft_commit(&pen, &req).await?;
        self.sign_put(signer, &d, Vec::new()).await
    }

    /// Draft, sign and put a Welcome.
    ///
    /// # Errors
    /// [`MlsRowError`].
    pub async fn put_welcome(
        &self,
        signer: &dyn MlsRowSigner,
        req: &WelcomeDraft,
    ) -> Result<Put, MlsRowError> {
        let (pen, voice) = self.member_pen(signer, req.voice).await?;
        let req = WelcomeDraft {
            voice,
            ..req.clone()
        };
        let d = self.store.mls_draft_welcome(&pen, &req).await?;
        self.sign_put(signer, &d, Vec::new()).await
    }

    /// Draft, sign and put a leaf vouch; the disclosures come back for edge to
    /// keep sealed.
    ///
    /// # Errors
    /// [`MlsRowError`]; a vouch over its bounds is refused before the store
    /// is called ([`MLS_VOUCH_OUT_OF_BOUNDS`]).
    pub async fn put_leaf_vouch(
        &self,
        signer: &dyn MlsRowSigner,
        req: &LeafVouchDraft,
    ) -> Result<Put, MlsRowError> {
        if let Err(t) = req.check_bounds() {
            (self.count)(t);
            return Err(MlsRowError::Refused(t));
        }
        let (pen, voice) = self.member_pen(signer, req.voice).await?;
        let req = LeafVouchDraft {
            voice,
            ..req.clone()
        };
        let MlsBlindDraft { draft, disclosures } =
            self.store.mls_draft_leaf_vouch(&pen, &req).await?;
        self.sign_put(signer, &draft, disclosures).await
    }

    /// Draft and sign the withdrawal of `signer`'s vouch `presentation` at
    /// `room`'s scope, without offering it: the runtime keeps the statement
    /// first, so a restart offers the very same row ([`Self::put_signed`]).
    ///
    /// # Errors
    /// [`MlsRowError`].
    pub async fn sign_withdrawal(
        &self,
        signer: &dyn MlsRowSigner,
        voice: MlsVoice,
        presentation: &[u8],
        room: &MlsRoomRef,
        asserted_at_ms: u64,
    ) -> Result<SignedWithdrawal, MlsRowError> {
        let (pen, _) = self.member_pen(signer, voice).await?;
        match self
            .store
            .mls_draft_vouch_withdrawal(&pen, presentation, room, asserted_at_ms)
            .await?
        {
            MlsWithdrawalDraft::Draft(d) => {
                Ok(SignedWithdrawal::Signed(self.sign(signer, &d, &[]).await?))
            }
            MlsWithdrawalDraft::Unanswered(row) => Ok(SignedWithdrawal::Unanswered(row)),
        }
    }
}

/// What [`MlsRows::sign_withdrawal`] made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedWithdrawal {
    /// The signed statement, not offered yet.
    Signed(Arc<[u8]>),
    /// None: the device's withdrawal in this row is named by no Commit yet
    /// (CC 5.1: at most one unanswered).
    Unanswered(RowId),
}

/// The group id an MLS Commit message is framed in, `None` for bytes that are
/// not a protocol Commit. Public in both private and public messages.
#[must_use]
pub fn mls_message_group_id(bytes: &[u8]) -> Option<Vec<u8>> {
    let msg = MlsMessageIn::tls_deserialize(&mut &*bytes).ok()?;
    let proto: ProtocolMessage = msg.try_into_protocol_message().ok()?;
    (proto.content_type() == ContentType::Commit).then(|| proto.group_id().as_slice().to_vec())
}

/// Whether a Commit's stated `group` is its message's group id.
#[must_use]
pub fn commit_group_matches(message: &[u8], group: &[u8; 32]) -> bool {
    mls_message_group_id(message).is_some_and(|g| g.as_slice() == group)
}

/// J8's [`Standing`] over the store's readings, read ahead.
#[derive(Default)]
pub struct PortStanding {
    branches: Mutex<HashMap<[u8; 32], StandingAnswer>>,
    removals: Mutex<HashMap<[u8; 32], bool>>,
}

impl PortStanding {
    /// A fresh one: nothing is asked yet, so nothing stands.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Ask the store whether `commit` of `group` stands, and keep the answer.
    ///
    /// # Errors
    /// The store cannot answer now (a retryable wait; the last answer stays).
    pub async fn refresh_branch(
        &self,
        store: &dyn StorePort,
        group: &GroupRef,
        commit: &[u8; 32],
        trees: MlsTrees<'_>,
    ) -> Result<StandingAnswer, PortError> {
        let a = match store
            .mls_branch_standing(group.room(), &RowId(*commit), trees)
            .await?
        {
            MlsRead::Answer(true) => StandingAnswer::Stands,
            MlsRead::Answer(false) => StandingAnswer::DoesNot,
            MlsRead::Waits(r) => StandingAnswer::Waits(r.0),
        };
        self.branches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(*commit, a);
        Ok(a)
    }

    /// Which of `candidates` (this node's head and its sibling heads) a later
    /// Commit decides for, read from the group's Commit head
    /// (`mls_commit_head`) over `trees`, and kept as each candidate's branch
    /// answer for [`RoomGroup::resolve_forks`](crate::rooms::mls::RoomGroup::resolve_forks).
    ///
    /// The Kernel's `branch_standing` reads whether a Commit is valid; a branch
    /// decided against is still valid (a deciding Commit stands only if both
    /// lines it names do). What decides is the head: `One(h)` with exactly one
    /// candidate on `h`'s `prev` line (walked through `prev_of`) stands and the
    /// rest do not. A `Fork`, an `Empty` head, a head none or several
    /// candidates lead to, and a `Waits` leave every candidate waiting: nothing
    /// moves on an undecided reading.
    ///
    /// # Errors
    /// The store cannot answer now (the last answers stay).
    pub async fn refresh_decision(
        &self,
        store: &dyn StorePort,
        group: &GroupRef,
        candidates: &[[u8; 32]],
        prev_of: &HashMap<[u8; 32], Option<[u8; 32]>>,
        trees: MlsTrees<'_>,
    ) -> Result<Option<[u8; 32]>, PortError> {
        let sel = MlsGroupSel::from(
            group
                .persist_selector()
                .map_err(|e| PortError::Unavailable(e.to_string()))?,
        );
        let head = store.mls_commit_head(group.room(), sel, trees).await?;
        let mut on_line: Option<[u8; 32]> = None;
        let mut wait = None;
        match head {
            CommitHeadAnswer::One(h) => {
                let mut line: HashSet<[u8; 32]> = HashSet::new();
                let mut at = Some(h.0);
                while let Some(r) = at {
                    if !line.insert(r) {
                        break;
                    }
                    at = prev_of.get(&r).copied().flatten();
                }
                let hits: Vec<[u8; 32]> = candidates
                    .iter()
                    .copied()
                    .filter(|c| line.contains(c))
                    .collect();
                if let [one] = hits.as_slice() {
                    on_line = Some(*one);
                }
            }
            CommitHeadAnswer::Waits(r) => wait = Some(r.0),
            CommitHeadAnswer::Empty | CommitHeadAnswer::Fork(_) => {}
        }
        let mut b = self.branches.lock().unwrap_or_else(PoisonError::into_inner);
        for c in candidates {
            let a = match (on_line, wait) {
                (Some(w), _) if w == *c => StandingAnswer::Stands,
                (Some(_), _) => StandingAnswer::DoesNot,
                (None, Some(r)) => StandingAnswer::Waits(r),
                (None, None) => StandingAnswer::Waits(*c),
            };
            b.insert(*c, a);
        }
        Ok(on_line)
    }

    /// Every one of `commits` waits: a fork is open between them.
    pub fn wait_for(&self, commits: &[[u8; 32]]) {
        let mut b = self.branches.lock().unwrap_or_else(PoisonError::into_inner);
        for c in commits {
            b.insert(*c, StandingAnswer::Waits(*c));
        }
    }

    /// Keep whether a removal is owed at the epoch head `commit`: a member is
    /// removed from the room (or a vouch has ended) and its leaf is still in the
    /// tree that Commit left. It is the runtime's reading of its tree against
    /// the roster. What the Commit itself removed is no answer to it: that
    /// removal is done.
    pub fn note_removal(&self, commit: &[u8; 32], owed: bool) {
        self.removals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(*commit, owed);
    }
}

impl Standing for PortStanding {
    fn branch(&self, _group: &GroupRef, commit: &[u8; 32]) -> StandingAnswer {
        self.branches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(commit)
            .copied()
            .unwrap_or(StandingAnswer::Waits(*commit))
    }

    fn removal_pending(&self, _group: &GroupRef, epoch_head: &[u8; 32]) -> bool {
        self.removals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(epoch_head)
            .copied()
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::rooms::mls::test_support::{apply, g, joined, t_create, t_join, t_mint};
    use crate::store_port::mls::{
        CommitHeadAnswer, MlsDelta, MlsGroupSel, MlsRoomKind, MlsRoomRef, MlsSignerSeat, MlsState,
        MlsVoice, MlsVouchPlacement, MLS_KEY_PACKAGE_NOT_SERVABLE,
        MLS_KEY_PACKAGE_NOT_SERVED_UNSTATED, MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH, WELCOME_KEY_LEN,
    };

    const NODE: [u8; 32] = [9; 32];
    const MEMBER: [u8; 32] = [3; 32];

    /// A store that drafts a fixed row, records what is put, and answers the
    /// readings it is told to.
    #[derive(Default)]
    struct Fake {
        drafts: AtomicUsize,
        puts: Mutex<Vec<Arc<[u8]>>>,
        standing: Mutex<Option<MlsRead<bool>>>,
        delta: Mutex<Option<MlsRead<MlsDelta>>>,
        servable: Mutex<Option<MlsRead<bool>>>,
        /// The identity the signer's key signs as (its own where none) and
        /// its head, as `mls_signer_seat` answers.
        seat: Mutex<Option<MlsSignerSeat>>,
        /// The pen and voice each draft was asked with.
        drafted: Mutex<Vec<(MlsPen, MlsVoice)>>,
    }

    fn fixed() -> MlsDraft {
        MlsDraft {
            protected: vec![1],
            payload: vec![2],
            sig_structure: vec![3],
        }
    }

    #[async_trait]
    impl StorePort for Fake {
        async fn put(
            &self,
            statement: Arc<[u8]>,
            _offered: Option<RowId>,
        ) -> Result<PutOutcome, PortError> {
            self.puts.lock().unwrap().push(statement);
            Ok(PutOutcome::Admitted)
        }
        async fn mls_node_kid(&self) -> Result<[u8; 32], PortError> {
            Ok(NODE)
        }
        async fn mls_signer_seat(&self, device: &str) -> Result<MlsSignerSeat, PortError> {
            Ok(self.seat.lock().unwrap().clone().unwrap_or(MlsSignerSeat {
                identity: device.to_owned(),
                head: None,
            }))
        }
        async fn mls_draft_key_package(
            &self,
            pen: &MlsPen,
            req: &KeyPackageDraft,
        ) -> Result<MlsDraft, PortError> {
            self.drafted.lock().unwrap().push((pen.clone(), req.voice));
            req.check_welcome_key()
                .map_err(|t| PortError::Unavailable(t.to_owned()))?;
            self.drafts.fetch_add(1, Ordering::SeqCst);
            Ok(fixed())
        }
        async fn mls_draft_commit(
            &self,
            _: &MlsPen,
            _: &CommitDraft,
        ) -> Result<MlsDraft, PortError> {
            self.drafts.fetch_add(1, Ordering::SeqCst);
            Ok(fixed())
        }
        async fn mls_draft_leaf_vouch(
            &self,
            _: &MlsPen,
            req: &LeafVouchDraft,
        ) -> Result<MlsBlindDraft, PortError> {
            req.check_bounds()
                .map_err(|t| PortError::Unavailable(t.to_owned()))?;
            self.drafts.fetch_add(1, Ordering::SeqCst);
            Ok(MlsBlindDraft {
                draft: fixed(),
                disclosures: vec![vec![7]],
            })
        }
        async fn mls_branch_standing(
            &self,
            _: &str,
            _: &RowId,
            _: MlsTrees<'_>,
        ) -> Result<MlsRead<bool>, PortError> {
            self.standing
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| PortError::Unavailable("unset".into()))
        }
        async fn mls_commit_delta(
            &self,
            _: &str,
            _: &RowId,
            _: MlsTrees<'_>,
        ) -> Result<MlsRead<MlsDelta>, PortError> {
            self.delta
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| PortError::Unavailable("unset".into()))
        }
        async fn mls_key_package_servable(
            &self,
            _: &RowId,
            _: MlsTrees<'_>,
        ) -> Result<MlsRead<bool>, PortError> {
            self.servable
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| PortError::Unavailable("unset".into()))
        }
    }

    struct Signer {
        kid: [u8; 32],
        signed: AtomicUsize,
    }

    #[async_trait]
    impl MlsRowSigner for Signer {
        fn pen(&self) -> MlsPen {
            MlsPen {
                kid: self.kid,
                iss: "urn:ietf:params:oauth:ckt:sha-256:x".into(),
                device: "urn:ietf:params:oauth:ckt:sha-256:x".into(),
            }
        }
        async fn sign_composite(&self, _: &[u8]) -> Result<Vec<u8>, String> {
            self.signed.fetch_add(1, Ordering::SeqCst);
            Ok(vec![0xAA])
        }
    }

    fn rows(store: &Arc<Fake>) -> (MlsRows, Arc<Mutex<Vec<&'static str>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = Arc::clone(&seen);
        let count: Arc<dyn Fn(&'static str) + Send + Sync> =
            Arc::new(move |t| s2.lock().unwrap().push(t));
        let store: Arc<dyn StorePort> = store.clone();
        (MlsRows::new(store, count), seen)
    }

    fn room() -> MlsRoomRef {
        MlsRoomRef {
            kind: MlsRoomKind::Community,
            group: crate::rooms::mls::test_support::room_ref("rows"),
        }
    }

    fn commit_req(message: Vec<u8>, group: [u8; 32]) -> CommitDraft {
        CommitDraft {
            room: room(),
            message,
            head: RowId([1; 32]),
            further_heads: Vec::new(),
            prev: None,
            further_prev: Vec::new(),
            spends: Vec::new(),
            follows: Vec::new(),
            group,
            call: None,
            voice: MlsVoice::Public,
            asserted_at_ms: 1,
        }
    }

    fn kp_req(key: Option<Vec<u8>>) -> KeyPackageDraft {
        KeyPackageDraft {
            room: room(),
            message: vec![1],
            voice: MlsVoice::Public,
            kem_xwing_pubkey: key,
            cites_commit: None,
            asserted_at_ms: 1,
        }
    }

    fn vouch(n: usize, term_ms: u64) -> LeafVouchDraft {
        LeafVouchDraft {
            rooms: (0..n)
                .map(|i| ([u8::try_from(i).unwrap(); 32], format!("group-{i}")))
                .collect(),
            valid_from_ms: 1_000,
            valid_until_ms: 1_000 + term_ms,
            placement: MlsVouchPlacement::SelfCollective,
            voice: MlsVoice::Public,
            asserted_at_ms: 1,
        }
    }

    /// W2 (R23): a roster key's row names the head the store answers, an
    /// agent's names none, a room key's keeps its seat's, whatever the caller
    /// stated for a public room. Would catch: a row drafted with the voice of
    /// the room alone, whose signer then speaks for no party.
    #[tokio::test]
    async fn a_row_names_the_signers_roster_head() {
        let store = Arc::new(Fake::default());
        let (rows, _) = rows(&store);
        let s = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        let head = RowId([0x5e; 32]);
        rows.put_key_package(&s, &kp_req(None)).await.unwrap();
        *store.seat.lock().unwrap() = Some(MlsSignerSeat {
            identity: s.pen().iss,
            head: Some(head),
        });
        rows.put_key_package(&s, &kp_req(None)).await.unwrap();
        let private = KeyPackageDraft {
            voice: MlsVoice::Private(RowId([7; 32])),
            ..kp_req(None)
        };
        rows.put_key_package(&s, &private).await.unwrap();
        let voices: Vec<MlsVoice> = store
            .drafted
            .lock()
            .unwrap()
            .iter()
            .map(|(_, v)| *v)
            .collect();
        assert_eq!(
            voices,
            [
                MlsVoice::Public,
                MlsVoice::Roster(head),
                MlsVoice::Private(RowId([7; 32]))
            ]
        );
    }

    /// W2 (CC 2.6.1.7): a signer stating an identity its key does not sign as
    /// signs nothing. Would catch: a device evicted from its person's roster
    /// (or seated since its seat was installed) still placing rows that speak
    /// for no party.
    #[tokio::test]
    async fn a_signer_that_does_not_sign_as_its_stated_identity_signs_nothing() {
        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let s = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        *store.seat.lock().unwrap() = Some(MlsSignerSeat {
            identity: "a person".into(),
            head: Some(RowId([0x5e; 32])),
        });
        let e = rows.put_key_package(&s, &kp_req(None)).await.unwrap_err();
        assert_eq!(e, MlsRowError::Refused(MLS_SIGNER_NOT_AS_IDENTITY));
        assert_eq!(s.signed.load(Ordering::SeqCst), 0, "nothing was signed");
        assert_eq!(store.drafts.load(Ordering::SeqCst), 0, "nor drafted");
        assert!(seen.lock().unwrap().contains(&MLS_SIGNER_NOT_AS_IDENTITY));
    }

    #[tokio::test]
    async fn edge_refuses_to_sign_an_mls_draft_with_the_node_key() {
        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let node = Signer {
            kid: NODE,
            signed: AtomicUsize::new(0),
        };
        let e = rows
            .put_key_package(&node, &kp_req(None))
            .await
            .unwrap_err();
        assert_eq!(e, MlsRowError::Refused(MLS_SIGNER_IS_NODE_KEY));
        assert_eq!(node.signed.load(Ordering::SeqCst), 0, "nothing was signed");
        assert!(store.puts.lock().unwrap().is_empty(), "nothing was put");
        assert_eq!(
            store.drafts.load(Ordering::SeqCst),
            0,
            "nothing was drafted"
        );
        assert_eq!(*seen.lock().unwrap(), vec![MLS_SIGNER_IS_NODE_KEY]);
        // The same request under a member key is signed and put.
        let member = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        let p = rows.put_key_package(&member, &kp_req(None)).await.unwrap();
        assert_eq!(p.outcome, PutOutcome::Admitted);
        assert_eq!(member.signed.load(Ordering::SeqCst), 1);
        assert_eq!(store.puts.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_welcome_key_of_any_length_but_1216_is_refused_before_persist() {
        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let member = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        for len in [0usize, 1, WELCOME_KEY_LEN - 1, WELCOME_KEY_LEN + 1] {
            let e = rows
                .put_key_package(&member, &kp_req(Some(vec![0; len])))
                .await
                .unwrap_err();
            assert_eq!(
                e.token(),
                Some(MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH),
                "len {len}"
            );
        }
        assert_eq!(store.drafts.load(Ordering::SeqCst), 0);
        assert!(seen.lock().unwrap().is_empty() || !seen.lock().unwrap().contains(&MLS_ROW_PUT));
        rows.put_key_package(&member, &kp_req(Some(vec![0; WELCOME_KEY_LEN])))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_vouch_over_32_rooms_or_30_days_is_not_drafted() {
        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let member = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        let day = 24 * 60 * 60 * 1000;
        for bad in [
            vouch(33, day),
            vouch(0, day),
            vouch(1, 30 * day + 1),
            vouch(1, 0),
        ] {
            let e = rows.put_leaf_vouch(&member, &bad).await.unwrap_err();
            assert_eq!(e, MlsRowError::Refused(MLS_VOUCH_OUT_OF_BOUNDS));
        }
        assert_eq!(store.drafts.load(Ordering::SeqCst), 0, "never drafted");
        assert_eq!(
            seen.lock()
                .unwrap()
                .iter()
                .filter(|t| **t == MLS_VOUCH_OUT_OF_BOUNDS)
                .count(),
            4
        );
        // The edges are in bounds, and the disclosures come back to keep.
        for ok in [vouch(32, 30 * day), vouch(1, 1)] {
            let p = rows.put_leaf_vouch(&member, &ok).await.unwrap();
            assert_eq!(p.disclosures, vec![vec![7]]);
        }
    }

    #[tokio::test]
    async fn a_commit_whose_group_differs_from_its_mls_group_id_is_refused_before_use() {
        let a = t_create(RoomState::in_memory_for_tests(), "rows-grp", "node-a", 16)
            .await
            .unwrap();
        let (mb, kpb) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kpb).await.unwrap();
        let b = t_join(
            RoomState::in_memory_for_tests(),
            "rows-grp",
            mb,
            add.welcome().unwrap(),
            16,
        )
        .await
        .unwrap();
        joined(&b, &add).await;
        let _ = apply;
        let gid = g("rows-grp").group_id().unwrap();
        assert!(commit_group_matches(add.commit(), &gid));
        assert!(!commit_group_matches(add.commit(), &[0xEE; 32]));
        assert!(!commit_group_matches(b"not an mls message", &gid));

        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let member = Signer {
            kid: MEMBER,
            signed: AtomicUsize::new(0),
        };
        let e = rows
            .put_commit(&member, &commit_req(add.commit().to_vec(), [0xEE; 32]))
            .await
            .unwrap_err();
        assert_eq!(e, MlsRowError::Refused(MLS_COMMIT_GROUP_MISMATCH));
        assert_eq!(store.drafts.load(Ordering::SeqCst), 0);
        assert!(store.puts.lock().unwrap().is_empty());
        assert_eq!(*seen.lock().unwrap(), vec![MLS_COMMIT_GROUP_MISMATCH]);
        rows.put_commit(&member, &commit_req(add.commit().to_vec(), gid))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn standing_reads_what_the_store_said_and_never_guesses() {
        let store = Arc::new(Fake::default());
        let st = PortStanding::new();
        let group = g("rows-st");
        let c = [5u8; 32];
        // Nothing asked: it waits on the commit, and a removal is pending.
        assert_eq!(st.branch(&group, &c), StandingAnswer::Waits(c));
        assert!(st.removal_pending(&group, &c));
        let trees = MlsState::default();
        *store.standing.lock().unwrap() = Some(MlsRead::Answer(true));
        let a = st
            .refresh_branch(&*store, &group, &c, MlsTrees::Stated(&trees))
            .await
            .unwrap();
        assert_eq!((a, st.branch(&group, &c)), (StandingAnswer::Stands, a));
        *store.standing.lock().unwrap() = Some(MlsRead::Answer(false));
        st.refresh_branch(&*store, &group, &c, MlsTrees::Unstated)
            .await
            .unwrap();
        assert_eq!(st.branch(&group, &c), StandingAnswer::DoesNot);
        *store.standing.lock().unwrap() = Some(MlsRead::Waits(RowId([6; 32])));
        st.refresh_branch(&*store, &group, &c, MlsTrees::Unstated)
            .await
            .unwrap();
        assert_eq!(st.branch(&group, &c), StandingAnswer::Waits([6; 32]));
        // A store that cannot answer leaves the last answer.
        *store.standing.lock().unwrap() = None;
        assert!(st
            .refresh_branch(&*store, &group, &c, MlsTrees::Unstated)
            .await
            .is_err());
        assert_eq!(st.branch(&group, &c), StandingAnswer::Waits([6; 32]));
        // Removals: owed until the runtime says none is.
        st.note_removal(&c, false);
        assert!(!st.removal_pending(&group, &c));
        st.note_removal(&c, true);
        assert!(st.removal_pending(&group, &c));
        assert_eq!(
            MlsGroupSel::from(group.persist_selector().unwrap()),
            MlsGroupSel::Chat
        );
        let _ = CommitHeadAnswer::Empty;
    }

    #[tokio::test]
    async fn a_node_without_the_rooms_mls_state_serves_no_key_package() {
        let store = Arc::new(Fake::default());
        let (rows, seen) = rows(&store);
        let pkg = RowId([4; 32]);
        *store.servable.lock().unwrap() = Some(MlsRead::Answer(true));
        // No state for the room: not served, and the store is not asked.
        assert!(!rows
            .may_serve_key_package(&pkg, MlsTrees::Unstated)
            .await
            .unwrap());
        assert_eq!(
            *seen.lock().unwrap(),
            vec![MLS_KEY_PACKAGE_NOT_SERVED_UNSTATED]
        );
        // With state: the store's answer, and a spent one is not served.
        let st = MlsState::default();
        assert!(rows
            .may_serve_key_package(&pkg, MlsTrees::Stated(&st))
            .await
            .unwrap());
        *store.servable.lock().unwrap() = Some(MlsRead::Answer(false));
        assert!(!rows
            .may_serve_key_package(&pkg, MlsTrees::Stated(&st))
            .await
            .unwrap());
        assert!(seen.lock().unwrap().contains(&MLS_KEY_PACKAGE_NOT_SERVABLE));
        // A wait is not a serve and not a refusal of the package.
        *store.servable.lock().unwrap() = Some(MlsRead::Waits(RowId([2; 32])));
        assert!(!rows
            .may_serve_key_package(&pkg, MlsTrees::Stated(&st))
            .await
            .unwrap());
        assert!(seen.lock().unwrap().contains(&MLS_STORE_WAITS));
    }
}
