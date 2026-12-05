//! The MLS rows through the port (J10): the drafts edge signs with a member's
//! key, and the Kernel's readings over the rows the store holds.
//!
//! Edge never reads an MLS row's fields and never decides a rule. The store
//! drafts (`ask::produce::mls`, pure and unsigned), edge signs the draft's
//! `sig_structure` with the **member's** signer (never the node key: a
//! node-signed Commit is admitted but never stands) and offers the statement
//! through [`StorePort::put`](super::StorePort::put). The readings
//! (`mls_commit_head`, `mls_branch_standing`, `mls_commit_delta`,
//! `mls_key_package_spent_by`, `mls_key_package_servable`) are the store's,
//! asked with the caller's [`MlsState`] ([`MlsTrees::Stated`]) or none
//! ([`MlsTrees::Unstated`]: no Commit stands there).
//!
//! The edge-side bounds a draft is checked against **before** the store is
//! called are here, so a refusal from the store cannot come from edge:
//! [`WELCOME_KEY_LEN`] (`mls_key_package_welcome_key_length`) and the vouch
//! bounds [`VOUCH_MAX_ROOMS`] / [`VOUCH_MAX_TERM_MS`]
//! (`mls_vouch_out_of_bounds`).

use std::collections::{BTreeMap, BTreeSet};

use super::RowId;

/// Counted when a row is drafted.
pub const MLS_ROW_DRAFTED: &str = "mls_row_drafted";
/// Counted when a signed MLS row is offered to the store.
pub const MLS_ROW_PUT: &str = "mls_row_put";
/// A draft whose signer is the node key: refused before signing.
pub const MLS_SIGNER_IS_NODE_KEY: &str = "mls_signer_is_node_key";
/// The store waited on a row it does not hold (a read or a put).
pub const MLS_STORE_WAITS: &str = "mls_store_waits";
/// A vouch over 32 rooms or a term over 30 days: not drafted.
pub const MLS_VOUCH_OUT_OF_BOUNDS: &str = "mls_vouch_out_of_bounds";
/// A spent KeyPackage is not served.
pub const MLS_KEY_PACKAGE_NOT_SERVABLE: &str = "mls_key_package_not_servable";
/// A public-room KeyPackage's Welcome key is not [`WELCOME_KEY_LEN`] bytes.
pub const MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH: &str = "mls_key_package_welcome_key_length";
/// KeyPackages of a room whose MLS state this node does not hold are not
/// served (the store cannot know which are spent without trees).
pub const MLS_KEY_PACKAGE_NOT_SERVED_UNSTATED: &str = "mls_key_package_not_served_unstated";
/// A Commit whose stated `group` is not its MLS message's group id.
pub const MLS_COMMIT_GROUP_MISMATCH: &str = "mls_commit_group_mismatch";

/// The length of the X-Wing public key a public room's KeyPackage states
/// (`ciris_persist::ask::produce::mls::KEM_XWING_PUBKEY_LEN`).
pub const WELCOME_KEY_LEN: usize = 1216;
/// The most rooms one leaf vouch names.
pub const VOUCH_MAX_ROOMS: usize = 32;
/// The longest term of a leaf vouch: 30 days.
pub const VOUCH_MAX_TERM_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Whether the room is a family or a community.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsRoomKind {
    /// A family room.
    Family,
    /// A community room.
    Community,
}

/// The room an MLS row is placed at: its kind and its group reference
/// (`group-` and 43 base64url).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsRoomRef {
    /// Family or community.
    pub kind: MlsRoomKind,
    /// The room's group reference.
    pub group: String,
}

/// Whose voice a room speaks in: public, or a private room's key record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsVoice {
    /// A public room.
    Public,
    /// A private room, by its room key record's row id.
    Private(RowId),
}

/// Who signs: the member's key thumbprint and identity reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsPen {
    /// The signer's thumbprint (the draft's `kid`).
    pub kid: [u8; 32],
    /// The member's identity reference.
    pub iss: String,
}

/// A drafted MLS row: edge signs `sig_structure` and never reads the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsDraft {
    /// The protected header, encoded.
    pub protected: Vec<u8>,
    /// The payload, encoded.
    pub payload: Vec<u8>,
    /// The bytes the signer signs.
    pub sig_structure: Vec<u8>,
}

/// A drafted leaf vouch: the draft and the disclosures of its blind members
/// (edge keeps them sealed; a presentation is the signed statement plus the
/// one disclosure for the room).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsBlindDraft {
    /// The draft over the sealed payload.
    pub draft: MlsDraft,
    /// The disclosures of the blind members, in the minter's order.
    pub disclosures: Vec<Vec<u8>>,
}

/// What to draft for a KeyPackage row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageDraft {
    /// The room it is placed at.
    pub room: MlsRoomRef,
    /// The KeyPackage message.
    pub message: Vec<u8>,
    /// The room's voice.
    pub voice: MlsVoice,
    /// A public room's X-Wing Welcome key ([`WELCOME_KEY_LEN`] bytes), none in
    /// a private room.
    pub kem_xwing_pubkey: Option<Vec<u8>>,
    /// The Commit this device joined from a Welcome, on the first KeyPackage
    /// it places after that join (its join row, CC v1.0-rc23-pre16 5.1):
    /// named under `refs.also.cites`, exactly one. `None` on every other
    /// package. A store holds a package whose cited row it does not hold as
    /// a wait.
    pub cites_commit: Option<RowId>,
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

/// What to draft for a Commit row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitDraft {
    /// The room it is placed at.
    pub room: MlsRoomRef,
    /// The Commit message.
    pub message: Vec<u8>,
    /// The room's roster head (also for a call group).
    pub head: RowId,
    /// The Commit this one extends (`None` for a group's first).
    pub prev: Option<RowId>,
    /// The sibling heads this node holds.
    pub further_prev: Vec<RowId>,
    /// The KeyPackage rows it spends, under `refs.also.cites`.
    pub spends: Vec<RowId>,
    /// The `withdraws` rows it answers (a device's ask to be re-added, CC
    /// v1.0-rc23-pre16 5.1), under `refs.also.cites` beside the spends: at
    /// most [`MLS_COMMIT_CITES_MAX`], oldest first. Empty on every other
    /// Commit.
    pub cites: Vec<RowId>,
    /// The MLS group id, always stated (an absent one is read as the chat
    /// group's).
    pub group: [u8; 32],
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

/// The most `withdraws` rows one Commit names under `refs.also.cites`: an
/// adder holding more names the oldest this many and the rest in its next
/// Commit. A received Commit naming more is not refused for it (no reader
/// checks the count).
pub const MLS_COMMIT_CITES_MAX: usize = 32;

/// What to draft for a `withdraws` row of this device's own leaf vouch, placed
/// at the room's scope: the device's ask to be re-added (CC v1.0-rc23-pre16
/// 5.1, arm "Asked").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawDraft {
    /// The room it is placed at.
    pub room: MlsRoomRef,
    /// The vouch row it withdraws (signed by the same member).
    pub target: RowId,
    /// The room's voice.
    pub voice: MlsVoice,
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

/// A held `withdraws` row of a member's own leaf vouch, at a room's scope,
/// that no Commit answers yet: no Commit of the group citing a KeyPackage of
/// the member has it in its causal past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawalRow {
    /// The row.
    pub row: RowId,
    /// The member that signed it (and the vouch it withdraws).
    pub member: String,
    /// The vouch row it withdraws.
    pub target: RowId,
    /// Whether a held Commit of the group names it under `refs.also.cites`
    /// (a removal that found no fresh KeyPackage to add back).
    pub cited: bool,
}

/// What to draft for a Welcome row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeDraft {
    /// The joiner's identity reference.
    pub joiner: String,
    /// The sealed Welcome, `CDE([enc, ct])`.
    pub message: Vec<u8>,
    /// The Commit that added the joiner.
    pub commit: RowId,
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

/// Where a leaf vouch is placed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsVouchPlacement {
    /// At `self` (a vouch over several rooms).
    SelfCollective,
    /// In the room (a one-room vouch).
    Room(MlsRoomRef),
}

/// What to draft for a leaf vouch row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafVouchDraft {
    /// `(leaf key, room group reference)`, 1 to [`VOUCH_MAX_ROOMS`] distinct rooms.
    pub rooms: Vec<([u8; 32], String)>,
    /// The first instant it holds, in milliseconds.
    pub valid_from_ms: u64,
    /// The last instant it holds; at most [`VOUCH_MAX_TERM_MS`] after the first.
    pub valid_until_ms: u64,
    /// Where it is placed.
    pub placement: MlsVouchPlacement,
    /// The room's voice (a private room's vouch names exactly one room).
    pub voice: MlsVoice,
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

impl LeafVouchDraft {
    /// Whether the vouch is within the bounds edge drafts under. Checked
    /// before the store is called.
    ///
    /// # Errors
    /// [`MLS_VOUCH_OUT_OF_BOUNDS`] for no room, over [`VOUCH_MAX_ROOMS`], a
    /// term that is empty or over [`VOUCH_MAX_TERM_MS`].
    pub fn check_bounds(&self) -> Result<(), &'static str> {
        let n = self.rooms.len();
        let term = self.valid_until_ms.checked_sub(self.valid_from_ms);
        if n == 0 || n > VOUCH_MAX_ROOMS || !term.is_some_and(|t| t > 0 && t <= VOUCH_MAX_TERM_MS) {
            return Err(MLS_VOUCH_OUT_OF_BOUNDS);
        }
        Ok(())
    }
}

impl KeyPackageDraft {
    /// Whether a stated Welcome key is the length the store takes.
    ///
    /// # Errors
    /// [`MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH`] for a key of any other length.
    pub fn check_welcome_key(&self) -> Result<(), &'static str> {
        match &self.kem_xwing_pubkey {
            Some(k) if k.len() != WELCOME_KEY_LEN => Err(MLS_KEY_PACKAGE_WELCOME_KEY_LENGTH),
            _ => Ok(()),
        }
    }
}

/// Which MLS group of a room a read is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsGroupSel {
    /// The room's chat group.
    Chat,
    /// The group with this id (a call group).
    Of([u8; 32]),
}

impl From<Option<[u8; 32]>> for MlsGroupSel {
    /// `GroupRef::persist_selector` (behind `rooms-mls`) shape:
    /// `None` is the chat group.
    fn from(v: Option<[u8; 32]>) -> Self {
        v.map_or(Self::Chat, Self::Of)
    }
}

/// The caller's reading of its MLS groups, handed to the store's readings:
/// the tree of each Commit this node applied (the device keys, as identity
/// references) and every live `mls:leaf_vouch` row it holds for the room.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlsState {
    /// The device keys the group holds once each Commit is applied.
    pub trees: BTreeMap<RowId, Vec<String>>,
    /// The leaf vouch rows the tree reader presents (every live one for the
    /// room, not only those the Commit's leaves came from).
    pub vouches: BTreeSet<RowId>,
    /// The reader's device (the Kernel's `me`, 0.6.21): its readings of
    /// standing, head and delta start at the Commits that the Welcomes which
    /// count for it cite, read each against its own tree
    /// (`commit_stands_alone`), so a joiner needs no tree from before its join.
    /// `None`: no start, every Commit's ancestors are read. Persist's reads
    /// take it once its head is built on Kernel 0.6.21; until then the
    /// adapter does not pass it.
    pub me: Option<String>,
}

/// What a reading is given of the MLS group.
#[derive(Clone, Copy, Debug)]
pub enum MlsTrees<'a> {
    /// No MLS state: no Commit stands, nothing is spent.
    Unstated,
    /// The caller's state.
    Stated(&'a MlsState),
}

/// The head of a group's Commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitHeadAnswer {
    /// No Commit stands: the group's first epoch is the head.
    Empty,
    /// One head.
    One(RowId),
    /// Two or more branches, none decided.
    Fork(BTreeSet<RowId>),
    /// No Commit stands and one waits on a row not held (the least missing id).
    Waits(RowId),
}

/// The leaves added and removed between two heads, as identity references.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlsDelta {
    /// Leaves at the commit that were not before it.
    pub adds: BTreeSet<String>,
    /// Leaves before the commit that are not at it.
    pub removes: BTreeSet<String>,
}

/// A reading that did not answer a yes or a no.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsRead<T> {
    /// The answer.
    Answer(T),
    /// The store waits on this row: hold it and ask again. Never "no".
    Waits(RowId),
}

// ---- The runtime's reads (J11): rows as the store holds them -------------
//
// Persist 62.1 brings three indexed reads (`mls_unspent_key_packages`,
// `mls_welcomes_for`, `mls_commits_after`). Until then the adapter answers them
// by a scan of the held rows and a per-package `mls_key_package_spent` read
// (see `store_port/persist/mls.rs`); the verbs' shapes are the ones the runtime
// keeps when the indexed reads land.

/// A KeyPackage row as the store holds it: the fields the runtime reads to
/// put a member's package into an Add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageRow {
    /// The row.
    pub row: RowId,
    /// The member the row is of (its `sub`).
    pub member: String,
    /// The KeyPackage message (`MlsMessage` framing, as edge minted it).
    pub message: Vec<u8>,
    /// A public room's Welcome key ([`WELCOME_KEY_LEN`] bytes), none in a
    /// private room.
    pub kem_xwing_pubkey: Option<Vec<u8>>,
}

/// A Commit row as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRow {
    /// The row.
    pub row: RowId,
    /// The committing member (the row's `sub`).
    pub committer: String,
    /// The MLS Commit message.
    pub message: Vec<u8>,
    /// The MLS group id the row states (`group`); `None` reads as the chat
    /// group's.
    pub group: Option<[u8; 32]>,
    /// The roster head it realises (`refs.head`).
    pub head: Option<RowId>,
    /// The Commit it extends (`refs.prev`); `None` on a group's first.
    pub prev: Option<RowId>,
    /// The other branches it names (`refs.further_prev`).
    pub further_prev: Vec<RowId>,
    /// The KeyPackage rows it spends (`refs.also.cites`).
    pub spends: Vec<RowId>,
    /// The other rows it names under `refs.also.cites` (the `withdraws` rows
    /// it answers).
    pub cites: Vec<RowId>,
}

/// A Welcome row as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeRow {
    /// The row.
    pub row: RowId,
    /// The committer that wrote it.
    pub committer: String,
    /// The one joiner (`sub`).
    pub joiner: String,
    /// The Commit it follows (`refs.also.cites`, exactly one).
    pub commit: RowId,
    /// The sealed Welcome, `CDE([enc, ct])`.
    pub message: Vec<u8>,
}

/// Where a paged read stopped: opaque to the caller, handed back as is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsCursor(pub Vec<u8>);

/// One page of a paged read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsPage<T> {
    /// The items of this page.
    pub items: Vec<T>,
    /// Where the next page starts; `None` when nothing further is held now.
    /// A caller keeps the last cursor it got and asks from it again when the
    /// store changes.
    pub next: Option<MlsCursor>,
}

/// Whether a KeyPackage `message` carries the `last_resort` extension. Until
/// the `mls:key_package` row states `last_resort` (CC M12), edge reads it from
/// the KeyPackage itself, where the extension is public. Without the MLS
/// runtime nothing reads KeyPackages, and none is read as one.
#[must_use]
pub fn message_is_last_resort(message: &[u8]) -> bool {
    #[cfg(feature = "rooms-mls")]
    {
        crate::rooms::mls::key_package_from_bytes(message).is_ok_and(|k| k.last_resort())
    }
    #[cfg(not(feature = "rooms-mls"))]
    {
        let _ = message;
        false
    }
}

/// A device's unspent KeyPackages as edge lists them (CC M12, until the
/// `last_resort` row member and the Kernel's exemption land): `unspent`, the
/// packages the store reads as not spent; `spent_last_resort`, the device's
/// last-resort packages the store reads as spent. A last-resort package's use
/// does not spend it, so it is listed while no other package of the device is
/// unspent, and not while one is.
#[must_use]
pub fn unspent_with_last_resort(
    unspent: Vec<KeyPackageRow>,
    spent_last_resort: Vec<KeyPackageRow>,
) -> Vec<KeyPackageRow> {
    if unspent.is_empty() {
        spent_last_resort
    } else {
        unspent
    }
}
