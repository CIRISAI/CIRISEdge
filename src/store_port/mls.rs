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

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
use ciris_verify_core::edition2::{
    verify_row_statement, KeyDirectory, KeyLookup, Verdict, VerifiedRow,
};

use super::RowId;

/// Counted when a row is drafted.
pub const MLS_ROW_DRAFTED: &str = "mls_row_drafted";
/// Counted when a signed MLS row is offered to the store.
pub const MLS_ROW_PUT: &str = "mls_row_put";
/// A draft whose signer is the node key: refused before signing.
pub const MLS_SIGNER_IS_NODE_KEY: &str = "mls_signer_is_node_key";
/// The identity a signer states is not the one its key signs as, by the rows
/// this node holds (a key no roster seats any more, or one seated since): its
/// row would speak for no party (CC 2.6.1.7), so none is signed.
pub const MLS_SIGNER_NOT_AS_IDENTITY: &str = "mls_signer_not_as_identity";
/// An `mls:*` row whose signer speaks for no party at that row (CC 5.1 P5:93):
/// refused, and nothing it carries is applied or spent.
pub const MLS_ROW_SPEAKS_FOR_NO_PARTY: &str = "mls_row_speaks_for_no_party";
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
/// A Commit whose row states a suite (`mls.suite`) that is not its group's
/// (CC 5.1 P5:93): it does not stand at this node.
pub const MLS_COMMIT_SUITE_MISMATCH: &str = "mls_commit_suite_mismatch";
/// A Commit naming under `also.cites` a row this node does not hold (a
/// KeyPackage it spends, a withdrawal it follows): read again as rows
/// arrive, never applied without them (CC pre17: a row waits for every row
/// its refs name).
pub const MLS_COMMIT_WAITS_CITED: &str = "mls_commit_waits_cited";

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
    /// A person's roster key signs, in any room: the newest head of that
    /// person's key roster that seats the signing key (`refs.also.voice`, CC
    /// M10). Never a seat's: `MlsRows` reads it from the store for each row it
    /// drafts ([`super::StorePort::mls_signer_seat`]).
    Roster(RowId),
}

impl MlsVoice {
    /// The row it stands on, which a signed row names.
    #[must_use]
    pub const fn row(&self) -> Option<RowId> {
        match self {
            Self::Public => None,
            Self::Private(r) | Self::Roster(r) => Some(*r),
        }
    }
}

/// What the store reads of a signing key, for the next row it signs (CC
/// 2.6.1.7, CC 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsSignerSeat {
    /// The identity the key signs as: the person whose roster seats it, else
    /// the key's own reference (an agent, a person's first key).
    pub identity: String,
    /// The newest head of that person's key roster that seats the key; `None`
    /// for a key in no roster (an agent key), whose rows name none.
    pub head: Option<RowId>,
}

/// Who signs: the member's key thumbprint and identity reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsPen {
    /// The signer's thumbprint (the draft's `kid`).
    pub kid: [u8; 32],
    /// The member's identity reference: the person a roster key signs as, an
    /// agent's own, a room key's voice.
    pub iss: String,
    /// The signing key's own reference (its thumbprint's): which device this
    /// is. The store's readings take devices, a roster takes members.
    pub device: String,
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
    /// The room's other roster heads: its members are read from them all.
    pub further_heads: Vec<RowId>,
    /// The Commit this one extends (`None` for a group's first).
    pub prev: Option<RowId>,
    /// The sibling heads this node holds.
    pub further_prev: Vec<RowId>,
    /// The KeyPackage rows it spends.
    pub spends: Vec<RowId>,
    /// The withdrawals of leaf vouches it follows (CC 5.1), cited beside the
    /// spends so each is in the Commit's causal past.
    pub follows: Vec<RowId>,
    /// The MLS group id, always stated (an absent one is read as the chat
    /// group's).
    pub group: [u8; 32],
    /// The call id, on a call group's Commit (persist 62.0.5 writes the
    /// payload member `call` and derives the group from it and `mls.gen`);
    /// `None` on the chat group's.
    pub call: Option<[u8; 32]>,
    /// The signer's voice (`refs.also.voice`, CC M10).
    pub voice: MlsVoice,
    /// When it is asserted, in milliseconds.
    pub asserted_at_ms: u64,
}

/// What to draft for a Welcome row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeDraft {
    /// The member whose device joins (the row's `sub` and the `joiner` of the
    /// seal's `info`, CC 5.4.4): the person, the agent, or a private room's
    /// voice. Never the device.
    pub joiner: String,
    /// The sealed Welcome, `CDE([enc, ct])`.
    pub message: Vec<u8>,
    /// The Commit that added the joiner.
    pub commit: RowId,
    /// The committer's voice (`refs.also.voice`, CC M10).
    pub voice: MlsVoice,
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
    /// The device that signed it (its signing key's reference).
    pub device: String,
    /// The KeyPackage message (`MlsMessage` framing, as edge minted it).
    pub message: Vec<u8>,
    /// A public room's Welcome key ([`WELCOME_KEY_LEN`] bytes), none in a
    /// private room.
    pub kem_xwing_pubkey: Option<Vec<u8>>,
    /// A Commit row held here cites it, in whatever group of the room and
    /// whether that Commit stands or not. The store reads a package as spent
    /// only by a Commit that stands for this node, and a node outside a call
    /// cannot tell that of the call's Commits: the package it sees unspent may
    /// be used there.
    pub cited: bool,
}

/// A Commit row as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRow {
    /// The row.
    pub row: RowId,
    /// The committing member, as the row states it (its `sub`). Who its
    /// signer speaks for is [`super::StorePort::mls_row_voice`]'s answer.
    pub committer: String,
    /// The device that signed it (its signing key's reference).
    pub device: String,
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
    /// The suite its `mls` states (CC 5.1, P5:101); `None` where it states
    /// no `mls`.
    pub suite: Option<u64>,
}

/// A Welcome row as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeRow {
    /// The row.
    pub row: RowId,
    /// The device that signed it: the cited Commit's signer, where it counts.
    pub device: String,
    /// The member whose device joins (`sub`). Which device is said by the
    /// KeyPackage the cited Commit spends: the Welcome opens under that one's
    /// `kem_xwing_pubkey` alone.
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

/// A member's unspent KeyPackages as edge lists them, device by device (CC M12). `unspent` is
/// what the store reads as not spent; persist 62.0.5 never spends a
/// last-resort package, so a used one is among them and the adder's own
/// order prefers an ordinary package. `spent_last_resort` is any last-resort
/// package a store still reads as spent (a double): its use does not spend
/// it, so it is listed while no other package of the device is unspent.
#[must_use]
pub fn unspent_with_last_resort(
    unspent: Vec<KeyPackageRow>,
    spent_last_resort: Vec<KeyPackageRow>,
) -> Vec<KeyPackageRow> {
    let mut out = unspent;
    let have: BTreeSet<String> = out.iter().map(|k| k.device.clone()).collect();
    out.extend(
        spent_last_resort
            .into_iter()
            .filter(|k| !have.contains(&k.device)),
    );
    out
}

// ---- the leaf door's read (W1) ---------------------------------------------

/// Where the door reads a presented vouch's end ([`super::StorePort::mls_door_read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsDoorAt {
    /// This node's own act at its clock (POSIX ms): the withdrawals it holds.
    Now(u64),
    /// A Commit row: a withdrawal counts only in its causal past, and the term
    /// is read at its own `asserted_at`.
    Commit(RowId),
}

/// A presented vouch as the store read it.
#[derive(Clone, Debug)]
pub struct MlsDoorRow {
    /// The vouching row, verified with its one disclosure.
    pub row: VerifiedRow,
    /// The composite key it verified under (its thumbprint is the row's `kid`).
    pub signer: CompositePublicKey,
    /// That key's own reference: the device the leaf is.
    pub device: String,
    /// That key's record names a room: a room key, which vouches for one room.
    pub room_key: bool,
    /// An admitted withdrawal of it, placed at the room's scope, is read at
    /// the anchor (CC 5.1, M11″).
    pub withdrawn: bool,
    /// The instant the term is read at: the Commit's `asserted_at`, or the
    /// clock given.
    pub at_ms: u64,
}

/// The store's answer to the door.
#[derive(Clone, Debug)]
pub enum MlsDoorRead {
    /// Read.
    Read(Box<MlsDoorRow>),
    /// A refusal the statement earns before the door's own checks.
    Refused(LeafVouchRefusal),
    /// A key of the signer's chain, the vouch row, the anchor, or a row in the
    /// anchor's causal past is not held: asked again, never read as "no end".
    Waits,
}

/// Read a vouching statement (its disclosures in `sd_claims`) under `keys`:
/// Verify's `verify_row_statement`, and the composite key the row verified
/// under. The production door and the vector replay read a presentation
/// through this one function.
///
/// # Errors
/// [`MlsDoorRead::Waits`] where a key of the signer's chain is not held or
/// its record does not cover the statement's instant;
/// [`MlsDoorRead::Refused`] with `leaf_vouch_presentation_invalid` where the
/// statement does not verify (it is no presentation of a row).
pub fn read_vouch(
    statement: &[u8],
    keys: &dyn KeyDirectory,
) -> Result<(VerifiedRow, CompositePublicKey), MlsDoorRead> {
    let row = match verify_row_statement(statement, keys) {
        Verdict::Valid(r) => *r,
        Verdict::Waiting { .. } => return Err(MlsDoorRead::Waits),
        Verdict::Invalid(_) => {
            return Err(MlsDoorRead::Refused(LeafVouchRefusal::PresentationInvalid))
        }
    };
    match keys.lookup(&row.kid, row.asserted_at) {
        KeyLookup::Held(k) => Ok((row, *k)),
        KeyLookup::Waiting(_) | KeyLookup::NotHeld | KeyLookup::Uncovered { .. } => {
            Err(MlsDoorRead::Waits)
        }
        // A Valid statement under a key the directory reads Invalid or
        // revoked: not a presentation the door can take.
        _ => Err(MlsDoorRead::Refused(LeafVouchRefusal::PresentationInvalid)),
    }
}

/// A presentation split as persist's vouch reads take it (CC pre17): the
/// statement with no unprotected member, and its one disclosure. `None` where
/// it is no COSE_Sign1 carrying exactly one disclosure.
#[must_use]
pub fn split_presentation(presentation: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use ciris_verify_core::cde::{self, Value};
    const TAG_COSE_SIGN1: u64 = 18;
    const H_SD_CLAIMS: i64 = 17;
    let Value::Tag(TAG_COSE_SIGN1, inner) = cde::decode(presentation).ok()? else {
        return None;
    };
    let [prot, unprot, payload, sig] = inner.as_array()? else {
        return None;
    };
    let claims = unprot
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_i64() == Some(H_SD_CLAIMS))
        .and_then(|(_, v)| v.as_array())?;
    let [one] = claims else {
        return None;
    };
    let opening = one.as_bytes()?.to_vec();
    let bare = cde::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            prot.clone(),
            Value::Map(Vec::new()),
            payload.clone(),
            sig.clone(),
        ])),
    ));
    Some((bare, opening))
}

// ---- the end of a vouch (W5, CC 5.1) ---------------------------------------

/// How a presented vouch is at its end for a Commit not placed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsEndHow {
    /// Its withdrawal is in the Commit's causal past.
    Withdrawn,
    /// Its term is over at the Commit's instant.
    Lapsed,
    /// The key that signed it no longer speaks for its member (CC 5.1: a leaf
    /// is "removed when that key's occurrence is revoked").
    KeyEnded,
}

/// One presented vouch that is at its end ([`super::StorePort::mls_draft_ends`]).
/// Whatever ended it, a Commit carries that device's leaf no further.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsVouchEnd {
    /// The vouch row.
    pub vouch: RowId,
    /// The device whose leaf it is (the key that signed it).
    pub device: String,
    /// How it ended.
    pub how: MlsEndHow,
    /// The row that ended it, where the store names one: the Commit that
    /// removes the leaf names it too (`refs.also.cites`).
    pub by: Option<RowId>,
}

/// A Commit not placed yet, as the store reads the ends it would stand over.
#[derive(Clone, Copy, Debug)]
pub struct MlsEndsDraft<'a> {
    /// The rows it will name: its roster head, `prev` and `further_prev`, the
    /// KeyPackages it spends and the withdrawals it follows.
    pub parents: &'a [RowId],
    /// The row its signer's voice stands on (`refs.also.voice`), in its past like
    /// the others: an end of one of the signer's own devices is there.
    pub voice: Option<RowId>,
    /// Its instant, POSIX ms.
    pub at_ms: u64,
    /// The presented vouch of every leaf of its tree, with the disclosure.
    pub presented: &'a [Vec<u8>],
}

/// The heads of a room's roster a Commit not placed yet will name.
#[derive(Clone, Copy, Debug)]
pub struct MlsHeadsDraft<'a> {
    /// The roster's heads.
    pub heads: &'a [RowId],
    /// Every other row the Commit will name, and none besides: the Commits it
    /// extends, the KeyPackages it spends, the withdrawals it follows and the row
    /// its signer's voice stands on. Their past is its own too, so a row too many or
    /// too few here reads another roster than the placed Commit has.
    pub past: &'a [RowId],
    /// The members whose seat is asked for.
    pub members: &'a [String],
}

/// A roster version that states the MLS group of the room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsVersion {
    /// The version.
    pub row: RowId,
    /// The group generation it states.
    pub gen: u64,
    /// The ciphersuite it states.
    pub suite: u64,
}

/// One head of a room's roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsRosterHead {
    /// The head.
    pub row: RowId,
    /// The generation it states itself; none on a row that only admits or
    /// removes a member.
    pub gen: Option<u64>,
}

/// The heads of a room's roster, as a Commit that names them all reads them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlsRosterHeads {
    /// The heads asked for.
    pub heads: Vec<MlsRosterHead>,
    /// Those of the members asked for whom the roster seats at the heads taken
    /// together.
    pub seats: std::collections::BTreeSet<String>,
    /// The versions at or under the heads that state the MLS group, those in the
    /// past of another left out: more than one are versions made at once.
    pub versions: Vec<MlsVersion>,
}

/// A held withdrawal of a leaf vouch that the committer's branch has not
/// answered: the ask of the device that signed the vouch (CC 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsWithdrawal {
    /// The withdrawal.
    pub row: RowId,
    /// The vouch it ends.
    pub vouch: RowId,
    /// The device that signed it: the one whose leaf the vouch is.
    pub device: String,
    /// The member that device speaks for (the vouch's author).
    pub member: String,
}

/// A device's withdrawal of its vouch, drafted
/// ([`super::StorePort::mls_draft_vouch_withdrawal`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsWithdrawalDraft {
    /// The draft, for the device to sign.
    Draft(MlsDraft),
    /// None: this withdrawal of the device's in the room is named by no
    /// Commit yet, and a device has at most one (CC 5.1).
    Unanswered(RowId),
}
