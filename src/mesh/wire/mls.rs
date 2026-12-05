//! The MLS runtime (J11): what makes a running node drive its rooms' MLS groups.
//!
//! [`MlsWire`] holds the node's [`RoomGroups`] over the sealed room state, the
//! store's MLS rows ([`MlsRows`]) and the read-ahead standing
//! ([`PortStanding`]), and runs every duty CC 5.1 gives a member's device:
//!
//! * **Seats.** The host installs a [`MlsSeat`] per room it is seated in: the
//!   member's signer (the device key; never the node key, refused by name), the
//!   room's kind and voice, and the X-Wing secret a Welcome to this member opens
//!   with (a private room's room key record's; a public room's device static
//!   key). Seats are not persisted: the host re-supplies them at start.
//! * **The own leaf.** One fresh Ed25519 leaf key per (device, room), vouched by
//!   one `mls:leaf_vouch` row of one entry placed in the room (CC 5.1, Q-CC-10).
//!   The leaf's credential is the presented vouch (Q-CC-4). Renewed at half
//!   term with a fresh key by an MLS Update ([`MLS_VOUCH_RENEWED`]).
//! * **Joining.** [`MlsWire::accept_invitation`] mints the joiner's KeyPackage
//!   and puts its row before the host drafts the acceptance that cites it. The
//!   Welcome comes back as an `mls:welcome` row for this member; it is opened
//!   under its own row's `info` and `aad` (CC 5.4.4) and joined
//!   ([`MLS_WELCOME_OPENED`]); one that does not open is counted
//!   `mls_welcome_unopened` and waited past, never refused.
//! * **The roster.** The host reports each roster head it reads
//!   ([`MlsWire::note_roster`]): who it seats, who it removes, who proposed it.
//!   Removals inside one window (T = 2 s) make ONE Commit
//!   ([`MLS_REMOVAL_COALESCED`]); a member that is not the head's proposer waits
//!   one window more before it commits ([`MLS_COMMIT_DEFERRED_TO_PROPOSER`]), so
//!   the proposer commits first (a convention, never validity). Adds follow the
//!   same order.
//! * **KeyPackages at use (CC ruling 12-02).** Before a package goes into an
//!   Add, its RFC 9420 signature is checked under its leaf key and its leaf is
//!   put to the room's door with a live vouch by the same member. A package that
//!   fails either is never committed or cited, goes into a bounded failed set
//!   and is never tried again; the next unspent one is tried, then the last
//!   resort. A vouch that waits on a key is not a pass: the package is skipped
//!   for now, not failed.
//! * **Commits in `prev` order.** Each tick reads the group's Commit rows and
//!   applies those that extend a Commit this node holds; a Commit naming
//!   another branch is a sibling (J8). Which branch stands is the store's
//!   reading over the trees this node states.
//! * **Crash order.** A Commit this node authors is durable in the group's
//!   outbox before it leaves; its row, its signed statement and its Welcomes
//!   are kept in an intent record so a restart places exactly what is owed
//!   ([`MLS_OUTBOX_REPLAYED`]).
//! * **KeyPackage pool.** A seated device keeps [`MLS_KP_POOL_TARGET`]
//!   unspent room-scope KeyPackages and one last-resort one (Q-CC-7), and
//!   replenishes each spend ([`MLS_KEY_PACKAGE_REPLENISHED`]).
//!
//! Time is an input. Two clocks, never mixed: **patience** (the coalescing
//! window, the deferral to the proposer) reads the node's awake clock, which
//! does not count time suspended; **the world's time** (a vouch's term, a row's
//! `asserted_at`) reads the host's clock.
//!
//! Edge builds no rule here. Which Commit stands, which package is spent and
//! who may receive a row are the store's readings; who is seated or removed is
//! the host's reading of the roster.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use base64::Engine as _;
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey};
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
use openmls::prelude::KeyPackage;
use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tokio::sync::Mutex;

use crate::rooms::mls::group::{
    key_material_from_bytes, key_material_to_bytes, key_package_from_bytes, key_package_to_bytes,
    leaf_signer_from_bytes, leaf_signer_to_bytes, mint_key_package, mint_leaf_signer, ForkOutcome,
    JoinCandidate, RoomCommit, RoomGroup, RoomGroupError, RoomGroups, RowId as GRowId,
    StandingAnswer, DEFAULT_RETAINED_EPOCHS,
};
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::leaf::{
    check_leaf, presentation_of, DoorAt, DoorGroup, LeafDoorPort, LeafPresentation,
};
use crate::rooms::mls::rows::{MlsRowError, MlsRowSigner, MlsRows, PortStanding};
use crate::rooms::mls::state::RoomState;
use crate::rooms::mls::welcome_wrap::{unwrap_welcome, wrap_welcome, MLS_WELCOME_UNOPENED};
use crate::rooms::store::RoomStateStore;
use crate::store_port::mls::{
    CommitDraft, CommitRow, KeyPackageDraft, KeyPackageRow, LeafVouchDraft, MlsCursor, MlsGroupSel,
    MlsRead, MlsRoomKind, MlsRoomRef, MlsState, MlsTrees, MlsVoice, MlsVouchPlacement,
    WelcomeDraft, WithdrawDraft, WithdrawalRow, MLS_COMMIT_CITES_MAX, VOUCH_MAX_TERM_MS,
    WELCOME_KEY_LEN,
};
use crate::store_port::{PortError, PutOutcome, RowId, StorePort};

/// The coalescing window for removals, in ms (CC 5.1, T = 2 s): the same
/// constant as the rooms wire's.
pub const MLS_COALESCE_MS: u64 = super::rooms::COALESCE_MS;
/// The unspent room-scope KeyPackages a seated device keeps (Q-CC-7), beside
/// one last-resort package.
pub const MLS_KP_POOL_TARGET: usize = 4;
/// The most KeyPackage ids one room's failed set keeps (oldest evicted).
pub const MLS_FAILED_KP_MAX: usize = 256;
/// The most KeyPackage private materials one room keeps (oldest spent first).
pub const MLS_KP_MATERIAL_MAX: usize = 16;

/// Removals folded into one Commit: counted once per member removed by a
/// window's Commit.
pub const MLS_REMOVAL_COALESCED: &str = "mls_removal_coalesced";
/// A Commit this node waited one window for, since it did not propose the
/// roster head.
pub const MLS_COMMIT_DEFERRED_TO_PROPOSER: &str = "mls_commit_deferred_to_proposer";
/// The own leaf was renewed at half term by an Update.
pub const MLS_VOUCH_RENEWED: &str = "mls_vouch_renewed";
/// A renewal of the own leaf failed after its vouch row was placed (the door,
/// the group): the next try waits a backoff and reuses that vouch.
pub const MLS_VOUCH_RENEWAL_FAILED: &str = "mls_vouch_renewal_failed";
/// A renewal of the own leaf is due and waits for the group's head Commit to
/// be placed: no vouch row is placed until then. Counted once per wait.
pub const MLS_VOUCH_RENEWAL_WAITS_HEAD: &str = "mls_vouch_renewal_waits_head";

/// The first backoff after a failed renewal (world clock), doubled on each
/// further failure up to [`RENEW_RETRY_MAX_MS`].
const RENEW_RETRY_MIN_MS: u64 = 1_000;
/// The longest backoff between renewal tries.
const RENEW_RETRY_MAX_MS: u64 = 300_000;
/// A KeyPackage was minted and its row put.
pub const MLS_KEY_PACKAGE_MINTED: &str = "mls_key_package_minted";
/// A KeyPackage was minted to replace a spent one of the pool.
pub const MLS_KEY_PACKAGE_REPLENISHED: &str = "mls_key_package_replenished";
/// A last-resort KeyPackage was put into an Add: the device had no other.
pub const MLS_KEY_PACKAGE_LAST_RESORT_SERVED: &str = "mls_key_package_last_resort_served";
/// A last-resort KeyPackage was put into an Add because every other unspent
/// one of the device failed at use.
pub const MLS_KEY_PACKAGE_LAST_RESORT_SERVED_OVER_FAILED: &str =
    "mls_key_package_last_resort_served_over_failed";
/// A Welcome row was put for a joiner.
pub const MLS_WELCOME_SENT: &str = "mls_welcome_sent";
/// A Welcome for this member opened and its group was joined.
pub const MLS_WELCOME_OPENED: &str = "mls_welcome_opened";
/// This node's leaf is not in the deciding line: it asks for a Welcome.
pub const MLS_REJOIN_REQUESTED: &str = "mls_rejoin_requested";
/// An owed Commit (or its Welcomes) was placed after a restart.
pub const MLS_OUTBOX_REPLAYED: &str = "mls_outbox_replayed";
/// A public-room KeyPackage stating no Welcome key: it cannot be added (the
/// package is failed). A private room's joiner whose Welcome key the host has
/// not given is a wait of the join, [`MLS_JOIN_WAITS_WELCOME_KEY`].
pub const MLS_KEY_PACKAGE_NO_WELCOME_KEY: &str = "mls_key_package_no_welcome_key";
/// A join waits for the Welcome key of a private room's joiner (the host has
/// given none and the row states none): no package is charged with it.
pub const MLS_JOIN_WAITS_WELCOME_KEY: &str = "mls_join_waits_welcome_key";
/// A KeyPackage whose RFC 9420 signature does not verify under its leaf key.
pub const MLS_KEY_PACKAGE_SIGNATURE_INVALID: &str = "mls_key_package_signature_invalid";
/// A KeyPackage whose leaf has no live vouch by the same member for the room.
pub const MLS_KEY_PACKAGE_VOUCH_ABSENT: &str = "mls_key_package_vouch_absent";
/// A KeyPackage that failed a check at use (beside the check's own token).
pub const MLS_KEY_PACKAGE_FAILED_AT_USE: &str = "mls_key_package_failed_at_use";
/// After a package was passed over, the device's next one was tried.
pub const MLS_KEY_PACKAGE_NEXT_TRIED: &str = "mls_key_package_next_tried";
/// No KeyPackage of the joiner's device passed: the Add is not made.
pub const MLS_ADD_NO_USABLE_KEY_PACKAGE: &str = "mls_add_no_usable_key_package";
/// A KeyPackage passed over for now: its leaf's vouch waits on a key.
pub const MLS_KEY_PACKAGE_VOUCH_WAITING: &str = "mls_key_package_vouch_waiting";
/// The failed set was full: its oldest id was evicted.
pub const MLS_FAILED_KEY_PACKAGE_EVICTED: &str = "mls_failed_key_package_evicted";
/// A Commit is owed but no roster head is known for the room yet.
pub const MLS_COMMIT_WAITS_ROSTER_HEAD: &str = "mls_commit_waits_roster_head";
/// The store refused a Commit row this node signed.
pub const MLS_COMMIT_PUT_REFUSED: &str = "mls_commit_put_refused";
/// The store answered a Commit row this node signed with a wait: offered
/// again on the next replay.
pub const MLS_COMMIT_PUT_WAITS: &str = "mls_commit_put_waits";
/// A host asked this member to re-add a member's stale leaf
/// ([`MlsWire::readd`]).
pub const MLS_READD_REQUESTED: &str = "mls_readd_requested";
/// A stranded group was replaced by the group a new Welcome joins (the
/// device's rejoin, CC 5.1 Q-CC-5(b)).
pub const MLS_STRANDED_GROUP_REPLACED: &str = "mls_stranded_group_replaced";
/// A Welcome refused: the leaf that sealed it (its GroupInfo's signer) did not
/// pass the leaf door for the group. Nothing this node holds changed. Counted
/// once per row.
pub const MLS_WELCOME_REFUSED: &str = "mls_welcome_refused";
/// A Welcome whose sealing leaf the door cannot read yet: read again.
pub const MLS_WELCOME_WAITS_LEAF: &str = "mls_welcome_waits_leaf";
/// A Welcome whose cited Commit this node does not list (CC R5): it waits,
/// replaces nothing, and is read again. Counted once per row.
pub const MLS_WELCOME_WAITS_COMMIT: &str = "mls_welcome_waits_commit";
/// A Welcome that gives this device no start (CC v1.0-rc23-pre16 5.1, "Which
/// Welcome gives a device a start"): kept unread, nothing applied, the group
/// held untouched; read again as rows arrive. Counted once per row.
pub const MLS_WELCOME_NO_START: &str = "mls_welcome_no_start";
/// A Welcome whose start reading waits on a row this node does not hold:
/// read again when it arrives, never a "no". Counted once per row.
pub const MLS_WELCOME_WAITS_START: &str = "mls_welcome_waits_start";
/// A Welcome that gives a start whose cited Commit names in `prev` or
/// `further_prev` a row this node does not hold (CC v1.0-rc23-pre16 5.1, the
/// device's wait): nothing is applied, sent or named for it until each is
/// held; read again as rows arrive, never refused. Counted once per row.
pub const MLS_WELCOME_WAITS_PREV: &str = "mls_welcome_waits_prev";
/// A Welcome whose row is not signed by the committer of the Commit it cites
/// (CC R5, M13 item 1): refused for good, before any key material is used.
/// Counted once per row, with [`MLS_WELCOME_REFUSED`].
pub const MLS_WELCOME_NOT_BY_COMMITTER: &str = "mls_welcome_not_by_committer";
/// A Welcome whose cited Commit does not cite the KeyPackage the joiner
/// opened it under (CC M13 item 3; edge's token): refused for good. Counted
/// once per row, with [`MLS_WELCOME_REFUSED`]. Edge's own reading until the
/// Kernel's `welcome_counts` arrives with the pin, then deleted.
pub const MLS_WELCOME_NOT_FOR_PACKAGE: &str = "mls_welcome_not_for_package";
/// A Welcome that opened but that the MLS library does not take (not
/// applied, counted; never a refusal).
pub const MLS_WELCOME_NOT_APPLIED: &str = "mls_welcome_not_applied";
/// A vouch row this node put that the store did not keep (refused, or
/// waiting); the store's name is logged.
pub const MLS_VOUCH_PUT_NOT_KEPT: &str = "mls_vouch_put_not_kept";
/// A KeyPackage row this node put that the store did not keep.
pub const MLS_KEY_PACKAGE_PUT_NOT_KEPT: &str = "mls_key_package_put_not_kept";
/// A Welcome row this node put that the store did not keep: offered again on
/// the next replay.
pub const MLS_WELCOME_PUT_NOT_KEPT: &str = "mls_welcome_put_not_kept";
/// A room's round ended on an error (the store, the sealed store, the
/// group): it is run again on the next round.
pub const MLS_ROOM_ROUND_FAILED: &str = "mls_room_round_failed";
/// A Commit row refused for good (the door's final refusals, the decode, MLS):
/// it is not fed again. Counted once.
pub const MLS_COMMIT_APPLY_FAILED: &str = "mls_commit_apply_failed";
/// A Commit row whose leaf the door cannot read yet (a key of its vouch's
/// chain is not held): a wait, fed again on each read round. Counted once.
pub const MLS_COMMIT_WAITS_LEAF: &str = "mls_commit_waits_leaf";
/// A Commit row whose leaf has no vouch this node holds (`leaf_vouch_absent`):
/// refused now, and re-run on each read round until a vouch arrives. Counted
/// once.
pub const MLS_COMMIT_WANTS_VOUCH: &str = "mls_commit_wants_vouch";
/// A Commit with a vouch's end (its withdrawal) in its causal past whose tree
/// still carries that vouch's leaf: it does not stand (CC M11″). Not a
/// refusal: the row stays admitted and is not applied.
pub const MLS_COMMIT_CARRIES_ENDED_LEAF: &str = "mls_commit_carries_ended_leaf";
/// A Commit row that concluded nothing this round (the sealed store's fault,
/// a full fork table): fed again on the next read round. Counted once.
pub const MLS_COMMIT_APPLY_DEFERRED: &str = "mls_commit_apply_deferred";
/// A Commit row naming a Commit this node does not hold: counted once.
pub const MLS_COMMIT_WAITS_PREV: &str = "mls_commit_waits_prev";
/// A store read the runtime needs is not answered now (retried next tick).
pub const MLS_WIRE_STORE_UNAVAILABLE: &str = "mls_wire_store_unavailable";
/// A KeyPackage private material was dropped past [`MLS_KP_MATERIAL_MAX`].
pub const MLS_KEY_PACKAGE_MATERIAL_DROPPED: &str = "mls_key_package_material_dropped";
/// This node's leaf was removed from a group: the group is no longer driven.
pub const MLS_GROUP_LEFT: &str = "mls_group_left";
/// The join row was placed: a fresh KeyPackage naming the Commit this device
/// joined from a Welcome (CC v1.0-rc23-pre16 5.1), the first row it places in
/// the room after the join.
pub const MLS_JOIN_ROW_PLACED: &str = "mls_join_row_placed";
/// The join row was not placed this round (the store refused or waits, or
/// no leaf): its mark is kept and it is placed again next round. Counted
/// each time.
pub const MLS_JOIN_ROW_NOT_PLACED: &str = "mls_join_row_not_placed";
/// A join-row mark naming a Commit the group held does not hold (the node
/// stopped between writing the mark and adopting the group): the mark is
/// dropped; the Welcome, not marked done, is read again.
pub const MLS_JOIN_ROW_MARK_DROPPED: &str = "mls_join_row_mark_dropped";
/// Two Welcomes each gave this device a start before its join row (CC
/// v1.0-rc23-pre16 5.1): one was adopted, the other left unread; its sends
/// are held. Counted once per group and start.
pub const MLS_WELCOME_SECOND_START: &str = "mls_welcome_second_start";
/// This device holds Commits of its group by other committers off its line
/// that it cannot open (CC pre16 5.1, the narrowed second start): its sends
/// are held. Counted once per group and start.
pub const MLS_FOREIGN_LINE: &str = "mls_foreign_line";
/// A held send was released: this device applied a Commit by another
/// committer that extends its line.
pub const MLS_SENDS_RELEASED: &str = "mls_sends_released";

/// The sealed-store namespaces the runtime keeps (beside the groups' own).
/// A device out of its group's tree with its seat asked to be re-added: it
/// placed a fresh leaf vouch, a fresh KeyPackage and a `withdraws` row of its
/// old vouch (CC v1.0-rc23-pre16 5.1, arm "Asked").
pub const MLS_REJOIN_ASKED: &str = "mls_rejoin_asked";
/// The host asked a device to ask to be re-added while its ask is still
/// unanswered: no second withdrawal is placed.
pub const MLS_REJOIN_ASK_OPEN: &str = "mls_rejoin_ask_open";
/// A device's ask was not placed this round (a draft, a sign or a put
/// failed); it is carried on from where it stopped next round.
pub const MLS_REJOIN_ASK_NOT_PLACED: &str = "mls_rejoin_ask_not_placed";
/// An adder removed a device's withdrawn leaf and added its fresh one, in a
/// Commit naming the withdrawal under `refs.also.cites`.
pub const MLS_REJOIN_READDED: &str = "mls_rejoin_readded";
/// An adder removed a device's withdrawn leaf with no fresh KeyPackage of it
/// to add (the add follows when one is held).
pub const MLS_REJOIN_REMOVED_ONLY: &str = "mls_rejoin_removed_only";
/// An add of a device that has signed a Commit of the group waits until its
/// withdrawal is held (counted once per join).
pub const MLS_ADD_WAITS_WITHDRAWAL: &str = "mls_add_waits_withdrawal";
/// The host's re-add wish waits for the device's own withdrawal (counted once
/// per wish).
pub const MLS_READD_WAITS_ASK: &str = "mls_readd_waits_ask";
/// A replaced group's owed Commits and Welcomes dropped at the replacement:
/// they were the old group's, and are never placed.
pub const MLS_INTENT_DROPPED_REPLACED: &str = "mls_intent_dropped_replaced";

const NS_LEAF: &str = "mls/__wire__/leaf";
const NS_KP: &str = "mls/__wire__/kp";
/// This node's KeyPackage rows it was Added from (it opened their Welcomes),
/// keyed as [`NS_KP`], valued with the package's mint instant. The store's
/// spent read cannot see these at the joiner (it states no tree for the
/// Commits before its join, C1), and what it reads flips as the trees this
/// node holds change (a rejoin drops them), so the pool counts them as used on
/// its own knowledge, and a mark is kept whether or not the store lists its
/// row; the oldest go past [`MLS_KP_USED_MAX`].
const NS_KP_USED: &str = "mls/__wire__/kp_used";
/// The most used-package marks kept per room.
const MLS_KP_USED_MAX: usize = 256;
const NS_INTENT: &str = "mls/__wire__/intent";
const NS_VOUCH_ROWS: &str = "mls/__wire__/vouch_rows";
/// The Welcome rows this node joined a group from (a restart reads none of
/// them as new).
const NS_WELCOME_DONE: &str = "mls/__wire__/welcome_done";
/// A room whose group this node adopted from a Welcome and whose join row it
/// has not placed yet, valued with the joined Commit's row (CC pre16 5.1).
/// Written before the group is adopted, deleted once the row is placed: a
/// restart places it first thing in the room's round.
const NS_JOIN_OWED: &str = "mls/__wire__/join_row_owed";
/// The Commit this node's chat group in a room was joined from (its start),
/// by room; none for a founder.
const NS_START: &str = "mls/__wire__/start";
/// The start a fork was told for, by room (told once per group and start,
/// whatever the cause: the start stands in for the generation until persist
/// states it).
const NS_FORK_TOLD: &str = "mls/__wire__/fork_told";
/// This device's ask to be re-added, by room ([`AskRec`]): at most one
/// unanswered per room, kept across a restart, cleared when a Welcome is
/// adopted in the room.
const NS_ASK: &str = "mls/__wire__/ask";
/// An adder's removals that found no fresh KeyPackage, by `room 0x00 member`:
/// the member's add follows when a fresh package of it is held.
const NS_READD_OWED: &str = "mls/__wire__/readd_owed";

/// The runtime's settings.
#[derive(Clone)]
pub struct MlsWireConfig {
    /// The host's reading of presented vouches: the room's door (J7). The
    /// host builds it over Verify's `verify_row_statement` and the key rows it
    /// holds; a `Waiting` verdict is never a pass.
    pub door: Arc<dyn LeafDoorPort>,
    /// The coalescing window, ms (patience clock).
    pub coalesce_ms: u64,
    /// Unspent room-scope KeyPackages kept per seated room.
    pub kp_pool_target: usize,
    /// Failed KeyPackage ids kept per room.
    pub failed_kp_max: usize,
    /// A leaf vouch's term, ms (world clock); at most 30 days.
    pub vouch_term_ms: u64,
    /// Epoch snapshots each group keeps.
    pub retained_epochs: u64,
}

impl MlsWireConfig {
    /// The defaults over `door`.
    #[must_use]
    pub fn new(door: Arc<dyn LeafDoorPort>) -> Self {
        Self {
            door,
            coalesce_ms: MLS_COALESCE_MS,
            kp_pool_target: MLS_KP_POOL_TARGET,
            failed_kp_max: MLS_FAILED_KP_MAX,
            vouch_term_ms: VOUCH_MAX_TERM_MS,
            retained_epochs: DEFAULT_RETAINED_EPOCHS,
        }
    }
}

impl std::fmt::Debug for MlsWireConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsWireConfig")
            .field("coalesce_ms", &self.coalesce_ms)
            .field("kp_pool_target", &self.kp_pool_target)
            .field("failed_kp_max", &self.failed_kp_max)
            .field("vouch_term_ms", &self.vouch_term_ms)
            .field("retained_epochs", &self.retained_epochs)
            .finish_non_exhaustive()
    }
}

/// A member's seat in one room, as the host installs it.
#[derive(Clone)]
pub struct MlsSeat {
    /// Family or community.
    pub kind: MlsRoomKind,
    /// The room's voice (a private room's key record).
    pub voice: MlsVoice,
    /// The member's signer: the device key (a private room: the room key).
    /// Never the node key (refused, `mls_signer_is_node_key`).
    pub signer: Arc<dyn MlsRowSigner>,
    /// The X-Wing secret a Welcome to this member in this room opens with (a
    /// private room: the room key record's; a public room: the device's static
    /// key, whose public half each KeyPackage states).
    pub welcome_secret: Arc<XWingSecretKey>,
}

impl std::fmt::Debug for MlsSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsSeat")
            .field("kind", &self.kind)
            .field("voice", &self.voice)
            .finish_non_exhaustive()
    }
}

/// A member the roster head seats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsJoiner {
    /// The member's identity reference.
    pub member: String,
    /// A private room: the joiner's room key record's X-Wing key, which its
    /// Welcome is sealed to. `None` in a public room (the KeyPackage states
    /// the key).
    pub welcome_key: Option<Box<[u8; WELCOME_KEY_LEN]>>,
}

/// One roster head, as the host read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterNote {
    /// The room's roster head: every Commit made for the room names it.
    pub head: RowId,
    /// The member that proposed the change the head concludes. It commits
    /// first; every other member waits one window.
    pub proposer: String,
    /// Members the head seats, to be added.
    pub joined: Vec<MlsJoiner>,
    /// Members the head removes.
    pub removed: Vec<String>,
}

/// The row of a KeyPackage this node minted and put.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageOut {
    /// The row (an acceptance cites it under `refs.also.cites`).
    pub row: RowId,
    /// The signed statement, as put.
    pub statement: Arc<[u8]>,
}

/// What the runtime tells the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsOut {
    /// This node joined a group from a Welcome.
    Joined {
        /// The group.
        group: GroupRef,
        /// Its epoch.
        epoch: u64,
    },
    /// A group's epoch moved (a Commit applied or authored).
    Epoch {
        /// The group.
        group: GroupRef,
        /// The new epoch.
        epoch: u64,
    },
    /// No KeyPackage of `member` passed the checks at use: its device should
    /// publish fresh ones.
    KeyPackagesWanted {
        /// The room.
        room: String,
        /// The member.
        member: String,
    },
    /// This node is stranded on a branch that does not stand: a standing
    /// member re-adds it.
    RejoinRequested {
        /// The group.
        group: GroupRef,
    },
    /// The store refused a Commit row this node signed: the group cannot
    /// move until the host clears it.
    CommitRefused {
        /// The group.
        group: GroupRef,
        /// The store's name for the refusal.
        name: String,
    },
    /// This node's leaf was removed from the group.
    Left {
        /// The group.
        group: GroupRef,
    },
    /// This device's start forked (CC v1.0-rc23-pre16 5.1): it holds its
    /// sends on the group (no application key, no Commit duty but its join
    /// row) until a Commit by another committer extends its line, or a re-add
    /// replaces the group. Told once per group and start.
    StartsForked {
        /// The group.
        group: GroupRef,
        /// Why.
        cause: StartsForkedCause,
    },
}

/// Why a device's start forked ([`MlsOut::StartsForked`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartsForkedCause {
    /// Two Welcomes each gave this device a start before its join row: it
    /// adopted one (the order of CC pre16 5.1) and left the other unread.
    SecondStart,
    /// This device holds Commits of its group by other committers that
    /// neither descend from its start nor lie in its line's past, and that it
    /// has not applied.
    ForeignLine,
}

impl StartsForkedCause {
    /// The byte the group keeps for it.
    const fn byte(self) -> u8 {
        match self {
            Self::SecondStart => 1,
            Self::ForeignLine => 2,
        }
    }

    /// The count it is told under.
    const fn token(self) -> &'static str {
        match self {
            Self::SecondStart => MLS_WELCOME_SECOND_START,
            Self::ForeignLine => MLS_FOREIGN_LINE,
        }
    }
}

/// Why a host verb failed.
#[derive(Debug, thiserror::Error)]
pub enum MlsWireError {
    /// The node runs no MLS runtime (no `room_state`, or `WireConfig::mls` off).
    #[error("no MLS runtime on this node")]
    Off,
    /// No seat is installed for the room.
    #[error("no MLS seat for the room")]
    NoSeat,
    /// The group refused.
    #[error("group: {0}")]
    Group(#[from] RoomGroupError),
    /// A row could not be drafted, signed or put.
    #[error("row: {0}")]
    Row(#[from] MlsRowError),
    /// The store did not answer.
    #[error("store: {0}")]
    Store(#[from] PortError),
    /// The runtime's sealed state.
    #[error("state: {0}")]
    State(String),
    /// The store refused a row.
    #[error("refused: {0}")]
    Refused(String),
}

/// The own leaf of a seat: its signer and the vouch that names it.
#[derive(Clone)]
struct SeatLeaf {
    signer: SignatureKeyPair,
    presentation: LeafPresentation,
    vouch_row: RowId,
    valid_from: u64,
    valid_until: u64,
}

#[derive(Serialize, Deserialize)]
struct SeatLeafRec {
    signer: String,
    presentation: String,
    vouch_row: String,
    valid_from: u64,
    valid_until: u64,
}

/// A join the roster asks for.
struct PendingJoin {
    welcome_key: Option<Box<[u8; WELCOME_KEY_LEN]>>,
    due: u64,
    deferred: bool,
    told_no_package: bool,
    /// The last pick waited (a vouch on a key, the store): only a store change
    /// can end it, so the timer does not ask again.
    waited: bool,
    /// The member signed a Commit of the group: its add waits for its
    /// withdrawal (told once).
    told_waits_withdrawal: bool,
}

/// A re-add the host asked for ([`MlsWire::readd`]). Run on full rounds only:
/// a wait or a missing package ends with a store change.
#[derive(Default, Clone, Copy)]
struct PendingReadd {
    /// The wish waits for the device's own withdrawal (told once).
    told_waits_ask: bool,
}

/// A removal window: when it ends, and whether it was already deferred once.
#[derive(Clone, Copy)]
struct Window {
    due: u64,
    deferred: bool,
}

/// One room's runtime state (memory; what must survive is in the sealed store).
#[derive(Default)]
struct RoomRt {
    seat: Option<MlsSeat>,
    leaf: Option<SeatLeaf>,
    roster: Option<(RowId, String)>,
    removals: BTreeSet<String>,
    /// The removal window: when it ends (patience clock), and whether this
    /// node already waited one window for the proposer.
    removal: Option<Window>,
    joins: BTreeMap<String, PendingJoin>,
    /// Members whose stale leaf the host asked this member to re-add: whether
    /// the last pick waited, and whether the host was told no package serves.
    readds: BTreeMap<String, PendingReadd>,
    failed: VecDeque<RowId>,
    failed_set: HashSet<RowId>,
    pool_filled: bool,
    /// Waits counted once until they clear, by token: the roster head
    /// ([`MLS_COMMIT_WAITS_ROSTER_HEAD`]) and a renewal on the head Commit
    /// ([`MLS_VOUCH_RENEWAL_WAITS_HEAD`]).
    told_waits: HashSet<&'static str>,
    left: bool,
    /// A leaf minted for a renewal (its vouch row placed) that the group has
    /// not taken: the next try uses it, and places no second vouch.
    fresh_leaf: Option<SeatLeaf>,
    /// After a failed renewal: when the next try may run (world clock), and
    /// the backoff that set it.
    renew_retry: Option<(u64, u64)>,
}

impl RoomRt {
    /// Whether a duty of this room is due with no store change: a removal
    /// window or a join whose patience ran out, or the own leaf at half term.
    fn due(&self, now_patience: u64, now_world: u64) -> bool {
        self.removal.is_some_and(|w| w.due <= now_patience)
            || self
                .joins
                .values()
                .any(|j| j.due <= now_patience && !j.told_no_package && !j.waited)
            || (self.roster.is_some()
                && self.renew_retry.is_none_or(|(at, _)| now_world >= at)
                && self.leaf.as_ref().is_some_and(|l| {
                    now_world >= l.valid_from + l.valid_until.saturating_sub(l.valid_from) / 2
                }))
    }
}

/// Per group: rows already counted, so a re-read counts nothing twice. Each
/// set keeps only rows the last read still listed, so it is bounded by the
/// Commit rows the store holds for the group.
#[derive(Default)]
struct GroupSeen {
    /// Refused for good: not fed again.
    bad: HashSet<RowId>,
    /// Counted once as waiting (its `prev`, its leaf's key) or as wanting a
    /// vouch, or as deferred: fed again on each read round.
    waits: HashSet<RowId>,
    stranded_told: bool,
    cursor: Option<MlsCursor>,
    /// Each Commit row that passed its checks (applied, recorded as a
    /// sibling read at its fork point, or extending one of those after the
    /// group check): the row it extends, and the rows it names as decided
    /// against. Rebuilt on each read; nothing from an unchecked row.
    prev_of: HashMap<GRowId, Option<GRowId>>,
    further_of: HashMap<GRowId, Vec<GRowId>>,
    /// Rows that read as "the line moved on without me" ([`moved_on`]), and
    /// every listed row of the group that extends one of them.
    moved_on_line: HashSet<GRowId>,
    /// The rows that read so: each with its `prev` and `further_prev`.
    moved_on_rows: Vec<(GRowId, Option<GRowId>, Vec<RowId>)>,
    /// The deciding rows already told to the host (once each).
    moved_on_told: HashSet<GRowId>,
    /// Every listed row of the group (applied or past the group check): the
    /// row it extends. Rebuilt on each read.
    listed_prev: HashMap<GRowId, Option<GRowId>>,
    /// Fork heads whose line the last fork reading could not state (fork
    /// point gone, or the head does not apply to it).
    unreadable: HashSet<GRowId>,
    /// The members that signed a listed Commit of the group. Rebuilt on each
    /// read.
    committers: HashSet<String>,
    /// The members with a withdrawal open at the last read of them.
    asking: HashSet<String>,
}

impl GroupSeen {
    /// Bounded by what the store lists: a row it no longer lists is forgotten.
    fn forget_unlisted(&mut self, rows: &[CommitRow]) {
        let listed: HashSet<RowId> = rows.iter().map(|c| c.row).collect();
        self.bad.retain(|r| listed.contains(r));
        self.waits.retain(|r| listed.contains(r));
    }
}

/// What reading one Welcome came to.
enum WelcomeRead {
    /// A group was joined from it.
    Joined,
    /// It opened under no material this node holds (concludes nothing).
    Unopened,
    /// The door refused the leaf that sealed it, for good.
    Refused,
    /// It opened and the MLS library did not take it (counted; done with).
    NotApplied,
    /// The door refused it for want of a vouch this node holds: read again,
    /// so a vouch that arrives re-runs it.
    RefusedNow,
    /// Not decidable now (a held group it may not replace, a wait, a store
    /// fault): read it again later. A named wait is counted once per row.
    Later(Option<&'static str>),
}

/// What the store lists of the Commit a Welcome cites.
enum Cited {
    /// Listed: the row; the first row it names in `prev` or `further_prev`
    /// that the store does not list (none: all are held); and whether a
    /// listed Commit by another committer names it in `prev`.
    Row(Box<CommitRow>, Option<RowId>, bool),
    /// Not listed (yet): the Welcome waits.
    NotListed,
    /// The store did not answer (counted).
    Unavailable,
}

#[derive(Default)]
struct Rt {
    rooms: BTreeMap<String, RoomRt>,
    seen: HashMap<String, GroupSeen>,
    welcomes_seen: HashSet<RowId>,
    /// Welcomes refused for want of a vouch, counted once and read again.
    welcomes_refused_now: HashSet<RowId>,
    /// Welcomes waiting, with the wait last counted for each.
    welcomes_waiting: HashMap<RowId, &'static str>,
    vouch_rows: HashMap<[u8; 32], RowId>,
    events: Vec<MlsOut>,
}

/// An authored Commit's record from before it is made until its Welcomes are
/// out: what a restart needs to place exactly what is owed.
#[derive(Serialize, Deserialize, Clone, Default)]
struct Intent {
    room: String,
    call: Option<String>,
    epoch: u64,
    head: String,
    spends: Vec<String>,
    /// The withdrawals the Commit answers (hex row ids).
    #[serde(default)]
    cites: Vec<String>,
    welcomes: Vec<IntentWelcome>,
    welcome_mls: Option<String>,
    statement: Option<String>,
    commit_row: Option<String>,
    refused: bool,
}

/// This device's ask to be re-added in one room ([`NS_ASK`]): the vouch it
/// withdraws and that leaf's key, and which steps are done.
#[derive(Serialize, Deserialize, Clone)]
struct AskRec {
    old_vouch: String,
    old_key: String,
    fresh: bool,
    package: bool,
    withdrawal: Option<String>,
}

fn owed_key(room: &str, member: &str) -> Vec<u8> {
    let mut k = room.as_bytes().to_vec();
    k.push(0);
    k.extend_from_slice(member.as_bytes());
    k
}

/// The open withdrawals one Commit answers, grouped by member in the order
/// of each member's first: the oldest first, at most [`MLS_COMMIT_CITES_MAX`]
/// in all; never this member's own; of a device in the tree only those no
/// held Commit names yet; of a device out of the tree all, only where it is
/// `wanted` (removed so by this member, or a roster join). Every open
/// withdrawal of a device a Commit adds is named, so none is left to read as
/// a second ask.
fn rejoin_plan(
    open: &[WithdrawalRow],
    me: &str,
    leaves: &HashSet<String>,
    wanted: &HashSet<String>,
) -> Vec<(String, Vec<WithdrawalRow>)> {
    let mut plan: Vec<(String, Vec<WithdrawalRow>)> = Vec::new();
    for w in open
        .iter()
        .filter(|w| w.member != me)
        .filter(|w| {
            if leaves.contains(&w.member) {
                !w.cited
            } else {
                wanted.contains(&w.member)
            }
        })
        .take(MLS_COMMIT_CITES_MAX)
    {
        match plan.iter_mut().find(|(m, _)| *m == w.member) {
            Some((_, rows)) => rows.push(w.clone()),
            None => plan.push((w.member.clone(), vec![w.clone()])),
        }
    }
    plan
}

#[derive(Serialize, Deserialize, Clone)]
struct IntentWelcome {
    joiner: String,
    key: String,
    sent: bool,
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>, MlsWireError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| MlsWireError::State(format!("base64: {e}")))
}

fn row_hex(r: &RowId) -> String {
    hex::encode(r.0)
}

fn row_of_hex(s: &str) -> Result<RowId, MlsWireError> {
    let v = hex::decode(s).map_err(|e| MlsWireError::State(format!("hex: {e}")))?;
    <[u8; 32]>::try_from(v.as_slice())
        .map(RowId)
        .map_err(|_| MlsWireError::State("row id length".into()))
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn intent_key(slot: &str, epoch: u64) -> Vec<u8> {
    let mut k = slot.as_bytes().to_vec();
    k.push(b'/');
    k.extend_from_slice(&epoch.to_be_bytes());
    k
}

fn kp_key(room: &str, row: &RowId) -> Vec<u8> {
    let mut k = room.as_bytes().to_vec();
    k.push(b'/');
    k.extend_from_slice(&row.0);
    k
}

/// What one KeyPackage pick came to.
enum Pick {
    /// A package passed both checks; its Welcome key.
    Use(Box<(KeyPackageRow, KeyPackage, XWingPublicKey)>),
    /// A package waits (its vouch, or the store): try again later.
    Wait,
    /// None of the device's packages passed.
    NoneUsable,
}

/// What the checks at use made of one package.
enum AtUse {
    Pass(Box<(KeyPackage, XWingPublicKey)>),
    /// Not decidable now, counted under its token: a key of the vouch's chain
    /// not held, or no vouch held yet (re-run when one arrives). The package
    /// is not failed.
    Wait(&'static str),
    /// The package passed; the join has no key to seal its Welcome to.
    NoKey,
    Fail(&'static str),
}

/// The MLS runtime. See the module docs.
pub struct MlsWire {
    store: Arc<dyn StorePort>,
    kv: Arc<dyn RoomStateStore>,
    groups: RoomGroups,
    rows: MlsRows,
    door: Arc<dyn LeafDoorPort>,
    standing: Arc<PortStanding>,
    cfg: MlsWireConfig,
    count: Arc<dyn Fn(&'static str) + Send + Sync>,
    counts: Arc<StdMutex<BTreeMap<&'static str, u64>>>,
    rt: Mutex<Rt>,
    full_rounds: AtomicU64,
    timer_rounds: AtomicU64,
}

impl std::fmt::Debug for MlsWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsWire")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl MlsWire {
    /// Open the runtime over the store and the sealed room state. Every count
    /// is kept and also handed to `count` (the node's recorder).
    ///
    /// # Errors
    /// A sealed-state read.
    pub async fn open(
        store: Arc<dyn StorePort>,
        kv: Arc<dyn RoomStateStore>,
        cfg: MlsWireConfig,
        count: Arc<dyn Fn(&'static str) + Send + Sync>,
    ) -> Result<Self, MlsWireError> {
        let counts: Arc<StdMutex<BTreeMap<&'static str, u64>>> = Arc::default();
        let both: Arc<dyn Fn(&'static str) + Send + Sync> = {
            let counts = Arc::clone(&counts);
            let outer = Arc::clone(&count);
            Arc::new(move |t: &'static str| {
                let mut g = counts.lock().unwrap_or_else(PoisonError::into_inner);
                let n = g.entry(t).or_insert(0);
                *n = n.saturating_add(1);
                drop(g);
                outer(t);
            })
        };
        let groups = RoomGroups::with_retention(
            RoomState::new(Arc::clone(&kv)),
            Arc::clone(&cfg.door),
            cfg.retained_epochs,
        );
        // The runtime places every Commit its groups author (the row is the
        // store's, read back by `id_of`). A test build's registry would
        // otherwise give an authored Commit a made-up row at once (J8's
        // convenience for a bare group), and a runtime under test would not
        // be the one production runs.
        #[cfg(test)]
        groups.place_by_caller();
        let mut rt = Rt::default();
        for (k, v) in kv
            .list(NS_VOUCH_ROWS, b"")
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
        {
            if let (Ok(d), Ok(r)) = (
                <[u8; 32]>::try_from(k.as_slice()),
                <[u8; 32]>::try_from(v.as_slice()),
            ) {
                rt.vouch_rows.insert(d, RowId(r));
            }
        }
        Ok(Self {
            rows: MlsRows::new(Arc::clone(&store), Arc::clone(&both)),
            store,
            kv,
            groups,
            door: Arc::clone(&cfg.door),
            standing: PortStanding::new(),
            cfg,
            count: both,
            counts,
            rt: Mutex::new(rt),
            full_rounds: AtomicU64::new(0),
            timer_rounds: AtomicU64::new(0),
        })
    }

    fn bump(&self, t: &'static str) {
        (self.count)(t);
    }

    /// Every count, by token.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&'static str, u64> {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many times `token` was counted.
    #[must_use]
    pub fn counted(&self, token: &str) -> u64 {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(k, _)| **k == token)
            .map_or(0, |(_, v)| *v)
    }

    /// The group of `gref` this node holds, if any.
    ///
    /// # Errors
    /// A group that does not reload.
    pub async fn group(&self, gref: &GroupRef) -> Result<Option<RoomGroup>, MlsWireError> {
        Ok(self.groups.open_existing(gref).await?)
    }

    /// Install the member's seat in `room` (the host re-supplies seats at
    /// start). Loads the own leaf, and places what the room's groups still owe
    /// from before a restart.
    ///
    /// # Errors
    /// The sealed state, a group that does not reload.
    pub async fn install_seat(
        &self,
        room: &str,
        seat: MlsSeat,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let leaf = self.load_leaf(room).await?;
        let r = rt.rooms.entry(room.to_owned()).or_default();
        r.seat = Some(seat);
        if r.leaf.is_none() {
            r.leaf = leaf;
        }
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        if let Some(g) = self.groups.open_existing(&chat).await? {
            g.set_standing(Arc::clone(&self.standing) as _).await;
            self.replay(&mut rt, &g, now_world).await;
        }
        Ok(())
    }

    /// Found the room's chat group with this member as its first leaf (the
    /// room's founder). Its first Commit, an Add, names no `prev`.
    ///
    /// # Errors
    /// No seat; the own leaf; the group.
    pub async fn start_chat_group(&self, room: &str, now_world: u64) -> Result<u64, MlsWireError> {
        let mut rt = self.rt.lock().await;
        let leaf = self.ensure_leaf(&mut rt, room, now_world).await?;
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        let g = self
            .groups
            .open(&chat, &leaf.presentation, &leaf.signer)
            .await?;
        g.set_standing(Arc::clone(&self.standing) as _).await;
        let epoch = g.epoch().await;
        rt.events.push(MlsOut::Epoch { group: chat, epoch });
        Ok(epoch)
    }

    /// Accept an invitation to `room`: mint this member's KeyPackage and put
    /// its row (placed as the acceptance will be). The host cites the returned
    /// row in the acceptance it drafts.
    ///
    /// # Errors
    /// No seat; the own leaf; the KeyPackage row.
    pub async fn accept_invitation(
        &self,
        room: &str,
        now_world: u64,
    ) -> Result<KeyPackageOut, MlsWireError> {
        let mut rt = self.rt.lock().await;
        self.mint_package(&mut rt, room, false, now_world, None)
            .await
    }

    /// The host wishes `member`'s device in `room` re-added (it learned the
    /// device cannot follow the group). The wish only waits: a device is
    /// re-added once its own ask is held (CC v1.0-rc23-pre16 5.1, arm
    /// "Asked": its `withdraws` row of its old vouch and a fresh KeyPackage),
    /// and any standing member answers that ask with or without a wish
    /// ([`MlsWire::rejoin`] is the device's side). The wish is told once as
    /// waiting ([`MLS_READD_WAITS_ASK`]) and dropped when the device is
    /// re-added or holds no leaf here.
    ///
    /// # Errors
    /// No seat in `room`; `member` is this member.
    pub async fn readd(&self, room: &str, member: &str) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let r = rt.rooms.get_mut(room).ok_or(MlsWireError::NoSeat)?;
        let me = r
            .seat
            .as_ref()
            .ok_or(MlsWireError::NoSeat)?
            .signer
            .pen()
            .iss;
        if me == member {
            return Err(MlsWireError::State(
                "a member does not re-add itself".into(),
            ));
        }
        r.readds.insert(member.to_owned(), PendingReadd::default());
        self.bump(MLS_READD_REQUESTED);
        Ok(())
    }

    /// The host asks this device to ask to be re-added in `room` (T2; CC
    /// v1.0-rc23-pre16 5.1, arm "Asked"): it mints a fresh leaf key and vouch,
    /// places the vouch and a fresh KeyPackage, then a `withdraws` row of its
    /// old vouch at the room's scope. `false` where an ask of this device in
    /// the room is still unanswered (no second is placed,
    /// [`MLS_REJOIN_ASK_OPEN`]). A device whose leaf a Commit removed while it
    /// holds its seat asks by itself (T1).
    ///
    /// # Errors
    /// No seat; no own leaf; a row not drafted, signed or put (the ask is
    /// carried on from where it stopped on the next full round).
    pub async fn rejoin(&self, room: &str, now_world: u64) -> Result<bool, MlsWireError> {
        let mut rt = self.rt.lock().await;
        if rt.rooms.get(room).and_then(|r| r.seat.as_ref()).is_none() {
            return Err(MlsWireError::NoSeat);
        }
        let asked = self.ask_rejoin(&mut rt, room, now_world).await?;
        if !asked {
            self.bump(MLS_REJOIN_ASK_OPEN);
        }
        Ok(asked)
    }

    /// The host read a roster head of `room`: queue the joins and removals it
    /// concludes. A removal starts (or joins) the room's coalescing window.
    ///
    /// # Errors
    /// No seat.
    pub async fn note_roster(
        &self,
        room: &str,
        note: RosterNote,
        now_patience: u64,
    ) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let coalesce = self.cfg.coalesce_ms;
        let r = rt.rooms.get_mut(room).ok_or(MlsWireError::NoSeat)?;
        let me = r
            .seat
            .as_ref()
            .ok_or(MlsWireError::NoSeat)?
            .signer
            .pen()
            .iss;
        r.roster = Some((note.head, note.proposer.clone()));
        r.told_waits.remove(MLS_COMMIT_WAITS_ROSTER_HEAD);
        for j in note.joined {
            if j.member == me {
                continue;
            }
            let pending = r.joins.entry(j.member).or_insert(PendingJoin {
                welcome_key: None,
                due: now_patience,
                deferred: false,
                told_no_package: false,
                waited: false,
                told_waits_withdrawal: false,
            });
            // A later note that gives the joiner's Welcome key (the host has
            // its room key record now) reaches a join already pending.
            if j.welcome_key.is_some() {
                pending.welcome_key = j.welcome_key;
                pending.waited = false;
            }
        }
        let mut any = false;
        for m in note.removed {
            if m != me {
                r.joins.remove(&m);
                any |= r.removals.insert(m);
            }
        }
        if any && r.removal.is_none() {
            r.removal = Some(Window {
                due: now_patience.saturating_add(coalesce),
                deferred: false,
            });
        }
        Ok(())
    }

    /// Run every duty: read Welcomes and Commits, resolve forks, make the
    /// owed Commits, renew leaves, keep the KeyPackage pool. The node calls it
    /// when the store changed (a row admitted, the host wrote one). Returns
    /// what the host is told.
    pub async fn on_tick(&self, now_patience: u64, now_world: u64) -> Vec<MlsOut> {
        // Boxed: a round's future is large, and every caller awaits it.
        Box::pin(self.run(now_patience, now_world, true)).await
    }

    /// Run only the duties whose time has come with no store change: a
    /// coalescing window or a deferral that ended (patience clock), a leaf at
    /// half term (world clock). A room with nothing due is not read at all, so
    /// an idle round reads nothing.
    pub async fn on_timer(&self, now_patience: u64, now_world: u64) -> Vec<MlsOut> {
        Box::pin(self.run(now_patience, now_world, false)).await
    }

    /// How many rows this runtime has placed in the store: when it moves, the
    /// node tells replication (the runtime's own rows are announced as a
    /// host's are).
    #[must_use]
    pub fn rows_placed(&self) -> u64 {
        self.rows.placed()
    }

    /// The rounds run so far: (full, timer).
    #[must_use]
    pub fn rounds(&self) -> (u64, u64) {
        (
            self.full_rounds.load(Ordering::Acquire),
            self.timer_rounds.load(Ordering::Acquire),
        )
    }

    async fn run(&self, now_patience: u64, now_world: u64, reads: bool) -> Vec<MlsOut> {
        let mut rt = self.rt.lock().await;
        let rooms: Vec<String> = rt
            .rooms
            .iter()
            .filter(|(_, r)| r.seat.is_some())
            .filter(|(_, r)| reads || r.due(now_patience, now_world))
            .map(|(k, _)| k.clone())
            .collect();
        if reads {
            for r in rt.rooms.values_mut() {
                for j in r.joins.values_mut() {
                    j.waited = false;
                }
            }
            self.ingest_welcomes(&mut rt, &rooms, now_world).await;
        }
        for room in &rooms {
            if let Err(e) = self
                .room_tick(&mut rt, room, now_patience, now_world, reads)
                .await
            {
                self.bump(MLS_ROOM_ROUND_FAILED);
                tracing::debug!(
                    token = MLS_ROOM_ROUND_FAILED,
                    error = %e,
                    "mls room tick did not finish; retried next tick"
                );
            }
        }
        let out = std::mem::take(&mut rt.events);
        drop(rt);
        if reads {
            self.full_rounds.fetch_add(1, Ordering::AcqRel);
        } else {
            self.timer_rounds.fetch_add(1, Ordering::AcqRel);
        }
        out
    }

    async fn room_tick(
        &self,
        rt: &mut Rt,
        room: &str,
        now_patience: u64,
        now_world: u64,
        reads: bool,
    ) -> Result<(), MlsWireError> {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        let Some(g) = self.groups.open_existing(&chat).await? else {
            return Ok(());
        };
        let out = rt.rooms.get(room).is_some_and(|r| r.left);
        if !out {
            // A join row still owed (a restart after the join) is the first
            // row this node places in the room.
            self.place_join_row(rt, room, &g, now_world).await;
            g.set_standing(Arc::clone(&self.standing) as _).await;
            if reads {
                let rows = self.ingest_commits(rt, &g).await?;
                self.check_foreign_line(rt, &g, &rows).await?;
            }
        }
        if out || !g.is_active().await {
            // A Commit that removes this member's leaf may re-add it (a
            // re-add replaces the leaf in one Commit): its Welcome, read now
            // the group no longer holds this member, keeps it in the room.
            if reads {
                self.ingest_welcomes(rt, &[room.to_owned()], now_world)
                    .await;
                if let Some(now) = self.groups.open_existing(&chat).await? {
                    if now.is_active().await {
                        return Ok(());
                    }
                }
            }
            if let Some(r) = rt.rooms.get_mut(room) {
                if !std::mem::replace(&mut r.left, true) {
                    self.bump(MLS_GROUP_LEFT);
                    rt.events.push(MlsOut::Left { group: chat });
                }
            }
            // Seated and out of the tree: ask to be re-added (T1), and keep
            // the pool the ask's adder picks from.
            self.ask_when_removed(rt, room, now_world).await;
            if reads {
                self.keep_pool(rt, room, now_world).await?;
            }
            return Ok(());
        }
        if reads {
            self.settle_forks(rt, &g).await?;
            self.tell_moved_on(rt, &g).await;
        }
        // The group the rest of the round drives: a Welcome read above may
        // have replaced the one held.
        let Some(g) = self.groups.open_existing(&chat).await? else {
            return Ok(());
        };
        // A device whose start forked sends nothing on the group but its
        // join row (placed above) until its line is extended by another
        // committer (CC pre16 5.1); its pool is kept.
        if g.sends_held().await.is_none() {
            if reads {
                self.replay(rt, &g, now_world).await;
            }
            self.renew_if_due(rt, &g, now_world).await?;
            self.removals_if_due(rt, &g, now_patience, now_world)
                .await?;
            // An ask held is answered before a plain Add could take the
            // asking device (a plain Add names no withdrawal: no start).
            if reads {
                self.rejoins_now(rt, &g, now_world).await?;
            }
            self.joins_if_due(rt, &g, now_patience, now_world).await?;
        }
        if reads {
            self.keep_pool(rt, room, now_world).await?;
        }
        Ok(())
    }

    // ---- the own leaf ---------------------------------------------------

    async fn load_leaf(&self, room: &str) -> Result<Option<SeatLeaf>, MlsWireError> {
        let Some(v) = self
            .kv
            .get(NS_LEAF, room.as_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
        else {
            return Ok(None);
        };
        let rec: SeatLeafRec =
            serde_json::from_slice(&v).map_err(|e| MlsWireError::State(e.to_string()))?;
        Ok(Some(SeatLeaf {
            signer: leaf_signer_from_bytes(&unb64(&rec.signer)?)?,
            presentation: LeafPresentation::new(unb64(&rec.presentation)?),
            vouch_row: row_of_hex(&rec.vouch_row)?,
            valid_from: rec.valid_from,
            valid_until: rec.valid_until,
        }))
    }

    async fn save_leaf(&self, room: &str, leaf: &SeatLeaf) -> Result<(), MlsWireError> {
        let rec = SeatLeafRec {
            signer: b64(&leaf_signer_to_bytes(&leaf.signer)?),
            presentation: b64(leaf.presentation.as_bytes()),
            vouch_row: row_hex(&leaf.vouch_row),
            valid_from: leaf.valid_from,
            valid_until: leaf.valid_until,
        };
        let v = serde_json::to_vec(&rec).map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_LEAF, room.as_bytes(), &v)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))
    }

    /// Mint a leaf key and put its one-room vouch. The presentation is the
    /// signed statement with its one disclosure.
    async fn mint_leaf(
        &self,
        rt: &mut Rt,
        room: &str,
        seat: &MlsSeat,
        now_world: u64,
    ) -> Result<SeatLeaf, MlsWireError> {
        let signer = mint_leaf_signer()?;
        let key: [u8; 32] = signer
            .to_public_vec()
            .try_into()
            .map_err(|_| MlsWireError::State("leaf key length".into()))?;
        let valid_until = now_world.saturating_add(self.cfg.vouch_term_ms.min(VOUCH_MAX_TERM_MS));
        let req = LeafVouchDraft {
            rooms: vec![(key, room.to_owned())],
            valid_from_ms: now_world,
            valid_until_ms: valid_until,
            placement: MlsVouchPlacement::Room(MlsRoomRef {
                kind: seat.kind,
                group: room.to_owned(),
            }),
            voice: seat.voice,
            asserted_at_ms: now_world,
        };
        let put = self.rows.put_leaf_vouch(seat.signer.as_ref(), &req).await?;
        self.kept(&put.outcome, MLS_VOUCH_PUT_NOT_KEPT)?;
        let (_, vouch_row) = self
            .store
            .id_of(&put.statement)
            .await?
            .ok_or_else(|| MlsWireError::State("the vouch statement has no row id".into()))?;
        let presentation = LeafPresentation::new(put.statement.to_vec());
        self.note_vouch_row(rt, presentation.as_bytes(), vouch_row)
            .await;
        Ok(SeatLeaf {
            signer,
            presentation,
            vouch_row,
            valid_from: now_world,
            valid_until,
        })
    }

    async fn ensure_leaf(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<SeatLeaf, MlsWireError> {
        let seat = rt
            .rooms
            .get(room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        if let Some(l) = rt.rooms.get(room).and_then(|r| r.leaf.clone()) {
            return Ok(l);
        }
        let leaf = self.mint_leaf(rt, room, &seat, now_world).await?;
        self.save_leaf(room, &leaf).await?;
        if let Some(r) = rt.rooms.get_mut(room) {
            r.leaf = Some(leaf.clone());
        }
        Ok(leaf)
    }

    async fn note_vouch_row(&self, rt: &mut Rt, presentation: &[u8], row: RowId) {
        let d = sha(presentation);
        if rt.vouch_rows.insert(d, row).is_none() {
            if let Err(e) = self.kv.put(NS_VOUCH_ROWS, &d, &row.0).await {
                tracing::debug!(error = %e, "vouch row map not kept; re-read next time");
            }
        }
    }

    // ---- KeyPackages ----------------------------------------------------

    /// Mint one KeyPackage of this member for `room`, put its row and keep its
    /// private material under that row.
    async fn mint_package(
        &self,
        rt: &mut Rt,
        room: &str,
        last_resort: bool,
        now_world: u64,
        cites_commit: Option<RowId>,
    ) -> Result<KeyPackageOut, MlsWireError> {
        let leaf = self.ensure_leaf(rt, room, now_world).await?;
        let seat = rt
            .rooms
            .get(room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        let (material, kp) =
            mint_key_package(&leaf.presentation, leaf.signer.clone(), last_resort)?;
        let message = key_package_to_bytes(kp)?;
        let kem = match seat.voice {
            MlsVoice::Public => Some(seat.welcome_secret.public_key().as_bytes().to_vec()),
            MlsVoice::Private(_) => None,
        };
        let req = KeyPackageDraft {
            room: MlsRoomRef {
                kind: seat.kind,
                group: room.to_owned(),
            },
            message,
            voice: seat.voice,
            kem_xwing_pubkey: kem,
            cites_commit,
            asserted_at_ms: now_world,
        };
        let put = self
            .rows
            .put_key_package(seat.signer.as_ref(), &req)
            .await?;
        self.kept(&put.outcome, MLS_KEY_PACKAGE_PUT_NOT_KEPT)?;
        let (_, row) =
            self.store.id_of(&put.statement).await?.ok_or_else(|| {
                MlsWireError::State("the KeyPackage statement has no row id".into())
            })?;
        let blob = material_blob(last_resort, now_world, &key_material_to_bytes(&material)?);
        self.kv
            .put(NS_KP, &kp_key(room, &row), &blob)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        self.bump(MLS_KEY_PACKAGE_MINTED);
        Ok(KeyPackageOut {
            row,
            statement: put.statement,
        })
    }

    /// Keep the room's pool: [`MlsWireConfig::kp_pool_target`] unspent
    /// ordinary packages and one last-resort package of this member.
    async fn keep_pool(&self, rt: &mut Rt, room: &str, now_world: u64) -> Result<(), MlsWireError> {
        let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.clone()) else {
            return Ok(());
        };
        let me = seat.signer.pen().iss;
        let state = self.room_state(rt, room).await;
        let held = match self
            .store
            .mls_unspent_key_packages(room, &me, MlsTrees::Stated(&state))
            .await
        {
            Ok(MlsRead::Answer(v)) => v,
            Ok(MlsRead::Waits(_)) => return Ok(()),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Ok(());
            }
        };
        let mut ordinary = 0usize;
        let mut last = 0usize;
        let used = self.used_packages(room).await;
        let withdrawn = self.withdrawn_key(room).await;
        // A package this node was Added from is used: a last resort is still
        // servable (its use does not spend it, CC 5.1), but the pool mints a
        // fresh one beside it, and fresh ordinary ones up to the target. A
        // package of a leaf this device withdrew is dead (it fails at use).
        for k in held.iter().filter(|k| !used.contains(&k.row)) {
            match key_package_from_bytes(&k.message) {
                Ok(p)
                    if withdrawn
                        .as_deref()
                        .is_some_and(|w| p.leaf_node().signature_key().as_slice() == w) => {}
                Ok(p) if p.last_resort() => last += 1,
                Ok(_) => ordinary += 1,
                Err(_) => {}
            }
        }
        let short = ordinary < self.cfg.kp_pool_target || last == 0;
        // A pool filled before (in this run, or one before a restart: its
        // materials are kept) is refilled; the first fill is not a refill.
        let refill = short
            && (rt.rooms.get(room).is_some_and(|r| r.pool_filled)
                || self
                    .kv
                    .list(NS_KP, &kp_key(room, &RowId([0; 32]))[..=room.len()])
                    .await
                    .is_ok_and(|l| !l.is_empty()));
        for _ in ordinary..self.cfg.kp_pool_target {
            self.mint_package(rt, room, false, now_world, None).await?;
            if refill {
                self.bump(MLS_KEY_PACKAGE_REPLENISHED);
            }
        }
        if last == 0 {
            self.mint_package(rt, room, true, now_world, None).await?;
            if refill {
                self.bump(MLS_KEY_PACKAGE_REPLENISHED);
            }
        }
        if let Some(r) = rt.rooms.get_mut(room) {
            r.pool_filled = true;
        }
        self.prune_materials(room, &held).await;
        Ok(())
    }

    /// The rows this node was Added from ([`NS_KP_USED`]); past
    /// [`MLS_KP_USED_MAX`] the oldest marks are dropped.
    async fn used_packages(&self, room: &str) -> HashSet<RowId> {
        let prefix = kp_key(room, &RowId([0; 32]));
        let Ok(mut marks) = self.kv.list(NS_KP_USED, &prefix[..=room.len()]).await else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return HashSet::new();
        };
        if marks.len() > MLS_KP_USED_MAX {
            marks.sort_by_key(|(_, v)| {
                <[u8; 8]>::try_from(v.as_slice()).map_or(0, u64::from_be_bytes)
            });
            let over = marks.len() - MLS_KP_USED_MAX;
            for (k, _) in marks.drain(..over) {
                let _ = self.kv.delete(NS_KP_USED, &k).await;
            }
        }
        marks
            .iter()
            .filter_map(|(k, _)| <[u8; 32]>::try_from(&k[room.len() + 1..]).ok())
            .map(RowId)
            .collect()
    }

    /// Drop the oldest private materials of spent packages past the bound.
    async fn prune_materials(&self, room: &str, unspent: &[KeyPackageRow]) {
        let Ok(all) = self
            .kv
            .list(NS_KP, &kp_key(room, &RowId([0; 32]))[..=room.len()])
            .await
        else {
            return;
        };
        if all.len() <= MLS_KP_MATERIAL_MAX {
            return;
        }
        let live: HashSet<[u8; 32]> = unspent.iter().map(|k| k.row.0).collect();
        let mut over = all.len() - MLS_KP_MATERIAL_MAX;
        // Oldest minted first: the newest spent ones are the likeliest to
        // have a Welcome still on its way.
        let mut spent: Vec<(u64, Vec<u8>)> = all
            .into_iter()
            .filter(|(k, _)| {
                <[u8; 32]>::try_from(&k[room.len() + 1..]).is_ok_and(|r| !live.contains(&r))
            })
            .map(|(k, b)| (material_read(&b).map_or(0, |(_, at, _)| at), k))
            .collect();
        spent.sort();
        for (_, k) in spent {
            if over == 0 {
                break;
            }
            if self.kv.delete(NS_KP, &k).await.is_ok() {
                self.bump(MLS_KEY_PACKAGE_MATERIAL_DROPPED);
                over -= 1;
            }
        }
    }

    /// Choose `member`'s KeyPackage for an Add into `g`: its next unspent
    /// package that passes both checks at use, else its last-resort one.
    async fn pick_package(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        member: &str,
        welcome_key: Option<&[u8; WELCOME_KEY_LEN]>,
    ) -> Pick {
        let room = g.room_id().to_owned();
        let state = self.room_state(rt, &room).await;
        let list = match self
            .store
            .mls_unspent_key_packages(&room, member, MlsTrees::Stated(&state))
            .await
        {
            Ok(MlsRead::Answer(v)) => v,
            Ok(MlsRead::Waits(_)) => return Pick::Wait,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Pick::Wait;
            }
        };
        let Ok(group_id) = g.group_ref().group_id() else {
            return Pick::NoneUsable;
        };
        let call = match g.group_ref() {
            GroupRef::Call { call, .. } => Some(*call),
            GroupRef::Chat { .. } => None,
        };
        // Ordinary packages first, in the store's order; the last resort after.
        let mut ordinary = Vec::new();
        let mut resort = Vec::new();
        // An ordinary package failed in an earlier pick is passed over as
        // surely as one failing now.
        let mut failed_before = false;
        for k in list {
            if rt
                .rooms
                .get(&room)
                .is_some_and(|r| r.failed_set.contains(&k.row))
            {
                // One that does not parse counts as ordinary, as below.
                failed_before |= !key_package_from_bytes(&k.message).is_ok_and(|p| p.last_resort());
                continue;
            }
            match key_package_from_bytes(&k.message) {
                Ok(p) if p.last_resort() => resort.push((k, Ok(p))),
                Ok(p) => ordinary.push((k, Ok(p))),
                Err(e) => ordinary.push((k, Err(e))),
            }
        }
        let had_ordinary = !ordinary.is_empty() || failed_before;
        let mut failed_any = failed_before;
        let mut passed_over = false;
        let mut waited = false;
        let mut no_key = false;
        let private = rt
            .rooms
            .get(&room)
            .and_then(|r| r.seat.as_ref())
            .is_some_and(|s| matches!(s.voice, MlsVoice::Private(_)));
        let door = DoorGroup {
            room: &room,
            call: call.as_ref(),
            group_id: &group_id,
        };
        for (n, (is_resort, (k, parsed))) in ordinary
            .into_iter()
            .map(|x| (false, x))
            .chain(resort.into_iter().map(|x| (true, x)))
            .enumerate()
        {
            // The next is tried only after one was passed over (failed), not
            // after one that waits.
            if n > 0 && passed_over {
                self.bump(MLS_KEY_PACKAGE_NEXT_TRIED);
            }
            passed_over = false;
            match self.at_use(&door, member, welcome_key, private, &k, parsed) {
                AtUse::Pass(pass) => {
                    let (kp, key) = *pass;
                    if is_resort {
                        self.bump(if had_ordinary && failed_any {
                            MLS_KEY_PACKAGE_LAST_RESORT_SERVED_OVER_FAILED
                        } else {
                            MLS_KEY_PACKAGE_LAST_RESORT_SERVED
                        });
                    }
                    return Pick::Use(Box::new((k, kp, key)));
                }
                AtUse::Wait(token) => {
                    self.bump(token);
                    waited = true;
                }
                AtUse::NoKey => no_key = true,
                AtUse::Fail(token) => {
                    self.fail_package(rt, &room, k.row, token);
                    failed_any = true;
                    passed_over = true;
                }
            }
        }
        if no_key {
            // A package passed but the join has no key: it waits for the
            // host's, and no package is charged with it.
            self.bump(MLS_JOIN_WAITS_WELCOME_KEY);
            return Pick::Wait;
        }
        if waited {
            Pick::Wait
        } else {
            Pick::NoneUsable
        }
    }

    /// The two checks at use of one package (CC ruling 12-02), and the key
    /// its Welcome is sealed to.
    fn at_use(
        &self,
        door: &DoorGroup<'_>,
        member: &str,
        welcome_key: Option<&[u8; WELCOME_KEY_LEN]>,
        private: bool,
        k: &KeyPackageRow,
        parsed: Result<KeyPackage, RoomGroupError>,
    ) -> AtUse {
        // (i) the RFC 9420 signature under its leaf key (checked as it is read).
        let Ok(kp) = parsed else {
            return AtUse::Fail(MLS_KEY_PACKAGE_SIGNATURE_INVALID);
        };
        // (ii) a live vouch by the same member for this room, at the door.
        let presentation = presentation_of(kp.leaf_node().credential());
        match check_leaf(
            self.door.as_ref(),
            door,
            presentation.as_ref(),
            kp.leaf_node().signature_key().as_slice(),
            Some(member),
            DoorAt::Now,
        ) {
            Ok(_) => {}
            Err(RoomGroupError::LeafWaiting) => return AtUse::Wait(MLS_KEY_PACKAGE_VOUCH_WAITING),
            Err(RoomGroupError::LeafRefused(LeafVouchRefusal::Absent)) => {
                return AtUse::Wait(MLS_KEY_PACKAGE_VOUCH_ABSENT)
            }
            Err(_) => return AtUse::Fail(MLS_KEY_PACKAGE_VOUCH_ABSENT),
        }
        // The key its Welcome is sealed to: the one the row states (FSD 3.3),
        // and only where it states none, the one the host gave.
        match &k.kem_xwing_pubkey {
            Some(b) => match XWingPublicKey::from_bytes(b) {
                Ok(key) if b.len() == WELCOME_KEY_LEN => AtUse::Pass(Box::new((kp, key))),
                _ => AtUse::Fail(MLS_KEY_PACKAGE_NO_WELCOME_KEY),
            },
            None => match welcome_key.map(|w| XWingPublicKey::from_bytes(w)) {
                Some(Ok(key)) => AtUse::Pass(Box::new((kp, key))),
                // The host's key did not read: the join's fault, not the
                // package's.
                Some(Err(_)) | None if private => AtUse::NoKey,
                _ => AtUse::Fail(MLS_KEY_PACKAGE_NO_WELCOME_KEY),
            },
        }
    }

    /// A package failed a check at use: never tried again, never cited.
    fn fail_package(&self, rt: &mut Rt, room: &str, row: RowId, token: &'static str) {
        self.bump(token);
        self.bump(MLS_KEY_PACKAGE_FAILED_AT_USE);
        let max = self.cfg.failed_kp_max.max(1);
        let Some(r) = rt.rooms.get_mut(room) else {
            return;
        };
        if r.failed_set.insert(row) {
            r.failed.push_back(row);
        }
        while r.failed.len() > max {
            if let Some(old) = r.failed.pop_front() {
                r.failed_set.remove(&old);
                self.bump(MLS_FAILED_KEY_PACKAGE_EVICTED);
            }
        }
    }

    // ---- reading the store ---------------------------------------------

    /// The MLS state this node states for `room`: the tree of every Commit it
    /// applied in each group of the room it holds, and every vouch those trees
    /// rest on.
    async fn room_state(&self, rt: &mut Rt, room: &str) -> MlsState {
        let mut state = MlsState::default();
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        let groups: Vec<RoomGroup> = match self.groups.open_existing(&chat).await {
            Ok(Some(g)) => vec![g],
            _ => Vec::new(),
        };
        for g in groups {
            for (row, members) in g.stated_trees().await {
                state.trees.insert(RowId(row), members);
            }
            let (now, seen) = g.presentations().await;
            for p in now {
                let d = sha(p.as_bytes());
                if !rt.vouch_rows.contains_key(&d) {
                    if let Ok(Some((_, row))) = self.store.id_of(p.as_bytes()).await {
                        self.note_vouch_row(rt, p.as_bytes(), row).await;
                    }
                }
            }
            for d in seen {
                if let Some(r) = rt.vouch_rows.get(&d) {
                    state.vouches.insert(*r);
                }
            }
        }
        if let Some(r) = rt.rooms.get(room) {
            if let Some(l) = &r.leaf {
                state.vouches.insert(l.vouch_row);
            }
            state.me = r.seat.as_ref().map(|s| s.signer.pen().iss);
        }
        state
    }

    /// Read the group's Commit rows and hand J8 each that descends from a row
    /// this node holds (an applied Commit or a sibling head), in `prev` order:
    /// J8 applies what extends the head, records a sibling, holds what
    /// extends a sibling. A Commit naming a row this node holds nowhere waits
    /// (counted once); one older than every held row is not this node's to
    /// read (it is behind the retained ledger).
    async fn ingest_commits(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
    ) -> Result<Vec<CommitRow>, MlsWireError> {
        let gref = g.group_ref().clone();
        let slot = g.slot().to_owned();
        let sel = MlsGroupSel::from(gref.persist_selector()?);
        let cursor = rt.seen.get(&slot).and_then(|s| s.cursor.clone());
        let Ok(page) = self
            .store
            .mls_commits_after(gref.room(), sel, cursor.as_ref())
            .await
        else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return Ok(Vec::new());
        };
        // A Commit by another committer that this node applies extends its
        // line ("another committer": the signer string now; the person at
        // the pin).
        let me = seat_iss(rt, gref.room());
        let mut by_another = false;
        let group_id = gref.group_id()?;
        let mut rows: Vec<CommitRow> = page.items;
        rows.sort_by_key(|c| c.row.0);
        rt.seen
            .entry(slot.clone())
            .or_default()
            .forget_unlisted(&rows);
        let mut moved = false;
        let mut fed: HashSet<RowId> = HashSet::new();
        // Rows of the right group whose `prev` is not held: they may extend a
        // checked line, and are recorded only if they do.
        let mut grouped: HashSet<RowId> = HashSet::new();
        loop {
            let applied: HashSet<GRowId> = g.stated_trees().await.into_keys().collect();
            let forks: HashSet<GRowId> = g.fork_heads().await.into_iter().collect();
            let empty = applied.is_empty() && g.head_row().await.is_none() && g.epoch().await == 0;
            let mut progress = false;
            for c in &rows {
                let seen = rt.seen.entry(slot.clone()).or_default();
                if applied.contains(&c.row.0)
                    || forks.contains(&c.row.0)
                    || fed.contains(&c.row)
                    || seen.bad.contains(&c.row)
                {
                    continue;
                }
                if !crate::rooms::mls::rows::commit_group_matches(&c.message, &group_id) {
                    seen.bad.insert(c.row);
                    self.bump(crate::store_port::mls::MLS_COMMIT_GROUP_MISMATCH);
                    continue;
                }
                grouped.insert(c.row);
                let known = match c.prev {
                    Some(p) => applied.contains(&p.0) || forks.contains(&p.0) || fed.contains(&p),
                    None => empty,
                };
                if !known {
                    let behind = c.prev.is_some_and(|p| rows.iter().any(|o| o.row == p));
                    if !behind && seen.waits.insert(c.row) {
                        self.bump(MLS_COMMIT_WAITS_PREV);
                    }
                    continue;
                }
                fed.insert(c.row);
                progress = true;
                match g
                    .apply_remote_commit(&c.message, c.row.0, c.prev.map(|p| p.0))
                    .await
                {
                    Ok(crate::rooms::mls::CommitApplyOutcome::Applied(_)) => {
                        moved = true;
                        by_another |= me.as_deref() != Some(c.committer.as_str());
                    }
                    Ok(_) => {}
                    Err(e) => self.not_applied(rt.seen.entry(slot.clone()).or_default(), c.row, &e),
                }
            }
            if !progress {
                break;
            }
        }
        let applied: HashSet<GRowId> = g.stated_trees().await.into_keys().collect();
        let forks: HashSet<GRowId> = g.fork_heads().await.into_iter().collect();
        read_lines(
            rt.seen.entry(slot.clone()).or_default(),
            &rows,
            &grouped,
            &applied,
            &forks,
        );
        rt.seen.entry(slot.clone()).or_default().committers = rows
            .iter()
            .filter(|c| grouped.contains(&c.row) || applied.contains(&c.row.0))
            .map(|c| c.committer.clone())
            .collect();
        if let Some(next) = page.next {
            rt.seen.entry(slot).or_default().cursor = Some(next);
        }
        if moved {
            rt.events.push(MlsOut::Epoch {
                group: gref,
                epoch: g.epoch().await,
            });
        }
        if by_another && g.release_sends().await? {
            self.bump(MLS_SENDS_RELEASED);
        }
        Ok(rows)
    }

    /// Hold this device's sends on `g` and tell the host once per group and
    /// start (CC v1.0-rc23-pre16 5.1, the narrowed second start).
    async fn starts_forked(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        cause: StartsForkedCause,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let start = self
            .kv
            .get(NS_START, room.as_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
            .unwrap_or_default();
        // One tell per group and start, whichever cause comes first (the
        // second start's other Commit is also off this node's line; the text
        // is silent on telling both, so the reading is: once).
        let key = room.into_bytes();
        let told = self
            .kv
            .get(NS_FORK_TOLD, &key)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        if told.as_deref() == Some(start.as_slice()) {
            return Ok(());
        }
        g.hold_sends(cause.byte()).await?;
        self.kv
            .put(NS_FORK_TOLD, &key, &start)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        self.bump(cause.token());
        rt.events.push(MlsOut::StartsForked {
            group: g.group_ref().clone(),
            cause,
        });
        Ok(())
    }

    /// The foreign-line cause ([`foreign_line`]) over the rows this round
    /// read, for a group this node joined from a Welcome.
    async fn check_foreign_line(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        rows: &[CommitRow],
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(me) = seat_iss(rt, &room) else {
            return Ok(());
        };
        let Some(start) = self
            .kv
            .get(NS_START, room.as_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
            .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        else {
            return Ok(());
        };
        let applied: HashSet<GRowId> = g.stated_trees().await.into_keys().collect();
        if foreign_line(RowId(start), &me, rows, &applied) {
            self.starts_forked(rt, g, StartsForkedCause::ForeignLine)
                .await?;
        }
        Ok(())
    }

    /// A Commit row that did not apply: refused for good or not applied (not
    /// fed again), or fed again on the next read round; counted once either
    /// way. The door counted its own refusal; edge counts what became of the
    /// row.
    fn not_applied(&self, seen: &mut GroupSeen, row: RowId, e: &RoomGroupError) {
        let o = outcome_of(e, false);
        if o.is_final() {
            seen.bad.insert(row);
        } else if !seen.waits.insert(row) {
            return;
        }
        tracing::debug!(token = o.token(), "a Commit row did not apply");
        self.bump(match o {
            Outcome::Refused { again: true, .. } => MLS_COMMIT_WANTS_VOUCH,
            Outcome::Refused { .. } => MLS_COMMIT_APPLY_FAILED,
            Outcome::NotApplied(t) | Outcome::Waits(t) | Outcome::Nothing(t) => t,
        });
    }

    /// Where the group holds sibling heads: state the trees of every line
    /// (its own applied ones and each sibling line's, read from the fork
    /// point), read which line the group's Commit head lies on, and let J8
    /// follow it. A node whose deciding line removes it has left; one whose
    /// line cannot be read while a Commit names its head as the branch decided
    /// against asks to be re-added.
    async fn settle_forks(&self, rt: &mut Rt, g: &RoomGroup) -> Result<(), MlsWireError> {
        let forks = g.fork_heads().await;
        let gref = g.group_ref().clone();
        let slot = g.slot().to_owned();
        if forks.is_empty() && !g.stranded().await {
            rt.seen.entry(slot).or_default().unreadable.clear();
            return Ok(());
        }
        let me = rt
            .rooms
            .get(gref.room())
            .and_then(|r| r.seat.as_ref())
            .map(|s| s.signer.pen().iss);
        let lines = g.sibling_lines().await?;
        rt.seen.entry(slot.clone()).or_default().unreadable =
            lines.unreadable.iter().copied().collect();
        let mut state = self.room_state(rt, gref.room()).await;
        for t in &lines.trees {
            state.trees.insert(RowId(t.row), t.members.clone());
            for p in &t.presentations {
                if let Some(r) = self.vouch_row_of(rt, p).await {
                    state.vouches.insert(r);
                }
            }
        }
        let head = g.head_row().await;
        let prev_of = {
            let seen = rt.seen.entry(slot.clone()).or_default();
            let mut prev_of = seen.prev_of.clone();
            for t in &lines.trees {
                prev_of.insert(t.row, t.prev);
            }
            prev_of
        };
        if !lines.unreadable.is_empty() {
            // A sibling line this node cannot state: its reading lacks that
            // line, so it decides nothing (its own branch would read as the
            // only head). Whether the line moved on without it is read from
            // rows alone ([`Self::tell_moved_on`]).
            return Ok(());
        }
        let mut candidates: Vec<GRowId> = forks.clone();
        if let Some(h) = head {
            candidates.push(h);
        }
        if self
            .standing
            .refresh_decision(
                self.store.as_ref(),
                &gref,
                &candidates,
                &prev_of,
                MlsTrees::Stated(&state),
            )
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return Ok(());
        }
        let before = g.epoch().await;
        match g.resolve_forks().await? {
            ForkOutcome::Stranded => {
                // Removed by the deciding line, or not able to follow it.
                let deciding_tip = lines
                    .trees
                    .iter()
                    .filter(|t| !lines.trees.iter().any(|o| o.prev == Some(t.row)))
                    .find(|t| {
                        self.standing_of(&gref, &line_root(&prev_of, t.row, &forks))
                            == StandingAnswer::Stands
                    });
                let removed = match (deciding_tip, &me) {
                    (Some(t), Some(me)) => !t.members.contains(me),
                    _ => false,
                };
                if removed {
                    if let Some(r) = rt.rooms.get_mut(gref.room()) {
                        r.left = true;
                    }
                    self.bump(MLS_GROUP_LEFT);
                    rt.events.push(MlsOut::Left { group: gref });
                } else {
                    self.tell_stranded(rt, &gref, &slot);
                }
            }
            ForkOutcome::DecidingLineApplied { epoch } if epoch != before => {
                rt.events.push(MlsOut::Epoch { group: gref, epoch });
            }
            _ => {}
        }
        Ok(())
    }

    /// Tell the host, once per deciding row, that the line moved on without
    /// this node ([`moved_on`]) and that this node cannot apply that line
    /// itself ([`cannot_follow`]), read after the fork reading so a line J8
    /// applied is not told. It changes no group state.
    async fn tell_moved_on(&self, rt: &mut Rt, g: &RoomGroup) {
        // A member the deciding line removed has left; it asks for nothing.
        if rt.rooms.get(g.room_id()).is_some_and(|r| r.left) || !g.is_active().await {
            return;
        }
        let applied: HashSet<GRowId> = g.stated_trees().await.into_keys().collect();
        let forks: HashSet<GRowId> = g.fork_heads().await.into_iter().collect();
        let gref = g.group_ref().clone();
        let seen = rt.seen.entry(g.slot().to_owned()).or_default();
        let deciding: Vec<GRowId> = seen
            .moved_on_rows
            .iter()
            .filter(|(r, prev, further)| {
                !seen.moved_on_told.contains(r)
                    && moved_on(*prev, further, &applied)
                    && cannot_follow(*prev, seen, &applied, &forks)
            })
            .map(|(r, _, _)| *r)
            .collect();
        if deciding.is_empty() {
            return;
        }
        seen.moved_on_told.extend(deciding.iter().copied());
        seen.stranded_told = true;
        for _ in &deciding {
            self.bump(MLS_REJOIN_REQUESTED);
            rt.events.push(MlsOut::RejoinRequested {
                group: gref.clone(),
            });
        }
    }

    fn tell_stranded(&self, rt: &mut Rt, gref: &GroupRef, slot: &str) {
        let seen = rt.seen.entry(slot.to_owned()).or_default();
        if !seen.stranded_told {
            seen.stranded_told = true;
            self.bump(MLS_REJOIN_REQUESTED);
            rt.events.push(MlsOut::RejoinRequested {
                group: gref.clone(),
            });
        }
    }

    /// The vouch row a presentation is of (mapped once through the store).
    async fn vouch_row_of(&self, rt: &mut Rt, p: &LeafPresentation) -> Option<RowId> {
        let d = sha(p.as_bytes());
        if let Some(r) = rt.vouch_rows.get(&d) {
            return Some(*r);
        }
        match self.store.id_of(p.as_bytes()).await {
            Ok(Some((_, row))) => {
                self.note_vouch_row(rt, p.as_bytes(), row).await;
                Some(row)
            }
            _ => None,
        }
    }

    /// Open every Welcome for this node's members that is not yet seen, and
    /// join the group it admits to.
    async fn ingest_welcomes(&self, rt: &mut Rt, rooms: &[String], now_world: u64) {
        // The members this node is, with the rooms whose chat group it does
        // not hold yet, or holds and cannot follow: stranded, asked to
        // rejoin, or no longer a member of (removed). A Welcome is what
        // brings those back; a group this node follows reads none.
        let mut by_member: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for room in rooms {
            let chat = GroupRef::Chat { room: room.clone() };
            if let Ok(Some(held)) = self.groups.open_existing(&chat).await {
                if !Self::replaceable(&held).await {
                    continue;
                }
            }
            if let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.as_ref()) {
                by_member
                    .entry(seat.signer.pen().iss)
                    .or_default()
                    .push(room.clone());
            }
        }
        // What this read lists: the in-memory seen set keeps only those (a
        // row read again later is answered by its persisted mark).
        let mut listed: HashSet<RowId> = HashSet::new();
        for (me, rooms) in by_member {
            let Ok(page) = self.store.mls_welcomes_for(&me, None).await else {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                continue;
            };
            listed.extend(page.items.iter().map(|w| w.row));
            let mut fresh = Vec::new();
            for w in page.items {
                if rt.welcomes_seen.contains(&w.row) || w.joiner != me {
                    continue;
                }
                if self.welcome_done(&w.row).await {
                    rt.welcomes_seen.insert(w.row);
                    continue;
                }
                fresh.push(w);
            }
            let mut joined: HashSet<String> = HashSet::new();
            for (w, start_room) in self.window_order(rt, &me, &rooms, fresh).await {
                // A second start in a room this read joined: left an unread
                // row, nothing kept for it (CC pre16 5.1, the window case).
                if let Some(room) = start_room.as_ref().filter(|r| joined.contains(*r)) {
                    self.second_start(rt, room).await;
                    continue;
                }
                match self.open_welcome(rt, &me, &rooms, &w, now_world).await {
                    WelcomeRead::Joined => {
                        rt.welcomes_seen.insert(w.row);
                        joined.extend(start_room);
                    }
                    WelcomeRead::NotApplied => {
                        rt.welcomes_seen.insert(w.row);
                    }
                    WelcomeRead::Refused => {
                        rt.welcomes_seen.insert(w.row);
                        self.bump(MLS_WELCOME_REFUSED);
                    }
                    WelcomeRead::RefusedNow => {
                        if rt.welcomes_refused_now.insert(w.row) {
                            self.bump(MLS_WELCOME_REFUSED);
                        }
                    }
                    WelcomeRead::Unopened => {
                        rt.welcomes_seen.insert(w.row);
                        self.bump(MLS_WELCOME_UNOPENED);
                    }
                    WelcomeRead::Later(Some(t)) => {
                        if rt.welcomes_waiting.insert(w.row, t) != Some(t) {
                            self.bump(t);
                        }
                    }
                    WelcomeRead::Later(None) => {}
                }
            }
        }
        rt.welcomes_seen.retain(|r| listed.contains(r));
        rt.welcomes_refused_now.retain(|r| listed.contains(r));
        rt.welcomes_waiting.retain(|r, _| listed.contains(r));
    }

    /// The window case (CC v1.0-rc23-pre16 5.1, the narrowed second start):
    /// where a read lists two or more new Welcomes, those that give this node
    /// a start are read first, in the ruled order: (a) the one whose cited
    /// Commit's `prev` and `further_prev` rows this node holds, (b) else the
    /// one whose cited Commit a held Commit by another committer names in
    /// `prev`, (c) else the store's order. Each is returned with the room it
    /// starts in (none: it gives no start, or the read was of one Welcome).
    async fn window_order(
        &self,
        rt: &mut Rt,
        me: &str,
        rooms: &[String],
        fresh: Vec<crate::store_port::mls::WelcomeRow>,
    ) -> Vec<(crate::store_port::mls::WelcomeRow, Option<String>)> {
        if fresh.len() < 2 {
            return fresh.into_iter().map(|w| (w, None)).collect();
        }
        let mut keyed = Vec::with_capacity(fresh.len());
        for (i, w) in fresh.into_iter().enumerate() {
            let key = self.start_key(rt, me, rooms, &w).await;
            keyed.push((w, i, key));
        }
        keyed.sort_by_key(|(_, i, k)| match k {
            Some((_, held, named)) => (0u8, !*held, !*named, *i),
            None => (1u8, false, false, *i),
        });
        keyed
            .into_iter()
            .map(|(w, _, k)| (w, k.map(|(room, ..)| room)))
            .collect()
    }

    /// Where the Welcome `w` gives this node a start: its room, whether this
    /// node holds the rows its cited Commit names in `prev`/`further_prev`,
    /// and whether a held Commit by another committer names that Commit in
    /// `prev`.
    async fn start_key(
        &self,
        rt: &mut Rt,
        me: &str,
        rooms: &[String],
        w: &crate::store_port::mls::WelcomeRow,
    ) -> Option<(String, bool, bool)> {
        for room in rooms {
            let gref = GroupRef::Chat { room: room.clone() };
            let gid = gref.group_id().ok()?;
            let seat = rt.rooms.get(room).and_then(|r| r.seat.clone())?;
            if unwrap_welcome(&seat.welcome_secret, &gid, me, &w.commit.0, &w.message).is_err() {
                continue;
            }
            let Cited::Row(_, missing, named) = self.cited_commit(&gref, &w.commit).await else {
                return None;
            };
            let state = self.room_state(rt, room).await;
            let starts = self
                .store
                .mls_welcome_starts(room, MlsGroupSel::Chat, w, MlsTrees::Stated(&state))
                .await;
            return matches!(starts, Ok(MlsRead::Answer(true)))
                .then(|| (room.clone(), missing.is_none(), named));
        }
        None
    }

    /// A second start in `room`, left unread: hold this node's sends on the
    /// group it adopted and tell the host once.
    async fn second_start(&self, rt: &mut Rt, room: &str) {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        let r = match self.groups.open_existing(&chat).await {
            Ok(Some(g)) => {
                self.starts_forked(rt, &g, StartsForkedCause::SecondStart)
                    .await
            }
            Ok(None) => Ok(()),
            Err(e) => Err(e.into()),
        };
        if r.is_err() {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
    }

    /// Whether a held group may give way to a Welcome (CC pre16 5.1, the
    /// replace rule): this node has itself failed to follow it (J8 marked it
    /// stranded) or is no longer a member of it. The Welcome must also give
    /// this node a start ([`Self::open_welcome`] reads that once its checks
    /// pass, before anything held changes). A line that moved on without this
    /// node, or the host event, never weakens a group it follows.
    async fn replaceable(held: &RoomGroup) -> bool {
        held.stranded().await || !held.is_active().await
    }

    /// Make a checked candidate the room's group, where the group held (if
    /// any) may give way ([`Self::replaceable`]); `k`, `flag` and `minted` are
    /// the material it was opened with.
    #[allow(clippy::too_many_arguments)] // one Welcome's facts, read once
    async fn adopt_welcome(
        &self,
        rt: &mut Rt,
        room: &str,
        gref: GroupRef,
        candidate: JoinCandidate,
        k: &[u8],
        (flag, minted): (u8, u64),
        w: &crate::store_port::mls::WelcomeRow,
        now_world: u64,
    ) -> WelcomeRead {
        let Ok(held) = self.groups.open_existing(&gref).await else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        };
        let replace = match &held {
            Some(h) if !Self::replaceable(h).await => {
                // A group this node follows refuses a second Welcome;
                // the Welcome is read again if that changes.
                return WelcomeRead::Later(None);
            }
            Some(_) => true,
            None => false,
        };
        // The join row is owed from the moment the group is adopted: the
        // mark is written first, so a stop in between leaves a mark the next
        // round checks against the group held.
        if self
            .kv
            .put(NS_JOIN_OWED, room.as_bytes(), &w.commit.0)
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        }
        let Ok(g) = self.groups.adopt(candidate, replace).await else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        };
        if replace {
            self.bump(MLS_STRANDED_GROUP_REPLACED);
            // What the replaced group still owed (its Commits, its Welcomes)
            // was that group's: never placed from the new one.
            if let Ok(list) = self.kv.list(NS_INTENT, g.slot().as_bytes()).await {
                for (k, _) in list {
                    let _ = self.kv.delete(NS_INTENT, &k).await;
                    self.bump(MLS_INTENT_DROPPED_REPLACED);
                }
            }
        }
        // A Welcome adopted answers this device's ask in the room.
        let _ = self.kv.delete(NS_ASK, room.as_bytes()).await;
        if let Some(seen) = rt.seen.get_mut(g.slot()) {
            *seen = GroupSeen::default();
        }
        if let Some(r) = rt.rooms.get_mut(room) {
            r.left = false;
        }
        g.set_standing(Arc::clone(&self.standing) as _).await;
        if flag == 0 {
            let _ = self.kv.delete(NS_KP, k).await;
        }
        if self
            .kv
            .put(NS_KP_USED, k, &minted.to_be_bytes())
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
        if self.kv.put(NS_WELCOME_DONE, &w.row.0, b"1").await.is_err() {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
        if self
            .kv
            .put(NS_START, room.as_bytes(), &w.commit.0)
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
        self.bump(MLS_WELCOME_OPENED);
        // In the same round, before anything else in the room.
        self.place_join_row(rt, room, &g, now_world).await;
        rt.events.push(MlsOut::Joined {
            group: gref,
            epoch: g.epoch().await,
        });
        WelcomeRead::Joined
    }

    /// Place the join row this node owes in `room`, if it owes one (CC
    /// v1.0-rc23-pre16 5.1): a fresh KeyPackage naming the Commit the group
    /// `g` was joined from, under `refs.also.cites`. Never an Update Commit.
    /// A mark naming a Commit `g` does not hold is dropped (the adopt it was
    /// written for did not happen); one not placed is kept for next round.
    async fn place_join_row(&self, rt: &mut Rt, room: &str, g: &RoomGroup, now_world: u64) {
        let joined = match self.kv.get(NS_JOIN_OWED, room.as_bytes()).await {
            Ok(Some(v)) => <[u8; 32]>::try_from(v.as_slice()).ok().map(RowId),
            Ok(None) => return,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return;
            }
        };
        let Some(joined) = joined else {
            let _ = self.kv.delete(NS_JOIN_OWED, room.as_bytes()).await;
            self.bump(MLS_JOIN_ROW_MARK_DROPPED);
            return;
        };
        if !g.stated_trees().await.contains_key(&joined.0) {
            let _ = self.kv.delete(NS_JOIN_OWED, room.as_bytes()).await;
            self.bump(MLS_JOIN_ROW_MARK_DROPPED);
            return;
        }
        match self
            .mint_package(rt, room, false, now_world, Some(joined))
            .await
        {
            Ok(_) => {
                if self.kv.delete(NS_JOIN_OWED, room.as_bytes()).await.is_err() {
                    self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                }
                self.bump(MLS_JOIN_ROW_PLACED);
            }
            Err(e) => {
                tracing::debug!(error = %e, "the join row was not placed; kept for next round");
                self.bump(MLS_JOIN_ROW_NOT_PLACED);
            }
        }
    }

    /// What a Welcome came to at the joiner, as [`WelcomeRead`]; a refusal
    /// the door did not count is counted under its own token here.
    fn welcome_outcome(&self, o: Outcome) -> WelcomeRead {
        match o {
            Outcome::Nothing(_) => WelcomeRead::Later(None),
            Outcome::Waits(t) => WelcomeRead::Later(Some(t)),
            Outcome::Refused { again: true, .. } => WelcomeRead::RefusedNow,
            Outcome::Refused { token, .. } => {
                // The door counts its own refusals; these two are the joiner's.
                if matches!(
                    token,
                    MLS_WELCOME_NOT_BY_COMMITTER | MLS_WELCOME_NOT_FOR_PACKAGE
                ) {
                    self.bump(token);
                }
                WelcomeRead::Refused
            }
            Outcome::NotApplied(t) => {
                self.bump(t);
                WelcomeRead::NotApplied
            }
        }
    }

    /// The Commit row `commit` of `gref`'s group, as the store lists it, and
    /// whether the store lists every row it names in `prev`/`further_prev`.
    async fn cited_commit(&self, gref: &GroupRef, commit: &RowId) -> Cited {
        let Ok(sel) = gref.persist_selector() else {
            return Cited::Unavailable;
        };
        let sel = MlsGroupSel::from(sel);
        let mut cursor: Option<MlsCursor> = None;
        let mut listed: HashSet<RowId> = HashSet::new();
        let mut named_by: Vec<String> = Vec::new();
        let mut found = None;
        loop {
            let Ok(page) = self
                .store
                .mls_commits_after(gref.room(), sel, cursor.as_ref())
                .await
            else {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Cited::Unavailable;
            };
            for c in page.items {
                listed.insert(c.row);
                if c.prev == Some(*commit) {
                    named_by.push(c.committer.clone());
                }
                if c.row == *commit {
                    found = Some(c);
                }
            }
            match page.next {
                Some(n) if cursor.as_ref() != Some(&n) => cursor = Some(n),
                _ => break,
            }
        }
        let Some(c) = found else {
            return Cited::NotListed;
        };
        let missing = c
            .prev
            .iter()
            .chain(&c.further_prev)
            .find(|r| !listed.contains(r))
            .copied();
        let named = named_by.iter().any(|by| *by != c.committer);
        Cited::Row(Box::new(c), missing, named)
    }

    /// Whether this node already joined a group from the Welcome `row` (kept
    /// in the sealed store, so a restart does not read it as new).
    async fn welcome_done(&self, row: &RowId) -> bool {
        matches!(self.kv.get(NS_WELCOME_DONE, &row.0).await, Ok(Some(_)))
    }

    /// Open a Welcome and join the group it admits to. The group is opened and
    /// checked as a candidate first; a group this node holds, its sealed state
    /// and its seen-state change only once every check has passed, and then
    /// only where the held group may give way ([`Self::replaceable`]).
    async fn open_welcome(
        &self,
        rt: &mut Rt,
        me: &str,
        rooms: &[String],
        w: &crate::store_port::mls::WelcomeRow,
        now_world: u64,
    ) -> WelcomeRead {
        for room in rooms {
            let gref = GroupRef::Chat { room: room.clone() };
            let Ok(gid) = gref.group_id() else {
                return WelcomeRead::Later(None);
            };
            let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.clone()) else {
                return WelcomeRead::Later(None);
            };
            let Ok(mls) = unwrap_welcome(&seat.welcome_secret, &gid, me, &w.commit.0, &w.message)
            else {
                continue;
            };
            // CC M13: the Welcome follows a Commit this node lists; what the
            // joiner concludes about it is read before any key material is
            // used, and again once the material it opened under is known.
            let (cited, unheld_prev) = match self.cited_commit(&gref, &w.commit).await {
                Cited::Row(c, missing, _) => (c, missing),
                Cited::NotListed => return WelcomeRead::Later(Some(MLS_WELCOME_WAITS_COMMIT)),
                Cited::Unavailable => return WelcomeRead::Later(None),
            };
            if let Err(o) = joiner_concludes(w, &cited, None) {
                return self.welcome_outcome(o);
            }
            let committer = cited.committer.clone();
            let prefix = {
                let mut p = room.as_bytes().to_vec();
                p.push(b'/');
                p
            };
            let Ok(materials) = self.kv.list(NS_KP, &prefix).await else {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return WelcomeRead::Later(None);
            };
            for (k, blob) in materials {
                let Some((flag, minted, rest)) = material_read(&blob) else {
                    continue;
                };
                let Ok(material) = key_material_from_bytes(rest) else {
                    continue;
                };
                let candidate = match self.groups.stage_join(
                    &gref,
                    material,
                    &mls,
                    Some(w.commit.0),
                    Some(&committer),
                ) {
                    Ok(c) => c,
                    Err(e) => match outcome_of(&e, true) {
                        // Not this material's Welcome: try the next.
                        Outcome::Nothing(_) => continue,
                        o => return self.welcome_outcome(o),
                    },
                };
                // A material key that names no row names no package the
                // cited Commit can cite.
                let package =
                    <[u8; 32]>::try_from(&k[room.len() + 1..]).map_or(RowId([0; 32]), RowId);
                if let Err(o) = joiner_concludes(w, &cited, Some(&package)) {
                    return self.welcome_outcome(o);
                }
                // CC pre16 5.1: the Welcome gives this device a start (the one
                // reading, [`StorePort::mls_welcome_starts`]), read once every
                // check has passed and before anything held changes (staging
                // changes nothing). "No start" keeps the row unread and the group
                // untouched; it is read again as rows arrive.
                let state = self.room_state(rt, room).await;
                let sel = gref
                    .persist_selector()
                    .map_or(MlsGroupSel::Chat, MlsGroupSel::from);
                match self
                    .store
                    .mls_welcome_starts(room, sel, w, MlsTrees::Stated(&state))
                    .await
                {
                    Ok(MlsRead::Answer(true)) => {}
                    Ok(MlsRead::Answer(false)) => {
                        return WelcomeRead::Later(Some(MLS_WELCOME_NO_START))
                    }
                    Ok(MlsRead::Waits(_)) => {
                        return WelcomeRead::Later(Some(MLS_WELCOME_WAITS_START))
                    }
                    Err(_) => {
                        self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                        return WelcomeRead::Later(None);
                    }
                }
                // CC pre16 5.1, the device's wait (separate from the start
                // reading): a Welcome's group is applied only once this node
                // holds every row its cited Commit names in `prev` and
                // `further_prev` (a group's first Commit names none). A wait,
                // never a refusal; read again as rows arrive.
                if unheld_prev.is_some() {
                    return WelcomeRead::Later(Some(MLS_WELCOME_WAITS_PREV));
                }
                return self
                    .adopt_welcome(rt, room, gref, candidate, &k, (flag, minted), w, now_world)
                    .await;
            }
            // It opened at the HPKE layer but no material of this room takes
            // it: it was minted for a package this node no longer holds.
            return WelcomeRead::Unopened;
        }
        WelcomeRead::Unopened
    }

    // ---- the owed Commits ------------------------------------------------

    /// The roster head every Commit names, or a wait (counted once per head).
    fn roster_head(&self, rt: &mut Rt, room: &str) -> Option<RowId> {
        let r = rt.rooms.get_mut(room)?;
        if let Some((h, _)) = &r.roster {
            return Some(*h);
        }
        if r.told_waits.insert(MLS_COMMIT_WAITS_ROSTER_HEAD) {
            self.bump(MLS_COMMIT_WAITS_ROSTER_HEAD);
        }
        None
    }

    fn i_proposed(rt: &Rt, room: &str) -> bool {
        rt.rooms
            .get(room)
            .is_some_and(|r| match (&r.roster, &r.seat) {
                (Some((_, p)), Some(s)) => *p == s.signer.pen().iss,
                _ => false,
            })
    }

    async fn removals_if_due(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now: u64,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(r) = rt.rooms.get(&room) else {
            return Ok(());
        };
        let Some(Window { due, deferred }) = r.removal else {
            return Ok(());
        };
        if now < due {
            return Ok(());
        }
        let leaves: HashSet<String> = g.member_key_ids().await.into_iter().collect();
        let still: Vec<String> = r
            .removals
            .iter()
            .filter(|m| leaves.contains(*m))
            .cloned()
            .collect();
        if still.is_empty() {
            // Realised by another member's Commit.
            let r = rt.rooms.get_mut(&room).expect("present");
            r.removals.clear();
            r.removal = None;
            return Ok(());
        }
        if !Self::i_proposed(rt, &room) && !deferred {
            let coalesce = self.cfg.coalesce_ms;
            let r = rt.rooms.get_mut(&room).expect("present");
            r.removal = Some(Window {
                due: now.saturating_add(coalesce),
                deferred: true,
            });
            self.bump(MLS_COMMIT_DEFERRED_TO_PROPOSER);
            return Ok(());
        }
        let Some(head) = self.roster_head(rt, &room) else {
            return Ok(());
        };
        let intent = Intent {
            room: room.clone(),
            epoch: g.epoch().await.saturating_add(1),
            head: row_hex(&head),
            ..Intent::default()
        };
        self.write_intent(g.slot(), &intent).await?;
        let rc = match g.remove_members(&still).await {
            Ok(rc) => rc,
            Err(e) => {
                self.drop_intent(g.slot(), intent.epoch).await;
                return Err(e.into());
            }
        };
        for _ in &still {
            self.bump(MLS_REMOVAL_COALESCED);
        }
        {
            let r = rt.rooms.get_mut(&room).expect("present");
            r.removals.clear();
            r.removal = None;
        }
        self.place(rt, g, intent, Some(&rc), now_world).await;
        Ok(())
    }

    async fn joins_if_due(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now: u64,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let leaves: HashSet<String> = g.member_key_ids().await.into_iter().collect();
        let due: Vec<String> = match rt.rooms.get_mut(&room) {
            Some(r) => {
                r.joins.retain(|m, _| !leaves.contains(m));
                r.joins
                    .iter()
                    .filter(|(_, j)| j.due <= now)
                    .map(|(m, _)| m.clone())
                    .collect()
            }
            None => return Ok(()),
        };
        let proposer = Self::i_proposed(rt, &room);
        for member in due {
            if !proposer {
                let coalesce = self.cfg.coalesce_ms;
                let j = rt
                    .rooms
                    .get_mut(&room)
                    .and_then(|r| r.joins.get_mut(&member))
                    .expect("due join");
                if !j.deferred {
                    j.deferred = true;
                    j.due = now.saturating_add(coalesce);
                    self.bump(MLS_COMMIT_DEFERRED_TO_PROPOSER);
                    continue;
                }
            }
            // A device that has signed a Commit of the group was in it: it is
            // added back only on its own ask, which the re-add answers
            // ([`Self::rejoins_now`]), never by a plain Add. So is a device
            // whose ask is open.
            if rt
                .seen
                .get(g.slot())
                .is_some_and(|s| s.committers.contains(&member) || s.asking.contains(&member))
            {
                let j = rt
                    .rooms
                    .get_mut(&room)
                    .and_then(|r| r.joins.get_mut(&member))
                    .expect("due join");
                j.waited = true;
                if !std::mem::replace(&mut j.told_waits_withdrawal, true) {
                    self.bump(MLS_ADD_WAITS_WITHDRAWAL);
                }
                continue;
            }
            let Some(head) = self.roster_head(rt, &room) else {
                return Ok(());
            };
            let wk = rt
                .rooms
                .get(&room)
                .and_then(|r| r.joins.get(&member))
                .and_then(|j| j.welcome_key.clone());
            match self.pick_package(rt, g, &member, wk.as_deref()).await {
                Pick::Wait => {
                    if let Some(j) = rt
                        .rooms
                        .get_mut(&room)
                        .and_then(|r| r.joins.get_mut(&member))
                    {
                        j.waited = true;
                    }
                }
                Pick::NoneUsable => {
                    let j = rt
                        .rooms
                        .get_mut(&room)
                        .and_then(|r| r.joins.get_mut(&member))
                        .expect("due join");
                    if !j.told_no_package {
                        j.told_no_package = true;
                        self.bump(MLS_ADD_NO_USABLE_KEY_PACKAGE);
                        rt.events.push(MlsOut::KeyPackagesWanted {
                            room: room.clone(),
                            member: member.clone(),
                        });
                    }
                }
                Pick::Use(used) => {
                    let (k, kp, key) = *used;
                    let intent = Intent {
                        room: room.clone(),
                        epoch: g.epoch().await.saturating_add(1),
                        head: row_hex(&head),
                        spends: vec![row_hex(&k.row)],
                        welcomes: vec![IntentWelcome {
                            joiner: member.clone(),
                            key: b64(key.as_bytes()),
                            sent: false,
                        }],
                        ..Intent::default()
                    };
                    self.write_intent(g.slot(), &intent).await?;
                    let rc = match g.add_member(&member, kp).await {
                        Ok(rc) => rc,
                        Err(e) => {
                            self.drop_intent(g.slot(), intent.epoch).await;
                            return Err(e.into());
                        }
                    };
                    if let Some(r) = rt.rooms.get_mut(&room) {
                        r.joins.remove(&member);
                    }
                    self.place(rt, g, intent, Some(&rc), now_world).await;
                }
            }
        }
        Ok(())
    }

    /// Answer the asks held (CC v1.0-rc23-pre16 5.1, arm "Asked"): for each
    /// open withdrawal, oldest first and at most [`MLS_COMMIT_CITES_MAX`] in one
    /// Commit ([`rejoin_plan`]), remove the device's withdrawn leaf and add its
    /// fresh one from a KeyPackage that passes both checks at use (its old
    /// leaf's packages fail the door: their vouch is withdrawn). With no fresh
    /// package the leaf is removed only, and its add follows when one is held
    /// ([`NS_READD_OWED`]). A device out of the tree is added back only where
    /// this member removed it so, or the roster asks for its join. The Commit
    /// names every withdrawal it answers under `refs.also.cites`.
    async fn rejoins_now(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(me) = seat_iss(rt, &room) else {
            return Ok(());
        };
        let sel = MlsGroupSel::from(g.group_ref().persist_selector()?);
        let state = self.room_state(rt, &room).await;
        let open = match self
            .store
            .mls_open_withdrawals(&room, sel, MlsTrees::Stated(&state))
            .await
        {
            Ok(MlsRead::Answer(v)) => v,
            Ok(MlsRead::Waits(_)) => return Ok(()),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Ok(());
            }
        };
        let leaves: HashSet<String> = g.member_key_ids().await.into_iter().collect();
        self.tell_wishes(rt, &room, &leaves, &open);
        rt.seen.entry(g.slot().to_owned()).or_default().asking =
            open.iter().map(|w| w.member.clone()).collect();
        let owed = self.readds_owed(&room).await;
        let wanted: HashSet<String> = rt
            .rooms
            .get(&room)
            .map(|r| r.joins.keys().cloned().collect::<HashSet<_>>())
            .unwrap_or_default()
            .union(&owed)
            .cloned()
            .collect();
        let plan = rejoin_plan(&open, &me, &leaves, &wanted);
        if plan.is_empty() {
            return Ok(());
        }
        let Some(head) = self.roster_head(rt, &room) else {
            return Ok(());
        };
        let mut removes = Vec::new();
        let mut removed_only = Vec::new();
        let mut adds = Vec::new();
        let mut cites = Vec::new();
        let mut spends = Vec::new();
        let mut welcomes = Vec::new();
        for (member, rows) in plan {
            let in_tree = leaves.contains(&member);
            let wk = rt
                .rooms
                .get(&room)
                .and_then(|r| r.joins.get(&member))
                .and_then(|j| j.welcome_key.clone());
            match self.pick_package(rt, g, &member, wk.as_deref()).await {
                // A wait ends with a store change: asked again next read.
                Pick::Wait => continue,
                Pick::NoneUsable if in_tree => {
                    removes.push(member.clone());
                    removed_only.push(member.clone());
                }
                Pick::NoneUsable => continue,
                Pick::Use(used) => {
                    let (k, kp, key) = *used;
                    if in_tree {
                        removes.push(member.clone());
                    }
                    spends.push(row_hex(&k.row));
                    welcomes.push(IntentWelcome {
                        joiner: member.clone(),
                        key: b64(key.as_bytes()),
                        sent: false,
                    });
                    adds.push((member.clone(), kp));
                }
            }
            cites.extend(rows.iter().map(|w| row_hex(&w.row)));
        }
        if removes.is_empty() && adds.is_empty() {
            return Ok(());
        }
        let added: Vec<String> = adds.iter().map(|(m, _)| m.clone()).collect();
        let intent = Intent {
            room: room.clone(),
            epoch: g.epoch().await.saturating_add(1),
            head: row_hex(&head),
            spends,
            cites,
            welcomes,
            ..Intent::default()
        };
        self.write_intent(g.slot(), &intent).await?;
        let rc = match g.rejoin_members(&removes, adds).await {
            Ok(rc) => rc,
            Err(e) => {
                self.drop_intent(g.slot(), intent.epoch).await;
                return Err(e.into());
            }
        };
        for m in &removed_only {
            self.bump(MLS_REJOIN_REMOVED_ONLY);
            if self
                .kv
                .put(NS_READD_OWED, &owed_key(&room, m), b"1")
                .await
                .is_err()
            {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            }
        }
        for m in &added {
            self.bump(MLS_REJOIN_READDED);
            let _ = self.kv.delete(NS_READD_OWED, &owed_key(&room, m)).await;
            if let Some(r) = rt.rooms.get_mut(&room) {
                r.joins.remove(m);
                r.readds.remove(m);
            }
        }
        self.place(rt, g, intent, Some(&rc), now_world).await;
        Ok(())
    }

    /// The host's re-add wishes: dropped for a member with no leaf here, told
    /// once as waiting where no withdrawal of the member is open.
    fn tell_wishes(
        &self,
        rt: &mut Rt,
        room: &str,
        leaves: &HashSet<String>,
        open: &[WithdrawalRow],
    ) {
        let Some(r) = rt.rooms.get_mut(room) else {
            return;
        };
        r.readds.retain(|m, _| leaves.contains(m));
        for (m, w) in &mut r.readds {
            if !open.iter().any(|o| o.member == *m)
                && !std::mem::replace(&mut w.told_waits_ask, true)
            {
                self.bump(MLS_READD_WAITS_ASK);
            }
        }
    }

    /// The members this node removed for an ask with no fresh package to add.
    async fn readds_owed(&self, room: &str) -> HashSet<String> {
        let prefix = owed_key(room, "");
        match self.kv.list(NS_READD_OWED, &prefix).await {
            Ok(l) => l
                .into_iter()
                .filter_map(|(k, _)| String::from_utf8(k.get(prefix.len()..)?.to_vec()).ok())
                .collect(),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                HashSet::new()
            }
        }
    }

    // ---- this device's ask ------------------------------------------------

    /// T1: this device applied a Commit that removed its leaf while it holds
    /// its seat. The one place the automatic ask is made (and where the host
    /// would be told of it, were it told).
    async fn ask_when_removed(&self, rt: &mut Rt, room: &str, now_world: u64) {
        if let Err(e) = self.ask_rejoin(rt, room, now_world).await {
            self.bump(MLS_REJOIN_ASK_NOT_PLACED);
            tracing::debug!(
                token = MLS_REJOIN_ASK_NOT_PLACED,
                error = %e,
                "the ask to be re-added was not placed; carried on next round"
            );
        }
    }

    /// Ask to be re-added in `room` (CC v1.0-rc23-pre16 5.1, arm "Asked"), at
    /// most once while unanswered: (1) mint a fresh leaf key and vouch (never
    /// the old leaf again: its vouch is withdrawn below, and a package of it
    /// fails at use), (2) place the vouch, (3) a fresh KeyPackage, (4) a
    /// `withdraws` row of the old vouch at the room's scope. Each step is
    /// recorded in [`NS_ASK`] before the next, so a stop is carried on from
    /// where it stopped. `true` when the withdrawal was placed now.
    async fn ask_rejoin(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<bool, MlsWireError> {
        let seat = rt
            .rooms
            .get(room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        let mut rec = match self.load_ask(room).await? {
            Some(rec) => rec,
            None => {
                let old = match rt.rooms.get(room).and_then(|r| r.leaf.clone()) {
                    Some(l) => l,
                    None => self
                        .load_leaf(room)
                        .await?
                        .ok_or_else(|| MlsWireError::State("no own leaf to withdraw".into()))?,
                };
                let rec = AskRec {
                    old_vouch: row_hex(&old.vouch_row),
                    old_key: b64(&old.signer.to_public_vec()),
                    fresh: false,
                    package: false,
                    withdrawal: None,
                };
                self.save_ask(room, &rec).await?;
                rec
            }
        };
        if rec.withdrawal.is_some() {
            return Ok(false);
        }
        if !rec.fresh {
            let fresh = self.mint_leaf(rt, room, &seat, now_world).await?;
            self.save_leaf(room, &fresh).await?;
            if let Some(r) = rt.rooms.get_mut(room) {
                r.leaf = Some(fresh);
                r.fresh_leaf = None;
            }
            rec.fresh = true;
            self.save_ask(room, &rec).await?;
        }
        if !rec.package {
            self.mint_package(rt, room, false, now_world, None).await?;
            rec.package = true;
            self.save_ask(room, &rec).await?;
        }
        let req = WithdrawDraft {
            room: MlsRoomRef {
                kind: seat.kind,
                group: room.to_owned(),
            },
            target: row_of_hex(&rec.old_vouch)?,
            voice: seat.voice,
            asserted_at_ms: now_world,
        };
        let put = self.rows.put_withdraw(seat.signer.as_ref(), &req).await?;
        self.kept(&put.outcome, MLS_REJOIN_ASK_NOT_PLACED)?;
        let (_, row) = self
            .store
            .id_of(&put.statement)
            .await?
            .ok_or_else(|| MlsWireError::State("the withdrawal has no row id".into()))?;
        rec.withdrawal = Some(row_hex(&row));
        self.save_ask(room, &rec).await?;
        self.bump(MLS_REJOIN_ASKED);
        Ok(true)
    }

    async fn load_ask(&self, room: &str) -> Result<Option<AskRec>, MlsWireError> {
        match self.kv.get(NS_ASK, room.as_bytes()).await {
            Ok(Some(v)) => serde_json::from_slice(&v)
                .map(Some)
                .map_err(|e| MlsWireError::State(e.to_string())),
            Ok(None) => Ok(None),
            Err(e) => Err(MlsWireError::State(e.to_string())),
        }
    }

    async fn save_ask(&self, room: &str, rec: &AskRec) -> Result<(), MlsWireError> {
        let v = serde_json::to_vec(rec).map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_ASK, room.as_bytes(), &v)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))
    }

    /// The leaf key of this device's withdrawn leaf in `room`, while an ask is
    /// recorded: its packages are not counted in the pool.
    async fn withdrawn_key(&self, room: &str) -> Option<Vec<u8>> {
        let rec = self.load_ask(room).await.ok().flatten()?;
        unb64(&rec.old_key).ok()
    }

    async fn renew_if_due(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(leaf) = rt.rooms.get(&room).and_then(|r| r.leaf.clone()) else {
            return Ok(());
        };
        let half = leaf.valid_from + (leaf.valid_until.saturating_sub(leaf.valid_from)) / 2;
        if now_world < half {
            return Ok(());
        }
        if rt
            .rooms
            .get(&room)
            .and_then(|r| r.renew_retry)
            .is_some_and(|(at, _)| now_world < at)
        {
            return Ok(());
        }
        let Some(head) = self.roster_head(rt, &room) else {
            return Ok(());
        };
        // No vouch row is placed until the Update can be made: the head
        // Commit must be placed for the Update to name its `prev`.
        if !g.head_placed().await {
            if let Some(r) = rt.rooms.get_mut(&room) {
                if r.told_waits.insert(MLS_VOUCH_RENEWAL_WAITS_HEAD) {
                    self.bump(MLS_VOUCH_RENEWAL_WAITS_HEAD);
                }
            }
            return Ok(());
        }
        let seat = rt
            .rooms
            .get(&room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        let fresh = match rt.rooms.get_mut(&room).and_then(|r| r.fresh_leaf.take()) {
            Some(f) => f,
            None => self.mint_leaf(rt, &room, &seat, now_world).await?,
        };
        let intent = Intent {
            room: room.clone(),
            epoch: g.epoch().await.saturating_add(1),
            head: row_hex(&head),
            ..Intent::default()
        };
        let made = match self.write_intent(g.slot(), &intent).await {
            Ok(()) => g
                .renew_leaf(fresh.signer.clone(), &fresh.presentation)
                .await
                .map_err(MlsWireError::from),
            Err(e) => Err(e),
        };
        let rc = match made {
            Ok(rc) => rc,
            Err(e) => {
                self.drop_intent(g.slot(), intent.epoch).await;
                self.bump(MLS_VOUCH_RENEWAL_FAILED);
                if let Some(r) = rt.rooms.get_mut(&room) {
                    let step = r.renew_retry.map_or(RENEW_RETRY_MIN_MS, |(_, s)| {
                        s.saturating_mul(2).min(RENEW_RETRY_MAX_MS)
                    });
                    r.renew_retry = Some((now_world.saturating_add(step), step));
                    r.fresh_leaf = Some(fresh);
                }
                return Err(e);
            }
        };
        self.save_leaf(&room, &fresh).await?;
        if let Some(r) = rt.rooms.get_mut(&room) {
            r.leaf = Some(fresh);
            r.renew_retry = None;
            r.told_waits.remove(MLS_VOUCH_RENEWAL_WAITS_HEAD);
        }
        self.bump(MLS_VOUCH_RENEWED);
        self.place(rt, g, intent, Some(&rc), now_world).await;
        Ok(())
    }

    // ---- placing a Commit ------------------------------------------------

    async fn write_intent(&self, slot: &str, i: &Intent) -> Result<(), MlsWireError> {
        let v = serde_json::to_vec(i).map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_INTENT, &intent_key(slot, i.epoch), &v)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))
    }

    async fn drop_intent(&self, slot: &str, epoch: u64) {
        if let Err(e) = self.kv.delete(NS_INTENT, &intent_key(slot, epoch)).await {
            tracing::debug!(error = %e, "an intent was not deleted; a replay drops it");
        }
    }

    /// Place every Commit and Welcome the group still owes (after a restart, or
    /// a put that waited).
    async fn replay(&self, rt: &mut Rt, g: &RoomGroup, now_world: u64) {
        let Ok(list) = self.kv.list(NS_INTENT, g.slot().as_bytes()).await else {
            return;
        };
        for (k, v) in list {
            let Ok(intent) = serde_json::from_slice::<Intent>(&v) else {
                continue;
            };
            let owed = g
                .unplaced_commits()
                .await
                .into_iter()
                .find(|c| c.epoch() == intent.epoch);
            if intent.refused {
                // Kept while its Commit is the group's to place, so it is not
                // offered again; dropped once the group holds no such Commit.
                if owed.is_none() {
                    let _ = self.kv.delete(NS_INTENT, &k).await;
                }
                continue;
            }
            if owed.is_none() && intent.commit_row.is_none() {
                // Never made: a crash between this record and the group's
                // Commit. (A placed Commit has its row in the record first:
                // `place_inner` writes `commit_row` before `mark_placed`.)
                let _ = self.kv.delete(NS_INTENT, &k).await;
                continue;
            }
            self.bump(MLS_OUTBOX_REPLAYED);
            self.place(rt, g, intent, owed.as_ref(), now_world).await;
        }
    }

    /// Put the Commit row (keeping its signed statement first), mark it placed,
    /// then put each Welcome, keeping the intent current at each step.
    async fn place(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        mut intent: Intent,
        rc: Option<&RoomCommit>,
        now_world: u64,
    ) {
        if let Err(e) = self.place_inner(rt, g, &mut intent, rc, now_world).await {
            tracing::debug!(error = %e, "an owed Commit was not placed; replayed next tick");
            let _ = self.write_intent(g.slot(), &intent).await;
        }
    }

    async fn place_inner(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        intent: &mut Intent,
        rc: Option<&RoomCommit>,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = intent.room.clone();
        let seat = rt
            .rooms
            .get(&room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        let gref = g.group_ref().clone();
        if intent.welcome_mls.is_none() {
            if let Some(w) = rc.and_then(RoomCommit::welcome) {
                intent.welcome_mls = Some(b64(w));
                self.write_intent(g.slot(), intent).await?;
            }
        }
        if intent.commit_row.is_none() {
            let rc = rc.ok_or_else(|| MlsWireError::State("an owed Commit is gone".into()))?;
            self.place_commit(rt, g, intent, rc, &seat, now_world)
                .await?;
        }
        let commit_row = row_of_hex(intent.commit_row.as_deref().unwrap_or_default())?;
        if let Some(rc) = rc {
            // The row is recorded but the group still owes the Commit: the
            // mark did not finish (a crash, or a sealed-store write that
            // failed after the record). Finish it before anything else.
            if matches!(
                g.mark_placed(rc, commit_row.0).await?,
                crate::rooms::mls::MarkPlaced::Removed
            ) {
                // The host hears of an epoch only once its Commit is placed.
                rt.events.push(MlsOut::Epoch {
                    group: g.group_ref().clone(),
                    epoch: rc.epoch(),
                });
            }
        }
        let gid = gref.group_id()?;
        for i in 0..intent.welcomes.len() {
            if intent.welcomes[i].sent {
                continue;
            }
            let mls = unb64(
                intent
                    .welcome_mls
                    .as_deref()
                    .ok_or_else(|| MlsWireError::State("an Add with no Welcome".into()))?,
            )?;
            let key = XWingPublicKey::from_bytes(&unb64(&intent.welcomes[i].key)?)
                .map_err(|e| MlsWireError::State(format!("welcome key: {e}")))?;
            let joiner = intent.welcomes[i].joiner.clone();
            let message = wrap_welcome(&key, &gid, &joiner, &commit_row.0, &mls)
                .map_err(|e| MlsWireError::State(e.token().to_owned()))?;
            let put = self
                .rows
                .put_welcome(
                    seat.signer.as_ref(),
                    &WelcomeDraft {
                        joiner,
                        message,
                        commit: commit_row,
                        asserted_at_ms: now_world,
                    },
                )
                .await?;
            self.kept(&put.outcome, MLS_WELCOME_PUT_NOT_KEPT)?;
            self.bump(MLS_WELCOME_SENT);
            intent.welcomes[i].sent = true;
            self.write_intent(g.slot(), intent).await?;
        }
        self.drop_intent(g.slot(), intent.epoch).await;
        Ok(())
    }

    /// Sign the Commit row once (the statement is kept in the intent before the
    /// store sees it, so a replay offers the very same bytes), put it, and
    /// mark the group's Commit placed at its row.
    async fn place_commit(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        intent: &mut Intent,
        rc: &RoomCommit,
        seat: &MlsSeat,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let gref = g.group_ref().clone();
        let statement: Arc<[u8]> = if let Some(s) = &intent.statement {
            Arc::from(unb64(s)?)
        } else {
            let req = CommitDraft {
                room: MlsRoomRef {
                    kind: seat.kind,
                    group: intent.room.clone(),
                },
                message: rc.commit().to_vec(),
                head: row_of_hex(&intent.head)?,
                prev: rc.prev().map(RowId),
                further_prev: rc.further_prev().iter().copied().map(RowId).collect(),
                spends: intent
                    .spends
                    .iter()
                    .map(|s| row_of_hex(s))
                    .collect::<Result<_, _>>()?,
                cites: intent
                    .cites
                    .iter()
                    .map(|s| row_of_hex(s))
                    .collect::<Result<_, _>>()?,
                group: gref.group_id()?,
                asserted_at_ms: now_world,
            };
            let st = self.rows.sign_commit(seat.signer.as_ref(), &req).await?;
            intent.statement = Some(b64(&st));
            self.write_intent(g.slot(), intent).await?;
            st
        };
        let put = self
            .rows
            .put_signed(Arc::clone(&statement), Vec::new())
            .await?;
        match &put.outcome {
            PutOutcome::Refused { name, retryable } => {
                self.bump(MLS_COMMIT_PUT_REFUSED);
                if !retryable {
                    intent.refused = true;
                    self.write_intent(g.slot(), intent).await?;
                }
                rt.events.push(MlsOut::CommitRefused {
                    group: gref,
                    name: name.to_string(),
                });
                return Err(MlsWireError::Refused(name.to_string()));
            }
            PutOutcome::Waiting { .. } => {
                self.bump(MLS_COMMIT_PUT_WAITS);
                return Err(MlsWireError::Refused("the store waits".into()));
            }
            _ => {}
        }
        let (_, row) = self
            .store
            .id_of(&statement)
            .await?
            .ok_or_else(|| MlsWireError::State("the Commit statement has no row id".into()))?;
        intent.commit_row = Some(row_hex(&row));
        self.write_intent(g.slot(), intent).await?;
        Ok(())
    }

    /// A put the store did not keep (refused, or waiting) is an error, counted
    /// under `token` with the store's name logged; kept (admitted, held,
    /// already held) is not.
    fn kept(&self, o: &PutOutcome, token: &'static str) -> Result<(), MlsWireError> {
        let name = match o {
            PutOutcome::Refused { name, .. } => name.to_string(),
            PutOutcome::Waiting { .. } => "the store waits".to_owned(),
            _ => return Ok(()),
        };
        self.bump(token);
        tracing::debug!(token, refusal = %name, "an MLS row put was not kept");
        Err(MlsWireError::Refused(name))
    }

    /// The standing of `commit` in `gref` as last read (tests and the call keys).
    #[must_use]
    pub fn standing_of(&self, gref: &GroupRef, commit: &GRowId) -> StandingAnswer {
        use crate::rooms::mls::Standing as _;
        self.standing.branch(gref, commit)
    }
}

/// A KeyPackage's private material as kept: whether it is the last-resort
/// one, when it was minted (world clock), and the material.
fn material_blob(last_resort: bool, minted_at: u64, material: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(9 + material.len());
    b.push(u8::from(last_resort));
    b.extend_from_slice(&minted_at.to_be_bytes());
    b.extend_from_slice(material);
    b
}

/// [`material_blob`] read back: the last-resort flag, the mint instant and
/// the material.
fn material_read(blob: &[u8]) -> Option<(u8, u64, &[u8])> {
    let (&flag, rest) = blob.split_first()?;
    let (at, material) = rest.split_at_checked(8)?;
    Some((flag, u64::from_be_bytes(at.try_into().ok()?), material))
}

/// CC 5.1: "A member of the branch it does not extend rejoins in one of two
/// ways. Where it holds the fork point's state and its leaf is in the deciding
/// line's tree, it applies that line. Otherwise another member re-adds it."
///
/// The reading that this node is on a branch the line has left (CC's answer,
/// a reading of rows held): an admitted Commit row of the same group (`gen`
/// and `call`; edge reads it by the group id the row's message carries)
/// names in `refs.further_prev` a Commit this node applied, and in
/// `refs.prev` one it did not. It changes no group state: its one effect is
/// the host event, told once per such row.
/// The member this node is in `room` (its seat's signer), where it is seated.
fn seat_iss(rt: &Rt, room: &str) -> Option<String> {
    rt.rooms
        .get(room)
        .and_then(|r| r.seat.as_ref())
        .map(|s| s.signer.pen().iss)
}

/// CC v1.0-rc23-pre16 5.1, the narrowed second start's foreign-line cause:
/// whether `rows` hold a Commit by a committer other than `me` that this node
/// has not applied, that does not descend from its start `start`, and that is
/// not in the past of its start or of any Commit it applied (a branch its
/// own line decided against). Its own walk of `prev` and `further_prev`.
fn foreign_line(start: RowId, me: &str, rows: &[CommitRow], applied: &HashSet<GRowId>) -> bool {
    let refs: HashMap<RowId, Vec<RowId>> = rows
        .iter()
        .map(|c| {
            (
                c.row,
                c.prev.iter().chain(&c.further_prev).copied().collect(),
            )
        })
        .collect();
    let past_of = |from: &mut Vec<RowId>| {
        let mut seen: HashSet<RowId> = HashSet::new();
        while let Some(r) = from.pop() {
            if seen.insert(r) {
                from.extend(refs.get(&r).into_iter().flatten().copied());
            }
        }
        seen
    };
    // The line's past: the start and every applied Commit, and all they name.
    let mut line: Vec<RowId> = applied.iter().map(|r| RowId(*r)).collect();
    line.push(start);
    let line_past = past_of(&mut line);
    rows.iter().any(|c| {
        c.committer != me
            && !applied.contains(&c.row.0)
            && !line_past.contains(&c.row)
            && !past_of(&mut vec![c.row]).contains(&start)
    })
}

fn moved_on(prev: Option<GRowId>, further_prev: &[RowId], applied: &HashSet<GRowId>) -> bool {
    prev.is_some_and(|p| !applied.contains(&p))
        && further_prev.iter().any(|f| applied.contains(&f.0))
}

/// What the fork reading and the moved-on reading may use, rebuilt from the
/// rows listed for the group: the rows it applied or recorded and those of the
/// group that extend one of them (`prev_of`, `further_of`), the rows that read
/// as "the line moved on without me" and their lines, and every listed row's
/// `prev`.
fn read_lines(
    seen: &mut GroupSeen,
    rows: &[CommitRow],
    grouped: &HashSet<RowId>,
    applied: &HashSet<GRowId>,
    forks: &HashSet<GRowId>,
) {
    let mut checked: HashSet<GRowId> = applied.union(forks).copied().collect();
    loop {
        let before = checked.len();
        for c in rows {
            if grouped.contains(&c.row) && c.prev.is_some_and(|p| checked.contains(&p.0)) {
                checked.insert(c.row.0);
            }
        }
        if checked.len() == before {
            break;
        }
    }
    // CC 5.1's reading of rows held: a listed row of the group that
    // names a Commit this node applied in `further_prev` and one it did
    // not in `prev` (admission and the two members only).
    let deciding: Vec<(GRowId, Option<GRowId>, Vec<RowId>)> = rows
        .iter()
        .filter(|c| grouped.contains(&c.row) || applied.contains(&c.row.0))
        .filter(|c| moved_on(c.prev.map(|p| p.0), &c.further_prev, applied))
        .map(|c| (c.row.0, c.prev.map(|p| p.0), c.further_prev.clone()))
        .collect();
    let mut line: HashSet<GRowId> = deciding.iter().map(|(r, _, _)| *r).collect();
    loop {
        let before = line.len();
        for c in rows {
            if grouped.contains(&c.row) && c.prev.is_some_and(|p| line.contains(&p.0)) {
                line.insert(c.row.0);
            }
        }
        if line.len() == before {
            break;
        }
    }
    let listed: HashSet<GRowId> = rows.iter().map(|c| c.row.0).collect();
    seen.moved_on_told.retain(|r| listed.contains(r));
    seen.moved_on_line = line;
    seen.moved_on_rows = deciding;
    seen.listed_prev = rows
        .iter()
        .filter(|c| grouped.contains(&c.row) || applied.contains(&c.row.0))
        .map(|c| (c.row.0, c.prev.map(|p| p.0)))
        .collect();
    seen.prev_of.clear();
    seen.further_of.clear();
    for c in rows.iter().filter(|c| checked.contains(&c.row.0)) {
        seen.prev_of.insert(c.row.0, c.prev.map(|p| p.0));
        seen.further_of
            .insert(c.row.0, c.further_prev.iter().map(|r| r.0).collect());
    }
}

/// What a joiner concludes about the Commit its Welcome cites (CC M13), read
/// against the one tree the Welcome gives it and the rows it holds. It joins
/// only where every item holds; it does not conclude that the Commits before
/// the cited one stood. `package` is the joiner's KeyPackage row the Welcome
/// opened under: `None` before any material is tried (the items that need it
/// are read on the second call).
///
/// Each item is one arm, so none is forgotten. Items (2), (5) and (6) wait on
/// the pins and conclude nothing yet; (4) and (7) are the leaf door's, run on
/// the candidate in [`JoinCandidate::stage`](crate::rooms::mls::JoinCandidate).
#[allow(clippy::match_same_arms)] // one arm per CC M13 item, so none is forgotten
fn joiner_concludes(
    w: &crate::store_port::mls::WelcomeRow,
    cited: &CommitRow,
    package: Option<&RowId>,
) -> Result<(), Outcome> {
    for item in JoinerItem::ALL {
        match item {
            // (1) One cited Commit, held and admitted (the store lists it),
            // whose committer signed the Welcome.
            JoinerItem::CitedBySigner => {
                if cited.committer != w.committer {
                    return Err(Outcome::Refused {
                        token: MLS_WELCOME_NOT_BY_COMMITTER,
                        again: false,
                    });
                }
            }
            // (2) Its `mls` equals the roster head's, and the joiner is seated
            // at that head. Waits on the pin: the Kernel's `welcome_counts`
            // (persist on Kernel 0.6.21, with the `mls` row member).
            JoinerItem::SeatedAtHead => {}
            // (3) It cites the joiner's KeyPackage. Edge's reading until the
            // pin, where `welcome_counts` reads it: DELETE THIS ARM AT THE PIN
            // so there is one reading.
            JoinerItem::CitesPackage => {
                if let Some(package) = package {
                    if !cited.spends.contains(package) {
                        return Err(Outcome::Refused {
                            token: MLS_WELCOME_NOT_FOR_PACKAGE,
                            again: false,
                        });
                    }
                }
            }
            // (4) The GroupInfo's signer leaf is that committer's vouched leaf:
            // the leaf door on the candidate, member = the committer.
            // (7) Every leaf of the joined tree has a vouch in force for the
            // room: the leaf door on every leaf of the candidate.
            JoinerItem::SignerLeafVouched | JoinerItem::EveryLeafVouched => {}
            // (5) The group id and suite are the ones the Commit's `mls`
            // derives. The candidate's group id is checked against the room's
            // today; the `mls` derivation waits on the `mls` row member
            // (persist on Kernel 0.6.21).
            JoinerItem::GroupAndSuite => {}
            // (6) No leaf of a member whose removal is concluded in the past of
            // the roster head, and none whose vouch's end is in the Commit's
            // past. Waits on Kernel 0.6.21 (`mls_leaf_vouches` read at `at`).
            JoinerItem::NoRemovedOrEndedLeaf => {}
        }
    }
    Ok(())
}

/// The items of CC M13, in its order.
#[derive(Clone, Copy)]
enum JoinerItem {
    CitedBySigner,
    SeatedAtHead,
    CitesPackage,
    SignerLeafVouched,
    GroupAndSuite,
    NoRemovedOrEndedLeaf,
    EveryLeafVouched,
}

impl JoinerItem {
    const ALL: [Self; 7] = [
        Self::CitedBySigner,
        Self::SeatedAtHead,
        Self::CitesPackage,
        Self::SignerLeafVouched,
        Self::GroupAndSuite,
        Self::NoRemovedOrEndedLeaf,
        Self::EveryLeafVouched,
    ];
}

/// Whether this node cannot apply by itself the line a deciding row's `prev`
/// lies on, read back along the listed rows' `prev` to the first row it
/// recorded, applied or refused:
///
/// - a fork head it recorded: only if that line could not be stated (the fork
///   point's state is gone or unreadable); otherwise J8 applies the line, and
///   tells the host itself if that fails;
/// - a row refused for good (a sibling never recorded: its fork point fell out
///   of the retained window, or it does not process there): yes;
/// - a row it applied, or one it does not list (yet): no. A line pending on a
///   row not held asks for nothing.
fn cannot_follow(
    prev: Option<GRowId>,
    seen: &GroupSeen,
    applied: &HashSet<GRowId>,
    forks: &HashSet<GRowId>,
) -> bool {
    let mut at = prev;
    let mut walked: HashSet<GRowId> = HashSet::new();
    while let Some(r) = at {
        if !walked.insert(r) || applied.contains(&r) {
            return false;
        }
        if forks.contains(&r) {
            return seen.unreadable.contains(&r);
        }
        if seen.bad.contains(&RowId(r)) {
            return true;
        }
        let Some(p) = seen.listed_prev.get(&r) else {
            return false;
        };
        at = *p;
    }
    false
}

/// What an MLS row that did not go in comes to (FSD section 3; CC 5.1). Built
/// once and read alike by the Commit path and the Welcome path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Refused at the door, under the token CC names (or edge's, where the
    /// FSD gives one). `again`: more rows can change it (no vouch held yet:
    /// re-run when one arrives); otherwise it is refused for good.
    Refused { token: &'static str, again: bool },
    /// Not applied, counted: the MLS library does not take it (it does not
    /// process, or is not of the kind the row says). Never a refusal; final
    /// for the row at this node.
    NotApplied(&'static str),
    /// Not decidable yet (a key of the leaf's vouch chain not held).
    Waits(&'static str),
    /// Concludes nothing now (the sealed store's fault, a full fork table, a
    /// Welcome no material of this node opens): read again.
    Nothing(&'static str),
}

impl Outcome {
    /// Whether the row is done with at this node (not read again).
    fn is_final(self) -> bool {
        matches!(
            self,
            Self::Refused { again: false, .. } | Self::NotApplied(_)
        )
    }

    /// The token it is counted under.
    fn token(self) -> &'static str {
        match self {
            Self::Refused { token, .. }
            | Self::NotApplied(token)
            | Self::Waits(token)
            | Self::Nothing(token) => token,
        }
    }
}

/// The [`Outcome`] of a group error, for a Commit (`welcome` false) or a
/// Welcome.
fn outcome_of(e: &RoomGroupError, welcome: bool) -> Outcome {
    match e {
        RoomGroupError::LeafRefused(r) => Outcome::Refused {
            token: r.token(),
            again: *r == LeafVouchRefusal::Absent,
        },
        RoomGroupError::GroupNotOfRoom | RoomGroupError::WelcomeForDifferentGroup { .. } => {
            Outcome::Refused {
                token: crate::rooms::mls::leaf::MLS_GROUP_NOT_OF_ROOM,
                again: false,
            }
        }
        RoomGroupError::ExternalCommitRefused => Outcome::Refused {
            token: "mls_external_commit_refused",
            again: false,
        },
        RoomGroupError::LeafWaiting if welcome => Outcome::Waits(MLS_WELCOME_WAITS_LEAF),
        RoomGroupError::LeafWaiting => Outcome::Waits(MLS_COMMIT_WAITS_LEAF),
        RoomGroupError::WelcomeRejected(_) => Outcome::Nothing(MLS_WELCOME_UNOPENED),
        RoomGroupError::CarriesEndedLeaf => Outcome::NotApplied(MLS_COMMIT_CARRIES_ENDED_LEAF),
        RoomGroupError::Store(_) | RoomGroupError::ForkTableFull => {
            Outcome::Nothing(MLS_COMMIT_APPLY_DEFERRED)
        }
        _ if welcome => Outcome::NotApplied(MLS_WELCOME_NOT_APPLIED),
        _ => Outcome::NotApplied(MLS_COMMIT_APPLY_FAILED),
    }
}

/// The fork head a line's row descends from (walking `prev` until a fork head).
fn line_root(prev_of: &HashMap<GRowId, Option<GRowId>>, row: GRowId, forks: &[GRowId]) -> GRowId {
    let mut at = row;
    let mut steps = 0usize;
    while !forks.contains(&at) && steps < 4096 {
        match prev_of.get(&at).copied().flatten() {
            Some(p) => at = p,
            None => break,
        }
        steps += 1;
    }
    at
}

#[cfg(test)]
#[path = "mls_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "mls_model.rs"]
pub(crate) mod model;

#[cfg(test)]
#[path = "mls_model_kernel.rs"]
mod model_kernel;
