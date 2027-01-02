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
//!   replenishes each spend ([`MLS_KEY_PACKAGE_REPLENISHED`]). In a room with no
//!   chat group it keeps one and the last resort, the full number only after a
//!   call of the last week, and it fills a few such rooms a second (`mls_calls.rs`).
//! * **The end of a vouch.** A Commit removes every leaf whose vouch has ended
//!   for it, names the withdrawals it follows and adds the devices that asked;
//!   a device out of the tree that holds its seat asks (`mls_ends.rs`).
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
use std::time::{Duration, Instant};

use base64::Engine as _;
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey};
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
use openmls::prelude::KeyPackage;
use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tokio::sync::Mutex;

use crate::call::group::CallReach;
use crate::call::types::CallId;
use crate::rooms::mls::group::{
    key_material_from_bytes, key_material_to_bytes, key_package_from_bytes, key_package_to_bytes,
    leaf_signer_from_bytes, leaf_signer_to_bytes, mint_key_package, mint_leaf_signer, ForkOutcome,
    GroupChange, JoinCandidate, RoomCommit, RoomGroup, RoomGroupError, RoomGroups, RowId as GRowId,
    StandingAnswer, DEFAULT_RETAINED_EPOCHS, UNVERIFIED_LEAF,
};
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::leaf::{
    check_leaf, presentation_of, DoorAt, DoorGroup, LeafDoorPort, LeafPresentation,
};
use crate::rooms::mls::rows::{MlsRowError, MlsRowSigner, MlsRows, PortStanding, SignedWithdrawal};
use crate::rooms::mls::state::RoomState;
use crate::rooms::mls::welcome_wrap::{unwrap_welcome, wrap_welcome, MLS_WELCOME_UNOPENED};
use crate::rooms::store::RoomStateStore;
use crate::store_port::mls::{
    CommitDraft, CommitRow, KeyPackageDraft, KeyPackageRow, LeafVouchDraft, MlsCursor, MlsEndHow,
    MlsEndsDraft, MlsGroupSel, MlsRead, MlsRoomKind, MlsRoomRef, MlsState, MlsTrees, MlsVoice,
    MlsVouchPlacement, MlsWithdrawal, MlsWithdrawalDraft, WelcomeDraft,
    MLS_ROW_SPEAKS_FOR_NO_PARTY, VOUCH_MAX_TERM_MS, WELCOME_KEY_LEN,
};
use crate::store_port::{room_group_id, PortError, PutOutcome, RoomVoices, RowId, StorePort};

#[path = "mls_ends.rs"]
mod ends;
use ends::{Added, AskRec, EndsRt, LostRec, Plan, Want};
pub use ends::{
    MLS_ASK_ANSWERED, MLS_ASK_NO_KEY_PACKAGE, MLS_ASK_PLACED, MLS_ASK_PUT_NOT_KEPT,
    MLS_ASK_WAITS_ANSWER, MLS_ASK_WAITS_SEAT, MLS_COMMIT_OWN_LEAF_ENDED, MLS_COMMIT_WAITS_ENDS,
    MLS_ENDED_LEAF_REMOVED,
};
#[path = "mls_heads.rs"]
mod heads;
pub use heads::{
    CommitWaitCause, MLS_ADD_WAITS_ROSTER_HEADS, MLS_COMMIT_WAITS_ROSTER_HEADS,
    MLS_COMMIT_WAITS_ROSTER_READ, MLS_COMMIT_WAITS_ROSTER_VERSIONS,
};
#[path = "mls_calls.rs"]
mod calls;
use calls::CallRt;
#[path = "mls_leave.rs"]
mod leave;
pub use calls::{
    MLS_CALL_ADD_REFUSED, MLS_CALL_FORK_DECIDED, MLS_CALL_GAVE_WAY, MLS_CALL_GROUP_FORGOTTEN,
    MLS_CALL_GROUP_STARTED, MLS_CALL_HOLD_BACK_MS, MLS_CALL_REMOVAL_REALISED,
};
pub use leave::{MLS_LEAVE_NOT_TOLD, MLS_SEAT_LEFT};

/// The coalescing window for removals, in ms (CC 5.1, T = 2 s): the same
/// constant as the rooms wire's.
pub const MLS_COALESCE_MS: u64 = super::rooms::COALESCE_MS;
/// T of a call's group, ms (CC 5.1): the time from one Commit that realises a
/// removal to the next, and the least time before a Commit made for a join. A
/// removal with no such Commit behind it is committed at once; there is no
/// window to wait for.
pub const MLS_CALL_SPACING_MS: u64 = 2_000;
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
/// package is failed). In a private room the key is in the joining device's room
/// key record; one not held is a wait, [`MLS_JOIN_WAITS_WELCOME_KEY`].
pub const MLS_KEY_PACKAGE_NO_WELCOME_KEY: &str = "mls_key_package_no_welcome_key";
/// A join waits for the joining device's room key record, which states the key
/// its Welcome is sealed to in a private room: no package is charged with it.
pub const MLS_JOIN_WAITS_WELCOME_KEY: &str = "mls_join_waits_welcome_key";
/// A KeyPackage whose RFC 9420 signature does not verify under its leaf key.
pub const MLS_KEY_PACKAGE_SIGNATURE_INVALID: &str = "mls_key_package_signature_invalid";
/// A KeyPackage whose leaf has no live vouch by the same member for the room.
pub const MLS_KEY_PACKAGE_VOUCH_ABSENT: &str = "mls_key_package_vouch_absent";
/// A KeyPackage whose row's signer does not speak for the member it is listed
/// under, or whose leaf is vouched by another device than the one that signed
/// the row (CC 5.1 P5:93, P5:95).
pub const MLS_KEY_PACKAGE_NOT_BY_MEMBER: &str = "mls_key_package_not_by_member";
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
/// A Welcome's tree has a leaf whose vouch row this node cannot name yet: it
/// waits, and is judged once each is named.
pub const MLS_WELCOME_VOUCH_UNNAMED: &str = "mls_welcome_vouch_unnamed";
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
/// A Welcome that does not count (CC 5.1; the Kernel's `welcome_counts`
/// through the store): its Commit cites no KeyPackage of the joiner, the
/// joiner is not seated at the Commit's roster head, or its tree carries a
/// removed, ended or unvouched leaf. Refused for good. Counted once per row,
/// with [`MLS_WELCOME_REFUSED`].
pub const MLS_WELCOME_DOES_NOT_COUNT: &str = "mls_welcome_does_not_count";
/// A Welcome whose counting reading waits on a row this node does not hold:
/// read again as rows arrive. Counted once per row.
pub const MLS_WELCOME_WAITS_COUNT: &str = "mls_welcome_waits_count";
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
/// The kept state of a room's group does not read: it counts as none, and this
/// device asks to be added again. Counted and logged once per loss.
pub const MLS_GROUP_STATE_UNREADABLE: &str = "mls_group_state_unreadable";
/// The kept own leaf, or the kept ask, of a room does not read: it counts as
/// none.
pub const MLS_LEAF_STATE_UNREADABLE: &str = "mls_leaf_state_unreadable";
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

/// The most passes of one round: the first, and one more each time the
/// leaf door read something it had answered with a wait.
const MLS_DOOR_PASSES: usize = 4;
/// A round's pass ran again because the leaf door read what it had not.
pub const MLS_DOOR_PASS_AGAIN: &str = "mls_door_pass_again";
/// A round's passes ran out and the leaf door had read something that no
/// pass has used: the room is read again at the next round, whether the
/// store changes or not.
pub const MLS_DOOR_ROUND_AGAIN: &str = "mls_door_round_again";

/// The sealed-store namespaces the runtime keeps (beside the groups' own).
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
/// Records of the runtime's own that did not read, kept as they were beside the
/// new ones for a later build: the namespace, the key and the bytes' digest name
/// each.
const NS_UNREAD: &str = "mls/__wire__/unread";
const NS_VOUCH_ROWS: &str = "mls/__wire__/vouch_rows";
/// The Welcome rows this node joined a group from (a restart reads none of
/// them as new).
const NS_WELCOME_DONE: &str = "mls/__wire__/welcome_done";
/// A group this node adopted from a Welcome and whose join row it has not
/// placed yet, by [`mark_key`], valued with the joined Commit's row (CC pre16 5.1).
/// Written before the group is adopted, deleted once the row is placed: a
/// restart places it first thing in the room's round.
const NS_JOIN_OWED: &str = "mls/__wire__/join_row_owed";
/// The Commit this node's group was joined from (its start), by
/// [`mark_key`]; none for a founder.
const NS_START: &str = "mls/__wire__/start";
/// The start a fork was told for, by [`mark_key`] (told once per group and start,
/// whatever the cause: the start stands in for the generation until persist
/// states it).
const NS_FORK_TOLD: &str = "mls/__wire__/fork_told";

/// The runtime's settings.
#[derive(Clone)]
pub struct MlsWireConfig {
    /// The room's leaf door (CC 5.1). Edge's own is
    /// [`StoreDoor`](crate::rooms::mls::store_door::StoreDoor) over the
    /// store; a `Waiting` verdict is never a pass.
    pub door: Arc<dyn LeafDoorPort>,
    /// The coalescing window, ms (patience clock).
    pub coalesce_ms: u64,
    /// T of a call's group, ms (patience clock): see [`MLS_CALL_SPACING_MS`].
    pub call_spacing_ms: u64,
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
            call_spacing_ms: MLS_CALL_SPACING_MS,
            kp_pool_target: MLS_KP_POOL_TARGET,
            failed_kp_max: MLS_FAILED_KP_MAX,
            vouch_term_ms: VOUCH_MAX_TERM_MS,
            retained_epochs: DEFAULT_RETAINED_EPOCHS,
        }
    }
}

impl MlsWireConfig {
    /// The defaults over edge's own door over `store`
    /// ([`StoreDoor`](crate::rooms::mls::store_door::StoreDoor)): `clock` is
    /// the host's world clock (POSIX ms), `counter` counts the door's tokens.
    #[must_use]
    pub fn with_store_door(
        store: Arc<dyn StorePort>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        counter: Arc<dyn Fn(&'static str) + Send + Sync>,
    ) -> Self {
        Self::new(Arc::new(crate::rooms::mls::store_door::StoreDoor::new(
            store, clock, counter,
        )))
    }
}

impl std::fmt::Debug for MlsWireConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsWireConfig")
            .field("coalesce_ms", &self.coalesce_ms)
            .field("call_spacing_ms", &self.call_spacing_ms)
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
    /// Never the node key (refused, `mls_signer_is_node_key`). A person's
    /// roster key states the person it signs as (`LocalMlsSigner::seated`).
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

/// The room's roster as the host read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterNote {
    /// Every head of the room's roster: two changes made at once leave two. Told
    /// again whenever the set changes, and at each start.
    pub heads: Vec<RowId>,
    /// The member that proposed the change the note tells of. It commits
    /// first; every other member waits one window.
    pub proposer: String,
    /// Members the change seats, to be added, by identity reference.
    pub joined: Vec<String>,
    /// Members the change removes.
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
    /// This node is stranded on a branch that does not stand: it asks to be
    /// added again where it holds its seat ([`MlsOut::AskPlaced`]), or the
    /// rows it reads say the line moved on without it, and its host asks
    /// ([`MlsWire::ask_again`]) if that is so.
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
    /// This device asked to be added to the group again (CC 5.1): its earlier
    /// vouch's withdrawal is placed, beside a fresh KeyPackage. Told once per
    /// ask; [`MlsOut::Joined`] follows when a member answers it.
    AskPlaced {
        /// The group.
        group: GroupRef,
    },
    /// This node's leaf was removed from the group, and it holds no seat in
    /// the room (or the store cannot say that it does).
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
    /// Two changes of the room's roster were made at once, and a Commit of the
    /// group, or one device's place in it, waits until a later change names both.
    /// Told once per cause until a Commit can be made again, and once per device
    /// until the heads change.
    CommitWaits {
        /// The group.
        group: GroupRef,
        /// What waits.
        cause: CommitWaitCause,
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
    /// The device whose key signed the vouch: only that key withdraws it.
    device: String,
    signer: SignatureKeyPair,
    presentation: LeafPresentation,
    vouch_row: RowId,
    valid_from: u64,
    valid_until: u64,
}

impl SeatLeaf {
    /// When it is renewed: half its term (CC 5.1).
    fn half(&self) -> u64 {
        self.valid_from + self.valid_until.saturating_sub(self.valid_from) / 2
    }
}

#[derive(Serialize, Deserialize)]
struct SeatLeafRec {
    device: String,
    signer: String,
    presentation: String,
    vouch_row: String,
    valid_from: u64,
    valid_until: u64,
}

/// A join the roster asks for.
struct PendingJoin {
    due: u64,
    deferred: bool,
    told_no_package: bool,
    /// The last pick waited (a vouch on a key, the store): only a store change
    /// can end it, so the timer does not ask again.
    waited: bool,
}

/// A re-add the host asked for ([`MlsWire::readd`]). Run on full rounds only:
/// a wait or a missing package ends with a store change.
#[derive(Default, Clone, Copy)]
struct PendingReadd {
    waited: bool,
    told_no_package: bool,
}

/// A removal window: when it ends, and whether it was already deferred once.
#[derive(Clone, Copy)]
struct Window {
    due: u64,
    deferred: bool,
}

/// One room's runtime state (memory; what must survive is in the sealed store).
#[allow(clippy::struct_excessive_bools)] // independent facts of one room, each named
#[derive(Default)]
struct RoomRt {
    seat: Option<MlsSeat>,
    leaf: Option<SeatLeaf>,
    /// The roster's heads, sorted and never none, and who proposed the change last
    /// told of.
    roster: Option<(Vec<RowId>, String)>,
    removals: BTreeSet<String>,
    /// The removal window: when it ends (patience clock), and whether this
    /// node already waited one window for the proposer.
    removal: Option<Window>,
    joins: BTreeMap<String, PendingJoin>,
    /// Devices whose stale leaf the host asked this member to re-add: whether
    /// the last pick waited, and whether the host was told no package serves.
    readds: BTreeMap<String, PendingReadd>,
    failed: VecDeque<RowId>,
    failed_set: HashSet<RowId>,
    pool_filled: bool,
    /// The pool of a room with no chat group as last found full: the leaf's vouch
    /// it is under, and the ordinary packages it was to hold. `None`: to be read.
    pool_full: Option<(RowId, usize)>,
    /// When such a pool is looked at next with no store change (patience clock).
    pool_due: Option<u64>,
    /// When this device was last in a call of the room (world clock).
    last_call: Option<u64>,
    /// The order the host installed its seats in.
    seat_no: u64,
    /// Waits counted once until they clear, by token: the roster head
    /// ([`MLS_COMMIT_WAITS_ROSTER_HEAD`]) and a renewal on the head Commit
    /// ([`MLS_VOUCH_RENEWAL_WAITS_HEAD`]).
    told_waits: HashSet<&'static str>,
    /// Devices the host was told no head of the roster seats beside the others.
    told_left_out: BTreeSet<String>,
    left: bool,
    /// A leaf minted for a renewal (its vouch row placed) that the group has
    /// not taken: the next try uses it, and places no second vouch.
    fresh_leaf: Option<SeatLeaf>,
    /// After a failed renewal: when the next try may run (world clock), and
    /// the backoff that set it.
    renew_retry: Option<(u64, u64)>,
    /// A Commit waited on the store: none is tried again before it changes.
    held: bool,
    /// The ends of other leaves' vouches, as last read.
    ends: EndsRt,
    /// The group's kept state did not read and is held no more; this device is not
    /// back in the group yet.
    lost: Option<LostRec>,
    /// This device's ask to be added again, begun and not answered.
    ask: Option<AskRec>,
    /// A roster head said this device's own member is out: whether it has left
    /// is asked of the store on the next full round.
    leave_due: bool,
    /// The Commits of the Welcomes this device read while asking and could not
    /// join from.
    ask_welcome_failed: BTreeSet<RowId>,
    /// The call groups of the room this device knows, by call id.
    calls: BTreeMap<CallId, CallRt>,
    /// The call whose duties are in this room's duty fields now (`calls::Duty`);
    /// `None`: the chat group's are.
    driving: Option<CallId>,
    /// A round's passes ran out after the leaf door had read something that no
    /// pass has used: the next round reads this room, whether the store changed
    /// or not. A row that waits for a leaf is fed again only by a round that
    /// reads, and for somebody alone at the door no other row comes
    /// (CIRISEdge#1327).
    door_owes: bool,
}

impl RoomRt {
    /// Whether a duty of this room is due with no store change: a removal
    /// window or a join whose patience ran out, or the own leaf at half term.
    fn due(&self, now_patience: u64, now_world: u64) -> bool {
        !self.held
            && (self.removal.is_some_and(|w| w.due <= now_patience)
                || self
                    .joins
                    .values()
                    .any(|j| j.due <= now_patience && !j.told_no_package && !j.waited)
                || (self.roster.is_some()
                    && (self.ends.due(now_patience, now_world)
                        || (self.renew_retry.is_none_or(|(at, _)| now_world >= at)
                            && self.leaf.as_ref().is_some_and(|l| now_world >= l.half())))))
            || self.pool_due.is_some_and(|at| at <= now_patience)
            || self.calls.values().any(|c| c.due(now_patience, now_world))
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
    /// Since when a Commit is listed that is not applied yet.
    listed_at: HashMap<RowId, Instant>,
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
    /// The trees the last fork reading stated (both lines), and the vouches it
    /// presented, kept after the fork is decided: the deciding Commit names
    /// the other line in its `further_prev`, and a node that rolled back no
    /// longer holds its own old line, so standing is read over these too.
    line_trees: HashMap<GRowId, Vec<String>>,
    line_vouches: BTreeSet<RowId>,
}

impl GroupSeen {
    /// Bounded by what the store lists: a row it no longer lists is forgotten.
    fn forget_unlisted(&mut self, rows: &[CommitRow]) {
        let listed: HashSet<RowId> = rows.iter().map(|c| c.row).collect();
        self.bad.retain(|r| listed.contains(r));
        self.waits.retain(|r| listed.contains(r));
        self.listed_at.retain(|r, _| listed.contains(r));
        self.line_trees.retain(|r, _| listed.contains(&RowId(*r)));
        if self.line_trees.is_empty() {
            self.line_vouches.clear();
        }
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

/// Who an `mls:*` row's signer speaks for at that row.
enum RowParty {
    /// This party.
    Is(String),
    /// No party: the row is refused.
    None,
    /// A row its past names is not held, or the store did not answer.
    Later,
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
    /// When the round in hand began, and how long after the one before it.
    round: Option<(Instant, Duration)>,
    /// The seats installed so far.
    seats: u64,
    /// The pools looked at in the second that began at the first (patience clock).
    pool_turns: (u64, usize),
}

/// An authored Commit's record from before it is made until its Welcomes are
/// out: what a restart needs to place exactly what is owed.
#[derive(Serialize, Deserialize, Clone, Default)]
struct Intent {
    room: String,
    call: Option<String>,
    epoch: u64,
    head: String,
    further_heads: Vec<String>,
    spends: Vec<String>,
    /// The withdrawals it follows.
    follows: Vec<String>,
    /// The instant the vouches' ends were read at, which the row states.
    at: u64,
    welcomes: Vec<IntentWelcome>,
    welcome_mls: Option<String>,
    statement: Option<String>,
    commit_row: Option<String>,
    refused: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct IntentWelcome {
    /// The member whose device joins.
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

/// Where the runtime's marks on a group are kept: a room's own id for its chat
/// group, the group's slot for a call's.
fn mark_key(gref: &GroupRef) -> Result<Vec<u8>, RoomGroupError> {
    Ok(match gref {
        GroupRef::Chat { room } => room.clone().into_bytes(),
        GroupRef::Call { .. } => gref.slot()?.into_bytes(),
    })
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
    /// Whom the calls reach now, by room and call. It is kept beside the runtime,
    /// which a round holds for as long as it takes: a member that has begun a
    /// Commit looks here once more before it makes it (#1245).
    reaches: StdMutex<HashMap<(String, CallId), CallReach>>,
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
            reaches: StdMutex::default(),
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
        let device = seat.signer.pen().device;
        let leaf = self.load_leaf(room, &device).await?;
        rt.seats += 1;
        let seat_no = rt.seats;
        let r = rt.rooms.entry(room.to_owned()).or_default();
        if r.seat.is_none() {
            r.seat_no = seat_no;
        }
        r.pool_full = None;
        // Another device key than before in this room: what the earlier one
        // vouched for is not this one's to present or withdraw.
        if r.seat
            .as_ref()
            .is_some_and(|s| s.signer.pen().device != device)
        {
            r.leaf = None;
            r.fresh_leaf = None;
            r.ask = None;
        }
        r.seat = Some(seat);
        if r.leaf.is_none() {
            r.leaf = leaf;
        }
        self.load_asks(&mut rt, room).await?;
        if let Some(g) = self.held_chat(&mut rt, room).await? {
            g.set_standing(Arc::clone(&self.standing) as _).await;
            self.replay(&mut rt, &g, now_world).await;
        }
        self.load_calls(&mut rt, room, now_world).await
    }

    /// Found the room's chat group with this member as its first leaf (the
    /// room's founder). Its first Commit, an Add, names no `prev`.
    ///
    /// # Errors
    /// No seat; the own leaf; the group.
    pub async fn start_chat_group(&self, room: &str, now_world: u64) -> Result<u64, MlsWireError> {
        let mut rt = self.rt.lock().await;
        if rt.rooms.get(room).is_some_and(|r| r.lost.is_some()) && self.has_commits(room).await? {
            return Err(MlsWireError::State(
                "the room has a group: this device lost its state and asks to be added again"
                    .into(),
            ));
        }
        let leaf = self.ensure_leaf(&mut rt, room, now_world).await?;
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        let g = self.open_primed(&chat, &leaf).await?;
        g.set_standing(Arc::clone(&self.standing) as _).await;
        let epoch = g.epoch().await;
        self.not_lost(&mut rt, room).await;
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

    /// The host learned that the device `device` (a leaf's signing key) in
    /// `room` cannot follow the group (it was told [`MlsOut::RejoinRequested`] there): re-add its stale
    /// leaf (CC 5.1, Q-CC-5(b)). On the next full round this member picks one
    /// of that device's KeyPackages with both checks at use, commits the
    /// removal of the stale leaf and its add in one Commit (J8's
    /// `readd_member`), and places the Commit and the Welcome as an Add's.
    /// Which standing member re-adds is the host's choice: no row carries the
    /// request at pre12.
    ///
    /// # Errors
    /// No seat in `room`; `device` is this device.
    pub async fn readd(&self, room: &str, device: &str) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let r = rt.rooms.get_mut(room).ok_or(MlsWireError::NoSeat)?;
        let me = r
            .seat
            .as_ref()
            .ok_or(MlsWireError::NoSeat)?
            .signer
            .pen()
            .device;
        if me == device {
            return Err(MlsWireError::State(
                "a device does not re-add itself".into(),
            ));
        }
        r.readds.insert(device.to_owned(), PendingReadd::default());
        self.bump(MLS_READD_REQUESTED);
        Ok(())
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
        let mut heads = note.heads;
        heads.sort_unstable_by_key(|h| h.0);
        heads.dedup();
        if !heads.is_empty() {
            if r.roster.as_ref().is_some_and(|(was, _)| *was != heads) {
                r.heads_changed(now_patience);
            }
            r.roster = Some((heads, note.proposer.clone()));
            r.told_waits.remove(MLS_COMMIT_WAITS_ROSTER_HEAD);
        }
        for member in note.joined {
            if member == me {
                continue;
            }
            r.joins.entry(member).or_insert(PendingJoin {
                due: now_patience,
                deferred: false,
                told_no_package: false,
                waited: false,
            });
        }
        let mut any = false;
        for m in note.removed {
            if m == me {
                r.leave_due = true;
                continue;
            }
            for c in r.calls.values_mut() {
                c.note_removed(&m, now_patience);
            }
            r.joins.remove(&m);
            any |= r.removals.insert(m);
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
        // A round dropped half way left a call's duties in the room's fields.
        rt.rooms.values_mut().for_each(RoomRt::undrive);
        let mut rooms: Vec<(std::cmp::Reverse<Option<u64>>, u64, String)> = rt
            .rooms
            .iter()
            .filter(|(_, r)| r.seat.is_some())
            .filter(|(_, r)| reads || r.door_owes || r.due(now_patience, now_world))
            .map(|(k, r)| (std::cmp::Reverse(r.last_call), r.seat_no, k.clone()))
            .collect();
        // Where not every room has its turn at once (the pools), the one with the
        // latest call goes first, then as the host installed its seats.
        rooms.sort();
        let mut rooms: Vec<String> = rooms.into_iter().map(|(_, _, k)| k).collect();
        let before = rt.round.map(|(began, _)| began.elapsed());
        rt.round = Some((Instant::now(), before.unwrap_or_default()));
        if reads {
            self.leave_where_out(&mut rt, &rooms, now_world).await;
            rooms.retain(|r| rt.rooms.contains_key(r));
        }
        for room in &rooms {
            // A door that reads the store answers what it has not read yet with a
            // wait and reads it after the pass (`LeafDoorPort::prime`); the pass
            // runs again when that read anything, at most MLS_DOOR_PASSES times,
            // so a leaf the door had not read costs a pass, not a tick. One room
            // after the other: the key of a call waits for no other room (#1278).
            //
            // Where the passes run out and the door has read something more,
            // the room is owed a round that reads (`RoomRt::door_owes`).
            let owed = rt
                .rooms
                .get_mut(room)
                .is_some_and(|r| std::mem::take(&mut r.door_owes));
            let reads = reads || owed;
            for pass in 0..MLS_DOOR_PASSES {
                self.room_pass(&mut rt, room, now_patience, now_world, reads)
                    .await;
                if !self.cfg.door.prime().await {
                    break;
                }
                if pass + 1 == MLS_DOOR_PASSES {
                    if let Some(r) = rt.rooms.get_mut(room) {
                        r.door_owes = true;
                    }
                    self.bump(MLS_DOOR_ROUND_AGAIN);
                    break;
                }
                self.bump(MLS_DOOR_PASS_AGAIN);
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

    /// One pass over a room and its calls.
    async fn room_pass(
        &self,
        rt: &mut Rt,
        room: &str,
        now_patience: u64,
        now_world: u64,
        reads: bool,
    ) {
        if reads {
            if let Some(r) = rt.rooms.get_mut(room) {
                r.held = false;
                for j in r.joins.values_mut() {
                    j.waited = false;
                }
                for c in r.calls.values_mut() {
                    c.read_again();
                }
            }
            let targets = Self::welcome_targets(rt, &[room.to_owned()]);
            self.ingest_welcomes(rt, &targets, now_world).await;
        }
        let done = self.room_tick(rt, room, now_patience, now_world, reads);
        if let Err(e) = done.await {
            self.bump(MLS_ROOM_ROUND_FAILED);
            tracing::debug!(
                token = MLS_ROOM_ROUND_FAILED,
                error = %e,
                "mls room tick did not finish; retried next tick"
            );
        }
        self.calls_tick(rt, room, now_patience, now_world, reads)
            .await;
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
        let Some(g) = self.held_chat(rt, room).await? else {
            if reads {
                self.back_from_lost(rt, room, now_world).await?;
            }
            // Seated and not in the chat group yet: a call can add it from its
            // KeyPackages meanwhile.
            if rt.rooms.get(room).is_some_and(|r| r.roster.is_some()) {
                self.pool_in_turn(rt, room, now_patience, now_world, reads)
                    .await?;
            }
            return Ok(());
        };
        if rt.rooms.get(room).is_some_and(|r| r.left) {
            // It may still hold its seat: the store could not say before.
            if reads && self.drive_ask(rt, room, now_world).await? {
                self.keep_pool(rt, room, now_world).await?;
            }
            return Ok(());
        }
        // A join row still owed (a restart after the join) is the first row
        // this node places in the room.
        self.place_join_row(rt, room, &g, now_world).await;
        g.set_standing(Arc::clone(&self.standing) as _).await;
        if reads {
            let rows = self.ingest_commits(rt, &g).await?;
            self.check_foreign_line(rt, &g, &rows).await?;
        }
        if !g.is_active().await {
            // A Commit that removes this member's leaf may re-add it (a
            // re-add replaces the leaf in one Commit): its Welcome, read now
            // the group no longer holds this member, keeps it in the room.
            if reads {
                self.ingest_welcomes(rt, std::slice::from_ref(&chat), now_world)
                    .await;
                if let Some(now) = self.groups.open_existing(&chat).await? {
                    if now.is_active().await {
                        return Ok(());
                    }
                }
            }
            if reads {
                self.out_of_the_tree(rt, chat, now_world).await?;
                if rt.rooms.get(room).is_some_and(|r| r.ask.is_some()) {
                    self.keep_pool(rt, room, now_world).await?;
                }
            }
            return Ok(());
        }
        if reads {
            self.settle_forks(rt, &g, now_world).await?;
            if rt.rooms.get(room).is_some_and(|r| r.left) {
                return Ok(());
            }
            self.tell_moved_on(rt, &g).await;
        }
        let asking = if reads {
            self.drive_ask(rt, room, now_world).await?
        } else {
            rt.rooms.get(room).is_some_and(|r| r.ask.is_some())
        };
        // The group the rest of the round drives: a Welcome read above may
        // have replaced the one held.
        let Some(g) = self.groups.open_existing(&chat).await? else {
            return Ok(());
        };
        // A device whose start forked sends nothing on the group but its
        // join row (placed above) until its line is extended by another
        // committer (CC pre16 5.1); its pool is kept. One that owes its join
        // row still sends that first.
        if g.sends_held().await.is_none() && !self.owes_join_row(&g).await {
            if reads && self.replay(rt, &g, now_world).await {
                return Ok(());
            }
            // A device that asked to be added again makes no Commit: its
            // vouch is withdrawn.
            if !asking {
                self.renew_if_due(rt, &g, now_patience, now_world).await?;
                self.removals_if_due(rt, &g, now_patience, now_world)
                    .await?;
                self.joins_if_due(rt, &g, now_patience, now_world).await?;
                if reads {
                    self.readds_now(rt, &g, now_patience, now_world).await?;
                }
                self.ends_if_due(rt, &g, now_patience, now_world, reads)
                    .await?;
            }
        }
        if reads {
            self.keep_pool(rt, room, now_world).await?;
        }
        Ok(())
    }

    // ---- the own leaf ---------------------------------------------------

    /// Keep `bytes`, the record at `(ns, key)` that does not read, before
    /// anything takes its place.
    async fn keep_unread(&self, ns: &str, key: &[u8], bytes: &[u8]) -> Result<(), MlsWireError> {
        let mut k = ns.as_bytes().to_vec();
        k.push(0);
        k.extend_from_slice(key);
        k.push(0);
        k.extend_from_slice(&sha(bytes));
        self.kv
            .put(NS_UNREAD, &k, bytes)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))
    }

    /// The kept leaf of `room`, where `device` vouched for it. One that does
    /// not read is taken from the newest KeyPackage material of the room, which
    /// carries the same signer and vouch; its term is not kept there, so it is
    /// renewed at once.
    async fn load_leaf(&self, room: &str, device: &str) -> Result<Option<SeatLeaf>, MlsWireError> {
        let Some(v) = self
            .kv
            .get(NS_LEAF, room.as_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
        else {
            return Ok(None);
        };
        let read = || -> Result<SeatLeaf, MlsWireError> {
            let rec: SeatLeafRec =
                serde_json::from_slice(&v).map_err(|e| MlsWireError::State(e.to_string()))?;
            Ok(SeatLeaf {
                device: rec.device,
                signer: leaf_signer_from_bytes(&unb64(&rec.signer)?)?,
                presentation: LeafPresentation::new(unb64(&rec.presentation)?),
                vouch_row: row_of_hex(&rec.vouch_row)?,
                valid_from: rec.valid_from,
                valid_until: rec.valid_until,
            })
        };
        match read() {
            Ok(leaf) => Ok(Some(leaf).filter(|l| l.device == device)),
            Err(e) => {
                self.bump(MLS_LEAF_STATE_UNREADABLE);
                tracing::warn!(
                    token = MLS_LEAF_STATE_UNREADABLE,
                    error = %e,
                    "the kept leaf of a room does not read; it counts as none"
                );
                self.keep_unread(NS_LEAF, room.as_bytes(), &v).await?;
                let leaf = self.leaf_of_material(room, device).await?;
                if let Some(l) = &leaf {
                    self.save_leaf(room, l).await?;
                }
                Ok(leaf)
            }
        }
    }

    async fn leaf_of_material(
        &self,
        room: &str,
        device: &str,
    ) -> Result<Option<SeatLeaf>, MlsWireError> {
        let kept = self
            .kv
            .list(NS_KP, &kp_key(room, &RowId([0; 32]))[..=room.len()])
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        let newest = kept
            .iter()
            .filter_map(|(_, b)| {
                let (_, at, rest) = material_read(b)?;
                Some((at, key_material_from_bytes(rest).ok()?))
            })
            .max_by_key(|(at, _)| *at);
        let Some((_, m)) = newest else {
            return Ok(None);
        };
        let Some((_, vouch_row)) = self.store.id_of(m.presentation.as_bytes()).await? else {
            return Ok(None);
        };
        Ok(Some(SeatLeaf {
            device: device.to_owned(),
            signer: m.signer,
            presentation: m.presentation,
            vouch_row,
            valid_from: 0,
            valid_until: 0,
        }))
    }

    async fn save_leaf(&self, room: &str, leaf: &SeatLeaf) -> Result<(), MlsWireError> {
        let rec = SeatLeafRec {
            device: leaf.device.clone(),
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
            device: seat.signer.pen().device,
            signer,
            presentation,
            vouch_row,
            valid_from: now_world,
            valid_until,
        })
    }

    /// Found the group `gref` on this device's own leaf. The door reads a
    /// vouch it has not seen only between passes ([`LeafDoorPort::prime`]), so
    /// a first open of a new leaf waits: it is read and tried again, as a round
    /// does, at most [`MLS_DOOR_PASSES`] times.
    async fn open_primed(
        &self,
        gref: &GroupRef,
        leaf: &SeatLeaf,
    ) -> Result<RoomGroup, MlsWireError> {
        let mut pass = 0;
        loop {
            match self
                .groups
                .open(gref, &leaf.presentation, &leaf.signer)
                .await
            {
                Err(RoomGroupError::LeafWaiting)
                    if pass + 1 < MLS_DOOR_PASSES && self.cfg.door.prime().await =>
                {
                    pass += 1;
                    self.bump(MLS_DOOR_PASS_AGAIN);
                }
                other => return Ok(other?),
            }
        }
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
            MlsVoice::Public | MlsVoice::Roster(_) => {
                Some(seat.welcome_secret.public_key().as_bytes().to_vec())
            }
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
        self.fill_pool(rt, room, self.cfg.kp_pool_target, now_world)
            .await
            .map(|_| ())
    }

    /// [`Self::keep_pool`] with `target` ordinary packages. `false`: the store
    /// could not say yet what it holds.
    async fn fill_pool(
        &self,
        rt: &mut Rt,
        room: &str,
        target: usize,
        now_world: u64,
    ) -> Result<bool, MlsWireError> {
        let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.clone()) else {
            return Ok(false);
        };
        let me = seat.signer.pen();
        let state = self.room_state(rt, room).await;
        let held: Vec<KeyPackageRow> = match self
            .store
            .mls_unspent_key_packages(room, &me.iss, MlsTrees::Stated(&state))
            .await
        {
            // The pool is this device's: another device of the member keeps
            // its own.
            // A package under an earlier vouch of this device is not counted:
            // that vouch is withdrawn, or nearer its end than the leaf's.
            Ok(MlsRead::Answer(v)) => {
                let leaf = self.ensure_leaf(rt, room, now_world).await?;
                v.into_iter()
                    .filter(|k| k.device == me.device)
                    .filter(|k| {
                        key_package_from_bytes(&k.message).is_ok_and(|p| {
                            presentation_of(p.leaf_node().credential())
                                .is_some_and(|p| p.as_bytes() == leaf.presentation.as_bytes())
                        })
                    })
                    .collect()
            }
            Ok(MlsRead::Waits(_)) => return Ok(false),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Ok(false);
            }
        };
        let mut ordinary = 0usize;
        let mut last = 0usize;
        let used = self.used_packages(room).await;
        // A package this node was Added from is used: a last resort is still
        // servable (its use does not spend it, CC 5.1), but the pool mints a
        // fresh one beside it, and fresh ordinary ones up to the target.
        for k in held.iter().filter(|k| !used.contains(&k.row)) {
            match key_package_from_bytes(&k.message) {
                Ok(p) if p.last_resort() => last += 1,
                Ok(_) => ordinary += 1,
                Err(_) => {}
            }
        }
        let short = ordinary < target || last == 0;
        // A pool filled before (in this run, or one before a restart: its
        // materials are kept) is refilled; the first fill is not a refill.
        let refill = short
            && (rt.rooms.get(room).is_some_and(|r| r.pool_filled)
                || self
                    .kv
                    .list(NS_KP, &kp_key(room, &RowId([0; 32]))[..=room.len()])
                    .await
                    .is_ok_and(|l| !l.is_empty()));
        for _ in ordinary..target {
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
        Ok(true)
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
    #[allow(clippy::too_many_lines)] // one decision, read top to bottom
    async fn pick_package(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        member: &str,
        device: Option<&str>,
    ) -> Pick {
        let room = g.room_id().to_owned();
        let state = self.room_state(rt, &room).await;
        let list = match self
            .store
            .mls_unspent_key_packages(&room, member, MlsTrees::Stated(&state))
            .await
        {
            Ok(MlsRead::Answer(mut v)) => {
                v.retain(|k| device.is_none_or(|d| d == k.device));
                v
            }
            Ok(MlsRead::Waits(_)) => return Pick::Wait,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Pick::Wait;
            }
        };
        let Ok(group_id) = g.group_ref().group_id() else {
            return Pick::NoneUsable;
        };
        // Ordinary packages first, in the store's order; the last resort after,
        // and an ordinary one a Commit already cites only then: it may be used
        // in a call this node is not in, and a package's key is for one use,
        // where a last resort's is not.
        let mut ordinary = Vec::new();
        let mut resort = Vec::new();
        let mut cited = Vec::new();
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
                Ok(p) if k.cited => cited.push((k, Ok(p))),
                Ok(p) => ordinary.push((k, Ok(p))),
                Err(e) => ordinary.push((k, Err(e))),
            }
        }
        let had_ordinary = !ordinary.is_empty() || failed_before;
        let mut failed_any = failed_before;
        let mut passed_over = false;
        let mut waited = false;
        let mut no_key = false;
        let private = seated_private(rt, &room);
        let door = DoorGroup {
            room: &room,
            call: g.group_ref().call(),
            group_id: &group_id,
            suite: g.group_ref().suite(),
            classical_stop_ms: crate::rooms::mls::leaf::CLASSICAL_STOP_MS,
        };
        // A private room's package states no key.
        let keys = if private && !(ordinary.is_empty() && resort.is_empty() && cited.is_empty()) {
            self.room_key_kems(&room).await
        } else {
            HashMap::new()
        };
        for (n, (is_resort, (k, parsed))) in ordinary
            .into_iter()
            .map(|x| (false, x))
            .chain(resort.into_iter().map(|x| (true, x)))
            .chain(cited.into_iter().map(|x| (false, x)))
            .enumerate()
        {
            // The next is tried only after one was passed over (failed), not
            // after one that waits.
            if n > 0 && passed_over {
                self.bump(MLS_KEY_PACKAGE_NEXT_TRIED);
            }
            passed_over = false;
            let key = keys.get(&k.device).map(|b| &**b);
            match self.at_use(&door, member, key, private, &k, parsed).await {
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
            // A package passed but no key record of its device is held: the join
            // waits for the row, and no package is charged with it.
            self.bump(MLS_JOIN_WAITS_WELCOME_KEY);
            return Pick::Wait;
        }
        if waited {
            Pick::Wait
        } else {
            Pick::NoneUsable
        }
    }

    /// The X-Wing key each device of the private room `room` states in its own
    /// room key record, by device: what a Welcome to that device is sealed to.
    /// Empty while the room's rows are not all held.
    async fn room_key_kems(&self, room: &str) -> HashMap<String, Box<[u8; WELCOME_KEY_LEN]>> {
        let Some(gid) = room_group_id(room) else {
            return HashMap::new();
        };
        match self.store.room_voices(&gid).await {
            Ok(RoomVoices::Seated(voices)) => voices
                .into_iter()
                .flat_map(|v| v.keys)
                .filter_map(|k| k.kem_xwing.map(|kem| (k.key, kem)))
                .collect(),
            Ok(RoomVoices::Waiting(_)) => HashMap::new(),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                HashMap::new()
            }
        }
    }

    /// The checks at use of one package (CC 5.1 P5:93, P5:95), and the key its
    /// Welcome is sealed to.
    async fn at_use(
        &self,
        door: &DoorGroup<'_>,
        member: &str,
        welcome_key: Option<&[u8; WELCOME_KEY_LEN]>,
        private: bool,
        k: &KeyPackageRow,
        parsed: Result<KeyPackage, RoomGroupError>,
    ) -> AtUse {
        // The row's signer speaks for the member it is listed under; one that
        // speaks for another or for no party is never spent.
        match self.party_at(&k.row).await {
            RowParty::Is(p) if p == member => {}
            RowParty::Later => return AtUse::Wait(MLS_KEY_PACKAGE_VOUCH_WAITING),
            RowParty::Is(_) | RowParty::None => {
                return AtUse::Fail(MLS_KEY_PACKAGE_NOT_BY_MEMBER);
            }
        }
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
            // The vouch is by the device that signed the KeyPackage's row.
            Ok(who) if who.device == k.device => {}
            Ok(_) => return AtUse::Fail(MLS_KEY_PACKAGE_NOT_BY_MEMBER),
            Err(RoomGroupError::LeafWaiting) => return AtUse::Wait(MLS_KEY_PACKAGE_VOUCH_WAITING),
            Err(RoomGroupError::LeafRefused(LeafVouchRefusal::Absent)) => {
                return AtUse::Wait(MLS_KEY_PACKAGE_VOUCH_ABSENT)
            }
            Err(_) => return AtUse::Fail(MLS_KEY_PACKAGE_VOUCH_ABSENT),
        }
        // The key its Welcome is sealed to: the one the row states (FSD 3.3),
        // and only where it states none, the one of the device's room key record.
        match &k.kem_xwing_pubkey {
            Some(b) => match XWingPublicKey::from_bytes(b) {
                Ok(key) if b.len() == WELCOME_KEY_LEN => AtUse::Pass(Box::new((kp, key))),
                _ => AtUse::Fail(MLS_KEY_PACKAGE_NO_WELCOME_KEY),
            },
            None => match welcome_key.map(|w| XWingPublicKey::from_bytes(w)) {
                Some(Ok(key)) => AtUse::Pass(Box::new((kp, key))),
                // A record not held, or one whose key does not read: not the
                // package's fault.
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
        let mut groups: Vec<RoomGroup> = match self.groups.open_existing(&chat).await {
            Ok(Some(g)) => vec![g],
            _ => Vec::new(),
        };
        // A KeyPackage is spent by a standing Commit of any group of the room,
        // and a Commit stands here only over a tree this node states.
        groups.extend(self.call_groups(rt, room).await);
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
            state.me = r.seat.as_ref().map(|s| s.signer.pen().device);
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
        // A Commit by another device that this node applies extends its line.
        let me = seat_device(rt, gref.room());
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
                let listed = *seen.listed_at.entry(c.row).or_insert_with(Instant::now);
                if let Some(token) = row_disagrees(c, &gref, &group_id) {
                    seen.bad.insert(c.row);
                    self.bump(token);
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
                let Some(facts) = self
                    .row_facts(rt.seen.entry(slot.clone()).or_default(), c)
                    .await
                else {
                    continue;
                };
                fed.insert(c.row);
                progress = true;
                match g
                    .apply_remote_commit_row(&c.message, c.row.0, c.prev.map(|p| p.0), facts)
                    .await
                {
                    Ok(crate::rooms::mls::CommitApplyOutcome::Applied(_)) => {
                        moved = true;
                        by_another |= me.as_deref() != Some(c.device.as_str());
                        if gref.call().is_some() {
                            log_call_commit(c.row, listed.elapsed(), rt.round);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => self.not_applied(rt.seen.entry(slot.clone()).or_default(), c.row, &e),
                }
            }
            if !progress {
                break;
            }
        }
        Self::record_lines(rt.seen.entry(slot.clone()).or_default(), g, &rows, &grouped).await;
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

    /// Record the lines the listed rows lie on, against what `g` applied and
    /// holds as forks ([`read_lines`]).
    async fn record_lines(
        seen: &mut GroupSeen,
        g: &RoomGroup,
        rows: &[CommitRow],
        grouped: &HashSet<RowId>,
    ) {
        let applied: HashSet<GRowId> = g.stated_trees().await.into_keys().collect();
        let forks: HashSet<GRowId> = g.fork_heads().await.into_iter().collect();
        read_lines(seen, rows, grouped, &applied, &forks);
    }

    /// What `c`'s row states that its message must agree with (CC 5.1 P5:93,
    /// P5:97): the party its signer speaks for at the row, and the KeyPackages
    /// it cites. `None` while a row it names is not held (the Commit waits,
    /// counted once), and where its signer speaks for no party (refused).
    async fn row_facts(
        &self,
        seen: &mut GroupSeen,
        c: &CommitRow,
    ) -> Option<crate::rooms::mls::CommitRowFacts> {
        let signer = match self.party_at(&c.row).await {
            RowParty::Is(p) => p,
            RowParty::None => {
                seen.bad.insert(c.row);
                return None;
            }
            RowParty::Later => {
                if seen.waits.insert(c.row) {
                    self.bump(crate::store_port::mls::MLS_COMMIT_WAITS_CITED);
                }
                return None;
            }
        };
        let Some(cited) = self.cited_packages(c).await else {
            if seen.waits.insert(c.row) {
                self.bump(crate::store_port::mls::MLS_COMMIT_WAITS_CITED);
            }
            return None;
        };
        Some(crate::rooms::mls::CommitRowFacts {
            signer: Some(signer),
            cited_packages: Some(cited),
        })
    }

    /// Who the signer of the `mls:*` row `row` speaks for at it (CC 5.1
    /// P5:93), the store's one reading. A row that speaks for no party is
    /// refused, counted here.
    async fn party_at(&self, row: &RowId) -> RowParty {
        match self.store.mls_row_voice(row).await {
            Ok(MlsRead::Answer(Some(p))) => RowParty::Is(p),
            Ok(MlsRead::Answer(None)) => {
                self.bump(MLS_ROW_SPEAKS_FOR_NO_PARTY);
                RowParty::None
            }
            Ok(MlsRead::Waits(_)) => RowParty::Later,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                RowParty::Later
            }
        }
    }

    /// The `message` of each KeyPackage row `c` cites, or `None` while one is
    /// not held (or the store does not answer): the Commit waits.
    async fn cited_packages(&self, c: &CommitRow) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(c.spends.len());
        for r in &c.spends {
            match self.store.mls_key_package_message(r).await {
                Ok(MlsRead::Answer(Some(m))) => out.push(m),
                // A cited row that is no KeyPackage carries no Add.
                Ok(MlsRead::Answer(None)) => {}
                Ok(MlsRead::Waits(_)) => return None,
                Err(_) => {
                    self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                    return None;
                }
            }
        }
        Some(out)
    }

    /// Hold this device's sends on `g` and tell the host once per group and
    /// start (CC v1.0-rc23-pre16 5.1, the narrowed second start).
    async fn starts_forked(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        cause: StartsForkedCause,
    ) -> Result<(), MlsWireError> {
        let key = mark_key(g.group_ref())?;
        let start = self
            .kv
            .get(NS_START, &key)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
            .unwrap_or_default();
        // One tell per group and start, whichever cause comes first (the
        // second start's other Commit is also off this node's line; the text
        // is silent on telling both, so the reading is: once).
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
        let Some(me) = seat_device(rt, &room) else {
            return Ok(());
        };
        let Some(start) = self
            .kv
            .get(NS_START, &mark_key(g.group_ref())?)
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
    async fn settle_forks(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let forks = g.fork_heads().await;
        let gref = g.group_ref().clone();
        let slot = g.slot().to_owned();
        if forks.is_empty() && !g.stranded().await {
            rt.seen.entry(slot).or_default().unreadable.clear();
            return Ok(());
        }
        let me = seat_device(rt, gref.room());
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
        {
            let seen = rt.seen.entry(slot.clone()).or_default();
            for (r, m) in &state.trees {
                seen.line_trees.insert(r.0, m.clone());
            }
            seen.line_vouches.extend(state.vouches.iter().copied());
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
        let mut candidates: Vec<GRowId> = forks.clone();
        if let Some(h) = head {
            candidates.push(h);
        }
        // Until the reading below decides, no branch stands: an answer read
        // before the sibling came says nothing about the fork.
        self.standing.wait_for(&candidates);
        if !lines.unreadable.is_empty() {
            // A sibling line this node cannot state: its reading lacks that
            // line, so it decides nothing (its own branch would read as the
            // only head). Whether the line moved on without it is read from
            // rows alone ([`Self::tell_moved_on`]).
            return Ok(());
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
                    self.out_of_the_tree(rt, gref, now_world).await?;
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
    /// applied is not told. It changes no group state, and this device asks for
    /// nothing by itself: the reading is from rows alone, which any member can
    /// make up. The host asks ([`Self::ask_again`]) where it finds it true.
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
            // An ask withdraws the vouch for the whole room, its chat group
            // included: a call that cannot be followed is its host's to leave.
            if gref.call().is_none() {
                Self::want_ask(rt, gref.room());
            }
            self.bump(MLS_REJOIN_REQUESTED);
            rt.events.push(MlsOut::RejoinRequested {
                group: gref.clone(),
            });
        }
    }

    /// This device cannot follow the room's line: it asks to be added again
    /// where it holds its seat (CC 5.1), on this round or a later one.
    fn want_ask(rt: &mut Rt, room: &str) {
        if let Some(r) = rt.rooms.get_mut(room) {
            r.ends.ask_wanted = r.ask.is_none();
        }
    }

    /// The vouch row a presentation is of (mapped once through the store).
    /// The vouches of the tree a Welcome joins, presented with it. A device
    /// that holds no group of the room yet presents none of its own, and a
    /// tree with no vouch presented stands on nothing: the Welcome would not
    /// count (a joiner in a private room it was invited into).
    async fn present_joined(
        &self,
        rt: &mut Rt,
        candidate: &crate::rooms::mls::group::JoinCandidate,
        state: &mut MlsState,
    ) -> Option<WelcomeRead> {
        let tree = candidate.joined_tree();
        let leaves = tree.len();
        let presented = candidate.joined_presentations();
        // A leaf the door has not read yet is named by a digest of its bytes,
        // not by its key: judged over that name, the joiner is in no tree and
        // the Welcome would be refused for good. The door reads it between
        // passes, so the Welcome waits.
        let mut unmapped = leaves.saturating_sub(presented.len())
            + tree
                .iter()
                .filter(|d| d.starts_with(UNVERIFIED_LEAF))
                .count();
        for p in presented {
            let row = match self.vouch_row_of(rt, &p).await {
                Some(r) => Some(r),
                // A presentation carries its opening beside the statement: the
                // row is the bare statement's.
                None => match crate::store_port::mls::split_presentation(p.as_bytes()) {
                    Some((bare, _)) => self.store.id_of(&bare).await.ok().flatten().map(|(_, r)| r),
                    None => None,
                },
            };
            match row {
                Some(r) => {
                    state.vouches.insert(r);
                }
                None => unmapped += 1,
            }
        }
        tracing::info!(
            leaves,
            vouches = state.vouches.len(),
            unmapped,
            tree = ?tree,
            vouch_rows = ?state.vouches.iter().map(|r| hex::encode(&r.0[..4])).collect::<Vec<_>>(),
            trees = state.trees.len(),
            me = ?state.me,
            "mls: a Welcome's tree is presented with its vouches"
        );
        // A leaf whose vouch row cannot be named yet: judged once it can,
        // never refused for it.
        (unmapped > 0).then(|| {
            self.bump(MLS_WELCOME_VOUCH_UNNAMED);
            WelcomeRead::Later(Some(MLS_WELCOME_WAITS_LEAF))
        })
    }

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
    async fn ingest_welcomes(&self, rt: &mut Rt, targets: &[GroupRef], now_world: u64) {
        // The members this device is of, with the groups among `targets` it does
        // not hold yet, or holds and cannot follow: stranded, asked to
        // rejoin, or no longer a member of (removed). A Welcome is what
        // brings those back; a group this node follows reads none.
        // Every device of a member is sent its Welcomes under the member's name
        // (CC 5.4.4), each sealed to its own KeyPackage's key: one that does
        // not open is another device's, and concludes nothing here.
        let mut by_member: BTreeMap<String, Vec<GroupRef>> = BTreeMap::new();
        for gref in targets {
            let room = gref.room();
            if let Ok(Some(held)) = self.groups.open_existing(gref).await {
                if !Self::replaceable(rt, room, &held).await {
                    continue;
                }
            }
            if let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.as_ref()) {
                by_member
                    .entry(seat.signer.pen().iss)
                    .or_default()
                    .push(gref.clone());
            }
        }
        if by_member.is_empty() {
            return;
        }
        // What this read lists: the in-memory seen set keeps only those (a
        // row read again later is answered by its persisted mark).
        let mut listed: HashSet<RowId> = HashSet::new();
        for (me, targets) in by_member {
            let read = self.store.mls_welcomes_unread(&me, &rt.welcomes_seen).await;
            let Ok((all, unread)) = read else {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                continue;
            };
            listed.extend(all);
            let mut fresh = Vec::new();
            for w in unread {
                if rt.welcomes_seen.contains(&w.row) || w.joiner != me {
                    continue;
                }
                if self.welcome_done(&w.row).await {
                    rt.welcomes_seen.insert(w.row);
                    continue;
                }
                fresh.push(w);
            }
            let mut joined: HashSet<GroupRef> = HashSet::new();
            for (w, start_in) in self.window_order(rt, &me, &targets, fresh).await {
                // A second start in a group this read joined: left an unread
                // row, nothing kept for it (CC pre16 5.1, the window case).
                if let Some(gref) = start_in.as_ref().filter(|g| joined.contains(*g)) {
                    self.second_start(rt, gref).await;
                    continue;
                }
                let read = self.open_welcome(rt, &me, &targets, &w, now_world).await;
                if matches!(
                    read,
                    WelcomeRead::NotApplied | WelcomeRead::Refused | WelcomeRead::Unopened
                ) {
                    for room in targets.iter().filter(|g| g.call().is_none()) {
                        let room = room.room();
                        if let Some(r) = rt.rooms.get_mut(room).filter(|r| r.ask.is_some()) {
                            r.ask_welcome_failed.insert(w.commit);
                        }
                    }
                }
                match read {
                    WelcomeRead::Joined => {
                        rt.welcomes_seen.insert(w.row);
                        // It was added from one of its packages.
                        for g in &targets {
                            if let Some(r) = rt.rooms.get_mut(g.room()) {
                                r.pool_full = None;
                            }
                        }
                        joined.extend(start_in);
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
    /// `prev`, (c) else the store's order. Each is returned with the group it
    /// starts in (none: it gives no start, or the read was of one Welcome).
    async fn window_order(
        &self,
        rt: &mut Rt,
        me: &str,
        targets: &[GroupRef],
        fresh: Vec<crate::store_port::mls::WelcomeRow>,
    ) -> Vec<(crate::store_port::mls::WelcomeRow, Option<GroupRef>)> {
        if fresh.len() < 2 {
            return fresh.into_iter().map(|w| (w, None)).collect();
        }
        let mut keyed = Vec::with_capacity(fresh.len());
        for (i, w) in fresh.into_iter().enumerate() {
            let key = self.start_key(rt, me, targets, &w).await;
            keyed.push((w, i, key));
        }
        keyed.sort_by_key(|(_, i, k)| match k {
            Some((_, held, named)) => (0u8, !*held, !*named, *i),
            None => (1u8, false, false, *i),
        });
        keyed
            .into_iter()
            .map(|(w, _, k)| (w, k.map(|(gref, ..)| gref)))
            .collect()
    }

    /// Where the Welcome `w` gives this node a start: its group, whether this
    /// node holds the rows its cited Commit names in `prev`/`further_prev`,
    /// and whether a held Commit by another committer names that Commit in
    /// `prev`.
    async fn start_key(
        &self,
        rt: &mut Rt,
        me: &str,
        targets: &[GroupRef],
        w: &crate::store_port::mls::WelcomeRow,
    ) -> Option<(GroupRef, bool, bool)> {
        for gref in targets {
            let room = gref.room();
            let gid = gref.group_id().ok()?;
            let seat = rt.rooms.get(room).and_then(|r| r.seat.clone())?;
            let Ok(mls) = unwrap_welcome(&seat.welcome_secret, &gid, me, &w.commit.0, &w.message)
            else {
                continue;
            };
            let Cited::Row(cited, missing, named) = self.cited_commit(gref, &w.commit).await else {
                return None;
            };
            let RowParty::Is(committer) = self.party_at(&cited.row).await else {
                return None;
            };
            // The cited Commit's tree, as the Welcome states it (a tree not
            // stated does not stand, Kernel 0.6.22): staged without counting,
            // as the Welcome is read once, in `open_welcome`.
            let tree = self.staged_tree(gref, room, &mls, w, &committer).await?;
            let mut state = self.room_state(rt, room).await;
            state.trees.insert(w.commit, tree);
            let starts = self
                .store
                .mls_welcome_starts(
                    room,
                    gref.persist_selector().ok()?.into(),
                    w,
                    MlsTrees::Stated(&state),
                )
                .await;
            return matches!(starts, Ok(MlsRead::Answer(true)))
                .then(|| (gref.clone(), missing.is_none(), named));
        }
        None
    }

    /// The tree the Welcome `mls` joins at its cited Commit, staged from this
    /// node's key material for `room` through a door that counts nothing,
    /// and dropped. `None`: no material takes it.
    async fn staged_tree(
        &self,
        gref: &GroupRef,
        room: &str,
        mls: &[u8],
        w: &crate::store_port::mls::WelcomeRow,
        committer: &str,
    ) -> Option<Vec<String>> {
        let mut prefix = room.as_bytes().to_vec();
        prefix.push(b'/');
        let materials = self.kv.list(NS_KP, &prefix).await.ok()?;
        for (_, blob) in materials {
            let Some((_, _, rest)) = material_read(&blob) else {
                continue;
            };
            let Ok(material) = key_material_from_bytes(rest) else {
                continue;
            };
            if let Ok(c) = self.groups.stage_join_uncounted(
                gref,
                material,
                mls,
                Some(w.commit.0),
                Some(committer),
            ) {
                return Some(c.joined_tree());
            }
        }
        None
    }

    /// A second start in `gref`, left unread: hold this node's sends on the
    /// group it adopted and tell the host once.
    async fn second_start(&self, rt: &mut Rt, gref: &GroupRef) {
        let r = match self.groups.open_existing(gref).await {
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
    ///
    /// A device that asked to be added again gives its group up by that: its
    /// vouch is withdrawn.
    async fn replaceable(rt: &Rt, room: &str, held: &RoomGroup) -> bool {
        rt.rooms
            .get(room)
            .is_some_and(|r| r.ask.as_ref().is_some_and(|a| a.placed))
            || held.stranded().await
            || !held.is_active().await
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
        let Ok(mark) = mark_key(&gref) else {
            return WelcomeRead::Later(None);
        };
        let Ok(held) = self.groups.open_existing(&gref).await else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        };
        let replace = match &held {
            Some(h) if !Self::replaceable(rt, room, h).await => {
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
        if self.kv.put(NS_JOIN_OWED, &mark, &w.commit.0).await.is_err() {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        }
        let Ok(g) = self.groups.adopt(candidate, replace).await else {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
            return WelcomeRead::Later(None);
        };
        if replace {
            self.bump(MLS_STRANDED_GROUP_REPLACED);
        }
        if let Some(seen) = rt.seen.get_mut(g.slot()) {
            *seen = GroupSeen::default();
        }
        if let Some(r) = rt.rooms.get_mut(room) {
            r.set_left(gref.call(), false);
        }
        if gref.call().is_none() {
            self.ask_over(rt, room).await;
            self.not_lost(rt, room).await;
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
        if self.kv.put(NS_START, &mark, &w.commit.0).await.is_err() {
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

    /// Whether the join row of the group is still to be placed, or can't be read
    /// now. It is the first row a joiner sends in the group: a Commit before it
    /// would have a parent whose own line says nothing of that device.
    pub(super) async fn owes_join_row(&self, g: &RoomGroup) -> bool {
        let Ok(mark) = mark_key(g.group_ref()) else {
            return false;
        };
        !matches!(self.kv.get(NS_JOIN_OWED, &mark).await, Ok(None))
    }

    /// Place the join row this node owes in `room`, if it owes one (CC
    /// v1.0-rc23-pre16 5.1): a fresh KeyPackage naming the Commit the group
    /// `g` was joined from, under `refs.also.cites`. Never an Update Commit.
    /// A mark naming a Commit `g` does not hold is dropped (the adopt it was
    /// written for did not happen); one not placed is kept for next round.
    async fn place_join_row(&self, rt: &mut Rt, room: &str, g: &RoomGroup, now_world: u64) {
        let Ok(mark) = mark_key(g.group_ref()) else {
            return;
        };
        let joined = match self.kv.get(NS_JOIN_OWED, &mark).await {
            Ok(Some(v)) => <[u8; 32]>::try_from(v.as_slice()).ok().map(RowId),
            Ok(None) => return,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return;
            }
        };
        let Some(joined) = joined else {
            let _ = self.kv.delete(NS_JOIN_OWED, &mark).await;
            self.bump(MLS_JOIN_ROW_MARK_DROPPED);
            return;
        };
        if !g.stated_trees().await.contains_key(&joined.0) {
            let _ = self.kv.delete(NS_JOIN_OWED, &mark).await;
            self.bump(MLS_JOIN_ROW_MARK_DROPPED);
            return;
        }
        match self
            .mint_package(rt, room, false, now_world, Some(joined))
            .await
        {
            Ok(_) => {
                if self.kv.delete(NS_JOIN_OWED, &mark).await.is_err() {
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
                    MLS_WELCOME_NOT_BY_COMMITTER | MLS_WELCOME_DOES_NOT_COUNT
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
                    named_by.push(c.device.clone());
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
        let named = named_by.iter().any(|by| *by != c.device);
        Cited::Row(Box::new(c), missing, named)
    }

    /// CC 5.1 / M13 items 2, 3, 5 and 6: whether the Welcome counts is the
    /// Kernel's `welcome_counts`, read through the store over the candidate's
    /// tree (`state`); edge keeps no reading of its own
    /// (CIRISAI/CIRISConstitution#280 Q9). `None` where it counts.
    async fn welcome_not_counted(
        &self,
        w: &crate::store_port::mls::WelcomeRow,
        state: &MlsState,
    ) -> Option<WelcomeRead> {
        match self
            .store
            .mls_welcome_counts(w, MlsTrees::Stated(state))
            .await
        {
            Ok(MlsRead::Answer(true)) => None,
            Ok(MlsRead::Answer(false)) => Some({
                tracing::info!(
                    welcome = %hex::encode(&w.row.0[..4]),
                    commit = %hex::encode(&w.commit.0[..4]),
                    joiner = %w.joiner,
                    trees = ?state
                        .trees
                        .iter()
                        .map(|(r, ks)| (hex::encode(&r.0[..4]), ks.clone()))
                        .collect::<Vec<_>>(),
                    "mls: the store says a Welcome does not count"
                );
                self.welcome_outcome(Outcome::Refused {
                    token: MLS_WELCOME_DOES_NOT_COUNT,
                    again: false,
                })
            }),
            Ok(MlsRead::Waits(_)) => Some(WelcomeRead::Later(Some(MLS_WELCOME_WAITS_COUNT))),
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                Some(WelcomeRead::Later(None))
            }
        }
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
    #[allow(clippy::too_many_lines)] // one Welcome, read top to bottom
    async fn open_welcome(
        &self,
        rt: &mut Rt,
        me: &str,
        targets: &[GroupRef],
        w: &crate::store_port::mls::WelcomeRow,
        now_world: u64,
    ) -> WelcomeRead {
        for gref in targets {
            let (gref, room) = (gref.clone(), gref.room());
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
            if let Err(o) = joiner_concludes(w, &cited) {
                return self.welcome_outcome(o);
            }
            // The party the Welcome and the Commit it cites speak for: one
            // device signed both, so one reading of each is one party, and a
            // row that speaks for no party is refused.
            let mut committer = String::new();
            for r in [&cited.row, &w.row] {
                match self.party_at(r).await {
                    RowParty::Is(p) => committer = p,
                    RowParty::None => return WelcomeRead::Refused,
                    RowParty::Later => {
                        return WelcomeRead::Later(Some(MLS_WELCOME_WAITS_COMMIT));
                    }
                }
            }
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
                        // The door waits on the cited Commit's past (CC pre17:
                        // a row waits for every row its refs name); where the
                        // row it waits on is a `prev`/`further_prev` this node
                        // does not hold, that is the device's wait, by name.
                        Outcome::Waits(_) if unheld_prev.is_some() => {
                            return WelcomeRead::Later(Some(MLS_WELCOME_WAITS_PREV))
                        }
                        o => return self.welcome_outcome(o),
                    },
                };
                // CC pre16 5.1: the Welcome gives this device a start (the one
                // reading, [`StorePort::mls_welcome_starts`]), read once every
                // check has passed and before anything held changes (staging
                // changes nothing). "No start" keeps the row unread and the group
                // untouched; it is read again as rows arrive. The cited Commit's
                // tree is the staged candidate's, stated for it (a tree not
                // stated does not stand, Kernel 0.6.22 `Stands::core`).
                let mut state = self.room_state(rt, room).await;
                state.trees.insert(w.commit, candidate.joined_tree());
                if let Some(wait) = self.present_joined(rt, &candidate, &mut state).await {
                    return wait;
                }
                if let Some(read) = self.welcome_not_counted(w, &state).await {
                    return read;
                }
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

    /// Whether a roster head of the room is known; a Commit waits for one (counted
    /// once). Which it names is [`Self::plan_heads`]'s.
    fn knows_roster(&self, rt: &mut Rt, room: &str) -> bool {
        let Some(r) = rt.rooms.get_mut(room) else {
            return false;
        };
        let known = r.roster.is_some();
        if !known && r.told_waits.insert(MLS_COMMIT_WAITS_ROSTER_HEAD) {
            self.bump(MLS_COMMIT_WAITS_ROSTER_HEAD);
        }
        known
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
        let leaves: HashSet<String> = g.leaves().await.into_iter().map(|l| l.member).collect();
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
        let Some(plan) = self
            .plan_commit(rt, g, Vec::new(), true, now, now_world)
            .await?
        else {
            return Ok(());
        };
        let want = Want {
            members: still.clone(),
            renew: None,
        };
        if !self.commit_planned(rt, g, want, plan, now_world).await? {
            return Ok(());
        }
        for _ in &still {
            self.bump(MLS_REMOVAL_COALESCED);
        }
        let r = rt.rooms.get_mut(&room).expect("present");
        r.removals.clear();
        r.removal = None;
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
        let leaves: HashSet<String> = g.leaves().await.into_iter().map(|l| l.member).collect();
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
            if !self.knows_roster(rt, &room) {
                return Ok(());
            }
            match self.pick_package(rt, g, &member, None).await {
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
                    let add = Added {
                        member: member.clone(),
                        k,
                        kp,
                        key,
                    };
                    if self.add_now(rt, g, add, now, now_world).await? {
                        if let Some(r) = rt.rooms.get_mut(&room) {
                            r.joins.remove(&member);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Commit the Add of one picked package. `false`: no Commit was made, and
    /// the Add stays owed.
    async fn add_now(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        add: Added,
        now: u64,
        now_world: u64,
    ) -> Result<bool, MlsWireError> {
        let room = g.room_id().to_owned();
        let (member, device) = (add.member.clone(), add.k.device.clone());
        match self
            .plan_commit(rt, g, vec![add], true, now, now_world)
            .await?
        {
            Some(plan) if plan.left_out.contains(&device) => {
                // Only a roster change helps: no timer asks again.
                if let Some(r) = rt.rooms.get_mut(&room) {
                    if let Some(j) = r.joins.get_mut(&member) {
                        j.waited = true;
                    }
                }
                Ok(false)
            }
            Some(plan) => {
                self.commit_planned(rt, g, Want::default(), plan, now_world)
                    .await
            }
            None => Ok(false),
        }
    }

    /// The re-adds the host asked for: pick a package of the device (both
    /// checks at use), commit the stale leaf's removal and add, place it.
    async fn readds_now(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now: u64,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        // Each device with a leaf here, and the member it is a device of.
        let leaves: HashMap<String, String> = g
            .leaves()
            .await
            .into_iter()
            .map(|l| (l.device, l.member))
            .collect();
        let asked: Vec<(String, String)> = match rt.rooms.get_mut(&room) {
            Some(r) => {
                // A device with no leaf here has nothing to re-add.
                r.readds.retain(|d, _| leaves.contains_key(d));
                r.readds
                    .keys()
                    .filter_map(|d| leaves.get(d).map(|m| (d.clone(), m.clone())))
                    .collect()
            }
            None => return Ok(()),
        };
        for (device, member) in asked {
            if !self.knows_roster(rt, &room) {
                return Ok(());
            }
            match self.pick_package(rt, g, &member, Some(&device)).await {
                Pick::Wait => {
                    if let Some(p) = rt
                        .rooms
                        .get_mut(&room)
                        .and_then(|r| r.readds.get_mut(&device))
                    {
                        p.waited = true;
                    }
                }
                Pick::NoneUsable => {
                    let told = rt
                        .rooms
                        .get_mut(&room)
                        .and_then(|r| r.readds.get_mut(&device))
                        .is_some_and(|p| std::mem::replace(&mut p.told_no_package, true));
                    if !told {
                        self.bump(MLS_ADD_NO_USABLE_KEY_PACKAGE);
                        rt.events.push(MlsOut::KeyPackagesWanted {
                            room: room.clone(),
                            member: member.clone(),
                        });
                    }
                }
                Pick::Use(used) => {
                    let (k, kp, key) = *used;
                    let add = Added {
                        member: member.clone(),
                        k,
                        kp,
                        key,
                    };
                    if self.add_now(rt, g, add, now, now_world).await? {
                        if let Some(r) = rt.rooms.get_mut(&room) {
                            r.readds.remove(&device);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn renew_if_due(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now: u64,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(leaf) = rt.rooms.get(&room).and_then(|r| r.leaf.clone()) else {
            return Ok(());
        };
        if now_world < leaf.half() {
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
        if !self.knows_roster(rt, &room) {
            return Ok(());
        }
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
        // Nor until the store says whose vouch has ended for it.
        let Some(plan) = self
            .plan_commit(rt, g, Vec::new(), true, now, now_world)
            .await?
        else {
            return Ok(());
        };
        if self.own_leaf_over(rt, &room, &plan, true) {
            return Ok(());
        }
        let seat = rt
            .rooms
            .get(&room)
            .and_then(|r| r.seat.clone())
            .ok_or(MlsWireError::NoSeat)?;
        // A fresh leaf kept from a failed try is used while its own half term
        // has not come.
        let kept = rt
            .rooms
            .get_mut(&room)
            .and_then(|r| r.fresh_leaf.take())
            .filter(|l| now_world < l.half());
        let fresh = match kept {
            Some(f) => f,
            None => self.mint_leaf(rt, &room, &seat, now_world).await?,
        };
        let want = Want {
            members: Vec::new(),
            renew: Some(fresh.clone()),
        };
        let made = self.commit_planned(rt, g, want, plan, now_world).await;
        if !matches!(made, Ok(true)) {
            let r = rt.rooms.get_mut(&room);
            let taken = r.as_ref().is_some_and(|r| {
                r.leaf
                    .as_ref()
                    .is_some_and(|l| l.vouch_row == fresh.vouch_row)
            });
            if let Some(r) = r.filter(|_| !taken) {
                r.fresh_leaf = Some(fresh);
                if made.is_err() {
                    let step = r.renew_retry.map_or(RENEW_RETRY_MIN_MS, |(_, s)| {
                        s.saturating_mul(2).min(RENEW_RETRY_MAX_MS)
                    });
                    r.renew_retry = Some((now_world.saturating_add(step), step));
                    self.bump(MLS_VOUCH_RENEWAL_FAILED);
                }
            }
            return made.map(|_| ());
        }
        if let Some(r) = rt.rooms.get_mut(&room) {
            r.renew_retry = None;
            r.told_waits.remove(MLS_VOUCH_RENEWAL_WAITS_HEAD);
        }
        self.bump(MLS_VOUCH_RENEWED);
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
    /// a put that waited). `true`: the group is dropped ([`Self::lose_group`]).
    /// It owed a Commit whose record does not read, and nothing else says what
    /// that row must state, so the group could never make another. A call's group
    /// is kept: its other members commit, and the room's chat group is another.
    async fn replay(&self, rt: &mut Rt, g: &RoomGroup, now_world: u64) -> bool {
        let Ok(list) = self.kv.list(NS_INTENT, g.slot().as_bytes()).await else {
            return false;
        };
        let mut unreadable = false;
        let mut read: HashSet<u64> = HashSet::new();
        for (k, v) in list {
            let Ok(intent) = serde_json::from_slice::<Intent>(&v) else {
                if self.keep_unread(NS_INTENT, &k, &v).await.is_err() {
                    self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                    return false;
                }
                let _ = self.kv.delete(NS_INTENT, &k).await;
                unreadable = true;
                continue;
            };
            read.insert(intent.epoch);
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
        let orphan = unreadable
            && g.unplaced_commits()
                .await
                .iter()
                .any(|c| !read.contains(&c.epoch()));
        orphan
            && g.group_ref().call().is_none()
            && self
                .lose_group(rt, g.group_ref().room(), "an owed Commit's record")
                .await
                .is_ok()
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
            self.place_commit(rt, g, intent, rc, &seat).await?;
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
                        voice: seat.voice,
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
                further_heads: intent
                    .further_heads
                    .iter()
                    .map(|h| row_of_hex(h))
                    .collect::<Result<_, _>>()?,
                prev: rc.prev().map(RowId),
                further_prev: rc.further_prev().iter().copied().map(RowId).collect(),
                spends: intent
                    .spends
                    .iter()
                    .map(|s| row_of_hex(s))
                    .collect::<Result<_, _>>()?,
                follows: intent
                    .follows
                    .iter()
                    .map(|s| row_of_hex(s))
                    .collect::<Result<_, _>>()?,
                group: gref.group_id()?,
                call: gref.call_id(),
                voice: seat.voice,
                asserted_at_ms: intent.at,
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

    /// The rows this node's groups write are told to `sessions` at once
    /// ([`MlsRows::tell`]).
    pub fn tell_rows(&self, sessions: tokio::sync::broadcast::Sender<crate::store_port::NewRow>) {
        self.rows.tell(sessions);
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
/// Whether this node is seated in `room` by a room key (a private room).
fn seated_private(rt: &Rt, room: &str) -> bool {
    rt.rooms
        .get(room)
        .and_then(|r| r.seat.as_ref())
        .is_some_and(|s| matches!(s.voice, MlsVoice::Private(_)))
}

/// The device this node is in `room` (its seat's signing key), where it is
/// seated: what a tree, a Commit's signer and a Welcome's joiner are compared
/// with.
fn seat_device(rt: &Rt, room: &str) -> Option<String> {
    rt.rooms
        .get(room)
        .and_then(|r| r.seat.as_ref())
        .map(|s| s.signer.pen().device)
}

/// CC v1.0-rc23-pre16 5.1, the narrowed second start's foreign-line cause:
/// whether `rows` hold a Commit by a device other than `me` that this node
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
        c.device != me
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
/// the cited one stood. Read before any key material is used.
///
/// Each item is one arm, so none is forgotten. Items (2), (3), (5) and (6)
/// are the Kernel's `welcome_counts`, read through the store in
/// `open_welcome` over the candidate's tree; (4) and (7) are the leaf door's, run on
/// the candidate in [`JoinCandidate::stage`](crate::rooms::mls::group::JoinCandidate).
#[allow(clippy::match_same_arms)] // one arm per CC M13 item, so none is forgotten
fn joiner_concludes(
    w: &crate::store_port::mls::WelcomeRow,
    cited: &CommitRow,
) -> Result<(), Outcome> {
    for item in JoinerItem::ALL {
        match item {
            // (1) One cited Commit, held and admitted (the store lists it),
            // whose committer signed the Welcome.
            JoinerItem::CitedBySigner => {
                if cited.device != w.device {
                    return Err(Outcome::Refused {
                        token: MLS_WELCOME_NOT_BY_COMMITTER,
                        again: false,
                    });
                }
            }
            // (2) Its `mls` equals the roster head's and the joiner is seated
            // at that head; (3) it cites the joiner's KeyPackage: the
            // Kernel's `welcome_counts`, read in `open_welcome` once the
            // candidate's tree is known.
            JoinerItem::SeatedAtHead | JoinerItem::CitesPackage => {}
            // (4) The GroupInfo's signer leaf is that committer's vouched leaf:
            // the leaf door on the candidate, member = the committer.
            // (7) Every leaf of the joined tree has a vouch in force for the
            // room: the leaf door on every leaf of the candidate.
            JoinerItem::SignerLeafVouched | JoinerItem::EveryLeafVouched => {}
            // (5) The group id and suite are the ones the Commit's `mls`
            // derives: the candidate's id against the room's (the door) and
            // the store's `welcome_counts`. (6) No removed leaf, and none
            // whose vouch's end is in the Commit's past: `welcome_counts`,
            // and the door over every leaf read at the cited Commit (item 7).
            JoinerItem::GroupAndSuite | JoinerItem::NoRemovedOrEndedLeaf => {}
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
///   row not held asks for nothing;
/// - the group's first Commit, reached with nothing applied on the way: yes.
///   The line forked before this node joined, and it never held the fork
///   point's state (CC 5.1, "A reader's start": it reads that the line moved
///   on, and asks to be added again).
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
    true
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

/// How long a call waited for its next key, and on what: on the row, which came at the
/// earliest when the round before this one began, or on this node's work (#1278).
fn log_call_commit(row: RowId, listed: Duration, round: Option<(Instant, Duration)>) {
    let (began, before) = round.unwrap_or_else(|| (Instant::now(), Duration::ZERO));
    tracing::info!(
        commit = %hex::encode(&row.0[..4]),
        listed_ms = listed.as_millis(),
        round_ms = began.elapsed().as_millis(),
        round_before_ms = before.as_millis(),
        "mls: a call's Commit is applied"
    );
}

/// Why a Commit row's message is not of the group its row states (CC 5.1
/// P5:93), counted under the token returned: the group id in the message is
/// not the one the row's `mls.gen`, `call` and room derive (the store lists a
/// row under that group), or the row's suite is not the group's.
fn row_disagrees(c: &CommitRow, gref: &GroupRef, group_id: &[u8; 32]) -> Option<&'static str> {
    if !crate::rooms::mls::rows::commit_group_matches(&c.message, group_id) {
        return Some(crate::store_port::mls::MLS_COMMIT_GROUP_MISMATCH);
    }
    if c.suite.is_some_and(|s| s != gref.suite()) {
        return Some(crate::store_port::mls::MLS_COMMIT_SUITE_MISMATCH);
    }
    None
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
        RoomGroupError::AddNotCited => {
            Outcome::NotApplied(crate::rooms::mls::group::MLS_COMMIT_ADD_NOT_CITED)
        }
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
