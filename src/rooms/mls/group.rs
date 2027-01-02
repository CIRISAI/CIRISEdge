//! The persistent per-room MLS group (lifted from `src/mls/cohort_group.rs`,
//! 138f5afa, CIRISEdge#499 and its successors).
//!
//! A room's MLS group yields a real RFC 9420 §8.5 `exporter_secret` bound to an
//! actual roster, and it must **outlive the process**: a node that restarts and
//! cannot reload its group has silently lost the ability to read its own room.
//!
//! This file is a pure state machine over openmls and a
//! [`RoomState`]: nothing here touches a transport, the
//! storage engine, or a signed row. Every outbound action of the old code ("send
//! this Welcome to that member", "place this Commit") is a returned value: a
//! [`RoomCommit`], or the [`Artifact`]s it unpacks into, for the caller to
//! dispatch.
//!
//! # Why a snapshot, and NOT `StorageProvider` (CIRISEdge#217)
//!
//! openmls's [`openmls_traits::storage::StorageProvider`] is ~45 **synchronous**
//! methods; the state store is **async**. Bridging sync-over-async means
//! `block_on` inside an async context, this repo's documented "no reactor
//! running" panic class. So: keep openmls's own in-memory storage (the
//! `MemoryStorage` inside [`openmls_libcrux_crypto::Provider`]) and **snapshot
//! its whole key/value map** into the store's group-state slot. Reload is the
//! mirror image: read the blob, restore the map into a fresh provider, and let
//! [`openmls::prelude::MlsGroup::load`] reconstruct the group purely from
//! storage reads. `MemoryStorage::serialize` is `#[cfg(feature = "test-utils")]`,
//! so this module carries its own versioned, length-prefixed codec
//! ([`SNAPSHOT_MAGIC`] / [`SNAPSHOT_VERSION`]); the version byte turns a future
//! format change into a loud [`RoomGroupError::SnapshotVersion`] instead of a
//! garbage load.
//!
//! # The ordering invariant that must not be gotten wrong
//!
//! **merge -> snapshot+persist -> THEN emit Commit/Welcome.**
//!
//! If an epoch were advertised before it was persisted, a crash in that window
//! would leave peers at epoch N while durable state is at N-1, and MLS has no
//! way to re-derive N without the commit secrets just lost. The group would
//! never commit again.
//!
//! This module enforces the ordering **structurally**: the Commit/Welcome bytes
//! are returned inside a [`RoomCommit`] whose fields are private and whose only
//! construction site is inside `RoomGroupInner::persist_and_seal`, after the
//! durable write succeeded. A persist failure returns `Err` and the caller never
//! sees the Commit. The persist is itself crash-ordered: the epoch-N snapshot,
//! the ledger and the join map are written **before** the head pointer moves to N.
//!
//! # Single writer per process, branches across the mesh
//!
//! Within one process every mutating method takes an async mutex and
//! [`RoomGroups`] hands out clones of the *same* [`RoomGroup`] handle per
//! group.
//!
//! Across nodes there is no lock, and **nothing ranks two Commits** (CC 5.1: not
//! by instant, arrival or digest). A Commit is identified by the row that carries
//! it ([`RowId`]) and names the row it extends (`prev`). A Commit that extends
//! this node's head applies; one that extends an earlier Commit is a *sibling*,
//! recorded in a bounded fork table and applied to nothing; one that extends a row
//! this node has not applied is held. Which branch STANDS is the kernel's reading,
//! brought in through the [`Standing`] port ([`RoomGroup::resolve_forks`]); the
//! group only keeps the fork point's snapshot until a deciding Commit stands.
//!
//! # Local state at rest
//!
//! The epoch ledger is serialised with `serde_json` into the state store. It is
//! local state: it never leaves the node and no peer parses it, so the rule against JSON
//! in what two nodes must agree on does not reach it.
//!
//! # Cut from the old tree
//!
//! The `CohortScope` / scope-lifecycle / addressing ties; the `EdgeMetrics`
//! counter on a failed refresh (the failure is still logged once per cause); the
//! upgrade backfill of a join map for groups persisted before it existed, and the
//! `#[serde(default)]` reads of older ledgers; the engine opener. See the REPORT.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, PoisonError};

use chrono::{DateTime, Utc};
use openmls::prelude::{
    ContentType, CredentialWithKey, KeyPackage, KeyPackageBundle, LeafNodeIndex,
    LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsMessageIn, MlsMessageOut,
    ProcessedMessageContent, ProtocolMessage, Sender, StagedCommit,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as LibcruxProvider;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use tokio::sync::Mutex;
use zeroize::Zeroize;

#[cfg(test)]
use super::super::store::MemoryRoomStateStore;
use super::ids::GroupRef;
use super::leaf::{
    check_leaf, credential_for, presentation_of, DoorAt, DoorGroup, DoorRead, LeafDoorPort,
    LeafPresentation, LeafWho, MLS_GROUP_NOT_OF_ROOM,
};
use super::state::{RoomState, RoomStateError};
use super::{crypto_panic, CIPHERSUITE, CIPHERSUITE_ID};
use ciris_crypto::stream_dek::STREAM_DEK_LABEL;
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;

/// The start of the name a leaf the door has not read is given: a digest of
/// its bytes follows. Never a key reference, so it seats nobody.
pub const UNVERIFIED_LEAF: &str = "unverified:";

/// The openmls storage type backing [`LibcruxProvider`]. Named
/// through the trait so this module does not need a direct
/// `openmls_memory_storage` dependency line in `Cargo.toml` (the
/// concrete type is `openmls_memory_storage::MemoryStorage`, whose
/// `values: RwLock<HashMap<Vec<u8>, Vec<u8>>>` field is public — that
/// public field is the whole reason the snapshot approach works).
type MemStorage = <LibcruxProvider as OpenMlsProvider>::StorageProvider;

// The exporter labels for cohort secrets are NOT defined here. They are
// CIRISVerify's (`RECORD_EXPORTER_LABEL` / `DESTINATION_EXPORTER_LABEL`,
// v13.5.0), re-exported through `ciris_crypto::scope_privacy` and used
// verbatim — a label is a cross-impl wire fact, and an edge-local one
// would put two owners on it. This module previously defined its own
// `COHORT_SECRET_LABEL`; it was retired when verify settled the family.

// `STREAM_DEK_LABEL` (`ciris-stream-dek/v1`, CC 5.1) is CIRISVerify's
// (`ciris_crypto::stream_dek`): the exporter label and the HKDF info tag are
// one label with one owner.

/// Length of a [`RoomSecret`], in bytes.
pub const ROOM_SECRET_LEN: usize = 32;

/// Magic prefix on every snapshot blob. Lets a wrong-slot read fail
/// loudly instead of being parsed as a truncated map.
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"CIRISMLS";

/// Snapshot format version. Bump on any wire-breaking change to
/// `encode_snapshot`; `decode_snapshot` refuses anything it does
/// not recognise (CIRISEdge#499 — a garbage load of MLS state is
/// worse than a loud refusal, because a partially-decoded group can
/// still *appear* to work until the first commit).
pub const SNAPSHOT_VERSION: u8 = 0x01;

/// Reserved epoch slot holding the *head pointer* — the epoch number
/// whose snapshot is current.
///
/// [`RoomState`] exposes get/put/delete keyed by
/// `(room_id, epoch)` with no list or scan, so "which epoch is
/// current?" needs a well-known slot. `u64::MAX` is that slot: a real
/// MLS group would need 2^64 commits to collide with it, and
/// [`RoomGroupInner::persist_and_seal`] refuses the collision
/// explicitly rather than trusting the arithmetic.
const HEAD_SLOT: u64 = u64::MAX;

/// Reserved slot for the commit ledger: the Commits this node applied (row id,
/// epoch, `prev`), its fork table and its outbox. Written beside every snapshot,
/// BEFORE the head pointer moves, so a restart sees the same head row its peers
/// were told.
const LEDGER_SLOT: u64 = u64::MAX - 1;

/// Version byte on the head-pointer value (independent of
/// [`SNAPSHOT_VERSION`]: the pointer encoding can change without the
/// snapshot encoding changing, and vice versa).
const HEAD_VERSION: u8 = 0x01;

/// Default number of epochs retained in the KV.
///
/// Each commit rewrites the *whole* snapshot blob under a new epoch
/// key, so without a bound the sealed KV grows without limit — one
/// full copy of group state per commit, forever. A small window is
/// kept rather than exactly one because the crash-ordered persist
/// (snapshot-then-head) needs the previous epoch to still be there if
/// a crash lands between the two writes, and because §3.5
/// `rotate-forward` semantics want a short tail, not an instant
/// horizon.
pub const DEFAULT_RETAINED_EPOCHS: u64 = 4;

/// Bound on the out-of-order hold buffer in
/// [`RoomGroup::apply_remote_commit`]: how many future-epoch
/// commits are held while their predecessors are still in flight.
///
/// Commits fan out over a transport with no ordering guarantee, so a
/// laggard can legitimately see e+2 before e+1 — but never more than
/// a handful of epochs ahead, because every commit is authored by a
/// member that itself had to reach the previous epoch first. Beyond
/// this cap the lowest-epoch held commit is dropped, loudly: a mesh
/// that overflows it is partitioned or hostile, not merely slow.
pub const MAX_HELD_COMMITS: usize = 8;

/// Hard ceiling on a decoded snapshot's entry count. Purely a
/// decode-side DoS guard: the blob comes out of our own sealed KV, so
/// a hostile value implies the KV was already compromised, but a
/// length-prefixed codec should never trust a length field to size an
/// allocation (cf. the CIRISEdge#473 reassembler byte-budget finding).
const MAX_SNAPSHOT_ENTRIES: u32 = 1 << 20;

/// Hard ceiling on any single snapshot key or value, in bytes. Same
/// rationale as [`MAX_SNAPSHOT_ENTRIES`].
const MAX_SNAPSHOT_FIELD: u32 = 1 << 26; // 64 MiB

// ─── Errors ─────────────────────────────────────────────────────────

/// Errors from the persistent cohort-group surface.
#[derive(Debug, thiserror::Error)]
pub enum RoomGroupError {
    /// Sealed-KV read/write fault, or a codec fault inside
    /// [`RoomState`].
    #[error("room group state store: {0}")]
    Store(#[from] RoomStateError),
    /// The snapshot blob did not begin with [`SNAPSHOT_MAGIC`].
    #[error("room group snapshot: bad magic (slot does not hold an MLS snapshot)")]
    SnapshotMagic,
    /// The snapshot blob carried a version byte this build does not
    /// understand. Loud by design — see [`SNAPSHOT_VERSION`].
    #[error("room group snapshot: unsupported format version {0:#04x} (this build reads {SNAPSHOT_VERSION:#04x})")]
    SnapshotVersion(u8),
    /// The snapshot blob was truncated, over-long, or declared a
    /// length that exceeds the decode budget.
    #[error("room group snapshot: malformed ({0})")]
    SnapshotMalformed(String),
    /// The head pointer slot held something unreadable.
    #[error("room group head pointer: malformed ({0})")]
    HeadMalformed(String),
    /// The head pointer named an epoch whose snapshot is missing —
    /// either the retention window pruned too aggressively or the KV
    /// lost a write. Fail-closed: we do NOT silently fall back to an
    /// older epoch, because a silently-rewound group re-uses epoch
    /// numbers its peers have already seen.
    #[error("room group: head points at epoch {0} but no snapshot is stored for it")]
    HeadDangling(u64),
    /// [`MlsGroup::load`] returned `None` — the restored storage map
    /// did not contain a group under the expected group id.
    #[error("room group: snapshot restored but no MLS group found for room {0:?}")]
    GroupMissing(String),
    /// The group's own signature key pair was not recoverable from
    /// the restored storage. Without it the group can never commit
    /// again, so this is fatal rather than degraded.
    #[error("room group: signature key pair not recoverable from snapshot for room {0:?}")]
    SignerMissing(String),
    /// The 0x004D ciphersuite is unavailable in this openmls build.
    /// Should be impossible at 0.8.1 (X-Wing ships unconditionally);
    /// the gate exists so a future re-pin behind a feature flag has a
    /// clean failure mode.
    #[error("MLS ciphersuite 0x004D (X-Wing) is not available in this openmls build")]
    CiphersuiteNotAvailable,
    /// A `KeyPackage` offered to [`RoomGroup::add_member`] was
    /// minted under a different ciphersuite. Refused before the
    /// roster is touched.
    #[error("key package for {key_id:?} uses ciphersuite {got:#06x}, room groups require {CIPHERSUITE_ID:#06x}")]
    CiphersuiteMismatch {
        /// The CIRIS `key_id` the key package was offered for.
        key_id: String,
        /// The ciphersuite the offered key package actually carries.
        got: u16,
    },
    /// Group creation failed inside openmls.
    #[error("MLS room group creation failed: {0}")]
    CreateFailed(String),
    /// An Add commit failed.
    #[error("MLS room Add commit failed: {0}")]
    AddFailed(String),
    /// A Remove commit failed.
    #[error("MLS room Remove commit failed: {0}")]
    RemoveFailed(String),
    /// A self-update (rotate) commit failed.
    #[error("MLS room rotate failed: {0}")]
    RotateFailed(String),
    /// `process_message` / `merge_staged_commit` failed on a remote
    /// commit.
    #[error("MLS room remote commit apply failed: {0}")]
    ApplyFailed(String),
    /// Wire bytes did not decode as an MLS message.
    #[error("MLS wire decode failed: {0}")]
    WireDecodeFailed(String),
    /// The bytes handed to [`RoomGroup::apply_remote_commit`]
    /// decoded as MLS but were not a Commit.
    #[error("expected a Commit message, got a different MLS content type")]
    NotACommit,
    /// A member lookup by `key_id` found nothing.
    #[error("member not found in room group: {0}")]
    MemberNotFound(String),
    /// KeyPackage minting failed, or a received KeyPackage was refused
    /// (validation, or a key length the 0x004D suite cannot hold).
    #[error("MLS KeyPackage build failed: {0}")]
    KeyPackageBuildFailed(String),
    /// openmls panicked inside its crypto provider and the panic was
    /// contained (CIRISEdge#822: `libcrux-kem` 0.0.7 panics on a short
    /// X-Wing key, RUSTSEC-2026-0330/0331). The message carries the panic
    /// text and whether the group was restored to its pre-operation state;
    /// see `super::crypto_panic`.
    #[error("MLS crypto panicked (contained): {0}")]
    CryptoPanic(String),
    /// Exporter-secret derivation failed — would indicate corrupted
    /// group state.
    #[error("MLS exporter_secret derivation failed: {0}")]
    ExportFailed(String),
    /// The group reached the reserved `HEAD_SLOT` epoch. Refused
    /// rather than silently overwriting the head pointer with a
    /// snapshot.
    #[error("room group reached the reserved head-pointer epoch {HEAD_SLOT}; refusing to persist")]
    EpochExhausted,
    /// The bytes handed to [`RoomGroup::join`] decoded as MLS but
    /// were not a Welcome.
    /// The Commit this node would extend is one it authored and has not been
    /// told the row of ([`RoomGroup::mark_placed`]), or a join not yet told the
    /// row it cites ([`RoomGroup::joined_at`]): the next Commit has no `prev` to
    /// name until the host says which row the head is.
    #[error("room group: the head Commit has no known row yet; place it (mark_placed) first")]
    HeadNotPlaced,
    /// An external commit: pre12 has none (`mls_external_commit_refused`).
    #[error("room group: an external commit is refused (mls_external_commit_refused)")]
    ExternalCommitRefused,
    /// The fork table already holds [`MLS_FORK_TABLE_MAX`] sibling heads
    /// (`mls_commit_fork_table_full`).
    #[error("room group: the fork table is full (mls_commit_fork_table_full)")]
    ForkTableFull,
    /// A sibling's fork point has no snapshot to return to: the Commit it
    /// extends is older than the retained window.
    #[error("room group: no snapshot of the fork point at epoch {0}")]
    ForkPointGone(u64),
    /// The epoch ledger slot did not decode.
    #[error("room group epoch ledger: malformed ({0})")]
    LedgerMalformed(String),
    /// The head names an epoch but the member-join map persisted beside it is
    /// absent: every persist writes both before the head moves.
    #[error("room group: no member-join map stored for room {0:?}")]
    MemberJoinsMissing(String),
    #[error("expected a Welcome message, got a different MLS content type")]
    NotAWelcome,
    /// The room is not a group reference (`group-` and 43 base64url): a room
    /// that is not one has no MLS group.
    #[error("room {0:?} is not a group reference; it has no MLS group")]
    RoomNotAGroupRef(String),
    /// The group's id is neither the id derived for the chat group of the room
    /// a vouch names nor for one of its call groups: a group of no room
    /// (`mls_group_not_of_room`).
    #[error("mls_group_not_of_room")]
    GroupNotOfRoom,
    /// A leaf was refused at the room's door (CC 5.1); nothing was merged. The
    /// token is [`RoomGroupError::token`].
    #[error("leaf refused at the room's door: {}", .0.token())]
    LeafRefused(LeafVouchRefusal),
    /// A leaf's vouch cannot be read yet (a key of its signer's chain is not
    /// held): the leaf is not admitted and not refused; try again when it is.
    #[error("the leaf's vouch is waiting on a key not yet held")]
    LeafWaiting,
    /// The Commit has a vouch's end (a withdrawal) in its causal past and its
    /// tree still carries that vouch's leaf: it does not stand (CC M11″). Not
    /// a refusal; nothing was merged.
    #[error("the Commit's tree carries a leaf whose vouch ended in its past")]
    CarriesEndedLeaf,
    /// An Add in the Commit is no KeyPackage its row cites, byte for byte
    /// (CC 5.1 P5:97, [`MLS_COMMIT_ADD_NOT_CITED`]): the Commit does not
    /// stand. Not a row refusal; nothing was merged.
    #[error("mls_commit_add_not_cited")]
    AddNotCited,
    /// A leaf's credential is not a `basic` credential carrying a presented
    /// vouch: it has none to present.
    #[error("the leaf's credential carries no presented vouch")]
    NoPresentation,
    /// [`StagedWelcome::new_from_welcome`] refused the Welcome — most
    /// often because none of this node's `KeyPackage`s match it (the
    /// Welcome was minted for someone else, or for a KeyPackage this
    /// node has already consumed).
    ///
    /// [`StagedWelcome::new_from_welcome`]: openmls::prelude::StagedWelcome::new_from_welcome
    #[error("MLS room Welcome could not be staged: {0}")]
    WelcomeRejected(String),
    /// The Welcome is cryptographically valid but admits this node to
    /// a group whose id is not the one [`GroupRef::group_id`] derives for
    /// the community being joined.
    ///
    /// Refused BEFORE the group is constructed or persisted. Accepting
    /// it would file another community's group under this
    /// `room_id`'s namespace — and since the exporter context is
    /// the `room_id`, every secret derived afterwards would be
    /// derived under a community this group is not actually for.
    #[error(
        "room Welcome is for MLS group {got:?}, not the group id derived for room \
         {room_id:?} ({expected:?})"
    )]
    WelcomeForDifferentGroup {
        /// The community this join was attempted for.
        room_id: String,
        /// The group id `GroupRef::group_id` derives.
        expected: Vec<u8>,
        /// The group id the Welcome actually admits to.
        got: Vec<u8>,
    },
    /// [`RoomGroup::join`] was called for a community this node
    /// already holds persisted group state for.
    ///
    /// Refused rather than overwritten: a join writes a genesis head
    /// pointer, so proceeding would displace an existing group's head
    /// and strand every snapshot it names. A node that really is being
    /// re-admitted after removal must drop the old state explicitly.
    #[error(
        "room group state already exists for room {0:?} at epoch {1}; \
         refusing to displace it with a join"
    )]
    AlreadyJoined(String, u64),
}

impl RoomGroupError {
    /// Whether a group's KEPT state is what cannot be read: bytes that do not
    /// decode, or a part of the snapshot that is missing. Asking again answers
    /// the same. Never a store that did not answer, nor a leaf the door has
    /// not read yet or refuses: those say nothing about the bytes.
    #[must_use]
    pub fn is_unreadable_state(&self) -> bool {
        matches!(
            self,
            Self::SnapshotMagic
                | Self::SnapshotVersion(_)
                | Self::SnapshotMalformed(_)
                | Self::HeadMalformed(_)
                | Self::HeadDangling(_)
                | Self::GroupMissing(_)
                | Self::SignerMissing(_)
                | Self::LedgerMalformed(_)
                | Self::MemberJoinsMissing(_)
                | Self::Store(RoomStateError::Codec(_))
        ) || matches!(self, Self::Store(RoomStateError::Store(f)) if f.is_unreadable())
    }
}

impl RoomGroupError {
    /// The edge token a refusal is counted under, for the refusals that have one.
    #[must_use]
    pub fn token(&self) -> Option<&'static str> {
        match self {
            Self::LeafRefused(r) => Some(super::leaf::leaf_refusal_token(*r)),
            Self::GroupNotOfRoom => Some(MLS_GROUP_NOT_OF_ROOM),
            _ => None,
        }
    }
}

// ─── The cohort epoch secret ────────────────────────────────────────

/// The current epoch's MLS exporter secret for a cohort, derived
/// under one of CIRISVerify's scope-privacy exporter labels — see
/// [`RoomGroup::destination_secret`] and
/// [`RoomGroup::record_secret`].
///
/// This is the `exporter_secret` the `community` / `affiliations`
/// scopes were missing: 32 bytes bound to *this* group at *this*
/// epoch, from which `scope_privacy`'s `k_record_id` / `k_symbol`
/// subkeys are derived (CEWP `SCOPE_PRIVACY.md` §2.2).
///
/// Zeroized on drop; `Debug` redacts. Same shape as the A/V path's
/// `RootSecret` so downstream key-derivation code is mechanical.
pub struct RoomSecret([u8; ROOM_SECRET_LEN]);

impl RoomSecret {
    /// Borrow the raw bytes — for key derivation only. Callers MUST
    /// NOT log, persist, or transmit these bytes.
    pub fn as_bytes(&self) -> &[u8; ROOM_SECRET_LEN] {
        &self.0
    }
}

impl Drop for RoomSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for RoomSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomSecret")
            .field("bytes", &"<redacted 32B>")
            .finish()
    }
}

// ─── Artifacts ──────────────────────────────────────────────────────

/// One outbound item a [`RoomCommit`] asks the caller to dispatch. The group
/// never sends anything itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "an Artifact is the caller's to dispatch"]
pub enum Artifact {
    /// The serialized MLS Commit, to fan out to the existing members.
    Commit {
        /// The epoch the commit advanced the group to (already durable).
        epoch: u64,
        /// The MLS wire bytes.
        bytes: Vec<u8>,
        /// The row this Commit extends (the head this node held when it
        /// authored it); `None` for the group's first. The carrier row's
        /// `refs.prev`.
        prev: Option<RowId>,
        /// The sibling heads this node holds, which the Commit names beside
        /// `prev` (`refs.further_prev`).
        further_prev: Vec<RowId>,
    },
    /// The serialized MLS Welcome, to be wrapped (see
    /// [`welcome_wrap`](super::welcome_wrap)) and shipped to each recipient.
    Welcome {
        /// The epoch the Welcome joins its recipients at.
        epoch: u64,
        /// The key ids the Welcome admits.
        recipients: Vec<String>,
        /// The MLS wire bytes.
        bytes: Vec<u8>,
    },
}

// ─── Commit artifacts ───────────────────────────────────────────────

/// Wire artifacts produced by a cohort roster mutation, **after** the
/// resulting epoch is durable.
///
/// # Why the fields are private
///
/// This type is the structural enforcement of the module's ordering
/// invariant (see module docs). Its only construction site is inside
/// `RoomGroupInner::persist_and_seal`, which runs *after* the
/// snapshot write and head-pointer update have both succeeded.
/// Because the Commit/Welcome bytes are only reachable through
/// [`Self::commit`] / [`Self::welcome`] on a value you cannot build
/// yourself, "emit before persist" is not expressible by a caller of
/// this module.
#[derive(Clone)]
#[must_use = "a RoomCommit carries the Commit/Welcome that MUST be fanned out to the cohort"]
pub struct RoomCommit {
    epoch: u64,
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
    prev: Option<RowId>,
    further_prev: Vec<RowId>,
    /// CIRISEdge#697 — the key ids the Welcome admits (empty when there is
    /// no Welcome), so a recovered Add can be placed without its intent.
    welcome_recipients: Vec<String>,
}

impl RoomCommit {
    /// The epoch this commit advanced the group to. Already durable
    /// by the time you hold this value.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The serialized MLS Commit, to fan out to existing members.
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    /// The serialized MLS Welcome, to ship to joiners. `None` when
    /// the commit contained no Add proposals (Remove-only, or a
    /// rotate).
    pub fn welcome(&self) -> Option<&[u8]> {
        self.welcome.as_deref()
    }

    /// The row this Commit extends: the head this node held when it authored
    /// it, `None` for the group's first Commit. The carrier row's `refs.prev`.
    pub fn prev(&self) -> Option<RowId> {
        self.prev
    }

    /// The sibling heads this node held when it authored this Commit: the rows
    /// it names beside `prev`, so that one Commit extends every branch it knows
    /// (`refs.further_prev`).
    pub fn further_prev(&self) -> &[RowId] {
        &self.further_prev
    }

    /// CIRISEdge#697 (`FSD/MLS_STATE_AT_REST.md` §4.3) — the key ids this
    /// Commit's Welcome admits, in order; empty when there is no Welcome.
    /// Survives a restart through the outbox, so a recovered Add is placed
    /// with `welcome_attestation_in` to the right recipient.
    pub fn welcome_recipients(&self) -> &[String] {
        &self.welcome_recipients
    }

    /// CIRISEdge#697 — the stable identity of THIS commit before it has a row:
    /// sha256 of the Commit bytes.
    pub fn placement_id(&self) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(&self.commit).into()
    }

    /// The outbound items this commit asks the caller to dispatch: the Commit,
    /// then the Welcome when there is one.
    pub fn artifacts(&self) -> Vec<Artifact> {
        let mut out = vec![Artifact::Commit {
            epoch: self.epoch,
            bytes: self.commit.clone(),
            prev: self.prev,
            further_prev: self.further_prev.clone(),
        }];
        if let Some(welcome) = &self.welcome {
            out.push(Artifact::Welcome {
                epoch: self.epoch,
                recipients: self.welcome_recipients.clone(),
                bytes: welcome.clone(),
            });
        }
        out
    }

    /// Consume into `(epoch, commit_bytes, welcome_bytes)`.
    pub fn into_parts(self) -> (u64, Vec<u8>, Option<Vec<u8>>) {
        (self.epoch, self.commit, self.welcome)
    }
}

impl std::fmt::Debug for RoomCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomCommit")
            .field("epoch", &self.epoch)
            .field("commit_len", &self.commit.len())
            .field("welcome_len", &self.welcome.as_ref().map(Vec::len))
            .field("prev", &self.prev)
            .field("further_prev", &self.further_prev)
            .field("welcome_recipients", &self.welcome_recipients)
            .finish()
    }
}

// ─── Commits are rows: branches, not ranks ──────────────────────────

/// The id of the row that carries a Commit (CC 2.6.1.5): 32 bytes. A Commit is
/// named by its row, never by an epoch, an instant or a digest of its bytes.
pub type RowId = [u8; 32];

/// The most sibling heads (Commits that extend an earlier Commit than this
/// node's head) one group records. Beyond it a sibling is refused
/// ([`RoomGroupError::ForkTableFull`]) and counted
/// ([`MLS_COMMIT_FORK_TABLE_FULL`]).
pub const MLS_FORK_TABLE_MAX: usize = 8;

/// A Commit applied here.
pub const MLS_COMMIT_APPLIED: &str = "mls_commit_applied";
/// A Commit that extends an earlier Commit than this node's head, recorded.
pub const MLS_COMMIT_SIBLING_RECORDED: &str = "mls_commit_sibling_recorded";
/// A Commit naming a head this node has not applied, held.
pub const MLS_COMMIT_HELD: &str = "mls_commit_held";
/// A sibling refused because the fork table is full, or a held Commit dropped
/// because the hold buffer is.
pub const MLS_COMMIT_FORK_TABLE_FULL: &str = "mls_commit_fork_table_full";
/// A call key withheld: the current epoch's Commit does not stand (here), or
/// the group is stranded.
pub const MLS_CALL_KEY_REFUSED_NOT_STANDING: &str = "mls_call_key_refused_not_standing";
/// A call key withheld: this device's sends on the group are held (its start
/// forked, CC v1.0-rc23-pre16 5.1) until a Commit by another committer
/// extends its line.
pub const MLS_CALL_KEY_REFUSED_SENDS_HELD: &str = "mls_call_key_refused_sends_held";
/// A call key withheld: a removal is pending at the epoch's head.
pub const MLS_CALL_KEY_REFUSED_REMOVAL_PENDING: &str = "mls_call_key_refused_removal_pending";
/// This node's leaf is not in the deciding line: it holds no standing state.
pub const MLS_GROUP_STRANDED: &str = "mls_group_stranded";
/// A Commit asked about that this node holds no tree for.
pub const MLS_COMMIT_NO_TREE_HERE: &str = "mls_commit_no_tree_here";
/// This node rolled back to the fork point and applied the deciding line.
pub const MLS_FORK_DECIDING_LINE_APPLIED: &str = "mls_fork_deciding_line_applied";
/// A standing member removed a stale leaf and re-added it.
pub const MLS_STALE_LEAF_READDED: &str = "mls_stale_leaf_readded";
/// An external commit, which pre12 has no use for, refused.
pub const MLS_EXTERNAL_COMMIT_REFUSED: &str = "mls_external_commit_refused";

/// One Commit this node applied, in the order it applied them.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct AppliedCommit {
    /// The carrier row; `None` for a Commit this node authored until the host
    /// reports it placed ([`RoomGroup::mark_placed`]).
    row: Option<RowId>,
    /// The epoch the group is at once this Commit is applied.
    epoch: u64,
    /// The row this Commit extends; `None` for the group's first.
    prev: Option<RowId>,
    /// This node joined the group at this Commit (a Welcome cited it): there is
    /// no Commit here to extend a root with.
    joined: bool,
    /// The device key (the vouch signer's key thumbprint) of every leaf of the
    /// tree this Commit leaves. Local reading only: no row carries it (K-1).
    leaves: Vec<[u8; 32]>,
    /// The device (the vouch signer) of every leaf of that tree, as the store's
    /// MLS readings take a tree (`MlsState::trees`, J11).
    members: Vec<String>,
    /// The sha256 of every leaf's presented vouch in that tree, so the runtime
    /// can present every vouch the trees it states rest on (J11).
    presentations: Vec<[u8; 32]>,
}

/// A Commit that extends an earlier Commit than this node's head: held for the
/// day a deciding Commit stands, applied to nothing.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForkHead {
    row: RowId,
    prev: Option<RowId>,
    #[serde(with = "b64")]
    bytes: Vec<u8>,
    /// The epoch of the fork point: the snapshot kept until a deciding Commit
    /// stands.
    fork_epoch: u64,
}

/// Who created a group, and when (local record, kept across the creator's
/// removal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCreation {
    by: String,
    at_ms: i64,
}

impl GroupCreation {
    /// The creator's key id.
    pub fn by(&self) -> &str {
        &self.by
    }

    /// When the group was created.
    pub fn at(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.at_ms).unwrap_or_default()
    }
}

/// The per-group commit ledger, persisted in [`LEDGER_SLOT`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EpochLedger {
    /// The Commits applied, oldest first; the last is the head. Pruned to the
    /// last `retention * CLAIM_RETENTION_FACTOR`, and never below
    /// `MIN_TREE_RECORDS`.
    applied: Vec<AppliedCommit>,
    /// Sibling heads, at most [`MLS_FORK_TABLE_MAX`].
    forks: Vec<ForkHead>,
    /// This node's leaf is not in the deciding line: it asks for a Welcome and
    /// derives no key ([`RoomGroup::stranded`]).
    stranded: bool,
    /// This device sends nothing on the group (CC v1.0-rc23-pre16 5.1, the
    /// narrowed second start): set where its start forked (a second start in
    /// the window, or a foreign line), with the cause's byte; cleared once it
    /// applies a Commit by another committer that extends its line. A group
    /// that replaces this one starts without it.
    sends_held: Option<u8>,
    creation: Option<GroupCreation>,
    /// CIRISEdge#697 (§4.3) — every Commit this node authored whose epoch is
    /// durable but which the host has not yet reported placed, keyed by the
    /// epoch it advanced the group TO. Written in the same ledger write as the
    /// applied record, before the head moves; removed by
    /// [`RoomGroup::mark_placed`]. Deliberately NOT pruned by retention.
    outbox: BTreeMap<u64, OutboxEntry>,
}

/// One unplaced Commit (and Welcome) in the [`EpochLedger`]'s outbox
/// (CIRISEdge#697). Byte-identical to the [`RoomCommit`] the host was handed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutboxEntry {
    #[serde(with = "b64")]
    commit: Vec<u8>,
    #[serde(with = "b64_opt")]
    welcome: Option<Vec<u8>>,
    prev: Option<RowId>,
    further_prev: Vec<RowId>,
    /// The key ids the Welcome admits (CIRISEdge#697 review).
    welcome_recipients: Vec<String>,
}

/// What [`RoomGroup::mark_placed`] did with an acknowledgement
/// (CIRISEdge#697, `FSD/MLS_STATE_AT_REST.md` §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkPlaced {
    /// The entry for this commit was removed, durably, and its row recorded.
    Removed,
    /// No entry for this commit: already acknowledged, or never owed.
    NotOwed,
}

/// Base64 (standard) for the outbox's byte fields — a JSON number array
/// would triple a Welcome that carries the ratchet tree.
mod b64 {
    use base64::Engine as _;
    pub(super) fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s: String = serde::Deserialize::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// [`b64`] for an optional byte field.
mod b64_opt {
    use base64::Engine as _;
    #[allow(clippy::ref_option)]
    pub(super) fn serialize<S: serde::Serializer>(
        v: &Option<Vec<u8>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&base64::engine::general_purpose::STANDARD.encode(b)),
            None => s.serialize_none(),
        }
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let s: Option<String> = serde::Deserialize::deserialize(d)?;
        s.map(|s| {
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// Applied records are kept this many times the retention window. A record is a
/// few dozen bytes and a leaf list; a snapshot is the whole group.
const CLAIM_RETENTION_FACTOR: u64 = 8;

/// The fewest applied records a group keeps, whatever its retention window.
/// The store's standing reading takes a Commit as standing only where every
/// Commit it names stands over a stated tree, back to the group's first (or
/// the reader's start), so a group that states only its newest trees reads
/// its own head as not standing: nothing is spent and no call key is given.
/// A group therefore keeps the tree of every Commit of its generation up to
/// this many. Past it the reading fails again; what a long-lived reader
/// states instead is #1075.
const MIN_TREE_RECORDS: usize = 1024;

impl EpochLedger {
    fn prune(&mut self, retained: u64) {
        let keep = usize::try_from(retained.saturating_mul(CLAIM_RETENTION_FACTOR))
            .unwrap_or(usize::MAX)
            .max(MIN_TREE_RECORDS);
        if self.applied.len() > keep {
            let drop = self.applied.len() - keep;
            self.applied.drain(..drop);
        }
    }
}

/// One tree of a sibling line, as [`RoomGroup::sibling_lines`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineTree {
    /// The Commit row.
    pub row: RowId,
    /// The row it extends.
    pub prev: Option<RowId>,
    /// The devices of the tree once it is applied (each leaf's vouch signer).
    pub members: Vec<String>,
    /// The presented vouch of each leaf of that tree.
    pub presentations: Vec<LeafPresentation>,
}

/// The sibling lines a node holds, read without moving its group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiblingLines {
    /// Each tree of each line that applied, in `prev` order per line.
    pub trees: Vec<LineTree>,
    /// Fork heads whose line could not be read: the fork point is gone, or the
    /// head itself does not apply to it.
    pub unreadable: Vec<RowId>,
}

/// A Commit that names a head this node has not applied, held until that head
/// lands.
struct HeldCommit {
    row: RowId,
    prev: Option<RowId>,
    bytes: Vec<u8>,
}

/// What the kernel's reading says of one branch (Kernel `branch_standing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingAnswer {
    /// The Commit stands.
    Stands,
    /// It does not.
    DoesNot,
    /// It waits on a row this node does not hold yet.
    Waits(RowId),
}

/// The runtime's reading of which Commits stand (Kernel `branch_standing`,
/// `delta(..).removes`), brought in through persist (J10 wires the real one).
/// **A seam, built against an in-memory fake.**
pub trait Standing: Send + Sync {
    /// Does the Commit `commit` of `group` stand?
    fn branch(&self, group: &GroupRef, commit: &RowId) -> StandingAnswer;

    /// Does the delta from the epoch's head `epoch_head` to the current head
    /// hold a removal?
    fn removal_pending(&self, group: &GroupRef, epoch_head: &RowId) -> bool;
}

/// An in-memory [`Standing`]: the answers are set by hand. For tests and for a
/// host that has no kernel reading yet (nothing stands until it is told).
#[derive(Default)]
pub struct MemStanding {
    answers: std::sync::Mutex<HashMap<RowId, StandingAnswer>>,
    removals: std::sync::Mutex<std::collections::HashSet<RowId>>,
}

impl MemStanding {
    /// A fresh one: every Commit `DoesNot` stand until told otherwise.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Say what the reading of `commit` is.
    pub fn set(&self, commit: RowId, answer: StandingAnswer) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(commit, answer);
    }

    /// Say whether a removal is pending at `epoch_head`.
    pub fn set_removal_pending(&self, epoch_head: RowId, pending: bool) {
        let mut g = self.removals.lock().unwrap_or_else(PoisonError::into_inner);
        if pending {
            g.insert(epoch_head);
        } else {
            g.remove(&epoch_head);
        }
    }
}

impl Standing for MemStanding {
    fn branch(&self, _group: &GroupRef, commit: &RowId) -> StandingAnswer {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(commit)
            .copied()
            .unwrap_or(StandingAnswer::DoesNot)
    }

    fn removal_pending(&self, _group: &GroupRef, epoch_head: &RowId) -> bool {
        self.removals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(epoch_head)
    }
}

/// What [`RoomGroup::resolve_forks`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "Stranded means this node holds no standing state"]
pub enum ForkOutcome {
    /// No sibling is recorded and the group is not stranded.
    NoFork,
    /// Nothing decides yet: both branches stand, none does, or a row is awaited.
    Pending,
    /// The head stands and the siblings do not: they are dropped and their fork
    /// snapshots released.
    SiblingsDropped(usize),
    /// This node's leaf was in the deciding line: it rolled back to the fork
    /// point and applied it. The group is at this epoch.
    DecidingLineApplied {
        /// The epoch after the deciding line.
        epoch: u64,
    },
    /// This node's leaf is not in the deciding line: the group is
    /// [`RoomGroup::stranded`]; a standing member re-adds it
    /// ([`RoomGroup::readd_member`]).
    Stranded,
}

/// `now`, millisecond-exact.
fn now_ms() -> DateTime<Utc> {
    let now = Utc::now();
    DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

/// What [`RoomGroup::apply_remote_commit`] did with the commit it was handed.
///
/// Remote commits arrive over a transport with no ordering guarantee. Only
/// [`Applied`] changed the group (epoch, roster, exporter secrets); the others
/// are normal mesh weather and MUST NOT be treated as failures.
///
/// [`Applied`]: CommitApplyOutcome::Applied
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only Applied advanced the epoch; the others changed no applied state"]
pub enum CommitApplyOutcome {
    /// The commit — and any held successors it unblocked — merged and
    /// persisted. The group is now at this epoch, durably.
    Applied(u64),
    /// The commit names a head this node has not applied; it is held (bounded
    /// by [`MAX_HELD_COMMITS`]) and applied when that head lands. Nothing
    /// persisted.
    Deferred {
        /// The row whose arrival releases it.
        waiting_on: RowId,
    },
    /// The commit is already applied here (a duplicate or replay). Carries the
    /// epoch it left the group at.
    AlreadyApplied(u64),
    /// The commit extends an earlier Commit than this node's head: recorded in
    /// the fork table, applied to nothing. Which branch stands is the kernel's
    /// reading ([`RoomGroup::resolve_forks`]).
    Sibling {
        /// How many sibling heads the table now holds.
        fork_heads: usize,
    },
}

// ─── Snapshot codec ─────────────────────────────────────────────────
//
// Layout (all integers big-endian):
//
//   magic[8] = "CIRISMLS"
//   version  = u8
//   count    = u32
//   count × { k_len: u32, v_len: u32, key[k_len], value[v_len] }
//
// Entries are emitted in sorted key order so the blob is a
// deterministic function of the map — which makes "did this commit
// actually change storage?" answerable by byte comparison, and keeps
// the sealed-KV write stable under HashMap iteration order.

/// Encode an openmls storage map into a versioned snapshot blob.
fn encode_snapshot(values: &HashMap<Vec<u8>, Vec<u8>>) -> Result<Vec<u8>, RoomGroupError> {
    let count = u32::try_from(values.len()).map_err(|_| {
        RoomGroupError::SnapshotMalformed(format!("entry count {} exceeds u32", values.len()))
    })?;

    let mut entries: Vec<(&Vec<u8>, &Vec<u8>)> = values.iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let body: usize = entries.iter().map(|(k, v)| 8 + k.len() + v.len()).sum();
    let mut out = Vec::with_capacity(8 + 1 + 4 + body);
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.push(SNAPSHOT_VERSION);
    out.extend_from_slice(&count.to_be_bytes());

    for (k, v) in entries {
        let k_len = u32::try_from(k.len()).map_err(|_| {
            RoomGroupError::SnapshotMalformed(format!("key length {} exceeds u32", k.len()))
        })?;
        let v_len = u32::try_from(v.len()).map_err(|_| {
            RoomGroupError::SnapshotMalformed(format!("value length {} exceeds u32", v.len()))
        })?;
        out.extend_from_slice(&k_len.to_be_bytes());
        out.extend_from_slice(&v_len.to_be_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    Ok(out)
}

/// Read a big-endian `u32` from `buf` at `*pos`, advancing `*pos`.
fn take_u32(buf: &[u8], pos: &mut usize, what: &str) -> Result<u32, RoomGroupError> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| RoomGroupError::SnapshotMalformed("offset overflow".to_string()))?;
    if end > buf.len() {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "truncated reading {what}: need 4 bytes at {pos}, have {}",
            buf.len()
        )));
    }
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&buf[*pos..end]);
    *pos = end;
    Ok(u32::from_be_bytes(raw))
}

/// Read `len` bytes from `buf` at `*pos`, advancing `*pos`.
fn take_bytes(
    buf: &[u8],
    pos: &mut usize,
    len: u32,
    what: &str,
) -> Result<Vec<u8>, RoomGroupError> {
    if len > MAX_SNAPSHOT_FIELD {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "{what} length {len} exceeds the {MAX_SNAPSHOT_FIELD}-byte decode budget"
        )));
    }
    let len = len as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| RoomGroupError::SnapshotMalformed("offset overflow".to_string()))?;
    if end > buf.len() {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "truncated reading {what}: need {len} bytes at {pos}, have {}",
            buf.len()
        )));
    }
    let out = buf[*pos..end].to_vec();
    *pos = end;
    Ok(out)
}

/// Decode a snapshot blob back into an openmls storage map.
fn decode_snapshot(blob: &[u8]) -> Result<HashMap<Vec<u8>, Vec<u8>>, RoomGroupError> {
    if blob.len() < 8 + 1 + 4 {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "blob is {} bytes, shorter than the 13-byte header",
            blob.len()
        )));
    }
    if &blob[..8] != SNAPSHOT_MAGIC {
        return Err(RoomGroupError::SnapshotMagic);
    }
    let version = blob[8];
    if version != SNAPSHOT_VERSION {
        return Err(RoomGroupError::SnapshotVersion(version));
    }

    let mut pos = 9usize;
    let count = take_u32(blob, &mut pos, "entry count")?;
    if count > MAX_SNAPSHOT_ENTRIES {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "entry count {count} exceeds the {MAX_SNAPSHOT_ENTRIES} decode budget"
        )));
    }

    let mut map = HashMap::with_capacity(count as usize);
    for i in 0..count {
        let k_len = take_u32(blob, &mut pos, "key length")?;
        let v_len = take_u32(blob, &mut pos, "value length")?;
        let key = take_bytes(blob, &mut pos, k_len, "key")?;
        let value = take_bytes(blob, &mut pos, v_len, "value")?;
        if map.insert(key, value).is_some() {
            return Err(RoomGroupError::SnapshotMalformed(format!(
                "duplicate key at entry {i}"
            )));
        }
    }
    if pos != blob.len() {
        return Err(RoomGroupError::SnapshotMalformed(format!(
            "{} trailing bytes after {count} entries",
            blob.len() - pos
        )));
    }
    Ok(map)
}

/// Encode the head pointer: `[version, epoch_be]`.
fn encode_head(epoch: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(HEAD_VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

/// Decode the head pointer.
fn decode_head(blob: &[u8]) -> Result<u64, RoomGroupError> {
    if blob.len() != 9 {
        return Err(RoomGroupError::HeadMalformed(format!(
            "expected 9 bytes, got {}",
            blob.len()
        )));
    }
    if blob[0] != HEAD_VERSION {
        return Err(RoomGroupError::HeadMalformed(format!(
            "unsupported head version {:#04x}",
            blob[0]
        )));
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&blob[1..9]);
    Ok(u64::from_be_bytes(raw))
}

// ─── Group id derivation ────────────────────────────────────────────
//
// A group's id is Verify's derivation ([`GroupRef::group_id`], `ids.rs`): the
// chat group of a room, or one call's group. The state store files every slot
// under the lowercase hex of that id.

// ─── Key material minting ───────────────────────────────────────────

/// A prospective cohort member's retained private MLS material.
///
/// Mirrors `transport::realtime_av_mls::JoinerKeyMaterial` (duplicated
/// per the workstream file boundary, not imported). The public
/// [`KeyPackage`] returned alongside by
/// [`mint_room_key_material`] is what a member publishes; this is
/// what the member keeps so it can consume the matching Welcome.
pub struct RoomKeyMaterial {
    /// The member's own provider, holding the private leaf material.
    pub provider: Arc<LibcruxProvider>,
    /// The member's MLS signature key pair.
    pub signer: SignatureKeyPair,
    /// The presented vouch this leaf's credential carries (Q-CC-4).
    pub presentation: LeafPresentation,
}

impl std::fmt::Debug for RoomKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomKeyMaterial")
            .field("presentation", &self.presentation)
            .field("provider", &"<opaque-libcrux>")
            .field("signer", &"<redacted>")
            .finish()
    }
}

/// A fresh Ed25519 leaf signature key: one per (device, room), never a
/// federation key, held by this device's MLS library (CC 5.1).
///
/// # Errors
/// [`RoomGroupError::KeyPackageBuildFailed`].
pub fn mint_leaf_signer() -> Result<SignatureKeyPair, RoomGroupError> {
    SignatureKeyPair::new(SignatureScheme::ED25519)
        .map_err(|e| RoomGroupError::KeyPackageBuildFailed(format!("signature key: {e:?}")))
}

/// Mint a prospective member's KeyPackage plus the private material that
/// member retains, under the pinned `CIPHERSUITE`.
///
/// `leaf_signer` is the leaf's own Ed25519 key ([`mint_leaf_signer`]);
/// `presentation` is the vouch for exactly that key in exactly one room. Nothing
/// here takes a node key or a federation key id.
///
/// The private leaf keys live in the returned [`RoomKeyMaterial::provider`];
/// only the public [`KeyPackage`] is meant to leave the member's node.
///
/// # Errors
/// [`RoomGroupError::KeyPackageBuildFailed`].
pub fn mint_room_key_material(
    presentation: &LeafPresentation,
    leaf_signer: SignatureKeyPair,
) -> Result<(RoomKeyMaterial, KeyPackage), RoomGroupError> {
    mint_key_package(presentation, leaf_signer, false)
}

/// [`mint_room_key_material`], with the RFC 9420 `last_resort` extension when
/// `last_resort` (CC 5.1: served while no other KeyPackage of the device is
/// unspent).
///
/// # Errors
/// [`RoomGroupError::KeyPackageBuildFailed`].
pub fn mint_key_package(
    presentation: &LeafPresentation,
    leaf_signer: SignatureKeyPair,
    last_resort: bool,
) -> Result<(RoomKeyMaterial, KeyPackage), RoomGroupError> {
    let provider = Arc::new(LibcruxProvider::default());
    let signer = leaf_signer;
    signer.store(provider.storage()).map_err(|e| {
        RoomGroupError::KeyPackageBuildFailed(format!("store signature key: {e:?}"))
    })?;
    let cred_with_key = CredentialWithKey {
        credential: credential_for(presentation),
        signature_key: signer.to_public_vec().into(),
    };
    let builder = KeyPackage::builder();
    // RFC 9420 §10: an extension a KeyPackage carries MUST be in its leaf's
    // capabilities, and openmls refuses one that is not when the package is
    // read (`KeyPackageVerifyError::UnsupportedExtension`). A last-resort
    // package states `last_resort` in both.
    let builder = if last_resort {
        builder.mark_as_last_resort().leaf_node_capabilities(
            openmls::prelude::Capabilities::builder()
                .extensions(vec![openmls::prelude::ExtensionType::LastResort])
                .build(),
        )
    } else {
        builder
    };
    let bundle: KeyPackageBundle = builder
        .build(CIPHERSUITE, provider.as_ref(), &signer, cred_with_key)
        .map_err(|e| RoomGroupError::KeyPackageBuildFailed(format!("{e:?}")))?;
    let key_package = bundle.key_package().clone();
    Ok((
        RoomKeyMaterial {
            provider,
            signer,
            presentation: presentation.clone(),
        },
        key_package,
    ))
}

// ─── The group itself ───────────────────────────────────────────────

/// Guarded per-room MLS state. All mutation runs under
/// [`RoomGroup`]'s async mutex — see module docs § "Single writer".
/// **The wire form of a [`KeyPackage`]** — an `MlsMessageOut` wrapping it,
/// TLS-serialized: the form [`key_package_from_bytes`] round-trips and the
/// one the RFC 9420 `MlsMessage` framing names. A cross-process join (the
/// joiner publishes its KeyPackage as a directory row, the creator admits it
/// on another node) has to make this hop; before v19.0.0 every caller did it
/// by hand, which the mesh harness recorded as a DX finding.
///
/// # Errors
/// TLS serialization failure.
pub fn key_package_to_bytes(key_package: KeyPackage) -> Result<Vec<u8>, RoomGroupError> {
    serialize_mls_message(&MlsMessageOut::from(key_package))
}

/// [`key_package_to_bytes`]'s inverse: decode the `MlsMessage` framing,
/// refuse anything that is not a KeyPackage, and VALIDATE it (signature,
/// lifetime, ciphersuite) under the same provider every edge group runs on.
/// A validated [`KeyPackage`] is what [`RoomGroup::add_member`] takes.
///
/// Then refuse it unless its `init_key` and leaf `encryption_key` are both
/// exactly the X-Wing public-key length: a validly signed KeyPackage with a
/// short key panics `libcrux-kem` 0.0.7 when this node encrypts to it
/// (CIRISEdge#822; see `super::crypto_panic`).
///
/// # Errors
/// Wire decode failure, a non-KeyPackage message, validation failure, or
/// a key of the wrong length ([`RoomGroupError::KeyPackageBuildFailed`]).
pub fn key_package_from_bytes(bytes: &[u8]) -> Result<KeyPackage, RoomGroupError> {
    use openmls::prelude::{MlsMessageBodyIn, ProtocolVersion};
    use openmls_traits::OpenMlsProvider as _;

    let msg = MlsMessageIn::tls_deserialize(&mut &*bytes)
        .map_err(|e| RoomGroupError::WireDecodeFailed(format!("KeyPackage: {e:?}")))?;
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
        return Err(RoomGroupError::WireDecodeFailed(
            "the message is not a KeyPackage".to_owned(),
        ));
    };
    let provider = LibcruxProvider::default();
    let key_package = crypto_panic::catch_crypto_panic(|| {
        kp_in.validate(provider.crypto(), ProtocolVersion::Mls10)
    })
    .map_err(RoomGroupError::CryptoPanic)?
    .map_err(|e| RoomGroupError::KeyPackageBuildFailed(format!("validate: {e:?}")))?;
    crypto_panic::check_key_package_key_lengths(&key_package)
        .map_err(RoomGroupError::KeyPackageBuildFailed)?;
    Ok(key_package)
}

/// Who each leaf credential names, as the door's port reads it: the key that
/// signed the credential's presented vouch, and the member it speaks for.
/// Memoised by credential bytes, so a presentation is read once however often
/// the tree is listed.
struct Names {
    door: Arc<dyn LeafDoorPort>,
    cache: std::sync::Mutex<HashMap<Vec<u8>, LeafWho>>,
}

impl Names {
    fn new(door: Arc<dyn LeafDoorPort>) -> Self {
        Self {
            door,
            cache: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Who `credential` names. A credential the port cannot read is named by a
    /// digest of its bytes, never by a guess at a person.
    fn of(&self, credential: &openmls::prelude::Credential) -> LeafWho {
        let bytes = credential.serialized_content();
        if let Some(hit) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(bytes)
        {
            return hit.clone();
        }
        let read = match self.door.verified(bytes, DoorAt::Now) {
            Ok((row, _, signer)) => Some((row, signer)),
            Err(_) => self.door.known(bytes),
        };
        if let Some((row, signer)) = read {
            let who = LeafWho {
                device: signer.device,
                member: row.iss,
            };
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(bytes.to_vec(), who.clone());
            who
        } else {
            use sha2::{Digest, Sha256};
            let name = format!(
                "{UNVERIFIED_LEAF}{}",
                hex::encode(&Sha256::digest(bytes)[..8])
            );
            LeafWho {
                device: name.clone(),
                member: name,
            }
        }
    }
}

/// [`DoorGroup`] with its strings owned, so it outlives a borrow of the group.
struct DoorGroupOwned {
    room: String,
    call: Option<crate::call::types::CallId>,
    group_id: Vec<u8>,
    suite: u64,
}

/// [`check_leaf`] over a credential: its presentation, and the leaf's key,
/// read at `at`.
fn check_door_leaf(
    port: &dyn LeafDoorPort,
    group: &DoorGroupOwned,
    credential: &openmls::prelude::Credential,
    leaf_key: &[u8],
    member: Option<&str>,
    at: DoorAt,
) -> Result<LeafWho, RoomGroupError> {
    check_leaf(
        port,
        &DoorGroup {
            room: &group.room,
            call: group.call.as_ref(),
            group_id: &group.group_id,
            suite: group.suite,
            classical_stop_ms: super::leaf::CLASSICAL_STOP_MS,
        },
        presentation_of(credential).as_ref(),
        leaf_key,
        member,
        at,
    )
}

/// The door's answers for the leaves of one row. Every leaf is asked before
/// a wait is answered: a door that reads the store notes each vouch it has
/// not read and reads them all before the next pass
/// ([`LeafDoorPort::prime`]), so a row of any number of leaves costs one
/// pass. A refusal ends the row at once, as before.
///
/// Where the first leaf that waits ended the row, the door noted that one
/// vouch and read it, and the next pass met the next leaf: a pass for each
/// leaf, of the four a round has. Whoever came into a new call as the
/// seventh or later held its Welcome and was not let in (CIRISEdge#1327).
#[derive(Default)]
struct LeavesAsked {
    waits: bool,
}

impl LeavesAsked {
    /// One leaf's answer: a wait is kept for [`Self::done`], anything else
    /// is the row's answer now.
    fn ask<T>(&mut self, answer: Result<T, RoomGroupError>) -> Result<(), RoomGroupError> {
        match answer {
            Ok(_) => Ok(()),
            Err(RoomGroupError::LeafWaiting) => {
                self.waits = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Every leaf was asked: the row waits if any of them did.
    fn done(self) -> Result<(), RoomGroupError> {
        if self.waits {
            Err(RoomGroupError::LeafWaiting)
        } else {
            Ok(())
        }
    }
}

/// The door, counting nothing ([`RoomGroups::stage_join_uncounted`]).
struct Uncounted(Arc<dyn LeafDoorPort>);

impl LeafDoorPort for Uncounted {
    fn verified(
        &self,
        presentation: &[u8],
        at: DoorAt,
    ) -> Result<
        (
            ciris_verify_core::edition2::VerifiedRow,
            super::leaf::VouchEnd,
            super::leaf::VouchSigner,
        ),
        DoorRead,
    > {
        self.0.verified(presentation, at)
    }
    fn known(
        &self,
        presentation: &[u8],
    ) -> Option<(
        ciris_verify_core::edition2::VerifiedRow,
        super::leaf::VouchSigner,
    )> {
        self.0.known(presentation)
    }
    #[cfg(test)]
    fn counted(&self, token: &str) -> usize {
        self.0.counted(token)
    }
}

/// CC 5.1: a Commit read at `at` stands only where every leaf of the tree it
/// leaves has a vouch in force at its instant: none whose withdrawal is in its
/// past, and none whose term is over by then. A leaf whose vouch this node
/// does not read is not judged here (the door judged the leaves the Commit
/// brings in).
fn tree_keeps_no_ended_leaf(
    door: &dyn LeafDoorPort,
    group: &MlsGroup,
    at: DoorAt,
) -> Result<(), RoomGroupError> {
    if at == DoorAt::Now {
        return Ok(());
    }
    for m in group.members() {
        let Some(p) = presentation_of(&m.credential) else {
            continue;
        };
        if let Ok((row, end, _)) = door.verified(p.as_bytes(), at) {
            // The term is half-open: over at its `valid_until`.
            let over = row
                .payload
                .get_text("valid_until")
                .and_then(ciris_verify_core::cde::Value::as_u64)
                .is_some_and(|until| until <= end.at_ms);
            if end.ended || over {
                return Err(RoomGroupError::CarriesEndedLeaf);
            }
        }
    }
    Ok(())
}

struct RoomGroupInner {
    /// The key every slot of this group's state is filed under: the lowercase
    /// hex of its id.
    slot: String,
    /// Which group this is (the room, and the call for a call group).
    gref: GroupRef,
    /// The leaf door's port, and the names it gives credentials.
    door: Arc<dyn LeafDoorPort>,
    names: Arc<Names>,
    provider: Arc<LibcruxProvider>,
    signer: SignatureKeyPair,
    group: MlsGroup,
    store: RoomState,
    retained_epochs: u64,
    /// Commits that name a head this node has not applied, held until that
    /// head lands (matched on their `prev`). Bounded by [`MAX_HELD_COMMITS`];
    /// deliberately NOT persisted: a held commit is a transient wire artifact,
    /// and after a restart the recovery path is re-delivery.
    held_commits: Vec<HeldCommit>,
    /// Where each sibling line stood when it was last read: the fork head (the
    /// line's first Commit) and the line's last Commit this node can follow.
    fork_tips: HashMap<RowId, RowId>,
    /// The runtime's reading of which Commits stand ([`Standing`]); `None`
    /// until the host sets one ([`RoomGroup::set_standing`]), and a group
    /// without one is not gated on it.
    standing: Option<Arc<dyn Standing>>,
    /// Tests: an authored Commit is given the row sha256(its bytes) at once, as
    /// if the host had placed it (a test sets it false to see the unplaced head).
    #[cfg(test)]
    auto_place: bool,
    /// The commit ledger — see [`EpochLedger`]. Persisted in
    /// [`LEDGER_SLOT`] on every persist, before the head moves.
    ledger: EpochLedger,
    /// CIRISEdge#676 (`FSD/MLS_STATE_AT_REST.md` §4.1) — when each CURRENT
    /// member was added, as this node recorded it: the creator at creation,
    /// the instant of an add this node makes, the instant this node applied a
    /// remote commit, every member at Welcome time on
    /// the joiner. Persisted beside every snapshot; the reference point a
    /// re-published KeyPackage is compared against (a restart signal).
    member_joins: HashMap<String, DateTime<Utc>>,
    /// What each Commit row this node was handed states that its message must
    /// agree with ([`CommitRowFacts`]), by row: read wherever that row's
    /// message is processed (applied, held then applied, read as a sibling).
    /// Not persisted: a sibling is checked when it is recorded, and a held
    /// Commit lives no longer than the process. Bounded by
    /// [`MAX_ROW_FACTS`], oldest first.
    row_facts: VecDeque<(RowId, CommitRowFacts)>,
}

/// The most [`CommitRowFacts`] a group keeps.
const MAX_ROW_FACTS: usize = 1024;

/// What one Commit of this node changes ([`RoomGroup::change`]).
#[derive(Default)]
pub struct GroupChange {
    /// The devices whose leaves it removes.
    pub remove: Vec<String>,
    /// The KeyPackages it adds, each with the member it is of. A device added
    /// back while its old leaf is here is also in `remove`.
    pub add: Vec<(String, KeyPackage)>,
    /// This node's fresh leaf key and the vouch that names it.
    pub renew: Option<(SignatureKeyPair, LeafPresentation)>,
}

/// What a Commit's row states that its MLS message must agree with (CC 5.1,
/// "the door", P5:93 and P5:97).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitRowFacts {
    /// The member the row's signer speaks for at the row (the store's
    /// `mls_row_voice`): the committer's leaf must be vouched by that member
    /// (`leaf_vouch_not_by_member` otherwise), by any device of theirs (CC
    /// 5.1: "a second device of one person may carry that person's Commit").
    /// `None`: read from the vouch (a group-local test).
    pub signer: Option<String>,
    /// The KeyPackage messages the row cites (`spends`), as their rows carry
    /// them: each Add in the message must be one of them byte for byte, or
    /// the Commit does not stand (`mls_commit_add_not_cited`). `None`: not
    /// checked (a group-local test).
    pub cited_packages: Option<Vec<Vec<u8>>>,
}

/// A Commit whose Add is no KeyPackage its row cites (CC 5.1 P5:97): it does
/// not stand; nothing was merged.
pub const MLS_COMMIT_ADD_NOT_CITED: &str = "mls_commit_add_not_cited";

impl RoomGroupInner {
    /// The facts recorded for `row`, if any.
    fn facts_of(&self, row: RowId) -> CommitRowFacts {
        self.row_facts
            .iter()
            .rev()
            .find(|(r, _)| *r == row)
            .map(|(_, f)| f.clone())
            .unwrap_or_default()
    }

    /// Record what `row` states, replacing an earlier record of it.
    fn note_facts(&mut self, row: RowId, facts: CommitRowFacts) {
        self.row_facts.retain(|(r, _)| *r != row);
        self.row_facts.push_back((row, facts));
        while self.row_facts.len() > MAX_ROW_FACTS {
            self.row_facts.pop_front();
        }
    }

    /// Current epoch as a plain `u64`.
    fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Snapshot the provider's storage map into a blob.
    fn snapshot(&self) -> Result<Vec<u8>, RoomGroupError> {
        let guard = self
            .provider
            .storage()
            .values
            .read()
            // A poisoned lock here means some other thread panicked
            // mid-write to openmls storage. The map is still a valid
            // `HashMap` (openmls writes whole entries), so we recover
            // the inner value rather than propagating a panic into an
            // async task — a panic here would abort the commit AFTER
            // the merge, which is exactly the unpersisted-epoch state
            // this module exists to prevent.
            .unwrap_or_else(PoisonError::into_inner);
        encode_snapshot(&guard)
    }

    /// Persist the current (already-merged) epoch and only then seal
    /// the wire artifacts into a [`RoomCommit`].
    ///
    /// **This is the ordering invariant** (CIRISEdge#499). Order of
    /// operations, and why:
    ///
    /// 1. snapshot the merged state → write it under epoch N.
    /// 2. move the head pointer to N. A crash between (1) and (2)
    ///    leaves the head at N-1, whose snapshot is still retained;
    ///    the group reloads at N-1 and can re-commit. A crash before
    ///    (1) is likewise safe.
    /// 3. prune outside the retention window (best-effort — see
    ///    below).
    /// 4. *Only now* construct the [`RoomCommit`] the caller will
    ///    fan out.
    ///
    /// Pruning failures are logged, not propagated: the epoch is
    /// already durable at that point, and failing the commit would
    /// leave the caller thinking the epoch did not happen when it
    /// did — the exact desync this ordering exists to prevent.
    fn persist_and_seal(
        &mut self,
        commit: Vec<u8>,
        welcome: Option<Vec<u8>>,
        welcome_recipients: Vec<String>,
        prev: Option<RowId>,
        further_prev: Vec<RowId>,
    ) -> impl std::future::Future<Output = Result<RoomCommit, RoomGroupError>> + '_ {
        let blob = self.snapshot();
        // CIRISEdge#697 — the outbox: a Commit this node authored enters the
        // ledger in the SAME write as its applied record, before the head moves, so a
        // restart that sees the new head also sees what it still owes the
        // room. A remote commit this node only applied carries no bytes to
        // place and never enters.
        if !commit.is_empty() {
            self.ledger.outbox.insert(
                self.epoch(),
                OutboxEntry {
                    commit: commit.clone(),
                    welcome: welcome.clone(),
                    prev,
                    further_prev: further_prev.clone(),
                    welcome_recipients: welcome_recipients.clone(),
                },
            );
        }
        let ledger = serde_json::to_vec(&self.ledger)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("encode: {e}")));
        let joins = self.member_joins.clone();
        async move {
            let epoch = self.epoch();
            if epoch >= LEDGER_SLOT {
                return Err(RoomGroupError::EpochExhausted);
            }
            let blob = blob?;
            let ledger = ledger?;
            // (1) snapshot first.
            self.store.group_state_put(&self.slot, epoch, &blob).await?;
            // (1b) the commit ledger, still before the head moves: a
            // restart that sees the new head must also see the row it
            // extends, or its next Commit names the wrong `prev`.
            self.store
                .group_state_put(&self.slot, LEDGER_SLOT, &ledger)
                .await?;
            // (1c) the member-join instants, beside the ledger and before the
            // head moves (CIRISEdge#676): a restart that sees the new head
            // must also see when its members were added, or its rejoin
            // signal compares a fresh KeyPackage against nothing.
            self.store.member_joins_put(&self.slot, &joins).await?;
            // (2) then the head pointer.
            self.store
                .group_state_put(&self.slot, HEAD_SLOT, &encode_head(epoch))
                .await?;
            // (3) then prune, best-effort.
            self.prune(epoch).await;

            // (4) and only now are emittable bytes constructible.
            Ok(RoomCommit {
                epoch,
                commit,
                welcome,
                prev,
                further_prev,
                welcome_recipients,
            })
        }
    }

    /// Persist a GENESIS epoch (create / join) with the same slot order a
    /// commit uses — snapshot, ledger, member-join map, and only then the
    /// head (CIRISEdge#695, `FSD/MLS_STATE_AT_REST.md` §4.3). Before this a
    /// group that never committed reloaded with no join instants.
    async fn persist_genesis(&self) -> Result<(), RoomGroupError> {
        let epoch = self.epoch();
        if epoch >= LEDGER_SLOT {
            return Err(RoomGroupError::EpochExhausted);
        }
        let blob = self.snapshot()?;
        let ledger = serde_json::to_vec(&self.ledger)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("encode: {e}")))?;
        self.store.group_state_put(&self.slot, epoch, &blob).await?;
        self.store
            .group_state_put(&self.slot, LEDGER_SLOT, &ledger)
            .await?;
        self.store
            .member_joins_put(&self.slot, &self.member_joins)
            .await?;
        self.store
            .group_state_put(&self.slot, HEAD_SLOT, &encode_head(epoch))
            .await?;
        Ok(())
    }

    /// Drop the snapshot that just fell out of the retention window.
    ///
    /// Epochs advance by exactly one per commit, so deleting the
    /// single epoch `current - retained` on every commit keeps the
    /// window bounded. A group that was reloaded from disk resumes
    /// the same one-per-commit cadence, so no sweep loop is needed.
    async fn prune(&self, current: u64) {
        let Some(victim) = current.checked_sub(self.retained_epochs) else {
            return;
        };
        // A fork point's snapshot is kept until a deciding Commit stands.
        if self.ledger.forks.iter().any(|f| f.fork_epoch == victim) {
            return;
        }
        if let Err(e) = self.store.group_state_delete(&self.slot, victim).await {
            tracing::warn!(
                room_id = %self.slot,
                epoch = victim,
                error = %e,
                "cohort MLS snapshot prune failed; retained epochs will exceed the window \
                 (tracked: CIRISEdge#499). The current epoch IS durable — this is a storage-growth \
                 concern, not a correctness one."
            );
        }
    }

    /// Derive this epoch's cohort secret under one of CIRISVerify's
    /// scope-privacy exporter labels (CIRISVerify#259, v13.5.0).
    ///
    /// `label` is [`ciris_crypto::scope_privacy::RECORD_EXPORTER_LABEL`] or
    /// [`ciris_crypto::scope_privacy::DESTINATION_EXPORTER_LABEL`] — never an
    /// edge-local string. Both the label and the context are
    /// cross-impl wire facts: two members of one cohort derive the
    /// same bytes only if they export under the same `(label,
    /// context, length)`, so verify owns all three and edge reproduces
    /// them.
    fn scope_secret(&self, label: &str) -> Result<RoomSecret, RoomGroupError> {
        let bytes = self
            .group
            .export_secret(
                self.provider.crypto(),
                label,
                // EXPORTER_CONTEXT is EMPTY, per verify: the exporter
                // already binds (group_id, epoch) via RFC 9420 §8.5, so
                // a context adds nothing and is "one less thing to
                // diverge on". This deliberately replaces edge's
                // earlier `room_id`-as-context: that was
                // belt-and-braces against a snapshot restored under the
                // wrong namespace, but a non-empty context edge chose
                // for itself would make edge derive different bytes
                // from every other implementation — trading a local
                // safety margin for a silent cross-impl split. The
                // namespace check now lives where it can be enforced
                // without touching the wire: `join` refuses a Welcome
                // whose group id is not the one derived for the
                // community (CIRISEdge#500).
                ciris_crypto::scope_privacy::EXPORTER_CONTEXT,
                ROOM_SECRET_LEN,
            )
            .map_err(|e| RoomGroupError::ExportFailed(format!("{e:?}")))?;
        let raw: [u8; ROOM_SECRET_LEN] = bytes.try_into().map_err(|v: Vec<u8>| {
            RoomGroupError::ExportFailed(format!(
                "expected {ROOM_SECRET_LEN} bytes, got {}",
                v.len()
            ))
        })?;
        Ok(RoomSecret(raw))
    }

    /// Decode + process + merge ONE remote commit framed in the
    /// current epoch. Does NOT persist — [`RoomGroup::apply_remote_commit`]
    /// persists once, after any held-commit drain, and only then
    /// reports the epoch.
    ///
    /// Decrypting the commit's path secret and installing the committer's
    /// new path keys run under [`crypto_panic::guard_group_op`]: a panic
    /// leaves the group at the epoch it was in, exactly as an `Err` from
    /// `process_message` does, and every caller already handles that.
    fn process_and_merge_commit(
        &mut self,
        commit: &[u8],
        at: DoorAt,
    ) -> Result<(), RoomGroupError> {
        let msg_in = MlsMessageIn::tls_deserialize(&mut &*commit)
            .map_err(|e| RoomGroupError::WireDecodeFailed(format!("commit decode: {e:?}")))?;
        let proto: ProtocolMessage = msg_in.try_into_protocol_message().map_err(|e| {
            RoomGroupError::WireDecodeFailed(format!("not a protocol message: {e:?}"))
        })?;

        // The door runs between processing and merging (CC 5.1): a commit that
        // brings in a leaf, or is made by one, that the door refuses merges
        // nothing. Processing a private message consumes its secret-tree
        // generation, so a refusal puts the group back as it was.
        let before = self
            .provider
            .storage()
            .values
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let door = Arc::clone(&self.door);
        let names = Arc::clone(&self.names);
        let at_door = self.door_group();
        let facts = match at {
            DoorAt::Commit(row) => self.facts_of(row),
            DoorAt::Now => CommitRowFacts::default(),
        };
        let out =
            crypto_panic::guard_group_op(&mut self.provider, &mut self.group, |group, provider| {
                let processed = group
                    .process_message(provider, proto)
                    .map_err(|e| RoomGroupError::ApplyFailed(format!("{e:?}")))?;
                let sender_credential = processed.credential().clone();
                let sender_key = match processed.sender() {
                    Sender::Member(idx) => group
                        .members()
                        .find(|m| m.index == *idx)
                        .map(|m| m.signature_key),
                    _ => None,
                };
                let members: Vec<(LeafNodeIndex, String)> = group
                    .members()
                    .map(|m| (m.index, names.of(&m.credential).member))
                    .collect();
                match processed.into_content() {
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        door_check_staged(
                            door.as_ref(),
                            &at_door,
                            &names,
                            &members,
                            &sender_credential,
                            sender_key.as_deref(),
                            &staged,
                            at,
                            &facts,
                        )?;
                        group.merge_staged_commit(provider, *staged).map_err(|e| {
                            RoomGroupError::ApplyFailed(format!("merge_staged: {e:?}"))
                        })?;
                        tree_keeps_no_ended_leaf(door.as_ref(), group, at)
                    }
                    _ => Err(RoomGroupError::NotACommit),
                }
            })
            .map_err(RoomGroupError::CryptoPanic)?;
        if matches!(
            out,
            Err(RoomGroupError::LeafRefused(_)
                | RoomGroupError::GroupNotOfRoom
                | RoomGroupError::LeafWaiting
                | RoomGroupError::CarriesEndedLeaf
                | RoomGroupError::AddNotCited)
        ) {
            restore_storage(self.provider.storage(), before);
            let id = self.gref.mls_id()?;
            self.group = MlsGroup::load(self.provider.storage(), &id)
                .map_err(|e| RoomGroupError::ApplyFailed(format!("MlsGroup::load: {e:?}")))?
                .ok_or_else(|| RoomGroupError::GroupMissing(self.slot.clone()))?;
        }
        out
    }

    /// Hold a commit that names a head this node has not applied.
    ///
    /// Bounded by [`MAX_HELD_COMMITS`]: beyond the cap the oldest held commit is
    /// dropped, loudly, because every drop is a hole the apply chain cannot
    /// cross without re-delivery.
    fn hold_commit(&mut self, row: RowId, prev: Option<RowId>, commit: Vec<u8>) {
        self.held_commits.retain(|h| h.row != row);
        self.held_commits.push(HeldCommit {
            row,
            prev,
            bytes: commit,
        });
        self.door.count(MLS_COMMIT_HELD);
        while self.held_commits.len() > MAX_HELD_COMMITS {
            let dropped = self.held_commits.remove(0);
            self.door.count(MLS_COMMIT_FORK_TABLE_FULL);
            tracing::warn!(
                room_id = %self.slot,
                dropped_row = %hex::encode(dropped.row),
                cap = MAX_HELD_COMMITS,
                "cohort held-commit buffer overflowed; dropped the oldest held commit; \
                 this member cannot follow it without re-delivery"
            );
        }
    }

    /// The signature key of every leaf of the current tree: the device key each
    /// leaf's presentation is of (32-byte Ed25519 keys; any other is skipped).
    fn leaf_keys(&self) -> Vec<[u8; 32]> {
        self.group
            .members()
            .filter_map(|m| <[u8; 32]>::try_from(m.signature_key.as_slice()).ok())
            .collect()
    }

    /// The sha256 of every leaf's credential (its presented vouch).
    fn presentation_digests(&self) -> Vec<[u8; 32]> {
        use sha2::Digest as _;
        self.group
            .members()
            .map(|m| sha2::Sha256::digest(m.credential.serialized_content()).into())
            .collect()
    }

    /// Record the Commit the group has just reached.
    fn record_applied(&mut self, row: Option<RowId>, prev: Option<RowId>, joined: bool) {
        let rec = AppliedCommit {
            row,
            epoch: self.epoch(),
            prev,
            joined,
            leaves: self.leaf_keys(),
            members: self.credential_ids(),
            presentations: self.presentation_digests(),
        };
        self.ledger.applied.push(rec);
        self.ledger.prune(self.retained_epochs);
    }

    /// The row a Commit this node authors now extends, and the sibling heads it
    /// names beside it.
    ///
    /// # Errors
    /// [`RoomGroupError::HeadNotPlaced`] where the head is a Commit this node
    /// authored and has not been told the row of (or a join not yet told its row).
    fn author_prev(&self) -> Result<(Option<RowId>, Vec<RowId>), RoomGroupError> {
        let prev = match self.ledger.applied.last() {
            None => None,
            Some(a) => match a.row {
                Some(r) => Some(r),
                None => return Err(RoomGroupError::HeadNotPlaced),
            },
        };
        // Each other branch by its head NOW. A Commit that names only where a
        // branch began, when that branch has gone on, leaves two heads and
        // decides nothing (CC 5.1: the later Commit names both branches).
        let further = self.fork_heads_now();
        Ok((prev, further))
    }

    /// The head of each sibling line as last read ([`Self::read_sibling_lines`]);
    /// the line's first Commit where it was not read.
    fn fork_heads_now(&self) -> Vec<RowId> {
        self.ledger
            .forks
            .iter()
            .map(|f| self.fork_tips.get(&f.row).copied().unwrap_or(f.row))
            .collect()
    }

    /// Tests: give the head Commit this node just authored the row sha256(bytes).
    #[cfg(test)]
    fn place_for_test(&mut self, commit: &[u8]) {
        use sha2::Digest as _;
        if self.auto_place {
            let row: RowId = sha2::Sha256::digest(commit).into();
            if let Some(last) = self.ledger.applied.last_mut() {
                last.row = Some(row);
            }
        }
    }

    /// The head row, where it is known.
    fn head_row(&self) -> Option<RowId> {
        self.ledger.applied.last().and_then(|a| a.row)
    }

    /// Write the ledger alone (the head does not move).
    async fn persist_ledger(&self) -> Result<(), RoomGroupError> {
        let ledger = serde_json::to_vec(&self.ledger)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("encode: {e}")))?;
        self.store
            .group_state_put(&self.slot, LEDGER_SLOT, &ledger)
            .await?;
        Ok(())
    }

    /// May this group hand out a call key now? Counts the refusal.
    fn call_key_allowed(&self) -> bool {
        if self.ledger.stranded {
            self.door.count(MLS_CALL_KEY_REFUSED_NOT_STANDING);
            return false;
        }
        if self.ledger.sends_held.is_some() {
            self.door.count(MLS_CALL_KEY_REFUSED_SENDS_HELD);
            return false;
        }
        let Some(port) = &self.standing else {
            return true;
        };
        let Some(head) = self.head_row() else {
            // No Commit yet, or one this node authored and has not placed:
            // there is no row the port could be asked of.
            return true;
        };
        if !self.branch_stands() {
            self.door.count(MLS_CALL_KEY_REFUSED_NOT_STANDING);
            return false;
        }
        if port.removal_pending(&self.gref, &head) {
            self.door.count(MLS_CALL_KEY_REFUSED_REMOVAL_PENDING);
            return false;
        }
        true
    }

    /// Whether this node's head is on a standing branch (CC 5.1: "A call's
    /// media key is derived only from a standing branch").
    fn branch_stands(&self) -> bool {
        if self.ledger.stranded || self.ledger.sends_held.is_some() {
            return false;
        }
        match (&self.standing, self.head_row()) {
            (Some(port), Some(head)) => port.branch(&self.gref, &head) == StandingAnswer::Stands,
            _ => true,
        }
    }

    /// The committer's half of [`RoomGroup::change`]: every Commit this node
    /// authors but a bare rotation is made here.
    async fn commit_change(
        &mut self,
        change: GroupChange,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        // The Commit names each other branch by its head: read them first.
        self.read_sibling_lines().await?;
        let GroupChange { remove, add, renew } = change;
        let failed: fn(String) -> RoomGroupError = if !add.is_empty() {
            RoomGroupError::AddFailed
        } else if !remove.is_empty() {
            RoomGroupError::RemoveFailed
        } else {
            RoomGroupError::RotateFailed
        };
        // The door, before anything is merged: each new leaf's vouch (CC 5.1).
        let (added, packages) = self.check_adds(add)?;
        let mut removed = Vec::with_capacity(remove.len());
        for device in &remove {
            removed.push(self.leaf_of(device)?);
        }
        let renewed = match &renew {
            Some((signer, presentation)) => {
                let credential = credential_for(presentation);
                let key = signer.to_public_vec();
                self.check_door(&credential, &key, None)?;
                Some(CredentialWithKey {
                    credential,
                    signature_key: key.into(),
                })
            }
            None => None,
        };
        let (prev, further) = self.author_prev()?;
        if let Some((signer, _)) = &renew {
            signer
                .store(self.provider.storage())
                .map_err(|e| failed(format!("store new signature key: {e:?}")))?;
        }
        // Path secrets go to the copath and each Welcome to its KeyPackage's
        // init key: a panic restores the group as it was, and nothing below
        // (join map, ledger, persist) has run.
        let old_signer = &self.signer;
        let new_signer = renew.as_ref().map(|(s, _)| s);
        let bundle =
            crypto_panic::guard_group_op(&mut self.provider, &mut self.group, |group, provider| {
                // Always with an update path: a Commit that only Adds renews
                // the committer's path too.
                let builder = group
                    .commit_builder()
                    .force_self_update(true)
                    .propose_removals(removed)
                    .propose_adds(packages)
                    .load_psks(provider.storage())
                    .map_err(|e| failed(format!("{e:?}")))?;
                let (rand, crypto) = (provider.rand(), provider.crypto());
                let built = match (new_signer, renewed) {
                    (Some(signer), Some(credential_with_key)) => builder.build_with_new_signer(
                        rand,
                        crypto,
                        old_signer,
                        openmls::prelude::NewSignerBundle {
                            signer,
                            credential_with_key,
                        },
                        |_| true,
                    ),
                    _ => builder.build(rand, crypto, old_signer, |_| true),
                };
                let bundle = built
                    .map_err(|e| failed(format!("{e:?}")))?
                    .stage_commit(provider)
                    .map_err(|e| failed(format!("{e:?}")))?;
                group
                    .merge_pending_commit(provider)
                    .map_err(|e| failed(format!("merge_pending_commit: {e:?}")))?;
                Ok::<_, RoomGroupError>(bundle)
            })
            .map_err(RoomGroupError::CryptoPanic)??;
        if let Some((signer, _)) = renew {
            self.signer = signer;
        }
        let commit = serialize_mls_message(bundle.commit())?;
        let welcome = bundle
            .to_welcome_msg()
            .map(|m| serialize_mls_message(&m))
            .transpose()?;
        self.record_applied(None, prev, false);
        #[cfg(test)]
        self.place_for_test(&commit);
        self.note_joins(&remove, &added, at);
        self.persist_and_seal(commit, welcome, added, prev, further)
            .await
    }

    /// The packages a Commit adds, each through the leaf door, with the devices
    /// they seat.
    fn check_adds(
        &self,
        add: Vec<(String, KeyPackage)>,
    ) -> Result<(Vec<String>, Vec<KeyPackage>), RoomGroupError> {
        let mut added = Vec::with_capacity(add.len());
        let mut packages = Vec::with_capacity(add.len());
        let mut asked = LeavesAsked::default();
        for (member, kp) in add {
            let got = u16::from(kp.ciphersuite());
            if got != CIPHERSUITE_ID {
                return Err(RoomGroupError::CiphersuiteMismatch {
                    key_id: member,
                    got,
                });
            }
            let who = self.check_door(
                kp.leaf_node().credential(),
                kp.leaf_node().signature_key().as_slice(),
                Some(&member),
            );
            if let Ok(who) = &who {
                added.push(who.device.clone());
                packages.push(kp);
            }
            asked.ask(who)?;
        }
        asked.done()?;
        Ok((added, packages))
    }

    /// Keep when each device's leaf entered, across a Commit made here.
    fn note_joins(&mut self, removed: &[String], added: &[String], at: DateTime<Utc>) {
        for device in removed {
            self.member_joins.remove(device);
        }
        for device in added {
            if removed.contains(device) {
                self.door.count(MLS_STALE_LEAF_READDED);
            }
            self.member_joins.insert(device.clone(), at);
        }
    }

    /// Every device of `members` with a leaf here but this one.
    fn devices_of(&self, members: &[String]) -> Vec<String> {
        let own = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != own)
            .map(|m| self.names.of(&m.credential))
            .filter(|w| members.contains(&w.member))
            .map(|w| w.device)
            .collect()
    }

    /// Rotate the own leaf: the committer's half of [`RoomGroup::rotate_at`].
    async fn commit_rotate(&mut self) -> Result<RoomCommit, RoomGroupError> {
        self.read_sibling_lines().await?;
        let (prev, further) = self.author_prev()?;
        // Same path-secret encryption as a Remove, same restore on panic.
        let signer = &self.signer;
        let bundle =
            crypto_panic::guard_group_op(&mut self.provider, &mut self.group, |group, provider| {
                let bundle = group
                    .self_update(provider, signer, LeafNodeParameters::default())
                    .map_err(|e| RoomGroupError::RotateFailed(format!("{e:?}")))?;
                group.merge_pending_commit(provider).map_err(|e| {
                    RoomGroupError::RotateFailed(format!("merge_pending_commit: {e:?}"))
                })?;
                Ok::<_, RoomGroupError>(bundle)
            })
            .map_err(RoomGroupError::CryptoPanic)??;
        let commit = serialize_mls_message(bundle.commit())?;
        let welcome = bundle
            .to_welcome_msg()
            .map(|m| serialize_mls_message(&m))
            .transpose()?;
        self.record_applied(None, prev, false);
        #[cfg(test)]
        self.place_for_test(&commit);
        self.persist_and_seal(commit, welcome, Vec::new(), prev, further)
            .await
    }

    /// Roll the group back to the state it had AT `epoch` — the
    /// retained snapshot written when the group reached it — rebuilding
    /// the MLS group and signer from it exactly as [`RoomGroup::load`]
    /// does after a restart. The caller has already checked the epoch
    /// is inside the retention window.
    async fn restore_epoch(&mut self, epoch: u64) -> Result<(), RoomGroupError> {
        let Some(blob) = self.store.group_state_get(&self.slot, epoch).await? else {
            return Err(RoomGroupError::HeadDangling(epoch));
        };
        let map = decode_snapshot(&blob)?;
        restore_storage(self.provider.storage(), map);
        let group_id = self.gref.mls_id()?;
        let group = MlsGroup::load(self.provider.storage(), &group_id)
            .map_err(|e| RoomGroupError::ApplyFailed(format!("MlsGroup::load: {e:?}")))?
            .ok_or_else(|| RoomGroupError::GroupMissing(self.slot.clone()))?;
        let own_sig_pub = group
            .own_leaf_node()
            .ok_or_else(|| RoomGroupError::SignerMissing(self.slot.clone()))?
            .signature_key()
            .as_slice()
            .to_vec();
        let signer = SignatureKeyPair::read(
            self.provider.storage(),
            &own_sig_pub,
            SignatureScheme::ED25519,
        )
        .ok_or_else(|| RoomGroupError::SignerMissing(self.slot.clone()))?;
        self.group = group;
        self.signer = signer;
        Ok(())
    }

    /// Resolve a device (the key that signed the leaf's vouch) to its MLS leaf
    /// index.
    fn leaf_of(&self, device: &str) -> Result<openmls::prelude::LeafNodeIndex, RoomGroupError> {
        self.group
            .members()
            .find(|m| self.names.of(&m.credential).device == device)
            .map(|m| m.index)
            .ok_or_else(|| RoomGroupError::MemberNotFound(device.to_string()))
    }

    /// The device of every leaf of the group, in leaf order.
    fn credential_ids(&self) -> Vec<String> {
        self.group
            .members()
            .map(|m| self.names.of(&m.credential).device)
            .collect()
    }

    /// What the door checks a leaf against: this group.
    fn door_group(&self) -> DoorGroupOwned {
        DoorGroupOwned {
            room: self.gref.room().to_owned(),
            call: match &self.gref {
                GroupRef::Call { call, .. } => Some(*call),
                GroupRef::Chat { .. } => None,
            },
            group_id: self.group.group_id().as_slice().to_vec(),
            suite: self.gref.suite(),
        }
    }

    /// The door's check of one leaf of this group.
    fn check_door(
        &self,
        credential: &openmls::prelude::Credential,
        leaf_key: &[u8],
        member: Option<&str>,
    ) -> Result<LeafWho, RoomGroupError> {
        check_door_leaf(
            self.door.as_ref(),
            &self.door_group(),
            credential,
            leaf_key,
            member,
            DoorAt::Now,
        )
    }
}

/// A persistent, per-room MLS group (CIRISEdge#499).
///
/// Cheap to clone; **clones share one async mutex**, which is what
/// makes the single-writer invariant hold. Obtain handles through
/// [`RoomGroups::open`] so two callers naming the same
/// `room_id` get clones of the same handle rather than two
/// independent groups.
#[derive(Clone)]
pub struct RoomGroup {
    gref: Arc<GroupRef>,
    slot: Arc<str>,
    inner: Arc<Mutex<RoomGroupInner>>,
}

impl std::fmt::Debug for RoomGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomGroup")
            .field("group", &self.gref)
            .field("ciphersuite_id", &format_args!("0x{CIPHERSUITE_ID:04X}"))
            // How many handles share this group's writer lock. >1 is
            // normal and is the single-writer invariant working.
            .field("handles", &Arc::strong_count(&self.inner))
            .field("state", &"<locked>")
            .finish_non_exhaustive()
    }
}

impl RoomGroup {
    /// The ciphersuite room groups are pinned to.
    pub const fn ciphersuite_id() -> u16 {
        CIPHERSUITE_ID
    }

    /// Which group this is: a room's chat group, or one of its calls' groups.
    pub fn group_ref(&self) -> &GroupRef {
        &self.gref
    }

    /// The room this group belongs to.
    pub fn room_id(&self) -> &str {
        self.gref.room()
    }

    /// The key this group's state is filed under: the lowercase hex of its id.
    pub fn slot(&self) -> &str {
        &self.slot
    }

    /// Create a brand-new room group with this node as the sole
    /// initial member, and persist its epoch-0 state.
    ///
    /// The group's own [`SignatureKeyPair`] is minted **and stored in
    /// the provider** before the group is built — that `store()` call
    /// is what puts the private signing key into the storage map, and
    /// therefore into the snapshot. Skip it and the group reloads
    /// after a restart but can never commit again (CIRISEdge#499:
    /// this is the restart round-trip the tests pin).
    ///
    /// `presentation` is the vouch for `leaf_signer`'s public key in this
    /// group's room, carried as the leaf's `basic` credential (Q-CC-4); the
    /// signer is the leaf's own fresh Ed25519 key ([`mint_leaf_signer`]), never a
    /// federation key. The creator's own leaf passes the door too, and the
    /// member it names is the creator in every claim this group makes.
    ///
    /// # Errors
    /// [`RoomGroupError::RoomNotAGroupRef`] for a room with no group id;
    /// [`RoomGroupError::LeafRefused`] where the door refuses the own leaf;
    /// [`RoomGroupError::CreateFailed`].
    pub async fn create(
        store: RoomState,
        gref: &GroupRef,
        door: Arc<dyn LeafDoorPort>,
        presentation: &LeafPresentation,
        leaf_signer: SignatureKeyPair,
        retained_epochs: u64,
    ) -> Result<Self, RoomGroupError> {
        // Ciphersuite availability gate, before anything is minted.
        if CIPHERSUITE_ID != 0x004D {
            return Err(RoomGroupError::CiphersuiteNotAvailable);
        }
        let group_id = gref.mls_id()?;
        let slot = gref.slot()?;

        let provider = Arc::new(LibcruxProvider::default());
        let signer = leaf_signer;
        signer
            .store(provider.storage())
            .map_err(|e| RoomGroupError::CreateFailed(format!("store signature key: {e:?}")))?;

        // The own leaf at the room's door, before the group exists.
        let own = check_leaf(
            door.as_ref(),
            &DoorGroup {
                room: gref.room(),
                call: match gref {
                    GroupRef::Call { call, .. } => Some(call),
                    GroupRef::Chat { .. } => None,
                },
                group_id: group_id.as_slice(),
                suite: gref.suite(),
                classical_stop_ms: super::leaf::CLASSICAL_STOP_MS,
            },
            Some(presentation),
            &signer.to_public_vec(),
            None,
            DoorAt::Now,
        )?;

        let cred_with_key = CredentialWithKey {
            credential: credential_for(presentation),
            signature_key: signer.to_public_vec().into(),
        };

        let create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            // The ratchet-tree extension is what lets a joiner
            // reconstruct the tree from the Welcome alone; without it
            // a restored group would need an out-of-band tree copy.
            .use_ratchet_tree_extension(true)
            .build();

        // Nothing exists yet to restore: on a panic the fresh provider is
        // dropped with the error.
        let group = crypto_panic::catch_crypto_panic(|| {
            MlsGroup::new_with_group_id(
                provider.as_ref(),
                &signer,
                &create_config,
                group_id,
                cred_with_key,
            )
        })
        .map_err(RoomGroupError::CryptoPanic)?
        .map_err(|e| RoomGroupError::CreateFailed(format!("MlsGroup::new: {e:?}")))?;
        let created_at = now_ms();

        let inner = RoomGroupInner {
            slot: slot.clone(),
            gref: gref.clone(),
            names: Arc::new(Names::new(Arc::clone(&door))),
            door,
            provider,
            signer,
            group,
            store,
            retained_epochs: retained_epochs.max(1),
            held_commits: Vec::new(),
            fork_tips: HashMap::new(),
            row_facts: VecDeque::new(),
            standing: None,
            #[cfg(test)]
            auto_place: true,
            ledger: EpochLedger {
                // CIRISEdge#696 — the lineage: who created this group, when.
                creation: Some(GroupCreation {
                    by: own.device.clone(),
                    at_ms: created_at.timestamp_millis(),
                }),
                ..EpochLedger::default()
            },
            member_joins: HashMap::from([(own.device, created_at)]),
        };

        // Persist the genesis epoch before handing out a handle: a
        // group that exists only in RAM is the same failure the
        // ordering invariant guards against, just at epoch 0. The
        // join map and the ledger go with it (#695, #696).
        inner.persist_genesis().await?;

        Ok(Self {
            gref: Arc::new(gref.clone()),
            slot: Arc::from(slot),
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Join an existing cohort from a `Welcome` (CIRISEdge#500).
    ///
    /// The counterpart to [`Self::create`]. Until this existed the
    /// cohort bootstrap was one-directional: a founder could `create`
    /// a group and [`Self::add_member`] you — producing a Welcome —
    /// and you had no supported way to turn that Welcome into a
    /// [`RoomGroup`]. A node that cannot join a cohort cannot derive
    /// its scoped address in it (CIRISEdge#499), and that failure is
    /// silent, because an RNS destination hash nobody registered is
    /// simply never delivered to.
    ///
    /// `own_key_id` is NOT a parameter: it is
    /// [`RoomKeyMaterial::presentation`], the vouch already carried by the
    /// credential whose private half decrypts this Welcome. Taking it
    /// separately would let the two disagree.
    ///
    /// # What is checked, and in what order
    ///
    /// 1. The ciphersuite gate, before anything is decrypted.
    /// 2. The bytes decode as MLS and carry a Welcome body.
    /// 3. **No group state already exists for `room_id`** — a
    ///    join writes a genesis head pointer, so proceeding would
    ///    displace an existing group's head and strand every snapshot
    ///    it names.
    /// 4. The Welcome stages against this node's key material.
    /// 5. **The group id is the one [`GroupRef::group_id`] derives for
    ///    `room_id`** — checked on the `StagedWelcome`'s group
    ///    context, so a mismatched Welcome never becomes a group at
    ///    all. Accepting one would file another community's group
    ///    under this namespace, and since the exporter context is the
    ///    `room_id`, every secret derived afterwards would be
    ///    derived under a community the group is not for.
    /// 6. Only then is the group constructed and persisted.
    ///
    /// # What is NOT checked
    ///
    /// **Welcome authenticity is not membership authorization.**
    /// openmls proves the Welcome is well-formed and that this node's
    /// key package matches it. It does not prove the sender was
    /// entitled to add this node to this community — that is a
    /// federation-tier question about the sender's standing, and the
    /// answer is not in the Welcome. Callers that need it must gate
    /// before calling; this function deliberately does not invent a
    /// rule for it.
    ///
    /// # Durable before usable
    ///
    /// The returned handle already has its snapshot and head pointer
    /// written, the same discipline that makes a [`RoomCommit`]
    /// durable before it is emittable. A crash immediately after
    /// joining reloads into the group rather than losing membership
    /// that peers have already committed to.
    ///
    /// # Errors
    /// See [`RoomGroupError::NotAWelcome`],
    /// [`RoomGroupError::WelcomeRejected`],
    /// [`RoomGroupError::WelcomeForDifferentGroup`],
    /// [`RoomGroupError::AlreadyJoined`].
    pub async fn join(
        store: RoomState,
        gref: &GroupRef,
        door: Arc<dyn LeafDoorPort>,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        retained_epochs: u64,
    ) -> Result<Self, RoomGroupError> {
        let slot = gref.slot()?;
        // Before consuming the key material: refuse if this node already
        // holds state for the community. `new_from_welcome` consumes the
        // matching KeyPackage's private half even when it fails, so the
        // cheap fail-closed check goes first.
        if let Some(head_raw) = store.group_state_get(&slot, HEAD_SLOT).await? {
            let epoch = decode_head(&head_raw)?;
            return Err(RoomGroupError::AlreadyJoined(slot, epoch));
        }
        let candidate = JoinCandidate::stage(
            store,
            gref,
            door,
            key_material,
            welcome,
            retained_epochs,
            None,
            None,
        )?;
        candidate.persist().await
    }
}

/// A group joined from a Welcome and checked, not yet persisted or held:
/// nothing this node holds has changed. [`RoomGroups::adopt`] makes it the
/// group (replacing a held one only then); dropping it changes nothing.
pub struct JoinCandidate {
    inner: RoomGroupInner,
}

impl std::fmt::Debug for JoinCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinCandidate")
            .field("slot", &self.inner.slot)
            .finish_non_exhaustive()
    }
}

impl JoinCandidate {
    /// Open `welcome` with `key_material` into a group of `gref`, in memory
    /// only, and check it: the group id is `gref`'s, and the GroupInfo's
    /// signer leaf (the committer that sealed it) and every leaf of the joined
    /// tree pass the leaf door (CC M13 items 4 and 7).
    /// `cited` is the row of the Commit the Welcome cites: the row the
    /// joined group's next Commit extends. `committer`, where the caller
    /// knows it, is the member whose row cites that Commit: the signer leaf
    /// must be vouched by that member, so a GroupInfo signed by a leaf another
    /// member vouched is refused with the door's own token (CC R5).
    ///
    /// # Errors
    /// [`RoomGroupError::NotAWelcome`], [`RoomGroupError::WelcomeRejected`],
    /// [`RoomGroupError::WelcomeForDifferentGroup`], or the door's refusal of
    /// the signer leaf ([`RoomGroupError::LeafRefused`],
    /// [`RoomGroupError::LeafWaiting`]).
    #[allow(clippy::too_many_arguments)] // one Welcome and what it is checked against
    pub fn stage(
        store: RoomState,
        gref: &GroupRef,
        door: Arc<dyn LeafDoorPort>,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        retained_epochs: u64,
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<Self, RoomGroupError> {
        use openmls::prelude::{MlsGroupJoinConfig, MlsMessageBodyIn, StagedWelcome};

        let expected = gref.mls_id()?;
        let slot = gref.slot()?;

        if CIPHERSUITE_ID != 0x004D {
            return Err(RoomGroupError::CiphersuiteNotAvailable);
        }

        let msg_in = MlsMessageIn::tls_deserialize(&mut &welcome[..])
            .map_err(|e| RoomGroupError::WireDecodeFailed(format!("{e:?}")))?;
        let MlsMessageBodyIn::Welcome(welcome_body) = msg_in.extract() else {
            return Err(RoomGroupError::NotAWelcome);
        };

        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        // Decrypts the group secrets with the init private key and reads
        // the Welcome's ratchet tree. A panic here or in `into_group` drops
        // `key_material` with the error, as any other refusal does, and
        // nothing has been persisted.
        let staged = crypto_panic::catch_crypto_panic(|| {
            StagedWelcome::new_from_welcome(
                key_material.provider.as_ref(),
                &join_config,
                welcome_body,
                None,
            )
        })
        .map_err(RoomGroupError::CryptoPanic)?
        .map_err(|e| RoomGroupError::WelcomeRejected(format!("{e:?}")))?;

        // Check the group id on the STAGED welcome, so a Welcome for a
        // different community never becomes an MlsGroup at all.
        let got = staged.group_context().group_id();
        if got != &expected {
            door.count(MLS_GROUP_NOT_OF_ROOM);
            return Err(RoomGroupError::WelcomeForDifferentGroup {
                room_id: gref.room().to_string(),
                expected: expected.as_slice().to_vec(),
                got: got.as_slice().to_vec(),
            });
        }

        // The committer that sealed the Welcome signed its GroupInfo: its leaf
        // must pass the door for this group, as any leaf a Commit carries,
        // read in the cited Commit's past.
        let at = cited.map_or(DoorAt::Now, DoorAt::Commit);
        let door_group = DoorGroupOwned {
            room: gref.room().to_owned(),
            call: match gref {
                GroupRef::Call { call, .. } => Some(*call),
                GroupRef::Chat { .. } => None,
            },
            group_id: expected.as_slice().to_vec(),
            suite: gref.suite(),
        };
        {
            let signer_leaf = staged
                .welcome_sender()
                .map_err(|e| RoomGroupError::WelcomeRejected(format!("welcome sender: {e:?}")))?;
            check_door_leaf(
                door.as_ref(),
                &door_group,
                signer_leaf.credential(),
                signer_leaf.signature_key().as_slice(),
                committer,
                at,
            )?;
        }

        let group =
            crypto_panic::catch_crypto_panic(|| staged.into_group(key_material.provider.as_ref()))
                .map_err(RoomGroupError::CryptoPanic)?
                .map_err(|e| RoomGroupError::WelcomeRejected(format!("into_group: {e:?}")))?;

        // CC M13 item 7: every leaf of the joined tree has a vouch in force
        // for the room, read by the same door as any leaf a Commit carries,
        // in the cited Commit's past (which reads item 6's "no leaf whose
        // vouch's end is in the Commit's past" for vouches). Nothing is
        // persisted yet: a refusal here leaves this node as it was.
        let mut asked = LeavesAsked::default();
        for m in group.members() {
            asked.ask(check_door_leaf(
                door.as_ref(),
                &door_group,
                &m.credential,
                &m.signature_key,
                None,
                at,
            ))?;
        }
        asked.done()?;

        // Every member the Welcome shows is 'added' as of the join, for the
        // joiner's own restart-signal bookkeeping (FSD §4.1).
        let joined_at = now_ms();
        let names = Arc::new(Names::new(Arc::clone(&door)));
        let member_joins: HashMap<String, DateTime<Utc>> = group
            .members()
            .map(|m| (names.of(&m.credential).device, joined_at))
            .collect();
        let mut inner = RoomGroupInner {
            slot: slot.clone(),
            gref: gref.clone(),
            door,
            names,
            provider: key_material.provider,
            signer: key_material.signer,
            group,
            store,
            retained_epochs: retained_epochs.max(1),
            held_commits: Vec::new(),
            fork_tips: HashMap::new(),
            row_facts: VecDeque::new(),
            standing: None,
            #[cfg(test)]
            auto_place: true,
            ledger: EpochLedger::default(),
            member_joins,
        };
        // This node joined at the Commit the Welcome cites (its row, where
        // the caller knows it; else [`RoomGroup::joined_at`] tells it later).
        inner.record_applied(cited, None, true);
        Ok(Self { inner })
    }

    /// The epoch the candidate joined at.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }

    /// The tree the candidate joins, the cited Commit's: the device
    /// reference of every leaf, as a reader states a Commit's tree to the
    /// store's readings. The start reading is told it (a tree not stated
    /// does not stand, Kernel 0.6.22).
    #[must_use]
    pub fn joined_tree(&self) -> Vec<String> {
        self.inner.credential_ids()
    }

    /// The presented vouch of every leaf of the tree the candidate joins: the
    /// reader presents their rows with that tree, or no leaf of it is vouched
    /// and the cited Commit stands on nothing.
    #[must_use]
    pub fn joined_presentations(&self) -> Vec<LeafPresentation> {
        self.inner
            .group
            .members()
            .filter_map(|m| presentation_of(&m.credential))
            .collect()
    }

    /// Persist the joined epoch (with the cited row, in one ledger write) and
    /// hand out the group. The same ordering as `create`: a group that exists
    /// only in RAM is membership the node loses on restart while its peers
    /// still count it in the roster.
    ///
    /// # Errors
    /// The sealed store's write.
    async fn persist(self) -> Result<RoomGroup, RoomGroupError> {
        self.inner.persist_genesis().await?;
        let gref = self.inner.gref.clone();
        let slot = self.inner.slot.clone();
        Ok(RoomGroup {
            gref: Arc::new(gref),
            slot: Arc::from(slot),
            inner: Arc::new(Mutex::new(self.inner)),
        })
    }
}

impl RoomGroup {
    /// Reload a room group from the sealed KV, or `Ok(None)` if
    /// this node has never created/joined one for `room_id`.
    ///
    /// Reconstruction is: head pointer → snapshot blob → storage map
    /// → [`MlsGroup::load`] → [`SignatureKeyPair::read`] keyed by the
    /// group's own leaf signature key. Every step is a pure storage
    /// read; nothing is re-derived, so the reloaded group is
    /// byte-identical to the one that was snapshotted.
    ///
    /// Fail-closed throughout: a dangling head, a missing group, or
    /// an unrecoverable signer are all errors, never a silent
    /// downgrade to an older epoch or a fresh group (a silently
    /// rewound group re-uses epoch numbers its peers already
    /// consumed).
    pub async fn load(
        store: RoomState,
        gref: &GroupRef,
        door: Arc<dyn LeafDoorPort>,
        retained_epochs: u64,
    ) -> Result<Option<Self>, RoomGroupError> {
        Ok(load_inner(store, gref, door, retained_epochs)
            .await?
            .map(|inner| Self {
                gref: Arc::new(gref.clone()),
                slot: Arc::from(inner.slot.as_str()),
                inner: Arc::new(Mutex::new(inner)),
            }))
    }

    /// 45.3 — the epoch the store's head pointer names for this group: one
    /// small KV read (the 9-byte head slot), no snapshot load. `None` when
    /// the store holds no state for it.
    ///
    /// # Errors
    /// A store fault or a malformed head.
    pub async fn stored_epoch(&self) -> Result<Option<u64>, RoomGroupError> {
        let store = self.inner.lock().await.store.clone();
        stored_head(&store, &self.slot).await
    }

    /// 45.3 — follow the store: when its head pointer names a LATER epoch
    /// than this handle holds (another handle on the same store applied a
    /// commit: the host's chat driver holds its own), reload this handle's
    /// state from the store in place, so every clone of it — a call's
    /// among them — reads the new epoch. Returns `(from, to)` when it
    /// reloaded, `None` when the handle was already at (or past) the head.
    ///
    /// Never moves a handle BACK: a head below this handle's epoch is left
    /// alone (this handle's own persist moves the head before it reports an
    /// epoch, so that is a writer that lost a race, not a newer state).
    /// Commits held for a later epoch survive the reload.
    ///
    /// The check is one KV read of the head slot; the reload is
    /// [`Self::load`]'s, under this handle's writer lock.
    ///
    /// # Errors
    /// A store fault, a malformed head, or a reload that fails as
    /// [`Self::load`] fails; the handle is left as it was.
    pub async fn refresh_from_store(&self) -> Result<Option<(u64, u64)>, RoomGroupError> {
        let mut inner = self.inner.lock().await;
        let have = inner.epoch();
        let Some(head) = stored_head(&inner.store, &self.slot).await? else {
            return Ok(None);
        };
        if head <= have {
            return Ok(None);
        }
        let Some(mut fresh) = load_inner(
            inner.store.clone(),
            &self.gref,
            Arc::clone(&inner.door),
            inner.retained_epochs,
        )
        .await?
        else {
            return Ok(None);
        };
        let to = fresh.epoch();
        if to <= have {
            return Ok(None);
        }
        let waiting = std::mem::take(&mut inner.held_commits);
        fresh.held_commits = waiting;
        *inner = fresh;
        drop(inner);
        tracing::info!(
            room_id = %self.slot,
            from = have,
            to,
            "room group: another handle on this store moved the room's head; reloaded \
             this handle to it (45.3)"
        );
        Ok(Some((have, to)))
    }
}

/// The epoch the head pointer names, or `None` when the store holds no
/// state for `room_id`.
async fn stored_head(store: &RoomState, room_id: &str) -> Result<Option<u64>, RoomGroupError> {
    match store.group_state_get(room_id, HEAD_SLOT).await? {
        Some(raw) => Ok(Some(decode_head(&raw)?)),
        None => Ok(None),
    }
}

/// [`RoomGroup::load`]'s state, before it becomes a handle (45.3: the
/// in-place reload of [`RoomGroup::refresh_from_store`] reads it too).
async fn load_inner(
    store: RoomState,
    gref: &GroupRef,
    door: Arc<dyn LeafDoorPort>,
    retained_epochs: u64,
) -> Result<Option<RoomGroupInner>, RoomGroupError> {
    let room_id = gref.slot()?;
    let room_id = room_id.as_str();
    let Some(head_raw) = store.group_state_get(room_id, HEAD_SLOT).await? else {
        return Ok(None);
    };
    let epoch = decode_head(&head_raw)?;
    let Some(blob) = store.group_state_get(room_id, epoch).await? else {
        return Err(RoomGroupError::HeadDangling(epoch));
    };
    let map = decode_snapshot(&blob)?;

    let provider = Arc::new(LibcruxProvider::default());
    restore_storage(provider.storage(), map);

    let group_id = gref.mls_id()?;
    let group = MlsGroup::load(provider.storage(), &group_id)
        .map_err(|e| RoomGroupError::SnapshotMalformed(format!("MlsGroup::load: {e:?}")))?
        .ok_or_else(|| RoomGroupError::GroupMissing(room_id.to_string()))?;

    // The own-leaf signature key is the lookup key for the stored
    // SignatureKeyPair. It came out of the same snapshot, so if
    // the group loaded but the signer did not, the snapshot is
    // internally inconsistent — fatal, not degraded.
    let own_sig_pub = group
        .own_leaf_node()
        .ok_or_else(|| RoomGroupError::SignerMissing(room_id.to_string()))?
        .signature_key()
        .as_slice()
        .to_vec();
    let signer = SignatureKeyPair::read(provider.storage(), &own_sig_pub, SignatureScheme::ED25519)
        .ok_or_else(|| RoomGroupError::SignerMissing(room_id.to_string()))?;
    // The own member is the signer of the vouch this node's leaf carries, read
    // back from the same snapshot, so a reload names itself the way its peers
    // do. The port reads the presentation; the term is not the load's to check.
    let names = Arc::new(Names::new(Arc::clone(&door)));
    let own_credential = group
        .own_leaf_node()
        .ok_or_else(|| RoomGroupError::SignerMissing(room_id.to_string()))?
        .credential()
        .clone();
    door.verified(own_credential.serialized_content(), DoorAt::Now)
        .map(|_| ())
        .map_err(|e| match e {
            DoorRead::Refused(r) => RoomGroupError::LeafRefused(r),
            DoorRead::Waiting => RoomGroupError::LeafWaiting,
        })?;
    let mut ledger: EpochLedger = match store.group_state_get(room_id, LEDGER_SLOT).await? {
        Some(blob) => serde_json::from_slice(&blob)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("decode: {e}")))?,
        None => EpochLedger::default(),
    };
    // CIRISEdge#697 — never hand the host a Commit its own group does not
    // hold: a crash between the ledger write and the head move leaves an
    // outbox entry for an epoch the head never reached.
    let dropped = ledger.outbox.split_off(&(epoch + 1));
    if !dropped.is_empty() {
        tracing::warn!(
            room_id,
            head = epoch,
            dropped = ?dropped.keys().collect::<Vec<_>>(),
            "cohort MLS outbox held commits above the durable head (a crash between the \
             ledger write and the head move); dropped — the group will re-commit \
             (history: CIRISEdge#697)"
        );
    }
    // Every persist writes the join map before the head moves, so a head
    // without one is a store this build did not write: refused, not guessed at.
    let member_joins = store
        .member_joins_get(room_id)
        .await?
        .ok_or_else(|| RoomGroupError::MemberJoinsMissing(room_id.to_string()))?;
    Ok(Some(RoomGroupInner {
        slot: room_id.to_string(),
        gref: gref.clone(),
        door,
        names,
        provider,
        signer,
        group,
        store,
        retained_epochs: retained_epochs.max(1),
        held_commits: Vec::new(),
        fork_tips: HashMap::new(),
        row_facts: VecDeque::new(),
        standing: None,
        #[cfg(test)]
        auto_place: true,
        ledger,
        member_joins,
    }))
}

impl RoomGroup {
    /// The group's current epoch.
    pub async fn epoch(&self) -> u64 {
        self.inner.lock().await.epoch()
    }

    /// Number of members currently in the group (including self).
    pub async fn member_count(&self) -> usize {
        self.inner.lock().await.group.members().count()
    }

    /// The bytes of this node's own leaf credential (tests: it is the
    /// presentation, nothing else).
    #[cfg(test)]
    pub(crate) async fn own_credential_bytes(&self) -> Vec<u8> {
        let inner = self.inner.lock().await;
        inner
            .group
            .own_leaf_node()
            .map(|l| l.credential().serialized_content().to_vec())
            .unwrap_or_default()
    }

    /// Who every leaf of the group is, in leaf order.
    pub async fn leaves(&self) -> Vec<LeafWho> {
        let inner = self.inner.lock().await;
        inner
            .group
            .members()
            .map(|m| inner.names.of(&m.credential))
            .collect()
    }

    /// The devices of the group (the key that signed each leaf's vouch), in
    /// leaf order.
    pub async fn member_key_ids(&self) -> Vec<String> {
        self.inner.lock().await.credential_ids()
    }

    /// CIRISEdge#676 — when `key_id` was added to this group, as this node
    /// recorded it (`FSD/MLS_STATE_AT_REST.md` §4.1), or `None` for a
    /// non-member / a member whose add predates the record.
    pub async fn member_added_at(&self, key_id: &str) -> Option<DateTime<Utc>> {
        self.inner.lock().await.member_joins.get(key_id).copied()
    }

    /// CIRISEdge#676 — every current member's recorded add instant.
    pub async fn member_joins(&self) -> HashMap<String, DateTime<Utc>> {
        self.inner.lock().await.member_joins.clone()
    }

    /// CIRISEdge#696 (`FSD/MLS_STATE_AT_REST.md` §4.3) — who created this group
    /// and when, persisted with the group and kept across the creator's
    /// removal. `None` on a group this node joined.
    pub async fn creation(&self) -> Option<GroupCreation> {
        self.inner.lock().await.ledger.creation.clone()
    }

    /// CIRISEdge#697 (§4.3) — every Commit this node authored whose epoch is
    /// durable but which the host has not reported placed, oldest epoch
    /// first, byte-identical to the [`RoomCommit`] first handed out. A
    /// reloaded group hands the host exactly what it still owes the room:
    /// place each, then [`Self::mark_placed`].
    pub async fn unplaced_commits(&self) -> Vec<RoomCommit> {
        self.inner
            .lock()
            .await
            .ledger
            .outbox
            .iter()
            .map(|(epoch, e)| RoomCommit {
                epoch: *epoch,
                commit: e.commit.clone(),
                welcome: e.welcome.clone(),
                prev: e.prev,
                further_prev: e.further_prev.clone(),
                welcome_recipients: e.welcome_recipients.clone(),
            })
            .collect()
    }

    /// CIRISEdge#697 (§4.3) — the host placed `commit` as the row `row`: remove it
    /// from the outbox, durably, and record the row as the Commit's own, so the
    /// node's next Commit extends it.
    ///
    /// Idempotent ([`MarkPlaced::NotOwed`]). The entry leaves memory only after
    /// the ledger write succeeds, so a failed write leaves the debt owed and a
    /// retry writes again.
    ///
    /// # Errors
    /// The ledger encode or the store write (the entry stays owed).
    pub async fn mark_placed(
        &self,
        commit: &RoomCommit,
        row: RowId,
    ) -> Result<MarkPlaced, RoomGroupError> {
        let mut inner = self.inner.lock().await;
        let Some(entry) = inner.ledger.outbox.get(&commit.epoch) else {
            return Ok(MarkPlaced::NotOwed);
        };
        if entry.commit != commit.commit {
            return Ok(MarkPlaced::NotOwed);
        }
        let mut next = inner.ledger.clone();
        next.outbox.remove(&commit.epoch);
        if let Some(rec) = next
            .applied
            .iter_mut()
            .find(|a| a.epoch == commit.epoch && a.row.is_none())
        {
            rec.row = Some(row);
        }
        let ledger = serde_json::to_vec(&next)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("encode: {e}")))?;
        inner
            .store
            .group_state_put(&inner.slot, LEDGER_SLOT, &ledger)
            .await?;
        // Durable: only now forget it in memory.
        inner.ledger = next;
        Ok(MarkPlaced::Removed)
    }

    /// Whether the group is still operational (a removed member's
    /// group goes inactive per RFC 9420).
    pub async fn is_active(&self) -> bool {
        self.inner.lock().await.group.is_active()
    }

    /// The current epoch's cohort exporter secret — the
    /// `exporter_secret` the `community` / `affiliations` scopes need
    /// (CIRISEdge#499).
    ///
    /// The **destination** plane secret — the input to
    /// `k_destination` / `derive_destination`, and therefore to every
    /// scoped Reticulum address this node presents in the cohort.
    ///
    /// Derived under [`ciris_crypto::scope_privacy::DESTINATION_EXPORTER_LABEL`],
    /// which is deliberately distinct from the record plane's label:
    /// the two secrets go to different subsystems, and sharing one PRK
    /// would mean a compromise yielding the record secret
    /// *retroactively deanonymizes all routing* — an adversary
    /// recomputes and links every address the node ever presented,
    /// collapsing exactly the unlinkability scope-native addressing
    /// exists to buy.
    ///
    /// # Errors
    /// [`RoomGroupError::ExportFailed`] on a corrupted group state.
    pub async fn destination_secret(&self) -> Result<RoomSecret, RoomGroupError> {
        self.inner
            .lock()
            .await
            .scope_secret(ciris_crypto::scope_privacy::DESTINATION_EXPORTER_LABEL)
    }

    /// The **record** plane secret — the input to `k_record_id` /
    /// `k_symbol`, derived under
    /// [`ciris_crypto::scope_privacy::RECORD_EXPORTER_LABEL`].
    ///
    /// Independent of [`Self::destination_secret`] by construction; see
    /// there for why the separation is load-bearing rather than tidy.
    ///
    /// # Errors
    /// [`RoomGroupError::ExportFailed`] on a corrupted group state.
    pub async fn record_secret(&self) -> Result<RoomSecret, RoomGroupError> {
        self.inner
            .lock()
            .await
            .scope_secret(ciris_crypto::scope_privacy::RECORD_EXPORTER_LABEL)
    }

    /// CIRISEdge#805 item 5 — the room's STREAM key seed: the current epoch's
    /// MLS exporter secret under [`STREAM_DEK_LABEL`] (with the same
    /// empty exporter context every other cohort secret uses), and the epoch it
    /// was exported at, read under ONE lock so the pair cannot straddle a
    /// commit. Each stream's epoch DEK is derived from this seed
    /// (`transport::av_call_key::stream_epoch_dek`); a room call never mints an
    /// MLS group of its own.
    ///
    /// # Errors
    /// [`RoomGroupError::ExportFailed`] on a corrupted group state.
    pub async fn stream_key_seed(&self) -> Result<(u64, RoomSecret), RoomGroupError> {
        let inner = self.inner.lock().await;
        let seed = inner.scope_secret(STREAM_DEK_LABEL)?;
        Ok((inner.epoch(), seed))
    }

    /// The row of this node's head Commit, where it is known (`None` before
    /// the group's first Commit, or while an authored head is unplaced).
    pub async fn head_row(&self) -> Option<RowId> {
        self.inner.lock().await.head_row()
    }

    /// The trees this node holds, for the store's MLS readings
    /// (`MlsState::trees`): each applied Commit's row and the members of the
    /// tree it left. A Commit with no known row is not stated.
    pub async fn stated_trees(&self) -> BTreeMap<RowId, Vec<String>> {
        self.inner
            .lock()
            .await
            .ledger
            .applied
            .iter()
            .filter_map(|a| a.row.map(|r| (r, a.members.clone())))
            .collect()
    }

    /// The presented vouch of every leaf of the current tree, and the sha256 of
    /// every presentation a recorded tree held (the runtime maps them to the
    /// vouch rows it presents with the trees).
    pub async fn presentations(&self) -> (Vec<LeafPresentation>, Vec<[u8; 32]>) {
        let inner = self.inner.lock().await;
        let now: Vec<LeafPresentation> = inner
            .group
            .members()
            .filter_map(|m| presentation_of(&m.credential))
            .collect();
        let mut seen: Vec<[u8; 32]> = inner
            .ledger
            .applied
            .iter()
            .flat_map(|a| a.presentations.iter().copied())
            .collect();
        seen.sort_unstable();
        seen.dedup();
        (now, seen)
    }

    /// The trees of the sibling lines this node holds, read without moving the
    /// group: for each fork head, the tree after it and after each held Commit
    /// that extends it, in `prev` order. The Kernel reads a Commit as standing
    /// only over the tree its caller states for it, so a node that is on a
    /// branch a later Commit decides against learns it only by stating the
    /// other line's trees, which it computes from the fork point it kept.
    ///
    /// A fork head whose fork point is gone, or that does not apply, is
    /// `unreadable`; a held Commit of a line that stops applying ends the line.
    ///
    /// # Errors
    /// The group does not reload after the reading (its state is put back
    /// first, byte for byte).
    pub async fn sibling_lines(&self) -> Result<SiblingLines, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        guard.read_sibling_lines().await
    }

    /// Whether this node may author a Commit now: its head Commit's row is
    /// known (placed, or the row its join cites).
    pub async fn head_placed(&self) -> bool {
        self.inner.lock().await.author_prev().is_ok()
    }

    /// The presented vouch of this node's own leaf.
    pub async fn own_presentation(&self) -> Option<LeafPresentation> {
        let inner = self.inner.lock().await;
        inner
            .group
            .own_leaf_node()
            .and_then(|l| presentation_of(l.credential()))
    }

    /// Tests: how many times this node's door counted `token`.
    #[cfg(test)]
    pub(crate) async fn door_count(&self, token: &str) -> usize {
        self.inner.lock().await.door.counted(token)
    }

    /// Whether this node may hand out a call key now: the current epoch's Commit
    /// stands and no removal is pending at its head (counted
    /// `mls_call_key_refused_not_standing` / `mls_call_key_refused_removal_pending`
    /// where not). A group with no [`Standing`] set is not gated on it, but a
    /// stranded one is.
    pub async fn call_key_allowed(&self) -> bool {
        self.inner.lock().await.call_key_allowed()
    }

    /// The current epoch and its stream key seed, where this node's head is on
    /// a standing branch, and `None` where it is not. A removal still owed does
    /// not withhold them: a receiver opens what was sealed before the Commit
    /// that realises it, and a sender stops on its own clock (CC 5.1: the
    /// previous epoch's key for at most T from the instant it holds a removal).
    ///
    /// # Errors
    /// [`RoomGroupError::ExportFailed`] on a corrupted group state.
    pub async fn standing_stream_seed(&self) -> Result<Option<(u64, RoomSecret)>, RoomGroupError> {
        let inner = self.inner.lock().await;
        if !inner.branch_stands() {
            return Ok(None);
        }
        Ok(Some((inner.epoch(), inner.scope_secret(STREAM_DEK_LABEL)?)))
    }

    /// Whether this device's sends on the group are held, and why (the
    /// cause's byte the runtime set).
    pub async fn sends_held(&self) -> Option<u8> {
        self.inner.lock().await.ledger.sends_held
    }

    /// Hold this device's sends on the group for `cause` (persisted with the
    /// group). `true` where they were not held before.
    ///
    /// # Errors
    /// The ledger write.
    pub async fn hold_sends(&self, cause: u8) -> Result<bool, RoomGroupError> {
        let mut inner = self.inner.lock().await;
        if inner.ledger.sends_held.is_some() {
            return Ok(false);
        }
        inner.ledger.sends_held = Some(cause);
        inner.persist_ledger().await?;
        Ok(true)
    }

    /// Release a hold set by [`Self::hold_sends`]. `true` where one was set.
    ///
    /// # Errors
    /// The ledger write.
    pub async fn release_sends(&self) -> Result<bool, RoomGroupError> {
        let mut inner = self.inner.lock().await;
        if inner.ledger.sends_held.take().is_none() {
            return Ok(false);
        }
        inner.persist_ledger().await?;
        Ok(true)
    }

    /// Add one device of `member` from a KeyPackage it published, advance
    /// the epoch, persist, and *then* return the wire artifacts. The device is
    /// the one whose key signed the vouch the KeyPackage presents.
    ///
    /// The KeyPackage's ciphersuite is checked **before** the roster
    /// is touched so a mismatched member cannot leave the group in a
    /// partially-advanced state.
    pub async fn add_member(
        &self,
        member: &str,
        key_package: KeyPackage,
    ) -> Result<RoomCommit, RoomGroupError> {
        self.add_member_at(member, key_package, now_ms()).await
    }

    /// [`Self::add_member`] with an explicit instant for the join map
    /// (CIRISEdge#676). The instant decides nothing about Commits.
    pub async fn add_member_at(
        &self,
        member: &str,
        key_package: KeyPackage,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        let change = GroupChange {
            add: vec![(member.to_owned(), key_package)],
            ..GroupChange::default()
        };
        self.inner.lock().await.commit_change(change, at).await
    }

    /// Make one Commit of several changes: leaves removed, KeyPackages added
    /// and this node's own leaf renewed, in any mix (CC 5.1: a committer
    /// removes every ended leaf in the Commit it places, whatever else the
    /// Commit does). With nothing named it is a bare self-update.
    ///
    /// # Errors
    /// [`RoomGroupError::MemberNotFound`] where a device to remove has no
    /// leaf; [`RoomGroupError::CiphersuiteMismatch`]; the door's refusal of a
    /// new leaf; [`RoomGroupError::HeadNotPlaced`]; an MLS failure. Nothing
    /// advanced on any of them.
    pub async fn change(&self, change: GroupChange) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        guard.commit_change(change, now_ms()).await
    }

    /// The rows the next Commit this node authors extends and decides against
    /// (`prev`, `further_prev`); `None` while the head has no known row.
    pub async fn next_parents(&self) -> Option<(Option<RowId>, Vec<RowId>)> {
        self.inner.lock().await.author_prev().ok()
    }

    /// Each leaf of the group: who it is, and the vouch it presents.
    pub async fn presented_leaves(&self) -> Vec<(LeafWho, Option<LeafPresentation>)> {
        let inner = self.inner.lock().await;
        inner
            .group
            .members()
            .map(|m| {
                (
                    inner.names.of(&m.credential),
                    presentation_of(&m.credential),
                )
            })
            .collect()
    }

    /// Remove the leaf of the device `key_id`, advance the epoch, persist,
    /// and *then* return the wire artifacts.
    pub async fn remove_member(&self, key_id: &str) -> Result<RoomCommit, RoomGroupError> {
        let change = GroupChange {
            remove: vec![key_id.to_owned()],
            ..GroupChange::default()
        };
        self.change(change).await
    }

    /// Remove every leaf of each of `members` in ONE Commit (CC 5.1: removals
    /// inside one coalescing window make one Commit), advance the epoch,
    /// persist, and *then* return the wire artifacts. Members that hold no
    /// leaf are skipped; none at all is [`RoomGroupError::MemberNotFound`].
    ///
    /// # Errors
    /// [`RoomGroupError::MemberNotFound`] where no member named has a leaf;
    /// [`RoomGroupError::HeadNotPlaced`]; an MLS failure (nothing advanced).
    pub async fn remove_members(&self, members: &[String]) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        let remove = guard.devices_of(members);
        if remove.is_empty() {
            return Err(RoomGroupError::MemberNotFound(members.join(",")));
        }
        let change = GroupChange {
            remove,
            ..GroupChange::default()
        };
        guard.commit_change(change, now_ms()).await
    }

    /// Rotate this node's own leaf (an MLS self-update commit),
    /// advancing the epoch without a roster change.
    ///
    /// This is the forward-secrecy lever for a cohort: the exporter
    /// secret changes, so records sealed under the old epoch's
    /// `k_record_id` / `k_symbol` are not readable from the new
    /// epoch's derivation, which is what §3.5 `rotate-forward` wants.
    pub async fn rotate(&self) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        guard.commit_rotate().await
    }

    /// Apply a Commit produced by another member, identified by the row that
    /// carries it, and persist before returning.
    ///
    /// Same ordering discipline as an authored Commit: an applied-but-unpersisted
    /// remote Commit means a restart rewinds this node behind its cohort.
    ///
    /// Nothing ranks two Commits (CC 5.1: not by instant, arrival or digest). Where
    /// the Commit sits against this node's applied line is all that decides what
    /// happens to it:
    ///
    /// - it extends this node's head (`prev` is the head row, or `None` on a group
    ///   with no Commit yet): applied, then any held Commit that extends the new
    ///   head, in `prev` order, with one persist at the end
    ///   ([`CommitApplyOutcome::Applied`]);
    /// - it extends an earlier applied Commit: a *sibling*. It is recorded in the
    ///   fork table, applies to nothing, and the fork point's snapshot is kept until
    ///   a deciding Commit stands ([`CommitApplyOutcome::Sibling`];
    ///   [`Self::resolve_forks`]);
    /// - it extends a row this node has not applied: held, bounded by
    ///   [`MAX_HELD_COMMITS`] ([`CommitApplyOutcome::Deferred`]);
    /// - it is one already applied: [`CommitApplyOutcome::AlreadyApplied`].
    ///
    /// # Errors
    /// [`RoomGroupError::ExternalCommitRefused`] on an external commit;
    /// [`RoomGroupError::ForkTableFull`] / [`RoomGroupError::ForkPointGone`] on a
    /// sibling this node cannot keep; the decode, the door's refusals and the
    /// MLS processing error of a Commit that fails to apply (nothing merged).
    pub async fn apply_remote_commit(
        &self,
        commit: &[u8],
        row: RowId,
        prev: Option<RowId>,
    ) -> Result<CommitApplyOutcome, RoomGroupError> {
        self.apply_remote_commit_row(commit, row, prev, CommitRowFacts::default())
            .await
    }

    /// [`Self::apply_remote_commit`] with what the Commit's row states that
    /// its message must agree with ([`CommitRowFacts`]): the runtime's path.
    ///
    /// # Errors
    /// As [`Self::apply_remote_commit`]; [`RoomGroupError::AddNotCited`] and
    /// `leaf_vouch_not_by_member` where the message disagrees with its row.
    pub async fn apply_remote_commit_row(
        &self,
        commit: &[u8],
        row: RowId,
        prev: Option<RowId>,
        facts: CommitRowFacts,
    ) -> Result<CommitApplyOutcome, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        inner.check_commit_frame(commit)?;
        inner.note_facts(row, facts);

        if let Some(done) = inner.ledger.applied.iter().find(|a| a.row == Some(row)) {
            return Ok(CommitApplyOutcome::AlreadyApplied(done.epoch));
        }
        if inner.ledger.forks.iter().any(|f| f.row == row) {
            return Ok(CommitApplyOutcome::Sibling {
                fork_heads: inner.ledger.forks.len(),
            });
        }

        let extends_head = match inner.ledger.applied.last() {
            None => prev.is_none(),
            Some(head) => head.row.is_some() && head.row == prev,
        };
        if !extends_head {
            return inner.sibling_or_hold(commit, row, prev).await;
        }

        let before = inner.credential_ids();
        inner.apply_one(row, prev, commit)?;
        // Drain what extends the new head, in `prev` order.
        loop {
            let tip = inner.head_row();
            let Some(at) = inner
                .held_commits
                .iter()
                .position(|h| h.prev.is_some() && h.prev == tip)
            else {
                break;
            };
            let held = inner.held_commits.remove(at);
            if let Err(e) = inner.apply_one(held.row, held.prev, &held.bytes) {
                tracing::warn!(
                    room_id = %inner.slot,
                    error = %e,
                    "held room commit failed to apply when its turn came; dropped"
                );
                break;
            }
        }
        inner.note_members(&before);
        let sealed = inner
            .persist_and_seal(Vec::new(), None, Vec::new(), None, Vec::new())
            .await?;
        Ok(CommitApplyOutcome::Applied(sealed.epoch()))
    }

    /// Tell the group the row of the Commit this node joined at (the one its
    /// Welcome cites): the row the node's next Commit extends.
    ///
    /// # Errors
    /// The ledger write.
    pub async fn joined_at(&self, row: RowId) -> Result<(), RoomGroupError> {
        let mut inner = self.inner.lock().await;
        if let Some(rec) = inner
            .ledger
            .applied
            .last_mut()
            .filter(|r| r.joined && r.row.is_none())
        {
            rec.row = Some(row);
            inner.persist_ledger().await?;
        }
        Ok(())
    }

    /// Set the runtime's reading of which Commits stand.
    pub async fn set_standing(&self, standing: Arc<dyn Standing>) {
        self.inner.lock().await.standing = Some(standing);
    }

    /// Whether this node's leaf is not in the deciding line: it holds no standing
    /// state, derives no key, and asks for a Welcome (a standing member re-adds
    /// it, [`Self::readd_member`]).
    pub async fn stranded(&self) -> bool {
        self.inner.lock().await.ledger.stranded
    }

    /// The device keys of every leaf of the tree the Commit `row` left, as this
    /// node holds it: `Some` where this node applied that Commit, `None` where it
    /// holds no tree for it (counted `mls_commit_no_tree_here`; the kernel then
    /// reads the Commit as not standing here, which is correct, not an error).
    /// A Commit row carries no signed leaf set.
    pub async fn commit_leaves(&self, row: &RowId) -> Option<Vec<[u8; 32]>> {
        let inner = self.inner.lock().await;
        let found = inner
            .ledger
            .applied
            .iter()
            .find(|a| a.row.as_ref() == Some(row))
            .map(|a| a.leaves.clone());
        if found.is_none() {
            inner.door.count(MLS_COMMIT_NO_TREE_HERE);
        }
        found
    }

    /// The sibling heads this node holds: the rows its next Commit names in
    /// `further_prev`.
    pub async fn fork_heads(&self) -> Vec<RowId> {
        self.inner
            .lock()
            .await
            .ledger
            .forks
            .iter()
            .map(|f| f.row)
            .collect()
    }

    /// The head of each sibling line now, as the last reading of the lines
    /// ([`Self::sibling_lines`]) followed it: what the next Commit names.
    pub async fn fork_tips(&self) -> Vec<RowId> {
        self.inner.lock().await.fork_heads_now()
    }

    /// Ask the [`Standing`] port which branch stands, and act on the answer.
    ///
    /// - the head stands and no sibling does: the siblings are dropped and their
    ///   fork snapshots released;
    /// - the head does not stand and exactly one sibling does: this node rolls
    ///   back to the retained fork point and applies that deciding line in `prev`
    ///   order (`mls_fork_deciding_line_applied`); if its leaf is not in that line
    ///   (the snapshot is gone, the line does not apply, or removes this node), the
    ///   group is [`stranded`](Self::stranded) (`mls_group_stranded`);
    /// - anything else (both stand, none does, a row awaited): nothing moves.
    ///
    /// No external commit is ever built or accepted.
    ///
    /// # Errors
    /// The ledger or snapshot write.
    pub async fn resolve_forks(&self) -> Result<ForkOutcome, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let stranded = inner.ledger.stranded;
        let Some(port) = inner.standing.clone() else {
            return Ok(if stranded {
                ForkOutcome::Stranded
            } else {
                ForkOutcome::NoFork
            });
        };
        if inner.ledger.forks.is_empty() {
            return Ok(if stranded {
                ForkOutcome::Stranded
            } else {
                ForkOutcome::NoFork
            });
        }
        let Some(head) = inner.head_row() else {
            return Ok(ForkOutcome::Pending);
        };
        let head_answer = port.branch(&inner.gref, &head);
        let answers: Vec<StandingAnswer> = inner
            .ledger
            .forks
            .iter()
            .map(|f| port.branch(&inner.gref, &f.row))
            .collect();
        let standing: Vec<usize> = answers
            .iter()
            .enumerate()
            .filter(|(_, a)| **a == StandingAnswer::Stands)
            .map(|(i, _)| i)
            .collect();
        match head_answer {
            StandingAnswer::Stands if answers.iter().all(|a| *a == StandingAnswer::DoesNot) => {
                let dropped = std::mem::take(&mut inner.ledger.forks);
                let n = dropped.len();
                inner.persist_ledger().await?;
                inner.release_fork_snapshots(&dropped).await;
                Ok(ForkOutcome::SiblingsDropped(n))
            }
            StandingAnswer::DoesNot if standing.len() == 1 => {
                let fork = inner.ledger.forks[standing[0]].clone();
                inner.apply_deciding_line(fork).await
            }
            _ => Ok(ForkOutcome::Pending),
        }
    }

    /// Re-add a stale leaf: the Commit a standing member makes to take a device
    /// of `member` out of the tree and put it back from `key_package` (an
    /// unspent or last-resort KeyPackage of that device, which its vouch
    /// names), with the Welcome that gets it back in
    /// (`mls_stale_leaf_readded`). One Commit carries both the removal and the
    /// add. The host places it and the Welcome; J11 runs the loop.
    ///
    /// # Errors
    /// [`RoomGroupError::MemberNotFound`] where that device has no leaf;
    /// [`RoomGroupError::CiphersuiteMismatch`]; the door's refusal of the new
    /// leaf; [`RoomGroupError::HeadNotPlaced`]; an MLS failure.
    pub async fn readd_member(
        &self,
        member: &str,
        key_package: KeyPackage,
    ) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        let leaf = key_package.leaf_node();
        let device = guard.names.of(leaf.credential()).device;
        if guard.leaf_of(&device).is_err() {
            // A leaf the door refuses says so; one it passes has none here.
            let key = leaf.signature_key().as_slice();
            guard.check_door(leaf.credential(), key, Some(member))?;
            return Err(RoomGroupError::MemberNotFound(device));
        }
        let change = GroupChange {
            remove: vec![device],
            add: vec![(member.to_owned(), key_package)],
            renew: None,
        };
        guard.commit_change(change, now_ms()).await
    }

    /// Renew this node's own leaf: a self-update that replaces the leaf's
    /// signature key with `new_signer`'s and its credential with a fresh vouch
    /// (`presentation`), signed by the old leaf key. CC 5.1 (R11): a leaf whose
    /// vouch lapsed is accepted on exactly this Commit.
    ///
    /// # Errors
    /// The door's refusal of the new leaf; [`RoomGroupError::HeadNotPlaced`];
    /// an MLS failure (nothing advanced).
    pub async fn renew_leaf(
        &self,
        new_signer: SignatureKeyPair,
        presentation: &LeafPresentation,
    ) -> Result<RoomCommit, RoomGroupError> {
        let change = GroupChange {
            renew: Some((new_signer, presentation.clone())),
            ..GroupChange::default()
        };
        self.change(change).await
    }
}

impl RoomGroupInner {
    /// The frame of a Commit, before anything is classified: it must be a
    /// protocol message holding a Commit, and not an external one.
    fn check_commit_frame(&self, commit: &[u8]) -> Result<(), RoomGroupError> {
        let msg_in = MlsMessageIn::tls_deserialize(&mut &*commit)
            .map_err(|e| RoomGroupError::WireDecodeFailed(format!("commit decode: {e:?}")))?;
        let proto: ProtocolMessage = msg_in.try_into_protocol_message().map_err(|e| {
            RoomGroupError::WireDecodeFailed(format!("not a protocol message: {e:?}"))
        })?;
        if proto.content_type() != ContentType::Commit {
            return Err(RoomGroupError::NotACommit);
        }
        if proto.is_external() {
            self.door.count(MLS_EXTERNAL_COMMIT_REFUSED);
            return Err(RoomGroupError::ExternalCommitRefused);
        }
        Ok(())
    }

    /// Apply one Commit that extends the head, and record it. No persist.
    fn apply_one(
        &mut self,
        row: RowId,
        prev: Option<RowId>,
        bytes: &[u8],
    ) -> Result<(), RoomGroupError> {
        self.process_and_merge_commit(bytes, DoorAt::Commit(row))?;
        self.record_applied(Some(row), prev, false);
        self.door.count(MLS_COMMIT_APPLIED);
        Ok(())
    }

    /// Members a Commit added are 'added' now; members it removed leave the join
    /// map (CIRISEdge#676).
    fn note_members(&mut self, before: &[String]) {
        let after = self.credential_ids();
        let at = now_ms();
        for m in &after {
            if !before.contains(m) {
                self.member_joins.entry(m.clone()).or_insert(at);
            }
        }
        self.member_joins.retain(|m, _| after.contains(m));
    }

    /// The epoch of the state a Commit that extends `prev` forks from, where
    /// `prev` is an applied row behind the head (or the group's root).
    fn fork_point(&self, prev: Option<RowId>) -> Option<u64> {
        let applied = &self.ledger.applied;
        let head = applied.len().checked_sub(1)?;
        if let Some(p) = prev {
            applied
                .iter()
                .position(|a| a.row == Some(p))
                .filter(|i| *i < head)
                .map(|i| applied[i].epoch)
        } else {
            let first = applied.first()?;
            (first.prev.is_none() && !first.joined).then(|| first.epoch.saturating_sub(1))
        }
    }

    /// A Commit that does not extend the head: a sibling of an applied Commit, or
    /// one that names a row this node has not applied.
    async fn sibling_or_hold(
        &mut self,
        commit: &[u8],
        row: RowId,
        prev: Option<RowId>,
    ) -> Result<CommitApplyOutcome, RoomGroupError> {
        let Some(fork_epoch) = self.fork_point(prev) else {
            self.hold_commit(row, prev, commit.to_vec());
            let waiting_on = prev.unwrap_or([0; 32]);
            return Ok(CommitApplyOutcome::Deferred { waiting_on });
        };
        if self.ledger.forks.len() >= MLS_FORK_TABLE_MAX {
            self.door.count(MLS_COMMIT_FORK_TABLE_FULL);
            return Err(RoomGroupError::ForkTableFull);
        }
        // The fork point's state must be there to return to.
        if self
            .store
            .group_state_get(&self.slot, fork_epoch)
            .await?
            .is_none()
        {
            return Err(RoomGroupError::ForkPointGone(fork_epoch));
        }
        // Nothing is recorded that has not read at its fork point, the door
        // included: a sibling that does not process there is refused as an
        // apply would refuse it, and the ledger is not touched.
        self.sibling_reads(fork_epoch, commit, row).await?;
        self.ledger.forks.push(ForkHead {
            row,
            prev,
            bytes: commit.to_vec(),
            fork_epoch,
        });
        self.persist_ledger().await?;
        self.door.count(MLS_COMMIT_SIBLING_RECORDED);
        Ok(CommitApplyOutcome::Sibling {
            fork_heads: self.ledger.forks.len(),
        })
    }

    /// Process `commit` against the state kept at `fork_epoch`, the door
    /// included, and put the group's storage, signer and MLS group back as
    /// they were whatever the outcome: whether the sibling reads at all.
    async fn sibling_reads(
        &mut self,
        fork_epoch: u64,
        commit: &[u8],
        row: RowId,
    ) -> Result<(), RoomGroupError> {
        let before_map = self
            .provider
            .storage()
            .values
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let before_signer = self.signer.clone();
        let tried = match self.restore_epoch(fork_epoch).await {
            Ok(()) => self.process_and_merge_commit(commit, DoorAt::Commit(row)),
            Err(e) => Err(e),
        };
        restore_storage(self.provider.storage(), before_map);
        self.signer = before_signer;
        self.reload_group()?;
        tried
    }

    /// Delete the snapshot of each dropped fork's fork point once nothing keeps it
    /// (the retention window, another open fork).
    async fn release_fork_snapshots(&self, dropped: &[ForkHead]) {
        let current = self.epoch();
        for f in dropped {
            let in_window = current.saturating_sub(self.retained_epochs) < f.fork_epoch;
            let still_open = self
                .ledger
                .forks
                .iter()
                .any(|g| g.fork_epoch == f.fork_epoch);
            if in_window || still_open || f.fork_epoch == current {
                continue;
            }
            let _ = self
                .store
                .group_state_delete(&self.slot, f.fork_epoch)
                .await;
        }
    }

    /// Reload the MLS group from storage already restored.
    fn reload_group(&mut self) -> Result<(), RoomGroupError> {
        let id = self.gref.mls_id()?;
        let group = MlsGroup::load(self.provider.storage(), &id)
            .map_err(|e| RoomGroupError::ApplyFailed(format!("MlsGroup::load: {e:?}")))?
            .ok_or_else(|| RoomGroupError::GroupMissing(self.slot.clone()))?;
        self.group = group;
        Ok(())
    }

    /// [`RoomGroup::sibling_lines`]: each fork head's line applied from its fork
    /// point, its trees read, and the group's storage, signer and MLS group
    /// put back as they were. The ledger is not touched (nothing is recorded),
    /// and nothing is persisted.
    async fn read_sibling_lines(&mut self) -> Result<SiblingLines, RoomGroupError> {
        let mut out = SiblingLines::default();
        self.fork_tips.clear();
        if self.ledger.forks.is_empty() {
            return Ok(out);
        }
        let before_map = self
            .provider
            .storage()
            .values
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let before_signer = self.signer.clone();
        let forks = self.ledger.forks.clone();
        for f in forks {
            if self.restore_epoch(f.fork_epoch).await.is_err()
                || self
                    .process_and_merge_commit(&f.bytes, DoorAt::Commit(f.row))
                    .is_err()
            {
                out.unreadable.push(f.row);
                continue;
            }
            out.trees.push(self.line_tree(f.row, f.prev));
            let mut tip = f.row;
            let mut used: HashSet<RowId> = HashSet::new();
            while let Some(h) = self
                .held_commits
                .iter()
                .find(|h| h.prev == Some(tip) && !used.contains(&h.row))
            {
                let (row, prev, bytes) = (h.row, h.prev, h.bytes.clone());
                used.insert(row);
                if self
                    .process_and_merge_commit(&bytes, DoorAt::Commit(row))
                    .is_err()
                {
                    break;
                }
                out.trees.push(self.line_tree(row, prev));
                tip = row;
            }
            self.fork_tips.insert(f.row, tip);
        }
        restore_storage(self.provider.storage(), before_map);
        self.signer = before_signer;
        self.reload_group()?;
        Ok(out)
    }

    /// The tree the group holds now, as one [`LineTree`] of `row`.
    fn line_tree(&self, row: RowId, prev: Option<RowId>) -> LineTree {
        LineTree {
            row,
            prev,
            members: self.credential_ids(),
            presentations: self
                .group
                .members()
                .filter_map(|m| presentation_of(&m.credential))
                .collect(),
        }
    }

    /// Mark the group stranded.
    async fn strand(&mut self) -> Result<ForkOutcome, RoomGroupError> {
        self.ledger.stranded = true;
        self.persist_ledger().await?;
        self.door.count(MLS_GROUP_STRANDED);
        Ok(ForkOutcome::Stranded)
    }

    /// Roll back to the fork point and apply the deciding line: the sibling head
    /// `fork` and every held Commit that extends it, in `prev` order.
    async fn apply_deciding_line(&mut self, fork: ForkHead) -> Result<ForkOutcome, RoomGroupError> {
        let before_map = self
            .provider
            .storage()
            .values
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let before_ledger = self.ledger.clone();
        let before_members = self.credential_ids();
        let old_epoch = self.epoch();

        // The state this node kept at the fork point. A node whose snapshot is
        // gone cannot return to it: its leaf is not in the line it kept.
        if self.restore_epoch(fork.fork_epoch).await.is_err() {
            return self.strand().await;
        }
        let keep = self
            .ledger
            .applied
            .iter()
            .position(|a| a.epoch > fork.fork_epoch)
            .unwrap_or(self.ledger.applied.len());
        self.ledger.applied.truncate(keep);
        self.ledger.outbox.retain(|e, _| *e <= fork.fork_epoch);
        let mut held = std::mem::take(&mut self.held_commits);

        let mut ok = self.apply_one(fork.row, fork.prev, &fork.bytes).is_ok();
        while ok {
            let tip = self.head_row();
            let Some(at) = held.iter().position(|h| h.prev.is_some() && h.prev == tip) else {
                break;
            };
            let next = held.remove(at);
            ok = self.apply_one(next.row, next.prev, &next.bytes).is_ok();
        }
        if !ok || !self.group.is_active() {
            // Not in the line: put this node's state back as it was, flagged.
            restore_storage(self.provider.storage(), before_map);
            self.reload_group()?;
            self.ledger = before_ledger;
            self.held_commits = held;
            return self.strand().await;
        }

        self.held_commits = held;
        let applied = self.ledger.applied.clone();
        self.ledger.forks.retain(|f| {
            f.row != fork.row
                && f.prev
                    .is_some_and(|p| applied.iter().rev().skip(1).any(|a| a.row == Some(p)))
        });
        self.note_members(&before_members);
        let new_epoch = self.epoch();
        let sealed = self
            .persist_and_seal(Vec::new(), None, Vec::new(), None, Vec::new())
            .await?;
        // The abandoned line's snapshots above the new head.
        for e in (new_epoch + 1)..=old_epoch {
            let _ = self.store.group_state_delete(&self.slot, e).await;
        }
        self.release_fork_snapshots(std::slice::from_ref(&fork))
            .await;
        self.door.count(MLS_FORK_DECIDING_LINE_APPLIED);
        Ok(ForkOutcome::DecidingLineApplied {
            epoch: sealed.epoch(),
        })
    }
}

/// The door's check of everything a staged Commit brings in or is made by
/// (CC 5.1): each Add's new leaf, each Update's new leaf, and the committer's
/// leaf, whose new leaf the Commit's update path installs when it has one.
///
/// A lapsed committer is accepted on exactly a Commit that replaces its own leaf
/// (CC 5.1, R11): the path's new leaf is what is checked then, and the old
/// leaf's signature is not. A Commit with no path leaves the committer's leaf as
/// it is, and that leaf must be in force.
#[allow(clippy::too_many_arguments)] // one staged Commit and where it is read
fn door_check_staged(
    door: &dyn LeafDoorPort,
    group: &DoorGroupOwned,
    names: &Names,
    members: &[(LeafNodeIndex, String)],
    sender_credential: &openmls::prelude::Credential,
    sender_key: Option<&[u8]>,
    staged: &StagedCommit,
    at: DoorAt,
    facts: &CommitRowFacts,
) -> Result<(), RoomGroupError> {
    // CC 5.1 P5:93: the MLS sender is a leaf vouched by the member the row's
    // signer speaks for, read at that row; the door's `not_by_member` tells
    // another member's leaf apart.
    let committer = facts
        .signer
        .clone()
        .unwrap_or_else(|| names.of(sender_credential).member);
    // CC 5.1 P5:97: each Add is a KeyPackage the row cites, byte for byte.
    if let Some(cited) = &facts.cited_packages {
        let cited: Vec<Vec<u8>> = cited
            .iter()
            .filter_map(|m| key_package_bytes_of(m))
            .collect();
        for add in staged.add_proposals() {
            let kp = add
                .add_proposal()
                .key_package()
                .tls_serialize_detached()
                .map_err(|e| RoomGroupError::ApplyFailed(format!("key package encode: {e:?}")))?;
            if !cited.contains(&kp) {
                door.count(MLS_COMMIT_ADD_NOT_CITED);
                return Err(RoomGroupError::AddNotCited);
            }
        }
    }
    let mut asked = LeavesAsked::default();
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        asked.ask(check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            None,
            at,
        ))?;
    }
    for update in staged.update_proposals() {
        let leaf = update.update_proposal().leaf_node();
        let owner = match update.sender() {
            Sender::Member(idx) => members
                .iter()
                .find(|(i, _)| i == idx)
                .map(|(_, m)| m.as_str()),
            _ => None,
        };
        asked.ask(check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            owner,
            at,
        ))?;
    }
    asked.ask(match staged.update_path_leaf_node() {
        Some(leaf) => check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            Some(&committer),
            at,
        ),
        None => check_door_leaf(
            door,
            group,
            sender_credential,
            sender_key.unwrap_or_default(),
            Some(&committer),
            at,
        ),
    })?;
    asked.done()
}

/// The KeyPackage a row's `message` carries (the `MlsMessage` framing edge
/// mints), as its own TLS encoding: what an Add's KeyPackage is compared
/// with. `None` for bytes that are no KeyPackage message.
fn key_package_bytes_of(message: &[u8]) -> Option<Vec<u8>> {
    let msg = MlsMessageIn::tls_deserialize(&mut &*message).ok()?;
    let openmls::prelude::MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
        return None;
    };
    kp.tls_serialize_detached().ok()
}

/// Overwrite an openmls in-memory storage map wholesale.
///
/// `MemoryStorage::values` is a public `RwLock<HashMap<..>>`
/// (openmls_memory_storage 0.5.0), which is precisely what makes the
/// snapshot design possible without implementing the ~45-method
/// synchronous `StorageProvider` over an async KV (CIRISEdge#217 —
/// see module docs).
/// CIRISEdge#676 (`FSD/MLS_STATE_AT_REST.md` §3) — the on-disk form of a
/// [`RoomKeyMaterial`]: `CKM2` ‖ u32 pk_len ‖ signer public key ‖ u32
/// pres_len ‖ presented vouch ‖ the provider's storage snapshot (the same codec
/// as group state). Sealed by the store it is written to. `CKM2` replaces `CKM1`,
/// which carried a key id where the presentation is; no `CKM1` blob was ever
/// written by a released build (the `rooms-mls` feature has been off).
const KEY_MATERIAL_MAGIC: &[u8; 4] = b"CKM2";

/// Encode pending-join material for the sealed store.
///
/// # Errors
/// [`RoomGroupError::SnapshotMalformed`] if the storage map cannot be
/// encoded.
pub fn key_material_to_bytes(material: &RoomKeyMaterial) -> Result<Vec<u8>, RoomGroupError> {
    let map = material
        .provider
        .storage()
        .values
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let snapshot = encode_snapshot(&map)?;
    let pk = material.signer.to_public_vec();
    let kid = material.presentation.as_bytes();
    let pk_len = u32::try_from(pk.len())
        .map_err(|_| RoomGroupError::SnapshotMalformed("signer key too long".into()))?;
    let kid_len = u32::try_from(kid.len())
        .map_err(|_| RoomGroupError::SnapshotMalformed("presentation too long".into()))?;
    let mut out = Vec::with_capacity(4 + 8 + pk.len() + kid.len() + snapshot.len());
    out.extend_from_slice(KEY_MATERIAL_MAGIC);
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk);
    out.extend_from_slice(&kid_len.to_be_bytes());
    out.extend_from_slice(kid);
    out.extend_from_slice(&snapshot);
    Ok(out)
}

/// Decode pending-join material written by [`key_material_to_bytes`] into a
/// fresh provider that can consume the matching Welcome.
///
/// # Errors
/// [`RoomGroupError::SnapshotMalformed`] on a foreign or truncated blob;
/// [`RoomGroupError::SignerMissing`] if the signer is not in the snapshot.
pub fn key_material_from_bytes(bytes: &[u8]) -> Result<RoomKeyMaterial, RoomGroupError> {
    let bad = |m: &str| RoomGroupError::SnapshotMalformed(format!("pending join: {m}"));
    if bytes.len() < 12 || &bytes[..4] != KEY_MATERIAL_MAGIC {
        return Err(bad("magic"));
    }
    let mut at = 4;
    let take_u32 = |at: &mut usize| -> Result<usize, RoomGroupError> {
        let end = *at + 4;
        let v = u32::from_be_bytes(
            bytes
                .get(*at..end)
                .ok_or_else(|| bad("length"))?
                .try_into()
                .map_err(|_| bad("length"))?,
        );
        *at = end;
        Ok(v as usize)
    };
    let pk_len = take_u32(&mut at)?;
    let pk = bytes
        .get(at..at + pk_len)
        .ok_or_else(|| bad("signer key"))?
        .to_vec();
    at += pk_len;
    let kid_len = take_u32(&mut at)?;
    let presentation = LeafPresentation::new(
        bytes
            .get(at..at + kid_len)
            .ok_or_else(|| bad("presentation"))?
            .to_vec(),
    );
    at += kid_len;
    let map = decode_snapshot(&bytes[at..])?;
    let provider = Arc::new(LibcruxProvider::default());
    restore_storage(provider.storage(), map);
    let signer = SignatureKeyPair::read(provider.storage(), &pk, SignatureScheme::ED25519)
        .ok_or_else(|| RoomGroupError::SignerMissing("pending join".to_owned()))?;
    Ok(RoomKeyMaterial {
        provider,
        signer,
        presentation,
    })
}

/// A leaf signer, encoded for the sealed store: its public key and the
/// snapshot of a provider holding it (the same codec as key material).
///
/// # Errors
/// [`RoomGroupError::SnapshotMalformed`] or a store fault in the provider.
pub fn leaf_signer_to_bytes(signer: &SignatureKeyPair) -> Result<Vec<u8>, RoomGroupError> {
    let provider = LibcruxProvider::default();
    signer
        .store(provider.storage())
        .map_err(|e| RoomGroupError::SnapshotMalformed(format!("store leaf signer: {e:?}")))?;
    let map = provider
        .storage()
        .values
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let snapshot = encode_snapshot(&map)?;
    let pk = signer.to_public_vec();
    let pk_len = u32::try_from(pk.len())
        .map_err(|_| RoomGroupError::SnapshotMalformed("signer key too long".into()))?;
    let mut out = Vec::with_capacity(8 + pk.len() + snapshot.len());
    out.extend_from_slice(LEAF_SIGNER_MAGIC);
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk);
    out.extend_from_slice(&snapshot);
    Ok(out)
}

/// [`leaf_signer_to_bytes`]'s inverse.
///
/// # Errors
/// [`RoomGroupError::SnapshotMalformed`]; [`RoomGroupError::SignerMissing`].
pub fn leaf_signer_from_bytes(bytes: &[u8]) -> Result<SignatureKeyPair, RoomGroupError> {
    let bad = |m: &str| RoomGroupError::SnapshotMalformed(format!("leaf signer: {m}"));
    if bytes.len() < 8 || &bytes[..4] != LEAF_SIGNER_MAGIC {
        return Err(bad("magic"));
    }
    let pk_len = u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| bad("length"))?) as usize;
    let pk = bytes.get(8..8 + pk_len).ok_or_else(|| bad("key"))?;
    let map = decode_snapshot(&bytes[8 + pk_len..])?;
    let provider = LibcruxProvider::default();
    restore_storage(provider.storage(), map);
    SignatureKeyPair::read(provider.storage(), pk, SignatureScheme::ED25519)
        .ok_or_else(|| RoomGroupError::SignerMissing("leaf signer".to_owned()))
}

/// Magic on an encoded leaf signer.
const LEAF_SIGNER_MAGIC: &[u8; 4] = b"CLSG";

fn restore_storage(storage: &MemStorage, map: HashMap<Vec<u8>, Vec<u8>>) {
    let mut guard = storage
        .values
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    *guard = map;
}

/// Serialize an `MlsMessageOut` to its on-wire bytes.
fn serialize_mls_message(msg: &MlsMessageOut) -> Result<Vec<u8>, RoomGroupError> {
    msg.tls_serialize_detached()
        .map_err(|e| RoomGroupError::WireDecodeFailed(format!("serialize: {e:?}")))
}

// ─── Registry ───────────────────────────────────────────────────────

/// Process-wide registry of live room groups, keyed by
/// `room_id`.
///
/// # Why this exists
///
/// [`RoomGroup`]'s mutex only enforces single-writer for holders of
/// the *same* handle. Two callers that each ran
/// [`RoomGroup::load`] would hold two independent in-memory copies
/// of one group and could commit concurrently — forking the epoch,
/// which is the failure the async mutex was supposed to prevent. The
/// registry closes that: [`Self::open`] is get-or-create, so every
/// caller naming a `room_id` gets a clone of one handle.
///
/// Groups stay resident once opened (bounded by the number of
/// communities the node participates in, not by traffic). A process
/// restart is a fresh registry, which is exactly the reload path
/// [`RoomGroup::load`] implements.
pub struct RoomGroups {
    store: RoomState,
    door: Arc<dyn LeafDoorPort>,
    retained_epochs: u64,
    live: Mutex<HashMap<String, RoomGroup>>,
    /// 45.3 — the last refresh failure logged per room, and when: one line
    /// per cause, again every [`REFRESH_FAILURE_RELOG`] while it stands.
    refresh_failures: std::sync::Mutex<HashMap<String, (String, std::time::Instant)>>,
    /// Tests: whether the groups handed out give an authored Commit the row
    /// sha256(its bytes) at once. A runtime under test places its Commits as
    /// rows of its own and turns this off.
    #[cfg(test)]
    auto_place: std::sync::atomic::AtomicBool,
}

/// 45.3 — how often one unchanged refresh failure of a cached room handle is
/// logged again while it persists.
const REFRESH_FAILURE_RELOG: std::time::Duration = std::time::Duration::from_secs(30);

impl std::fmt::Debug for RoomGroups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `store` is deliberately not rendered: it is a handle on the
        // XChaCha-sealed KV and nothing about it is safe or useful to
        // print.
        f.debug_struct("RoomGroups")
            .field("retained_epochs", &self.retained_epochs)
            .field("live", &"<locked>")
            .finish_non_exhaustive()
    }
}

impl RoomGroups {
    /// Build a registry over a sealed-KV-backed
    /// [`RoomState`]. `door` is the host's reading of presented vouches
    /// ([`LeafDoorPort`]), shared by every group this registry holds.
    pub fn new(store: RoomState, door: Arc<dyn LeafDoorPort>) -> Self {
        Self::with_retention(store, door, DEFAULT_RETAINED_EPOCHS)
    }

    /// As [`Self::new`], with an explicit retention window (see
    /// [`DEFAULT_RETAINED_EPOCHS`]).
    pub fn with_retention(
        store: RoomState,
        door: Arc<dyn LeafDoorPort>,
        retained_epochs: u64,
    ) -> Self {
        Self {
            store,
            door,
            retained_epochs: retained_epochs.max(1),
            live: Mutex::new(HashMap::new()),
            refresh_failures: std::sync::Mutex::new(HashMap::new()),
            #[cfg(test)]
            auto_place: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Tests: groups handed out from now on keep an authored Commit unplaced
    /// until the caller places it (as in production).
    #[cfg(test)]
    pub(crate) fn place_by_caller(&self) {
        self.auto_place
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: apply the registry's placement mode to a handle it is about to
    /// hand out for the first time.
    #[allow(clippy::unused_async)]
    async fn fresh(&self, handle: RoomGroup) -> RoomGroup {
        #[cfg(test)]
        if !self.auto_place.load(std::sync::atomic::Ordering::SeqCst) {
            handle.inner.lock().await.auto_place = false;
        }
        handle
    }

    /// 45.3 — refresh a CACHED handle before it is handed out. A failure
    /// (a store fault, a head whose snapshot is missing or will not load)
    /// leaves the handle as it was and is NOT the caller's error: the cached
    /// handle still works, and refusing it made every open of the room fail
    /// (boot readdress skipped it, `join_call` failed). It is
    /// logged once per cause; the call's watch, which calls
    /// [`RoomGroup::refresh_from_store`] itself, still sees the error.
    async fn refresh_cached(&self, room_id: &str, handle: &RoomGroup) {
        let Err(e) = handle.refresh_from_store().await else {
            return;
        };
        let cause = e.to_string();
        let now = std::time::Instant::now();
        let log = {
            let mut seen = self
                .refresh_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let repeat = seen.get(room_id).is_some_and(|(c, at)| {
                *c == cause && now.duration_since(*at) < REFRESH_FAILURE_RELOG
            });
            if !repeat {
                seen.insert(room_id.to_owned(), (cause.clone(), now));
            }
            !repeat
        };
        if log {
            tracing::warn!(
                room_id,
                error = %cause,
                "room group: the cached handle could not follow the store's head; handed \
                 out as it is (45.3)"
            );
        }
    }

    /// CIRISEdge#805 item 5 — [`Self::open`] without the create: `None` when
    /// this node holds no state for `room_id` (it is not in the room). A
    /// call must never stand up a fresh group for a room it was not admitted to.
    pub async fn open_existing(
        &self,
        group: &GroupRef,
    ) -> Result<Option<RoomGroup>, RoomGroupError> {
        let room_id = group.slot()?;
        let room_id = room_id.as_str();
        let mut live = self.live.lock().await;
        if let Some(existing) = live.get(room_id) {
            // 45.3 — a cached handle never answers behind the store's head:
            // another handle on the same store (the host's chat driver holds
            // its own) may have applied a commit since this one loaded. A
            // refresh that fails still hands out the cached handle.
            self.refresh_cached(room_id, existing).await;
            return Ok(Some(existing.clone()));
        }
        let Some(handle) = RoomGroup::load(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            self.retained_epochs,
        )
        .await?
        else {
            return Ok(None);
        };
        let handle = self.fresh(handle).await;
        live.insert(room_id.to_string(), handle.clone());
        Ok(Some(handle))
    }

    /// Get the live handle for `room_id`, reloading it from the
    /// sealed KV if this process has not opened it yet, and creating
    /// a fresh group if none has ever been persisted.
    ///
    /// Idempotent: repeated calls return clones of the same handle,
    /// which is what makes the single-writer invariant hold across
    /// independent call sites.
    ///
    /// A group this node holds no state for is created with `presentation` and
    /// `leaf_signer` (the vouch for that key in the group's room); both are
    /// ignored where the group exists.
    pub async fn open(
        &self,
        group: &GroupRef,
        presentation: &LeafPresentation,
        leaf_signer: &SignatureKeyPair,
    ) -> Result<RoomGroup, RoomGroupError> {
        let room_id = group.slot()?;
        let room_id = room_id.as_str();
        let mut live = self.live.lock().await;
        if let Some(existing) = live.get(room_id) {
            // 45.3 — as in `open_existing`: never a handle behind the head,
            // and so never a commit built on an epoch the store left.
            self.refresh_cached(room_id, existing).await;
            return Ok(existing.clone());
        }
        let handle = match RoomGroup::load(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            self.retained_epochs,
        )
        .await?
        {
            Some(g) => g,
            None => {
                RoomGroup::create(
                    self.store.clone(),
                    group,
                    Arc::clone(&self.door),
                    presentation,
                    leaf_signer.clone(),
                    self.retained_epochs,
                )
                .await?
            }
        };
        let handle = self.fresh(handle).await;
        live.insert(room_id.to_string(), handle.clone());
        Ok(handle)
    }

    /// Join `room_id` from a `Welcome` and register the handle
    /// (CIRISEdge#500) — the registry-level counterpart to
    /// [`RoomGroup::join`].
    ///
    /// Use this rather than calling [`RoomGroup::join`] directly
    /// whenever a [`RoomGroups`] exists, because the whole
    /// load-or-join runs under the SAME `live` lock that [`Self::open`]
    /// holds. Without that, an `open` racing a `join` for one community
    /// would find no state, take its `create` branch, and mint a
    /// *second* group under the same `room_id` — two groups, two
    /// epoch lines, and the single-writer property gone. Holding the
    /// lock across the join makes the two calls serialize.
    ///
    /// If a handle is already live for `room_id`, that handle is
    /// returned and the Welcome is left unconsumed: rejoining a
    /// community this node is already in is a caller error, not
    /// something to resolve by displacing live state.
    ///
    /// # Errors
    /// Whatever [`RoomGroup::join`] returns — including
    /// [`RoomGroupError::AlreadyJoined`] when persisted state exists
    /// for a community with no live handle.
    pub async fn join(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
    ) -> Result<RoomGroup, RoomGroupError> {
        let room_id = group.slot()?;
        let room_id = room_id.as_str();
        let mut live = self.live.lock().await;
        if let Some(existing) = live.get(room_id) {
            return Ok(existing.clone());
        }
        let handle = RoomGroup::join(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            key_material,
            welcome,
            self.retained_epochs,
        )
        .await?;
        // CIRISEdge#676 — the room's state supersedes the pending material.
        if let Err(e) = self.store.pending_join_delete(room_id).await {
            tracing::warn!(room_id, error = %e, "pending-join material not cleared after join");
        }
        let handle = self.fresh(handle).await;
        live.insert(room_id.to_string(), handle.clone());
        Ok(handle)
    }

    /// Open and check a Welcome into a [`JoinCandidate`] of `group`, changing
    /// nothing this node holds (see [`JoinCandidate::stage`]).
    ///
    /// # Errors
    /// As [`JoinCandidate::stage`].
    pub fn stage_join(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<JoinCandidate, RoomGroupError> {
        JoinCandidate::stage(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            key_material,
            welcome,
            self.retained_epochs,
            cited,
            committer,
        )
    }

    /// [`Self::stage_join`] through a door that counts nothing: a candidate
    /// staged only to read its tree, and dropped. The Welcome is read, and a
    /// refusal of it counted, once, where it is read for a join.
    ///
    /// # Errors
    /// As [`JoinCandidate::stage`].
    pub fn stage_join_uncounted(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<JoinCandidate, RoomGroupError> {
        JoinCandidate::stage(
            self.store.clone(),
            group,
            Arc::new(Uncounted(Arc::clone(&self.door))),
            key_material,
            welcome,
            self.retained_epochs,
            cited,
            committer,
        )
    }

    /// Make a checked candidate the group of its room. With `replace`, a
    /// group held for the room is dropped (handle and sealed state) only now,
    /// after every check has passed; without it, a held group refuses the
    /// candidate ([`RoomGroupError::AlreadyJoined`]) and nothing changes.
    ///
    /// A crash between dropping the held state and persisting the candidate
    /// leaves no group held; the Welcome is still in the store and its
    /// material is kept until the caller deletes it after this returns, so
    /// the next read of the Welcome joins again.
    ///
    /// # Errors
    /// [`RoomGroupError::AlreadyJoined`], or the sealed store's.
    pub async fn adopt(
        &self,
        candidate: JoinCandidate,
        replace: bool,
    ) -> Result<RoomGroup, RoomGroupError> {
        let slot = candidate.inner.slot.clone();
        let mut live = self.live.lock().await;
        let held = self.store.group_state_get(&slot, HEAD_SLOT).await?;
        if let Some(head_raw) = held {
            if !replace {
                let epoch = decode_head(&head_raw)?;
                return Err(RoomGroupError::AlreadyJoined(slot, epoch));
            }
            live.remove(&slot);
            self.store.forget_room(&slot).await?;
        } else if replace {
            live.remove(&slot);
        }
        let handle = candidate.persist().await?;
        if let Err(e) = self.store.pending_join_delete(&slot).await {
            tracing::warn!(room_id = %slot, error = %e, "pending-join material not cleared after join");
        }
        let handle = self.fresh(handle).await;
        live.insert(slot, handle.clone());
        Ok(handle)
    }

    /// Hold `group` no longer, for a kept state this build cannot read
    /// ([`RoomGroupError::is_unreadable_state`]): no epoch of it is used again and
    /// the device comes back by a new Add. The state itself stays at rest as it
    /// is ([`RoomState::set_aside`]); a later build may read it.
    ///
    /// # Errors
    /// A store fault; then nothing changed at rest.
    pub async fn discard(&self, group: &GroupRef) -> Result<(), RoomGroupError> {
        let slot = group.slot()?;
        let mut live = self.live.lock().await;
        live.remove(&slot);
        self.store.set_aside(&slot).await?;
        Ok(())
    }

    /// Drop the in-memory handle for `room_id` without touching
    /// its persisted state — the next [`Self::open`] reloads from the
    /// KV. Used by tests to simulate a process restart; also useful
    /// for shedding memory for a community the node has gone quiet
    /// on.
    pub async fn evict(&self, group: &GroupRef) -> bool {
        let Ok(slot) = group.slot() else {
            return false;
        };
        self.live.lock().await.remove(&slot).is_some()
    }

    /// The sealed store every group here persists through.
    #[must_use]
    pub fn store(&self) -> &RoomState {
        &self.store
    }

    /// CIRISEdge#676 (`FSD/MLS_STATE_AT_REST.md` §3) — keep a published
    /// KeyPackage's private material across a restart, so the Welcome
    /// sealed to it can still be consumed. One slot per room; the newest
    /// publication wins.
    ///
    /// # Errors
    /// Codec or store faults.
    pub async fn stash_key_material(
        &self,
        group: &GroupRef,
        material: &RoomKeyMaterial,
    ) -> Result<(), RoomGroupError> {
        let bytes = key_material_to_bytes(material)?;
        self.store.pending_join_put(&group.slot()?, &bytes).await?;
        Ok(())
    }

    /// CIRISEdge#676 — the stashed material for `room_id`, if a
    /// KeyPackage was published and no Welcome consumed yet. A restarted
    /// node passes it to [`Self::join`] when the Welcome arrives.
    ///
    /// # Errors
    /// Store or codec faults; a foreign blob is `SnapshotMalformed`.
    pub async fn restore_key_material(
        &self,
        group: &GroupRef,
    ) -> Result<Option<RoomKeyMaterial>, RoomGroupError> {
        match self.store.pending_join_get(&group.slot()?).await? {
            None => Ok(None),
            Some(bytes) => key_material_from_bytes(&bytes).map(Some),
        }
    }

    /// CIRISEdge#676 (FSD §5) — every room this store holds state for.
    ///
    /// # Errors
    /// Store faults.
    pub async fn persisted_room_ids(&self) -> Result<Vec<String>, RoomGroupError> {
        Ok(self.store.persisted_room_ids().await?)
    }
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::rooms::mls::test_support::*;
    use openmls::prelude::Ciphersuite;

    fn open_store() -> RoomState {
        RoomState::in_memory_for_tests()
    }

    // ── Short X-Wing keys (CIRISEdge#822, RUSTSEC-2026-0330/0331) ──

    use crate::rooms::mls::crypto_panic::test_support::{
        forge_short_keys, validate_without_length_gate,
    };

    /// Short `init_key` lengths: empty, one byte, an X25519-sized key, and
    /// one byte short of each X-Wing half boundary (1184 ML-KEM-768 ‖ 32
    /// X25519). Below 1184 `libcrux-kem` 0.0.7 slices past the end and
    /// panics (kem.rs:250, found by fork-822 on CIRISEdge#822).
    const SHORT_KEY_LENS: [usize; 5] = [0, 1, 32, 1183, 1215];

    /// The forging fixture is honest: re-encoded through the same splice
    /// at FULL length it passes the whole ingress, so the refusals below
    /// are about the key length, not a broken signature.
    #[test]
    fn the_short_key_fixture_resigns_a_valid_key_package() {
        let (material, kp) = t_mint("mallory").unwrap();
        let same = forge_short_keys(&kp, &material.signer, None, None);
        key_package_from_bytes(&same).expect("a full-length re-signed KeyPackage is admitted");
    }

    /// A real 0x004D KeyPackage re-encoded with a truncated `init_key` and
    /// re-signed by its own key — the bytes a hostile joiner can publish.
    /// The signature holds (validation passes), so only the length gate
    /// refuses it.
    #[test]
    fn key_package_from_bytes_refuses_a_signed_short_init_key() {
        let (material, kp) = t_mint("mallory").unwrap();
        for len in SHORT_KEY_LENS {
            let forged = forge_short_keys(&kp, &material.signer, Some(len), None);
            let typed = validate_without_length_gate(&forged);
            assert_eq!(typed.hpke_init_key().as_slice().len(), len);
            match key_package_from_bytes(&forged) {
                Err(RoomGroupError::KeyPackageBuildFailed(m)) => {
                    assert!(
                        m.contains(&format!("init_key length {len},")) && m.contains("1216"),
                        "len {len}: {m}"
                    );
                }
                other => panic!("len {len}: expected the init_key length refusal, got {other:?}"),
            }
        }
    }

    /// The same for the leaf `encryption_key`, the key every LATER commit
    /// encrypts path secrets to once the leaf is in the tree.
    #[test]
    fn key_package_from_bytes_refuses_a_signed_short_encryption_key() {
        let (material, kp) = t_mint("mallory").unwrap();
        let forged = forge_short_keys(&kp, &material.signer, None, Some(1000));
        validate_without_length_gate(&forged);
        match key_package_from_bytes(&forged) {
            Err(RoomGroupError::KeyPackageBuildFailed(m)) => {
                assert!(
                    m.contains("encryption_key length 1000") && m.contains("1216"),
                    "{m}"
                );
            }
            other => panic!("expected the encryption_key length refusal, got {other:?}"),
        }
    }

    /// Past the ingress gate, the Add HPKE-encrypts the Welcome to the
    /// short `init_key`. `libcrux-kem` 0.0.7 panicked there (the guard
    /// contained it as `CryptoPanic`); 0.0.10 (CIRISEdge#822) refuses with
    /// an error, so the Add fails cleanly and the guard never fires. A
    /// `CryptoPanic` here means the lock regressed to a panicking libcrux.
    /// Either way the group is still at its epoch with its roster after
    /// every attempt, and a following valid Add commits, persists, and
    /// admits a joiner whose secrets agree with the creator's.
    #[tokio::test]
    async fn a_short_init_key_past_the_gate_is_refused_and_the_group_survives() {
        let store = open_store();
        let a = t_create(store.clone(), "c-822", "node-a", 16)
            .await
            .unwrap();
        let epoch = a.epoch().await;
        let (bad_material, bad_kp) = t_mint("mallory").unwrap();
        for len in SHORT_KEY_LENS {
            let forged = forge_short_keys(&bad_kp, &bad_material.signer, Some(len), None);
            let short = validate_without_length_gate(&forged);
            match a.add_member("mallory", short).await {
                Err(RoomGroupError::AddFailed(_)) => {}
                other => panic!("len {len}: expected a clean Add refusal, got {other:?}"),
            }
            assert_eq!(a.epoch().await, epoch, "len {len}: no epoch advanced");
            assert_eq!(a.member_key_ids().await, vec!["node-a".to_owned()]);
            assert!(
                a.unplaced_commits().await.is_empty(),
                "nothing entered the outbox"
            );
        }

        let (material, kp) = t_mint("node-b").unwrap();
        let add = a
            .add_member("node-b", kp)
            .await
            .expect("the group still commits");
        assert_eq!(add.epoch(), epoch + 1);
        let b = t_join(
            open_store(),
            "c-822",
            material,
            add.welcome().expect("an Add produces a Welcome"),
            16,
        )
        .await
        .expect("the Welcome from the restored group is consumable");
        joined_like(&b, &a).await;
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
        );
        let reloaded = t_load(store, "c-822", 16).await.unwrap().unwrap();
        assert_eq!(reloaded.epoch().await, epoch + 1);
    }

    // ── Join (CIRISEdge#500) ────────────────────────────────────────

    /// Founder creates, adds `joiner`, and returns (founder, joiner's
    /// key material, the Welcome bytes). Two independent stores —
    /// the real deployment shape; sharing one would have both nodes
    /// clobbering the same head pointer.
    async fn founder_and_welcome(
        community: &str,
        joiner: &str,
    ) -> (RoomGroup, RoomKeyMaterial, Vec<u8>) {
        let a = t_create(open_store(), community, "node-a", 16)
            .await
            .unwrap();
        let (material, kp) = t_mint(joiner).unwrap();
        let add = a.add_member(joiner, kp).await.unwrap();
        let welcome = add.welcome().expect("an Add produces a Welcome").to_vec();
        (a, material, welcome)
    }

    /// CIRISEdge#676 / FSD §7 S3 — a published KeyPackage's material is
    /// stashed, a FRESH `RoomGroups` over the same store (a restart)
    /// restores it, the Welcome sealed to it is consumed, and the stash is
    /// gone afterwards. The joiner's member-join map is persisted with it.
    #[tokio::test]
    async fn pending_join_material_survives_a_restart_and_is_consumed_once() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let store = RoomState::new(kv.clone());
        let a = t_create(open_store(), "c-restart", "node-a", 16)
            .await
            .unwrap();
        let (material, kp) = t_mint("node-b").unwrap();
        // Before the restart: B published and stashed.
        let before = TReg::new(store.clone(), "node-b");
        before
            .stash_key_material("c-restart", &material)
            .await
            .unwrap();
        drop(before);
        drop(material);
        let add = a.add_member("node-b", kp).await.unwrap();
        let welcome = add.welcome().expect("welcome").to_vec();
        // After the restart: a fresh handle over the same sealed bytes.
        let after = TReg::new(RoomState::new(kv.clone()), "node-b");
        let restored = after
            .restore_key_material("c-restart")
            .await
            .unwrap()
            .expect("the stash survived");
        assert_eq!(
            TestDoor::member_of(restored.presentation.as_bytes()).as_deref(),
            Some("node-b")
        );
        let b = after
            .join("c-restart", restored, &welcome)
            .await
            .expect("the Welcome sealed to the restored material is consumable");
        assert_eq!(b.epoch().await, a.epoch().await);
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes()
        );
        assert!(
            after
                .restore_key_material("c-restart")
                .await
                .unwrap()
                .is_none(),
            "consumed once: the stash is cleared by the join"
        );
        assert!(
            b.member_added_at("node-a").await.is_some()
                && b.member_added_at("node-b").await.is_some(),
            "the joiner records every member as added at the join"
        );
        assert_eq!(
            after.groups.persisted_room_ids().await.unwrap(),
            vec![slot("c-restart")],
            "the room is indexed for the boot re-address"
        );
        // A foreign blob is refused by name, not decoded.
        store
            .pending_join_put(&slot("c-restart"), b"not material")
            .await
            .unwrap();
        assert!(matches!(
            after.restore_key_material("c-restart").await,
            Err(RoomGroupError::SnapshotMalformed(_))
        ));
    }

    /// CIRISEdge#695 / FSD §7 S9 — a group that NEVER committed reloads with
    /// its join map: the creator's instant on an on-disk store after a drop
    /// and reopen (the server's repro), and every member on a joiner.
    #[tokio::test]
    async fn a_genesis_group_reloads_with_its_join_map() {
        // (The old test reopened an on-disk store; the in-memory store stands in
        // for "the store that survives the drop".)
        let kv = Arc::new(MemoryRoomStateStore::new());
        let created_at = {
            let a = t_create(RoomState::new(kv.clone()), "c-gen", "node-a", 16)
                .await
                .unwrap();
            a.member_added_at("node-a")
                .await
                .expect("recorded at create")
        };
        let reloaded = t_load(RoomState::new(kv.clone()), "c-gen", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert_eq!(
            reloaded.member_added_at("node-a").await,
            Some(created_at),
            "a creator alone in its room keeps its join instant across a restart"
        );

        // The joiner's genesis persists its map too.
        let (founder, material, welcome) = founder_and_welcome("c-gen-join", "node-b").await;
        let kv = Arc::new(MemoryRoomStateStore::new());
        let joiner = t_join(
            RoomState::new(kv.clone()),
            "c-gen-join",
            material,
            &welcome,
            16,
        )
        .await
        .unwrap();
        joined_like(&joiner, &founder).await;
        let b = t_load(RoomState::new(kv.clone()), "c-gen-join", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert!(b.member_added_at("node-a").await.is_some());
        assert!(b.member_added_at("node-b").await.is_some());
    }

    /// CIRISEdge#696 / FSD §7 S10 — the creation claim persists with the group
    /// and survives the creator's removal; a joined group reports `None`.
    #[tokio::test]
    async fn the_creation_claim_survives_a_reload_and_the_creators_removal() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let a = t_create(RoomState::new(kv.clone()), "c-lin", "node-a", 16)
            .await
            .unwrap();
        let claim = a.creation().await.expect("set at create");
        assert_eq!(claim.by(), "node-a");
        let (_m, kp) = t_mint("node-b").unwrap();
        let _add = a.add_member("node-b", kp).await.unwrap();
        drop(a);
        let a = t_load(RoomState::new(kv.clone()), "c-lin", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert_eq!(a.creation().await, Some(claim.clone()), "survives a reload");
        // The creator's own leaf leaves the tree (a self room's creator device
        // is removed); the lineage does not.
        let _rot = a.rotate().await.unwrap();
        assert!(a.member_added_at("node-b").await.is_some());
        let _rm = a.remove_member("node-b").await.unwrap();
        assert_eq!(a.creation().await, Some(claim), "never pruned");

        let (_f, material, welcome) = founder_and_welcome("c-lin-join", "node-c").await;
        let c = t_join(open_store(), "c-lin-join", material, &welcome, 16)
            .await
            .unwrap();
        joined_like(&c, &a).await;
        assert_eq!(c.creation().await, None, "a joiner never saw the creation");
    }

    /// CIRISEdge#697 / FSD §7 S11 — a Commit that was durable but never placed
    /// comes back after a restart, byte-identical; `mark_placed` removes it
    /// durably; a remote commit this node only applied never enters.
    #[tokio::test]
    async fn an_unplaced_commit_survives_a_restart_until_marked_placed() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let a = t_create(RoomState::new(kv.clone()), "c-out", "node-a", 16)
            .await
            .unwrap();
        assert!(
            a.unplaced_commits().await.is_empty(),
            "genesis owes nothing"
        );
        let (material, kp) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();
        // "Crash": drop the handle without placing the Commit.
        let (epoch, commit, welcome) = (
            add.epoch(),
            add.commit().to_vec(),
            add.welcome().map(<[u8]>::to_vec),
        );
        drop(add);
        drop(a);
        let a = t_load(RoomState::new(kv.clone()), "c-out", 16)
            .await
            .unwrap()
            .expect("persisted");
        let owed = a.unplaced_commits().await;
        assert_eq!(owed.len(), 1, "the reloaded group hands back what it owes");
        assert_eq!(owed[0].epoch(), epoch);
        assert_eq!(owed[0].commit(), commit.as_slice(), "Commit byte-identical");
        assert_eq!(
            owed[0].welcome().map(<[u8]>::to_vec),
            welcome,
            "Welcome byte-identical"
        );

        // The joiner applies nothing it must place.
        let b = t_join(
            open_store(),
            "c-out",
            material,
            welcome.as_deref().unwrap(),
            16,
        )
        .await
        .unwrap();
        joined_like(&b, &a).await;
        let rot = a.rotate().await.unwrap();
        let _ = apply(&b, &rot).await.unwrap();
        assert!(
            b.unplaced_commits().await.is_empty(),
            "a remote apply never enters the outbox"
        );
        assert_eq!(
            a.unplaced_commits().await.len(),
            2,
            "the add and the rotate"
        );

        let placed_add = owed[0].clone();
        assert_eq!(
            a.mark_placed(&placed_add, rid(&placed_add)).await.unwrap(),
            MarkPlaced::Removed
        );
        assert_eq!(
            a.mark_placed(&placed_add, rid(&placed_add)).await.unwrap(),
            MarkPlaced::NotOwed,
            "idempotent"
        );
        drop(a);
        let a = t_load(RoomState::new(kv.clone()), "c-out", 16)
            .await
            .unwrap()
            .expect("persisted");
        let owed: Vec<u64> = a
            .unplaced_commits()
            .await
            .iter()
            .map(RoomCommit::epoch)
            .collect();
        assert_eq!(owed, vec![rot.epoch()], "mark_placed is durable");
    }

    /// CIRISEdge#697 review / FSD §7 S15 — a `mark_placed` whose ledger write
    /// fails leaves the debt owed on the handle; a retry writes; a restart
    /// does not replay the acked commit.
    #[tokio::test]
    async fn a_failed_ack_write_keeps_the_debt_and_a_retry_clears_it() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let store = RoomState::new(kv.clone());
        let a = t_create(store.clone(), "c-ackf", "node-a", 16)
            .await
            .unwrap();
        let rot = a.rotate().await.unwrap();
        store
            .fail_group_state_puts
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            a.mark_placed(&rot, rid(&rot)).await.is_err(),
            "the write failed"
        );
        assert_eq!(
            a.unplaced_commits().await.len(),
            1,
            "a failed ack write forgets nothing"
        );
        store
            .fail_group_state_puts
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            a.mark_placed(&rot, rid(&rot)).await.unwrap(),
            MarkPlaced::Removed,
            "the retry writes"
        );
        drop(a);
        let a = t_load(RoomState::new(kv.clone()), "c-ackf", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert!(
            a.unplaced_commits().await.is_empty(),
            "a restart does not replay an acked commit"
        );
    }

    /// CIRISEdge#697 review / FSD §7 S16 — a recovered Add names its Welcome's
    /// recipient after a restart, with its `CommitIntent` pruned, and the
    /// recipient joins with the recovered Welcome.
    #[tokio::test]
    async fn a_recovered_add_names_its_welcome_recipient() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        // retained = 1: the Add's intent ages out after two more commits.
        let a = t_create(RoomState::new(kv.clone()), "c-rcpt", "node-a", 1)
            .await
            .unwrap();
        let (material, kp) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();
        assert_eq!(add.welcome_recipients(), ["node-b".to_string()]);
        let add_epoch = add.epoch();
        let r1 = a.rotate().await.unwrap();
        let r2 = a.rotate().await.unwrap();
        assert!(r1.welcome_recipients().is_empty() && r2.welcome_recipients().is_empty());
        drop((add, a));
        let a = t_load(RoomState::new(kv.clone()), "c-rcpt", 1)
            .await
            .unwrap()
            .expect("persisted");
        let owed = a.unplaced_commits().await;
        let recovered = owed
            .iter()
            .find(|c| c.epoch() == add_epoch)
            .expect("still owed");
        assert_eq!(
            recovered.welcome_recipients(),
            ["node-b".to_string()],
            "the outbox carries who the Welcome is for"
        );
        let b = t_join(
            open_store(),
            "c-rcpt",
            material,
            recovered.welcome().expect("an Add carries a Welcome"),
            1,
        )
        .await
        .expect("the recovered Welcome admits its named recipient");
        joined_like(&b, &a).await;
        assert!(b.member_key_ids().await.contains(&"node-b".to_string()));
    }

    /// The old upgrade-backfill witness (a group persisted before the join map
    /// existed) is gone with the backfill: a head with no join map beside it is
    /// a store this build did not write, and `load` refuses it by name.
    #[tokio::test]
    async fn a_head_without_a_join_map_is_refused_not_backfilled() {
        let store = open_store();
        let a = t_create(store.clone(), "c-nojoins", "node-a", 16)
            .await
            .unwrap();
        drop(a);
        store.member_joins_delete(&slot("c-nojoins")).await.unwrap();
        let err = t_load(store, "c-nojoins", 16).await.expect_err("refused");
        assert!(
            matches!(err, RoomGroupError::MemberJoinsMissing(_)),
            "{err}"
        );
    }

    /// CIRISEdge#697 / FSD §7 S12 — the outbox is never ahead of the head: a
    /// crash between the ledger write and the head move leaves an entry for an
    /// epoch the head never reached, and `load` drops it.
    #[tokio::test]
    async fn an_outbox_entry_above_the_head_is_dropped_at_load() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let store = RoomState::new(kv.clone());
        let a = t_create(store.clone(), "c-oh", "node-a", 16).await.unwrap();
        let (_m, kp) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();
        assert_eq!(add.epoch(), 1);
        drop(a);
        // Simulate the crash window: the ledger (with the outbox entry for
        // epoch 1) is written, the head is still at 0.
        store
            .group_state_put(&slot("c-oh"), HEAD_SLOT, &encode_head(0))
            .await
            .unwrap();
        let a = t_load(RoomState::new(kv.clone()), "c-oh", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert_eq!(a.epoch().await, 0);
        assert!(
            a.unplaced_commits().await.is_empty(),
            "a Commit for an epoch the group does not hold is never handed out"
        );
    }

    /// CIRISEdge#676 / FSD §4.1 — the creator's own add instant is recorded
    /// at creation, an added member's at the commit claim's instant, and a
    /// removed member leaves the map; all of it survives a reload.
    #[tokio::test]
    async fn member_join_instants_follow_adds_and_removes_across_a_reload() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let store = RoomState::new(kv.clone());
        let a = t_create(store.clone(), "c-joins", "node-a", 16)
            .await
            .unwrap();
        assert!(a.member_added_at("node-a").await.is_some());
        let (_m, kp) = t_mint("node-b").unwrap();
        let at = chrono::DateTime::from_timestamp_millis(1_700_000_000_000).unwrap();
        let _added = a.add_member_at("node-b", kp, at).await.unwrap();
        assert_eq!(a.member_added_at("node-b").await, Some(at));
        let reloaded = t_load(RoomState::new(kv.clone()), "c-joins", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert_eq!(
            reloaded.member_added_at("node-b").await,
            Some(at),
            "survives a reload"
        );
        let _removed = reloaded.remove_member("node-b").await.unwrap();
        assert_eq!(reloaded.member_added_at("node-b").await, None);
    }

    #[tokio::test]
    async fn a_joiner_lands_in_the_founders_group_at_the_same_epoch_and_secret() {
        let (a, material, welcome) = founder_and_welcome("c-join", "node-b").await;
        let b = t_join(open_store(), "c-join", material, &welcome, 16)
            .await
            .expect("join");
        joined_like(&b, &a).await;

        assert_eq!(b.room_id(), room_ref("c-join"));
        assert_eq!(
            b.epoch().await,
            a.epoch().await,
            "joiner lands at the add epoch"
        );
        // The exporter is the whole point — a joiner that agreed on
        // everything except the secret would derive a different scoped
        // address and be silently unreachable (CIRISEdge#499).
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
            "joiner must derive the SAME cohort secret as the founder",
        );
        let mut roster = b.member_key_ids().await;
        roster.sort();
        assert_eq!(roster, vec!["node-a".to_string(), "node-b".to_string()]);
    }

    #[tokio::test]
    async fn a_join_is_durable_before_the_handle_is_usable() {
        // The invariant. Process death is simulated by dropping the
        // handle, which discards the whole in-memory provider —
        // everything but the sealed KV.
        let (a, material, welcome) = founder_and_welcome("c-join-durable", "node-b").await;
        let store_b = open_store();

        let (epoch_at_join, secret_at_join) = {
            let b = t_join(store_b.clone(), "c-join-durable", material, &welcome, 16)
                .await
                .unwrap();
            joined_like(&b, &a).await;
            // At the instant the caller holds the handle, the KV must
            // ALREADY name this epoch — not after some later commit.
            let head = store_b
                .group_state_get(&slot("c-join-durable"), HEAD_SLOT)
                .await
                .unwrap()
                .expect("head pointer written before join returned");
            let epoch = b.epoch().await;
            assert_eq!(decode_head(&head).unwrap(), epoch);
            assert!(
                store_b
                    .group_state_get(&slot("c-join-durable"), epoch)
                    .await
                    .unwrap()
                    .is_some(),
                "the snapshot the head names must exist before join returns",
            );
            (epoch, *b.destination_secret().await.unwrap().as_bytes())
        };

        // Crash, then reload. Membership peers already committed to
        // must survive.
        let reloaded = t_load(store_b, "c-join-durable", 16)
            .await
            .unwrap()
            .expect("a joined group reloads");
        assert_eq!(reloaded.epoch().await, epoch_at_join);
        assert_eq!(
            *reloaded.destination_secret().await.unwrap().as_bytes(),
            secret_at_join,
        );
        // And it can still take part: applying the founder's next
        // commit is what proves the signer survived the round trip.
        let rotate = a.rotate().await.unwrap();
        let outcome = apply(&reloaded, &rotate).await.unwrap();
        assert_eq!(outcome, CommitApplyOutcome::Applied(a.epoch().await));
        assert_eq!(
            reloaded.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
        );
    }

    #[tokio::test]
    async fn a_welcome_for_another_community_is_refused_and_persists_nothing() {
        let (_a, material, welcome) = founder_and_welcome("c-real", "node-b").await;
        let store_b = open_store();

        // Same cryptographically-valid Welcome, filed under the wrong
        // community. Accepting it would derive every later secret
        // under a community the group is not for (the exporter context
        // is the room_id).
        let err = t_join(store_b.clone(), "c-imposter", material, &welcome, 16)
            .await
            .expect_err("a Welcome for another group must be refused");
        match err {
            RoomGroupError::WelcomeForDifferentGroup { ref room_id, .. } => {
                assert_eq!(*room_id, room_ref("c-imposter"));
            }
            other => panic!("expected WelcomeForDifferentGroup, got {other:?}"),
        }
        assert!(
            store_b
                .group_state_get(&slot("c-imposter"), HEAD_SLOT)
                .await
                .unwrap()
                .is_none(),
            "a refused join must leave NOTHING persisted",
        );
    }

    #[tokio::test]
    async fn join_refuses_to_displace_existing_group_state() {
        let (_a, material, welcome) = founder_and_welcome("c-existing", "node-b").await;
        // This node already has its own group for the community.
        let store_b = open_store();
        let own = t_create(store_b.clone(), "c-existing", "node-b", 16)
            .await
            .unwrap();
        let own_epoch = own.epoch().await;
        let own_secret = *own.destination_secret().await.unwrap().as_bytes();

        let err = t_join(store_b.clone(), "c-existing", material, &welcome, 16)
            .await
            .expect_err("join must not displace existing state");
        assert!(
            matches!(err, RoomGroupError::AlreadyJoined(ref c, e) if *c == slot("c-existing") && e == own_epoch)
        );

        // The pre-existing group is untouched — head still names its
        // epoch, and it still derives its own secret.
        let reloaded = t_load(store_b, "c-existing", 16)
            .await
            .unwrap()
            .expect("pre-existing group survives a refused join");
        assert_eq!(reloaded.epoch().await, own_epoch);
        assert_eq!(
            *reloaded.destination_secret().await.unwrap().as_bytes(),
            own_secret
        );
    }

    #[tokio::test]
    async fn non_welcome_bytes_are_refused_by_content_type_not_by_crash() {
        let (a, material, _welcome) = founder_and_welcome("c-notwelcome", "node-b").await;
        // A Commit is a valid MLS message and NOT a Welcome.
        let rotate = a.rotate().await.unwrap();
        let err = t_join(open_store(), "c-notwelcome", material, rotate.commit(), 16)
            .await
            .expect_err("a Commit is not a Welcome");
        assert!(matches!(err, RoomGroupError::NotAWelcome), "got {err:?}");

        let (material2, _kp) = t_mint("node-c").unwrap();
        let err = t_join(
            open_store(),
            "c-notwelcome",
            material2,
            b"not mls at all",
            16,
        )
        .await
        .expect_err("garbage is not MLS");
        assert!(
            matches!(err, RoomGroupError::WireDecodeFailed(_)),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn registry_join_registers_one_handle_and_open_reuses_it() {
        let (_a, material, welcome) = founder_and_welcome("c-registry", "node-b").await;
        let groups = TReg::with_retention(open_store(), "node-b", 16);

        let joined = groups.join("c-registry", material, &welcome).await.unwrap();
        // `open` must find the JOINED group, not take its create branch
        // and mint a second group under the same community.
        let opened = groups.open("c-registry").await.unwrap();
        assert!(
            Arc::ptr_eq(&joined.inner, &opened.inner),
            "open must return the joined handle, not create a rival group",
        );
        assert_eq!(opened.epoch().await, joined.epoch().await);

        // After eviction it reloads from the KV rather than re-creating.
        assert!(groups.evict("c-registry").await);
        let reopened = groups.open("c-registry").await.unwrap();
        assert!(!Arc::ptr_eq(&joined.inner, &reopened.inner));
        assert_eq!(reopened.epoch().await, joined.epoch().await);
        let mut roster = reopened.member_key_ids().await;
        roster.sort();
        assert_eq!(roster, vec!["node-a".to_string(), "node-b".to_string()]);
    }

    // ── Snapshot codec ──────────────────────────────────────────────

    #[test]
    fn snapshot_codec_roundtrips() {
        let mut map = HashMap::new();
        map.insert(b"alpha".to_vec(), b"one".to_vec());
        map.insert(b"beta".to_vec(), vec![0u8; 300]);
        map.insert(Vec::new(), Vec::new()); // empty key + empty value
        let blob = encode_snapshot(&map).unwrap();
        assert_eq!(decode_snapshot(&blob).unwrap(), map);
    }

    #[test]
    fn snapshot_codec_roundtrips_empty_map() {
        let map = HashMap::new();
        let blob = encode_snapshot(&map).unwrap();
        assert_eq!(decode_snapshot(&blob).unwrap(), map);
    }

    #[test]
    fn snapshot_encoding_is_deterministic() {
        // Two maps with identical content but built in different
        // insertion orders must encode to identical bytes — the
        // sorted-key emission. Keeps the sealed-KV write stable
        // instead of churning under HashMap iteration order.
        let mut a = HashMap::new();
        a.insert(b"k1".to_vec(), b"v1".to_vec());
        a.insert(b"k2".to_vec(), b"v2".to_vec());
        a.insert(b"k3".to_vec(), b"v3".to_vec());
        let mut b = HashMap::new();
        b.insert(b"k3".to_vec(), b"v3".to_vec());
        b.insert(b"k1".to_vec(), b"v1".to_vec());
        b.insert(b"k2".to_vec(), b"v2".to_vec());
        assert_eq!(encode_snapshot(&a).unwrap(), encode_snapshot(&b).unwrap());
    }

    #[test]
    fn snapshot_version_byte_is_checked() {
        // The whole point of the version byte: a future format change
        // must be *detectable*, not a garbage load (CIRISEdge#499).
        let mut map = HashMap::new();
        map.insert(b"k".to_vec(), b"v".to_vec());
        let mut blob = encode_snapshot(&map).unwrap();
        blob[8] = 0xFE;
        assert!(matches!(
            decode_snapshot(&blob),
            Err(RoomGroupError::SnapshotVersion(0xFE))
        ));
    }

    #[test]
    fn snapshot_magic_is_checked() {
        let blob = vec![0u8; 32];
        assert!(matches!(
            decode_snapshot(&blob),
            Err(RoomGroupError::SnapshotMagic)
        ));
    }

    #[test]
    fn snapshot_rejects_truncation_and_trailing_bytes() {
        let mut map = HashMap::new();
        map.insert(b"key".to_vec(), b"value".to_vec());
        let blob = encode_snapshot(&map).unwrap();

        let truncated = &blob[..blob.len() - 1];
        assert!(matches!(
            decode_snapshot(truncated),
            Err(RoomGroupError::SnapshotMalformed(_))
        ));

        let mut extended = blob.clone();
        extended.push(0xAA);
        assert!(matches!(
            decode_snapshot(&extended),
            Err(RoomGroupError::SnapshotMalformed(_))
        ));

        assert!(matches!(
            decode_snapshot(&blob[..4]),
            Err(RoomGroupError::SnapshotMalformed(_))
        ));
    }

    #[test]
    fn snapshot_rejects_absurd_declared_lengths() {
        // A declared count/length far beyond the blob must be a loud
        // refusal, never an allocation sized from the wire.
        let mut blob = Vec::new();
        blob.extend_from_slice(SNAPSHOT_MAGIC);
        blob.push(SNAPSHOT_VERSION);
        blob.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_snapshot(&blob),
            Err(RoomGroupError::SnapshotMalformed(_))
        ));

        let mut blob = Vec::new();
        blob.extend_from_slice(SNAPSHOT_MAGIC);
        blob.push(SNAPSHOT_VERSION);
        blob.extend_from_slice(&1u32.to_be_bytes());
        blob.extend_from_slice(&u32::MAX.to_be_bytes()); // k_len
        blob.extend_from_slice(&0u32.to_be_bytes()); // v_len
        assert!(matches!(
            decode_snapshot(&blob),
            Err(RoomGroupError::SnapshotMalformed(_))
        ));
    }

    #[test]
    fn head_pointer_codec_roundtrips_and_is_versioned() {
        for epoch in [0u64, 1, 42, u64::MAX - 1] {
            assert_eq!(decode_head(&encode_head(epoch)).unwrap(), epoch);
        }
        let mut bad = encode_head(7);
        bad[0] = 0x99;
        assert!(matches!(
            decode_head(&bad),
            Err(RoomGroupError::HeadMalformed(_))
        ));
        assert!(matches!(
            decode_head(&[0x01, 0x00]),
            Err(RoomGroupError::HeadMalformed(_))
        ));
    }

    #[test]
    fn group_id_is_domain_separated_per_community() {
        assert_ne!(g("a").group_id().unwrap(), g("b").group_id().unwrap());
        assert_ne!(g("a").slot().unwrap(), g("b").slot().unwrap());
    }

    // ── Create / exporter ───────────────────────────────────────────

    #[tokio::test]
    async fn create_persists_genesis_epoch() {
        let store = open_store();
        let g = t_create(store.clone(), "community-1", "node-a", 4)
            .await
            .unwrap();
        assert_eq!(g.epoch().await, 0);
        assert_eq!(g.member_count().await, 1);
        assert!(g.is_active().await);

        // Genesis state is durable the moment `create` returns.
        let head = store
            .group_state_get(&slot("community-1"), HEAD_SLOT)
            .await
            .unwrap()
            .expect("head pointer written at create");
        assert_eq!(decode_head(&head).unwrap(), 0);
        assert!(store
            .group_state_get(&slot("community-1"), 0)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn exporter_is_stable_within_an_epoch_and_changes_across_epochs() {
        let store = open_store();
        let g = t_create(store, "c-exp", "node-a", 4).await.unwrap();
        let s0 = g.destination_secret().await.unwrap();
        let s0b = g.destination_secret().await.unwrap();
        assert_eq!(s0.as_bytes(), s0b.as_bytes());

        let _ = g.rotate().await.unwrap();
        let s1 = g.destination_secret().await.unwrap();
        assert_ne!(s0.as_bytes(), s1.as_bytes());
    }

    #[tokio::test]
    async fn the_two_scope_planes_derive_independent_secrets() {
        // CIRISVerify v13.5.0 gives the record plane and the
        // destination plane their OWN exporter labels, and that
        // separation is load-bearing rather than tidy: sharing one PRK
        // would mean a compromise yielding the record secret
        // retroactively deanonymizes all routing — an adversary
        // recomputes and links every address the node ever presented.
        // If these two ever came back equal, that property is gone and
        // nothing else in the stack would notice.
        let g = t_create(open_store(), "c-planes", "node-a", 4)
            .await
            .unwrap();
        let dest = *g.destination_secret().await.unwrap().as_bytes();
        let record = *g.record_secret().await.unwrap().as_bytes();
        assert_ne!(
            dest, record,
            "record and destination planes must not share a PRK",
        );

        // Each is deterministic within an epoch...
        assert_eq!(*g.destination_secret().await.unwrap().as_bytes(), dest);
        assert_eq!(*g.record_secret().await.unwrap().as_bytes(), record);

        // ...and both move when the epoch does, or rotation would not
        // re-address the group.
        let _rotated = g.rotate().await.unwrap();
        assert_ne!(*g.destination_secret().await.unwrap().as_bytes(), dest);
        assert_ne!(*g.record_secret().await.unwrap().as_bytes(), record);
    }

    #[tokio::test]
    async fn the_exporter_context_is_verifys_empty_value_not_the_room_id() {
        // The context is a cross-impl wire fact: two members agree only
        // under the same (label, context, length). Edge previously used
        // `room_id` as the context — a local safety margin that
        // would have made edge derive different bytes from every other
        // implementation. Verify specifies EMPTY, so that is what this
        // pins, by deriving the same secret a bare export_secret call
        // under verify's constants produces.
        let g = t_create(open_store(), "c-context", "node-a", 4)
            .await
            .unwrap();
        let via_accessor = *g.destination_secret().await.unwrap().as_bytes();

        let inner = g.inner.lock().await;
        let direct = inner
            .group
            .export_secret(
                inner.provider.crypto(),
                ciris_crypto::scope_privacy::DESTINATION_EXPORTER_LABEL,
                ciris_crypto::scope_privacy::EXPORTER_CONTEXT,
                ROOM_SECRET_LEN,
            )
            .unwrap();
        assert_eq!(
            via_accessor.as_slice(),
            direct.as_slice(),
            "the accessor must export under verify's exact (label, context, length)",
        );
        assert!(
            ciris_crypto::scope_privacy::EXPORTER_CONTEXT.is_empty(),
            "verify specifies an EMPTY exporter context",
        );
    }

    #[tokio::test]
    async fn exporter_is_domain_separated_from_the_av_label() {
        // Neither scope-privacy label may be the A/V DEK-seed label —
        // verify refused that input explicitly. Asserted on the
        // constants (the A/V string is duplicated here rather than
        // imported — `crate::transport::*` is off-limits for this
        // workstream) and behaviourally: exporting the same group
        // under the A/V label yields different bytes.
        const AV_LABEL: &str = "ciris-realtime-av-epoch-dek-seed-v1";
        assert_ne!(
            ciris_crypto::scope_privacy::DESTINATION_EXPORTER_LABEL,
            AV_LABEL
        );
        assert_ne!(ciris_crypto::scope_privacy::RECORD_EXPORTER_LABEL, AV_LABEL);

        let store = open_store();
        let g = t_create(store, "c-label", "node-a", 4).await.unwrap();
        let cohort = g.destination_secret().await.unwrap();

        let inner = g.inner.lock().await;
        let av = inner
            .group
            .export_secret(inner.provider.crypto(), AV_LABEL, b"", 32)
            .unwrap();
        assert_ne!(cohort.as_bytes().as_slice(), av.as_slice());
    }

    #[test]
    fn cohort_secret_debug_redacts() {
        let s = RoomSecret([7u8; 32]);
        let rendered = format!("{s:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(
            !rendered.contains('7') || !rendered.contains("07"),
            "{rendered}"
        );
    }

    // ── THE ordering invariant ──────────────────────────────────────

    #[tokio::test]
    async fn commit_is_durable_before_it_is_emitted() {
        // merge → snapshot+persist → THEN emit. The observable
        // contract: at the instant the caller holds the Commit bytes,
        // the KV already carries that epoch's snapshot AND the head
        // pointer already names it. If persistence happened after the
        // emit, either check would fail here.
        let store = open_store();
        let g = t_create(store.clone(), "c-order", "node-a", 8)
            .await
            .unwrap();

        let (_m, kp) = t_mint("node-b").unwrap();
        let artifacts = g.add_member("node-b", kp).await.unwrap();

        assert_eq!(artifacts.epoch(), 1);
        assert!(!artifacts.commit().is_empty());
        assert!(artifacts.welcome().is_some());

        let head = store
            .group_state_get(&slot("c-order"), HEAD_SLOT)
            .await
            .unwrap()
            .expect("head pointer must already name the emitted epoch");
        assert_eq!(decode_head(&head).unwrap(), artifacts.epoch());
        assert!(
            store
                .group_state_get(&slot("c-order"), artifacts.epoch())
                .await
                .unwrap()
                .is_some(),
            "the emitted epoch's snapshot must already be durable"
        );
    }

    #[tokio::test]
    async fn crash_after_emit_reloads_at_the_emitted_epoch() {
        // The crash this ordering exists to survive: the process dies
        // the instant after `add_member` returns. Peers are at the
        // emitted epoch; so must we be, and we must still be able to
        // commit.
        let store = open_store();
        let emitted_epoch = {
            let g = t_create(store.clone(), "c-crash", "node-a", 8)
                .await
                .unwrap();
            let (_m, kp) = t_mint("node-b").unwrap();
            let artifacts = g.add_member("node-b", kp).await.unwrap();
            artifacts.epoch()
            // `g` dropped here — the whole in-memory provider goes
            // with it. Nothing but the sealed KV survives.
        };

        let reloaded = t_load(store, "c-crash", 8)
            .await
            .unwrap()
            .expect("group must reload after the crash");
        assert_eq!(reloaded.epoch().await, emitted_epoch);
        assert_eq!(reloaded.member_count().await, 2);

        // And it can still commit — the property that would be lost
        // if the epoch had been advertised before being persisted.
        let after = reloaded.rotate().await.unwrap();
        assert_eq!(after.epoch(), emitted_epoch + 1);
    }

    // ── Restart round-trip, incl. the signature key pair ────────────

    #[tokio::test]
    async fn signature_key_pair_survives_the_restart_roundtrip() {
        // create → snapshot → drop → load → commit. The commit at the
        // end is the real assertion: `MlsGroup::commit` needs the
        // group's private signing key, so a signer that did not make
        // it into (or out of) the snapshot fails HERE and nowhere
        // earlier (CIRISEdge#499).
        let store = open_store();
        let (own_sig_pub, epoch_before) = {
            let g = t_create(store.clone(), "c-signer", "node-a", 8)
                .await
                .unwrap();
            let inner = g.inner.lock().await;
            let pk = inner
                .group
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .as_slice()
                .to_vec();
            (pk, inner.epoch())
        };

        let reloaded = t_load(store, "c-signer", 8)
            .await
            .unwrap()
            .expect("group must reload");
        assert_eq!(reloaded.epoch().await, epoch_before);

        // Same signing identity, not a freshly minted one.
        {
            let inner = reloaded.inner.lock().await;
            assert_eq!(inner.signer.to_public_vec(), own_sig_pub);
            assert_eq!(
                inner
                    .group
                    .own_leaf_node()
                    .unwrap()
                    .signature_key()
                    .as_slice(),
                own_sig_pub.as_slice()
            );
        }

        // The load-bearing part: it can still commit.
        let artifacts = reloaded.rotate().await.unwrap();
        assert_eq!(artifacts.epoch(), epoch_before + 1);

        // …and add members after the restart.
        let (_m, kp) = t_mint("node-b").unwrap();
        let add = reloaded.add_member("node-b", kp).await.unwrap();
        assert_eq!(add.epoch(), epoch_before + 2);
        assert_eq!(reloaded.member_count().await, 2);
    }

    #[tokio::test]
    async fn exporter_survives_the_restart_roundtrip() {
        // The reason the whole module exists: the community scope's
        // exporter_secret must be the SAME bytes after a restart, or
        // every record sealed under it becomes unreadable.
        let store = open_store();
        let before = {
            let g = t_create(store.clone(), "c-exp-rt", "node-a", 8)
                .await
                .unwrap();
            *g.destination_secret().await.unwrap().as_bytes()
        };
        let reloaded = t_load(store, "c-exp-rt", 8).await.unwrap().unwrap();
        assert_eq!(
            *reloaded.destination_secret().await.unwrap().as_bytes(),
            before
        );
    }

    #[tokio::test]
    async fn load_returns_none_for_an_unknown_community() {
        let store = open_store();
        assert!(t_load(store, "never-created", 4).await.unwrap().is_none());
    }

    /// Would catch: a store that did not answer, or a leaf the door has not
    /// read yet, taken for a broken state and thrown away.
    #[test]
    fn only_bytes_that_do_not_read_count_as_an_unreadable_state() {
        for e in [
            RoomGroupError::SnapshotMagic,
            RoomGroupError::HeadMalformed("x".into()),
            RoomGroupError::LedgerMalformed("x".into()),
            RoomGroupError::Store(RoomStateError::Codec("x".into())),
            RoomGroupError::Store(RoomStateError::Store(crate::rooms::store::StoreFault(
                crate::rooms::store::StoreFault::UNREADABLE.into(),
            ))),
        ] {
            assert!(e.is_unreadable_state(), "{e}");
        }
        for e in [
            RoomGroupError::LeafWaiting,
            RoomGroupError::HeadNotPlaced,
            RoomGroupError::ApplyFailed("x".into()),
            RoomGroupError::Store(RoomStateError::Store(crate::rooms::store::StoreFault(
                "x".into(),
            ))),
        ] {
            assert!(!e.is_unreadable_state(), "{e}");
        }
    }

    #[tokio::test]
    async fn load_fails_closed_on_a_dangling_head() {
        // A head pointing at a pruned/lost epoch must NOT silently
        // rewind to an older snapshot: a rewound group re-uses epoch
        // numbers its peers already consumed.
        let store = open_store();
        let g = t_create(store.clone(), "c-dangle", "node-a", 8)
            .await
            .unwrap();
        let _ = g.rotate().await.unwrap();
        store
            .group_state_delete(&slot("c-dangle"), 1)
            .await
            .unwrap();

        assert!(matches!(
            t_load(store, "c-dangle", 8).await,
            Err(RoomGroupError::HeadDangling(1))
        ));
    }

    // ── Roster ops ──────────────────────────────────────────────────

    #[tokio::test]
    async fn add_then_remove_advances_and_persists_each_epoch() {
        let store = open_store();
        let g = t_create(store.clone(), "c-roster", "node-a", 16)
            .await
            .unwrap();

        let (_m, kp) = t_mint("node-b").unwrap();
        assert_eq!(g.add_member("node-b", kp).await.unwrap().epoch(), 1);
        assert_eq!(g.member_count().await, 2);
        let ids = g.member_key_ids().await;
        assert!(ids.contains(&"node-a".to_string()));
        assert!(ids.contains(&"node-b".to_string()));

        let removed = g.remove_member("node-b").await.unwrap();
        assert_eq!(removed.epoch(), 2);
        assert_eq!(g.member_count().await, 1);
        assert!(removed.welcome().is_none());

        // Every epoch along the way is durable.
        for epoch in 0..=2u64 {
            assert!(
                store
                    .group_state_get(&slot("c-roster"), epoch)
                    .await
                    .unwrap()
                    .is_some(),
                "epoch {epoch} snapshot missing"
            );
        }
    }

    #[tokio::test]
    async fn remove_of_an_unknown_member_leaves_the_epoch_untouched() {
        let store = open_store();
        let g = t_create(store, "c-missing", "node-a", 4).await.unwrap();
        assert!(matches!(
            g.remove_member("ghost").await,
            Err(RoomGroupError::MemberNotFound(_))
        ));
        assert_eq!(g.epoch().await, 0);
    }

    #[tokio::test]
    async fn add_member_refuses_a_mismatched_ciphersuite_without_advancing() {
        // Refused BEFORE the roster is touched, so a bad member
        // cannot leave the group partially advanced.
        let store = open_store();
        let g = t_create(store, "c-suite", "node-a", 4).await.unwrap();

        let provider = LibcruxProvider::default();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        signer.store(provider.storage()).unwrap();
        let cred = CredentialWithKey {
            credential: openmls::prelude::BasicCredential::new(b"node-classical".to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let bundle: KeyPackageBundle = KeyPackage::builder()
            .build(
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                &provider,
                &signer,
                cred,
            )
            .unwrap();

        let err = g
            .add_member("node-classical", bundle.key_package().clone())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RoomGroupError::CiphersuiteMismatch { got, .. } if got != CIPHERSUITE_ID
        ));
        assert_eq!(g.epoch().await, 0);
    }

    #[tokio::test]
    async fn rotate_advances_the_epoch_without_a_roster_change() {
        let store = open_store();
        let g = t_create(store, "c-rot", "node-a", 4).await.unwrap();
        let before = g.member_count().await;
        let r = g.rotate().await.unwrap();
        assert_eq!(r.epoch(), 1);
        assert_eq!(g.member_count().await, before);
        assert!(r.welcome().is_none());
    }

    #[tokio::test]
    async fn apply_remote_commit_rejects_non_commit_bytes() {
        let store = open_store();
        let g = t_create(store, "c-remote", "node-a", 4).await.unwrap();
        assert!(matches!(
            g.apply_remote_commit(&[0u8; 12], [0; 32], None).await,
            Err(RoomGroupError::WireDecodeFailed(_))
        ));
        assert_eq!(g.epoch().await, 0);
    }

    #[tokio::test]
    async fn apply_remote_commit_persists_before_reporting_the_epoch() {
        // Second member joins via Welcome so it holds a real remote
        // group, then the first member's rotate Commit is applied by
        // the second.
        //
        // This drives the PUBLIC `join` verb (CIRISEdge#500). It used
        // to hand-assemble node-b's handle out of openmls's
        // `StagedWelcome` and a directly-constructed
        // `RoomGroupInner`, because no join verb existed — which
        // meant the test asserted the apply path over a handle no
        // production code path could ever produce.

        // Two nodes, ONE community, two independent local sealed
        // stores — the real deployment shape. (Sharing a store would
        // have both nodes clobbering the same
        // `mls/{community}/group_state` head pointer.)
        let store_a = open_store();
        let store_b = open_store();
        let a = t_create(store_a, "c-apply", "node-a", 16).await.unwrap();
        let (material, kp) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();

        let b = t_join(
            store_b.clone(),
            "c-apply",
            material,
            add.welcome().expect("an Add produces a Welcome"),
            16,
        )
        .await
        .expect("join");
        joined_like(&b, &a).await;
        assert_eq!(b.epoch().await, add.epoch());

        let rotate = a.rotate().await.unwrap();
        let outcome = apply(&b, &rotate).await.unwrap();
        assert_eq!(outcome, CommitApplyOutcome::Applied(rotate.epoch()));
        let new_epoch = rotate.epoch();

        // Durable at the instant the epoch is reported.
        let head = store_b
            .group_state_get(&slot("c-apply"), HEAD_SLOT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decode_head(&head).unwrap(), new_epoch);

        // Both sides derive the same exporter for the same epoch —
        // the property that makes a cohort secret a *shared* secret.
        let shared = *a.destination_secret().await.unwrap().as_bytes();
        assert_eq!(*b.destination_secret().await.unwrap().as_bytes(), shared);

        // …and node-b's applied epoch survives a restart, exporter
        // included. A Welcome-joined group persists exactly like a
        // created one because `mint_room_key_material` stored the
        // signer in the same provider the snapshot captures.
        drop(b);
        let b_reloaded = t_load(store_b, "c-apply", 16)
            .await
            .unwrap()
            .expect("joined group must reload");
        assert_eq!(b_reloaded.epoch().await, new_epoch);
        assert_eq!(
            *b_reloaded.destination_secret().await.unwrap().as_bytes(),
            shared
        );
    }

    // ── Out-of-order commit arrival (bench-mesh) ────────────────────
    //
    // Commits fan out over a transport with no ordering guarantee, so
    // a laggard legitimately sees e+2 before e+1. These tests build
    // the commits with the SAME producers the mesh runs — `add_member`
    // for admissions, `rotate` for rekeys — and deliver them in the
    // orders the wire actually produces.

    #[tokio::test]
    async fn a_commit_arriving_ahead_of_its_predecessor_is_held_then_applied() {
        // The exact bench-mesh M=4 shape: node-b is admitted first,
        // then two further admissions fan out — and the second
        // admission's commit outruns the first on the wire.
        let (a, material, welcome) = founder_and_welcome("c-ooo", "node-b").await;
        let b = t_join(open_store(), "c-ooo", material, &welcome, 16)
            .await
            .unwrap();
        joined_like(&b, &a).await;

        let (_mc, kp_c) = t_mint("node-c").unwrap();
        let add_c = a.add_member("node-c", kp_c).await.unwrap();
        let (_md, kp_d) = t_mint("node-d").unwrap();
        let add_d = a.add_member("node-d", kp_d).await.unwrap();

        // e+2 first. Previously this was ValidationError(WrongEpoch)
        // and a dead member; now it is a hold, not a death.
        let out = apply(&b, &add_d).await.unwrap();
        assert_eq!(
            out,
            CommitApplyOutcome::Deferred {
                waiting_on: rid(&add_c)
            }
        );
        assert_eq!(b.epoch().await, 1, "a held commit must not move the epoch");

        // e+1 lands: applies, then drains e+2 — one call, final epoch.
        let out = apply(&b, &add_c).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(add_d.epoch()));
        assert_eq!(b.epoch().await, a.epoch().await);
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
            "the laggard must converge on the founder's exporter",
        );
    }

    #[tokio::test]
    async fn a_duplicate_commit_is_skipped_without_touching_state() {
        let (a, material, welcome) = founder_and_welcome("c-dup", "node-b").await;
        let store_b = open_store();
        let b = t_join(store_b.clone(), "c-dup", material, &welcome, 16)
            .await
            .unwrap();
        joined_like(&b, &a).await;

        let c1 = a.rotate().await.unwrap();
        assert_eq!(
            apply(&b, &c1).await.unwrap(),
            CommitApplyOutcome::Applied(c1.epoch())
        );
        let secret = *b.record_secret().await.unwrap().as_bytes();

        // The same wire bytes again — a replay. Not an error, and not
        // a state change: epoch, exporter, and head pointer all hold.
        let out = apply(&b, &c1).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::AlreadyApplied(c1.epoch()));
        assert_eq!(b.epoch().await, c1.epoch());
        assert_eq!(*b.record_secret().await.unwrap().as_bytes(), secret);
        let head = store_b
            .group_state_get(&slot("c-dup"), HEAD_SLOT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decode_head(&head).unwrap(), c1.epoch());
    }

    #[tokio::test]
    async fn held_commits_chain_apply_when_the_gap_fills() {
        let (a, material, welcome) = founder_and_welcome("c-chain", "node-b").await;
        let store_b = open_store();
        let b = t_join(store_b.clone(), "c-chain", material, &welcome, 16)
            .await
            .unwrap();
        joined_like(&b, &a).await;

        let c1 = a.rotate().await.unwrap();
        let c2 = a.rotate().await.unwrap();
        let c3 = a.rotate().await.unwrap();

        // e+2 and e+3 arrive first; both held, nothing applied.
        for (held, waits) in [(&c2, &c1), (&c3, &c2)] {
            assert_eq!(
                apply(&b, held).await.unwrap(),
                CommitApplyOutcome::Deferred {
                    waiting_on: rid(waits)
                }
            );
        }
        assert_eq!(b.epoch().await, 1);

        // The gap fills: ONE call applies all three, in order.
        let out = apply(&b, &c1).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(c3.epoch()));
        assert_eq!(b.epoch().await, a.epoch().await);
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
        );
        // The whole drained chain is durable at the instant it is
        // reported — same discipline as the single-commit path.
        let head = store_b
            .group_state_get(&slot("c-chain"), HEAD_SLOT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decode_head(&head).unwrap(), c3.epoch());
    }

    #[tokio::test]
    async fn the_hold_buffer_is_bounded_and_drops_the_oldest() {
        let (a, material, welcome) = founder_and_welcome("c-bound", "node-b").await;
        let b = t_join(open_store(), "c-bound", material, &welcome, 16)
            .await
            .unwrap();
        joined_like(&b, &a).await;

        // One applicable commit withheld, then MAX_HELD_COMMITS + 1
        // future commits delivered — one more than the buffer holds.
        let c1 = a.rotate().await.unwrap();
        let mut future = Vec::new();
        for _ in 0..=MAX_HELD_COMMITS {
            future.push(a.rotate().await.unwrap());
        }
        for c in &future {
            assert!(matches!(
                apply(&b, c).await.unwrap(),
                CommitApplyOutcome::Deferred { .. }
            ));
        }

        // The overflow dropped the OLDEST held commit (future[0]), so
        // when the gap fills the chain applies exactly one step and
        // stops at the hole.
        let out = apply(&b, &c1).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(c1.epoch()));
        assert_eq!(b.epoch().await, c1.epoch());

        // Re-delivery of the dropped commit heals the chain end-to-end
        // — the recovery path the drop warning points at.
        let out = apply(&b, &future[0]).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(a.epoch().await));
        assert_eq!(b.epoch().await, a.epoch().await);
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes(),
        );
    }

    // ── Retention bound ─────────────────────────────────────────────

    #[tokio::test]
    async fn retained_epochs_are_bounded() {
        // The snapshot rewrites the whole blob per commit, so without
        // a bound the sealed KV grows one full copy of group state
        // per commit, forever.
        let store = open_store();
        let retain = 3u64;
        let g = t_create(store.clone(), "c-prune", "node-a", retain)
            .await
            .unwrap();
        for _ in 0..6 {
            let _ = g.rotate().await.unwrap();
        }
        let head_epoch = g.epoch().await;
        assert_eq!(head_epoch, 6);

        for epoch in 0..=head_epoch {
            let present = store
                .group_state_get(&slot("c-prune"), epoch)
                .await
                .unwrap()
                .is_some();
            if epoch + retain <= head_epoch {
                assert!(!present, "epoch {epoch} should have been pruned");
            } else {
                assert!(present, "epoch {epoch} should still be retained");
            }
        }
    }

    #[tokio::test]
    async fn retention_of_zero_is_clamped_to_one() {
        // A zero window would delete the epoch it just wrote.
        let store = open_store();
        let g = t_create(store.clone(), "c-zero", "node-a", 0)
            .await
            .unwrap();
        let _ = g.rotate().await.unwrap();
        assert!(store
            .group_state_get(&slot("c-zero"), g.epoch().await)
            .await
            .unwrap()
            .is_some());
    }

    // ── Single-writer ───────────────────────────────────────────────

    #[tokio::test]
    async fn registry_hands_out_one_handle_per_community() {
        // Two independent `open` calls must share one mutex, or
        // concurrent commits fork the epoch.
        let store = open_store();
        let groups = TReg::new(store, "node-a");
        let g1 = groups.open("c-reg").await.unwrap();
        let g2 = groups.open("c-reg").await.unwrap();
        assert!(Arc::ptr_eq(&g1.inner, &g2.inner));

        let other = groups.open("c-other").await.unwrap();
        assert!(!Arc::ptr_eq(&g1.inner, &other.inner));
    }

    #[tokio::test]
    async fn concurrent_commits_serialize_instead_of_forking_the_epoch() {
        // N concurrent rotates through clones of one handle must
        // produce N distinct, contiguous epochs. A forked epoch shows
        // up as a duplicate.
        let store = open_store();
        let groups = TReg::with_retention(store, "node-a", 64);
        let g = groups.open("c-race").await.unwrap();

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let handle = g.clone();
            tasks.push(tokio::spawn(async move { handle.rotate().await }));
        }
        let mut epochs = Vec::new();
        for t in tasks {
            epochs.push(t.await.unwrap().unwrap().epoch());
        }
        epochs.sort_unstable();
        assert_eq!(epochs, (1..=8u64).collect::<Vec<_>>());
        assert_eq!(g.epoch().await, 8);
    }

    #[tokio::test]
    async fn registry_reloads_after_eviction_instead_of_re_creating() {
        // Eviction models a process restart: the next `open` must
        // reload the persisted group (same epoch, same exporter), not
        // mint a fresh one.
        let store = open_store();
        let groups = TReg::with_retention(store, "node-a", 8);
        let g = groups.open("c-evict").await.unwrap();
        let _ = g.rotate().await.unwrap();
        let epoch = g.epoch().await;
        let secret = *g.destination_secret().await.unwrap().as_bytes();
        drop(g);

        assert!(groups.evict("c-evict").await);
        let back = groups.open("c-evict").await.unwrap();
        assert_eq!(back.epoch().await, epoch);
        assert_eq!(*back.destination_secret().await.unwrap().as_bytes(), secret);
    }

    #[tokio::test]
    async fn per_community_state_is_isolated() {
        let store = open_store();
        let groups = TReg::new(store, "node-a");
        let a = groups.open("comm-a").await.unwrap();
        let b = groups.open("comm-b").await.unwrap();
        let _ = a.rotate().await.unwrap();
        assert_eq!(a.epoch().await, 1);
        assert_eq!(b.epoch().await, 0);
        assert_ne!(
            a.destination_secret().await.unwrap().as_bytes(),
            b.destination_secret().await.unwrap().as_bytes()
        );
    }

    #[tokio::test]
    async fn a_cached_handle_follows_a_head_another_registry_on_the_store_moved() {
        // 45.3 — two registries over one store (the Edge's and the host's
        // chat driver's): a commit through one must be what the other's
        // cached handle, and every clone of it, reads next.
        let store = open_store();
        let edge = TReg::with_retention(store.clone(), "node-a", 8);
        let chat = TReg::with_retention(store.clone(), "node-a", 8);
        let held = edge.open("c-follow").await.unwrap();
        let other = chat.open_existing("c-follow").await.unwrap().unwrap();
        let _ = other.rotate().await.unwrap();
        assert_eq!(held.stored_epoch().await.unwrap(), Some(1));
        assert_eq!(held.epoch().await, 0, "a clone reads its own state");
        assert_eq!(held.refresh_from_store().await.unwrap(), Some((0, 1)));
        assert_eq!(held.epoch().await, 1);
        assert_eq!(
            *held.destination_secret().await.unwrap().as_bytes(),
            *other.destination_secret().await.unwrap().as_bytes(),
            "the reload is the other handle's epoch, byte for byte"
        );
        assert_eq!(
            held.refresh_from_store().await.unwrap(),
            None,
            "at the head"
        );
        // The registry's cache lookups reload too, in place.
        let _ = other.rotate().await.unwrap();
        let again = edge.open_existing("c-follow").await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&again.inner, &held.inner), "one handle still");
        assert_eq!(held.epoch().await, 2);
        let _ = other.rotate().await.unwrap();
        assert_eq!(edge.open("c-follow").await.unwrap().epoch().await, 3);
    }

    #[tokio::test]
    async fn a_cached_handle_whose_refresh_fails_is_still_handed_out() {
        // 45.3 review — a head naming a snapshot that will not load: every
        // open of the room used to fail although the cached handle worked.
        let store = open_store();
        let groups = TReg::with_retention(store.clone(), "node-a", 8);
        let held = groups.open("c-broken").await.unwrap();
        store
            .group_state_put(&slot("c-broken"), 5, b"not a snapshot")
            .await
            .unwrap();
        store
            .group_state_put(&slot("c-broken"), HEAD_SLOT, &encode_head(5))
            .await
            .unwrap();
        assert!(
            held.refresh_from_store().await.is_err(),
            "asked directly: the error"
        );
        let again = groups.open_existing("c-broken").await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&again.inner, &held.inner), "the cached handle");
        assert_eq!(again.epoch().await, 0, "as it was");
        let _ = groups.open("c-broken").await.unwrap();
    }

    #[tokio::test]
    async fn a_handle_ahead_of_the_stored_head_is_never_moved_back() {
        // 45.3 — the reload only goes forward: a handle that committed past
        // the head another writer left behind keeps its own state.
        let store = open_store();
        let g = TReg::with_retention(store.clone(), "node-a", 8)
            .open("c-ahead")
            .await
            .unwrap();
        let _ = g.rotate().await.unwrap();
        let _ = g.rotate().await.unwrap();
        store
            .group_state_put(&slot("c-ahead"), HEAD_SLOT, &encode_head(1))
            .await
            .unwrap();
        assert_eq!(g.refresh_from_store().await.unwrap(), None);
        assert_eq!(g.epoch().await, 2);
    }
}

#[cfg(test)]
#[path = "branch_tests.rs"]
mod branch_tests;
