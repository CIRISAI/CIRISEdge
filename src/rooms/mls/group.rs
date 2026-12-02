//! The persistent per-room MLS group (lifted from `src/mls/cohort_group.rs`,
//! 138f5afa, CIRISEdge#499 and its successors).
//!
//! A room's MLS group yields a real RFC 9420 §8.5 `exporter_secret` bound to an
//! actual roster, and it must **outlive the process**: a node that restarts and
//! cannot reload its group has silently lost the ability to read its own room.
//!
//! This file is a pure state machine over openmls and a
//! [`RoomState`](super::state::RoomState): nothing here touches a transport, the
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
//! construction site is inside [`RoomGroupInner::persist_and_seal`], after the
//! durable write succeeded. A persist failure returns `Err` and the caller never
//! sees the Commit. The persist is itself crash-ordered: the epoch-N snapshot,
//! the ledger and the join map are written **before** the head pointer moves to N.
//!
//! # Single writer per process, convergent merge across the mesh
//!
//! Within one process every mutating method takes an async mutex and
//! [`RoomGroups`] hands out clones of the *same* [`RoomGroup`] handle per
//! `room_id`.
//!
//! Across nodes there is no lock. Two members committing against epoch N inside
//! one replication round both believe they own N+1. The serialization discipline
//! is CC 3's **convergent merge**: every commit carries a [`CommitClaim`] (its
//! instant and its committer) and two commits framed in the same epoch settle on
//! the *earliest instant, ties to the lowest key id*, from either arrival
//! order. A node that applied the loser rolls back to the fork point (bounded by
//! the retention window), applies the winner, and re-proposes its own discarded
//! commits against the winner's line ([`RoomGroup::apply_remote_commit_claimed`]).
//!
//! # Local state at rest
//!
//! The epoch ledger is serialised with `serde_json` into the state store. It is
//! local state: it never leaves the node and no peer parses it (a [`CommitClaim`]
//! travels in the caller's signed row, not in that JSON), so the rule against JSON
//! in what two nodes must agree on does not reach it.
//!
//! # Cut from the old tree
//!
//! The `CohortScope` / scope-lifecycle / addressing ties; the `EdgeMetrics`
//! counter on a failed refresh (the failure is still logged once per cause); the
//! upgrade backfill of a join map for groups persisted before it existed, and the
//! `#[serde(default)]` reads of older ledgers; the engine opener. See the REPORT.

use std::collections::{BTreeMap, HashMap};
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
    check_leaf, credential_for, presentation_of, DoorGroup, DoorRead, LeafDoorPort,
    LeafPresentation, MLS_GROUP_NOT_OF_ROOM,
};
use super::state::{RoomState, RoomStateError};
use super::{crypto_panic, CIPHERSUITE, CIPHERSUITE_ID};
use ciris_crypto::stream_dek::STREAM_DEK_LABEL;
use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;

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
/// [`encode_snapshot`]; [`decode_snapshot`] refuses anything it does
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

/// Reserved slot for the epoch ledger — the per-epoch [`CommitClaim`]s
/// and this node's own commit intents (CIRISEdge#604). Written beside
/// every snapshot, BEFORE the head pointer moves, so a contest after a
/// restart sees the same incumbents its peers do.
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
    /// see [`super::crypto_panic`].
    #[error("MLS crypto panicked (contained): {0}")]
    CryptoPanic(String),
    /// Exporter-secret derivation failed — would indicate corrupted
    /// group state.
    #[error("MLS exporter_secret derivation failed: {0}")]
    ExportFailed(String),
    /// The group reached the reserved [`HEAD_SLOT`] epoch. Refused
    /// rather than silently overwriting the head pointer with a
    /// snapshot.
    #[error("room group reached the reserved head-pointer epoch {HEAD_SLOT}; refusing to persist")]
    EpochExhausted,
    /// The bytes handed to [`RoomGroup::join`] decoded as MLS but
    /// were not a Welcome.
    /// A contested commit WON against a line this node can no longer
    /// roll back to: the fork point's snapshot has left the retention
    /// window ([`DEFAULT_RETAINED_EPOCHS`]). A mesh that forks deeper
    /// than the window is partitioned or hostile, not merely slow —
    /// surfaced, never silently resolved (CIRISEdge#604).
    #[error(
        "room group fork at epoch {framed_epoch} is beyond the rollback window \
         (current {current}, retained {retained}) — re-delivery or a fresh Welcome is the path"
    )]
    ForkBeyondWindow {
        /// The epoch both commits were framed in.
        framed_epoch: u64,
        /// This node's epoch when the contest arrived.
        current: u64,
        /// The retention window that bounds rollback.
        retained: u64,
    },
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
        /// The claim the commit makes on the epoch it was framed in: a carrier
        /// must bind its instant and its committer.
        claim: CommitClaim,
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
/// [`RoomGroupInner::persist_and_seal`], which runs *after* the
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
    claim: CommitClaim,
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

    /// The claim this commit makes on the epoch it was framed in —
    /// WHEN and BY WHOM (CIRISEdge#604). A carrier row MUST bind it
    /// (the row's `asserted_at` is the claim's instant, its author the
    /// committer) so every peer contests the same tuple.
    pub fn claim(&self) -> &CommitClaim {
        &self.claim
    }

    /// CIRISEdge#697 (`FSD/MLS_STATE_AT_REST.md` §4.3) — the key ids this
    /// Commit's Welcome admits, in order; empty when there is no Welcome.
    /// Survives a restart through the outbox, so a recovered Add is placed
    /// with `welcome_attestation_in` to the right recipient.
    pub fn welcome_recipients(&self) -> &[String] {
        &self.welcome_recipients
    }

    /// CIRISEdge#697 — the stable identity of THIS commit: sha256 of the
    /// Commit bytes. The placement ack ([`RoomGroup::mark_placed`]) is
    /// keyed by it, because after a lost contest the same epoch can hold a
    /// different re-proposed commit.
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
            claim: self.claim.clone(),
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
            .field("claim", &self.claim)
            .field("welcome_recipients", &self.welcome_recipients)
            .finish()
    }
}

// ─── Convergent merge of concurrent commits (CIRISEdge#604) ─────────

/// The claim a commit makes on the epoch it was framed in: WHEN it was
/// committed and BY WHOM.
///
/// **The derived `Ord` IS the rule.** CC 3 (composition): *"concurrent
/// claims are expected rather than prevented and MUST settle on earliest
/// `claimed_at`, ties broken on the lowest occurrence `key_id`"*. Fields
/// are ordered `(at_ms, committer_key_id)` so `a < b` means `a` wins —
/// convergent from either arrival order, with no coordination round-trip.
/// The instant is millisecond-exact so a claim compares byte-equal on
/// every node that binds it into a signed row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommitClaim {
    at_ms: i64,
    committer_key_id: String,
}

impl CommitClaim {
    /// A claim at `at` (truncated to the millisecond) by `committer_key_id`.
    #[must_use]
    pub fn new(at: DateTime<Utc>, committer_key_id: impl Into<String>) -> Self {
        Self {
            at_ms: at.timestamp_millis(),
            committer_key_id: committer_key_id.into(),
        }
    }

    /// The claimed instant, millisecond-exact.
    #[must_use]
    pub fn asserted_at(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.at_ms).unwrap_or(DateTime::UNIX_EPOCH)
    }

    /// The committer's CIRIS `key_id`.
    #[must_use]
    pub fn committer_key_id(&self) -> &str {
        &self.committer_key_id
    }

    /// Does this claim take the epoch from `other`? Earliest instant,
    /// then lowest key id. Equal claims are the same commit.
    #[must_use]
    pub fn wins_over(&self, other: &Self) -> bool {
        self < other
    }
}

/// What this node MEANT by a commit it authored — kept so a commit that
/// loses a contest can be re-proposed against the winner's epoch.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum CommitIntent {
    Rotate,
    Add {
        key_id: String,
        key_package: Vec<u8>,
    },
    Remove {
        key_id: String,
    },
}

/// The per-community epoch ledger, persisted in [`LEDGER_SLOT`]: which
/// claim holds each framed epoch, and this node's own intents for the
/// commits it authored. Both maps are pruned to the retention window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EpochLedger {
    claims: BTreeMap<u64, CommitClaim>,
    intents: BTreeMap<u64, CommitIntent>,
    /// CIRISEdge#696 (`FSD/MLS_STATE_AT_REST.md` §4.3) — the claim this group
    /// was CREATED under: set once at [`RoomGroup::create`], never pruned,
    /// never touched by a rollback. `None` on a group this node joined.
    creation: Option<CommitClaim>,
    /// CIRISEdge#697 (§4.3) — every Commit this node authored whose epoch is
    /// durable but which the host has not yet reported placed, keyed by the
    /// epoch it advanced the group TO. Written in the same ledger write as the
    /// claim, before the head moves; removed by [`RoomGroup::mark_placed`].
    /// Deliberately NOT pruned by retention: an unplaced Commit is owed until
    /// placed.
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
    claim: CommitClaim,
    /// The key ids the Welcome admits (CIRISEdge#697 review) — the intent
    /// that named them may be pruned while the debt is retained.
    welcome_recipients: Vec<String>,
}

/// What [`RoomGroup::mark_placed`] did with an acknowledgement
/// (CIRISEdge#697, `FSD/MLS_STATE_AT_REST.md` §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "Superseded means the ack named a commit this group no longer owes"]
pub enum MarkPlaced {
    /// The entry for this commit was removed, durably.
    Removed,
    /// No entry at the commit's epoch — already acknowledged, or never owed.
    NotOwed,
    /// The epoch holds a DIFFERENT commit (a re-proposal after a lost
    /// contest): the ack is for a discarded commit and deletes nothing.
    Superseded,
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

/// Claims are kept this many times longer than snapshots. A claim is a
/// few dozen bytes; a snapshot is the whole group. Keeping claims past
/// the rollback window is what lets a fork DEEPER than the window be
/// named ([`RoomGroupError::ForkBeyondWindow`]) rather than mistaken
/// for a stale replay: with the incumbent still on record the contest
/// can see that a winning claim arrived for an epoch it can no longer
/// roll back to. Beyond even this horizon an arrival has nothing to be
/// contested against and reads as already-applied, which for a commit
/// that old is what it is.
const CLAIM_RETENTION_FACTOR: u64 = 8;

impl EpochLedger {
    fn prune(&mut self, current: u64, retained: u64) {
        if let Some(floor) = current.checked_sub(retained) {
            self.intents.retain(|e, _| *e >= floor);
        }
        if let Some(floor) = current.checked_sub(retained.saturating_mul(CLAIM_RETENTION_FACTOR)) {
            self.claims.retain(|e, _| *e >= floor);
        }
    }
}

/// A future-epoch commit held until its predecessors land, with the
/// claim its carrier row bound (if any) so the contest can run when
/// its turn comes.
struct HeldCommit {
    bytes: Vec<u8>,
    claim: Option<CommitClaim>,
}

/// What [`RoomGroup::apply_remote_commit_claimed`] did with a commit
/// whose carrier row bound a [`CommitClaim`].
#[derive(Debug, Clone)]
#[must_use = "Superseded carries commits that MUST be fanned out; Discarded names the claim that kept the epoch"]
pub enum ClaimedApplyOutcome {
    /// Merged and persisted; the group is now at this epoch.
    Applied(u64),
    /// Framed in a future epoch; held (see [`CommitApplyOutcome::Deferred`]).
    Deferred {
        /// The epoch the held commit advances to once applicable.
        held_for_epoch: u64,
    },
    /// Already reached — a duplicate, a replay, or a contest this node
    /// cannot adjudicate (no claim on either side). No state change.
    AlreadyApplied(u64),
    /// The arrival contested an epoch and LOST: the incumbent claim is
    /// earlier (or equal-instant with a lower key id). No state change;
    /// the arrival's author will see the incumbent and re-propose.
    Discarded {
        /// This node's epoch, unchanged.
        kept_epoch: u64,
        /// The claim that holds the contested epoch.
        kept_by: CommitClaim,
    },
    /// The arrival contested an epoch and WON: this node rolled back to
    /// the fork point, applied the winner, and re-proposed every commit
    /// of its own that the rollback discarded. `reproposed` are the
    /// re-issued commits, in order — each MUST be fanned out.
    Superseded {
        /// The group's epoch after the winner and the re-proposals.
        epoch: u64,
        /// This node's re-proposed commits against the winner's line.
        reproposed: Vec<RoomCommit>,
    },
}

impl ClaimedApplyOutcome {
    /// The claim-blind projection [`RoomGroup::apply_remote_commit`]
    /// reports: a lost contest reads as `AlreadyApplied`, a won one as
    /// `Applied` — which is all a caller that bound no claim can act on.
    fn into_legacy(self, framed_epoch: u64) -> CommitApplyOutcome {
        match self {
            Self::Applied(e) => CommitApplyOutcome::Applied(e),
            Self::Deferred { held_for_epoch } => CommitApplyOutcome::Deferred { held_for_epoch },
            Self::AlreadyApplied(e) => CommitApplyOutcome::AlreadyApplied(e),
            Self::Discarded { .. } => CommitApplyOutcome::AlreadyApplied(framed_epoch + 1),
            Self::Superseded { epoch, .. } => CommitApplyOutcome::Applied(epoch),
        }
    }
}

/// `now`, millisecond-exact — the resolution a claim carries.
fn now_ms() -> DateTime<Utc> {
    let now = Utc::now();
    DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

/// What [`RoomGroup::apply_remote_commit`] did with the commit it
/// was handed.
///
/// Remote commits arrive over a transport with no ordering guarantee,
/// but MLS commits are strictly sequential per epoch — so "it
/// arrived" and "it applied" are different events. Only [`Applied`]
/// changed the group (epoch, roster, exporter secrets); the other two
/// are normal mesh weather and MUST NOT be treated as failures.
///
/// [`Applied`]: CommitApplyOutcome::Applied
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only Applied advanced the epoch; Deferred/AlreadyApplied changed no state"]
pub enum CommitApplyOutcome {
    /// The commit — and any held successors it unblocked — merged and
    /// persisted. The group is now at this epoch, durably.
    Applied(u64),
    /// The commit is framed in a future epoch; it is held (bounded by
    /// [`MAX_HELD_COMMITS`]) and will be applied automatically when
    /// its predecessors land. `held_for_epoch` is the epoch it will
    /// advance the group to. No state change, nothing persisted.
    Deferred {
        /// The epoch the held commit advances to once applicable.
        held_for_epoch: u64,
    },
    /// The commit's target epoch is at or behind the current one — a
    /// duplicate or replay. Carries the epoch that commit advances
    /// to, already reached. No state change, nothing persisted.
    AlreadyApplied(u64),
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
/// member retains, under the pinned [`CIPHERSUITE`].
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
    let provider = Arc::new(LibcruxProvider::default());
    let signer = leaf_signer;
    signer.store(provider.storage()).map_err(|e| {
        RoomGroupError::KeyPackageBuildFailed(format!("store signature key: {e:?}"))
    })?;
    let cred_with_key = CredentialWithKey {
        credential: credential_for(presentation),
        signature_key: signer.to_public_vec().into(),
    };
    let bundle: KeyPackageBundle = KeyPackage::builder()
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
/// (CIRISEdge#822; see [`super::crypto_panic`]).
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

/// The member each leaf credential names, as the door's port reads it: the
/// signer of the credential's presented vouch. Memoised by credential bytes,
/// so a presentation is read once however often the roster is listed.
struct Names {
    door: Arc<dyn LeafDoorPort>,
    cache: std::sync::Mutex<HashMap<Vec<u8>, String>>,
}

impl Names {
    fn new(door: Arc<dyn LeafDoorPort>) -> Self {
        Self {
            door,
            cache: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// The member `credential` names. A credential the port cannot read is
    /// named by a digest of its bytes, never by a guess at a person.
    fn of(&self, credential: &openmls::prelude::Credential) -> String {
        let bytes = credential.serialized_content();
        if let Some(hit) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(bytes)
        {
            return hit.clone();
        }
        if let Ok((row, _)) = self.door.verified(bytes) {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(bytes.to_vec(), row.iss.clone());
            row.iss
        } else {
            use sha2::{Digest, Sha256};
            format!("unverified:{}", hex::encode(&Sha256::digest(bytes)[..8]))
        }
    }
}

/// [`DoorGroup`] with its strings owned, so it outlives a borrow of the group.
struct DoorGroupOwned {
    room: String,
    call: Option<crate::call::types::CallId>,
    group_id: Vec<u8>,
}

/// [`check_leaf`] over a credential: its presentation, and the leaf's key.
fn check_door_leaf(
    port: &dyn LeafDoorPort,
    group: &DoorGroupOwned,
    credential: &openmls::prelude::Credential,
    leaf_key: &[u8],
    member: Option<&str>,
) -> Result<String, RoomGroupError> {
    check_leaf(
        port,
        &DoorGroup {
            room: &group.room,
            call: group.call.as_ref(),
            group_id: &group.group_id,
        },
        presentation_of(credential).as_ref(),
        leaf_key,
        member,
    )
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
    /// Future-epoch commits held until their predecessors land, keyed
    /// by the epoch each is framed in (= the epoch it applies AT).
    /// Bounded by [`MAX_HELD_COMMITS`]; deliberately NOT persisted —
    /// a held commit is a transient wire artifact, and after a
    /// restart the recovery path is re-delivery or a fresh Welcome,
    /// exactly as for a commit lost in flight.
    held_commits: BTreeMap<u64, HeldCommit>,
    /// This node's CIRIS `key_id` — the committer named in every claim
    /// it makes (CIRISEdge#604).
    own_key_id: String,
    /// The epoch ledger — see [`EpochLedger`]. Persisted in
    /// [`LEDGER_SLOT`] on every persist, before the head moves.
    ledger: EpochLedger,
    /// CIRISEdge#676 (`FSD/MLS_STATE_AT_REST.md` §4.1) — when each CURRENT
    /// member was added, as this node recorded it: the creator at creation,
    /// the commit claim's instant for adds this node makes, the observer
    /// claim's instant for remote commits, every member at Welcome time on
    /// the joiner. Persisted beside every snapshot; the reference point a
    /// re-published KeyPackage is compared against (a restart signal).
    member_joins: HashMap<String, DateTime<Utc>>,
}

impl RoomGroupInner {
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
        claim: CommitClaim,
    ) -> impl std::future::Future<Output = Result<RoomCommit, RoomGroupError>> + '_ {
        let blob = self.snapshot();
        // CIRISEdge#697 — the outbox: a Commit this node authored enters the
        // ledger in the SAME write as its claim, before the head moves, so a
        // restart that sees the new head also sees what it still owes the
        // room. A remote commit this node only applied carries no bytes to
        // place and never enters.
        if !commit.is_empty() {
            self.ledger.outbox.insert(
                self.epoch(),
                OutboxEntry {
                    commit: commit.clone(),
                    welcome: welcome.clone(),
                    claim: claim.clone(),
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
            // (1b) the epoch ledger, still before the head moves: a
            // restart that sees the new head must also see the claim
            // that holds it, or its next contest disagrees with its
            // peers (CIRISEdge#604).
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
                claim,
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
    fn process_and_merge_commit(&mut self, commit: &[u8]) -> Result<(), RoomGroupError> {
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
                    .map(|m| (m.index, names.of(&m.credential)))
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
                        )?;
                        group.merge_staged_commit(provider, *staged).map_err(|e| {
                            RoomGroupError::ApplyFailed(format!("merge_staged: {e:?}"))
                        })
                    }
                    _ => Err(RoomGroupError::NotACommit),
                }
            })
            .map_err(RoomGroupError::CryptoPanic)?;
        if matches!(
            out,
            Err(RoomGroupError::LeafRefused(_)
                | RoomGroupError::GroupNotOfRoom
                | RoomGroupError::LeafWaiting)
        ) {
            restore_storage(self.provider.storage(), before);
            let id = self.gref.mls_id()?;
            self.group = MlsGroup::load(self.provider.storage(), &id)
                .map_err(|e| RoomGroupError::ApplyFailed(format!("MlsGroup::load: {e:?}")))?
                .ok_or_else(|| RoomGroupError::GroupMissing(self.slot.clone()))?;
        }
        out
    }

    /// Hold a future-epoch commit until its predecessors land.
    ///
    /// Bounded by [`MAX_HELD_COMMITS`]: beyond the cap the
    /// lowest-epoch held commit is dropped — loudly, because every
    /// drop is a hole the apply chain cannot cross without
    /// re-delivery.
    fn hold_commit(&mut self, framed_epoch: u64, commit: Vec<u8>, claim: Option<CommitClaim>) {
        self.held_commits.insert(
            framed_epoch,
            HeldCommit {
                bytes: commit,
                claim,
            },
        );
        while self.held_commits.len() > MAX_HELD_COMMITS {
            if let Some((dropped, _)) = self.held_commits.pop_first() {
                tracing::warn!(
                    room_id = %self.slot,
                    dropped_epoch = dropped,
                    cap = MAX_HELD_COMMITS,
                    "cohort held-commit buffer overflowed; dropped the oldest held commit — \
                     this member cannot reach later epochs without re-delivery"
                );
            }
        }
    }

    /// Record this node's claim on the epoch it is about to advance
    /// FROM, and what it meant by it. Called after the merge, before
    /// the persist, so the ledger the persist writes names the commit.
    fn claim_local(&mut self, framed: u64, at: DateTime<Utc>, intent: CommitIntent) -> CommitClaim {
        let claim = CommitClaim::new(at, self.own_key_id.clone());
        self.ledger.claims.insert(framed, claim.clone());
        self.ledger.intents.insert(framed, intent);
        self.ledger.prune(self.epoch(), self.retained_epochs);
        claim
    }

    /// Add a member: the committer's half of [`RoomGroup::add_member_at`].
    async fn commit_add(
        &mut self,
        key_id: &str,
        key_package: KeyPackage,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        // The door, before anything is merged: the new leaf's vouch (CC 5.1).
        self.check_door(
            key_package.leaf_node().credential(),
            key_package.leaf_node().signature_key().as_slice(),
            Some(key_id),
        )?;
        let key_package_bytes = key_package_to_bytes(key_package.clone())?;
        let framed = self.epoch();
        // HPKE-encrypts the Welcome to the KeyPackage's init_key and path
        // secrets to the copath: a panic restores the pre-Add group, and
        // nothing below (claim, join map, persist) has run.
        let signer = &self.signer;
        let (commit_msg, welcome_msg, _group_info) =
            crypto_panic::guard_group_op(&mut self.provider, &mut self.group, |group, provider| {
                let out = group
                    .add_members(provider, signer, &[key_package])
                    .map_err(|e| RoomGroupError::AddFailed(format!("{e:?}")))?;
                group.merge_pending_commit(provider).map_err(|e| {
                    RoomGroupError::AddFailed(format!("merge_pending_commit: {e:?}"))
                })?;
                Ok::<_, RoomGroupError>(out)
            })
            .map_err(RoomGroupError::CryptoPanic)??;
        let commit = serialize_mls_message(&commit_msg)?;
        let welcome = Some(serialize_mls_message(&welcome_msg)?);
        let claim = self.claim_local(
            framed,
            at,
            CommitIntent::Add {
                key_id: key_id.to_string(),
                key_package: key_package_bytes,
            },
        );
        self.member_joins.insert(key_id.to_string(), at);
        self.persist_and_seal(commit, welcome, vec![key_id.to_string()], claim)
            .await
    }

    /// Remove a member: the committer's half of [`RoomGroup::remove_member_at`].
    async fn commit_remove(
        &mut self,
        key_id: &str,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        let idx = self.leaf_of(key_id)?;
        let framed = self.epoch();
        // Path secrets go to every copath leaf's encryption_key: a panic
        // restores the pre-Remove group before anything else has run.
        let signer = &self.signer;
        let (commit_msg, welcome_msg, _group_info) =
            crypto_panic::guard_group_op(&mut self.provider, &mut self.group, |group, provider| {
                let out = group
                    .remove_members(provider, signer, &[idx])
                    .map_err(|e| RoomGroupError::RemoveFailed(format!("{e:?}")))?;
                group.merge_pending_commit(provider).map_err(|e| {
                    RoomGroupError::RemoveFailed(format!("merge_pending_commit: {e:?}"))
                })?;
                Ok::<_, RoomGroupError>(out)
            })
            .map_err(RoomGroupError::CryptoPanic)??;
        let commit = serialize_mls_message(&commit_msg)?;
        let welcome = welcome_msg.map(|m| serialize_mls_message(&m)).transpose()?;
        let claim = self.claim_local(
            framed,
            at,
            CommitIntent::Remove {
                key_id: key_id.to_string(),
            },
        );
        self.member_joins.remove(key_id);
        self.persist_and_seal(commit, welcome, Vec::new(), claim)
            .await
    }

    /// Rotate the own leaf: the committer's half of [`RoomGroup::rotate_at`].
    async fn commit_rotate(&mut self, at: DateTime<Utc>) -> Result<RoomCommit, RoomGroupError> {
        let framed = self.epoch();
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
        let claim = self.claim_local(framed, at, CommitIntent::Rotate);
        self.persist_and_seal(commit, welcome, Vec::new(), claim)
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

    /// Resolve a member (the signer of the leaf's vouch) to its MLS leaf index.
    fn leaf_of(&self, member: &str) -> Result<openmls::prelude::LeafNodeIndex, RoomGroupError> {
        self.group
            .members()
            .find(|m| self.names.of(&m.credential) == member)
            .map(|m| m.index)
            .ok_or_else(|| RoomGroupError::MemberNotFound(member.to_string()))
    }

    /// The members of the group, in leaf order.
    fn credential_ids(&self) -> Vec<String> {
        self.group
            .members()
            .map(|m| self.names.of(&m.credential))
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
        }
    }

    /// The door's check of one leaf of this group.
    fn check_door(
        &self,
        credential: &openmls::prelude::Credential,
        leaf_key: &[u8],
        member: Option<&str>,
    ) -> Result<String, RoomGroupError> {
        check_door_leaf(
            self.door.as_ref(),
            &self.door_group(),
            credential,
            leaf_key,
            member,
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
        let own_key_id = check_leaf(
            door.as_ref(),
            &DoorGroup {
                room: gref.room(),
                call: match gref {
                    GroupRef::Call { call, .. } => Some(call),
                    GroupRef::Chat { .. } => None,
                },
                group_id: group_id.as_slice(),
            },
            Some(presentation),
            &signer.to_public_vec(),
            None,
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
            held_commits: BTreeMap::new(),
            own_key_id: own_key_id.clone(),
            ledger: EpochLedger {
                // CIRISEdge#696 — the lineage: who created this group, when.
                creation: Some(CommitClaim::new(created_at, own_key_id.as_str())),
                ..EpochLedger::default()
            },
            member_joins: HashMap::from([(own_key_id, created_at)]),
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
    ///    `room_id`** — checked on the [`StagedWelcome`]'s group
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

        // Before consuming the key material: refuse if this node already
        // holds state for the community. `new_from_welcome` consumes the
        // matching KeyPackage's private half even when it fails, so the
        // cheap fail-closed check goes first.
        if let Some(head_raw) = store.group_state_get(&slot, HEAD_SLOT).await? {
            let epoch = decode_head(&head_raw)?;
            return Err(RoomGroupError::AlreadyJoined(slot, epoch));
        }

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

        let group =
            crypto_panic::catch_crypto_panic(|| staged.into_group(key_material.provider.as_ref()))
                .map_err(RoomGroupError::CryptoPanic)?
                .map_err(|e| RoomGroupError::WelcomeRejected(format!("into_group: {e:?}")))?;

        // Every member the Welcome shows is 'added' as of the join, for the
        // joiner's own restart-signal bookkeeping (FSD §4.1).
        let joined_at = now_ms();
        let names = Arc::new(Names::new(Arc::clone(&door)));
        let member_joins: HashMap<String, DateTime<Utc>> = group
            .members()
            .map(|m| (names.of(&m.credential), joined_at))
            .collect();
        let own_key_id = names.of(&credential_for(&key_material.presentation));
        let inner = RoomGroupInner {
            slot: slot.clone(),
            gref: gref.clone(),
            door,
            names,
            own_key_id,
            provider: key_material.provider,
            signer: key_material.signer,
            group,
            store,
            retained_epochs: retained_epochs.max(1),
            held_commits: BTreeMap::new(),
            ledger: EpochLedger::default(),
            member_joins,
        };

        // Persist the joined epoch before handing out a handle — same
        // ordering as `create`, and for the same reason: a group that
        // exists only in RAM is membership the node loses on restart
        // while its peers still count it in the roster.
        inner.persist_genesis().await?;

        Ok(Self {
            gref: Arc::new(gref.clone()),
            slot: Arc::from(slot),
            inner: Arc::new(Mutex::new(inner)),
        })
    }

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
        fresh.held_commits = waiting.into_iter().filter(|(e, _)| *e >= to).collect();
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
        .map_err(|e| RoomGroupError::ApplyFailed(format!("MlsGroup::load: {e:?}")))?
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
    let own_key_id = door
        .verified(own_credential.serialized_content())
        .map(|(row, _)| row.iss)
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
        held_commits: BTreeMap::new(),
        own_key_id,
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

    /// The members of the group (the signer of each leaf's vouch), in leaf order.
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

    /// CIRISEdge#696 (`FSD/MLS_STATE_AT_REST.md` §4.3) — the claim this group
    /// was CREATED under (creator + instant), persisted with the group and
    /// kept across the creator's removal. `None` on a group this node joined.
    pub async fn creation_claim(&self) -> Option<CommitClaim> {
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
                claim: e.claim.clone(),
                welcome_recipients: e.welcome_recipients.clone(),
            })
            .collect()
    }

    /// CIRISEdge#697 (§4.3) — the host placed `commit`: remove it from the
    /// outbox, durably (a ledger-only write; the head does not move).
    ///
    /// Keyed by the commit ([`RoomCommit::placement_id`]), never by the
    /// epoch alone: after a lost contest the same epoch can hold a different
    /// re-proposed commit, and a late ack for the discarded one answers
    /// [`MarkPlaced::Superseded`] and deletes nothing. The entry leaves
    /// memory only after the ledger write succeeds, so a failed write leaves
    /// the debt owed and a retry writes again. Idempotent
    /// ([`MarkPlaced::NotOwed`]).
    ///
    /// # Errors
    /// The ledger encode or the store write (the entry stays owed).
    pub async fn mark_placed(&self, commit: &RoomCommit) -> Result<MarkPlaced, RoomGroupError> {
        let mut inner = self.inner.lock().await;
        let Some(entry) = inner.ledger.outbox.get(&commit.epoch) else {
            return Ok(MarkPlaced::NotOwed);
        };
        if entry.commit != commit.commit {
            tracing::info!(
                room_id = %inner.slot,
                epoch = commit.epoch,
                "mark_placed for a commit this group no longer owes at that epoch (a re-proposal \
                 holds it after a lost contest); nothing deleted (CIRISEdge#697)"
            );
            return Ok(MarkPlaced::Superseded);
        }
        let mut next = inner.ledger.clone();
        next.outbox.remove(&commit.epoch);
        let ledger = serde_json::to_vec(&next)
            .map_err(|e| RoomGroupError::LedgerMalformed(format!("encode: {e}")))?;
        inner
            .store
            .group_state_put(&inner.slot, LEDGER_SLOT, &ledger)
            .await?;
        // Durable — only now forget it in memory.
        inner.ledger.outbox.remove(&commit.epoch);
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

    /// Add a member from a KeyPackage that member published, advance
    /// the epoch, persist, and *then* return the wire artifacts.
    ///
    /// The KeyPackage's ciphersuite is checked **before** the roster
    /// is touched so a mismatched member cannot leave the group in a
    /// partially-advanced state.
    pub async fn add_member(
        &self,
        key_id: &str,
        key_package: KeyPackage,
    ) -> Result<RoomCommit, RoomGroupError> {
        self.add_member_at(key_id, key_package, now_ms()).await
    }

    /// [`Self::add_member`] with an explicit claim instant (CIRISEdge#604).
    ///
    /// The instant is what a concurrent commit is contested on, so a
    /// node that stamps its rows from one clock passes that clock here;
    /// [`Self::add_member`] uses `now`. Truncated to the millisecond.
    pub async fn add_member_at(
        &self,
        key_id: &str,
        key_package: KeyPackage,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        let got = u16::from(key_package.ciphersuite());
        if got != CIPHERSUITE_ID {
            return Err(RoomGroupError::CiphersuiteMismatch {
                key_id: key_id.to_string(),
                got,
            });
        }
        let mut guard = self.inner.lock().await;
        guard.commit_add(key_id, key_package, at).await
    }

    /// Remove a member by CIRIS `key_id`, advance the epoch, persist,
    /// and *then* return the wire artifacts.
    pub async fn remove_member(&self, key_id: &str) -> Result<RoomCommit, RoomGroupError> {
        self.remove_member_at(key_id, now_ms()).await
    }

    /// [`Self::remove_member`] with an explicit claim instant (CIRISEdge#604).
    pub async fn remove_member_at(
        &self,
        key_id: &str,
        at: DateTime<Utc>,
    ) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        guard.commit_remove(key_id, at).await
    }

    /// Rotate this node's own leaf (an MLS self-update commit),
    /// advancing the epoch without a roster change.
    ///
    /// This is the forward-secrecy lever for a cohort: the exporter
    /// secret changes, so records sealed under the old epoch's
    /// `k_record_id` / `k_symbol` are not readable from the new
    /// epoch's derivation, which is what §3.5 `rotate-forward` wants.
    pub async fn rotate(&self) -> Result<RoomCommit, RoomGroupError> {
        self.rotate_at(now_ms()).await
    }

    /// [`Self::rotate`] with an explicit claim instant (CIRISEdge#604).
    pub async fn rotate_at(&self, at: DateTime<Utc>) -> Result<RoomCommit, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        guard.commit_rotate(at).await
    }

    /// Apply a Commit produced by another member, advance to its
    /// epoch, and persist before returning.
    ///
    /// Same ordering discipline, for the same reason: an applied-
    /// but-unpersisted remote commit means a restart rewinds this
    /// node behind its cohort, and MLS gives it no way to catch up
    /// without a fresh Welcome.
    ///
    /// # Out-of-order tolerance
    ///
    /// Commits fan out over a transport with no ordering guarantee,
    /// but MLS commits are strictly sequential per epoch: the only
    /// applicable commit is the one framed in the *current* epoch.
    /// The framed epoch is readable from the wire header without
    /// attempting the apply, so an arrival classifies without ever
    /// tripping openmls's `WrongEpoch`:
    ///
    /// - framed in the current epoch → applied, then any held
    ///   successors are drained in order (one persist at the end) —
    ///   [`CommitApplyOutcome::Applied`] with the final epoch;
    /// - framed in a future epoch → held, bounded by
    ///   [`MAX_HELD_COMMITS`] — [`CommitApplyOutcome::Deferred`], no
    ///   state change;
    /// - framed in a past epoch → duplicate or replay —
    ///   [`CommitApplyOutcome::AlreadyApplied`], no state change.
    ///
    /// A held commit is authenticated at *apply* time, not at hold
    /// time; one that fails then is dropped with a warning and the
    /// drain stops (the chain cannot cross it anyway).
    pub async fn apply_remote_commit(
        &self,
        commit: &[u8],
    ) -> Result<CommitApplyOutcome, RoomGroupError> {
        let framed = peek_commit_epoch(commit)?;
        self.apply_remote_commit_claimed(commit, None)
            .await
            .map(|o| o.into_legacy(framed))
    }

    /// Apply a Commit produced by another member, contesting the epoch
    /// it is framed in by the [`CommitClaim`] its carrier row bound
    /// (CIRISEdge#604).
    ///
    /// # The rule — CC 3, composition (normative)
    ///
    /// *"There is no compare-and-swap across a mesh, so concurrent claims
    /// are expected rather than prevented and MUST settle on earliest
    /// `claimed_at`, ties broken on the lowest occurrence `key_id` …
    /// convergent from either arrival order … no coordination
    /// round-trip."* Two commits framed in the same epoch `N` are such a
    /// pair of claims. The winner is the smaller [`CommitClaim`]. On a
    /// node that already applied the loser:
    ///
    /// 1. roll back to the retained snapshot of epoch `N` (the fork
    ///    point) — bounded by the retention window, beyond which the
    ///    fork is surfaced as [`RoomGroupError::ForkBeyondWindow`];
    /// 2. apply the winner;
    /// 3. re-propose, in order, every commit of THIS node's own that the
    ///    rollback discarded (an Add/Remove already satisfied by the
    ///    winner's line is skipped), and hand the re-issued commits back
    ///    in [`ClaimedApplyOutcome::Superseded`] to be fanned out.
    ///
    /// On a node that holds the winner already, the loser is
    /// [`ClaimedApplyOutcome::Discarded`] with no state change. Held
    /// (future-epoch) commits are dropped on a rollback: they chained
    /// off a line that no longer exists, and re-delivery is the path.
    /// With no claim on the arrival, or none recorded for the incumbent
    /// (a pre-#604 line), nothing can be adjudicated and the outcome is
    /// the claim-blind `AlreadyApplied`.
    ///
    /// Idempotent per commit: an arrival whose claim equals the
    /// incumbent's is the same commit, already applied.
    pub async fn apply_remote_commit_claimed(
        &self,
        commit: &[u8],
        claim: Option<CommitClaim>,
    ) -> Result<ClaimedApplyOutcome, RoomGroupError> {
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let before = inner.credential_ids();

        let framed_epoch = peek_commit_epoch(commit)?;
        let current = inner.epoch();

        if framed_epoch > current {
            inner.hold_commit(framed_epoch, commit.to_vec(), claim);
            return Ok(ClaimedApplyOutcome::Deferred {
                held_for_epoch: framed_epoch + 1,
            });
        }

        if framed_epoch < current {
            return inner.contest(commit, framed_epoch, current, claim).await;
        }

        inner.process_and_merge_commit(commit)?;
        if let Some(c) = &claim {
            inner.ledger.claims.insert(framed_epoch, c.clone());
        }

        // Drain successors that arrived ahead of their predecessor.
        loop {
            let next = inner.epoch();
            let Some(held) = inner.held_commits.remove(&next) else {
                break;
            };
            if let Err(e) = inner.process_and_merge_commit(&held.bytes) {
                tracing::warn!(
                    room_id = %inner.slot,
                    epoch = next,
                    error = %e,
                    "held room commit failed to apply when its turn came; dropped"
                );
                break;
            }
            if let Some(c) = held.claim {
                inner.ledger.claims.insert(next, c);
            }
        }

        // Merge → persist, then report the epoch. There are no wire
        // artifacts to seal here (we are the applier, not the
        // committer), so the sealed value is discarded — but the
        // persist still happens before the caller learns the epoch
        // advanced. One persist covers the whole drained chain: the
        // snapshot is of the final state, and intermediate epochs
        // were never observable to the caller.
        inner.ledger.prune(inner.epoch(), inner.retained_epochs);
        let observer =
            claim.unwrap_or_else(|| CommitClaim::new(now_ms(), inner.own_key_id.clone()));
        // CIRISEdge#676 — members this commit added are 'added' at the
        // claim's instant; members it removed leave the join map.
        let after = inner.credential_ids();
        let added_at = observer.asserted_at();
        for m in &after {
            if !before.contains(m) {
                inner.member_joins.entry(m.clone()).or_insert(added_at);
            }
        }
        inner.member_joins.retain(|m, _| after.contains(m));
        let sealed = inner
            .persist_and_seal(Vec::new(), None, Vec::new(), observer)
            .await?;
        Ok(ClaimedApplyOutcome::Applied(sealed.epoch()))
    }
}

impl RoomGroupInner {
    /// The contest: a commit framed in an epoch this node has already
    /// advanced past. See [`RoomGroup::apply_remote_commit_claimed`].
    async fn contest(
        &mut self,
        commit: &[u8],
        framed_epoch: u64,
        current: u64,
        claim: Option<CommitClaim>,
    ) -> Result<ClaimedApplyOutcome, RoomGroupError> {
        let Some(arrival) = claim else {
            return Ok(ClaimedApplyOutcome::AlreadyApplied(framed_epoch + 1));
        };
        let Some(incumbent) = self.ledger.claims.get(&framed_epoch).cloned() else {
            return Ok(ClaimedApplyOutcome::AlreadyApplied(framed_epoch + 1));
        };
        if arrival == incumbent {
            return Ok(ClaimedApplyOutcome::AlreadyApplied(framed_epoch + 1));
        }
        if !arrival.wins_over(&incumbent) {
            return Ok(ClaimedApplyOutcome::Discarded {
                kept_epoch: current,
                kept_by: incumbent,
            });
        }

        // The arrival wins. Rollback is bounded by the retention window:
        // the snapshot AT the fork point must still be held.
        if current - framed_epoch >= self.retained_epochs {
            return Err(RoomGroupError::ForkBeyondWindow {
                framed_epoch,
                current,
                retained: self.retained_epochs,
            });
        }
        let lost: Vec<CommitIntent> = self
            .ledger
            .intents
            .range(framed_epoch..)
            .map(|(_, i)| i.clone())
            .collect();
        if !self.held_commits.is_empty() {
            tracing::info!(
                room_id = %self.slot,
                dropped = self.held_commits.len(),
                "rolling back past a fork; held commits chained off the discarded line are \
                 dropped (re-delivery heals)"
            );
            self.held_commits.clear();
        }
        tracing::info!(
            room_id = %self.slot,
            fork_epoch = framed_epoch,
            from_epoch = current,
            winner = %arrival.committer_key_id(),
            loser = %incumbent.committer_key_id(),
            reproposing = lost.len(),
            "concurrent commit contest: the earlier claim wins; rolling back and re-proposing \
             (CC 3 convergent merge, CIRISEdge#604)"
        );

        let ledger_before = self.ledger.clone();
        self.restore_epoch(framed_epoch).await?;
        self.ledger.claims.retain(|e, _| *e < framed_epoch);
        self.ledger.intents.retain(|e, _| *e < framed_epoch);
        // CIRISEdge#697 — the commits this rollback discards are superseded,
        // not owed: placing one would fork the room. Re-proposals re-enter.
        self.ledger.outbox.retain(|e, _| *e <= framed_epoch);
        if let Err(e) = self.process_and_merge_commit(commit) {
            // The winner did not apply (an openmls refusal, or a contained
            // crypto panic, CIRISEdge#822). Nothing has been persisted since
            // the rollback, so the durable head is still `current`: return
            // to it, ledger included, rather than leave this node in memory
            // at the fork point while its store and its peers say `current`.
            self.restore_epoch(current).await?;
            self.ledger = ledger_before;
            return Err(e);
        }
        self.ledger.claims.insert(framed_epoch, arrival.clone());
        self.ledger.prune(self.epoch(), self.retained_epochs);
        let _ = self
            .persist_and_seal(Vec::new(), None, Vec::new(), arrival)
            .await?;

        let mut reproposed = Vec::new();
        for intent in lost {
            let at = now_ms();
            let commit = match intent {
                CommitIntent::Rotate => self.commit_rotate(at).await?,
                CommitIntent::Add {
                    key_id,
                    key_package,
                } => {
                    if self.leaf_of(&key_id).is_ok() {
                        continue; // the winner's line already added them
                    }
                    let kp = key_package_from_bytes(&key_package)?;
                    self.commit_add(&key_id, kp, at).await?
                }
                CommitIntent::Remove { key_id } => {
                    if self.leaf_of(&key_id).is_err() {
                        continue; // the winner's line already removed them
                    }
                    self.commit_remove(&key_id, at).await?
                }
            };
            reproposed.push(commit);
        }
        Ok(ClaimedApplyOutcome::Superseded {
            epoch: self.epoch(),
            reproposed,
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
fn door_check_staged(
    door: &dyn LeafDoorPort,
    group: &DoorGroupOwned,
    names: &Names,
    members: &[(LeafNodeIndex, String)],
    sender_credential: &openmls::prelude::Credential,
    sender_key: Option<&[u8]>,
    staged: &StagedCommit,
) -> Result<(), RoomGroupError> {
    let committer = names.of(sender_credential);
    for add in staged.add_proposals() {
        let leaf = add.add_proposal().key_package().leaf_node();
        check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            None,
        )?;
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
        check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            owner,
        )?;
    }
    match staged.update_path_leaf_node() {
        Some(leaf) => check_door_leaf(
            door,
            group,
            leaf.credential(),
            leaf.signature_key().as_slice(),
            Some(&committer),
        )?,
        None => check_door_leaf(
            door,
            group,
            sender_credential,
            sender_key.unwrap_or_default(),
            Some(&committer),
        )?,
    };
    Ok(())
}

/// Read the epoch a serialized commit is framed in, and refuse
/// non-commit content — WITHOUT touching group state. Both fields sit
/// in the clear in the MLS frame header (public *and* private
/// messages), which is what makes ordering classification possible
/// before any apply is attempted.
fn peek_commit_epoch(commit: &[u8]) -> Result<u64, RoomGroupError> {
    let msg_in = MlsMessageIn::tls_deserialize(&mut &*commit)
        .map_err(|e| RoomGroupError::WireDecodeFailed(format!("commit decode: {e:?}")))?;
    let proto: ProtocolMessage = msg_in
        .try_into_protocol_message()
        .map_err(|e| RoomGroupError::WireDecodeFailed(format!("not a protocol message: {e:?}")))?;
    if proto.content_type() != ContentType::Commit {
        return Err(RoomGroupError::NotACommit);
    }
    Ok(proto.epoch().as_u64())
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
        }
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
        live.insert(room_id.to_string(), handle.clone());
        Ok(handle)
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
        let (_a, material, welcome) = founder_and_welcome("c-gen-join", "node-b").await;
        let kv = Arc::new(MemoryRoomStateStore::new());
        let _b = t_join(
            RoomState::new(kv.clone()),
            "c-gen-join",
            material,
            &welcome,
            16,
        )
        .await
        .unwrap();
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
        let claim = a.creation_claim().await.expect("set at create");
        assert_eq!(claim.committer_key_id(), "node-a");
        let (_m, kp) = t_mint("node-b").unwrap();
        let _add = a.add_member("node-b", kp).await.unwrap();
        drop(a);
        let a = t_load(RoomState::new(kv.clone()), "c-lin", 16)
            .await
            .unwrap()
            .expect("persisted");
        assert_eq!(
            a.creation_claim().await,
            Some(claim.clone()),
            "survives a reload"
        );
        // The creator's own leaf leaves the tree (a self room's creator device
        // is removed); the lineage does not.
        let _rot = a.rotate().await.unwrap();
        assert!(a.member_added_at("node-b").await.is_some());
        let _rm = a.remove_member("node-b").await.unwrap();
        assert_eq!(a.creation_claim().await, Some(claim), "never pruned");

        let (_f, material, welcome) = founder_and_welcome("c-lin-join", "node-c").await;
        let c = t_join(open_store(), "c-lin-join", material, &welcome, 16)
            .await
            .unwrap();
        assert_eq!(
            c.creation_claim().await,
            None,
            "a joiner never saw the creation"
        );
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
        let claim = add.claim().clone();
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
        assert_eq!(owed[0].claim(), &claim);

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
        let rot = a.rotate().await.unwrap();
        let _ = b.apply_remote_commit(rot.commit()).await.unwrap();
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
            a.mark_placed(&placed_add).await.unwrap(),
            MarkPlaced::Removed
        );
        assert_eq!(
            a.mark_placed(&placed_add).await.unwrap(),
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
        assert!(a.mark_placed(&rot).await.is_err(), "the write failed");
        assert_eq!(
            a.unplaced_commits().await.len(),
            1,
            "a failed ack write forgets nothing"
        );
        store
            .fail_group_state_puts
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            a.mark_placed(&rot).await.unwrap(),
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
        assert!(
            !a.inner
                .lock()
                .await
                .ledger
                .intents
                .contains_key(&(add_epoch - 1)),
            "the intent that named the recipient is pruned"
        );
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
        let outcome = reloaded.apply_remote_commit(rotate.commit()).await.unwrap();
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
            g.apply_remote_commit(&[0u8; 12]).await,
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
        assert_eq!(b.epoch().await, add.epoch());

        let rotate = a.rotate().await.unwrap();
        let outcome = b.apply_remote_commit(rotate.commit()).await.unwrap();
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

        let (_mc, kp_c) = t_mint("node-c").unwrap();
        let add_c = a.add_member("node-c", kp_c).await.unwrap();
        let (_md, kp_d) = t_mint("node-d").unwrap();
        let add_d = a.add_member("node-d", kp_d).await.unwrap();

        // e+2 first. Previously this was ValidationError(WrongEpoch)
        // and a dead member; now it is a hold, not a death.
        let out = b.apply_remote_commit(add_d.commit()).await.unwrap();
        assert_eq!(
            out,
            CommitApplyOutcome::Deferred {
                held_for_epoch: add_d.epoch()
            }
        );
        assert_eq!(b.epoch().await, 1, "a held commit must not move the epoch");

        // e+1 lands: applies, then drains e+2 — one call, final epoch.
        let out = b.apply_remote_commit(add_c.commit()).await.unwrap();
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

        let c1 = a.rotate().await.unwrap();
        assert_eq!(
            b.apply_remote_commit(c1.commit()).await.unwrap(),
            CommitApplyOutcome::Applied(c1.epoch())
        );
        let secret = *b.record_secret().await.unwrap().as_bytes();

        // The same wire bytes again — a replay. Not an error, and not
        // a state change: epoch, exporter, and head pointer all hold.
        let out = b.apply_remote_commit(c1.commit()).await.unwrap();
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

        let c1 = a.rotate().await.unwrap();
        let c2 = a.rotate().await.unwrap();
        let c3 = a.rotate().await.unwrap();

        // e+2 and e+3 arrive first; both held, nothing applied.
        for held in [&c2, &c3] {
            assert_eq!(
                b.apply_remote_commit(held.commit()).await.unwrap(),
                CommitApplyOutcome::Deferred {
                    held_for_epoch: held.epoch()
                }
            );
        }
        assert_eq!(b.epoch().await, 1);

        // The gap fills: ONE call applies all three, in order.
        let out = b.apply_remote_commit(c1.commit()).await.unwrap();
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

        // One applicable commit withheld, then MAX_HELD_COMMITS + 1
        // future commits delivered — one more than the buffer holds.
        let c1 = a.rotate().await.unwrap();
        let mut future = Vec::new();
        for _ in 0..=MAX_HELD_COMMITS {
            future.push(a.rotate().await.unwrap());
        }
        for c in &future {
            assert!(matches!(
                b.apply_remote_commit(c.commit()).await.unwrap(),
                CommitApplyOutcome::Deferred { .. }
            ));
        }

        // The overflow dropped the OLDEST held commit (future[0]), so
        // when the gap fills the chain applies exactly one step and
        // stops at the hole.
        let out = b.apply_remote_commit(c1.commit()).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(c1.epoch()));
        assert_eq!(b.epoch().await, c1.epoch());

        // Re-delivery of the dropped commit heals the chain end-to-end
        // — the recovery path the drop warning points at.
        let out = b.apply_remote_commit(future[0].commit()).await.unwrap();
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

// ─── CIRISEdge#604 — convergent merge of concurrent commits ──────────
#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod convergence_tests {
    use super::*;
    use crate::rooms::mls::test_support::*;
    use chrono::TimeZone;

    fn store() -> RoomState {
        RoomState::in_memory_for_tests()
    }

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    async fn secret(g: &RoomGroup) -> [u8; 32] {
        *g.destination_secret().await.unwrap().as_bytes()
    }

    /// A founds; B and C join; B applies the Add of C so all three are
    /// at one epoch, each over its OWN store — three nodes.
    async fn three(community: &str) -> (RoomGroup, RoomGroup, RoomGroup) {
        let a = t_create(store(), community, "node-a", 16).await.unwrap();
        let (mb, kpb) = t_mint("node-b").unwrap();
        let add_b = a.add_member("node-b", kpb).await.unwrap();
        let b = t_join(store(), community, mb, add_b.welcome().unwrap(), 16)
            .await
            .unwrap();
        let (mc, kpc) = t_mint("node-c").unwrap();
        let add_c = a.add_member("node-c", kpc).await.unwrap();
        let c = t_join(store(), community, mc, add_c.welcome().unwrap(), 16)
            .await
            .unwrap();
        let _ = b
            .apply_remote_commit_claimed(add_c.commit(), Some(add_c.claim().clone()))
            .await
            .unwrap();
        assert_eq!(a.epoch().await, b.epoch().await);
        assert_eq!(a.epoch().await, c.epoch().await);
        assert_eq!(secret(&a).await, secret(&b).await);
        assert_eq!(secret(&a).await, secret(&c).await);
        (a, b, c)
    }

    fn expect_superseded(o: ClaimedApplyOutcome) -> (u64, Vec<RoomCommit>) {
        match o {
            ClaimedApplyOutcome::Superseded { epoch, reproposed } => (epoch, reproposed),
            other => panic!(
                "the EARLIER claim must win the contest and the loser must roll back — \
                 CC 3: \"earliest claimed_at, ties broken on the lowest key_id\"; got {other:?}"
            ),
        }
    }

    /// **The witness.** A and B commit against the same epoch; A's claim is
    /// earlier. Every node — A, B, and a bystander C receiving A-then-B —
    /// converges to the same epoch AND the same exporter secret, the loser
    /// having re-proposed against the winner's line.
    #[tokio::test]
    async fn two_nodes_committing_at_one_epoch_converge_on_the_earliest_claim() {
        let (a, b, c) = three("c-conv").await;
        let base = a.epoch().await;

        let ca = a.rotate_at(at(10)).await.unwrap(); // (10, node-a) — the winner
        let cb = b.rotate_at(at(20)).await.unwrap(); // (20, node-b) — the loser
        assert_eq!(ca.claim().committer_key_id(), "node-a");
        assert!(ca.claim().wins_over(cb.claim()));

        // B hears A: rolls back its own rotate, applies A's, re-rotates.
        let (epoch_b, reproposed) = expect_superseded(
            b.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        assert_eq!(epoch_b, base + 2, "winner (n+1) then the re-proposal (n+2)");
        assert_eq!(
            reproposed.len(),
            1,
            "the loser's rotate must be RE-PROPOSED against the winner's epoch, not lost"
        );
        let cb2 = reproposed.into_iter().next().unwrap();
        assert_eq!(cb2.claim().committer_key_id(), "node-b");

        // A hears B's original: it lost, and A says who kept the epoch.
        match a
            .apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
            .await
            .unwrap()
        {
            ClaimedApplyOutcome::Discarded {
                kept_epoch,
                kept_by,
            } => {
                assert_eq!(kept_epoch, base + 1);
                assert_eq!(&kept_by, ca.claim());
            }
            other => panic!("the later claim must be DISCARDED on the winner's node: {other:?}"),
        }
        // A hears B's re-proposal: plain apply.
        match a
            .apply_remote_commit_claimed(cb2.commit(), Some(cb2.claim().clone()))
            .await
            .unwrap()
        {
            ClaimedApplyOutcome::Applied(e) => assert_eq!(e, base + 2),
            other => panic!("re-proposal is framed at the winner's epoch and applies: {other:?}"),
        }

        // C, a bystander, hears A then B then B's re-proposal.
        assert!(matches!(
            c.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Applied(_)
        ));
        assert!(matches!(
            c.apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Discarded { .. }
        ));
        assert!(matches!(
            c.apply_remote_commit_claimed(cb2.commit(), Some(cb2.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Applied(_)
        ));

        assert_eq!(a.epoch().await, base + 2);
        assert_eq!(b.epoch().await, base + 2);
        assert_eq!(c.epoch().await, base + 2);
        let sa = secret(&a).await;
        assert_eq!(
            sa,
            secret(&b).await,
            "CONVERGENCE: the loser's node must derive the winner's exporter secret — the \
             CC 5.4 addressing root every member resolves the room's destination from"
        );
        assert_eq!(sa, secret(&c).await, "the bystander converges too");
        for g in [&a, &b, &c] {
            assert_eq!(g.member_count().await, 3);
        }
    }

    /// The same contest delivered to the bystander in the OPPOSITE order —
    /// the loser first, then the winner, then the re-proposal — lands on
    /// the same secret. "Convergent from either arrival order."
    #[tokio::test]
    async fn the_opposite_arrival_order_converges_to_the_same_secret() {
        let (a, b, c) = three("c-conv-rev").await;
        let base = a.epoch().await;
        let ca = a.rotate_at(at(10)).await.unwrap();
        let cb = b.rotate_at(at(20)).await.unwrap();
        let (_, reproposed) = expect_superseded(
            b.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        let cb2 = reproposed.into_iter().next().unwrap();
        let _ = a
            .apply_remote_commit_claimed(cb2.commit(), Some(cb2.claim().clone()))
            .await
            .unwrap();

        // C: loser first — applies cleanly, C is now on B's dead line.
        assert!(matches!(
            c.apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Applied(e) if e == base + 1
        ));
        // Then the winner arrives, framed at n < n+1: contest, A wins, C
        // rolls back with nothing of its own to re-propose.
        let (epoch_c, reproposed_c) = expect_superseded(
            c.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        assert_eq!(epoch_c, base + 1);
        assert!(
            reproposed_c.is_empty(),
            "a bystander authored nothing to re-propose"
        );
        // Then the re-proposal.
        assert!(matches!(
            c.apply_remote_commit_claimed(cb2.commit(), Some(cb2.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Applied(e) if e == base + 2
        ));
        assert_eq!(
            secret(&c).await,
            secret(&a).await,
            "either arrival order, one secret — the rule is convergent"
        );
        assert_eq!(secret(&c).await, secret(&b).await);
    }

    /// Equal instants settle on the lowest key id: `node-a` < `node-b`.
    #[tokio::test]
    async fn equal_instants_settle_on_the_lowest_key_id() {
        let (a, b, _c) = three("c-tie").await;
        let ca = a.rotate_at(at(10)).await.unwrap();
        let cb = b.rotate_at(at(10)).await.unwrap();
        assert_eq!(ca.claim().asserted_at(), cb.claim().asserted_at());
        assert!(ca.claim().wins_over(cb.claim()), "tie → lowest key id wins");
        let _ = expect_superseded(
            b.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        assert!(matches!(
            a.apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Discarded { kept_by, .. } if &kept_by == ca.claim()
        ));
    }

    /// A lost Add is re-proposed: the member the loser meant to admit ends
    /// up on the winner's line, on both nodes.
    #[tokio::test]
    async fn a_lost_add_is_reproposed_against_the_winners_line() {
        let (a, b, _c) = three("c-lost-add").await;
        let ca = a.rotate_at(at(10)).await.unwrap();
        let (_md, kpd) = t_mint("node-d").unwrap();
        let cb = b.add_member_at("node-d", kpd, at(20)).await.unwrap();
        assert!(b.member_key_ids().await.contains(&"node-d".to_string()));

        let (_, reproposed) = expect_superseded(
            b.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        assert!(
            b.member_key_ids().await.contains(&"node-d".to_string()),
            "the rollback discarded the Add; the re-proposal must restore it on the loser"
        );
        assert_eq!(reproposed.len(), 1);
        assert!(
            reproposed[0].welcome().is_some(),
            "a re-proposed Add carries a Welcome"
        );
        let _ = a
            .apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
            .await
            .unwrap();
        let _ = a
            .apply_remote_commit_claimed(
                reproposed[0].commit(),
                Some(reproposed[0].claim().clone()),
            )
            .await
            .unwrap();
        assert!(
            a.member_key_ids().await.contains(&"node-d".to_string()),
            "the member the LOSER admitted must reach the winner's roster through the \
             re-proposal — without it the Add is silently lost"
        );
        assert_eq!(secret(&a).await, secret(&b).await);
    }

    /// CIRISEdge#697 review / FSD §7 S14 — a late ack for a DISCARDED commit
    /// does not delete the re-proposal that holds the same epoch. B commits
    /// Add(D)@e→e+1 then Rotate@e+1→e+2; A's earlier Add(D)@e wins; B rolls
    /// back, skips the satisfied Add and re-proposes Rotate at e+2. A late
    /// `mark_placed` for the discarded Rotate is `Superseded`, and the
    /// re-proposal stays owed.
    #[tokio::test]
    async fn a_stale_ack_after_a_rollback_does_not_delete_the_reproposal() {
        let (a, b, _c) = three("c-stale-ack").await;
        let base = b.epoch().await;
        let (_md, kpd) = t_mint("node-d").unwrap();
        let b_add = b
            .add_member_at("node-d", kpd.clone(), at(20))
            .await
            .unwrap();
        let b_rot = b.rotate_at(at(21)).await.unwrap();
        assert_eq!(b_rot.epoch(), base + 2);
        let a_add = a.add_member_at("node-d", kpd, at(10)).await.unwrap();

        let (_, reproposed) = expect_superseded(
            b.apply_remote_commit_claimed(a_add.commit(), Some(a_add.claim().clone()))
                .await
                .unwrap(),
        );
        assert_eq!(
            reproposed.len(),
            1,
            "the satisfied Add is skipped; the Rotate re-proposed"
        );
        let redo = &reproposed[0];
        assert_eq!(
            redo.epoch(),
            base + 2,
            "the re-proposal holds the discarded Rotate's epoch"
        );
        assert_ne!(redo.placement_id(), b_rot.placement_id());

        assert_eq!(
            b.mark_placed(&b_rot).await.unwrap(),
            MarkPlaced::Superseded,
            "a late ack for the discarded Rotate deletes nothing"
        );
        assert_eq!(b.mark_placed(&b_add).await.unwrap(), MarkPlaced::NotOwed);
        let owed = b.unplaced_commits().await;
        assert_eq!(owed.len(), 1);
        assert_eq!(
            owed[0].placement_id(),
            redo.placement_id(),
            "the re-proposal's recovery entry survives the stale ack"
        );
        assert_eq!(b.mark_placed(redo).await.unwrap(), MarkPlaced::Removed);
    }

    /// The ledger survives a restart: a reloaded loser still knows who
    /// holds the contested epoch.
    #[tokio::test]
    async fn a_won_contest_survives_a_restart() {
        let store_b = store();
        let a = t_create(store(), "c-restart", "node-a", 16).await.unwrap();
        let (mb, kpb) = t_mint("node-b").unwrap();
        let add_b = a.add_member("node-b", kpb).await.unwrap();
        let b = t_join(
            store_b.clone(),
            "c-restart",
            mb,
            add_b.welcome().unwrap(),
            16,
        )
        .await
        .unwrap();
        let ca = a.rotate_at(at(10)).await.unwrap();
        let cb = b.rotate_at(at(20)).await.unwrap();
        let (epoch_before, _) = expect_superseded(
            b.apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
                .await
                .unwrap(),
        );
        drop(b);
        let b = t_load(store_b, "c-restart", 16)
            .await
            .unwrap()
            .expect("reload");
        assert_eq!(b.epoch().await, epoch_before);
        // The loser's own commit replayed after the restart is still a
        // loser — only a persisted ledger can say so.
        assert!(matches!(
            b.apply_remote_commit_claimed(cb.commit(), Some(cb.claim().clone()))
                .await
                .unwrap(),
            ClaimedApplyOutcome::Discarded { kept_by, .. } if &kept_by == ca.claim()
        ));
    }

    /// A fork deeper than the retention window is surfaced, not resolved.
    #[tokio::test]
    async fn a_fork_beyond_the_retention_window_is_surfaced_not_resolved() {
        let a = t_create(store(), "c-deep", "node-a", 2).await.unwrap();
        let (mb, kpb) = t_mint("node-b").unwrap();
        let add_b = a.add_member("node-b", kpb).await.unwrap();
        let b = t_join(store(), "c-deep", mb, add_b.welcome().unwrap(), 2)
            .await
            .unwrap();
        let ca = a.rotate_at(at(10)).await.unwrap();
        for i in 0..3 {
            let _ = b.rotate_at(at(20 + i)).await.unwrap();
        }
        let err = b
            .apply_remote_commit_claimed(ca.commit(), Some(ca.claim().clone()))
            .await
            .expect_err("three epochs past the fork with a two-epoch window cannot roll back");
        assert!(
            matches!(err, RoomGroupError::ForkBeyondWindow { .. }),
            "named, never silently resolved: {err}"
        );
    }

    /// No claim, no contest: the legacy door is unchanged.
    #[tokio::test]
    async fn without_a_claim_the_legacy_door_reports_already_applied() {
        let (a, b, _c) = three("c-legacy").await;
        let ca = a.rotate().await.unwrap();
        let _cb = b.rotate().await.unwrap();
        assert!(matches!(
            b.apply_remote_commit(ca.commit()).await.unwrap(),
            CommitApplyOutcome::AlreadyApplied(_)
        ));
    }
}
