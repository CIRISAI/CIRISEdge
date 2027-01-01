//! The store port: the ONE narrow door between this library and its storage
//! engine.
//!
//! The store holds signed rows. A signed row is an opaque byte string (a
//! COSE_Sign1 statement, `ceg-row/2`). This library never decodes it, never
//! re-encodes it, never signs over it and never reads a member out of it. It
//! carries bytes and ids and asks the store every question.
//!
//! Two ids, both exactly 32 bytes: a [`StatementId`](crate::store_port::StatementId) names one statement's
//! bytes, and a [`RowId`](crate::store_port::RowId) names the row the statement belongs to. A sender
//! states the row id it offers; the store computes its own and refuses a
//! mismatch.
//!
//! Five rules the rest of the library relies on:
//!
//! 1. **Bytes in equal bytes out.** What [`StorePort::get`](crate::store_port::StorePort::get) returns is, byte
//!    for byte, what was handed to `put` or `apply`.
//! 2. **The transport never decides who may have a row.** It asks
//!    [`StorePort::may_receive`](crate::store_port::StorePort::may_receive) each time, and a `No` is final for that ask.
//! 3. **`Held` and `Waiting` are never refusals.** A held row is kept; it waits
//!    for something not yet held. The caller retries or re-offers, and never
//!    books the wait as a refusal.
//! 4. **A row may carry several statements** (one per signer), and two
//!    statements of a row differ in bytes. The store decides between them, so
//!    `put` or `apply` must be called for a second, different statement of a
//!    known row, and must not be called again for identical bytes. Each
//!    statement is its own feed item.
//! 5. **The port is the only place the storage engine's types may appear.**
//!    Everything outside this module and its adapters speaks ids and bytes.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

#[cfg(any(test, feature = "mesh-harness"))]
pub mod mem;
pub mod mls;
pub mod persist;
pub mod plane;

fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// The id of one signed statement's bytes, exactly 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId(pub [u8; 32]);

impl StatementId {
    /// Wrap the store's id bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for StatementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

/// The id of a row, exactly 32 bytes. A row may carry more than one signed
/// statement (one per signer).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RowId(pub [u8; 32]);

impl RowId {
    /// Wrap the store's row id bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for RowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

/// The address of stored bytes: the SHA-256 of exactly the bytes the store
/// keeps and serves (a sealed chunk's envelope, a sealed manifest, an inline
/// blob). Exactly 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobId(pub [u8; 32]);

impl BlobId {
    /// Wrap the id bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

/// A statement as received: its ids and its bytes. The bytes are immutable.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Statement {
    /// The id of these bytes.
    pub statement_id: StatementId,
    /// The row the statement belongs to.
    pub row_id: RowId,
    /// The signed statement, exactly as received.
    pub bytes: Arc<[u8]>,
}

/// A peer node's identity reference string
/// (`urn:ietf:params:oauth:ckt:sha-256:` plus a thumbprint). The port does
/// not validate it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerRef(pub Arc<str>);

impl PeerRef {
    /// Build a reference from text.
    pub fn new(text: &str) -> Self {
        Self(Arc::from(text))
    }
}

impl fmt::Display for PeerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The store's own admission position. Order is `(admitted_us, statement_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cursor {
    /// When the store admitted the statement, in microseconds of its clock.
    pub admitted_us: i64,
    /// The statement's id, to break ties.
    pub statement_id: [u8; 32],
}

/// The reason persist refuses a re-offer of a row a tombstone covers: a
/// deletion duty, final. The id is not wanted again from any peer.
pub const PURGE_TOMBSTONED: &str = "purge_tombstoned";

/// The name of a refusal. The names come from the store, so they are not
/// `&'static str`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RefusalName(pub Arc<str>);

impl RefusalName {
    /// Build a name from text.
    pub fn new(name: &str) -> Self {
        Self(Arc::from(name))
    }
}

impl fmt::Display for RefusalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a held row waits for.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum WaitKind {
    /// A row the store does not yet hold.
    MissingRow(RowId),
    /// A key the store does not yet hold.
    MissingKey(String),
    /// Anything else the store waits on.
    Other(Arc<str>),
}

/// What the store did with a disclosure set a peer handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetKept {
    /// Kept: `new` disclosures stored, `held` already held.
    Kept {
        /// Newly stored.
        new: usize,
        /// Already held.
        held: usize,
    },
    /// A tombstone stands for every disclosure of the set: nothing kept.
    Erased,
    /// The presenter is not in the row's audience (or is not known).
    NotInAudience,
    /// This node holds an admitted withdrawal of the row.
    Withdrawn,
    /// The row is not held here.
    NoRow,
    /// The set does not open against the row's commitment, or the row's scope
    /// keeps none at this tier. Nothing kept.
    Refused(Arc<str>),
}

/// What the store did with a statement it was given.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PutOutcome {
    /// The statement is held and in force.
    Admitted,
    /// These exact bytes were already held. Nothing changed.
    AlreadyHeld,
    /// The statement is KEPT and its row waits for something not yet held.
    /// This is not a refusal: the caller retries or re-offers.
    Held {
        /// What the row waits for.
        waiting_on: WaitKind,
    },
    /// Not kept. The store is waiting for something it does not hold; offer
    /// the statement again later. Never a refusal.
    Waiting {
        /// What the store waits for.
        on: WaitKind,
    },
    /// The store will not keep the statement.
    Refused {
        /// The store's name for the refusal.
        name: RefusalName,
        /// Whether trying again later could succeed.
        retryable: bool,
    },
}

/// Who may receive a row.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Audience {
    /// Anyone.
    Everyone,
    /// Exactly these peers.
    Keys(BTreeSet<PeerRef>),
}

/// The store's answer to "may this peer have this statement".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MayReceive {
    /// Send it.
    Yes,
    /// Do not send it. Final for this ask.
    No(RefusalName),
    /// The store cannot say yet. Ask again later; this is not a `No`.
    Waiting(WaitKind),
}

/// The store's answer to "may this node show its network address to this peer"
/// (CC 5.4.6): a node reveals its public address only to a peer it shares a
/// room with or has a consented contact with.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MayShow {
    /// The peer shares a room with this node or is a consented contact.
    Yes,
    /// It does not. Final for this ask.
    No,
    /// The store cannot say yet. Ask again later; this is not a `No`.
    Waiting(WaitKind),
}

/// The store's answer to "does this node refuse this key" (CC 3.4, a node's
/// refusal of a peer; CC 5.4.6, ignore and block).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Refuses {
    /// No refusal in force names the key, the person it is a device of, or
    /// the owner of the node it is.
    No,
    /// One does. It is this node's own act and nobody is told of it.
    Yes,
    /// The store cannot say yet. Not refused until it can.
    Waiting(WaitKind),
}

/// The store's answer to "may this key's own route carry it as a transit
/// identity" (CC 3.3.6.2, CC 3.4.7.3 Clauses A, C, D): only a node key is
/// reached by a route of its own; an agent is reached through its node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransitKey {
    /// The key's own key record states the `node` identity type, and the
    /// route row is a route of that key.
    Node,
    /// The key's own key record states identity types without `node` (an
    /// agent's key, a person's key). Final for this ask.
    NotANode,
    /// The route row is not a route of this key (a route of another key, or
    /// no route at all). Final for this ask.
    OtherKey,
    /// The store cannot say yet: the key's own record or the route row is not
    /// held, or does not read as one answer. Never `NotANode`.
    Waiting(WaitKind),
}

/// The port's answer to "is this key a member of this room".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomMember {
    /// A member.
    Member {
        /// The member's identity reference.
        identity: String,
        /// The member's verifying key.
        verifying_key: Vec<u8>,
        /// The 32-byte id of what proves it.
        over: [u8; 32],
    },
    /// Not a member.
    NotMember,
    /// Waiting on rows; never read as "not a member".
    Waiting(Vec<WaitKind>),
}

/// The port's answer to "does this node answer for this identity key": the
/// key is the node's own, or the node is owned by the person the key belongs
/// to (the key is that person's identity or one of its live keys). A wait is
/// never "no".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswersFor {
    /// The node answers for the key.
    Yes,
    /// It does not: the key is another node's, or the store knows nodes of
    /// the key's person and this is not one of them.
    No,
    /// The store cannot say: it holds no record of the key (a room key of a
    /// room this node is not in, or an identity not yet heard of), or it
    /// holds the person's key and knows no node of theirs (a person who does
    /// not announce: the owner binding is placed at `self` and never reaches
    /// a seat).
    UnknownKey,
    /// Waiting on rows; never read as "no".
    Waiting,
}

/// The port's answer to "does this NODE stand in this room": its own key is a
/// member, or an in-room owner binding of the node is authored by a member room
/// key. A wait is never "not a member".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeStanding {
    /// The node's own key is a member (`RoomMember::Member`).
    Itself(RoomMember),
    /// The node is owned in-room by a member room key.
    Through {
        /// The concluded owner binding of the node.
        binding: RowId,
        /// The room key's answer (`RoomMember::Member`).
        member: RoomMember,
        /// The room key that signed the binding as the member's voice (the
        /// statement whose `iss` is the binding's author), as an identity
        /// reference. A voice's added room key signs as its VOICE (CC
        /// 3.1.3.2), so `member` names the voice's first key; this names the
        /// key that owns the node in the room. `None` where the binding's
        /// author statement is not presented here.
        signing_key: Option<String>,
    },
    /// Neither.
    NotMember,
    /// Waiting on rows; never read as "not a member".
    Waiting(Vec<WaitKind>),
}

/// One live key of a seated voice, as the store reads the room (CC 3.1.3.2).
#[derive(Clone, PartialEq, Eq)]
pub struct VoiceKey {
    /// The key's identity reference.
    pub key: String,
    /// The X-Wing public key (1,216 bytes) stated by the key's own concluded
    /// room record for this room: what a wrap to the key is made to. `None`
    /// where the key holds no such record here (an identity room's device).
    pub kem_xwing: Option<Box<[u8; 1216]>>,
    /// The heads of the voice's key roster that a grant to the key cites
    /// (CC rc23 3.3.2), as persist's `WrapTo::roster_heads` gives them: the
    /// roster's tips, or the voice's own first record while nothing has been
    /// added, and the yes of another key that let one in, where it came in a
    /// row of its own. Empty for a seat of no roster (an agent's or a node's
    /// own key).
    pub roster: Vec<RowId>,
}

impl fmt::Debug for VoiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoiceKey")
            .field("kem", &self.kem_xwing.is_some())
            .field("roster", &self.roster)
            .finish_non_exhaustive()
    }
}

/// A seated voice of a room and its live keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceKeys {
    /// The voice (a person's voice, an agent, a node): the seated key.
    pub voice: String,
    /// Its live keys, the voice's own first key among them.
    pub keys: Vec<VoiceKey>,
}

/// The store's answer to "which keys does each seated voice of this room
/// speak through". A further room key counts only once its add concluded;
/// a record held while its add is open is not a key yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomVoices {
    /// Every seated voice and its live keys.
    Seated(Vec<VoiceKeys>),
    /// The room's rows are not all held. Never read as "no voices".
    Waiting(Vec<WaitKind>),
}

/// A held epoch key grant of the EARLIER shape (no `recipient_key`; its
/// `sub` the key it was wrapped to). It is no reach (CC rc23 3.3.2): it
/// shows only that the key was entitled to the epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EarlierGrant {
    /// The room (`community`), as text.
    pub room: String,
    /// The minter the grant names.
    pub minter: String,
    /// The epoch the grant names.
    pub epoch: u64,
    /// The grant row's `author` (the sealer's voice), where stated.
    pub author: Option<String>,
}

/// The store's answer to "which keys has the mint `(room, minter, epoch)` not
/// reached": the room's wrap set less every key a concluding grant of the
/// mint names (persist `key_grants::unreached`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreached {
    /// The keys not reached.
    Keys(Vec<String>),
    /// The room's rows are not all held. Never read as "all reached".
    Waiting(Vec<WaitKind>),
}

/// A grant to a voice that concludes, with what an installer needs:
/// the key the wrap is made to, the epoch key it carries, the wrap.
#[derive(Clone, PartialEq, Eq)]
pub struct ConcludedGrant {
    /// The grant row.
    pub row: RowId,
    /// The key the wrap is made to (`recipient_key`).
    pub key: String,
    /// The room (`community`), as text.
    pub room: String,
    /// The minter the grant names.
    pub minter: String,
    /// The epoch the grant names.
    pub epoch: u64,
    /// The `wrap_algorithm` string.
    pub wrap_algorithm: String,
    /// The `wrapped_dek` bytes.
    pub wrapped_dek: Vec<u8>,
}

impl fmt::Debug for ConcludedGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcludedGrant")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The 32-byte key thumbprint inside an identity reference
/// (`urn:ietf:params:oauth:ckt:sha-256:` plus the base64url of the
/// thumbprint). Never made up from other text: anything else is `None`.
#[must_use]
pub fn peer_thumbprint(peer: &PeerRef) -> Option<[u8; 32]> {
    use base64::Engine as _;
    let rest = peer.0.strip_prefix("urn:ietf:params:oauth:ckt:sha-256:")?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(rest)
        .ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

/// The 32-byte group id a room's text names (`group-` and unpadded
/// base64url), or `None` for any other text.
#[must_use]
pub fn room_group_id(room: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    let rest = room.strip_prefix("group-")?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(rest)
        .ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

/// One chunk of a file, as the store read it from the manifest it opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChunkEntry {
    /// The chunk's position in the file, from 0.
    pub seq: u32,
    /// The address of the chunk's stored bytes.
    pub id: BlobId,
    /// The length of the stored bytes (what is sent and hashed).
    pub stored_len: u32,
    /// The length of the plaintext the chunk holds.
    pub plain_len: u32,
}

/// What a row's bytes are, once the store can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlanHead {
    /// The address of the root blob (an inline blob, or the manifest).
    pub root: BlobId,
    /// How many chunks the file has.
    pub chunks: u32,
    /// The plaintext length of the whole file.
    pub plain_len: u64,
    /// The stored length of the whole file.
    pub stored_len: u64,
}

/// The store's answer to "should this node fetch this row's bytes, and what
/// are they".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanStep {
    /// The plan is known. An inline blob is one chunk whose id is `root`.
    Ready(PlanHead),
    /// Fetch these blobs first (the manifest, or nested manifest nodes), then
    /// ask again. At most 64.
    Fetch(Vec<BlobId>),
    /// A key, a grant or a row is not held yet. Not a refusal.
    Waiting(WaitKind),
    /// Not now (storage pressure on accept). Not a refusal.
    Defer {
        /// When to ask again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The store will not take these bytes: not a file, withdrawn, revoked,
    /// not party to it, consent refused, over a cap. Final, and the ONLY
    /// answer that ends a pull.
    No(RefusalName),
}

/// Who holds a row's bytes, as the store says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holders {
    /// Live holders, at most 64, this node excluded.
    Peers(Vec<PeerRef>),
    /// The store cannot say yet. Not "no holders".
    Waiting(WaitKind),
}

/// The store's answer to "may `peer` have blob `id`, in the context of `row`".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayServe {
    /// `row` cites `id` (directly or through its manifest), `peer` may receive
    /// `row`, and the bytes are held and servable now.
    Yes {
        /// The length of the stored bytes.
        stored_len: u32,
    },
    /// No, final for this ask.
    No(RefusalName),
    /// Cannot say yet. Not a `No`. The wait named [`MAY_SERVE_NOT_HELD`] says
    /// the audience allows `peer` and this node does not hold the bytes: a
    /// puller reads it as "this peer is in the row's audience".
    Waiting(WaitKind),
    /// Not now: storage pressure, quarantine under review. Never a `No`.
    Defer {
        /// When to ask again, in milliseconds.
        retry_after_ms: u32,
    },
}

/// The wait a `may_serve_blob` answers when the row's audience allows the
/// peer and the bytes are not held here.
pub const MAY_SERVE_NOT_HELD: &str = "blob_not_held";

/// One blob handed to the store to keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptItem {
    /// The address the sender claims for `bytes`.
    pub id: BlobId,
    /// The bytes as received.
    pub bytes: Arc<[u8]>,
    /// Who sent them.
    pub from: PeerRef,
}

/// What the store did with one adopted blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdoptOutcome {
    /// Kept.
    Admitted,
    /// Already held. Nothing changed.
    AlreadyHeld,
    /// Kept; waits for something not held (a grant). Not a refusal.
    Held {
        /// What it waits for.
        waiting_on: WaitKind,
    },
    /// Not now (storage pressure). Not a refusal. A store may also defer
    /// when the file's row has not arrived yet; offer the bytes again later.
    Defer {
        /// When to offer again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The bytes do not hash to `id`. Nothing is kept; the sender is struck.
    Mismatch,
    /// The store will not keep the bytes.
    Refused {
        /// The store's name for the refusal.
        name: RefusalName,
        /// Whether trying again later could succeed.
        retryable: bool,
    },
}

/// A blob being received from a peer, its bytes written in order as they
/// arrive ([`StorePort::receive_begin`]). What is inside is the store's own.
/// Dropping it gives the blob up: nothing of it is kept.
pub struct BlobReceiving(pub Box<dyn std::any::Any + Send>);

impl fmt::Debug for BlobReceiving {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobReceiving")
    }
}

/// The answer to [`StorePort::receive_begin`].
#[derive(Debug)]
pub enum ReceiveBegun {
    /// Write the bytes in order, then finish.
    Open(BlobReceiving),
    /// Decided without the bytes: held already, not now, or refused. No byte
    /// is to be sent to the store for this blob now.
    Decided(AdoptOutcome),
}

/// What the default receive doors gather: the blob whole, for
/// [`StorePort::adopt_blobs`].
struct Gathering {
    row: RowId,
    id: BlobId,
    from: PeerRef,
    declared: u32,
    bytes: Vec<u8>,
}

/// The answer of a store given a receiver that is not its own.
fn not_this_stores() -> PortError {
    PortError::Corrupt("a blob receiver of another store".to_owned())
}

/// The store's answer to a range read of a row's plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadAnswer {
    /// The bytes asked for (fewer at the end of the file).
    Bytes(Vec<u8>),
    /// These chunks are not held here yet.
    Absent {
        /// The missing chunk positions.
        seqs: std::ops::Range<u32>,
    },
    /// The store cannot say yet.
    Waiting(WaitKind),
    /// Final.
    No(RefusalName),
}

/// A part of a blob's stored bytes ([`StorePort::blob_part`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPart {
    /// The bytes, as stored.
    pub bytes: Arc<[u8]>,
    /// The stored length of the whole blob.
    pub blob_len: u64,
}

/// The part of `whole` from byte `from`, at most `len` bytes, as a
/// [`BlobPart`].
#[must_use]
pub fn part_of(whole: &[u8], from: u64, len: u32) -> BlobPart {
    let start = usize::try_from(from).unwrap_or(usize::MAX).min(whole.len());
    let end = start.saturating_add(len as usize).min(whole.len());
    BlobPart {
        bytes: Arc::from(whole.get(start..end).unwrap_or_default()),
        blob_len: whole.len() as u64,
    }
}

/// A blob being written, by the store's handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlobWriter(pub u64);

/// What the store did with one written part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Kept.
    Ok,
    /// Not now (storage pressure). Not a refusal.
    Defer {
        /// When to write again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The store will not take the part.
    Refused(RefusalName),
}

/// A finished blob: what the host hands to the store's file-row producer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The store's encoding of what the row needs.
    pub descriptor: Arc<[u8]>,
    /// The address of the root blob.
    pub root: BlobId,
    /// The plaintext length.
    pub plain_len: u64,
}

/// Most ids in one `has_blobs` ask.
pub const MAX_HAS_BLOBS: usize = 1024;
/// Most items in one `adopt_blobs` call.
pub const MAX_ADOPT_ITEMS: usize = 16;

/// What the blob gates need of the link a blob would cross: the link's
/// shaping and the file's declared whole size. Edge supplies both and decides
/// nothing from them; the Kernel's gate does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLink {
    /// The link is shaped (it carries rows only). A blob frame never rides
    /// one; the gate is still told, so a refusal names the plane.
    pub shaped: bool,
    /// The file's declared whole size (the file row's `size`), never a chunk's
    /// and never an encoded length.
    pub whole_size: u64,
}

/// What a blob gate waits on: never a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlobWait {
    /// The sender's own `here` receipt is not signed yet: sign it, ask again.
    OwnReceiptPending,
    /// A file row is not held yet: ask again when it lands.
    Row,
    /// The bytes are held, but under no row whose audience contains this
    /// row's: ask again once they are received under such a row (Kernel
    /// 0.9.0). A wait on the store's mark, as [`Self::Row`] is.
    CustodyNotForAudience,
}

impl BlobWait {
    /// The Kernel's word for the wait.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::OwnReceiptPending => "own_receipt_pending",
            Self::Row => "wait_row",
            Self::CustodyNotForAudience => "custody_not_for_audience",
        }
    }
}

/// The Kernel's blob gate answer (`blob::may_offer`, `blob::may_receive`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobVerdict {
    /// The blob may move.
    Go,
    /// Not yet. Ask again on the store's mark.
    Wait(BlobWait),
    /// It may not move; the Kernel's word, verbatim.
    Refuse(RefusalName),
}

/// The Kernel word for a file of at most 16 KiB: its bytes ride in its row.
pub const BLOB_WORD_BYTES_IN_ROW: &str = "bytes_in_row";
/// The Kernel word: no file row names the digest (the sender's side).
pub const BLOB_WORD_NO_FILE_ROW: &str = "no_file_row";
/// The Kernel word: no file row names the digest (the receiver's side).
pub const BLOB_WORD_UNSOLICITED: &str = "unsolicited_blob";
/// The Kernel word: the bytes are not held locally.
pub const BLOB_WORD_BYTES_NOT_HELD: &str = "bytes_not_held";
/// The Kernel word: the sender has no held `here` at the content's scope.
pub const BLOB_WORD_SENDER_NO_RECEIPT: &str = "sender_no_receipt";

/// A chunk the held manifest does not name at its position (the store's
/// `NotTheChunk`): refused by name, never retried.
pub const BLOB_CHUNK_NOT_THE_CHUNK: &str = "chunk_not_the_chunk";
/// A chunked file a held withdrawal retracts: its chunks are not kept.
pub const BLOB_CHUNK_WITHDRAWN: &str = "chunk_withdrawn";
/// A file that is taken down at this node, or this blob of it (CC 4.5.3;
/// the store's `NotKept::TakenDown`): its bytes are not kept. Final for the
/// pull: they are not asked for again until the store lists the row as owed.
pub const BLOB_TAKEN_DOWN: &str = "blob_taken_down";
/// A manifest the store will not keep (not canonical, not bound to its head,
/// not the file's, or another is held for the stream).
pub const BLOB_MANIFEST_REFUSED: &str = "manifest_refused";
/// A publisher's own manifest or chunk that the store cannot keep yet: the
/// file row, the manifest or the signer's key rows are not held. A wait.
pub const BLOB_PUBLISH_WAITS: &str = "publish_waits_for_rows";

/// Whether a node holds a copy, as its own receipt says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReceiptState {
    /// The node holds the bytes (signed once they verify against the digest).
    Here,
    /// The node holds no copy (signed on a cut or an eviction).
    None,
}

/// A drafted `custody:ack:v1` row for the node key to sign. The bytes are the
/// store's; edge signs `sig_structure` and never reads the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptDraft {
    /// The protected header, encoded.
    pub protected: Vec<u8>,
    /// The payload, encoded.
    pub payload: Vec<u8>,
    /// The bytes the signer signs.
    pub sig_structure: Vec<u8>,
}

/// The node's own receipt for a file row, as the store can draft it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnReceipt {
    /// A clear scope: the node key signs this draft ([`StorePort::sign_blob_receipt`]).
    Draft(ReceiptDraft),
    /// A private room: the room key signs, and edge does not hold it. The host
    /// is told and signs for this blob: the digest of its stored bytes, also
    /// when the manifest was asked about by its stream's address.
    ToHost(BlobId),
}

/// A row this node wrote that others wait for: what a group's keys rest on. A session
/// offers it before all else.
#[derive(Clone, Debug)]
pub struct NewRow {
    /// Its statement.
    pub id: StatementId,
    /// The row.
    pub row: RowId,
    /// Its family, and its encoded size: which of a peer's links it goes over.
    pub family: Arc<str>,
    /// In bytes.
    pub size: usize,
}

/// One entry of the store's feed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FeedItem {
    /// This item's position; pass the last item's cursor back to continue.
    pub cursor: Cursor,
    /// The statement.
    pub statement_id: StatementId,
    /// The row the statement belongs to.
    pub row_id: RowId,
    /// The serving class: 0 identity and trust, 1 membership, roster, key
    /// grants and consent, 2 everything else. A node serves lower classes
    /// first.
    pub class: u8,
    /// The row's family as the store names it (`chat:message:v1`,
    /// `file:v1`, ...). Edge never reads it off the row; it is the store's
    /// answer, and the plane rule (the kernel's) is asked about it.
    pub family: Arc<str>,
    /// The statement's encoded length in bytes: a row over
    /// [`plane::LARGE_ROW_BYTES`] rides the bulk plane to an offering peer.
    pub size: usize,
    /// What the row says of whom it concerns and where it is placed
    /// ([`StorePort::row_facts`]), read from the bytes the feed holds. `None`:
    /// the store does not say, and the row is advertised as its audience
    /// allows.
    pub facts: Option<Arc<RowFacts>>,
}

/// What a row's own bytes say of who it concerns and where it is placed, for
/// the requested-or-required rule (CC 5.2): a commons row moves to a person's
/// node only when that node requires it. Read off the signed bytes; never a
/// judgement of validity or audience.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RowFacts {
    /// Placed for everyone: the stated `cohort_scope` is absent, `federation`,
    /// `species` or `biosphere`, and the row is addressed to no one
    /// (`for_key_id`). The commons and the key plane.
    pub everyone: bool,
    /// A revocation (a key revocation, an occurrence revocation, a revocation
    /// snapshot): it spreads to every peer, required or not.
    pub revocation: bool,
    /// The signer's identity reference (`iss`).
    pub signer: Arc<str>,
    /// The family header as signed.
    pub family: Arc<str>,
    /// Every identity reference the row names: `iss`, `sub`, `author` and the
    /// addressee (`for_key_id`), each once.
    pub names: Vec<Arc<str>>,
}

impl RowFacts {
    /// Whether the row is of the key plane (`key:*`, `identity:*`,
    /// `ownership:*`): what proves a signer's key and whose it is.
    #[must_use]
    pub fn key_plane(&self) -> bool {
        is_key_plane_family(&self.family)
    }

    /// Whether the row is a key record.
    #[must_use]
    pub fn key_record(&self) -> bool {
        &*self.family == "key:record"
    }
}

/// What a row's own bytes say to the limit on strangers' rows
/// (`mesh::strangers`). Read off the bytes; never a judgement of validity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrangerFacts {
    /// Placed for everyone ([`RowFacts::everyone`]).
    pub everyone: bool,
    /// The identity reference of the signing key, whoever it signs for.
    pub key: Option<Arc<str>>,
    /// The identity reference of the signing key, where the row's signer is
    /// that key itself. The store refuses a bad signature by a key it holds,
    /// so a row that names a held key here cannot be forged into the store.
    pub signed_by: Option<Arc<str>>,
    /// The room the row is placed in, by its 32-byte group id.
    pub room: Option<[u8; 32]>,
    /// Of a kind that takes something out of what a node keeps (CC 2.7.3):
    /// the end of a seat, a withdrawal, a recant, a takedown notice or a
    /// revocation. Whether it does so here, [`StorePort::takes_out`] says.
    pub cuts: bool,
    /// Of a kind that can change who has standing here: a key, device, owner,
    /// contact or membership row, or one that takes something out.
    pub rule: bool,
}

/// What a hello that was checked but not stored says of its sender
/// ([`StorePort::check_hello`]).
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedHello {
    /// The node the hello is of.
    pub node: PeerRef,
    /// The destination its route row states.
    pub destination_hash: [u8; 16],
    /// Its transit key.
    pub transit: Box<[u8; 1216]>,
}

impl std::fmt::Debug for CheckedHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedHello").finish_non_exhaustive()
    }
}

/// Whether a family header is of the key plane: `key:*` (records,
/// revocations), `identity:*` (occurrences, their revocations, canonical
/// bindings) or `ownership:*` (owner bindings).
#[must_use]
pub fn is_key_plane_family(family: &str) -> bool {
    family.starts_with("key:")
        || family.starts_with("identity:")
        || family.starts_with("ownership:")
}

/// Whether a family header is a file row's (`file:{version}`): a row whose
/// bytes this node may be owed.
#[must_use]
pub fn is_file_family(family: &str) -> bool {
    family.starts_with("file:")
}

/// Whether a family header names a revocation.
#[must_use]
pub fn is_revocation_family(family: &str) -> bool {
    family.contains("revocation")
}

/// The identities a node's required set is read by (CC 5.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeIdentities {
    /// The node.
    pub node: Option<PeerRef>,
    /// The node, its live owner, the person its key acts for and that
    /// person's live devices, each once.
    pub names: Vec<Arc<str>>,
}

/// The id of an object: exactly 32 bytes. An object is a group of statements
/// the store admits whole, in one call, all or nothing (a bundle). The store
/// names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId(pub [u8; 32]);

/// One statement of the accord set. The STORE sets `rank` and `kind` and
/// decides the order; edge never derives either and never branches on them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccordItem {
    /// The statement's id.
    pub statement_id: StatementId,
    /// The row it belongs to; `None` for a bundle, which is not a row.
    pub row_id: Option<RowId>,
    /// The object it belongs to: `Some` for a bundle statement (and then
    /// `row_id` is `None`). Consecutive items with the same object id are one
    /// object and travel in one frame.
    pub object_id: Option<ObjectId>,
    /// The signed statement, exactly as held.
    pub bytes: Arc<[u8]>,
    /// Serving rank: 0 is a bundle or a halt, higher is the rest. Opaque.
    pub rank: u8,
    /// What the statement is, for telemetry counts only. Opaque.
    pub kind: Arc<str>,
}

/// The store's answer to [`StorePort::accord_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccordSet {
    /// The items in serving order: rank 0 first (bundles in ancestry order,
    /// then halts), then rank 1. A multi-statement row is whole or absent.
    pub items: Vec<AccordItem>,
    /// Whether the store left items out to meet the bounds it was given.
    pub truncated: bool,
    /// How many items it left out.
    pub not_included_count: usize,
    /// How many items the store counts as not included (its own field; kept
    /// beside `not_included_count`). A count only: edge never logs contents.
    pub not_included: usize,
    /// How many rows a bundle cites that this node does not hold. A count
    /// only.
    pub lacks: usize,
    /// How many rows a bundle cites that belong to another node. A count
    /// only.
    pub cited_other: usize,
}

/// One page of the store's feed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Page {
    /// Items in `(admitted_us, statement_id)` order, held rows included.
    pub items: Vec<FeedItem>,
    /// Whether the feed has more past this page.
    pub more: bool,
}

/// A node's transport route, as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeRoute {
    /// The Reticulum X25519 public key.
    pub reticulum_x25519_pubkey: [u8; 32],
    /// The Reticulum Ed25519 public key.
    pub reticulum_ed25519_pubkey: [u8; 32],
    /// The Reticulum destination hash.
    pub destination_hash: [u8; 16],
    /// The destination's app name.
    pub app_name: String,
    /// The destination's aspects.
    pub aspects: Vec<String>,
    /// The transit X-Wing public key.
    pub transit_xwing_pubkey: Box<[u8; 1216]>,
    /// The row the route came from.
    pub row_id: RowId,
    /// **The ordered set a stranger needs to ADMIT this route**: the node's
    /// own key record(s) first, then the route row's statements, bytes exactly
    /// as stored; edge builds nothing. A node's hello carries this set. It is
    /// at most [`crate::mesh::frame::MAX_HELLO_STATEMENTS`] statements; a
    /// longer set is refused by name at start, never truncated.
    pub statements: Vec<Statement>,
}

/// Why a route answer waits. A fixed token and a count: no row ids, names or
/// addresses, so it is safe for telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RouteWait {
    /// A fixed token: `undecided` (the store cannot conclude with what it
    /// holds) or `waiting_on_rows` (it lacks rows).
    pub token: &'static str,
    /// How many rows or nodes it waits on (0 when not named).
    pub count: usize,
}

/// The store's answer to "what is this node's route at this instant".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    /// A route to use. `pinned` says a seat pins it.
    Usable {
        /// The route.
        route: NodeRoute,
        /// Whether it is the seat's pinned binding.
        pinned: bool,
    },
    /// No route is in force.
    NoRoute,
    /// Several bindings contest it (the count); none is usable and none was
    /// chosen.
    Contested(usize),
    /// The store cannot say yet. Ask again later; this is not `NoRoute`.
    Waiting(RouteWait),
    /// A route row is in force but cannot be dialled (a fixed token, e.g.
    /// `route_no_transit_key`). It is neither a wait nor a store fault: there
    /// is no dialable route.
    Unusable(&'static str),
}

/// The store's answer to "which node is at this destination".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeAtAnswer {
    /// No node is in force there.
    None,
    /// Exactly one.
    One(PeerRef),
    /// More than one node states the destination; none was picked.
    Ambiguous(Vec<PeerRef>),
    /// The store cannot say yet; not `None`.
    Waiting(RouteWait),
}

/// One node the store's fold names as a possible onion relay, with the fold
/// facts the layer deal reads (CC 5.4.6 item 4) and the keys its route row
/// carries, bytes as the row holds them. The store reads the row; edge reads
/// only this answer. `opted_out` is the row's `onion_relay` opt-out marker
/// (CC 3.3.6.2), as the store reads it.
///
/// The two owner filters of CC 5.4.6 are the store's: `owner_aged` says the
/// owner's age from the witnessed head meets the threshold, and the answer
/// names AT MOST ONE relay per owner (the store chooses which). Edge holds
/// the store to the second: an answer in which two relays that would
/// otherwise be dealt share an `owner` is refused whole
/// (`onion_relay_set_owner_repeated`) and the last set is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one fold fact each, named
pub struct OnionRelayFacts {
    /// The node.
    pub node: PeerRef,
    /// Its identity destination hash (where a previous hop sends).
    pub destination_hash: [u8; 16],
    /// It holds a serve seat.
    pub seat: bool,
    /// It holds a steward-conferred relay standing.
    pub relay_standing: bool,
    /// Its route row is live (not retired).
    pub row_live: bool,
    /// It is announced.
    pub announced: bool,
    /// It is owner-bound under a trust root in the bundle's charter set.
    pub owner_bound: bool,
    /// Its owner (the identity its owner binding names).
    pub owner: PeerRef,
    /// Its owner's age from the witnessed head meets the threshold.
    pub owner_aged: bool,
    /// Its route row carries the opt-out marker.
    pub opted_out: bool,
    /// The 1,216-byte `onion_hop_xwing_pubkey` its route row carries, if any.
    pub onion_hop_xwing_pubkey: Option<Box<[u8; 1216]>>,
    /// The transit X-Wing key its route row carries, for the use-time check
    /// that the hop key differs from it.
    pub transit_xwing_pubkey: Option<Box<[u8; 1216]>>,
}

/// The fixed token of an own route whose admission set is over the hello
/// bound ([`RouteAnswer::Unusable`]); the start fails by name, never truncates.
pub const ROUTE_ADMISSION_TOO_LARGE: &str = "route_admission_set_too_large";

/// A hello's statements, each with its row id.
pub type HelloSet = Vec<(RowId, Arc<[u8]>)>;

/// A node code a person scanned or pasted, as the host got it: opaque bytes.
/// This library never parses one; the adapter decodes it with the engine's own
/// decoder. The code commits to the node's key (by its kid) and carries its
/// route hints.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContactCode(pub Arc<[u8]>);

impl ContactCode {
    /// Wrap the code's bytes.
    pub fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }
}

/// One transport hint of a code, opaque: the wire tag (one byte; 1 tcp, 2 udp,
/// 3 auto, 4 rnode, 5 http, 6 i2p, 7 kiss, 8 ble, others unknown and skipped by a
/// dialler) and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialHint {
    /// The hint's type byte.
    pub tag: u8,
    /// The hint's body bytes.
    pub body: Vec<u8>,
}

/// The kind of a dialable bootstrap hint: the two the link layer can dial from
/// a host and a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapKind {
    /// A TCP listener the node holds a client interface to.
    Tcp,
    /// A UDP interface the node sends to.
    Udp,
}

/// One genesis seat's dial hint: the seat and where it can be reached. An
/// address is never logged and never a counter label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapHint {
    /// The seat's identity reference.
    pub seat: PeerRef,
    /// TCP or UDP.
    pub kind: BootstrapKind,
    /// A DNS name or an IP literal.
    pub host: String,
    /// The port, not 0.
    pub port: u16,
}

/// What the store knows of the genesis seats' dial hints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapHints {
    /// The TCP and UDP hints, in the store's order.
    pub hints: Vec<BootstrapHint>,
    /// The hints of every other kind, skipped, counted by the kind's name
    /// (`auto`, `rnode`, `http`, `i2p`, `kiss`, `ble`, `other`).
    pub skipped: std::collections::BTreeMap<&'static str, u32>,
}

/// What the code said the contact is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactKind {
    /// A person's code: the node is theirs and the owner is checked after the seal.
    User,
    /// A node's own code: no owner check.
    Node,
}

/// The plain dial targets a code carries: what the link layer needs to dial.
/// The engine records these locally (unsigned, never served) and this is what
/// the decoded code holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialHints {
    /// The node the code commits to.
    pub node: PeerRef,
    /// The node's Reticulum transport identity: X25519 (32) then Ed25519 (32).
    pub transport_identity: Box<[u8; 64]>,
    /// The hints, most preferred first; possibly empty.
    pub hints: Vec<DialHint>,
    /// The identity the code named, if any.
    pub identity: Option<PeerRef>,
    /// What the code said the contact is, if it said.
    pub kind: Option<ContactKind>,
}

/// What the checked admission of a dialled node's pre-seal hello decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorOutcome {
    /// The hello matches the code: the link may be keyed to THIS peer.
    Anchored {
        /// The code's node.
        peer: PeerRef,
    },
    /// The hello does not match: the dial fails closed with this token, and
    /// nothing the hello carried may be used. Tokens the engine names:
    /// `code_node_key_mismatch`, `code_route_signer_mismatch`,
    /// `code_route_carries_no_transit_key` (and the doors' own refusals).
    Refused {
        /// The refusal's name, as the engine spells it.
        token: &'static str,
    },
    /// The store cannot decide yet. Never a refusal.
    Waiting(WaitKind),
}

/// The device list of this node's person ([`StorePort::own_device_list`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnDeviceList {
    /// The person this node belongs to, as an identity reference.
    pub person: PeerRef,
    /// Never stays the same when the list changes as it is owed to anybody: a
    /// row joins or leaves it, or a row of it gains a voice. It may change
    /// when nobody is owed anything new. Says nothing else.
    pub mark: [u8; 32],
}

/// The rows of one person's device list this store lacks
/// ([`StorePort::device_lists_missing`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceListMissing {
    /// The person, as an identity reference.
    pub person: PeerRef,
    /// The rows lacking, each once, in a fixed order. Never empty.
    pub rows: Vec<RowId>,
}

/// The rows that tie a node to its person ([`StorePort::own_owner_rows`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerRows {
    /// The person.
    pub owner: PeerRef,
    /// The person's self-signed key record.
    pub key_record: Arc<[u8]>,
    /// The owner binding of the node: every voice held (owner's, node's).
    pub binding: Vec<Arc<[u8]>>,
    /// The person's live device occurrence on the node (the one that carries
    /// `room_binding_xwing_pubkey`): every voice held of it. What a contact
    /// seals a request to. Empty when the store holds none.
    pub occurrences: Vec<Arc<[u8]>>,
}

/// What the post-seal owner check of a `user` code decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerOutcome {
    /// The owner rows were admitted; `resolved` says whether the node's one
    /// live owner is now the code's identity.
    Admitted {
        /// Whether the owner resolves to the code's identity yet.
        resolved: bool,
    },
    /// Refused, nothing of the owner rows stored: `code_owner_mismatch`,
    /// `code_owner_binding_not_for_node` (or a door's own refusal).
    Refused {
        /// The refusal's name, as the engine spells it.
        token: &'static str,
    },
    /// A voice waits on another. Never a refusal.
    Waiting(WaitKind),
}

// ---------------------------------------------------------------- person rows

/// One row of a person's page: its id, the family it is in (empty when the
/// store could not read it), the ids of its held statements (ascending) and
/// the serving class of its family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRowOut {
    /// The row.
    pub row: RowId,
    /// The row's family name, or empty.
    pub family: Arc<str>,
    /// Every held statement id of the row, ascending.
    pub statements: Vec<StatementId>,
    /// The serving class (0, 1 or 2).
    pub class: u8,
}

/// What a `person_rows` call cost the store: the same for an unknown identity
/// and a self-only one, for a stranger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PersonWork {
    /// Logical store reads.
    pub store_reads: u32,
    /// Candidate rows put to the audience read.
    pub candidates: u32,
}

/// One page of `StorePort::person_rows`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersonPage {
    /// The rows the peer may receive, ascending by row id.
    pub rows: Vec<PersonRowOut>,
    /// The last row of a full page (a further page may be empty), `None` when
    /// the rows are exhausted.
    pub next: Option<RowId>,
    /// What the call cost.
    pub work: PersonWork,
}

/// A failure of the port itself, not an answer about a row.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum PortError {
    /// The store cannot answer now (for example it is busy). Retryable.
    #[error("store unavailable: {0}")]
    Unavailable(String),
    /// The store's data is damaged.
    #[error("store corrupt: {0}")]
    Corrupt(String),
}

/// The narrow port to the storage engine. See the module docs for the five
/// rules every caller relies on.
#[async_trait]
pub trait StorePort: Send + Sync + 'static {
    /// Offer a statement this node authored or its host submitted. When
    /// `offered_row_id` is given the store checks it against its own.
    ///
    /// Waits on: persist `Engine::put_edition2_statement`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        let _ = (statement, offered_row_id);
        Err(PortError::Unavailable("put not provided".to_owned()))
    }

    /// Offer a statement received from a peer, with the row id the sender
    /// states. The store refuses a mismatch.
    ///
    /// Waits on: persist `Engine::apply_replicated_statement_from`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn apply(
        &self,
        from: &PeerRef,
        statement: Arc<[u8]>,
        offered_row_id: RowId,
    ) -> Result<PutOutcome, PortError> {
        let _ = (from, statement, offered_row_id);
        Err(PortError::Unavailable("apply not provided".to_owned()))
    }

    /// The statement held under this id, if any (held rows included).
    ///
    /// Waits on: persist `FederationDirectory::edition2_statement`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
        let _ = (id,);
        Err(PortError::Unavailable("get not provided".to_owned()))
    }

    /// The statement as `peer` may be sent it: with the row's disclosure set
    /// when the peer may read it and the set is small enough to ride along,
    /// bare otherwise. `None` is opaque: an unknown id, a peer outside the
    /// audience and a row still waiting all answer the same. Every Want is
    /// served through this, never through `get`.
    ///
    /// Waits on: persist `Engine::statement_for_peer_by_statement`. The
    /// default is `get`, for a store that has no disclosures.
    async fn get_for_peer(
        &self,
        peer: &PeerRef,
        id: &StatementId,
    ) -> Result<Option<Statement>, PortError> {
        let _ = peer;
        self.get(id).await
    }

    /// The disclosure set of row `row` as `peer` may read it: every
    /// disclosure's bytes, only where the Kernel places the row for the
    /// peer. `None` is one answer for a stranger, an unknown row, a row still
    /// waiting, a set that is empty or erased, and a set this store keeps
    /// sealed: the caller never learns which.
    ///
    /// Waits on: persist `Engine::fetch_disclosures`. The default answers
    /// `Unavailable` (a wait), never a default answer.
    async fn fetch_disclosures(
        &self,
        peer: &PeerRef,
        row: &RowId,
    ) -> Result<Option<Vec<Vec<u8>>>, PortError> {
        let _ = (peer, row);
        Err(PortError::Unavailable(
            "fetch_disclosures not provided".to_owned(),
        ))
    }

    /// Keep a disclosure set `presenter` handed this node for held row `row`.
    /// The store checks the presenter against the row's audience, the set
    /// against the row's commitment, and keeps nothing under a tombstone or a
    /// held withdrawal.
    ///
    /// Waits on: persist `Engine::put_disclosures`. The default answers
    /// `Unavailable`.
    async fn put_disclosures(
        &self,
        presenter: &PeerRef,
        row: &RowId,
        set: &[Vec<u8>],
    ) -> Result<SetKept, PortError> {
        let _ = (presenter, row, set);
        Err(PortError::Unavailable(
            "put_disclosures not provided".to_owned(),
        ))
    }

    /// Offer the store again the disclosure sets it could not judge the
    /// sender of when they came. How many it kept now that it had not.
    async fn settle_disclosures(&self) -> usize {
        0
    }

    /// The rows this node holds without a disclosure set it may now read,
    /// scanned after `cursor` (a statement id), at most `limit` statements
    /// scanned. The returned cursor is the last statement scanned (the given
    /// one when none was).
    ///
    /// Waits on: persist `Engine::disclosures_wanted_since`. The default
    /// answers `Unavailable`.
    async fn disclosures_wanted_since(
        &self,
        cursor: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<(Vec<RowId>, Option<[u8; 32]>), PortError> {
        let _ = (cursor, limit);
        Err(PortError::Unavailable(
            "disclosures_wanted_since not provided".to_owned(),
        ))
    }

    /// Whether the statement bytes carry a disclosure set (counted by the
    /// serve path as presented, else bare). A pure read of the bytes.
    fn presents_disclosures(&self, bytes: &[u8]) -> bool {
        let _ = bytes;
        false
    }

    /// What a statement's bytes say to the limit on strangers' rows
    /// ([`StrangerFacts`]). A pure read of the bytes; `None` for bytes that
    /// are not a row statement. The default says only where the row is placed.
    fn stranger_facts(&self, bytes: &[u8]) -> Option<StrangerFacts> {
        self.row_facts(bytes).map(|f| StrangerFacts {
            everyone: f.everyone,
            ..StrangerFacts::default()
        })
    }

    /// When this store first held the key record of `key` (POSIX ms), so that
    /// it checks that key's signatures at its door; `None` where it holds
    /// none. The default says none.
    async fn key_held_since(&self, key: &PeerRef) -> Result<Option<i64>, PortError> {
        let _ = key;
        Ok(None)
    }

    /// Whether the offered row `bytes`, of a kind that takes something out
    /// ([`StrangerFacts::cuts`]), would do so here (CC 2.7.3): what it takes
    /// out is held and in force, and its signer is one who can take it out.
    /// The signer's later rows of one kind about one thing say no. An error is
    /// "cannot say". The default says no.
    async fn takes_out(&self, bytes: &[u8], at_ms: i64) -> Result<bool, PortError> {
        let _ = (bytes, at_ms);
        Ok(false)
    }

    /// The keys that signed the held rows naming `row`, each once. The default
    /// says none.
    async fn signers_naming(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let _ = row;
        Ok(Vec::new())
    }

    /// The keys the held statements of `row` name as their signers, each once,
    /// proven or not. The default says none.
    async fn signers_of(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let _ = row;
        Ok(Vec::new())
    }

    /// The held rows with a statement that names `key` as its signer, proven
    /// or not. The default says none.
    async fn rows_signed_by(&self, key: &PeerRef) -> Result<Vec<RowId>, PortError> {
        let _ = key;
        Ok(Vec::new())
    }

    /// Check a hello set and store nothing: the node's own key record and its
    /// own route, both signed by that key, as the store's doors check them.
    /// `None` where they do not pass, where the key revoked itself, or where
    /// this store holds the route row (its own answer about it then counts).
    /// The default cannot check one.
    async fn check_hello(
        &self,
        statements: &[(RowId, Arc<[u8]>)],
        at_ms: i64,
    ) -> Result<Option<CheckedHello>, PortError> {
        let _ = (statements, at_ms);
        Ok(None)
    }

    /// The keys whose own rows are never counted as a stranger's, whoever
    /// carries them: the serve seats and this node's own identities, and what
    /// else the store trusts by itself (the accord holders).
    async fn trusted_signers(&self) -> Result<Vec<PeerRef>, PortError> {
        let mut out = self.serve_seats().await?;
        if let Ok(own) = self.node_identities(None).await {
            out.extend(own.names.iter().map(|n| PeerRef(Arc::clone(n))));
        }
        Ok(out)
    }

    /// What a statement's bytes say of who the row concerns and where it is
    /// placed ([`RowFacts`]). A pure read of the bytes; `None` for bytes that
    /// are not a row statement, and the default.
    fn row_facts(&self, bytes: &[u8]) -> Option<RowFacts> {
        let _ = bytes;
        None
    }

    /// **The serve seats of the bundle in force** (its `serve_nodes`). Seats
    /// run anti-entropy over the commons among themselves; a seat offers any
    /// other node only the rows it requires (CC 5.2). A store before genesis
    /// answers empty. The default answers `Unavailable`: replication then
    /// keeps the whole diff, as before this read existed.
    async fn serve_seats(&self) -> Result<Vec<PeerRef>, PortError> {
        Err(PortError::Unavailable(
            "serve_seats not provided".to_owned(),
        ))
    }

    /// **The identities `node`'s required set is read by** (CC 5.2): the node
    /// itself, its live owner, the person its key acts for and that person's
    /// live devices. `None` asks about this store's own node. A reading that
    /// waits on rows answers what it could read (the node at least). The
    /// default answers `Unavailable`.
    async fn node_identities(&self, node: Option<&PeerRef>) -> Result<NodeIdentities, PortError> {
        let _ = node;
        Err(PortError::Unavailable(
            "node_identities not provided".to_owned(),
        ))
    }

    /// Whether a statement with this id is held (held rows included).
    ///
    /// Waits on: persist `FederationDirectory::edition2_statement`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
        let _ = (id,);
        Err(PortError::Unavailable("has not provided".to_owned()))
    }

    /// The ids of the statements held for a row, in arrival order.
    ///
    /// Waits on: persist `FederationDirectory::edition2_voices`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError> {
        let _ = (row,);
        Err(PortError::Unavailable(
            "statements_of not provided".to_owned(),
        ))
    }

    /// Feed items after `cursor` (`None`: from the start), at most `limit`,
    /// held rows included.
    ///
    /// Waits on: persist `FederationDirectory::edition2_statements_since`, each item named and classed by `ask::reads::feed_item`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError> {
        let _ = (cursor, limit);
        Err(PortError::Unavailable("since not provided".to_owned()))
    }

    /// Like [`StorePort::since`], restricted to one serving class, in the
    /// store's order, with the caller keeping one cursor per class. The
    /// default answers `Unavailable`: a store with no per-class read. The
    /// caller then falls back to the single feed.
    ///
    /// Waits on: a per-class persist feed read (none named yet; persist still
    /// has the single feed at this pin).
    async fn since_class(
        &self,
        class: u8,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<Page, PortError> {
        let _ = (class, cursor, limit);
        Err(PortError::Unavailable(
            "no per-class feed on this store".into(),
        ))
    }

    /// What a held row waits for. `None` when the row is not held or not
    /// waiting.
    ///
    /// Waits on: persist `Engine::edition2_held_reason`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn held_reason(&self, row: &RowId) -> Result<Option<WaitKind>, PortError> {
        let _ = (row,);
        Err(PortError::Unavailable(
            "held_reason not provided".to_owned(),
        ))
    }

    /// **One page of the rows held about a person that `peer` may receive**
    /// (PERSON_ROWS, `mesh::person_rows`). `identity` is an identity
    /// reference, `limit` counts STATEMENT ids (a page is cut on a row
    /// boundary and a lone row over the limit comes back alone), `cursor` is
    /// the last row of the page before. Ascending by row id; a row's
    /// statements ascend. The store does the same work for an identity it has
    /// never seen as for one that holds only rows no stranger may receive.
    ///
    /// Waits on: persist `Engine::person_rows` (62.0.3). The default answers
    /// `Unavailable` (a wait), never an empty page.
    async fn person_rows(
        &self,
        identity: &str,
        peer: &PeerRef,
        limit: u32,
        cursor: Option<&RowId>,
    ) -> Result<PersonPage, PortError> {
        let _ = (identity, peer, limit, cursor);
        Err(PortError::Unavailable(
            "person_rows not provided".to_owned(),
        ))
    }

    /// May `peer` be sent each of these statements? One answer per id, in
    /// the same order, one store read for the page. Asked every time.
    async fn may_receive_many(
        &self,
        peer: &PeerRef,
        ids: &[StatementId],
    ) -> Result<Vec<MayReceive>, PortError> {
        // The default asks one at a time, in order, so a store with no batch
        // read behaves as it always did. A store that can answer a page in one
        // read overrides this. One answer per id, in the same order; a wait
        // stays a wait.
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.may_receive(peer, id).await?);
        }
        Ok(out)
    }

    /// [`may_receive_many`](Self::may_receive_many) for statements whose row
    /// id the caller already holds (a feed page gives it, and so does a
    /// re-ask of a row once refused): the store need not read each statement
    /// again to learn its row. One answer per item, in the same order. A row
    /// the store no longer holds is a wait.
    ///
    /// The default drops the row ids and asks by statement id.
    async fn may_receive_rows(
        &self,
        peer: &PeerRef,
        rows: &[(StatementId, RowId)],
    ) -> Result<Vec<MayReceive>, PortError> {
        let ids: Vec<StatementId> = rows.iter().map(|(id, _)| *id).collect();
        self.may_receive_many(peer, &ids).await
    }

    /// Whether `peer` may be sent the statement `id`. Asked every time.
    ///
    /// Waits on: persist `ask::audience::may_receive` (answers yes or a wait; no `No` at this pin). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn may_receive(&self, peer: &PeerRef, id: &StatementId) -> Result<MayReceive, PortError> {
        let _ = (peer, id);
        Err(PortError::Unavailable(
            "may_receive not provided".to_owned(),
        ))
    }

    /// **Is this key a member of this room?** `room` is the 32-byte group id
    /// (`group-...` decoded), `key` the 32-byte thumbprint of the member's
    /// identity key. Answers the store's own read over the room's wrap and seat
    /// set: `Member` (with what proves it), `NotMember`, or `Waiting` on rows
    /// it lacks. A wait is never "not a member".
    ///
    /// Waits on: nothing at the real adapter's pin (persist `ask::seats`); the
    /// default answers `Unavailable` (a wait).
    async fn room_member(&self, room: &[u8; 32], key: &[u8; 32]) -> Result<RoomMember, PortError> {
        let _ = (room, key);
        Err(PortError::Unavailable(
            "room_member not provided".to_owned(),
        ))
    }

    /// **Does this NODE stand in this room, and through which key?** Its own
    /// key is a member, or a concluded in-room owner binding of the node is
    /// authored by a member room key (a private room). `room` is the 32-byte
    /// group id, `node` the node key's thumbprint. A wait is never "not a
    /// member". The default answers `Unavailable` (a wait).
    async fn node_member(
        &self,
        room: &[u8; 32],
        node: &[u8; 32],
    ) -> Result<NodeStanding, PortError> {
        let _ = (room, node);
        Err(PortError::Unavailable(
            "node_member not provided".to_owned(),
        ))
    }

    /// **Does this node answer for this identity key?** `node` and `key` are
    /// 32-byte key thumbprints. Yes when they are the same key, or when a live
    /// owner binding of the node is by the person the key belongs to (the key
    /// is that person's identity or one of its live keys). The mailbox asks
    /// it before it honours a link's claim to a recipient id. The default
    /// answers `Unavailable` (a wait).
    async fn node_answers_for(
        &self,
        node: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<AnswersFor, PortError> {
        let _ = (node, key);
        Err(PortError::Unavailable(
            "node_answers_for not provided".to_owned(),
        ))
    }

    /// **The room a room key is in**: the room its held key record names, or
    /// `None` when none does. The default answers `Unavailable` (a wait).
    async fn room_of_key(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, PortError> {
        let _ = key;
        Err(PortError::Unavailable(
            "room_of_key not provided".to_owned(),
        ))
    }

    /// Whether `node` is a transit identity whose route is `route` (the row
    /// a [`RouteAnswer::Usable`] for `node` came from): `node`'s own key
    /// record states the `node` identity type, and `route` is a route of
    /// `node` ([`TransitKey`]). A key the store holds no record of, or whose
    /// records disagree, is [`TransitKey::Waiting`], never `NotANode`.
    ///
    /// Waits on: persist `ask::admit::identity_types_of` and the route row's
    /// own read (`ask::rows::load_row`, `ask::route::route_of`). The default
    /// answers `Unavailable` (a wait), never a default answer.
    async fn transit_key(&self, node: &PeerRef, route: &RowId) -> Result<TransitKey, PortError> {
        let _ = (node, route);
        Err(PortError::Unavailable(
            "transit_key not provided".to_owned(),
        ))
    }

    /// **The seated voices of a room and the live keys of each** (CC
    /// 3.1.3.2, 3.3.6.4). `room` is the 32-byte group id. A key appears once
    /// the add that seats it concluded; the X-Wing key of each comes from the
    /// key's own concluded room record. A wait is never "no voices".
    ///
    /// Waits on: nothing at the real adapter's pin (persist
    /// `ask::seats::concluded_room`, its `keys_of`); the default answers
    /// `Unavailable` (a wait).
    async fn room_voices(&self, room: &[u8; 32]) -> Result<RoomVoices, PortError> {
        let _ = room;
        Err(PortError::Unavailable(
            "room_voices not provided".to_owned(),
        ))
    }

    /// **The held earlier-shape epoch grants about `sub` in `room`**
    /// (`key_grant:epoch:v1` rows with no `recipient_key`, whose `sub` is
    /// `sub`): what a key was wrapped before CC rc23, read as entitlement
    /// only, never as a reach.
    ///
    /// Waits on: persist `edition2_statements_about` at the pin. The default
    /// answers `Unavailable` (a wait).
    async fn earlier_grants_about(
        &self,
        sub: &str,
        room: &str,
    ) -> Result<Vec<EarlierGrant>, PortError> {
        let _ = (sub, room);
        Err(PortError::Unavailable(
            "earlier_grants_about not provided".to_owned(),
        ))
    }

    /// **The keys the mint `(room, minter, epoch)` has not reached** (CC
    /// 4.4.3.22): the room's wrap set less every key a concluding grant of
    /// the mint names in `recipient_key`. `room` is the room's text.
    ///
    /// Waits on: persist `ask::key_grants::unreached` at the pin. The default
    /// answers `Unavailable` (a wait).
    async fn unreached(
        &self,
        room: &str,
        minter: &str,
        epoch: u64,
    ) -> Result<Unreached, PortError> {
        let _ = (room, minter, epoch);
        Err(PortError::Unavailable("unreached not provided".to_owned()))
    }

    /// **The grants to `voice` that conclude**, each with the key it is
    /// wrapped to and its wrap: an installer keeps those whose key is its own.
    ///
    /// Waits on: persist `ask::key_grants::concluded_grants_to` at the pin.
    /// The default answers `Unavailable` (a wait).
    async fn concluded_grants_to(&self, voice: &str) -> Result<Vec<ConcludedGrant>, PortError> {
        let _ = voice;
        Err(PortError::Unavailable(
            "concluded_grants_to not provided".to_owned(),
        ))
    }

    /// Whether a link between node `me` and `peer` may go direct, which shows
    /// `peer` the network address `me` is reached at (CC 5.4.6). Yes for a
    /// node of `me`'s own person and for a peer `me`'s person added or accepted
    /// as a contact. A room both are in is no reason, and a peer `me` refuses
    /// (CC 3.4) gets a No whatever was addressed to it before. One-sided: `me`
    /// answers for whom `me`'s person addressed, whatever the other side did; a
    /// punch needs both ends, so nothing opens until the responder's person has
    /// accepted. The direct-link core's one predicate (`mesh::direct`, rule
    /// D1).
    ///
    /// This is NOT the audience of `me`'s route rows. An announced node's
    /// route row is anyone's, but the address a punch shows (the public
    /// address of a node behind NAT) is on no row: asking the route rows
    /// showed it to anyone who held the node's code, before its person said
    /// yes.
    ///
    /// `Waiting` names a row the store lacks. A store that cannot answer
    /// returns [`PortError::Unavailable`], which a caller reads as `Waiting`,
    /// never as `No` and never as `Yes`.
    ///
    /// The default asks [`may_show_address`](Self::may_show_address): an
    /// in-memory store answers both from one table. The persist adapter
    /// answers from `ask::reads::may_show_address` (persist v62.5.2).
    async fn may_go_direct(&self, me: &PeerRef, peer: &PeerRef) -> Result<MayShow, PortError> {
        let _ = me;
        self.may_show_address(peer).await
    }

    /// Whether node `me` refuses `peer`: a key of a peer its person blocked, a
    /// device of theirs or a node they own (CC 3.4). The store applies the
    /// refusal to rows by itself, with the exceptions it has for a room both
    /// are in. Edge asks for what is answered or taken without a row: a
    /// request, and sealed mail outside such a room.
    ///
    /// A store that cannot answer returns [`PortError::Unavailable`], which a
    /// caller reads as `Waiting`. The default answers `Unavailable`.
    async fn refuses(&self, me: &PeerRef, peer: &PeerRef) -> Result<Refuses, PortError> {
        let _ = (me, peer);
        Err(PortError::Unavailable("refuses not provided".to_owned()))
    }

    /// Whether `peer` shares a room with this node or is a consented contact:
    /// the call plane's question of a media link's peer. `Waiting` when the
    /// store cannot say yet. Asked every time; a store that cannot answer
    /// returns [`PortError::Unavailable`], which a caller reads as `Waiting`,
    /// never as `No` and never as `Yes`.
    ///
    /// Persist names no read for this one; the persist adapter answers
    /// `Unavailable` and the running call's roster decides
    /// (`media_caller_standing`, `media_open_refusal`). The default answers
    /// `Unavailable` (a wait), never a default answer.
    async fn may_show_address(&self, peer: &PeerRef) -> Result<MayShow, PortError> {
        let _ = (peer,);
        Err(PortError::Unavailable(
            "may_show_address not provided".to_owned(),
        ))
    }

    /// Whether this node should fetch `row`'s bytes, and what they are.
    /// `Waiting` and `Defer` are waits, never refusals; `No` is the only
    /// final answer.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        let _ = (row,);
        Err(PortError::Unavailable("blob_plan not provided".to_owned()))
    }

    /// The whole size the file row `row` declares (its `size`), told without
    /// its plan. A chunked file whose manifest is not held has no plan, and
    /// the Kernel's gate is still asked about a chunk of it, with this size.
    /// `None` where `row` is not a held file row.
    ///
    /// Waits on: persist `ask::blobs::file_row_of`. The default answers
    /// `None`: the gate is then not asked, and no byte moves.
    async fn declared_size(&self, row: &RowId) -> Result<Option<u64>, PortError> {
        let _ = (row,);
        Ok(None)
    }

    /// The chunk list of `row`'s plan from `from_seq`, at most `limit`
    /// entries, in seq order.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        let _ = (row, from_seq, limit);
        Err(PortError::Unavailable(
            "plan_chunks not provided".to_owned(),
        ))
    }

    /// Who holds `row`'s bytes.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError> {
        let _ = (row,);
        Err(PortError::Unavailable("holders_of not provided".to_owned()))
    }

    /// Which of these blobs of `row` are held for it, in order. At most
    /// [`MAX_HAS_BLOBS`]. The row is part of the question: the same bytes can
    /// belong to files of two rows, and be held for one of them alone.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        let _ = (row, ids);
        Err(PortError::Unavailable("has_blobs not provided".to_owned()))
    }

    /// Whether `peer` may have blob `id` in the context of `row`. Asked on
    /// EVERY request, and never cached by the caller. The answer is `Yes`
    /// only if `row` cites `id` and `peer` may receive `row`: a row about
    /// other content cannot lend these bytes. Storage pressure is `Defer`.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        let _ = (peer, row, id);
        Err(PortError::Unavailable(
            "may_serve_blob not provided".to_owned(),
        ))
    }

    /// The bytes of blob `id` as stored, byte for byte. No authority is
    /// checked here: the caller asked [`StorePort::may_serve_blob`] first.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        let _ = (id,);
        Err(PortError::Unavailable("get_blob not provided".to_owned()))
    }

    /// At most `len` bytes of blob `id` as stored, from byte `from` on, with
    /// the stored length of the whole blob: what a serve reads, one part at a
    /// time, so that it never holds a whole blob. A part that runs over the
    /// end stops at the end, and one that begins at the end or beyond is no
    /// bytes. `None`: not held (in the middle of a blob: cut since the read
    /// before). No authority is checked here: the caller asked
    /// [`StorePort::may_serve_blob`] first.
    ///
    /// The default reads the whole blob ([`StorePort::get_blob`]) and gives
    /// the part of it.
    async fn blob_part(
        &self,
        id: &BlobId,
        from: u64,
        len: u32,
    ) -> Result<Option<BlobPart>, PortError> {
        Ok(self
            .get_blob(id)
            .await?
            .map(|whole| part_of(&whole, from, len)))
    }

    /// Keep blobs received for `row`, answers in order. At most
    /// [`MAX_ADOPT_ITEMS`]. The store checks each hash itself.
    ///
    /// Waits on: persist's blob adopt door (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn adopt_blobs(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        let _ = (row, items);
        Err(PortError::Unavailable(
            "adopt_blobs not provided".to_owned(),
        ))
    }

    /// Begin to receive blob `id` of `row` from `from`, `declared` bytes
    /// long: the bytes follow in order through [`StorePort::receive_write`]
    /// and [`StorePort::receive_finish`] keeps them, so a blob is not held
    /// whole by the caller while it arrives. The store checks the hash
    /// itself, and what it cannot keep it says here, before a byte, where it
    /// can. The caller asked [`StorePort::may_receive_blob`] first. Two
    /// receivers for one blob are allowed (two senders): each is checked by
    /// itself, and the caller bounds how many it opens and for how long.
    ///
    /// The default gathers the bytes and hands them whole to
    /// [`StorePort::adopt_blobs`].
    async fn receive_begin(
        &self,
        row: &RowId,
        id: &BlobId,
        declared: u32,
        from: &PeerRef,
    ) -> Result<ReceiveBegun, PortError> {
        Ok(ReceiveBegun::Open(BlobReceiving(Box::new(Gathering {
            row: *row,
            id: *id,
            from: from.clone(),
            declared,
            bytes: Vec::new(),
        }))))
    }

    /// The next bytes of a blob being received, in order. `false`: more than
    /// was declared, and nothing more is taken (drop the receiver: these are
    /// not the blob's bytes).
    async fn receive_write(
        &self,
        receiving: &mut BlobReceiving,
        bytes: &[u8],
    ) -> Result<bool, PortError> {
        let g = receiving
            .0
            .downcast_mut::<Gathering>()
            .ok_or_else(not_this_stores)?;
        if g.bytes.len() + bytes.len() > g.declared as usize {
            return Ok(false);
        }
        g.bytes.extend_from_slice(bytes);
        Ok(true)
    }

    /// Every byte is written: check and keep, with the answer
    /// [`StorePort::adopt_blobs`] gives for one blob. Fewer bytes than
    /// declared are not the blob.
    async fn receive_finish(&self, receiving: BlobReceiving) -> Result<AdoptOutcome, PortError> {
        let g = receiving
            .0
            .downcast::<Gathering>()
            .map_err(|_| not_this_stores())?;
        if g.bytes.len() != g.declared as usize {
            return Ok(AdoptOutcome::Mismatch);
        }
        let item = AdoptItem {
            id: g.id,
            bytes: Arc::from(g.bytes),
            from: g.from,
        };
        let mut answers = self.adopt_blobs(&g.row, &[item]).await?;
        answers
            .pop()
            .ok_or_else(|| PortError::Unavailable("adopt_blobs gave no answer".to_owned()))
    }

    /// Give a blob being received up. Nothing of it is kept.
    async fn receive_abort(&self, receiving: BlobReceiving) {
        drop(receiving);
    }

    /// Rows whose bytes this node should hold and does not, after `after` in
    /// row-id order, at most `limit`, none whose file is larger than
    /// `max_size` (`None`: no bound). A work list, never a permission: each
    /// pull is still gated.
    ///
    /// Waits on: nothing at the real adapter's pin (persist
    /// `Engine::owed_files`). The default answers `Unavailable` (a wait), never
    /// a default answer.
    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        let _ = (after, limit, max_size);
        Err(PortError::Unavailable("owed_blobs not provided".to_owned()))
    }

    /// Read `len` plaintext bytes of `row` from `offset`, for `viewer`.
    ///
    /// Waits on: persist's blob read set (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn read_plain(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        let _ = (row, viewer, offset, len);
        Err(PortError::Unavailable("read_plain not provided".to_owned()))
    }

    /// Begin writing a blob of `declared_len` plaintext bytes. `ctx` is the
    /// host's bytes for the store, never read by the library.
    ///
    /// Waits on: persist's blob write door (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn begin_blob(
        &self,
        ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        let _ = (ctx, declared_len);
        Err(PortError::Unavailable("begin_blob not provided".to_owned()))
    }

    /// Write the next part (one chunk) of a blob.
    ///
    /// Waits on: persist's blob write door (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn write_part(
        &self,
        w: BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        let _ = (w, seq, plaintext);
        Err(PortError::Unavailable("write_part not provided".to_owned()))
    }

    /// Finish a blob. A byte count other than the declared one is refused.
    ///
    /// Waits on: persist's blob write door (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn finish_blob(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        let _ = (w,);
        Err(PortError::Unavailable(
            "finish_blob not provided".to_owned(),
        ))
    }

    /// Drop a blob being written and evict what was written.
    ///
    /// Waits on: persist's blob write door (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn abort_blob(&self, w: BlobWriter) -> Result<(), PortError> {
        let _ = (w,);
        Err(PortError::Unavailable("abort_blob not provided".to_owned()))
    }

    /// The nodes whose receipts of `row` the store holds.
    ///
    /// Waits on: a persist read of delivery receipts (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let _ = (row,);
        Err(PortError::Unavailable(
            "received_by not provided".to_owned(),
        ))
    }

    /// The statement's audience. `None`: the id is not held.
    ///
    /// Waits on: a persist read of a statement's audience (none named yet). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError> {
        let _ = (id,);
        Err(PortError::Unavailable("audience not provided".to_owned()))
    }

    /// The ids the store computes for these bytes without admitting them.
    /// `None`: not a well-formed statement.
    ///
    /// Waits on: persist `receipts::statement_id_of` and `RowId::of_statement` (pure). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
        let _ = (bytes,);
        Err(PortError::Unavailable("id_of not provided".to_owned()))
    }

    /// The statement id the store computes for these bytes, and nothing
    /// else. `None`: not a signed statement. Unlike [`StorePort::id_of`] it
    /// does not ask for a row: a genesis bundle voice is a statement that
    /// belongs to no row, and it has this id all the same. The id covers
    /// what was signed, so the same statement with more receipts or with
    /// its private words beside it has the same one.
    ///
    /// Waits on: persist `receipts::statement_id_of` (pure). The default goes
    /// by `id_of`.
    async fn statement_id_of(&self, bytes: &[u8]) -> Result<Option<StatementId>, PortError> {
        Ok(self.id_of(bytes).await?.map(|(id, _)| id))
    }

    /// The route in force for a node at the caller's instant `at_ms` (POSIX
    /// milliseconds, stated by the caller; the store never reads a clock).
    /// A wait is [`RouteAnswer::Waiting`], never `NoRoute`.
    ///
    /// Waits on: persist `ask::route_read::route_of_node`, and for this node's own route `ask::hello::route_admission_set`. The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn node_route(&self, node: &PeerRef, at_ms: i64) -> Result<RouteAnswer, PortError> {
        let _ = (node, at_ms);
        Err(PortError::Unavailable("node_route not provided".to_owned()))
    }

    /// Admit an object whole: all its statements in one list (any order),
    /// all or nothing. The store never splits it and edge never inspects the
    /// statements. A retryable wait (a cited row neither in the list nor held)
    /// is `PutOutcome::Waiting`; a terminal no is `Refused`. The default
    /// answers `Unavailable`: a store with no such door.
    async fn apply_object(
        &self,
        from: &PeerRef,
        statements: &[Arc<[u8]>],
    ) -> Result<PutOutcome, PortError> {
        let _ = (from, statements);
        Err(PortError::Unavailable(
            "apply_object not provided".to_owned(),
        ))
    }

    /// The accord set a node hands the other end first on a new link: the
    /// bundle and holder records the receiver needs to verify, then the accord
    /// rows in force. The STORE orders it (rank 0 first), keeps a
    /// multi-statement row whole or leaves it out, and truncates to
    /// `max_statements` and `max_bytes` without ever dropping a rank 0 item for
    /// a rank 1 item. Edge sends the items as given and derives nothing. A
    /// store that cannot say answers [`PortError::Unavailable`].
    async fn accord_set(
        &self,
        max_statements: usize,
        max_bytes: usize,
    ) -> Result<AccordSet, PortError> {
        let _ = (max_statements, max_bytes);
        Err(PortError::Unavailable("accord_set not provided".to_owned()))
    }

    /// The node(s) in force at this destination hash at the caller's instant
    /// `at_ms` (POSIX milliseconds). More than one is
    /// [`NodeAtAnswer::Ambiguous`] and none is picked; a wait is
    /// [`NodeAtAnswer::Waiting`], never `None`.
    ///
    /// Waits on: persist `ask::route_read::nodes_at` (the adapter answers it).
    /// The default answers `Unavailable` (a wait), never a default answer.
    async fn node_at(&self, destination: &[u8; 16], at_ms: i64) -> Result<NodeAtAnswer, PortError> {
        let _ = (destination, at_ms);
        Err(PortError::Unavailable("node_at not provided".to_owned()))
    }

    /// Nodes whose route changed after `cursor` (`None`: from the start), at
    /// most `limit` changes, and the cursor to pass next (the input cursor
    /// when nothing changed).
    ///
    /// Waits on: persist `ask::reads::node_routes_changed_since` (the adapter answers it). The default answers `Unavailable` (a wait), never a
    /// default answer.
    async fn routes_changed_since(
        &self,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError> {
        let _ = (cursor, limit);
        Err(PortError::Unavailable(
            "routes_changed_since not provided".to_owned(),
        ))
    }
    /// **The checked admission of a dialled node's pre-seal hello** against the
    /// contact `code` the dial started from (CC 5.3.3.10 E1 steps 5 to 9).
    /// `statements` is the hello's set. The adapter decodes the code, picks the
    /// node's own key record and its own `identity:occurrence` bind out of the
    /// set, and asks the engine. Nothing is stored on a refusal.
    ///
    /// Waits on: a persist read that checks a dialled node's hello against a
    /// contact code (none named yet).
    async fn admit_dialled_hello(
        &self,
        code: &ContactCode,
        statements: &[(RowId, Arc<[u8]>)],
    ) -> Result<AnchorOutcome, PortError> {
        let _ = (code, statements);
        Err(PortError::Unavailable("admit_dialled_hello".into()))
    }

    /// The genesis seats' dial hints (TCP and UDP; the other kinds only
    /// counted by name). A store before genesis answers empty. The default
    /// answers `Unavailable` (a wait), never an invented seat.
    async fn bootstrap_hints(&self) -> Result<BootstrapHints, PortError> {
        Err(PortError::Unavailable(
            "bootstrap_hints not provided".to_owned(),
        ))
    }

    /// The plain dial targets the code carries, recorded locally by the store.
    ///
    /// Waits on: a persist local store of dial hints (none named yet).
    async fn record_dial_hints(&self, code: &ContactCode) -> Result<DialHints, PortError> {
        let _ = code;
        Err(PortError::Unavailable("record_dial_hints".into()))
    }

    /// **The post-seal owner check** of a `user` code: the owner's key record
    /// and the owner binding's voices, as the keyed link delivered them.
    ///
    /// Waits on: persist's owner-binding door (owner bindings do not complete
    /// through the old door at this pin).
    /// The rows that tie THIS node to its person: the person's key record and
    /// the owner binding of this node with every voice held of it. `None`
    /// when the node has no counted owner or the owner's key record is not
    /// held. Served to a node that dialled this one by a contact code
    /// (`mesh::owner_rows`). The default answers `Unavailable`.
    async fn own_owner_rows(&self) -> Result<Option<OwnerRows>, PortError> {
        Err(PortError::Unavailable("own_owner_rows".into()))
    }

    /// **This node's person and the mark of that person's device list.**
    /// `None` when the node belongs to no person. A node that was removed from
    /// its person belongs to none. Read after a store change, never on a beat
    /// (`mesh::device_list`). The default answers `Unavailable`.
    async fn own_device_list(&self) -> Result<Option<OwnDeviceList>, PortError> {
        Err(PortError::Unavailable("own_device_list".into()))
    }

    /// **The rows of `person`'s device list that `peer` is owed**, in a fixed
    /// order. A peer that holds a row a device signed as `person` is owed the
    /// whole list, and the answer is the whole list whatever the peer already
    /// holds. Empty when nothing is owed or the person is not known: the two
    /// are not told apart. Never a wait. `may_receive` stays No for these
    /// rows; this read is the only leave to send them
    /// (`mesh::device_list`). The default answers `Unavailable`.
    async fn device_list_owed(
        &self,
        person: &PeerRef,
        peer: &PeerRef,
    ) -> Result<Vec<RowId>, PortError> {
        let _ = (person, peer);
        Err(PortError::Unavailable("device_list_owed".into()))
    }

    /// **The device list rows this store lacks, by person**: persons whose
    /// devices signed rows held here, and whose list is known to be
    /// incomplete. Empty when none is. A person's list can be out of date
    /// without being named here (a removal nothing held here refers to). The
    /// default answers `Unavailable`.
    async fn device_lists_missing(&self) -> Result<Vec<DeviceListMissing>, PortError> {
        Err(PortError::Unavailable("device_lists_missing".into()))
    }

    /// The owner rows a node that DIALLED this one sent of itself
    /// (`mesh::owner_rows`): the binding must be of `peer`'s node key and by
    /// the person whose key record comes with it. Nothing is stored on a
    /// refusal. The default answers `Unavailable`.
    async fn admit_peer_owner(
        &self,
        peer: &PeerRef,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        let _ = (peer, owner_key_record, binding);
        Err(PortError::Unavailable("admit_peer_owner".into()))
    }

    async fn admit_contact_owner(
        &self,
        code: &ContactCode,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        let _ = (code, owner_key_record, binding);
        Err(PortError::Unavailable("admit_contact_owner".into()))
    }

    /// **The onion relay set**: every node the fold names at the caller's
    /// instant `at_ms` (POSIX milliseconds) with the facts the layer deal
    /// reads and the keys its route row carries (CC 5.4.6 item 4). Edge deals
    /// the layers from this answer and never reads a row.
    ///
    /// The answer names at most one relay per owner and says of each whether
    /// its owner is old enough ([`OnionRelayFacts`]).
    ///
    /// Waits on: a persist read of route rows with their `onion_hop_xwing_pubkey`,
    /// the opt-out marker, the owner and its age, and the membership facts
    /// (none named yet). The
    /// default answers `Unavailable` (a wait): the tier then counts
    /// `onion_relay_set_waiting` and sends nothing.
    async fn onion_relays(&self, at_ms: i64) -> Result<Vec<OnionRelayFacts>, PortError> {
        let _ = at_ms;
        Err(PortError::Unavailable("onion_relays not provided".into()))
    }

    /// **The tier's exit**: a publication that reached its final hop (CC
    /// 5.4.6 item 2), the payload bytes exactly as the body carried them.
    ///
    /// Waits on: a persist door for a publication that arrived through the
    /// tier (none named yet). The default answers `Unavailable` (a wait): the
    /// tier counts `onion_exit_pending_persist` and keeps nothing.
    async fn onion_exit(&self, payload: &[u8]) -> Result<PutOutcome, PortError> {
        let _ = payload;
        Err(PortError::Unavailable("onion_exit not provided".into()))
    }

    // ---- the blob receipt gates (J5) ---------------------------------------

    /// **May this node offer or serve blob `id` of file row `row` to
    /// `peer`?** The Kernel's `blob::may_offer`, answered unchanged: a file of
    /// at most 16 KiB is `bytes_in_row`, no file row `no_file_row`, bytes not
    /// held `bytes_not_held`, and a node whose own `here` is not signed yet
    /// waits (`own_receipt_pending`). Asked before every offer and serve,
    /// every time.
    ///
    /// `row` is the row the asker named. A chunk that two files name is
    /// judged for the file of that row, never for the other: the two can be
    /// in different rooms, received under different receipts, and one of them
    /// taken down.
    ///
    /// Waits on: persist `ask::blobs::may_offer_blob`. The default answers `Unavailable` (a wait).
    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        let _ = (peer, row, id, link, bytes_held);
        Err(PortError::Unavailable(
            "may_offer_blob not provided".to_owned(),
        ))
    }

    /// **May this node take blob `id` of file row `row` offered by `from`?**
    /// The Kernel's `blob::may_receive`: asked before the pull and again when
    /// the bytes arrive. `unsolicited_blob`, `sender_no_receipt` and
    /// `bytes_in_row` are refusals; a row not held yet is a wait. `row` is
    /// the row the pull is for, as in [`StorePort::may_offer_blob`].
    ///
    /// Waits on: persist `ask::blobs::may_receive_blob`. The default answers `Unavailable` (a wait).
    async fn may_receive_blob(
        &self,
        from: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
    ) -> Result<BlobVerdict, PortError> {
        let _ = (from, row, id, link);
        Err(PortError::Unavailable(
            "may_receive_blob not provided".to_owned(),
        ))
    }

    /// **This node's own receipt for file row `row`**: `Here` once the bytes
    /// verify against the digest, `None` when it holds no copy. A clear scope
    /// answers a draft for the node key; a private room answers
    /// [`OwnReceipt::ToHost`].
    ///
    /// Waits on: persist `ask::blobs::own_receipt`. The default answers `Unavailable` (a wait).
    async fn own_blob_receipt(
        &self,
        row: &RowId,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        let _ = (row, id, state);
        Err(PortError::Unavailable(
            "own_blob_receipt not provided".to_owned(),
        ))
    }

    /// Sign a receipt draft with the node key (`Engine::sign_draft`); the
    /// statement is then offered through [`StorePort::put`].
    ///
    /// Waits on: persist `Engine::sign_draft`. The default answers `Unavailable` (a wait).
    async fn sign_blob_receipt(&self, draft: &ReceiptDraft) -> Result<Arc<[u8]>, PortError> {
        let _ = draft;
        Err(PortError::Unavailable(
            "sign_blob_receipt not provided".to_owned(),
        ))
    }

    /// Cut the bytes of file row `row` when a held withdrawal retracts it
    /// (`ask::blobs::cut_if_withdrawn`). `true` when something was cut now.
    ///
    /// Waits on: persist `ask::blobs::cut_if_withdrawn`. The default answers `Unavailable` (a wait).
    async fn cut_blob_if_withdrawn(&self, row: &RowId) -> Result<bool, PortError> {
        let _ = row;
        Err(PortError::Unavailable(
            "cut_blob_if_withdrawn not provided".to_owned(),
        ))
    }

    // ---- MLS rows (J10) -------------------------------------------------

    /// The thumbprint of the node's own signing key. A draft signed by it is
    /// refused (`mls_signer_is_node_key`): a node-signed Commit is admitted but
    /// never stands.
    ///
    /// Waits on: persist `Engine::composite_signer` and `signer_identity`. The default answers `Unavailable` (a wait).
    async fn mls_node_kid(&self) -> Result<[u8; 32], PortError> {
        Err(PortError::Unavailable(
            "mls_node_kid not provided".to_owned(),
        ))
    }

    /// The identity the key `device` signs its next row as, and the newest
    /// head of its person's key roster that seats it (CC 2.6.1.7, CC 5.1).
    ///
    /// Waits on: persist `ask::seats::person_of_key` and
    /// `Engine::mls_signer_voice`. The default answers `Unavailable`.
    async fn mls_signer_seat(&self, device: &str) -> Result<mls::MlsSignerSeat, PortError> {
        let _ = device;
        Err(PortError::Unavailable(
            "mls_signer_seat not provided".to_owned(),
        ))
    }

    /// Who the signer of the held `mls:*` row `row` speaks for at that row
    /// (CC 5.1 P5:93): `Some(party)`, or `None` where it speaks for no party,
    /// and then the row is refused. Read in the row's own causal past, never
    /// at a later head. A row of that past not held is
    /// [`mls::MlsRead::Waits`].
    ///
    /// Waits on: persist `Engine::mls_row_voice` (63.2). The default answers
    /// `Unavailable`.
    async fn mls_row_voice(&self, row: &RowId) -> Result<mls::MlsRead<Option<String>>, PortError> {
        let _ = row;
        Err(PortError::Unavailable(
            "mls_row_voice not provided".to_owned(),
        ))
    }

    /// Draft a KeyPackage row for the member `pen` to sign.
    ///
    /// Waits on: persist `ask::produce::mls::key_package`. The default answers `Unavailable` (a wait).
    async fn mls_draft_key_package(
        &self,
        pen: &mls::MlsPen,
        req: &mls::KeyPackageDraft,
    ) -> Result<mls::MlsDraft, PortError> {
        let _ = (pen, req);
        Err(PortError::Unavailable(
            "mls_draft_key_package not provided".to_owned(),
        ))
    }

    /// Draft a Commit row for the member `pen` to sign.
    ///
    /// Waits on: persist `ask::produce::mls::commit`. The default answers `Unavailable` (a wait).
    async fn mls_draft_commit(
        &self,
        pen: &mls::MlsPen,
        req: &mls::CommitDraft,
    ) -> Result<mls::MlsDraft, PortError> {
        let _ = (pen, req);
        Err(PortError::Unavailable(
            "mls_draft_commit not provided".to_owned(),
        ))
    }

    /// Draft a Welcome row for the member `pen` to sign.
    ///
    /// Waits on: persist `ask::produce::mls::welcome`. The default answers `Unavailable` (a wait).
    async fn mls_draft_welcome(
        &self,
        pen: &mls::MlsPen,
        req: &mls::WelcomeDraft,
    ) -> Result<mls::MlsDraft, PortError> {
        let _ = (pen, req);
        Err(PortError::Unavailable(
            "mls_draft_welcome not provided".to_owned(),
        ))
    }

    /// Draft a leaf vouch (blind) for the member `pen` to sign.
    ///
    /// Waits on: persist `ask::produce::mls::leaf_vouch`. The default answers `Unavailable` (a wait).
    async fn mls_draft_leaf_vouch(
        &self,
        pen: &mls::MlsPen,
        req: &mls::LeafVouchDraft,
    ) -> Result<mls::MlsBlindDraft, PortError> {
        let _ = (pen, req);
        Err(PortError::Unavailable(
            "mls_draft_leaf_vouch not provided".to_owned(),
        ))
    }

    /// The `message` of the KeyPackage row `row`: [`mls::MlsRead::Waits`]
    /// where the row is not held, `None` where it is held and is no
    /// KeyPackage row. A Commit's Adds are compared with these (CC 5.1 P5:97).
    ///
    /// Waits on: persist `ask::rows::load_row`. The default answers
    /// `Unavailable`.
    async fn mls_key_package_message(
        &self,
        row: &RowId,
    ) -> Result<mls::MlsRead<Option<Vec<u8>>>, PortError> {
        let _ = row;
        Err(PortError::Unavailable(
            "mls_key_package_message not provided".to_owned(),
        ))
    }

    /// **The leaf door's read of a presented vouch** (CC 5.1): the vouching
    /// row verified under the store's held key records, the key it verified
    /// under, whether that key is a room key, and its end read at `at` (a
    /// withdrawal in a Commit's causal past or held now; the term's instant).
    /// A row or key not held is [`mls::MlsDoorRead::Waits`], never "no end".
    ///
    /// Waits on: persist `ask::admit::key_directory_over`,
    /// `Engine::mls_vouch_ends(_draft)`. The default answers `Unavailable`.
    async fn mls_door_read(
        &self,
        presentation: &[u8],
        at: mls::MlsDoorAt,
    ) -> Result<mls::MlsDoorRead, PortError> {
        let _ = (presentation, at);
        Err(PortError::Unavailable(
            "mls_door_read not provided".to_owned(),
        ))
    }

    /// **The ends a Commit not yet placed would stand over** (CC 5.1, "What a
    /// committer removes"): which of the vouches its tree presents are at
    /// their end for it, however they ended, sorted by vouch row. A row its
    /// past names that is not held is [`mls::MlsRead::Waits`], never "no end".
    ///
    /// Waits on: persist `Engine::mls_vouch_ends_draft`. The default answers
    /// `Unavailable`.
    async fn mls_draft_ends(
        &self,
        room: &str,
        commit: mls::MlsEndsDraft<'_>,
    ) -> Result<mls::MlsRead<Vec<mls::MlsVouchEnd>>, PortError> {
        let _ = (room, commit);
        Err(PortError::Unavailable(
            "mls_draft_ends not provided".to_owned(),
        ))
    }

    /// **The withdrawals a committer owes an answer** (CC 5.1): the held
    /// withdrawals of leaf vouches of the devices in the group's tree, and of
    /// `adds`, each signed by the key that signed the vouch (no other key
    /// withdraws one, another device of the same member included). Oldest
    /// first.
    ///
    /// `on` is the Commit the new one extends (its `prev`). A withdrawal is
    /// answered where `on` stands and has it in its causal past, named by it
    /// or not; one that only a Commit of another branch has is still owed.
    ///
    /// Waits on: persist `Engine::mls_uncited_withdrawals`. The default
    /// answers `Unavailable`.
    async fn mls_uncited_withdrawals(
        &self,
        room: &str,
        group: mls::MlsGroupSel,
        on: Option<RowId>,
        adds: &[String],
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<Vec<mls::MlsWithdrawal>>, PortError> {
        let _ = (room, group, on, adds, trees);
        Err(PortError::Unavailable(
            "mls_uncited_withdrawals not provided".to_owned(),
        ))
    }

    /// The heads of `room`'s roster as a Commit that names them all reads them: whom
    /// they seat and which MLS group they state (CC 5.1). `Waits` where a head is not
    /// held, or has not concluded.
    ///
    /// Waits on: persist `ask::seats::concluded_room_with`. The default answers
    /// `Unavailable`.
    async fn mls_roster_heads(
        &self,
        room: &str,
        ask: mls::MlsHeadsDraft<'_>,
    ) -> Result<mls::MlsRead<mls::MlsRosterHeads>, PortError> {
        let _ = (room, ask);
        Err(PortError::Unavailable(
            "mls_roster_heads not provided".to_owned(),
        ))
    }

    /// **The rows a committer names so that an ended key is ended in its past**
    /// (CC 5.1): for each device of the group's tree and of `adds` whose key
    /// was ended by a row the branch does not have yet (its own revocation, a
    /// landed removal from its person's list), the rows that say so. Ascending,
    /// each once. [`Self::mls_draft_ends`] then reads that device's vouch at its
    /// end.
    ///
    /// Waits on: persist `Engine::mls_uncited_key_endings`. The default answers
    /// `Unavailable`.
    async fn mls_uncited_key_endings(
        &self,
        room: &str,
        group: mls::MlsGroupSel,
        adds: &[String],
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<Vec<RowId>>, PortError> {
        let _ = (room, group, adds, trees);
        Err(PortError::Unavailable(
            "mls_uncited_key_endings not provided".to_owned(),
        ))
    }

    /// Whether the device `device` (its key's reference) holds a seat in
    /// `room` now: its key speaks for a member the room's newest roster seats.
    /// A leaf that ended is added again only for such a device (CC 5.1).
    ///
    /// Waits on: persist `ask::seats::room_member`. The default answers
    /// `Unavailable`.
    async fn mls_device_seated(
        &self,
        room: &str,
        device: &str,
    ) -> Result<mls::MlsRead<bool>, PortError> {
        let _ = (room, device);
        Err(PortError::Unavailable(
            "mls_device_seated not provided".to_owned(),
        ))
    }

    /// Draft the withdrawal of the vouch `presentation` for the device `pen`
    /// to sign, placed at the room's scope: the device's ask to be added
    /// again (CC 5.1).
    ///
    /// Waits on: persist `Engine::mls_leaf_vouch_withdrawal`. The default
    /// answers `Unavailable`.
    async fn mls_draft_vouch_withdrawal(
        &self,
        pen: &mls::MlsPen,
        presentation: &[u8],
        room: &mls::MlsRoomRef,
        asserted_at_ms: u64,
    ) -> Result<mls::MlsWithdrawalDraft, PortError> {
        let _ = (pen, presentation, room, asserted_at_ms);
        Err(PortError::Unavailable(
            "mls_draft_vouch_withdrawal not provided".to_owned(),
        ))
    }

    /// The current Commit head of one group of `room`.
    ///
    /// Waits on: persist `Engine::mls_commit_head`. The default answers `Unavailable` (a wait).
    async fn mls_commit_head(
        &self,
        room: &str,
        group: mls::MlsGroupSel,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::CommitHeadAnswer, PortError> {
        let _ = (room, group, trees);
        Err(PortError::Unavailable(
            "mls_commit_head not provided".to_owned(),
        ))
    }

    /// Whether the Welcome `welcome` gives the reader (`trees`' `me`) a start
    /// in `group` of `room`: the Kernel's `welcome_starts` (0.6.22; CC
    /// v1.0-rc23-pre16 5.1, "Which Welcome gives a device a start"). The one
    /// reading the runtime asks before it applies a Welcome; it does not ask
    /// whether the cited Commit's `prev`/`further_prev` rows are held (that
    /// wait is the device's). A row not held is [`mls::MlsRead::Waits`].
    ///
    /// Waits on: persist `Engine::mls_welcome_starts` (62.0.5). The default answers `Unavailable` (a wait).
    async fn mls_welcome_starts(
        &self,
        room: &str,
        group: mls::MlsGroupSel,
        welcome: &mls::WelcomeRow,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<bool>, PortError> {
        let _ = (room, group, welcome, trees);
        Err(PortError::Unavailable(
            "mls_welcome_starts not provided".to_owned(),
        ))
    }

    /// Whether the Welcome `welcome` counts (CC 5.1, "A Welcome counts
    /// only where…"): the Kernel's `welcome_counts` over its cited Commit,
    /// the joiner's KeyPackage it cites, the joiner seated at the cited
    /// Commit's roster head, and every leaf of the tree `trees` states for
    /// that Commit vouched, with no removed or ended leaf. A row not held is
    /// [`mls::MlsRead::Waits`].
    ///
    /// Waits on: persist `Engine::mls_welcome_counts`. The default answers
    /// `Unavailable` (a wait).
    async fn mls_welcome_counts(
        &self,
        welcome: &mls::WelcomeRow,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<bool>, PortError> {
        let _ = (welcome, trees);
        Err(PortError::Unavailable(
            "mls_welcome_counts not provided".to_owned(),
        ))
    }

    /// Whether the Commit `commit` of `room` stands. A row not held is
    /// [`mls::MlsRead::Waits`], never "no".
    ///
    /// Waits on: persist `Engine::mls_branch_standing`. The default answers `Unavailable` (a wait).
    async fn mls_branch_standing(
        &self,
        room: &str,
        commit: &RowId,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<bool>, PortError> {
        let _ = (room, commit, trees);
        Err(PortError::Unavailable(
            "mls_branch_standing not provided".to_owned(),
        ))
    }

    /// The leaves the Commit `commit` adds and removes.
    ///
    /// Waits on: persist `Engine::mls_commit_delta`. The default answers `Unavailable` (a wait).
    async fn mls_commit_delta(
        &self,
        room: &str,
        commit: &RowId,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<mls::MlsDelta>, PortError> {
        let _ = (room, commit, trees);
        Err(PortError::Unavailable(
            "mls_commit_delta not provided".to_owned(),
        ))
    }

    /// The Commits that spend the KeyPackage `package`, over every group of
    /// the room.
    ///
    /// Waits on: persist `Engine::mls_key_package_spent_by`. The default answers `Unavailable` (a wait).
    async fn mls_key_package_spent_by(
        &self,
        room: &str,
        package: &RowId,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<BTreeSet<RowId>>, PortError> {
        let _ = (room, package, trees);
        Err(PortError::Unavailable(
            "mls_key_package_spent_by not provided".to_owned(),
        ))
    }

    /// Whether the KeyPackage `package` may be served (never a spent one).
    ///
    /// Waits on: persist `Engine::mls_key_package_servable`. The default answers `Unavailable` (a wait).
    async fn mls_key_package_servable(
        &self,
        package: &RowId,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<bool>, PortError> {
        let _ = (package, trees);
        Err(PortError::Unavailable(
            "mls_key_package_servable not provided".to_owned(),
        ))
    }

    /// The KeyPackage rows of `member` placed at `room` that no standing Commit
    /// spends, in the store's order (J11). A wait is [`mls::MlsRead::Waits`].
    ///
    /// Waits on: persist `Engine::mls_unspent_key_packages` (62.1); until then
    /// the adapter reads the member's rows of the family and asks
    /// `mls_key_package_spent` of each. The default answers `Unavailable` (a wait).
    async fn mls_unspent_key_packages(
        &self,
        room: &str,
        member: &str,
        trees: mls::MlsTrees<'_>,
    ) -> Result<mls::MlsRead<Vec<mls::KeyPackageRow>>, PortError> {
        let _ = (room, member, trees);
        Err(PortError::Unavailable(
            "mls_unspent_key_packages not provided".to_owned(),
        ))
    }

    /// The Welcome rows held for `joiner`, from `cursor` (J11).
    ///
    /// Waits on: persist `Engine::mls_welcomes_for` (62.1); until then the
    /// adapter reads the rows of the family whose `sub` is the joiner. The default answers `Unavailable` (a wait).
    async fn mls_welcomes_for(
        &self,
        joiner: &str,
        cursor: Option<&mls::MlsCursor>,
    ) -> Result<mls::MlsPage<mls::WelcomeRow>, PortError> {
        let _ = (joiner, cursor);
        Err(PortError::Unavailable(
            "mls_welcomes_for not provided".to_owned(),
        ))
    }

    /// The ids of every Welcome held for `joiner`, and the rows of those not in `read`:
    /// a Welcome read once is not loaded again.
    async fn mls_welcomes_unread(
        &self,
        joiner: &str,
        read: &std::collections::HashSet<RowId>,
    ) -> Result<(Vec<RowId>, Vec<mls::WelcomeRow>), PortError> {
        let mut rows = self.mls_welcomes_for(joiner, None).await?.items;
        let ids = rows.iter().map(|w| w.row).collect();
        rows.retain(|w| !read.contains(&w.row));
        Ok((ids, rows))
    }

    /// The Commit rows of one group of `room`, from `cursor` (J11).
    ///
    /// Waits on: persist `Engine::mls_commits_after` (62.1); until then the
    /// adapter scans the held rows of the family placed at the room. The default answers `Unavailable` (a wait).
    async fn mls_commits_after(
        &self,
        room: &str,
        group: mls::MlsGroupSel,
        cursor: Option<&mls::MlsCursor>,
    ) -> Result<mls::MlsPage<mls::CommitRow>, PortError> {
        let _ = (room, group, cursor);
        Err(PortError::Unavailable(
            "mls_commits_after not provided".to_owned(),
        ))
    }
}
