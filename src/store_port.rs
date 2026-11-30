//! The store port: the ONE narrow door between this library and its storage
//! engine.
//!
//! The store holds signed rows. A signed row is an opaque byte string (a
//! COSE_Sign1 statement, `ceg-row/2`). This library never decodes it, never
//! re-encodes it, never signs over it and never reads a member out of it. It
//! carries bytes and ids and asks the store every question.
//!
//! Two ids, both exactly 32 bytes: a [`StatementId`] names one statement's
//! bytes, and a [`RowId`] names the row the statement belongs to. A sender
//! states the row id it offers; the store computes its own and refuses a
//! mismatch.
//!
//! Five rules the rest of the library relies on:
//!
//! 1. **Bytes in equal bytes out.** What [`StorePort::get`] returns is, byte
//!    for byte, what was handed to `put` or `apply`.
//! 2. **The transport never decides who may have a row.** It asks
//!    [`StorePort::may_receive`] each time, and a `No` is final for that ask.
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

pub mod mem;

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

/// One entry of the store's feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FeedItem {
    /// This item's position; pass the last item's cursor back to continue.
    pub cursor: Cursor,
    /// The statement.
    pub statement_id: StatementId,
    /// The row the statement belongs to.
    pub row_id: RowId,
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
    /// The statements of that row.
    pub statements: Vec<Statement>,
}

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
    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError>;

    /// Offer a statement received from a peer, with the row id the sender
    /// states. The store refuses a mismatch.
    async fn apply(
        &self,
        from: &PeerRef,
        statement: Arc<[u8]>,
        offered_row_id: RowId,
    ) -> Result<PutOutcome, PortError>;

    /// The statement held under this id, if any (held rows included).
    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError>;

    /// Whether a statement with this id is held (held rows included).
    async fn has(&self, id: &StatementId) -> Result<bool, PortError>;

    /// The ids of the statements held for a row, in arrival order.
    async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError>;

    /// Feed items after `cursor` (`None`: from the start), at most `limit`,
    /// held rows included.
    async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError>;

    /// What a held row waits for. `None` when the row is not held or not
    /// waiting.
    async fn held_reason(&self, row: &RowId) -> Result<Option<WaitKind>, PortError>;

    /// Whether `peer` may be sent the statement `id`. Asked every time.
    async fn may_receive(&self, peer: &PeerRef, id: &StatementId) -> Result<MayReceive, PortError>;

    /// The statement's audience. `None`: the id is not held.
    async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError>;

    /// The ids the store computes for these bytes without admitting them.
    /// `None`: not a well-formed statement.
    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError>;

    /// The route the store holds for a node, if any.
    async fn node_route(&self, node: &PeerRef) -> Result<Option<NodeRoute>, PortError>;

    /// The node whose live route row carries this destination hash, if any.
    async fn node_at(&self, destination: &[u8; 16]) -> Result<Option<PeerRef>, PortError>;

    /// Nodes whose route changed after `cursor` (`None`: from the start), at
    /// most `limit` changes, and the cursor to pass next (the input cursor
    /// when nothing changed).
    async fn routes_changed_since(
        &self,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError>;
    /// **The checked admission of a dialled node's pre-seal hello** against the
    /// contact `code` the dial started from (CC 5.3.3.10 E1 steps 5 to 9).
    /// `statements` is the hello's set. The adapter decodes the code, picks the
    /// node's own key record and its own `identity:occurrence` bind out of the
    /// set, and asks the engine. Nothing is stored on a refusal.
    async fn admit_dialled_hello(
        &self,
        code: &ContactCode,
        statements: &[(RowId, Arc<[u8]>)],
    ) -> Result<AnchorOutcome, PortError> {
        let _ = (code, statements);
        Err(PortError::Unavailable("admit_dialled_hello".into()))
    }

    /// The plain dial targets the code carries, recorded locally by the store.
    async fn record_dial_hints(&self, code: &ContactCode) -> Result<DialHints, PortError> {
        let _ = code;
        Err(PortError::Unavailable("record_dial_hints".into()))
    }

    /// **The post-seal owner check** of a `user` code: the owner's key record
    /// and the owner binding's voices, as the keyed link delivered them.
    async fn admit_contact_owner(
        &self,
        code: &ContactCode,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        let _ = (code, owner_key_record, binding);
        Err(PortError::Unavailable("admit_contact_owner".into()))
    }
}
