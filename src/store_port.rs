//! The store port: the ONE narrow door between this library and its storage
//! engine.
//!
//! The store holds signed rows. A signed row is an opaque byte string (a
//! COSE_Sign1 statement, `ceg-row/2`). This library never decodes it, never
//! re-encodes it, never signs over it and never reads a member out of it. It
//! carries bytes and ids and asks the store every question.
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
//! 4. **Two statements may share an id and differ in bytes** (an unprotected
//!    header differs). The store decides between them, so `put` or `apply`
//!    must be called for a second, different byte string of a known id, and
//!    must not be called again for identical bytes.
//! 5. **The port is the only place the storage engine's types may appear.**
//!    Everything outside this module and its adapters speaks ids and bytes.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

pub mod mem;

/// A row's id as the store names it. Opaque bytes: 32 today, but callers
/// must not assume a length.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId(Box<[u8]>);

impl StatementId {
    /// Wrap the store's id bytes.
    pub fn from_bytes(bytes: impl Into<Box<[u8]>>) -> Self {
        Self(bytes.into())
    }

    /// The id's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for StatementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A row as received: its id and its bytes. The bytes are immutable.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Statement {
    /// The store's id for the row.
    pub id: StatementId,
    /// The signed row, exactly as received.
    pub bytes: Arc<[u8]>,
}

/// A peer node's key id: the only identity the audience question takes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerKey(pub String);

impl fmt::Display for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The store's own feed position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cursor(pub u64);

impl Cursor {
    /// Before the first row of the feed.
    pub const START: Cursor = Cursor(0);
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
    MissingRow(StatementId),
    /// A key the store does not yet hold.
    MissingKey(String),
    /// Anything else the store waits on.
    Other(Arc<str>),
}

/// What the store did with a row it was given.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PutOutcome {
    /// The row is held and in force.
    Admitted,
    /// These exact bytes were already held. Nothing changed.
    AlreadyHeld,
    /// The row is KEPT and waits for something not yet held. This is not a
    /// refusal: the caller retries or re-offers.
    Held {
        /// What the row waits for.
        waiting_on: WaitKind,
    },
    /// The store will not keep the row.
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
    Keys(BTreeSet<PeerKey>),
}

/// The store's answer to "may this peer have this row".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MayReceive {
    /// Send it.
    Yes,
    /// Do not send it. Final for this ask.
    No(RefusalName),
    /// The store cannot say yet. Ask again later; this is not a `No`.
    Waiting(WaitKind),
}

/// One page of the store's feed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Page {
    /// Ids in the store's feed order, held rows included.
    pub ids: Vec<StatementId>,
    /// Pass this to the next `ids_since` call.
    pub next: Cursor,
    /// Whether the feed has more past this page.
    pub more: bool,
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
    /// Offer a row this node authored or its host submitted.
    async fn put(&self, bytes: Arc<[u8]>) -> Result<PutOutcome, PortError>;

    /// Offer a row received from a peer.
    async fn apply(&self, from: &PeerKey, bytes: Arc<[u8]>) -> Result<PutOutcome, PortError>;

    /// The row held under this id, if any (held rows included).
    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError>;

    /// Whether a row with this id is held (held rows included).
    async fn has(&self, id: &StatementId) -> Result<bool, PortError>;

    /// Ids in the store's feed order after `cursor`, at most `limit`, held
    /// rows included.
    async fn ids_since(&self, cursor: Cursor, limit: usize) -> Result<Page, PortError>;

    /// What a held row waits for. `None` when the id is not held or not
    /// waiting.
    async fn held_reason(&self, id: &StatementId) -> Result<Option<WaitKind>, PortError>;

    /// Whether `peer` may be sent the row `id`. Asked every time.
    async fn may_receive(&self, peer: &PeerKey, id: &StatementId) -> Result<MayReceive, PortError>;

    /// The row's audience. `None`: the id is not held.
    async fn audience(&self, id: &StatementId) -> Result<Option<Audience>, PortError>;

    /// The id the store computes for these bytes without admitting them.
    /// `None`: not a well-formed statement.
    async fn id_of(&self, bytes: &[u8]) -> Result<Option<StatementId>, PortError>;
}
