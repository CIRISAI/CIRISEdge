//! Link bring-up: from a raw link to a keyed, sealed, attributed one.
//!
//! The link layer ([`super::link`]) gives two nodes a raw link and nothing
//! else. This module composes the parts that exist (the plain `Hello`
//! ([`super::frame`]), the key exchange ([`super::handshake`]), the per-frame
//! seal ([`super::seal`]) and the store's interface
//! ([`crate::store_port`])) into the one thing the layer above needs: a link
//! on which every frame is sealed and attributed to a known peer. It invents
//! no cryptography and no wire format beyond the 37-byte link-open frame
//! below.
//!
//! [`LinkSession`] is a state machine with no I/O and no clock. It is fed
//! [`SessionEvent`]s and returns [`SessionAction`]s. [`run_links`] is the
//! thin async loop that runs one session per link over a
//! [`LinkLayer`] and a [`StorePort`].
//!
//! # The bring-up
//!
//! 1. The dialled end sends its hello set as a plain `Frame::Hello` the
//!    moment the link is up. Those rows are public and self-authenticating:
//!    they let a stranger learn the key to encapsulate to.
//! 2. The dialling end sends the link-open frame first (`CLNK`, below). It
//!    asks the store which node owns the destination it dialled
//!    ([`StorePort::node_at`]). If that node's route, with a transit key, is
//!    held, it starts the handshake at once. Otherwise it waits for the plain
//!    Hello, applies its statements in order, and asks again. No route then
//!    means the link closes (`mesh_peer_no_route_after_hello`).
//! 3. The route used MUST be the one whose destination hash equals the
//!    destination this node dialled. That equality is what binds the route
//!    row to the transport identity the link layer already authenticated. A
//!    Hello that carries some other node's valid route finds no route at the
//!    dialled destination and is not used.
//! 4. The handshake runs on the link id both ends derive from the link-open
//!    frame (see [`link_id`]). The dialled end looks up the claimed
//!    initiator's route in the store.
//! 5. Both ends build a [`LinkSeal`] and from then on every message is
//!    sealed on [`Lane::Channel`]. The dialler's first sealed frame is the
//!    handshake confirmation; its second is its own hello set as a sealed
//!    `Frame::Hello`.
//! 6. The dialled end applies that Hello, looks up the claimed peer's route
//!    again, and if a transit key is now held on a first-contact link it
//!    promotes: promotion parts are sealed under the OLD keys, then it
//!    re-keys. The dialler re-keys on the promotion message and seals the new
//!    confirmation as its first frame under the new phase.
//!
//! # Attribution at each end
//!
//! At the dialled end a link is attributed when the handshake's confirmation
//! verifies and names the initiator (mutual mode), or when a promotion's
//! confirmation does. A first-contact link is keyed but unattributed until
//! then.
//!
//! At the dialling end the peer is known as soon as the handshake's `Keyed`
//! step returns: only the holder of the responder's static key could have
//! answered, and the route row binds that key to the destination that was
//! dialled. But the dialler's state reaches `Attributed` only when the far end
//! can accept rows: in mutual mode at `Keyed`; in first-contact mode after the
//! promotion was processed, the link re-keyed and the new confirmation sent.
//! Until then the dialler is `KeyedUnattributed` and [`LinkSession::seal_frame`]
//! refuses everything but `Hello`, `Request` and `Response`
//! (`mesh_peer_not_yet_attributed`), so no row frame is dropped at the far
//! end. A responder that never promotes leaves the dialler waiting; it closes at
//! `promotion_timeout_ms` (`mesh_peer_promotion_timeout`). Both ends expose the
//! same [`LinkState`].
//!
//! # How the sync lookup meets the async store
//!
//! The handshake driver asks its initiator-static lookup from inside
//! `accept`, as a sync closure, and only after the sealed identity has
//! opened. The claimed initiator key id exists nowhere before that. So the
//! dialled end calls `accept` once with a closure that records the claimed key
//! id and returns nothing. If the closure ran, the session asks the store for
//! that peer's route and calls `accept` again with the key it was given. The
//! first answer is dropped unsent, and the second call draws fresh randomness.
//! If the store holds no route the first answer is used: first contact, and
//! promotion covers it later. A first message from an initiator with no static
//! key never runs the closure and needs no lookup.
//!
//! # Rules the layer above relies on
//!
//! 1. No frame from a link is delivered upward until the link is keyed, and
//!    the attribution stamped on each delivered frame is the one in force
//!    when it arrived. Before keying only the plain Hello (dialling end, once),
//!    the link-open frame (dialled end, once, first) and handshake parts are
//!    accepted; anything else closes the link
//!    (`mesh_peer_unexpected_before_keyed`). After keying, a plain message of
//!    any kind closes the link (`mesh_peer_plain_after_keyed`).
//! 2. A second plain Hello closes the link (`mesh_peer_second_hello`), and so
//!    does a plain Hello at the dialled end (`mesh_peer_hello_at_dialled_end`).
//! 3. On a keyed but unattributed link only the sealed `Hello` is handled by
//!    the session. `Request` and `Response` are delivered upward with `peer`
//!    `None`, because a stranger's one request is how a new device asks to be
//!    bound. `Have`, `Want`, `Row` and `Miss` are refused: counted as
//!    `mesh_peer_unattributed_frame` and dropped, not fatal. A dialling end
//!    does not send them early: its own state reaches `Attributed` only when
//!    the far end can accept rows, and until then [`LinkSession::seal_frame`]
//!    refuses them (`mesh_peer_not_yet_attributed`).
//! 4. A seal error whose `closes_link()` is true closes the link. The others
//!    are counted and the frame is dropped.
//! 5. Bring-up has a deadline: a link not keyed within
//!    [`SessionConfig::handshake_timeout_ms`] of `Up` closes
//!    (`mesh_peer_handshake_timeout`). Time comes in as a tick event. A first
//!    contact link waiting for its promotion has no further deadline here:
//!    the layer above owns idle links.
//! 6. Hello statements are applied in order and the store's outcomes are
//!    counted, never interpreted.
//!
//! # Accepted wire
//!
//! Two frames of this module are accepted wire, fixed by the specification's
//! authors: the hello set's magic `CMHL` (see [`super::frame`]) and the
//! 37-byte `CLNK` link-open frame below. The link id is labelled
//! `CEG-link-id/1` ([`link_id`]).
//!
//! # The link-open frame
//!
//! `CLNK`, version `0x01`, a 16-byte nonce, the dialler's 16-byte destination
//! hash: exactly 37 bytes. It is private to this module (it is a raw link
//! frame, never sealed, so it is not a [`Frame`]). The responder learns the
//! dialler's destination from it, since `Up` at the responder may carry none.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ciris_crypto::transit::FRAMING_MAGIC;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};

use super::admit::{Admission, AdmitAction, AdmitConfig, AdmitEvent};
use super::driver::Clock;
use super::frame::{
    is_mesh_frame, EncodeError, Frame, HelloStatement, RowId as FrameRowId, HELLO_MAGIC,
};
use super::gauge::Scope;
use super::handshake::{
    Attribution, InitiatorHandshake, InitiatorStep, LinkId, Mode, PromotionStep,
    ResponderHandshake, ResponderStep, Role, SessionKeys, StaticDecap, STATIC_PUBLIC_LEN,
};
use super::link::{
    CloseReason, Datagram, LinkError, LinkEvent, LinkHandle, LinkLayer, PathKind, StreamIn,
};
use super::media::{
    media_endpoint_with_gate, GateState, MediaGate, MediaIn, MediaOutcome, MediaPort, MediaSink,
    SharedSeal, MEDIA_IN_CAPACITY,
};
use super::metrics::Recorder;
use super::pace::{PaceOut, Queued};
use super::seal::{Lane, LinkSeal, SealError};
use super::shape::cell::{OfferKind, ShapeOffer, OFFER_MAGIC};
use super::shape::MAX_SHAPED_MESSAGE;
use super::strangers::{LinkGate, StrangerGate, Why};
use super::streams::frames::{write_frames, FRAMES_QUEUED, TOKEN_FRAMES_FULL};
use super::streams::{
    stream_endpoint, LinkStreams, StreamOutcome, StreamPort, StreamSink, STREAMS_IN_CAPACITY,
};
use super::wire::pacer::LinkPacers;
use crate::store_port::{
    NodeAtAnswer, PeerRef, PortError, PutOutcome, RouteAnswer, RowId, StorePort,
};

/// Magic of the link-open frame.
pub const LINK_OPEN_MAGIC: [u8; 4] = *b"CLNK";
/// Version byte of the link-open frame.
pub const LINK_OPEN_VERSION: u8 = 0x01;
/// Exact length of the link-open frame: magic, version, nonce, destination.
pub const LINK_OPEN_LEN: usize = 4 + 1 + 16 + 16;
/// Version byte of the shaping link-open frame (`CLNK` v2): the v1 fields and
/// one plane byte. Sent only by a node whose shaping is on; a node with
/// shaping off sends and sees v1 and nothing changes on its wire.
pub const LINK_OPEN_VERSION_V2: u8 = 0x02;
/// Exact length of the v2 link-open frame.
pub const LINK_OPEN_V2_LEN: usize = LINK_OPEN_LEN + 1;
/// The plane of an identity link, the only plane this release opens.
pub const PLANE_IDENTITY: u8 = 0;
/// The plane of a media link: it carries call frames and media datagrams and
/// nothing else, and is never offered shaping. Opened on demand beside the
/// identity link, one per peer.
pub const PLANE_MEDIA: u8 = 1;
/// The bulk plane's value in the link-open frame (the Constitution fixes no
/// value; edge assigns it here and the Constitution records it): the same
/// byte as [`PLANE_MEDIA`]. Plane 0 is the identity (shaped) plane, 1 the
/// unshaped bulk plane. 47.0 carries calls and media on it.
pub const PLANE_BULK: u8 = PLANE_MEDIA;
/// Refusal token: a frame other than a call frame on a media-plane link.
pub const TOKEN_MEDIA_PLANE_FRAME: &str = "mesh_peer_media_plane_frame";

/// A bare sealed frame was refused on a shaped link, which carries only cells.
pub const TOKEN_UNCELLED_ON_SHAPED: &str = "mesh_peer_uncelled_on_shaped";
/// The default bring-up deadline, in milliseconds.
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 15_000;

/// With `mesh_peer_handshake_timeout`: a dialler with no route for the
/// destination it dialled, and no plain Hello from the far end.
pub const TOKEN_TIMEOUT_NO_ROUTE: &str = "mesh_peer_handshake_timeout_no_route";

/// With `mesh_peer_handshake_timeout`: a dialled end that saw the link-open
/// and never a handshake part from its dialler.
pub const TOKEN_TIMEOUT_DIALLER_SILENT: &str = "mesh_peer_handshake_timeout_dialler_silent";
/// The token a store's refusal of a statement is counted under.
pub const TOKEN_APPLY_REFUSED: &str = "mesh_peer_apply_refused";
/// Count: a row was put back by the limit on strangers' rows
/// ([`super::strangers`]); it did not reach the store.
pub const TOKEN_APPLY_PUT_BACK: &str = "mesh_peer_apply_put_back";

/// The link layer would not take the link's stream key: the link is gone
/// under the session.
pub const STREAM_KEY_REFUSED: &str = "mesh_peer_stream_key_refused";

/// How a session tells the link layer the stream key of its link
/// ([`LinkLayer::set_stream_key`]). False if the layer refused.
pub type StreamKeyTo = Arc<dyn Fn(&[u8; 32]) -> bool + Send + Sync>;

/// Most accord objects an unattributed link carries each way (the replication
/// session's own buffer limit).
pub const MAX_ACCORD_OBJECTS: usize = 8;
/// The default promotion deadline, in milliseconds.
pub const DEFAULT_PROMOTION_TIMEOUT_MS: u64 = 15_000;
/// The peer a statement is applied `from` before the link is attributed.
pub const UNATTRIBUTED_PEER: &str = "link:unattributed";

const LINK_ID_LABEL: &str = "CEG-link-id/1";
const INBOUND_CAPACITY: usize = 256;
const OUTBOUND_CAPACITY: usize = 256;
const TASK_BACKLOG: usize = 1024;
/// What the shaping task may have queued for one link. A link over it is
/// closed (`mesh_shape_link_backlog`); the task never waits.
pub const SHAPE_BACK_CAPACITY: usize = 1_024;
const TICK_MS: u64 = 100;
/// How long a session that found its link gone by itself waits to hear why from the layer.
pub(crate) const REASON_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// How many times a message is sent again after the layer says the path
/// changed under it.
pub const MAX_RESENDS: u32 = 5;

/// Every refusal of this module that a caller can see.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerError {
    /// The link is not keyed yet, or is closed.
    #[error("mesh peer: link is not keyed")]
    NotKeyed,
    /// The dialling end is keyed but the far end cannot accept this frame
    /// until the promotion has finished.
    #[error("mesh peer: link is not yet attributed at the far end")]
    NotYetAttributed,
    /// A frame kind that an unattributed link may not send or receive.
    #[error("mesh peer: frame refused on an unattributed link")]
    UnattributedFrame,
    /// A frame the link's plane does not carry (a media link carries call
    /// frames only).
    #[error("mesh peer: frame refused on this plane")]
    WrongPlane,
    /// The link-open frame is not exactly the fixed shape.
    #[error("mesh peer: link-open frame malformed")]
    LinkOpenMalformed,
    /// The frame could not be encoded.
    #[error("mesh peer: frame encode refused: {0}")]
    Encode(EncodeError),
    /// The link is shaped, so it carries only cells: a bare sealed frame is
    /// not sent on it.
    #[error("mesh peer: bare frame refused on a shaped link")]
    UncelledOnShaped,
    /// The seal refused.
    #[error("mesh peer: seal refused: {0}")]
    Seal(SealError),
}

impl PeerError {
    /// The stable telemetry token.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::NotKeyed => "mesh_peer_not_keyed",
            Self::NotYetAttributed => "mesh_peer_not_yet_attributed",
            Self::UnattributedFrame => "mesh_peer_unattributed_frame",
            Self::LinkOpenMalformed => "mesh_peer_link_open_malformed",
            Self::WrongPlane => TOKEN_MEDIA_PLANE_FRAME,
            Self::UncelledOnShaped => TOKEN_UNCELLED_ON_SHAPED,
            Self::Encode(e) => e.token(),
            Self::Seal(e) => e.token(),
        }
    }
}

/// The link id both ends derive: the first 16 bytes of
/// `SHA-256(CDE(["CEG-link-id/1", nonce, dialler, dialled]))`, an array of
/// one text and three 16-byte strings, encoded with `ciris_verify_core::cde`.
/// `from` is the dialler's destination and `to` the dialled one.
///
/// The link layer's own handle differs at each end, so it cannot be used.
#[must_use]
pub fn link_id(nonce: &[u8; 16], from: &[u8; 16], to: &[u8; 16]) -> LinkId {
    use ciris_verify_core::cde::{encode, Value};
    let v = Value::Array(vec![
        Value::Text(LINK_ID_LABEL.to_owned()),
        Value::Bytes(nonce.to_vec()),
        Value::Bytes(from.to_vec()),
        Value::Bytes(to.to_vec()),
    ]);
    let d = Sha256::digest(encode(&v));
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    LinkId(id)
}

/// Encode the link-open frame.
#[must_use]
pub fn encode_link_open(nonce: &[u8; 16], dialler: &[u8; 16]) -> [u8; LINK_OPEN_LEN] {
    let mut out = [0u8; LINK_OPEN_LEN];
    out[..4].copy_from_slice(&LINK_OPEN_MAGIC);
    out[4] = LINK_OPEN_VERSION;
    out[5..21].copy_from_slice(nonce);
    out[21..].copy_from_slice(dialler);
    out
}

/// Decode the link-open frame into `(nonce, dialler destination)`. The frame
/// must be exactly [`LINK_OPEN_LEN`] bytes with the right magic and version.
///
/// # Errors
/// [`PeerError::LinkOpenMalformed`].
pub fn decode_link_open(bytes: &[u8]) -> Result<([u8; 16], [u8; 16]), PeerError> {
    if bytes.len() != LINK_OPEN_LEN
        || bytes[..4] != LINK_OPEN_MAGIC
        || bytes[4] != LINK_OPEN_VERSION
    {
        return Err(PeerError::LinkOpenMalformed);
    }
    let mut nonce = [0u8; 16];
    let mut dest = [0u8; 16];
    nonce.copy_from_slice(&bytes[5..21]);
    dest.copy_from_slice(&bytes[21..]);
    Ok((nonce, dest))
}

/// Encode the v2 link-open frame: v1's fields, then the plane byte (0
/// identity, 1 bulk, 2 av).
#[must_use]
pub fn encode_link_open_v2(
    nonce: &[u8; 16],
    dialler: &[u8; 16],
    plane: u8,
) -> [u8; LINK_OPEN_V2_LEN] {
    let mut out = [0u8; LINK_OPEN_V2_LEN];
    out[..4].copy_from_slice(&LINK_OPEN_MAGIC);
    out[4] = LINK_OPEN_VERSION_V2;
    out[5..21].copy_from_slice(nonce);
    out[21..37].copy_from_slice(dialler);
    out[37] = plane;
    out
}

/// What a link-open frame carries: the nonce, the dialler's destination and, in v2, the
/// shaping byte.
pub type DecodedLinkOpen = ([u8; 16], [u8; 16], Option<u8>);

/// Decode either link-open frame into `(nonce, dialler destination, plane)`.
/// The plane is `None` for v1: the dialler is not shaping.
///
/// # Errors
/// [`PeerError::LinkOpenMalformed`].
pub fn decode_link_open_any(bytes: &[u8]) -> Result<DecodedLinkOpen, PeerError> {
    if bytes.len() == LINK_OPEN_V2_LEN
        && bytes[..4] == LINK_OPEN_MAGIC
        && bytes[4] == LINK_OPEN_VERSION_V2
    {
        let mut nonce = [0u8; 16];
        let mut dest = [0u8; 16];
        nonce.copy_from_slice(&bytes[5..21]);
        dest.copy_from_slice(&bytes[21..37]);
        return Ok((nonce, dest, Some(bytes[37])));
    }
    decode_link_open(bytes).map(|(n, d)| (n, d, None))
}

/// What this node is, as the bring-up needs it.
#[derive(Clone)]
pub struct NodeIdentity {
    /// This node's identity reference. It is also its key id in the handshake.
    pub me: PeerRef,
    /// This node's destination hash on the link layer.
    pub destination: [u8; 16],
    /// This node's static link key.
    pub static_key: Arc<dyn StaticDecap>,
    /// The ordered rows that let a stranger admit this node's route row: key
    /// record(s), roster rows, then every statement of its route row. The
    /// caller reads them from the store; the session never builds a row.
    pub hello: Vec<(RowId, Arc<[u8]>)>,
    /// An announced node's dialled end sends the hello set as a plain `Hello` to
    /// anyone who opens a link. An unannounced node sends none, so only a dialler
    /// that already holds its route can key, and it sends the hello set sealed once
    /// the peer is attributed, so the peer can refresh.
    pub announced: Arc<Announced>,
}

/// Whether a node is announced. It can change while the node runs: its owner may say so
/// after the start ([`super::node::MeshHandle::set_announced`]).
#[derive(Debug)]
pub struct Announced {
    now: AtomicBool,
    ever: AtomicBool,
}

impl Announced {
    /// As the node starts.
    #[must_use]
    pub fn new(announced: bool) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicBool::new(announced),
            ever: AtomicBool::new(announced),
        })
    }

    /// Whether it is now.
    #[must_use]
    pub fn is(&self) -> bool {
        self.now.load(Ordering::Relaxed)
    }

    /// Whether it was at any time since the start: who got its route then can still
    /// open a link.
    #[must_use]
    pub fn ever(&self) -> bool {
        self.ever.load(Ordering::Relaxed)
    }

    /// From now on.
    pub fn set(&self, announced: bool) {
        self.now.store(announced, Ordering::Relaxed);
        self.ever.fetch_or(announced, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("me", &self.me)
            .field("hello_rows", &self.hello.len())
            .finish_non_exhaustive()
    }
}

/// Settings of a [`LinkSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    /// How long a link may take to become keyed, from `Up`.
    pub handshake_timeout_ms: u64,
    /// How long a first-contact dialler may stay keyed but unattributed,
    /// from the moment it was keyed, waiting for the promotion.
    pub promotion_timeout_ms: u64,
    /// Messages one link may have queued for its task. A link over it is
    /// closed (`mesh_peer_link_backlogged`); the event loop never waits.
    pub link_queue: usize,
    /// How long a link that may cross another (this node dialled the same
    /// destination a moment ago) waits after it is attributed, before a
    /// replication session starts on it, so the dial policy can close the
    /// loser first. The runtime reads it; the bring-up does not.
    pub crossing_settle_ms: u64,
    /// Shaping is on: the link-open this node sends is v2 (with the plane
    /// byte). Off, it is v1 and nothing else about the wire changes.
    pub shaping: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            promotion_timeout_ms: DEFAULT_PROMOTION_TIMEOUT_MS,
            link_queue: TASK_BACKLOG,
            crossing_settle_ms: 1_000,
            shaping: false,
        }
    }
}

/// Where a link is in its bring-up. Both ends expose the same states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    /// No `Up` yet.
    Raw,
    /// The dialling end is waiting for the plain Hello.
    AwaitingHello,
    /// The handshake is running.
    Handshaking,
    /// Keyed and sealed, but the peer is not known (first contact).
    KeyedUnattributed,
    /// Keyed, sealed and attributed to this peer.
    Attributed {
        /// The peer.
        peer: PeerRef,
    },
    /// Closed. The token says why.
    Closed {
        /// The stable telemetry token.
        token: &'static str,
    },
}

/// A route the store holds, as the session needs it.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    /// The node.
    pub peer: PeerRef,
    /// The destination hash the route row carries.
    pub destination_hash: [u8; 16],
    /// The node's transit key.
    pub transit: Box<[u8; STATIC_PUBLIC_LEN]>,
    /// False where the route is from a hello that was checked and not stored.
    pub stored: bool,
}

impl std::fmt::Debug for ResolvedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedRoute")
            .field("peer", &self.peer)
            .field("destination_hash", &self.destination_hash)
            .finish_non_exhaustive()
    }
}

/// A question the session asks the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreQuery {
    /// The node whose live route carries this destination, and its route.
    /// Answered by [`StoreAnswer::Resolved`].
    Resolve {
        /// The destination hash.
        destination: [u8; 16],
    },
    /// This node's route. Answered by [`StoreAnswer::Resolved`].
    Route {
        /// The node.
        node: PeerRef,
    },
    /// Apply these statements in order. Answered by [`StoreAnswer::Applied`].
    Apply {
        /// Who the statements came from.
        from: PeerRef,
        /// `(row id, statement)` in the order received.
        rows: Vec<(RowId, Arc<[u8]>)>,
    },
}

/// The store's answer to a [`StoreQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreAnswer {
    /// A route, or none held.
    Resolved(Option<ResolvedRoute>),
    /// One counter token per statement applied, in order.
    Applied {
        /// The tokens.
        tokens: Vec<&'static str>,
    },
}

/// One thing a session is told.
#[derive(Debug)]
pub enum SessionEvent<'a> {
    /// The raw link is up.
    Up {
        /// True at the dialling end.
        initiator: bool,
        /// The peer's destination hash, if the link layer knows it. The
        /// dialling end needs it.
        peer_destination: Option<[u8; 16]>,
        /// The link's handshake part size.
        part_size: usize,
        /// The caller's monotonic time, in milliseconds.
        now_ms: u64,
    },
    /// One whole message from the raw link.
    Message(&'a [u8]),
    /// The store's answer to the last [`SessionAction::AskStore`]. The caller
    /// feeds it before any other event.
    Store(StoreAnswer),
    /// Time has passed.
    Tick {
        /// The caller's monotonic time, in milliseconds.
        now_ms: u64,
    },
    /// The link layer says the link is gone.
    Closed {
        /// The caller's monotonic time, in milliseconds.
        now_ms: u64,
    },
}

/// One thing a session asks its caller to do.
#[derive(Debug)]
pub enum SessionAction {
    /// Send these bytes as one raw message.
    SendRaw(Vec<u8>),
    /// Close the link.
    Close {
        /// The stable telemetry token.
        token: &'static str,
    },
    /// Ask the store, and feed [`SessionEvent::Store`] back.
    AskStore(StoreQuery),
    /// The link is keyed. `Some` when it is attributed. It repeats once, with
    /// `Some`, when a first-contact link is promoted.
    Ready {
        /// The attributed peer, if any.
        peer: Option<PeerRef>,
    },
    /// The handshake's confirmation verified: `key` is PROVEN. `standing` is
    /// true when this node holds a route for it. The admission core charges
    /// the proven key, never a claimed one.
    Verified {
        /// The proven key.
        key: PeerRef,
        /// Whether the store held a route for it.
        standing: bool,
    },
    /// A decoded frame for the layer above.
    Deliver {
        /// The attribution in force when the frame arrived.
        peer: Option<PeerRef>,
        /// The frame.
        frame: Frame,
    },
    /// A shaping negotiation message (`CSHO`) opened on the Channel.
    ShapeControl(Vec<u8>),
    /// One opened message of a shaped link: a cell.
    ShapeCell(Vec<u8>),
    /// A bare onion frame (`CONP`) on a link that is not shaped: for the onion
    /// wire, which refuses it by name. The link stays up.
    Onion(Vec<u8>),
    /// Count this token. Nothing else happens.
    Count {
        /// The stable telemetry token.
        token: &'static str,
    },
    /// A frame or step was refused here and the link lives on: count it and
    /// tell the refusal feed.
    Refused {
        /// The stable telemetry token.
        token: &'static str,
    },
}

enum Pending {
    Dial,
    PlainHelloApplied,
    PlainHelloResolved,
    Lookup(Box<Answered>),
    SealedHelloApplied,
    SealedHelloRoute,
}

struct Answered {
    parts: Vec<Vec<u8>>,
    keys: SessionKeys,
    mode: Mode,
    state: Box<ResponderHandshake>,
}

/// The bring-up of one raw link. No I/O, no clock, no store access.
// The bools are independent progress marks of one state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct LinkSession {
    node: Arc<NodeIdentity>,
    cfg: SessionConfig,
    rng: StdRng,
    state: LinkState,
    initiator: bool,
    peer_dest: Option<[u8; 16]>,
    /// What the store did with each statement of the peer's plain hello
    /// (its tokens), kept to say why no route followed.
    hello_applied: Vec<&'static str>,
    part_size: usize,
    up_ms: u64,
    now_ms: u64,
    keyed_ms: u64,
    pending: Option<Pending>,
    link_id: Option<LinkId>,
    link_open_seen: bool,
    plain_hello_seen: bool,
    /// Why the handshake deadline closed the link, when this end can tell.
    close_cause: Option<&'static str>,
    sealed_hello_seen: bool,
    hello_sent_sealed: bool,
    accord_rows_in: usize,
    accord_rows_out: usize,
    accord_objects_in: usize,
    accord_objects_out: usize,
    accord_window_open: bool,
    ihs: Option<InitiatorHandshake>,
    rhs: Option<Box<ResponderHandshake>>,
    parts: Vec<Vec<u8>>,
    claimed: Option<PeerRef>,
    mode: Option<Mode>,
    confirmed: bool,
    promotion_sent: bool,
    /// The peer's route is from a hello that was not stored.
    route_unstored: bool,
    rekeyed: bool,
    seal: Option<SharedSeal>,
    /// Tells the link layer the link's stream key ([`StreamKeyTo`]).
    stream_key_to: Option<StreamKeyTo>,
    gate: MediaGate,
    peer: Option<PeerRef>,
    peer_plane: Option<u8>,
    /// The plane this end dialled the link for (0 unless set before `Up`).
    plane: u8,
    shaped: bool,
}

impl std::fmt::Debug for LinkSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSession")
            .field("state", &self.state)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}

fn is_plain(bytes: &[u8]) -> bool {
    bytes.starts_with(&FRAMING_MAGIC[..])
        || bytes.starts_with(&LINK_OPEN_MAGIC)
        || is_mesh_frame(bytes)
}

impl LinkSession {
    /// A session for one raw link. `rng` draws the link-open nonce and every
    /// handshake secret; seed it from the OS.
    #[must_use]
    pub fn new(node: Arc<NodeIdentity>, cfg: SessionConfig, rng: StdRng) -> Self {
        Self {
            node,
            cfg,
            rng,
            state: LinkState::Raw,
            initiator: false,
            peer_dest: None,
            hello_applied: Vec::new(),
            part_size: 0,
            up_ms: 0,
            now_ms: 0,
            keyed_ms: 0,
            pending: None,
            link_id: None,
            link_open_seen: false,
            close_cause: None,
            plain_hello_seen: false,
            sealed_hello_seen: false,
            hello_sent_sealed: false,
            accord_rows_in: 0,
            accord_rows_out: 0,
            accord_objects_in: 0,
            accord_objects_out: 0,
            accord_window_open: true,
            ihs: None,
            rhs: None,
            parts: Vec::new(),
            claimed: None,
            mode: None,
            confirmed: false,
            promotion_sent: false,
            route_unstored: false,
            rekeyed: false,
            seal: None,
            stream_key_to: None,
            gate: MediaGate::default(),
            peer: None,
            peer_plane: None,
            plane: PLANE_IDENTITY,
            shaped: false,
        }
    }

    /// Why the handshake deadline closed this link, when this end can tell:
    /// [`TOKEN_TIMEOUT_NO_ROUTE`] or [`TOKEN_TIMEOUT_DIALLER_SILENT`].
    #[must_use]
    pub fn close_cause(&self) -> Option<&'static str> {
        self.close_cause
    }

    /// Where the link is.
    #[must_use]
    pub fn state(&self) -> &LinkState {
        &self.state
    }

    /// The plane the dialler's link-open named, `None` for a v1 link-open (the
    /// dialler is not shaping). Only the dialled end learns it.
    #[must_use]
    pub fn peer_plane(&self) -> Option<u8> {
        self.peer_plane
    }

    /// Name the plane this end dials the link for. Before `Up` only.
    pub fn set_plane(&mut self, plane: u8) {
        self.plane = plane;
    }

    /// The plane of this link: what the dialler named, at either end. A v1
    /// link-open is the identity plane.
    #[must_use]
    pub fn plane(&self) -> u8 {
        if self.initiator {
            self.plane
        } else {
            self.peer_plane.unwrap_or(PLANE_IDENTITY)
        }
    }

    /// From now on every sealed message on this link is a shaped cell.
    pub fn set_shaped(&mut self, shaped: bool) {
        self.shaped = shaped;
    }

    /// True while the link carries only shaped cells.
    #[must_use]
    pub fn is_shaped(&self) -> bool {
        self.shaped
    }

    /// The peer's destination hash, once known.
    #[must_use]
    pub fn peer_destination(&self) -> Option<[u8; 16]> {
        self.peer_dest
    }

    /// Whether `bytes` is the first handshake part this dialled end sees, so
    /// the admission core can be asked before any decapsulation runs.
    #[must_use]
    pub fn is_first_handshake_part(&self, bytes: &[u8]) -> bool {
        !self.initiator
            && self.link_open_seen
            && self.parts.is_empty()
            && self.seal.is_none()
            && bytes.starts_with(&FRAMING_MAGIC[..])
    }

    /// Whether the dialled end has finished the decapsulation step (it holds
    /// an answer), or the link is closed.
    #[must_use]
    pub fn handshake_settled(&self) -> bool {
        self.rhs.is_some() || matches!(self.state, LinkState::Closed { .. })
    }

    /// The link's handshake transcript hash, once keyed (the new one after a
    /// promotion), while the handshake object lives.
    #[must_use]
    pub fn transcript(&self) -> Option<[u8; 32]> {
        match (&self.ihs, &self.rhs) {
            (Some(i), _) => i.transcript(),
            (None, Some(r)) => r.transcript(),
            _ => None,
        }
    }

    /// Take the link's handshake part size from the layer now. It is live: it
    /// falls when a link moves onto a path with a smaller limit, so the
    /// bring-up reads it afresh before each step (a zero is ignored).
    pub fn set_part_size(&mut self, n: usize) {
        if n > 0 {
            self.part_size = n;
        }
    }

    /// The part size the next handshake or promotion message is cut to.
    #[must_use]
    pub fn part_size(&self) -> usize {
        self.part_size
    }

    /// The link's seal, shared with the media path, once the link is keyed.
    #[must_use]
    pub fn shared_seal(&self) -> Option<SharedSeal> {
        self.seal.clone()
    }

    /// Have the session tell the link layer the link's stream key through
    /// `to`: when the seal gets its keys and when a promotion changes them,
    /// each time in the same step and before the gate opens. So at both ends
    /// the layer has the key of the keys in use before a stream is opened or
    /// read (streams rule S8). Set it before the first event.
    pub fn tell_stream_key_to(&mut self, to: StreamKeyTo) {
        self.stream_key_to = Some(to);
    }

    /// Tell the link layer the stream key of the keys the seal has now.
    /// False if the layer refused: the link is gone.
    fn tell_stream_key(&self) -> bool {
        match (&self.stream_key_to, &self.seal) {
            (Some(tell), Some(seal)) => tell(&seal.stream_carrier_key()),
            _ => true,
        }
    }

    /// The media gate of this link. The session sets it; the media endpoint
    /// reads it.
    #[must_use]
    pub fn media_gate(&self) -> MediaGate {
        self.gate.clone()
    }

    /// The statements of the plain Hello this dialling end is about to take,
    /// if `bytes` is it (the first, at the dialling end, before the keying).
    #[must_use]
    pub fn peek_plain_hello(&self, bytes: &[u8]) -> Option<Vec<(RowId, Arc<[u8]>)>> {
        if !self.initiator || self.plain_hello_seen || !bytes.starts_with(&HELLO_MAGIC) {
            return None;
        }
        match Frame::decode(bytes) {
            Ok(Frame::Hello { statements }) => Some(hello_rows(statements)),
            _ => None,
        }
    }

    /// The peer the handshake named: a claim until the link is attributed.
    #[must_use]
    pub fn claimed_peer(&self) -> Option<&PeerRef> {
        self.claimed.as_ref()
    }

    /// The link id both ends derive, once known.
    #[must_use]
    pub fn link_id(&self) -> Option<LinkId> {
        self.link_id
    }

    /// True at the dialling end.
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The attributed peer, once there is one.
    #[must_use]
    pub fn peer(&self) -> Option<&PeerRef> {
        self.peer.as_ref()
    }

    /// Seal one frame for the layer above to send on this link.
    ///
    /// On an unattributed link only `Hello`, `Request` and `Response` may be
    /// sent.
    ///
    /// # Errors
    /// [`PeerError::NotKeyed`], [`PeerError::UnattributedFrame`],
    /// [`PeerError::Encode`], [`PeerError::Seal`].
    pub fn seal_frame(&mut self, f: &Frame) -> Result<Vec<u8>, PeerError> {
        // A shaped link carries only cells: a frame goes to the shaping task,
        // never out as a bare sealed message.
        if self.shaped {
            return Err(PeerError::UncelledOnShaped);
        }
        let bytes = self.prepare_frame(f)?;
        self.seal_bytes(&bytes)
    }

    /// Check that `f` may be sent now and encode it, without sealing: the
    /// pacer holds the plaintext and the runtime seals it when it is released,
    /// so the seal's counter order is the wire order.
    ///
    /// # Errors
    /// [`PeerError::NotKeyed`], [`PeerError::UnattributedFrame`],
    /// [`PeerError::NotYetAttributed`], [`PeerError::Encode`].
    pub fn prepare_frame(&mut self, f: &Frame) -> Result<Vec<u8>, PeerError> {
        if matches!(self.state, LinkState::Closed { .. }) {
            return Err(PeerError::NotKeyed);
        }
        if self.seal.is_none() {
            return Err(PeerError::NotKeyed);
        }
        // A media link carries call frames and, once the far end has said it
        // carries replication there (the node asks before it sends any), the
        // replication frames of the bulk session. Nothing else.
        if self.plane() == PLANE_MEDIA
            && !matches!(
                f,
                Frame::Call { .. }
                    | Frame::Have { .. }
                    | Frame::Want { .. }
                    | Frame::Row { .. }
                    | Frame::Miss { .. }
                    | Frame::Blob(_)
            )
        {
            return Err(PeerError::WrongPlane);
        }
        // Accord rows are the one replication frame an unattributed link
        // carries: the first frames after the handshake, bounded.
        let accord_row = self.peer.is_none()
            && match f {
                Frame::Row { .. } => self.accord_rows_out < super::accord::MAX_ACCORD_STATEMENTS,
                Frame::Object { .. } => self.accord_objects_out < MAX_ACCORD_OBJECTS,
                _ => false,
            };
        if accord_row {
            match f {
                Frame::Object { .. } => self.accord_objects_out += 1,
                _ => self.accord_rows_out += 1,
            }
        }
        if self.peer.is_none() && !allowed_unattributed(f) && !accord_row {
            return Err(if self.initiator {
                PeerError::NotYetAttributed
            } else {
                PeerError::UnattributedFrame
            });
        }
        f.encode().map_err(PeerError::Encode)
    }

    /// Seal bytes [`Self::prepare_frame`] gave, on the Channel lane.
    ///
    /// # Errors
    /// [`PeerError::NotKeyed`], [`PeerError::Seal`].
    pub fn seal_plain(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PeerError> {
        self.seal_bytes(plaintext)
    }

    /// Seal one unit the pacer released for this link.
    ///
    /// # Errors
    /// As [`seal_plain`](Self::seal_plain).
    pub fn seal_paced(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PeerError> {
        // A unit the pacer held across the switch to shaping is not a cell.
        if self.shaped {
            return Err(PeerError::UncelledOnShaped);
        }
        self.seal_bytes(plaintext)
    }

    fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PeerError> {
        let seal = self.seal.as_ref().ok_or(PeerError::NotKeyed)?;
        seal.with(|s| s.seal(Lane::Channel, plaintext))
            .map_err(PeerError::Seal)
    }

    /// Feed one event and get what to do about it. A closed session returns
    /// nothing.
    pub fn on(&mut self, ev: SessionEvent<'_>) -> Vec<SessionAction> {
        if matches!(self.state, LinkState::Closed { .. }) {
            return Vec::new();
        }
        match ev {
            SessionEvent::Up {
                initiator,
                peer_destination,
                part_size,
                now_ms,
            } => self.on_up(initiator, peer_destination, part_size, now_ms),
            SessionEvent::Message(bytes) => self.on_message(bytes),
            SessionEvent::Store(answer) => self.on_store(answer),
            SessionEvent::Tick { now_ms } => self.on_tick(now_ms),
            SessionEvent::Closed { now_ms } => {
                // The link task's clock at the close: the last tick may be a
                // tick interval old, or absent (the far end closed first).
                self.now_ms = self.now_ms.max(now_ms);
                // The far end's own deadline can close the link first. The
                // cause is a fact of this end's state, so it is named whoever
                // closed, once the silence has lasted half the deadline (a
                // Hello, when one is sent, follows `Up` within a round trip).
                if self.close_cause.is_none()
                    && self.now_ms.saturating_sub(self.up_ms).saturating_mul(2)
                        >= self.cfg.handshake_timeout_ms
                {
                    self.close_cause = self.silence_cause();
                }
                self.drop_secrets();
                self.state = LinkState::Closed {
                    token: "mesh_peer_link_closed",
                };
                Vec::new()
            }
        }
    }

    fn drop_secrets(&mut self) {
        self.gate.set(GateState::Closed);
        self.seal = None;
        self.ihs = None;
        self.rhs = None;
        self.pending = None;
    }

    fn fail(&mut self, token: &'static str) -> Vec<SessionAction> {
        self.drop_secrets();
        self.state = LinkState::Closed { token };
        vec![SessionAction::Close { token }]
    }

    fn count(token: &'static str) -> SessionAction {
        SessionAction::Count { token }
    }

    fn refused(token: &'static str) -> SessionAction {
        SessionAction::Refused { token }
    }

    /// An apply outcome token as the action it is: a store's refusal is a
    /// refusal; the rest are counts.
    fn outcome(token: &'static str) -> SessionAction {
        if token == TOKEN_APPLY_REFUSED {
            Self::refused(token)
        } else {
            Self::count(token)
        }
    }

    /// The node's hello set as one `Hello` frame. It carries no accord rows
    /// (they ride their own frames, see [`super::accord`]) and stays inside
    /// the frame's 32 statements.
    fn hello_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        Frame::Hello {
            statements: self
                .node
                .hello
                .iter()
                .map(|(row, bytes)| HelloStatement {
                    row_id: FrameRowId(row.0),
                    statement: bytes.clone(),
                })
                .collect(),
        }
        .encode()
    }

    /// Seal the hello set and send it, counting a set that will not encode.
    fn sealed_hello(&mut self, out: &mut Vec<SessionAction>) -> Result<(), Vec<SessionAction>> {
        match self.hello_bytes() {
            Ok(h) => match self.seal_bytes(&h) {
                Ok(b) => out.push(SessionAction::SendRaw(b)),
                Err(e) => return Err(self.fail(e.token())),
            },
            Err(_) => out.push(Self::count("mesh_peer_hello_unencodable")),
        }
        Ok(())
    }

    fn on_up(
        &mut self,
        initiator: bool,
        peer_destination: Option<[u8; 16]>,
        part_size: usize,
        now_ms: u64,
    ) -> Vec<SessionAction> {
        if !matches!(self.state, LinkState::Raw) {
            return self.fail("mesh_peer_out_of_order");
        }
        self.initiator = initiator;
        self.peer_dest = peer_destination;
        self.part_size = part_size;
        self.up_ms = now_ms;
        self.now_ms = now_ms;
        let mut out = Vec::new();
        if !initiator {
            self.state = LinkState::Handshaking;
            if self.node.announced.is() {
                // The first frame the dialler sees: the hello set.
                match self.hello_bytes() {
                    Ok(b) => out.push(SessionAction::SendRaw(b)),
                    Err(_) => out.push(Self::count("mesh_peer_hello_unencodable")),
                }
            }
            return out;
        }
        let Some(dialled) = peer_destination else {
            return self.fail("mesh_peer_no_destination");
        };
        let mut nonce = [0u8; 16];
        self.rng.fill_bytes(&mut nonce);
        self.link_id = Some(link_id(&nonce, &self.node.destination, &dialled));
        let open = if self.cfg.shaping || self.plane != PLANE_IDENTITY {
            encode_link_open_v2(&nonce, &self.node.destination, self.plane).to_vec()
        } else {
            encode_link_open(&nonce, &self.node.destination).to_vec()
        };
        out.push(SessionAction::SendRaw(open));
        self.state = LinkState::AwaitingHello;
        self.pending = Some(Pending::Dial);
        out.push(SessionAction::AskStore(StoreQuery::Resolve {
            destination: dialled,
        }));
        out
    }

    /// What this end can say about an unkeyed link's silence. A dialler that
    /// has no route for the destination it dialled (the store has answered)
    /// and was handed no plain Hello (an unannounced end sends none) cannot
    /// start; a dialled end that saw the link-open and no handshake part was
    /// never started by its dialler. Only while unkeyed.
    fn silence_cause(&self) -> Option<&'static str> {
        if !matches!(
            self.state,
            LinkState::AwaitingHello | LinkState::Handshaking
        ) {
            return None;
        }
        if self.initiator
            && self.ihs.is_none()
            && !self.plain_hello_seen
            && !matches!(self.pending, Some(Pending::Dial))
        {
            Some(TOKEN_TIMEOUT_NO_ROUTE)
        } else if !self.initiator && self.link_open_seen && self.parts.is_empty() {
            Some(TOKEN_TIMEOUT_DIALLER_SILENT)
        } else {
            None
        }
    }

    fn on_tick(&mut self, now_ms: u64) -> Vec<SessionAction> {
        self.now_ms = now_ms;
        if self.initiator
            && matches!(self.state, LinkState::KeyedUnattributed)
            && now_ms.saturating_sub(self.keyed_ms) >= self.cfg.promotion_timeout_ms
        {
            return self.fail("mesh_peer_promotion_timeout");
        }
        let unkeyed = matches!(
            self.state,
            LinkState::AwaitingHello | LinkState::Handshaking
        );
        if unkeyed && now_ms.saturating_sub(self.up_ms) >= self.cfg.handshake_timeout_ms {
            self.close_cause = self.silence_cause();
            return self.fail("mesh_peer_handshake_timeout");
        }
        Vec::new()
    }

    fn on_message(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        if matches!(self.state, LinkState::Raw) {
            return self.fail("mesh_peer_unexpected_before_keyed");
        }
        if self.seal.is_some() {
            if is_plain(bytes) {
                return self.fail("mesh_peer_plain_after_keyed");
            }
            return self.on_sealed(bytes);
        }
        if bytes.starts_with(&FRAMING_MAGIC[..]) {
            self.on_part(bytes)
        } else if bytes.starts_with(&HELLO_MAGIC) {
            self.on_plain_hello(bytes)
        } else if bytes.starts_with(&LINK_OPEN_MAGIC) {
            self.on_link_open(bytes)
        } else {
            self.fail("mesh_peer_unexpected_before_keyed")
        }
    }

    // ------------------------------------------------------------ plain

    fn on_link_open(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        if self.initiator || self.link_open_seen || !self.parts.is_empty() {
            return self.fail("mesh_peer_unexpected_before_keyed");
        }
        let Ok((nonce, dialler, plane)) = decode_link_open_any(bytes) else {
            return self.fail("mesh_peer_link_open_malformed");
        };
        self.peer_plane = plane;
        if self.peer_dest.is_some_and(|d| d != dialler) {
            return self.fail("mesh_peer_link_open_mismatch");
        }
        self.peer_dest = Some(dialler);
        self.link_open_seen = true;
        self.link_id = Some(link_id(&nonce, &dialler, &self.node.destination));
        Vec::new()
    }

    fn on_plain_hello(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        if !self.initiator {
            return self.fail("mesh_peer_hello_at_dialled_end");
        }
        if self.plain_hello_seen {
            return self.fail("mesh_peer_second_hello");
        }
        self.plain_hello_seen = true;
        let rows = match Frame::decode(bytes) {
            Ok(Frame::Hello { statements }) => hello_rows(statements),
            Ok(_) => return self.fail("mesh_peer_unexpected_before_keyed"),
            Err(e) => return self.fail(e.token()),
        };
        self.pending = Some(Pending::PlainHelloApplied);
        vec![SessionAction::AskStore(StoreQuery::Apply {
            from: PeerRef::new(UNATTRIBUTED_PEER),
            rows,
        })]
    }

    fn on_part(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        if self.initiator {
            self.on_answer_part(bytes)
        } else if !self.link_open_seen {
            self.fail("mesh_peer_unexpected_before_keyed")
        } else {
            self.parts.push(bytes.to_vec());
            self.accept_pass(None)
        }
    }

    // --------------------------------------------------------- dialler

    fn start_handshake(&mut self, route: &ResolvedRoute) -> Vec<SessionAction> {
        let Some(link_id) = self.link_id else {
            return self.fail("mesh_peer_out_of_order");
        };
        let own = self.node.me.to_string();
        let theirs = route.peer.to_string();
        let started = InitiatorHandshake::start(
            link_id,
            &own,
            &theirs,
            &route.transit,
            Some(self.node.static_key.clone()),
            self.part_size,
            &mut self.rng,
        );
        match started {
            Ok((ihs, parts)) => {
                self.ihs = Some(ihs);
                self.claimed = Some(route.peer.clone());
                self.state = LinkState::Handshaking;
                parts.into_iter().map(SessionAction::SendRaw).collect()
            }
            Err(e) => self.fail(e.token()),
        }
    }

    fn on_answer_part(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        let Some(ihs) = self.ihs.as_mut() else {
            return self.fail("mesh_peer_unexpected_before_keyed");
        };
        let step = match ihs.on_parts(bytes) {
            Ok(s) => s,
            Err(e) => return self.fail(e.token()),
        };
        let InitiatorStep::Keyed {
            keys,
            mode,
            confirm_frame_plaintext,
        } = step
        else {
            return Vec::new();
        };
        let (Some(link_id), Some(peer)) = (self.link_id, self.claimed.clone()) else {
            return self.fail("mesh_peer_out_of_order");
        };
        self.seal = Some(SharedSeal::new(LinkSeal::new(
            &keys,
            Role::Initiator,
            link_id,
        )));
        // Before the gate opens below. The far end told its layer when it
        // made its answer.
        if !self.tell_stream_key() {
            return self.fail(STREAM_KEY_REFUSED);
        }
        self.mode = Some(mode);
        self.keyed_ms = self.now_ms;
        // Mutual: the far end attributed us at the confirmation. First
        // contact: only after the promotion, so rows are never sent early.
        let mut out = if mode == Mode::Mutual {
            self.peer = Some(peer.clone());
            self.state = LinkState::Attributed { peer: peer.clone() };
            self.gate.set(GateState::Open);
            vec![SessionAction::Ready { peer: Some(peer) }]
        } else {
            self.state = LinkState::KeyedUnattributed;
            vec![SessionAction::Ready { peer: None }]
        };
        // The confirmation is the first sealed frame, then the hello set.
        match self.seal_bytes(&confirm_frame_plaintext) {
            Ok(b) => out.push(SessionAction::SendRaw(b)),
            Err(e) => return self.fail(e.token()),
        }
        // Then its own hello set, sealed, keyed or not.
        if let Err(e) = self.sealed_hello(&mut out) {
            return e;
        }
        out
    }

    fn on_promotion_part(&mut self, part: &[u8]) -> Vec<SessionAction> {
        if self.rekeyed || self.mode != Some(Mode::FirstContact) {
            return self.fail("mesh_peer_unexpected_promotion");
        }
        let Some(ihs) = self.ihs.as_mut() else {
            return self.fail("mesh_peer_unexpected_promotion");
        };
        // No datagram goes out or comes in from the first part of the
        // promotion until it is confirmed (media rule R3).
        self.gate.set(GateState::Promoting);
        let step = match ihs.on_promotion(part) {
            Ok(s) => s,
            Err(e) => return self.fail(e.token()),
        };
        let PromotionStep::Rekeyed {
            keys,
            phase,
            confirm_frame_plaintext,
        } = step
        else {
            return Vec::new();
        };
        let Some(seal) = self.seal.as_ref() else {
            return self.fail("mesh_peer_out_of_order");
        };
        if let Err(e) = seal.rekey(&keys, phase) {
            return self.fail(e.token());
        }
        // The far end told its layer the new key before it sent this, and no
        // stream ran until now: the gate first opens below.
        if !self.tell_stream_key() {
            return self.fail(STREAM_KEY_REFUSED);
        }
        // Everything the responder sent under phase 0 came before the
        // promotion message, and the link is ordered.
        seal.with(LinkSeal::retire_previous);
        self.rekeyed = true;
        self.mode = Some(Mode::Mutual);
        match self.seal_bytes(&confirm_frame_plaintext) {
            Ok(b) => {
                let mut out = vec![Self::count("mesh_peer_promoted"), SessionAction::SendRaw(b)];
                if let Some(peer) = self.claimed.clone() {
                    self.peer = Some(peer.clone());
                    self.state = LinkState::Attributed { peer: peer.clone() };
                    self.gate.set(GateState::Open);
                    out.push(SessionAction::Ready { peer: Some(peer) });
                }
                out
            }
            Err(e) => self.fail(e.token()),
        }
    }

    // ------------------------------------------------------- responder

    /// Run `accept` over the parts so far. With `held` `None` the lookup
    /// closure records the claimed key id and answers nothing.
    fn accept_pass(&mut self, held: Option<&[u8; STATIC_PUBLIC_LEN]>) -> Vec<SessionAction> {
        let Some(link_id) = self.link_id else {
            return self.fail("mesh_peer_out_of_order");
        };
        let me = self.node.me.to_string();
        let mut recorded: Option<String> = None;
        let step = ResponderHandshake::accept(
            link_id,
            &me,
            &self.node.static_key,
            |kid, _commitment| {
                recorded = Some(kid.to_owned());
                held.copied()
            },
            &self.parts[..],
            self.part_size,
            &mut self.rng,
        );
        let (parts, keys, mode, state) = match step {
            Ok(ResponderStep::NeedMore) => return Vec::new(),
            Ok(ResponderStep::Answer {
                parts_to_send,
                keys,
                mode,
                state,
            }) => (parts_to_send, keys, mode, state),
            Err(e) => return self.fail(e.token()),
        };
        let answered = Answered {
            parts,
            keys,
            mode,
            state,
        };
        match recorded {
            // The first pass found a committed static: ask the store whether
            // it holds that peer's route, then accept again with the key.
            Some(kid) if held.is_none() => {
                self.pending = Some(Pending::Lookup(Box::new(answered)));
                vec![SessionAction::AskStore(StoreQuery::Route {
                    node: PeerRef::new(&kid),
                })]
            }
            _ => self.finish_answer(answered),
        }
    }

    fn finish_answer(&mut self, a: Answered) -> Vec<SessionAction> {
        let Some(link_id) = self.link_id else {
            return self.fail("mesh_peer_out_of_order");
        };
        self.seal = Some(SharedSeal::new(LinkSeal::new(
            &a.keys,
            Role::Responder,
            link_id,
        )));
        // Before the answer goes out: the dialling end may open a stream as
        // soon as it has the answer, and this end's layer must hear it to
        // refuse it until the confirmation (S1).
        if !self.tell_stream_key() {
            return self.fail(STREAM_KEY_REFUSED);
        }
        self.claimed = Some(PeerRef::new(a.state.claimed_initiator_key_id()));
        self.mode = Some(a.mode);
        self.rhs = Some(a.state);
        a.parts.into_iter().map(SessionAction::SendRaw).collect()
    }

    fn on_confirmation(&mut self, plaintext: &[u8]) -> Vec<SessionAction> {
        let Some(rhs) = self.rhs.as_mut() else {
            return self.fail("mesh_peer_out_of_order");
        };
        self.confirmed = true;
        match rhs.confirm(plaintext) {
            Err(e) => self.fail(e.token()),
            Ok(Attribution::Initiator(kid)) => {
                let mut out = vec![SessionAction::Verified {
                    key: PeerRef::new(&kid),
                    standing: true,
                }];
                out.extend(self.attribute(&kid));
                self.gate.set(GateState::Open);
                self.unannounced_hello(&mut out);
                out
            }
            Ok(Attribution::PossessionOnly) => {
                self.state = LinkState::KeyedUnattributed;
                let mut out = vec![SessionAction::Ready { peer: None }];
                self.unannounced_hello(&mut out);
                out
            }
        }
    }

    /// An unannounced node sends its hello set sealed, once, as soon as the
    /// link is keyed.
    fn unannounced_hello(&mut self, out: &mut Vec<SessionAction>) {
        if !self.node.announced.is() && !self.hello_sent_sealed {
            self.hello_sent_sealed = true;
            if let Err(e) = self.sealed_hello(out) {
                *out = e;
            }
        }
    }

    fn attribute(&mut self, kid: &str) -> Vec<SessionAction> {
        let peer = PeerRef::new(kid);
        self.peer = Some(peer.clone());
        self.state = LinkState::Attributed { peer: peer.clone() };
        vec![SessionAction::Ready { peer: Some(peer) }]
    }

    fn promote(&mut self, route: &ResolvedRoute) -> Vec<SessionAction> {
        let (Some(rhs), Some(seal)) = (self.rhs.as_mut(), self.seal.as_ref()) else {
            return self.fail("mesh_peer_out_of_order");
        };
        // The link's limit may have fallen since the answer was cut.
        rhs.set_part_size(self.part_size);
        // A refusal here leaves the link at first contact.
        let parts = match rhs.promote(&route.transit, &mut self.rng) {
            Ok(p) => p,
            Err(e) => return vec![Self::refused(e.token())],
        };
        // Shut the media gate before the re-key, so no phase-1 datagram can
        // overtake the promotion message.
        self.gate.set(GateState::Promoting);
        let mut out = Vec::new();
        // The promotion message goes under the OLD keys; then re-key.
        for p in &parts {
            match seal.with(|s| s.seal(Lane::Channel, p)) {
                Ok(b) => out.push(SessionAction::SendRaw(b)),
                Err(e) => return self.fail(e.token()),
            }
        }
        if let Err(e) = seal.rekey(rhs.keys(), rhs.key_phase()) {
            return self.fail(e.token());
        }
        // The gate is shut at both ends until the promotion is confirmed, so
        // no stream runs while the two layers hold different keys.
        if !self.tell_stream_key() {
            return self.fail(STREAM_KEY_REFUSED);
        }
        self.promotion_sent = true;
        self.route_unstored = !route.stored;
        out
    }

    fn on_promotion_confirmation(&mut self, plaintext: &[u8]) -> Vec<SessionAction> {
        let Some(rhs) = self.rhs.as_mut() else {
            return self.fail("mesh_peer_out_of_order");
        };
        match rhs.confirm_promotion(plaintext) {
            Err(e) => self.fail(e.token()),
            Ok(Attribution::PossessionOnly) => self.fail("mesh_peer_unexpected_promotion"),
            Ok(Attribution::Initiator(kid)) => {
                // The dialler seals in order, so every phase-0 frame arrived
                // before this one.
                if let Some(seal) = self.seal.as_ref() {
                    seal.with(LinkSeal::retire_previous);
                }
                self.rekeyed = true;
                let mut out = vec![
                    SessionAction::Verified {
                        key: PeerRef::new(&kid),
                        standing: !self.route_unstored,
                    },
                    Self::count("mesh_peer_promoted"),
                ];
                out.extend(self.attribute(&kid));
                self.gate.set(GateState::Open);
                out
            }
        }
    }

    // ---------------------------------------------------------- sealed

    fn on_sealed(&mut self, bytes: &[u8]) -> Vec<SessionAction> {
        let phase = bytes.get(1).copied();
        let opened = match self.seal.as_ref() {
            Some(seal) => seal.with(|s| s.open(Lane::Channel, bytes)),
            None => return self.fail("mesh_peer_out_of_order"),
        };
        let plaintext = match opened {
            Ok(p) => p,
            Err(e) if e.closes_link() => return self.fail(e.token()),
            Err(e) => return vec![Self::refused(e.token())],
        };
        if !self.initiator {
            if !self.confirmed {
                return self.on_confirmation(&plaintext);
            }
            if self.promotion_sent && !self.rekeyed && phase == Some(1) {
                return self.on_promotion_confirmation(&plaintext);
            }
        }
        // A shaped link carries only cells; before that, a negotiation message
        // is the one non-frame a peer may send. Neither exists unless a peer
        // has shaping on.
        if self.shaped {
            return vec![SessionAction::ShapeCell(plaintext)];
        }
        if plaintext.starts_with(&OFFER_MAGIC) {
            return vec![SessionAction::ShapeControl(plaintext)];
        }
        if plaintext.starts_with(&FRAMING_MAGIC[..]) {
            return if self.initiator {
                self.on_promotion_part(&plaintext)
            } else {
                self.fail("mesh_peer_unexpected_promotion")
            };
        }
        self.on_frame(&plaintext)
    }

    fn on_frame(&mut self, plaintext: &[u8]) -> Vec<SessionAction> {
        // An onion frame is not a mesh frame; a bare one is the onion wire's to
        // refuse, and does not close the link.
        if crate::onion::relay::is_onion_frame(plaintext) {
            return vec![SessionAction::Onion(plaintext.to_vec())];
        }
        let frame = match Frame::decode(plaintext) {
            Ok(f) => f,
            Err(e) => return self.fail(e.token()),
        };
        // A media link carries call frames and nothing else (its hello is the
        // one other frame, for attribution).
        if self.plane() == PLANE_MEDIA
            && !matches!(
                frame,
                Frame::Call { .. }
                    | Frame::Hello { .. }
                    | Frame::Have { .. }
                    | Frame::Want { .. }
                    | Frame::Row { .. }
                    | Frame::Miss { .. }
                    | Frame::Blob(_)
            )
        {
            return vec![Self::refused(TOKEN_MEDIA_PLANE_FRAME)];
        }
        match frame {
            Frame::Hello { statements } => {
                if self.sealed_hello_seen {
                    return self.fail("mesh_peer_second_hello");
                }
                self.sealed_hello_seen = true;
                let from = self
                    .peer
                    .clone()
                    .unwrap_or_else(|| PeerRef::new(UNATTRIBUTED_PEER));
                self.pending = Some(Pending::SealedHelloApplied);
                vec![SessionAction::AskStore(StoreQuery::Apply {
                    from,
                    rows: hello_rows(statements),
                })]
            }
            f @ (Frame::Request { .. } | Frame::Response { .. }) => {
                vec![SessionAction::Deliver {
                    peer: self.peer.clone(),
                    frame: f,
                }]
            }
            f => {
                if self.peer.is_some() {
                    return vec![SessionAction::Deliver {
                        peer: self.peer.clone(),
                        frame: f,
                    }];
                }
                // Unattributed: only the peer's accord rows, the first frames
                // after the handshake, bounded, and only until the peer
                // starts replicating (its first Have, Want or Miss).
                match f {
                    Frame::Row { .. }
                        if self.accord_window_open
                            && self.accord_rows_in < super::accord::MAX_ACCORD_STATEMENTS =>
                    {
                        self.accord_rows_in += 1;
                        vec![SessionAction::Deliver {
                            peer: None,
                            frame: f,
                        }]
                    }
                    Frame::Object { .. }
                        if self.accord_window_open
                            && self.accord_objects_in < MAX_ACCORD_OBJECTS =>
                    {
                        self.accord_objects_in += 1;
                        vec![SessionAction::Deliver {
                            peer: None,
                            frame: f,
                        }]
                    }
                    // A stranger's sealed envelope is the mailbox's to judge, and
                    // it does not end the accord window.
                    Frame::Sealed { .. } => vec![SessionAction::Deliver {
                        peer: None,
                        frame: f,
                    }],
                    other => {
                        // The window closes on the peer's first Have, Want or
                        // Miss, and on nothing else.
                        if matches!(
                            other,
                            Frame::Have { .. } | Frame::Want { .. } | Frame::Miss { .. }
                        ) {
                            self.accord_window_open = false;
                        }
                        vec![Self::refused("mesh_peer_unattributed_frame")]
                    }
                }
            }
        }
    }

    // ----------------------------------------------------------- store

    fn on_store(&mut self, answer: StoreAnswer) -> Vec<SessionAction> {
        let Some(pending) = self.pending.take() else {
            return self.fail("mesh_peer_out_of_order");
        };
        match (pending, answer) {
            (Pending::Dial, StoreAnswer::Resolved(route)) => match route {
                None => Vec::new(),
                Some(r) => self.use_route(&r),
            },
            (Pending::PlainHelloApplied, StoreAnswer::Applied { tokens }) => {
                self.hello_applied.clone_from(&tokens);
                let mut out: Vec<SessionAction> = tokens.into_iter().map(Self::outcome).collect();
                if self.ihs.is_some() {
                    return out;
                }
                let Some(destination) = self.peer_dest else {
                    return self.fail("mesh_peer_no_destination");
                };
                self.pending = Some(Pending::PlainHelloResolved);
                out.push(SessionAction::AskStore(StoreQuery::Resolve { destination }));
                out
            }
            (Pending::PlainHelloResolved, StoreAnswer::Resolved(route)) => match route {
                None => {
                    // Readable from this side alone: whom, and what the store
                    // made of the hello that should have carried the route.
                    let mut tally: Vec<(&str, usize)> = Vec::new();
                    for t in &self.hello_applied {
                        match tally.iter_mut().find(|(k, _)| k == t) {
                            Some(e) => e.1 += 1,
                            None => tally.push((t, 1)),
                        }
                    }
                    let said: Vec<String> = tally.iter().map(|(k, n)| format!("{k}={n}")).collect();
                    tracing::info!(
                        destination = %self.peer_dest.map(|d| hex::encode(&d[..6])).unwrap_or_default(),
                        hello_statements = self.hello_applied.len(),
                        applied = %said.join(","),
                        "link: the peer's hello gave no usable route for its destination; the link closes \
                         (mesh_peer_no_route_after_hello)"
                    );
                    self.fail("mesh_peer_no_route_after_hello")
                }
                Some(r) => self.use_route(&r),
            },
            (Pending::Lookup(answered), StoreAnswer::Resolved(route)) => {
                match route {
                    // Accept again with the key; the first answer is dropped.
                    Some(r) => self.accept_pass(Some(&r.transit)),
                    None => self.finish_answer(*answered),
                }
            }
            (Pending::SealedHelloApplied, StoreAnswer::Applied { tokens }) => {
                let mut out: Vec<SessionAction> = tokens.into_iter().map(Self::outcome).collect();
                let can_promote = self.confirmed
                    && !self.promotion_sent
                    && self.peer.is_none()
                    && self.mode == Some(Mode::FirstContact);
                if let (true, Some(node)) = (can_promote, self.claimed.clone()) {
                    self.pending = Some(Pending::SealedHelloRoute);
                    out.push(SessionAction::AskStore(StoreQuery::Route { node }));
                }
                out
            }
            (Pending::SealedHelloRoute, StoreAnswer::Resolved(route)) => match route {
                Some(r) if self.peer.is_none() => self.promote(&r),
                _ => Vec::new(),
            },
            _ => self.fail("mesh_peer_out_of_order"),
        }
    }

    /// Start the handshake with a route, if it is the route of the
    /// destination this node dialled.
    fn use_route(&mut self, route: &ResolvedRoute) -> Vec<SessionAction> {
        if self.ihs.is_some() {
            return Vec::new();
        }
        if self.peer_dest != Some(route.destination_hash) {
            return self.fail("mesh_peer_route_destination_mismatch");
        }
        self.start_handshake(route)
    }
}

fn hello_rows(statements: Vec<HelloStatement>) -> Vec<(RowId, Arc<[u8]>)> {
    statements
        .into_iter()
        .map(|h| (RowId(h.row_id.0), h.statement))
        .collect()
}

fn allowed_unattributed(f: &Frame) -> bool {
    matches!(
        f,
        Frame::Hello { .. }
            | Frame::Request { .. }
            | Frame::Response { .. }
            // A stranger's sealed envelope: the mailbox core decides, and
            // never `SealedAck` or `SealedRecipients`.
            | Frame::Sealed { .. }
    )
}

// ------------------------------------------------------------------ driver

/// Counters by stable token, shared with whoever watches the links.
#[derive(Debug, Default)]
pub struct PeerStats {
    counts: Mutex<BTreeMap<&'static str, u64>>,
    rec: Option<Arc<Recorder>>,
}

impl PeerStats {
    /// Stats that also record every count, with its scope, in `rec`.
    #[must_use]
    pub fn with_recorder(rec: Arc<Recorder>) -> Self {
        Self {
            counts: Mutex::new(BTreeMap::new()),
            rec: Some(rec),
        }
    }

    /// Count one event in a scope.
    pub fn bump_scoped(&self, token: &'static str, scope: Scope) {
        self.bump(token);
        if let Some(r) = &self.rec {
            r.count(token, scope);
        }
    }

    /// Count one refusal in a scope: counted, and offered to the refusal feed.
    pub fn refuse_scoped(&self, token: &'static str, scope: Scope) {
        self.bump(token);
        if let Some(r) = &self.rec {
            r.refused(token, scope);
        }
    }

    /// A link ended: its scoped entries fold into the node after a while.
    pub fn link_closed(&self, link: LinkHandle) {
        if let Some(r) = &self.rec {
            r.link_closed(link);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<&'static str, u64>> {
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count one event.
    pub fn bump(&self, token: &'static str) {
        let mut g = self.lock();
        let c = g.entry(token).or_insert(0);
        *c = c.saturating_add(1);
    }

    /// How many times this token was counted.
    #[must_use]
    pub fn get(&self, token: &str) -> u64 {
        self.lock().get(token).copied().unwrap_or(0)
    }

    /// Every token counted so far, with its count.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
        self.lock().iter().map(|(k, v)| (*k, *v)).collect()
    }
}

/// A frame delivered upward, with the attribution in force when it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// The attributed peer; `None` on a first-contact link not yet promoted.
    pub peer: Option<PeerRef>,
    /// The frame.
    pub frame: Frame,
}

/// What the code-dial book decided about a plain Hello.
enum CodeGate {
    /// Use it as an ordinary Hello.
    Feed,
    /// Hold it: nothing of it is applied or used yet.
    Held,
    /// The link was closed.
    Closed,
}

/// The scope of a link: its peer when attributed, else the link.
#[must_use]
pub fn scope_of(link: LinkHandle, peer: Option<&PeerRef>) -> Scope {
    peer.map_or(Scope::Link(link), |p| Scope::Peer(p.clone()))
}

/// The media side of one keyed link: the send port, the queue of opened
/// datagrams, and the link's shared seal (for the per-hop keys and the phase
/// watch). The gate is driven by the bring-up: shut until the link is
/// attributed, shut again across a promotion.
#[derive(Debug)]
pub struct LinkMedia {
    /// Sends datagrams on this link.
    pub port: MediaPort,
    /// Datagrams of this link, opened. The datagram arm of the event loop
    /// feeds it and never waits: a full queue drops and counts.
    pub inbound: mpsc::Receiver<MediaIn>,
    /// The link's seal, shared with the reliable path. Use
    /// [`SharedSeal::hop_keys`] and [`SharedSeal::phase_watch`].
    pub seal: SharedSeal,
}

type Sinks = Arc<Mutex<std::collections::HashMap<LinkHandle, MediaSink>>>;
type StreamSinks = Arc<Mutex<std::collections::HashMap<LinkHandle, StreamSink>>>;

/// The node-wide admission core, shared by every link task. Each call is one
/// short hold of the lock; a `Close` it orders is carried out here.
pub struct AdmissionGate {
    adm: Mutex<Admission>,
    layer: Arc<dyn LinkLayer>,
    epoch: tokio::time::Instant,
    stats: Arc<PeerStats>,
}

impl std::fmt::Debug for AdmissionGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionGate { .. }")
    }
}

impl AdmissionGate {
    fn new(cfg: AdmitConfig, layer: Arc<dyn LinkLayer>, stats: Arc<PeerStats>) -> Arc<Self> {
        Arc::new(Self {
            adm: Mutex::new(Admission::new(cfg)),
            layer,
            epoch: tokio::time::Instant::now(),
            stats,
        })
    }

    /// Apply one event. Every link ordered closed is closed, counted under
    /// its link, and returned.
    fn step(&self, f: impl FnOnce(u64) -> AdmitEvent) -> Vec<LinkHandle> {
        let now = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let actions = self
            .adm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on(f(now));
        let mut closed = Vec::new();
        for a in actions {
            if let AdmitAction::Close { link, token } = a {
                self.stats.refuse_scoped(token, Scope::Link(link));
                let layer = self.layer.clone();
                tokio::spawn(async move { layer.close(link).await });
                closed.push(link);
            }
        }
        closed
    }
}

/// A keyed link handed to the layer above.
#[derive(Debug)]
pub struct LinkUp {
    /// The link layer's handle.
    pub link: LinkHandle,
    /// The attribution when the link was keyed.
    pub peer: Option<PeerRef>,
    /// The peer's destination hash, if the link layer or the link-open frame
    /// gave it.
    pub destination: Option<[u8; 16]>,
    /// True when this node dialled the link.
    pub initiator: bool,
    /// The id both ends derived for this link ([`link_id`]); the same at
    /// both ends.
    pub link_id: Option<[u8; 16]>,
    /// The peer the handshake named, a CLAIM until the link is attributed: the
    /// responder's key id at the dialling end, the claimed initiator at the
    /// dialled end. For the pairing code only; never an identity.
    pub claimed: Option<PeerRef>,
    /// The link's handshake transcript hash, kept current by the driver (it
    /// changes at a promotion). The signing context of a join request.
    pub transcript: watch::Receiver<Option<[u8; 32]>>,
    /// The transcript hash the link had before its promotion, once it was
    /// promoted; `None` before. The far end switches when it reads the
    /// promotion message, so a request it signed just before carries this one.
    pub earlier_transcript: watch::Receiver<Option<[u8; 32]>>,
    /// Why the layer closed the link, once it has. `None` while the link
    /// lives, and after a close this end made without the layer saying why.
    pub closed: watch::Receiver<Option<CloseReason>>,
    /// Frames that arrived, in order. Closed when the link is.
    pub frames_in: mpsc::Receiver<Inbound>,
    /// Frames to seal and send. Dropping it does not close the link.
    pub frames_out: mpsc::Sender<Frame>,
    /// The link's state, kept current by the driver.
    pub state: watch::Receiver<LinkState>,
    /// The link's media endpoint, when the link layer carries datagrams.
    pub media: Option<LinkMedia>,
    /// The link's sealed streams. A layer that carries none refuses each
    /// open by name. The streams' gate is the media gate: shut until the
    /// link is attributed, and across a promotion.
    pub streams: Option<LinkStreams>,
    /// The plane the link was opened for: [`PLANE_IDENTITY`] or [`PLANE_MEDIA`].
    pub plane: u8,
}

/// Why [`run_links`] could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    /// The link layer's event stream was already taken.
    #[error("mesh peer: link layer events already taken")]
    EventsTaken,
}

impl RunError {
    /// The stable telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::EventsTaken => "mesh_peer_events_taken",
        }
    }
}

enum Input {
    Data(Vec<u8>),
    /// The layer closed the link, and said why.
    Closed(CloseReason),
}

enum Owned {
    Up {
        initiator: bool,
        peer_destination: Option<[u8; 16]>,
    },
    Message(Vec<u8>),
    Store(StoreAnswer),
    Tick,
    Closed,
}

/// Answer one store query. The statements of an `Apply` go in order; each
/// outcome becomes one counter token and none is interpreted. A row the limit
/// on strangers' rows puts back does not reach the store.
pub async fn answer_query(
    store: &dyn StorePort,
    q: StoreQuery,
    at_ms: i64,
    strangers: Option<&LinkGate>,
) -> (StoreAnswer, Vec<&'static str>) {
    let mut extra = Vec::new();
    let answer = match q {
        StoreQuery::Resolve { destination } => match store.node_at(&destination, at_ms).await {
            Ok(NodeAtAnswer::One(node)) => {
                StoreAnswer::Resolved(route_of(store, &node, at_ms, &mut extra).await)
            }
            Ok(NodeAtAnswer::None) => StoreAnswer::Resolved(None),
            Ok(NodeAtAnswer::Ambiguous(_)) => {
                extra.push("mesh_peer_destination_ambiguous");
                StoreAnswer::Resolved(None)
            }
            Ok(NodeAtAnswer::Waiting(_)) => {
                extra.push("mesh_peer_route_waiting");
                StoreAnswer::Resolved(None)
            }
            Err(_) => {
                extra.push("mesh_peer_store_unavailable");
                StoreAnswer::Resolved(None)
            }
        },
        StoreQuery::Route { node } => {
            StoreAnswer::Resolved(route_of(store, &node, at_ms, &mut extra).await)
        }
        StoreQuery::Apply { from, rows } => {
            let mut tokens = Vec::with_capacity(rows.len());
            let mut full = false;
            for (row, bytes) in rows {
                // A hello is of no use in part: the first row put back keeps
                // the rest of the set with it.
                if full {
                    tokens.push(TOKEN_APPLY_PUT_BACK);
                    continue;
                }
                let permit = match strangers {
                    None => None,
                    Some(g) => {
                        let Some(p) = g.admit(&bytes, Why::Offered).await else {
                            full = true;
                            tokens.push(TOKEN_APPLY_PUT_BACK);
                            continue;
                        };
                        Some(p)
                    }
                };
                let outcome = store.apply(&from, bytes, row).await;
                if let (Some(p), Ok(o)) = (permit, &outcome) {
                    p.settle(o);
                }
                tokens.push(match outcome {
                    Ok(PutOutcome::Admitted) => "mesh_peer_apply_admitted",
                    Ok(PutOutcome::AlreadyHeld) => "mesh_peer_apply_already_held",
                    Ok(PutOutcome::Held { .. }) => "mesh_peer_apply_held",
                    Ok(PutOutcome::Waiting { .. }) => "mesh_peer_apply_waiting",
                    Ok(PutOutcome::Refused { .. }) => TOKEN_APPLY_REFUSED,
                    Err(PortError::Unavailable(_) | PortError::Corrupt(_)) => {
                        "mesh_peer_store_unavailable"
                    }
                });
            }
            StoreAnswer::Applied { tokens }
        }
    };
    (answer, extra)
}

async fn route_of(
    store: &dyn StorePort,
    node: &PeerRef,
    at_ms: i64,
    extra: &mut Vec<&'static str>,
) -> Option<ResolvedRoute> {
    match store.node_route(node, at_ms).await {
        Ok(RouteAnswer::Usable { route: r, .. }) => Some(ResolvedRoute {
            peer: node.clone(),
            destination_hash: r.destination_hash,
            transit: r.transit_xwing_pubkey,
            stored: true,
        }),
        Ok(RouteAnswer::NoRoute) => None,
        Ok(RouteAnswer::Contested(_)) => {
            extra.push("mesh_peer_route_contested");
            None
        }
        Ok(RouteAnswer::Waiting(_)) => {
            extra.push("mesh_peer_route_waiting");
            None
        }
        Ok(RouteAnswer::Unusable(_)) => {
            extra.push("mesh_peer_route_unusable");
            None
        }
        Err(_) => {
            extra.push("mesh_peer_store_unavailable");
            None
        }
    }
}

/// Run sessions over a link layer and a store. See [`run_links_with`].
///
/// # Errors
/// [`RunError::EventsTaken`].
pub async fn run_links(
    node: Arc<NodeIdentity>,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    up: mpsc::Sender<LinkUp>,
    wall: Arc<dyn Clock>,
) -> Result<(), RunError> {
    run_links_with(
        node,
        layer,
        store,
        up,
        SessionConfig::default(),
        Arc::new(PeerStats::default()),
        wall,
    )
    .await
}

/// Run one [`LinkSession`] per link until the layer's event stream ends.
///
/// Each link has its own task, so a slow store answer for one link never
/// holds another. A link whose task falls more than a bounded backlog behind
/// is closed (`mesh_peer_link_backlogged`). A link is handed to `up` when it is
/// keyed.
///
/// # Errors
/// [`RunError::EventsTaken`].
pub async fn run_links_with(
    node: Arc<NodeIdentity>,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    up: mpsc::Sender<LinkUp>,
    cfg: SessionConfig,
    stats: Arc<PeerStats>,
    wall: Arc<dyn Clock>,
) -> Result<(), RunError> {
    let opts = RunOptions {
        wall,
        notes: None,
        shutdown: None,
        events: None,
        datagrams: None,
        streams: None,
        admit: None,
        direct: None,
        anchors: None,
        pacing: None,
        shape: None,
        planes: None,
        onion: None,
        quiet: None,
        strangers: None,
    };
    run_links_full(node, layer, store, up, cfg, stats, opts).await
}

/// Something the link loop tells the caller besides keyed links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkNote {
    /// A destination announced itself.
    Announce {
        /// The announcing destination.
        destination: [u8; 16],
        /// What it announced.
        app_data: Vec<u8>,
    },
    /// A connection that had been lost is back ([`LinkEvent::CarrierBack`]).
    CarrierBack,
    /// A link this node dialled closed, or timed out, before it was keyed.
    RawClosed {
        /// The dialled destination.
        destination: [u8; 16],
    },
    /// A link this node dialled timed out unkeyed with the proven cause
    /// `mesh_peer_handshake_timeout_no_route`: the node holds no anchor for
    /// the destination and the far end offered none. Sent just before the
    /// matching `RawClosed`.
    NoAnchor {
        /// The dialled destination.
        destination: [u8; 16],
    },
}

/// Optional wiring for [`run_links_full`].
#[derive(Debug)]
pub struct RunOptions {
    /// The clock a route read takes its wall instant from.
    pub wall: Arc<dyn Clock>,
    /// Where to send what the dial policy needs: announces and raw closes.
    /// A full channel loses a note; an announce repeats, and a lost raw close
    /// only delays a redial.
    pub notes: Option<mpsc::Sender<LinkNote>>,
    /// When its value becomes true every link task is stopped and the loop
    /// returns.
    pub shutdown: Option<watch::Receiver<bool>>,
    /// The layer's event stream, if the caller already took it (so it can
    /// report [`RunError::EventsTaken`] itself).
    pub events: Option<mpsc::Receiver<LinkEvent>>,
    /// The layer's datagram stream, if the caller already took it. When
    /// `None` the loop takes it from the layer itself.
    pub datagrams: Option<mpsc::Receiver<Datagram>>,
    /// The streams the layer's peers open, if the caller already took them
    /// (the node does, to learn whether its layer carries streams at all).
    /// When `None` the loop takes them from the layer itself.
    pub streams: Option<mpsc::Receiver<Box<dyn StreamIn>>>,
    /// Limits of the node-wide admission core. `None` runs without one.
    pub admit: Option<AdmitConfig>,
    /// The direct-link wire, which takes the layer's four direct events.
    /// `None`: a proposal is refused at once and the rest are counted.
    pub direct: Option<DirectSink>,
    /// Contact-code dials in flight. `None`: no dial is a code dial.
    pub anchors: Option<AnchorSink>,
    /// The pacer: offered frames wait here and are sealed when released.
    pub pacing: Option<Pacing>,
    /// The shaping task. `None`: no link negotiates, and a peer's `CSHO` is
    /// answered `off`.
    pub shape: Option<ShapeSink>,
    /// Dials made for a plane other than identity: destination to plane. A
    /// dial registers here BEFORE it dials; the link that comes up to that
    /// destination takes the claim (once). `None`: every dial is identity.
    pub planes: Option<PlaneClaims>,
    /// Where a bare onion frame goes. `None`: it is refused and counted here.
    pub onion: Option<OnionSink>,
    /// True while the node is suspended: the admission tick parks. `None`:
    /// never suspended.
    pub quiet: Option<watch::Receiver<bool>>,
    /// The limit on strangers' rows. `None`: there is none.
    pub strangers: Option<Arc<StrangerGate>>,
}

/// Where a bare onion frame goes: the link and the frame (a newtype so the
/// options stay `Debug`).
#[derive(Clone)]
pub struct OnionSink(pub mpsc::Sender<(LinkHandle, Vec<u8>)>);

impl std::fmt::Debug for OnionSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionSink { .. }")
    }
}

/// Planes a dial has claimed, by the destination dialled.
pub type PlaneClaims = Arc<Mutex<std::collections::HashMap<[u8; 16], u8>>>;

/// Where released units go: one channel per paced link.
pub type PaceRoutes =
    Arc<Mutex<std::collections::HashMap<LinkHandle, mpsc::UnboundedSender<PaceBack>>>>;

/// What the pacer's task hands back to a link's task: a unit to seal and send
/// now, or word that a unit it was holding for this link was dropped. The
/// link task counts bulk units out and back in, so it must hear of both.
#[derive(Debug)]
pub enum PaceBack {
    /// Seal and send this unit now.
    Send(Queued),
    /// A held unit of this class was dropped (stale or overflow); it will
    /// never be sent.
    Dropped(super::budget::Class),
}

/// The runtime's pacer, as a link task reaches it. Offering takes the lock for
/// a few statements and never awaits.
#[derive(Clone)]
pub struct Pacing {
    /// The pacers, one per link, behind one short lock.
    pub pacers: Arc<Mutex<LinkPacers>>,
    /// Where each paced link receives what the pacer releases.
    pub routes: PaceRoutes,
    /// Wakes the pacer's task when a unit has been offered.
    pub wake: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for Pacing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pacing { .. }")
    }
}

/// The contact-code dial book, as the link loop holds it (a newtype so the
/// options stay `Debug`).
#[derive(Clone)]
pub struct AnchorSink(pub Arc<super::wire::anchor::CodeAnchors>);

impl std::fmt::Debug for AnchorSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnchorSink { .. }")
    }
}

/// The direct-link wire, as the link loop holds it (a newtype so the options
/// stay `Debug`).
#[derive(Clone)]
pub struct DirectSink(pub Arc<super::wire::direct::DirectWire>);

impl std::fmt::Debug for DirectSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DirectSink { .. }")
    }
}

/// [`run_links_with`] with announces forwarded and a shutdown signal. At the
/// signal every link is closed on the wire and its task joined before it
/// returns; otherwise, when it returns, the link tasks it started are
/// aborted.
///
/// # Errors
/// [`RunError::EventsTaken`].
#[allow(clippy::too_many_lines)] // one event loop with its arms
pub async fn run_links_full(
    node: Arc<NodeIdentity>,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    up: mpsc::Sender<LinkUp>,
    cfg: SessionConfig,
    stats: Arc<PeerStats>,
    opts: RunOptions,
) -> Result<(), RunError> {
    let mut tasks: std::collections::HashMap<LinkHandle, mpsc::Sender<Input>> =
        std::collections::HashMap::new();
    let RunOptions {
        wall,
        notes,
        shutdown,
        events,
        datagrams,
        streams,
        admit,
        direct,
        anchors,
        pacing,
        shape,
        planes,
        onion,
        quiet,
        strangers,
    } = opts;
    let quiet = quiet.unwrap_or_else(crate::mesh::pressure::never_quiet);
    let gate = admit.map(|c| AdmissionGate::new(c, layer.clone(), stats.clone()));
    let mut admit_tick = tokio::time::interval(std::time::Duration::from_millis(250));
    admit_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut datagrams = datagrams.or_else(|| layer.take_datagrams());
    let sinks: Sinks = Sinks::default();
    let mut streams = streams.or_else(|| layer.take_streams());
    let stream_sinks: StreamSinks = StreamSinks::default();
    let mut events = match events {
        Some(e) => e,
        None => layer.take_events().ok_or(RunError::EventsTaken)?,
    };
    // Dropping the set aborts every link task.
    let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let mut shutdown_rx = shutdown;
    loop {
        let ev = tokio::select! {
            ev = events.recv() => ev,
            d = recv_datagram(&mut datagrams) => {
                // A datagram never waits and never closes a link.
                if let Some(d) = d {
                    route_datagram(&sinks, &stats, &d);
                } else {
                    datagrams = None;
                }
                continue;
            }
            s = recv_stream(&mut streams) => {
                // A stream does not wait here: it is queued for its link's
                // reader or refused. A forged one closes its link.
                if let Some(s) = s {
                    route_stream(&stream_sinks, &stats, &layer, s).await;
                } else {
                    streams = None;
                }
                continue;
            }
            () = crate::mesh::pressure::tick_unless_quiet(&mut admit_tick, &quiet) => {
                if let Some(g) = &gate {
                    g.step(|now_ms| AdmitEvent::Tick { now_ms });
                }
                continue;
            }
            () = wait_shutdown(&mut shutdown_rx) => {
                close_all_then_join(&layer, &tasks, &mut set, &mut events).await;
                return Ok(());
            }
        };
        let Some(ev) = ev else { return Ok(()) };
        while set.try_join_next().is_some() {}
        match ev {
            LinkEvent::Up {
                link,
                initiator,
                peer_destination,
            } => {
                if let Some(g) = &gate {
                    // Past the raw-link cap the oldest raw link is closed,
                    // which may be this one.
                    if g.step(|now_ms| AdmitEvent::RawUp { link, now_ms })
                        .contains(&link)
                    {
                        continue;
                    }
                }
                tracing::debug!(
                    initiator,
                    has_destination = peer_destination.is_some(),
                    live_links = tasks.len() + 1,
                    "mesh peer: link up"
                );
                let (tx, rx) = mpsc::channel(cfg.link_queue.max(1));
                tasks.insert(link, tx);
                let mut session = LinkSession::new(node.clone(), cfg, StdRng::from_entropy());
                let key_layer = layer.clone();
                session.tell_stream_key_to(Arc::new(move |key| {
                    key_layer.set_stream_key(link, key).is_ok()
                }));
                if let (true, Some(d), Some(claims)) = (initiator, peer_destination, &planes) {
                    let claimed = claims
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&d);
                    if let Some(plane) = claimed {
                        session.set_plane(plane);
                    }
                }
                let t = LinkTask {
                    session,
                    layer: layer.clone(),
                    store: store.clone(),
                    stats: stats.clone(),
                    link,
                    up: up.clone(),
                    frames_in: None,
                    state_tx: None,
                    transcript_tx: None,
                    earlier_tx: None,
                    reason_tx: None,
                    reason: None,
                    done: false,
                    shutdown: shutdown_rx.clone(),
                    notes: notes.clone(),
                    dialled: if initiator { peer_destination } else { None },
                    sinks: sinks.clone(),
                    stream_sinks: stream_sinks.clone(),
                    stream_port: None,
                    frame_lane: None,
                    gate: gate.clone(),
                    adm_keyed: false,
                    adm_attributed: false,
                    adm_started: false,
                    adm_done: false,
                    wall: wall.clone(),
                    anchors: anchors.clone(),
                    pacing: pacing.clone(),
                    pace_slot: Arc::new(tokio::sync::Mutex::new(None)),
                    paced: false,
                    first_gone: false,
                    held_first: None,
                    pace_hold: false,
                    bulk_pending: 0,
                    held_hello: None,
                    hello_released: false,
                    onion: onion.clone(),
                    shape: shape.clone(),
                    shape_slot: Arc::new(tokio::sync::Mutex::new(None)),
                    shape_state: ShapeState::Idle,
                    shape_hold: false,
                    pending_offer: None,
                    strangers: strangers.clone(),
                };
                if let Some(g) = &strangers {
                    g.link_up(link, t.dialled);
                }
                let strangers = strangers.clone();
                set.spawn(async move {
                    t.run(initiator, peer_destination, rx).await;
                    if let Some(g) = &strangers {
                        g.link_down(link);
                    }
                });
            }
            LinkEvent::Data { link, bytes } => {
                // Nothing here waits on one link: a full queue closes that
                // link, and a finished task is forgotten.
                if !tasks.contains_key(&link) {
                    // Data for a link no task holds: counted, never silent.
                    stats.bump_scoped("mesh_peer_data_unknown_link", Scope::Link(link));
                }
                match tasks.get(&link).map(|tx| tx.try_send(Input::Data(bytes))) {
                    Some(Err(mpsc::error::TrySendError::Full(_))) => {
                        tasks.remove(&link);
                        stats.refuse_scoped("mesh_peer_link_backlogged", Scope::Link(link));
                        let layer = layer.clone();
                        set.spawn(async move { layer.close(link).await });
                    }
                    Some(Err(mpsc::error::TrySendError::Closed(_))) => {
                        tasks.remove(&link);
                    }
                    Some(Ok(())) | None => {}
                }
            }
            LinkEvent::Closed { link, reason } => {
                // The reason goes in last, without waiting; if the queue is
                // full the sender is dropped and the task ends without one.
                // Dropping the sender ends the task after it has read what is
                // already queued.
                if let Some(tx) = tasks.remove(&link) {
                    let _ = tx.try_send(Input::Closed(reason));
                }
            }
            LinkEvent::Announce {
                destination,
                app_data,
            } => {
                if let Some(tx) = &notes {
                    let _ = tx.try_send(LinkNote::Announce {
                        destination,
                        app_data,
                    });
                }
            }
            LinkEvent::CarrierBack => {
                if let Some(tx) = &notes {
                    let _ = tx.try_send(LinkNote::CarrierBack);
                }
            }
            // HOOKUP direct: the wire decides; without one, a proposal is
            // answered with an explicit refusal now, not left to time out.
            ev @ (LinkEvent::DirectRequested { .. }
            | LinkEvent::DirectAddressDue { .. }
            | LinkEvent::DirectUp { .. }
            | LinkEvent::DirectFailed { .. }
            | LinkEvent::DirectProbed { .. }
            | LinkEvent::DirectDown { .. })
                if direct.is_some() =>
            {
                if let Some(d) = &direct {
                    d.0.link_event(ev);
                }
            }
            LinkEvent::DirectRequested { link } => {
                stats.refuse_scoped("mesh_peer_direct_declined", Scope::Link(link));
                let layer = layer.clone();
                set.spawn(async move {
                    let _ = layer
                        .answer_direct(link, super::link::DirectAnswer::Reject)
                        .await;
                });
            }
            // Nobody here can say whether the peer may have it: it does not.
            LinkEvent::DirectAddressDue { link } => {
                stats.refuse_scoped("mesh_peer_direct_declined", Scope::Link(link));
                let layer = layer.clone();
                set.spawn(async move {
                    let _ = layer
                        .end_direct(link, super::link::DirectAnswer::Reject)
                        .await;
                });
            }
            // The rest of the direct-path surface is not driven here: counted.
            LinkEvent::DirectUp { .. }
            | LinkEvent::DirectFailed { .. }
            | LinkEvent::DirectProbed { .. }
            | LinkEvent::DirectDown { .. } => stats.bump("mesh_peer_direct_event_ignored"),
        }
    }
}

/// A graceful stop: every link this loop holds is closed on the wire before
/// the loop returns, so each far end is told. Dropping the link tasks first
/// would abort a close that had already forgotten its link locally but not
/// yet reached the wire (the Reticulum layer's `close` forgets, then awaits
/// the node), and the far end would hold a dead link until its stale close.
/// Each link is closed here as well as by its own task (a task busy elsewhere
/// still has its link closed; a second close of one link does nothing), and
/// every task is joined. The layer's events are drained meanwhile, so a close
/// that reports itself never waits on a full queue. The caller's deadline
/// bounds it ([`crate::mesh::node::MeshHandle::shutdown`]).
async fn close_all_then_join(
    layer: &Arc<dyn LinkLayer>,
    tasks: &std::collections::HashMap<LinkHandle, mpsc::Sender<Input>>,
    set: &mut tokio::task::JoinSet<()>,
    events: &mut mpsc::Receiver<LinkEvent>,
) {
    for link in tasks.keys().copied() {
        let layer = layer.clone();
        set.spawn(async move { layer.close(link).await });
    }
    let mut events_open = true;
    loop {
        tokio::select! {
            j = set.join_next() => {
                if j.is_none() {
                    return;
                }
            }
            ev = events.recv(), if events_open => match ev {
                // Each session is told why, as it is while the node runs.
                Some(LinkEvent::Closed { link, reason }) => {
                    if let Some(tx) = tasks.get(&link) {
                        let _ = tx.try_send(Input::Closed(reason));
                    }
                }
                Some(_) => {}
                None => events_open = false,
            }
        }
    }
}

/// Resolves when the shutdown value is true; never when there is no signal
/// or its sender is gone.
async fn wait_shutdown(rx: &mut Option<watch::Receiver<bool>>) {
    let Some(r) = rx.as_mut() else {
        return std::future::pending().await;
    };
    loop {
        if *r.borrow() {
            return;
        }
        if r.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

// The bools are independent progress marks of one task.
#[allow(clippy::struct_excessive_bools)]
struct LinkTask {
    session: LinkSession,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    stats: Arc<PeerStats>,
    link: LinkHandle,
    up: mpsc::Sender<LinkUp>,
    frames_in: Option<mpsc::Sender<Inbound>>,
    state_tx: Option<watch::Sender<LinkState>>,
    transcript_tx: Option<watch::Sender<Option<[u8; 32]>>>,
    earlier_tx: Option<watch::Sender<Option<[u8; 32]>>>,
    reason_tx: Option<watch::Sender<Option<CloseReason>>>,
    reason: Option<CloseReason>,
    done: bool,
    shutdown: Option<watch::Receiver<bool>>,
    notes: Option<mpsc::Sender<LinkNote>>,
    dialled: Option<[u8; 16]>,
    strangers: Option<Arc<StrangerGate>>,
    sinks: Sinks,
    stream_sinks: StreamSinks,
    /// The link's stream port, once the link is keyed.
    stream_port: Option<StreamPort>,
    /// The queue of the link's stream of frames, while its writer runs.
    frame_lane: Option<mpsc::Sender<Vec<u8>>>,
    gate: Option<Arc<AdmissionGate>>,
    adm_keyed: bool,
    adm_attributed: bool,
    adm_started: bool,
    adm_done: bool,
    wall: Arc<dyn Clock>,
    anchors: Option<AnchorSink>,
    pacing: Option<Pacing>,
    /// What the pacer releases for this link arrives here.
    pace_slot: Arc<tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<PaceBack>>>>,
    /// This link is in the pacer's table.
    paced: bool,
    /// The first Have, Want or Miss has gone to the pacer, or to the link
    /// where nothing is paced. Until then a row or an object is the accord
    /// set's, and goes on no stream.
    first_gone: bool,
    /// The first Have, Want or Miss, waiting for the pacer to release the
    /// bulk units queued before it.
    held_first: Option<Frame>,
    /// A frame is held: nothing more is read from the layer above.
    pace_hold: bool,
    /// Bulk units the pacer took and this task has not yet sent: the pacer's
    /// own queue depth falls to zero while a released unit is still on its way
    /// back here, so the depth alone lets a first Have pass it.
    /// A unit the pacer drops is reported back too (`PaceBack::Dropped`), so
    /// the count is exact and never cleared on a guess.
    bulk_pending: usize,
    /// A plain Hello a code dial holds until the store answers.
    held_hello: Option<Vec<u8>>,
    /// The held Hello was let through: do not ask again.
    hello_released: bool,
    /// The onion wire's door for a bare onion frame.
    onion: Option<OnionSink>,
    /// The shaping task, if shaping is on.
    shape: Option<ShapeSink>,
    /// What the shaping task sends this link arrives here.
    shape_slot: Arc<tokio::sync::Mutex<Option<mpsc::Receiver<ShapeToLink>>>>,
    shape_state: ShapeState,
    /// Negotiating: nothing from the layer above is sealed until the shaping
    /// task releases the link, so a plain frame never follows the offer.
    shape_hold: bool,
    /// The dialler's offer, if it came before this end named its peer.
    pending_offer: Option<Vec<u8>>,
}

/// Where a link is in shaping negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapeState {
    /// Not started (not attributed yet, or shaping is off).
    Idle,
    /// Offer and answer in flight.
    Negotiating,
    /// Resolved, shaped or not, or skipped because the peer is not shaping.
    Done,
}

/// What a link task tells the shaping task.
#[derive(Debug)]
pub enum ShapeCmd {
    /// An attributed link wants to negotiate. What the shaping task has for
    /// the link comes back on `back`.
    Keyed {
        /// The link.
        link: LinkHandle,
        /// Its peer.
        peer: PeerRef,
        /// This end dialled.
        initiator: bool,
        /// The layer's part size.
        part_size: usize,
        /// One hop to the peer.
        direct: bool,
        /// Where the task answers.
        back: mpsc::Sender<ShapeToLink>,
    },
    /// A `CSHO` the peer sent.
    Control {
        /// The link.
        link: LinkHandle,
        /// This end dialled, so it is the answer; else it is the offer.
        initiator: bool,
        /// The message.
        bytes: Vec<u8>,
    },
    /// One opened cell.
    Cell {
        /// The link.
        link: LinkHandle,
        /// The cell.
        plaintext: Vec<u8>,
    },
    /// A frame the layer above sent, for a shaped link.
    Enqueue {
        /// The link.
        link: LinkHandle,
        /// The frame.
        frame: Frame,
    },
    /// An onion frame for a shaped link, to go out as one message on the onion
    /// lane.
    EnqueueOnion {
        /// The link.
        link: LinkHandle,
        /// The whole frame.
        frame: Vec<u8>,
    },
    /// The link left the one-hop path.
    DirectLost {
        /// The link.
        link: LinkHandle,
    },
    /// The link closed.
    Closed {
        /// The link.
        link: LinkHandle,
    },
}

/// What the shaping task tells a link task.
#[derive(Debug)]
pub enum ShapeToLink {
    /// Seal and send these bytes (a `CSHO`) as one message.
    Control(Vec<u8>),
    /// Seal and send this cell as one message.
    Cell(Vec<u8>),
    /// Negotiation is over: from now `shaped` links carry only cells.
    Release {
        /// Whether the link is shaped.
        shaped: bool,
    },
    /// A frame that came out of a cell, for the layer above.
    Deliver(Frame),
    /// Close the link, counted under this token.
    Close(&'static str),
}

/// The shaping task, as a link task reaches it (a newtype so the options stay
/// `Debug`).
#[derive(Clone)]
pub struct ShapeSink(pub mpsc::Sender<ShapeCmd>);

impl std::fmt::Debug for ShapeSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShapeSink { .. }")
    }
}

impl LinkTask {
    /// The link's media and stream sinks go: nothing more is handed to it.
    fn drop_sinks(&self) {
        self.sinks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.link);
        self.stream_sinks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.link);
    }

    async fn run(
        mut self,
        initiator: bool,
        peer_destination: Option<[u8; 16]>,
        mut rx: mpsc::Receiver<Input>,
    ) {
        let start = tokio::time::Instant::now();
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(TICK_MS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut out_rx: Option<mpsc::Receiver<Frame>> = None;
        self.pump(
            Owned::Up {
                initiator,
                peer_destination,
            },
            start,
            &mut out_rx,
        )
        .await;
        let mut shutdown = self.shutdown.take();
        let pace_slot = Arc::clone(&self.pace_slot);
        let shape_slot = Arc::clone(&self.shape_slot);
        while !self.done {
            tokio::select! {
                () = wait_shutdown(&mut shutdown) => {
                    self.layer.close(self.link).await;
                    break;
                }
                input = rx.recv() => match input {
                    Some(Input::Data(b)) => self.pump(Owned::Message(b), start, &mut out_rx).await,
                    Some(Input::Closed(reason)) => {
                        self.set_reason(reason);
                        self.pump(Owned::Closed, start, &mut out_rx).await;
                        break;
                    }
                    None => {
                        self.pump(Owned::Closed, start, &mut out_rx).await;
                        break;
                    }
                },
                frame = recv_out(&mut out_rx), if !self.shape_hold && !self.pace_hold => match frame {
                    Some(f) => self.send_frame(&f).await,
                    None => out_rx = None,
                },
                back = shape_recv(&shape_slot) => match back {
                    Some(m) => self.on_shape_msg(m).await,
                    None => *shape_slot.lock().await = None,
                },
                released = pace_recv(&pace_slot) => {
                    match released {
                        Some(PaceBack::Send(q)) => {
                            if q.class == super::budget::Class::Bulk {
                                self.bulk_pending = self.bulk_pending.saturating_sub(1);
                            }
                            self.send_paced(q).await;
                        }
                        Some(PaceBack::Dropped(class)) => {
                            if class == super::budget::Class::Bulk {
                                self.bulk_pending = self.bulk_pending.saturating_sub(1);
                            }
                            self.release_first().await;
                        }
                        None => {}
                    }
                },
                _ = ticker.tick() => {
                    self.pump(Owned::Tick, start, &mut out_rx).await;
                    self.release_first().await;
                }
            }
        }
        self.publish_state();
        // The cause the session can name for an unkeyed close, counted once
        // here whoever closed the link (its own deadline or the far end).
        if let Some(cause) = self.session.close_cause() {
            self.refuse(cause);
        }
        // The media gate shuts and the sink goes before the link is reported
        // closed.
        self.session.media_gate().set(GateState::Closed);
        self.drop_sinks();
        self.stats.link_closed(self.link);
        // HOOKUP pacer: the link closed; what it still held is released.
        if let Some(p) = &self.pacing {
            p.routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.link);
            let _ = p
                .pacers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .on_link_closed(self.link);
        }
        // HOOKUP anchor: the link closed.
        if let Some(a) = &self.anchors {
            a.0.on_closed(self.link);
        }
        if let Some(sh) = &self.shape {
            let _ = sh.0.send(ShapeCmd::Closed { link: self.link }).await;
        }
        if let Some(g) = &self.gate {
            let link = self.link;
            g.step(|_| AdmitEvent::Closed { link });
        }
        self.note_dial_over();
        self.learn_reason(&mut rx).await;
    }

    /// A session that found its link gone by itself (a send that failed, its own refusal)
    /// has not yet read why the layer closed it. Whoever listens is told that nothing comes
    /// any more, and the reason follows as soon as the layer gives it. Without it an orderly
    /// close was counted nowhere, and was a lost link to the dial policy (#1173).
    async fn learn_reason(&mut self, rx: &mut mpsc::Receiver<Input>) {
        self.frames_in = None;
        if self.reason.is_some() {
            return;
        }
        let told = async {
            while let Some(input) = rx.recv().await {
                if let Input::Closed(reason) = input {
                    return Some(reason);
                }
            }
            None
        };
        if let Ok(Some(reason)) = tokio::time::timeout(REASON_WAIT, told).await {
            self.set_reason(reason);
        }
    }

    /// Only an identity-plane dial that ends before keying tells the dial
    /// policy its raw link is over: a media dial is not the policy's. A
    /// deadline with the proven no-route cause says so first (rule 9 there).
    fn note_dial_over(&self) {
        if self.frames_in.is_none() && self.session.plane() == PLANE_IDENTITY {
            if let (Some(destination), Some(tx)) = (self.dialled, &self.notes) {
                if self.session.close_cause() == Some(TOKEN_TIMEOUT_NO_ROUTE) {
                    let _ = tx.try_send(LinkNote::NoAnchor { destination });
                }
                let _ = tx.try_send(LinkNote::RawClosed { destination });
            }
        }
    }

    fn refuse(&self, token: &'static str) {
        self.stats
            .refuse_scoped(token, scope_of(self.link, self.session.peer()));
    }

    fn bump(&self, token: &'static str) {
        self.stats
            .bump_scoped(token, scope_of(self.link, self.session.peer()));
    }

    /// Send one raw message, handling each refusal of the layer by name.
    ///
    /// - `PathChanged`: the link is open and nothing was delivered whole:
    ///   send the same message again (the part size is read afresh), up to
    ///   [`MAX_RESENDS`] times, then close the link.
    /// - `SendStalled`: the stall guard decides whether the link lives; this
    ///   task counts it and carries on.
    /// - `Closed`: the link is gone: end.
    /// - `Suspended`: the node goes to sleep and closes its links; this one
    ///   ends, counted and not refused: nobody turned anything away.
    /// - anything else: close the link, a refusal by its token.
    async fn send_checked(&mut self, bytes: Vec<u8>) {
        let mut tries = 0u32;
        loop {
            match self.layer.send(self.link, bytes.clone()).await {
                Ok(()) => return,
                Err(LinkError::PathChanged) if tries < MAX_RESENDS => {
                    tries += 1;
                    self.bump(LinkError::PathChanged.token());
                    self.session.set_part_size(self.layer.part_size(self.link));
                }
                Err(LinkError::PathChanged) => {
                    self.refuse("mesh_peer_path_changed_exhausted");
                    self.layer.close(self.link).await;
                    self.done = true;
                    return;
                }
                Err(LinkError::SendStalled) => {
                    self.bump(LinkError::SendStalled.token());
                    return;
                }
                Err(LinkError::Closed) => {
                    self.done = true;
                    return;
                }
                Err(LinkError::Suspended) => {
                    self.bump(LinkError::Suspended.token());
                    self.layer.close(self.link).await;
                    self.done = true;
                    return;
                }
                Err(e) => {
                    self.refuse(e.token());
                    self.layer.close(self.link).await;
                    self.done = true;
                    return;
                }
            }
        }
    }

    async fn send_frame(&mut self, f: &Frame) {
        // A shaped link carries only cells: the frame goes to the shaping
        // task after the same checks a sealed send makes.
        if self.session.is_shaped() {
            match (self.session.prepare_frame(f), self.shape.clone()) {
                (Ok(plain), Some(sink)) => {
                    // A frame the cell plane cannot carry is not sent on this
                    // link; the replication session sees it as not delivered.
                    // A row over it goes on to the shaping task, which refuses
                    // it by name (the plane rule's or the shaper's own) and
                    // tells the peer the row is not available, so its want
                    // backs off; every other frame is dropped here.
                    if plain.len() > MAX_SHAPED_MESSAGE && !matches!(f, Frame::Row { .. }) {
                        self.bump("mesh_shape_frame_too_large");
                        return;
                    }
                    let _ = sink
                        .0
                        .send(ShapeCmd::Enqueue {
                            link: self.link,
                            frame: f.clone(),
                        })
                        .await;
                }
                (Err(e), _) => self.send_failed(&e).await,
                (Ok(_), None) => self.bump("mesh_shape_no_task"),
            }
            return;
        }
        // A bulk frame leaves the Channel and the pacer for the link's stream
        // of frames, when the peer reads streams. Not a row or an object that
        // goes before the first Have, Want or Miss: that is the accord set,
        // and the far end takes it only until one of those arrives. They ride
        // the Channel, which would pass the stream.
        let on_a_stream = match f {
            Frame::Row { .. } | Frame::Object { .. } => self.first_gone,
            Frame::Sealed { .. } => true,
            _ => false,
        };
        if on_a_stream {
            if let Some(lane) = self.frame_lane() {
                match self.session.prepare_frame(f) {
                    Ok(plain) => {
                        if lane.try_send(plain).is_err() {
                            self.refuse(TOKEN_FRAMES_FULL);
                        }
                    }
                    Err(e) => self.send_failed(&e).await,
                }
                return;
            }
        }
        // HOOKUP pacer: a frame from the layer above is offered to the pacer
        // as plaintext and sealed only when it is released. The first Have,
        // Want or Miss is a control frame the pacer never holds, so it would
        // pass the accord rows (bulk) still queued ahead of it and close the
        // receiver's accord window on them. It waits, alone, until the pacer
        // has released every bulk unit queued before it; the burst itself
        // stays paced.
        if !self.first_gone
            && matches!(
                f,
                Frame::Have { .. } | Frame::Want { .. } | Frame::Miss { .. }
            )
        {
            if self.paced && (self.bulk_queued() > 0 || self.bulk_pending > 0) {
                self.held_first = Some(f.clone());
                self.pace_hold = true;
                return;
            }
            self.first_gone = true;
        }
        if self.paced {
            match self.session.prepare_frame(f) {
                Ok(plain) => self.offer_paced(f, plain).await,
                Err(e) => self.send_failed(&e).await,
            }
            return;
        }
        match self.session.seal_frame(f) {
            Ok(bytes) => {
                self.send_checked(bytes).await;
            }
            Err(e) => {
                self.refuse(e.token());
                if let PeerError::Seal(s) = &e {
                    if s.closes_link() {
                        self.bump("mesh_peer_send_seal_failed");
                        self.layer.close(self.link).await;
                        self.done = true;
                    }
                }
            }
        }
    }

    /// The queue of this link's stream of frames, if a stream may be opened
    /// on the link now. Its writer is started on first use, and again after
    /// it ended.
    fn frame_lane(&mut self) -> Option<mpsc::Sender<Vec<u8>>> {
        let port = self.stream_port.as_ref().filter(|p| p.may_open())?;
        if self.frame_lane.as_ref().is_none_or(mpsc::Sender::is_closed) {
            let (tx, rx) = mpsc::channel(FRAMES_QUEUED);
            let (stats, scope) = (
                Arc::clone(&self.stats),
                scope_of(self.link, self.session.peer()),
            );
            tokio::spawn(write_frames(
                port.clone(),
                rx,
                Arc::new(move |token| stats.bump_scoped(token, scope.clone())),
            ));
            self.frame_lane = Some(tx);
        }
        self.frame_lane.clone()
    }

    async fn send_failed(&mut self, e: &PeerError) {
        self.refuse(e.token());
        if let PeerError::Seal(s) = e {
            if s.closes_link() {
                self.bump("mesh_peer_send_seal_failed");
                self.layer.close(self.link).await;
                self.done = true;
            }
        }
    }

    /// Offer one prepared frame to the pacer; send what it releases at once.
    async fn offer_paced(&mut self, f: &Frame, plain: Vec<u8>) {
        let Some(p) = self.pacing.clone() else { return };
        let class = super::wire::pacer::class_of_frame(f);
        let now = self.wall.now_ms();
        let offered = p
            .pacers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .offer(now, self.link, class, Arc::from(plain), None, None);
        match offered {
            Ok(Some(PaceOut::Send(q))) => self.send_paced(q).await,
            Ok(Some(PaceOut::Drop { why, .. })) => self.refuse(why),
            Ok(Some(PaceOut::Wake(_)) | None) => {
                if class == super::budget::Class::Bulk {
                    self.bulk_pending += 1;
                }
            }
            Err(e) => self.refuse(e.token()),
        }
        p.wake.notify_one();
    }

    /// Bulk units the pacer still holds for this link.
    fn bulk_queued(&self) -> usize {
        self.pacing.as_ref().map_or(0, |p| {
            p.pacers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .queued(self.link, super::budget::Class::Bulk)
        })
    }

    /// The held first Have, Want or Miss goes to the pacer once nothing bulk
    /// is queued ahead of it.
    async fn release_first(&mut self) {
        if self.held_first.is_none() || self.bulk_queued() > 0 || self.bulk_pending > 0 {
            return;
        }
        if let Some(f) = self.held_first.take() {
            self.pace_hold = false;
            self.first_gone = true;
            Box::pin(self.send_frame(&f)).await;
        }
    }

    /// Seal and send one unit the pacer released for this link.
    async fn send_paced(&mut self, q: Queued) {
        self.send_paced_unit(q).await;
        self.release_first().await;
    }

    async fn send_paced_unit(&mut self, q: Queued) {
        match q.lane {
            super::pace::Lane::Channel => match self.session.seal_paced(&q.bytes) {
                Ok(b) => self.send_checked(b).await,
                Err(e) => self.send_failed(&e).await,
            },
            // The datagram lane is the call's (see the media port).
            super::pace::Lane::Datagram => self.bump("mesh_pacer_datagram_unrouted"),
        }
    }

    /// Ask the code-dial book whether this link's plain Hello may be used.
    async fn code_gate(
        &mut self,
        a: &super::wire::anchor::CodeAnchors,
        rows: Vec<(RowId, Arc<[u8]>)>,
    ) -> CodeGate {
        use super::wire::anchor::Verdict as V;
        let now = self.wall.now_ms();
        let v = a
            .on_hello(
                self.store.as_ref(),
                self.link,
                self.session.peer_destination(),
                rows,
                now,
            )
            .await;
        match v {
            V::NotCodeDial | V::Proceed { .. } | V::Settled { .. } | V::NoOwnerCheck => {
                CodeGate::Feed
            }
            V::Hold { .. } | V::Redeliver { .. } => CodeGate::Held,
            V::Close { token } => {
                self.refuse(token);
                self.layer.close(self.link).await;
                self.done = true;
                CodeGate::Closed
            }
        }
    }

    /// The link just keyed: a code dial must have keyed to the code's node and
    /// to no other. True when the link was closed.
    async fn code_keyed(&mut self) -> bool {
        use super::wire::anchor::Verdict as V;
        let (Some(a), Some(claimed)) = (self.anchors.clone(), self.session.claimed_peer().cloned())
        else {
            return false;
        };
        if !self.session.is_initiator() {
            return false;
        }
        let now = self.wall.now_ms();
        if let V::Close { token } = a.0.on_keyed(self.link, &claimed, now) {
            self.refuse(token);
            self.layer.close(self.link).await;
            self.done = true;
            return true;
        }
        false
    }

    /// Remember why the layer closed the link, and tell whoever watches.
    fn set_reason(&mut self, reason: CloseReason) {
        self.reason = Some(reason);
        if let Some(tx) = &self.reason_tx {
            tx.send_replace(Some(reason));
        }
    }

    fn publish_state(&self) {
        if let Some(tx) = &self.transcript_tx {
            let t = self.session.transcript();
            let mut was = None;
            tx.send_if_modified(|cur| {
                if *cur == t {
                    false
                } else {
                    was = *cur;
                    *cur = t;
                    true
                }
            });
            // A keyed transcript replaced by another is a promotion: the one
            // before is kept (a link is promoted at most once).
            if let (Some(old), Some(_), Some(etx)) = (was, t, &self.earlier_tx) {
                etx.send_if_modified(|cur| {
                    if cur.is_none() {
                        *cur = Some(old);
                        true
                    } else {
                        false
                    }
                });
            }
        }
        if let Some(tx) = &self.state_tx {
            let s = self.session.state().clone();
            tx.send_if_modified(|cur| {
                if *cur == s {
                    false
                } else {
                    *cur = s;
                    true
                }
            });
        }
    }

    async fn ask(&self, q: StoreQuery) -> StoreAnswer {
        let gate = self
            .strangers
            .as_ref()
            .map(|g| g.for_link(self.link, self.session.peer().cloned()));
        let at_ms = self.wall.wall_ms();
        let (hello, asked) = match &q {
            StoreQuery::Apply { rows, .. } if gate.is_some() => (Some(rows.clone()), None),
            StoreQuery::Route { node } => (None, Some(Ok(node.clone()))),
            StoreQuery::Resolve { destination } => (None, Some(Err(*destination))),
            StoreQuery::Apply { .. } => (None, None),
        };
        let (mut answer, extra) = answer_query(self.store.as_ref(), q, at_ms, gate.as_ref()).await;
        if let Some(g) = gate {
            match &answer {
                StoreAnswer::Applied { tokens } if tokens.contains(&TOKEN_APPLY_PUT_BACK) => {
                    g.keep_hello(hello.unwrap_or_default());
                }
                // A hello that had no room in the store answers for itself,
                // where the store has nothing to say against its node's route.
                StoreAnswer::Resolved(_) if extra.is_empty() => {
                    let of_it = g.hello_route(at_ms).await.filter(|h| match &asked {
                        Some(Ok(node)) => *node == h.node,
                        Some(Err(destination)) => *destination == h.destination_hash,
                        None => false,
                    });
                    if let Some(h) = of_it {
                        answer = StoreAnswer::Resolved(Some(ResolvedRoute {
                            peer: h.node,
                            destination_hash: h.destination_hash,
                            transit: h.transit,
                            stored: false,
                        }));
                    }
                }
                _ => {}
            }
        }
        for t in extra {
            self.bump(t);
        }
        answer
    }

    #[allow(clippy::too_many_lines)] // one pump over the link task's inputs
    async fn pump(
        &mut self,
        first: Owned,
        start: tokio::time::Instant,
        out_rx: &mut Option<mpsc::Receiver<Frame>>,
    ) {
        let mut queue: VecDeque<Owned> = VecDeque::new();
        queue.push_back(first);
        while let Some(ev) = queue.pop_front() {
            let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let (Owned::Message(b), Some(g)) = (&ev, &self.gate) {
                if !self.adm_started && self.session.is_first_handshake_part(b) {
                    self.adm_started = true;
                    let link = self.link;
                    if g.step(|now_ms| AdmitEvent::HandshakeStart { link, now_ms })
                        .contains(&link)
                    {
                        self.done = true;
                        return;
                    }
                }
            }
            // HOOKUP anchor: a plain Hello at a code dial waits for the store.
            if let (Owned::Message(b), Some(a)) = (&ev, self.anchors.clone()) {
                if !self.hello_released {
                    if let Some(rows) = self.session.peek_plain_hello(b) {
                        match self.code_gate(&a.0, rows).await {
                            CodeGate::Feed => {}
                            CodeGate::Held => {
                                self.held_hello = Some(b.clone());
                                continue;
                            }
                            CodeGate::Closed => return,
                        }
                    }
                }
            }
            if let (Owned::Tick, Some(a), Some(held)) =
                (&ev, self.anchors.clone(), self.held_hello.clone())
            {
                if let Some(rows) = self.session.peek_plain_hello(&held) {
                    match self.code_gate(&a.0, rows).await {
                        CodeGate::Feed => {
                            self.held_hello = None;
                            self.hello_released = true;
                            queue.push_front(Owned::Message(held));
                        }
                        CodeGate::Held => {}
                        CodeGate::Closed => return,
                    }
                }
            }
            if !matches!(ev, Owned::Up { .. }) {
                self.session.set_part_size(self.layer.part_size(self.link));
            }
            let actions = match &ev {
                Owned::Up {
                    initiator,
                    peer_destination,
                } => self.session.on(SessionEvent::Up {
                    initiator: *initiator,
                    peer_destination: *peer_destination,
                    part_size: self.layer.part_size(self.link),
                    now_ms,
                }),
                Owned::Message(b) => self.session.on(SessionEvent::Message(b)),
                Owned::Store(a) => self.session.on(SessionEvent::Store(a.clone())),
                Owned::Tick => self.session.on(SessionEvent::Tick { now_ms }),
                Owned::Closed => self.session.on(SessionEvent::Closed { now_ms }),
            };
            if self.adm_started && !self.adm_done && self.session.handshake_settled() {
                self.adm_done = true;
                if let Some(g) = &self.gate {
                    let link = self.link;
                    g.step(|_| AdmitEvent::HandshakeDone { link });
                }
            }
            for a in actions {
                match a {
                    // A shaped link carries only cells: a raw message the
                    // session produced after the switch is refused by name.
                    SessionAction::SendRaw(_) if self.session.is_shaped() => {
                        self.refuse(TOKEN_UNCELLED_ON_SHAPED);
                    }
                    SessionAction::SendRaw(b) => self.send_checked(b).await,
                    SessionAction::Verified { key, standing } => {
                        if let Some(g) = &self.gate {
                            let link = self.link;
                            if g.step(|now_ms| AdmitEvent::Verified {
                                link,
                                key,
                                standing,
                                now_ms,
                            })
                            .contains(&link)
                            {
                                self.done = true;
                            }
                        }
                    }
                    SessionAction::Close { token } => {
                        self.refuse(token);
                        tracing::debug!(token, "mesh peer: closing link");
                        self.layer.close(self.link).await;
                        self.done = true;
                    }
                    SessionAction::AskStore(q) => {
                        let answer = self.ask(q).await;
                        queue.push_back(Owned::Store(answer));
                    }
                    SessionAction::Ready { peer } => {
                        tracing::debug!(attributed = peer.is_some(), "mesh peer: link keyed");
                        // HOOKUP anchor: a code dial must key to the code's node.
                        if self.code_keyed().await {
                            return;
                        }
                        self.admit_ready(peer.is_some());
                        self.ready(peer, out_rx).await;
                    }
                    SessionAction::Deliver { peer, frame } => {
                        if let Some(tx) = &self.frames_in {
                            if tx.try_send(Inbound { peer, frame }).is_err() {
                                self.refuse("mesh_peer_inbound_backlog");
                                self.layer.close(self.link).await;
                                self.done = true;
                            }
                        }
                    }
                    SessionAction::Onion(bytes) => match &self.onion {
                        Some(o) => {
                            if o.0.try_send((self.link, bytes)).is_err() {
                                self.refuse("onion_intake_full");
                            }
                        }
                        None => self.refuse("onion_unshaped_link"),
                    },
                    SessionAction::ShapeControl(bytes) => self.on_shape_control(bytes).await,
                    SessionAction::ShapeCell(plaintext) => match self.shape.clone() {
                        Some(sink) => {
                            let _ = sink
                                .0
                                .send(ShapeCmd::Cell {
                                    link: self.link,
                                    plaintext,
                                })
                                .await;
                        }
                        None => self.refuse("mesh_shape_cell_unshaped"),
                    },
                    SessionAction::Count { token } => self.bump(token),
                    SessionAction::Refused { token } => self.refuse(token),
                }
            }
            self.publish_state();
            if self.done {
                return;
            }
        }
    }

    /// An attributed link starts shaping negotiation, if shaping is on at
    /// this end and the peer is shaping too. A responder whose peer opened
    /// with v1 link-open proceeds unshaped, counted.
    async fn shape_start(&mut self, peer: PeerRef) {
        let Some(sink) = self.shape.clone() else {
            return;
        };
        if self.shape_state != ShapeState::Idle {
            return;
        }
        let initiator = self.session.is_initiator();
        if self.session.plane() == PLANE_MEDIA {
            // A media link is never offered shaping.
            self.shape_state = ShapeState::Done;
            return;
        }
        if !initiator && self.session.peer_plane() != Some(PLANE_IDENTITY) {
            self.shape_state = ShapeState::Done;
            self.bump("mesh_shape_peer_unshaped");
            return;
        }
        let (back, rx) = mpsc::channel(SHAPE_BACK_CAPACITY);
        *self.shape_slot.lock().await = Some(rx);
        let direct = self.session.peer_destination().is_some_and(|d| {
            matches!(
                self.layer.path_of(self.link, d),
                PathKind::Neighbour | PathKind::Direct
            )
        });
        let keyed = ShapeCmd::Keyed {
            link: self.link,
            peer,
            initiator,
            part_size: self.layer.part_size(self.link),
            direct,
            back,
        };
        if sink.0.send(keyed).await.is_err() {
            self.shape_state = ShapeState::Done;
            self.bump("mesh_shape_no_task");
            return;
        }
        self.shape_state = ShapeState::Negotiating;
        self.shape_hold = true;
        if let Some(bytes) = self.pending_offer.take() {
            self.on_shape_control(bytes).await;
        }
    }

    /// A `CSHO` came in. The shaping task decides, if there is one and this
    /// link is negotiating. A node with shaping off answers an offer `off` at
    /// once, so the dialler is never left waiting; it ignores an answer.
    async fn on_shape_control(&mut self, bytes: Vec<u8>) {
        let initiator = self.session.is_initiator();
        match (self.shape.clone(), self.shape_state) {
            (Some(sink), ShapeState::Negotiating) => {
                let _ = sink
                    .0
                    .send(ShapeCmd::Control {
                        link: self.link,
                        initiator,
                        bytes,
                    })
                    .await;
            }
            (Some(_), ShapeState::Idle) if !initiator => self.pending_offer = Some(bytes),
            _ if !initiator => {
                self.bump("mesh_shape_offer_declined");
                if let Ok(off) = ShapeOffer::off(OfferKind::Answer).encode() {
                    if let Ok(sealed) = self.session.seal_plain(&off) {
                        self.send_checked(sealed).await;
                    }
                }
            }
            _ => self.refuse("mesh_shape_answer_unexpected"),
        }
    }

    /// What the shaping task sent this link.
    async fn on_shape_msg(&mut self, m: ShapeToLink) {
        match m {
            ShapeToLink::Control(bytes) | ShapeToLink::Cell(bytes) => {
                match self.session.seal_plain(&bytes) {
                    Ok(sealed) => self.send_checked(sealed).await,
                    Err(e) => self.send_failed(&e).await,
                }
            }
            ShapeToLink::Release { shaped } => {
                self.shape_hold = false;
                self.shape_state = ShapeState::Done;
                if shaped {
                    self.session.set_shaped(true);
                }
            }
            ShapeToLink::Deliver(frame) => {
                if let Some(tx) = &self.frames_in {
                    let peer = self.session.peer().cloned();
                    if tx.try_send(Inbound { peer, frame }).is_err() {
                        self.refuse("mesh_peer_inbound_backlog");
                        self.layer.close(self.link).await;
                        self.done = true;
                    }
                }
            }
            ShapeToLink::Close(token) => {
                self.refuse(token);
                self.layer.close(self.link).await;
                self.done = true;
            }
        }
    }

    /// Tell the admission core the link is keyed, or that a keyed
    /// unattributed link was attributed.
    fn admit_ready(&mut self, attributed: bool) {
        let Some(g) = &self.gate else { return };
        let link = self.link;
        if !self.adm_keyed {
            self.adm_keyed = true;
            self.adm_attributed = attributed;
            if g.step(|now_ms| AdmitEvent::Keyed {
                link,
                attributed,
                now_ms,
            })
            .contains(&link)
            {
                self.done = true;
            }
        } else if attributed && !self.adm_attributed {
            self.adm_attributed = true;
            g.step(|_| AdmitEvent::Promoted { link });
        }
    }

    async fn ready(&mut self, peer: Option<PeerRef>, out_rx: &mut Option<mpsc::Receiver<Frame>>) {
        if let Some(p) = &peer {
            self.shape_start(p.clone()).await;
        }
        if self.frames_in.is_some() {
            return;
        }
        let (in_tx, in_rx) = mpsc::channel(INBOUND_CAPACITY);
        let (out_tx, rx) = mpsc::channel(OUTBOUND_CAPACITY);
        let (state_tx, state_rx) = watch::channel(self.session.state().clone());
        self.frames_in = Some(in_tx);
        self.state_tx = Some(state_tx);
        // HOOKUP pacer: the link comes up with the profile its layer reports.
        if let Some(p) = self.pacing.clone() {
            let profile = self.layer.link_profile(self.link);
            let now = self.wall.now_ms();
            let up = p
                .pacers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .on_link_up(now, self.link, profile);
            match up {
                Ok(()) => {
                    let (tx, prx) = mpsc::unbounded_channel();
                    p.routes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(self.link, tx);
                    *self.pace_slot.lock().await = Some(prx);
                    self.paced = true;
                }
                Err(e) => self.bump(e.token()),
            }
        }
        let (reason_tx, reason_rx) = watch::channel(self.reason);
        self.reason_tx = Some(reason_tx);
        let (tr_tx, tr_rx) = watch::channel(self.session.transcript());
        self.transcript_tx = Some(tr_tx);
        let (earlier_tx, earlier_rx) = watch::channel(None);
        self.earlier_tx = Some(earlier_tx);
        *out_rx = Some(rx);
        // One media endpoint per link, on the link's shared seal and the
        // session's gate, if the layer carries datagrams.
        let media = match (
            self.layer.datagram_mtu(self.link),
            self.session.shared_seal(),
        ) {
            (Some(_), Some(seal)) => {
                let (port, sink, inbound) = media_endpoint_with_gate(
                    self.link,
                    self.layer.clone(),
                    seal.clone(),
                    MEDIA_IN_CAPACITY,
                    self.session.media_gate(),
                );
                self.sinks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(self.link, sink);
                Some(LinkMedia {
                    port,
                    inbound,
                    seal,
                })
            }
            _ => None,
        };
        // One stream endpoint per link, on the same seal and the same gate.
        let streams = self.session.shared_seal().map(|seal| {
            let (port, sink, inbound) = stream_endpoint(
                self.link,
                self.layer.clone(),
                seal,
                STREAMS_IN_CAPACITY,
                self.session.media_gate(),
            );
            self.stream_sinks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(self.link, sink);
            self.stream_port = Some(port.clone());
            LinkStreams { port, inbound }
        });
        let handed = LinkUp {
            link: self.link,
            peer,
            destination: self.session.peer_destination(),
            initiator: self.session.is_initiator(),
            link_id: self.session.link_id().map(|l| l.0),
            claimed: self.session.claimed_peer().cloned(),
            transcript: tr_rx,
            earlier_transcript: earlier_rx,
            closed: reason_rx,
            frames_in: in_rx,
            frames_out: out_tx,
            state: state_rx,
            media,
            streams,
            plane: self.session.plane(),
        };
        if self.up.send(handed).await.is_err() {
            self.bump("mesh_peer_no_listener");
        }
    }
}

fn route_datagram(sinks: &Sinks, stats: &PeerStats, d: &Datagram) {
    let sink = sinks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&d.link)
        .cloned();
    if sink.is_none() {
        stats.bump_scoped("mesh_peer_datagram_unknown_link", Scope::Link(d.link));
    }
    if let Some(sink) = sink {
        if let MediaOutcome::Dropped(token) = sink.on_datagram(d) {
            // A named drop is a refusal; a shed queue is overload, not one.
            if token == super::media::IN_SHED {
                stats.bump_scoped(token, Scope::Link(d.link));
            } else {
                stats.refuse_scoped(token, Scope::Link(d.link));
            }
        }
    }
}

/// Hand a stream the far end opened to its link, or refuse it. A stream on a
/// link that is not keyed here is refused unread; one whose sealed meta is
/// forged closes its link.
async fn route_stream(
    sinks: &StreamSinks,
    stats: &PeerStats,
    layer: &Arc<dyn LinkLayer>,
    stream: Box<dyn StreamIn>,
) {
    let link = stream.link();
    let sink = sinks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&link)
        .cloned();
    let Some(sink) = sink else {
        stats.refuse_scoped("mesh_peer_stream_unknown_link", Scope::Link(link));
        stream.refuse(super::streams::REFUSED_NOT_READY);
        return;
    };
    match sink.on_stream(stream) {
        StreamOutcome::Delivered => {}
        // A full queue is overload, not a refusal.
        StreamOutcome::Dropped(token) if token == super::streams::IN_SHED => {
            stats.bump_scoped(token, Scope::Link(link));
        }
        StreamOutcome::Dropped(token) => stats.refuse_scoped(token, Scope::Link(link)),
        StreamOutcome::Close(token) => {
            stats.refuse_scoped(token, Scope::Link(link));
            layer.close(link).await;
        }
    }
}

async fn recv_stream(
    rx: &mut Option<mpsc::Receiver<Box<dyn StreamIn>>>,
) -> Option<Box<dyn StreamIn>> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_datagram(rx: &mut Option<mpsc::Receiver<Datagram>>) -> Option<Datagram> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// The next unit the pacer released for this link; never ready while the link
/// is not paced.
async fn pace_recv(
    slot: &tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<PaceBack>>>,
) -> Option<PaceBack> {
    let mut g = slot.lock().await;
    match g.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn shape_recv(
    slot: &tokio::sync::Mutex<Option<mpsc::Receiver<ShapeToLink>>>,
) -> Option<ShapeToLink> {
    let mut g = slot.lock().await;
    match g.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_out(rx: &mut Option<mpsc::Receiver<Frame>>) -> Option<Frame> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "peer/tests.rs"]
mod tests;
