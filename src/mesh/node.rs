//! The mesh runtime: the library's top level.
//!
//! [`Mesh::start`] composes every other module into one running node:
//!
//! * [`peer::run_links`](super::peer) brings each raw link up to a keyed,
//!   sealed link and hands it here;
//! * the dial policy ([`Dialer`]) decides which links to keep, and this module
//!   runs its actions against the link layer;
//! * every attributed link gets a replication task ([`run_peer`]), and the
//!   session it returns is kept to resume on the next link to that peer;
//! * every keyed link's `Request` frames go through the [`RequestDoor`] to the
//!   host's handlers, and its `Response` frames answer the node's own
//!   requests.
//!
//! # Rules
//!
//! 1. **Generic over the link layer.** The runtime holds an
//!    `Arc<dyn LinkLayer>`: the Reticulum layer in production, the in-memory
//!    one in tests.
//! 2. **It reads, it does not publish.** `start` reads this node's own route
//!    from the store. Under [`OwnRoute::Pinned`] it checks the stored route
//!    against what was loaded and refuses to start on any difference, naming
//!    it. With no stored route it refuses (`own_route_pinned_missing`, or
//!    `mesh_node_own_route_missing` under `Publish`). It refuses a route
//!    whose key is not a node key, or that is not a route of this node's key
//!    (`mesh_node_own_route_not_node`, CC 3.3.6.2, CC 3.4.7.3): an agent key
//!    is reached through its node, never by a route of its own (#1082). The
//!    route's statements become the hello set sent to strangers, in the
//!    order the store gave them.
//! 3. **One link per peer** is the dialer's rule; this module only runs its
//!    `CloseLink`.
//! 4. **A request needs a keyed link, not an attributed one.** A new device is
//!    a stranger. [`MeshHandle::request`] dials the target when it has no
//!    link, and closes a link it opened only for the request unless it has
//!    become attributed by then.
//! 5. **No task holds a lock across an await.** Every lock here is a plain
//!    mutex taken for a few statements.
//! 6. **Shutdown is bounded.** [`MeshHandle::shutdown`] signals every task,
//!    waits up to the deadline, then aborts what is left.
//! 7. **Suspend is not shutdown.** [`MeshHandle::suspend`] stops every dial,
//!    round and link and the transport, and keeps the session in memory;
//!    [`MeshHandle::resume`] brings it back. [`MeshHandle::set_load_pressure`]
//!    sheds by the load ladder's tier. See `node/lifecycle.rs`.
//!
//! The Reticulum keys are not reachable through [`LinkLayer`], so the pinned
//! check compares the row id, the transit key and the layer's own destination
//! against the stored route, and takes the Reticulum keys from the route
//! itself.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use rand::RngCore;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::accord::{AccordBudgetConfig, AccordBundles};
use super::admit::AdmitConfig;
use super::budget::MeshCallGauges;
use super::bulk::{BulkBook, Lane, BULK_STATEMENT_KIND, BULK_STATEMENT_V1};
use super::dialer::{DialAction, DialEvent, Dialer, DialerConfig};
use super::driver::{
    accord_frames_of, count_accord_sent, run_peer, AdmittedWake, Clock, Counters, DriverConfig,
    DriverPulse, FinalBook, PeerChannels, RowBook,
};
use super::frame::{
    Frame, SealedScope, Status, MAX_HELLO_LEN, MAX_HELLO_STATEMENTS, RECIPIENT_LEN,
};
use super::gauge::{GateError, GateVerdict, Scope, TelemetryEvent};
use super::kept::{
    KeptSessions, KeptSessionsConfig, ReplicationSessions, Swept, KEPT_SWEEP_EVERY_MS,
    TOKEN_KEPT_EVICTED, TOKEN_KEPT_EXPIRED,
};
use super::keys::{check_pinned, KeyError, NodeLinkKeys, OwnRoute, PinnedView};
use super::late_reader::{LateHost, LateReader, LateReaderConfig};
use super::link::{
    CloseReason, Destination, EgressLost, LinkError, LinkHandle, LinkLayer, PathKind, PeerKeys,
};
use super::mailbox::{Membership, SendOutcome};
use super::media::MediaPort;
use super::metrics::Recorder;
use super::pace::{BudgetReading, EgressPort, PaceSink, PacerTask, PieceGate, Queued};
use super::path_events::{
    PathEvent, PathEventKind, TOKEN_BUDGET_CUT, TOKEN_BUDGET_ENGAGED, TOKEN_BUDGET_LIFTED,
    TOKEN_DIRECT_ACCEPTED, TOKEN_DIRECT_DOWN, TOKEN_DIRECT_PROPOSED, TOKEN_DIRECT_UP,
};
use super::peer::PaceRoutes;
use super::peer::{
    run_links_full, Inbound, LinkMedia, LinkNote, LinkState, LinkUp, NodeIdentity, PeerStats,
    RunOptions, SessionConfig,
};
use super::peer::{PlaneClaims, ShapeCmd, ShapeToLink, PLANE_MEDIA};
use super::person_rows::{
    self as prow, OfferBook, OfferFeed, PersonFetch, PersonRowsHandler, WireCursor,
    PERSON_ROWS_KIND,
};
use super::planes::{MediaHeld, MediaTable, MediaVerdict};
use super::pressure::{
    GuardedLayer, TOKEN_BULK_DIAL_HELD, TOKEN_DIAL_ABANDONED, TOKEN_LINK_CLOSED_SUSPENDED,
};
use super::replicate::{LanePolicy, PeerSession};
use super::request::{
    Outcome, PendingRequests, ProofVerifier, RequestDecision, RequestDoor, RequestDoorConfig,
    StartError, DEFAULT_ASK_TIMEOUT_MS,
};
use super::shape::book::{PeerFacts, ShapingPolicy};
use super::strangers::{
    Limit, LinkGate, StrangerGate, StrangerRowsConfig, StrangerRowsReading, Why,
};
use super::wire::accord_budget::AccordBudgetHook;
use super::wire::anchor::{
    AnchorConfig, CodeAnchors, CodeDialNotice, DialError, Dialled, DEFAULT_MAX_DIALS,
    DEFAULT_OWNER_WAIT_MS,
};
use super::wire::blob::{
    unit_frame, BlobHub, BlobWire, BlobWireConfig, Blobs, CountFn as BlobCountFn,
};
use super::wire::call::{CallLinkInput, CallWire, CallWireConfig};
use super::wire::call::{MediaLinks, RosterState};
use super::wire::direct::{CountFn, DirectNotice, DirectWire, DirectWireConfig};
use super::wire::hidden::{HeldKey, Hidden, HiddenReport, HiddenResolve};
use super::wire::mailbox::{
    MailHost, MailInput, MailWire, SenderOf as MailSenderOf, MAIL_CONSUMER,
};
#[cfg(feature = "rooms-mls")]
use super::wire::mls::{
    KeyPackageOut, MlsOut, MlsSeat, MlsWire, MlsWireConfig, MlsWireError, RosterNote,
};
use super::wire::onion::{
    exit as onion_exit, fetch_relays as fetch_onion_relays, AnonymousRefusal, OnionConfig, OnionIn,
    OnionOut, OnionWire, TierInput,
};
use super::wire::pacer::{LinkPacers, PacerConfig, PacerStats};
use super::wire::pairing::{PairingBook, PairingCode, PairingConfig, PairingError, PairingEvent};
use super::wire::rooms::{RoomsOut, RoomsWire, RoomsWireConfig};
use super::wire::shaper::{
    RowFacts, RowLane, SeedFn as ShapeSeedFn, ShapeInput, ShapeOut, ShapeWire,
};
use crate::blob::wire::piece_max as blob_piece_max;
use crate::blob::{LinkFacts, RoomRef};
use crate::onion::carriage::Carry;
use crate::onion::hop_key::OwnHopKey;
use crate::onion::liveness::LivenessEvidence;
use crate::rooms::store::RoomStateStore;
use crate::store_port::{
    ContactCode, MayShow, NodeAtAnswer, PeerRef, PortError, PutOutcome, RouteAnswer, RowId,
    StatementId, StorePort, TransitKey, WaitKind,
};
use crate::transport::lifecycle::{Lifecycle, Task};

/// Count: a frame for replication was dropped because its task is behind.
pub const TOKEN_REPL_BACKLOG: &str = "mesh_node_repl_backlog";
/// Count: a frame no registered consumer takes and replication does not own.
pub const TOKEN_NO_CONSUMER: &str = "mesh_peer_no_consumer";
/// Count: a consumer's queue was full and the frame was dropped.
pub const TOKEN_CONSUMER_FULL: &str = "mesh_node_consumer_full";
/// Count: a replication frame arrived on a link that is not attributed.
pub const TOKEN_REPL_UNATTRIBUTED: &str = "mesh_node_repl_unattributed";
/// Count: an attributed-link event was dropped because its queue was full.
pub const TOKEN_LINKS_DROPPED: &str = "mesh_node_links_dropped";
/// The replication tokens that are refusals: the session turned a frame or a
/// row away. Everything else it counts is progress. Exact names, not a
/// pattern.
const REPLICATION_REFUSALS: &[&str] = &[
    super::replicate::TOKEN_ROW_UNSOLICITED,
    super::replicate::TOKEN_ROW_REFUSED,
    super::replicate::TOKEN_ROW_HEADER_VARIANT,
    super::replicate::TOKEN_HAVE_DROPPED,
    super::replicate::TOKEN_SERVE_OVERFLOW,
    super::replicate::TOKEN_SERVE_TOO_LARGE,
];
/// Count: a connection of this node to another had been lost and is back.
pub const TOKEN_CARRIER_BACK: &str = "mesh_node_carrier_back";
/// Count: own audio packets a full queue in the link layer refused: they are
/// lost.
pub const TOKEN_EGRESS_REFUSED_AUDIO: &str = "mesh_egress_refused_audio";
/// Count: own video packets a full queue in the link layer refused: they are
/// lost, and the frame with them.
pub const TOKEN_EGRESS_REFUSED_VIDEO: &str = "mesh_egress_refused_video";
/// Count: own packets of any other class refused there; they are sent again.
pub const TOKEN_EGRESS_REFUSED_OTHER: &str = "mesh_egress_refused_other";
/// Count: own audio and video packets that grew too old in a queue there.
pub const TOKEN_EGRESS_AGED_MEDIA: &str = "mesh_egress_aged_media";
/// Media datagrams that came and were dropped, for this node's queue was full.
pub const TOKEN_INGRESS_SHED: &str = "mesh_ingress_datagram_shed";
/// Media datagrams that came on a link this node does not hold.
pub const TOKEN_INGRESS_UNKNOWN: &str = "mesh_ingress_datagram_unknown_link";
/// Data that came and was dropped, for the transport's queue to this node was
/// full.
pub const TOKEN_INGRESS_EVENTS: &str = "mesh_ingress_transport_queue_full";
/// Link requests that came and were not answered, for their source (an IPv4
/// address or an IPv6 /64) had had its answers for the window. No key was
/// made for them.
pub const TOKEN_REQUEST_OVER_SOURCE: &str = "mesh_link_request_over_source";
/// Link requests without an address that came and were not answered, for
/// their interface had had its answers for the window.
pub const TOKEN_REQUEST_OVER_INTERFACE: &str = "mesh_link_request_over_interface";
/// Count: a link was attributed and the dial policy ordered it closed, so no
/// replication session was started on it.
pub const TOKEN_REPL_SKIPPED: &str = "mesh_node_repl_skipped";
/// Count: a replication task started on an attributed link.
pub const TOKEN_REPL_STARTED: &str = "mesh_node_repl_started";
/// Count: a replication task ended.
pub const TOKEN_REPL_ENDED: &str = "mesh_node_repl_ended";
/// Count: a link was handed up and dropped because the node is shutting down.
pub const TOKEN_LINK_DROPPED: &str = "mesh_node_link_dropped";
/// Count: a response could not be queued on its link.
pub const TOKEN_RESPONSE_DROPPED: &str = "mesh_node_response_dropped";
/// Count: a handler's answer broke a frame limit and was replaced.
pub const TOKEN_ANSWER_TOO_LARGE: &str = "mesh_node_answer_too_large";
/// Count: an announce the layer refused.
pub const TOKEN_ANNOUNCE_FAILED: &str = "mesh_node_announce_failed";
/// Count: an announce a suspend cut off or found the gate closed. Not a
/// failure: `resume` announces again.
pub const TOKEN_ANNOUNCE_ABANDONED: &str = "mesh_node_announce_abandoned";
/// Count: the dial policy started a dial.
pub const TOKEN_DIAL_STARTED: &str = "mesh_node_dial_started";
/// Count: a dial failed.
pub const TOKEN_DIAL_FAILED: &str = "mesh_node_dial_failed";
/// Count: a dial started to a preferred destination (the host's own list).
pub const TOKEN_DIAL_PREFERRED: &str = "mesh_node_dial_preferred";
/// Count: a dial started to a destination the host wants (`want_peer`).
pub const TOKEN_DIAL_WANTED: &str = "mesh_node_dial_wanted";
/// Count: a dial started to a destination that was only heard announcing.
pub const TOKEN_DIAL_HEARD_ANNOUNCE: &str = "mesh_node_dial_heard_announce";
/// Count: a dial started to a destination the dial policy no longer knows.
pub const TOKEN_DIAL_UNKNOWN: &str = "mesh_node_dial_unknown";
/// Count: a dial started to a destination whose last dial failed (counted
/// beside its class).
pub const TOKEN_DIAL_REDIAL: &str = "mesh_node_dial_redial";
/// The name a request is refused with when no handler holds its kind.
pub const NO_HANDLER: &str = "no_handler";

const DIAL_TICK_MS: u64 = 100;
/// Longest wait between two looks at the held destinations after store
/// changes: at most `seen_cap` route reads per interval.
const HELD_RECHECK_MS: u64 = 1_000;
const REPL_CHANNEL: usize = 256;
const LINKS_QUEUE: usize = 64;
const PAIRING_QUEUE: usize = 64;
const ROOMS_QUEUE: usize = 64;
/// What the MLS runtime tells the host, queued (what a full queue does not
/// take is held for a later round; see `tell_owed`).
#[cfg(feature = "rooms-mls")]
const MLS_QUEUE: usize = 64;
/// How often the MLS runtime looks for a duty whose time has come with no
/// store change (patience clock: the removal window is 2 s).
#[cfg(feature = "rooms-mls")]
const MLS_TIMER_MS: u64 = 250;
/// The least time between two MLS read rounds: admissions inside it are read
/// by one round.
#[cfg(feature = "rooms-mls")]
const MLS_READ_GAP_MS: u64 = 250;
/// The most MLS events held for a host whose queue is full.
#[cfg(feature = "rooms-mls")]
const MLS_EVENTS_OWED_MAX: usize = 1_024;
/// Refusal token: a device join arrived and the host never took the pairing
/// events, so nobody can confirm it.
pub const TOKEN_PAIRING_NO_LISTENER: &str = "mesh_pairing_no_listener";

/// Refusal token: a device join arrived on a link with no pairing code (the
/// handshake named no peer), so there is nothing to match.
pub const TOKEN_PAIRING_NO_CODE: &str = "mesh_pairing_no_code";

/// Refusal token: a join, or any request on a link that shows a pairing code,
/// was signed by a key other than the one the link's handshake named (the key
/// the code is computed from). It is refused, the link's code is withdrawn,
/// and nothing the code held or had decided is released.
pub const TOKEN_PAIRING_SIGNER_NOT_CLAIMED: &str = "mesh_pairing_signer_not_claimed";
/// A replication row arrived on a link, counted under the link: which link
/// carried rows is the question it answers.
pub const TOKEN_LINK_ROW_IN: &str = "mesh_node_link_row_in";

/// The one request kind the pairing hold applies to: the device-join request
/// (opaque kind 2, CC 3.2). Every other kind goes to its handler as before.
pub const JOIN_REQUEST_KIND: u32 = 2;
const MAIL_CMDS: usize = 256;
/// Whether the shaper is handed each row's family and size, so the kernel's
/// plane rule runs on what rides a shaped link. ON: a bulk sender exists
/// ([`BULK_REPL_LIVE`]). It takes effect only where both ends offer shaping and
/// the bulk statement was answered `Ok`; every other pair behaves as 47.0.0
/// did, except that a file over 16 KiB toward a shaped-only end, or over 64 KiB
/// toward a peer with no bulk link, is refused by name. `WireConfig::row_facts`
/// overrides it.
pub const ROW_FACTS_LIVE: bool = true;

/// Whether a replication session runs on the bulk link to each offering peer
/// that carries it (see [`super::bulk`]). ON; `WireConfig::bulk_repl`
/// overrides it. A shaped-only node refuses the bulk statement by name.
pub const BULK_REPL_LIVE: bool = true;

/// Frames a bulk link may hold for its replication session before the link
/// task waits.
const BULK_INBOUND: usize = 64;
/// Replication frames a bulk link's task holds for a bulk session that is
/// behind, so that a call's messages on the same link do not wait for it.
const BULK_HELD_MAX: usize = 256;
/// A bulk replication session started on a bulk link.
pub const TOKEN_BULK_REPL_STARTED: &str = "mesh_bulk_repl_started";
/// Rows the bulk session served (they crossed the bulk link, not the shaped one).
pub const TOKEN_BULK_ROW_SERVED: &str = "mesh_bulk_row_served";
/// A bulk replication session ended (its link closed).
pub const TOKEN_BULK_REPL_ENDED: &str = "mesh_bulk_repl_ended";

/// The default most provisional media links held at once.
pub const MEDIA_PROVISIONAL_MAX: usize = 8;
const ONION_QUEUE: usize = 256;
/// How often the relay set is read again.
const ONION_FETCH_EVERY: Duration = Duration::from_secs(30);
/// Accord items one link may have waiting for its worker (the window's own
/// bound is smaller).
const ACCORD_INTAKE_QUEUE: usize = 256;
/// Count: an accord row came to its turn after its link had closed, and was not kept. The peer
/// hands the set over again on its next link.
const TOKEN_ACCORD_LINK_GONE: &str = "mesh_accord_link_gone";
/// How often an accord item the store's door is waiting on is tried again.
const ACCORD_RETRY: Duration = Duration::from_millis(500);
/// How long after an accord row is taken the node's planes are told: the rest
/// of the set is in by then, and is told of with it.
const ACCORD_TELL: Duration = Duration::from_millis(250);
/// Timed passes before an item still waiting is dropped, counted.
const ACCORD_RETRY_PASSES: u32 = 20;
/// Frames other senders may queue on a link behind its accord set.
const OUTBOUND_GATE: usize = 256;
const SHAPE_CMDS: usize = 1_024;
const SHAPE_PENDING_MAX: usize = 1_024;
const MAIL_LIVE_EVERY: Duration = Duration::from_secs(1);
const CALL_RETRY: Duration = Duration::from_secs(2);
/// A dial this recent makes a link to the same destination a possible
/// crossing (the handshake deadline).
const CROSSING_WINDOW: Duration = Duration::from_secs(15);

/// Signs a request's proof preimage with the node key. It may take its time (a hardware
/// signer that waits for its user): the node calls it on a thread made for waiting
/// (`signed_apart`), never on one that runs the node's tasks.
pub trait RequestSigner: Send + Sync {
    /// Sign `preimage`.
    ///
    /// # Errors
    /// A stable lowercase token naming why the signer refused.
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str>;
}

/// The request `id` signed over `transcript`, on a thread of its own and under no lock. A
/// signer that waits on a thread of the runtime takes with it what that thread was to do
/// next, and no other thread may be left to run the clock: the whole node stood still until
/// the signature was made (#1173).
async fn signed_apart(
    sh: &Shared,
    id: [u8; 16],
    kind: u32,
    recipient_kid: [u8; 32],
    payload: Vec<u8>,
    transcript: [u8; 32],
) -> Result<Frame, super::request::StartError> {
    let (signer, record) = (Arc::clone(&sh.signer), Arc::clone(&sh.own_key_record));
    let verifier = Arc::clone(&sh.verifier);
    let made = tokio::task::spawn_blocking(move || {
        let (own, mut doubt) = (Arc::clone(&record), None);
        let frame = super::request::PendingRequests::signed_again(
            id,
            kind,
            &recipient_kid,
            record,
            payload,
            &transcript,
            |pre| {
                let proof = signer.sign(pre)?;
                doubt = verifier.verify(&own, pre, &proof).err();
                Ok(proof)
            },
        );
        (frame, doubt)
    });
    let failed = Err(super::request::StartError::Sign("signer_failed"));
    let (frame, doubt) = made.await.unwrap_or((failed, None));
    if let Some(why) = doubt {
        doubt_own_proof(sh, kind, why);
    }
    frame
}

/// Count: this node's own check refuses a proof this node has made.
pub const TOKEN_OWN_PROOF: &str = "mesh_request_own_proof_refused";

/// This node's own check refuses its proof, so every other will: the key record it sends
/// along is not the one of its key, or not valid. The far end says nothing of it, and links
/// come up all the same, for the handshake does not use that record (#1279). It is sent for
/// all that: another version may know better.
fn doubt_own_proof(sh: &Shared, kind: u32, why: &'static str) {
    sh.rec.count(TOKEN_OWN_PROOF, Scope::Node);
    let n = sh.own_proofs_refused.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        tracing::warn!(
            kind = format_args!("{kind:#x}"),
            why,
            count = n,
            "mesh node: this node's own proof does not hold: nobody will answer what it asks"
        );
    }
}

/// A request the door admitted, as the host's handler sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingRequest {
    /// The link it arrived on.
    pub link: LinkHandle,
    /// The peer the link is attributed to; `None` for a stranger.
    pub peer: Option<PeerRef>,
    /// The request id.
    pub request_id: [u8; 16],
    /// The kind of request.
    pub kind: u32,
    /// The sender's key id, as the verifier returned it.
    pub sender_key_id: String,
    /// The sender's key record statement.
    pub key_record: Arc<[u8]>,
    /// The opaque payload.
    pub payload: Vec<u8>,
}

/// The host's handler for one kind of request.
#[async_trait]
pub trait RequestHandler: Send + Sync {
    /// Answer one request. The status and payload go back as the `Response`.
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>);
}

/// The settings of the cores wired into the runtime under `mesh::wire`. Every
/// field has a default that matches what each core's `RUNTIME HOOKUP` block
/// names, so a host that sets nothing gets the documented behaviour.
pub struct WireConfig {
    /// The node-wide budget for accord intake from links that are not
    /// attributed ([`wire::accord_budget`](super::wire::accord_budget)).
    pub accord_budget: AccordBudgetConfig,
    /// The direct-link wire's settings. ON by default (NAT traversal): a
    /// forwarded, attributed link is proposed on. With no facilitator (the
    /// layer cannot propose) a proposal is refused by the layer and counted
    /// `direct_propose_refused`, never an error; when the store cannot say who
    /// may be shown an address (`Unavailable`) the core reads a wait, proposes
    /// nothing and answers a request `NotYet`, counted
    /// `direct_request_not_yet`. `None` (the host turns it off) keeps the
    /// layer's own refusal of an unanswered proposal
    /// ([`wire::direct`](super::wire::direct)).
    pub direct: Option<DirectWireConfig>,
    /// The pairing code's settings ([`wire::pairing`](super::wire::pairing)).
    pub pairing: PairingConfig,
    /// How long a code dial waits for the owner's rows, in milliseconds
    /// ([`wire::anchor`](super::wire::anchor)).
    pub code_dial_owner_wait_ms: u64,
    /// Most code dials kept at once.
    pub code_dials_max: usize,
    /// Hidden groups, built by the host. `None` (and `enabled: false`) is off
    /// ([`wire::hidden`](super::wire::hidden)).
    pub hidden: Option<Arc<Hidden>>,
    /// The pacer and the budget ([`wire::pacer`](super::wire::pacer)).
    pub pacer: PacerConfig,
    /// The sealed key-value door room keys live in. `None`: no rooms wire.
    /// There is no store verb for it: the adapter implements the trait over
    /// the engine's sealed state.
    pub room_state: Option<Arc<dyn RoomStateStore>>,
    /// The rooms wire's limits.
    pub rooms: RoomsWireConfig,
    /// The MLS runtime ([`wire::mls`](super::wire::mls)): the room groups,
    /// their Commits, Welcomes, leaves and KeyPackages. `None`: no MLS. It
    /// rides `room_state` (the groups' sealed state); without it, no MLS.
    #[cfg(feature = "rooms-mls")]
    pub mls: Option<MlsWireConfig>,
    /// The blob plane. `None`: blob frames are counted and dropped
    /// ([`wire::blob`](super::wire::blob)).
    pub blob: Option<BlobWireConfig>,
    /// The call. `None`: no call ([`wire::call`](super::wire::call)).
    pub call: Option<CallWireConfig>,
    /// Calls ride their own media-plane link beside the identity link (ON by
    /// default): one rule, one path. The call asks for a link to each peer
    /// it needs and the link closes after an idle bound once no call does.
    /// OFF: the call rides the identity links it is handed, as before. A peer
    /// that cannot open a media link (a v1 link-open) is called over its
    /// identity link when that link is not shaped, else the call waits, named.
    pub media_plane: bool,
    /// Most media links a node keeps for peers while no call that names them
    /// is running (one per peer, each earned by an attributed identity link and
    /// closed after the idle bound if no call claims it).
    pub media_provisional_max: usize,
    /// Hand the shaper each row's family and size (see [`ROW_FACTS_LIVE`]).
    pub row_facts: bool,
    /// Run replication on the bulk link to offering peers that carry it (see
    /// [`BULK_REPL_LIVE`]).
    pub bulk_repl: bool,
    /// Whether this node reads sealed streams (see [`streams`]).
    pub streams: streams::Streams,
    /// What this node's uplink takes, in bits a second, where the host knows
    /// it: a server is told its line. The link layer is then given that, less
    /// five in a hundred, as the rate for everything the node sends, from the
    /// start and for good. `None`: the rate is the pacer's, once its budget
    /// is in force (see `Shared::set_uplink`).
    pub uplink_bps: Option<u64>,
    /// How long a person fetch waits before it asks again after a page was
    /// refused or answered `Busy`, in milliseconds. Default: the door's
    /// window ([`prow::PERSON_ROWS_PACE_MS`]).
    pub person_pace_ms: u64,
    /// The host's side of the mailbox: delivery, outcomes, who may carry.
    /// `None`: deliveries are counted and nothing more, and the preferred
    /// peers are the only forwarders.
    pub mail_host: Option<Arc<dyn MailHost>>,
    /// The late reader: rows held bare whose disclosure set this node may now
    /// read are asked for again, bounded (see [`super::late_reader`]). `None`
    /// turns it off.
    pub late_reader: Option<LateReaderConfig>,
    /// The bounds on replication sessions kept for peers whose link ended
    /// ([`super::kept`]): a count per lane and an idle expiry.
    pub kept_sessions: KeptSessionsConfig,
    /// The limit on what strangers leave in the store
    /// ([`super::strangers`]). Its size follows the device class.
    pub stranger_rows: StrangerRowsConfig,
    /// Which bundles go in a link's accord set. Default: the root only
    /// ([`AccordBundles::FirstOnly`]); a successor reaches nodes with the
    /// host's release.
    pub accord_bundles: AccordBundles,
    /// The serve seats the host names (every serve node of the trust root it
    /// holds), for the shaper: a link to one of them takes a seat slot when
    /// this node is a seat. Joined with the store's seats in force; change it
    /// later with [`MeshHandle::set_serve_seats`](crate::mesh::node::MeshHandle::set_serve_seats).
    pub serve_seats: Vec<PeerRef>,
}

impl Default for WireConfig {
    fn default() -> Self {
        Self {
            accord_budget: AccordBudgetConfig::default(),
            direct: Some(DirectWireConfig::default()),
            pairing: PairingConfig::default(),
            code_dial_owner_wait_ms: DEFAULT_OWNER_WAIT_MS,
            code_dials_max: DEFAULT_MAX_DIALS,
            hidden: None,
            pacer: PacerConfig::default(),
            room_state: None,
            rooms: RoomsWireConfig::default(),
            #[cfg(feature = "rooms-mls")]
            mls: None,
            blob: None,
            call: None,
            media_plane: true,
            media_provisional_max: MEDIA_PROVISIONAL_MAX,
            row_facts: ROW_FACTS_LIVE,
            bulk_repl: BULK_REPL_LIVE,
            streams: streams::Streams::Read,
            uplink_bps: None,
            person_pace_ms: prow::PERSON_ROWS_PACE_MS,
            mail_host: None,
            late_reader: Some(LateReaderConfig::default()),
            kept_sessions: KeptSessionsConfig::default(),
            stranger_rows: StrangerRowsConfig::default(),
            accord_bundles: AccordBundles::default(),
            serve_seats: Vec::new(),
        }
    }
}

/// Everything [`Mesh::start`] needs.
pub struct MeshConfig {
    /// The store.
    pub store: Arc<dyn StorePort>,
    /// The link layer: Reticulum in production, in-memory in tests.
    pub layer: Arc<dyn LinkLayer>,
    /// This node's identity reference.
    pub me: PeerRef,
    /// This node's 32-byte key thumbprint: the recipient every join request
    /// to it must name.
    pub own_kid: [u8; 32],
    /// This node's static link keys.
    pub link_keys: NodeLinkKeys,
    /// Bootstrap and seat destinations.
    pub prefer: Vec<[u8; 16]>,
    /// The dial policy's limits. `prefer` is added to its own list.
    pub dialer: DialerConfig,
    /// The replication driver's settings.
    pub driver: DriverConfig,
    /// The link bring-up's settings.
    pub session: SessionConfig,
    /// The request door's limits.
    pub request_door: RequestDoorConfig,
    /// The node-wide admission limits for link bring-up.
    pub admit: AdmitConfig,
    /// The wired cores' settings, one field each (see [`WireConfig`]).
    pub wire: WireConfig,
    /// Signs this node's requests.
    pub signer: Arc<dyn RequestSigner>,
    /// Checks the proof of requests this node receives.
    pub verifier: Arc<dyn ProofVerifier + Send + Sync>,
    /// This node's key record statement, sent with its requests.
    pub own_key_record: Arc<[u8]>,
    /// The time source.
    pub clock: Arc<dyn Clock>,
    /// The link layer's idle timeout, when it has one (the Reticulum layer
    /// does; the in-memory one does not). A link carrying nothing for this
    /// long is reaped, so it must exceed replication's longest quiet
    /// interval: [`Mesh::start`] refuses a layer whose bound is shorter
    /// ([`MeshError::IdleTimeoutTooShort`]), since a quiet healthy link would
    /// be reaped and redialled every cycle.
    pub layer_idle_timeout: Option<Duration>,
    /// True for an announced node, which hands its hello set to any dialler
    /// as a plain `Hello`. False for an unannounced node (its route is for
    /// its owner's devices): it keys only a dialler that holds its route.
    pub announced: bool,
    /// The host holds an owner binding for this node (not the same as
    /// `announced`): an owned node holds mail for others unless it opts out;
    /// an unowned node never does.
    pub owned: bool,
    /// An owned node's opt-out from holding mail.
    pub mail_opt_out: bool,
    /// The shaping policy. `None` (the default in 47.0): no shaper is built,
    /// no `CSHO` is sent, every link runs unshaped, and link-open is
    /// unchanged (no plane byte is needed while off). `Some` turns shaping on
    /// for every identity link to a peer that is shaping too. With shaping on,
    /// calls to a peer over a shaped link are refused; A/V on a separate
    /// unshaped link comes in a later release.
    pub shaping: Option<ShapingPolicy>,
    /// The anonymous tier on this node: relaying (when it holds a valid hop
    /// key, [`NodeLinkKeys::onion_hop`]) and, only in anonymous mode, sending.
    /// `None`: no relaying, no sending, and a `CONP` frame is refused by name.
    pub onion: Option<OnionConfig>,
}

/// [`MeshError::OwnRouteNotNode`]: this node's key is not a node key.
pub const OWN_KEY_NOT_A_NODE: &str = "own_key_not_a_node";
/// [`MeshError::OwnRouteNotNode`]: the own route is a route of another key.
pub const OWN_ROUTE_OF_ANOTHER_KEY: &str = "own_route_of_another_key";
/// Count: the node started while the store could not yet say whether its
/// key is a node key (#1082). Only the two certain answers refuse a start; a
/// wait starts, is counted once and is logged once.
pub const TOKEN_OWN_KEY_TYPE_WAITING: &str = "mesh_node_own_key_type_waiting";

/// Every refusal of the runtime. [`Self::token`] is the telemetry name.
#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    /// The static link key could not be resolved.
    #[error("mesh node: link key: {0}")]
    Key(#[from] KeyError),
    /// The store failed.
    #[error("mesh node: store: {0}")]
    Store(#[from] PortError),
    /// No own route is stored under `Publish`.
    #[error("mesh node: no own route in the store")]
    OwnRouteMissing,
    /// The own route waits on something the store does not hold yet. The
    /// start fails; the host tells this from a missing route by the token
    /// and count.
    #[error("mesh node: own route waits ({} on {})", .0.token, .0.count)]
    OwnRouteWaiting(crate::store_port::RouteWait),
    /// Several rows contest the own route (the count); none is usable.
    #[error("mesh node: own route is contested by {0} rows")]
    OwnRouteContested(usize),
    /// The own hello set (the statements a stranger needs to admit the own
    /// route) is over the frame's bounds. Never truncated: the start fails.
    #[error("mesh node: own hello set is over the hello bounds")]
    OwnHelloSetOverBound,
    /// A pinned own route does not match what was loaded. The token names it.
    #[error("mesh node: pinned own route mismatch: {0}")]
    PinnedMismatch(&'static str),
    /// The own route is not a node's (#1082): `me` is not a node key (an
    /// agent's key, say, in a split home), or the route is a route of another
    /// key. Only node keys are transit identities (CC 3.3.6.2, CC 3.4.7.3).
    /// The words name which.
    #[error("mesh node: own route is not a node's: {0}")]
    OwnRouteNotNode(&'static str),
    /// The link layer's events were already taken.
    #[error("mesh node: link layer events already taken")]
    EventsTaken,
    /// The dial failed.
    #[error("mesh node: dial failed: {0}")]
    Dial(LinkError),
    /// No keyed link to the target came up in time.
    #[error("mesh node: no keyed link to the target")]
    NoLink,
    /// The peer on the link to the target is not the recipient named: the far end would
    /// refuse the proof, however often it is asked, and say nothing (#1279).
    #[error("mesh node: the node there is not the recipient named")]
    OtherRecipient,
    /// The request could not be built.
    #[error("mesh node: request refused: {0}")]
    Request(StartError),
    /// The link refused to carry the request.
    #[error("mesh node: request could not be sent")]
    SendFailed,
    /// No response came in time.
    #[error("mesh node: request timed out")]
    Timeout,
    /// The node is shutting down.
    #[error("mesh node: shutting down")]
    Shutdown,
    /// The rooms' sealed key state could not be opened.
    #[error("mesh node: room state could not be opened: {0}")]
    RoomsOpen(String),
    /// The node's onion hop key is not a valid hop key (it must be its own
    /// X-Wing key, different from the transit key).
    #[error("mesh node: the onion hop key is not valid")]
    OnionHopKey,
    /// The layer's idle timeout does not cover replication's longest quiet
    /// interval.
    #[error("mesh node: the layer's idle timeout is shorter than replication's quiet interval")]
    IdleTimeoutTooShort,
    /// A consumer of that name is registered.
    #[error("mesh node: consumer already registered")]
    ConsumerExists,
    /// A person rows request was refused by name, or answered in a shape that
    /// is not one.
    #[error("mesh node: person rows: {0}")]
    PersonRows(String),
}

impl MeshError {
    /// The stable telemetry token.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::Key(e) => e.token(),
            Self::Store(_) => "mesh_node_store",
            Self::OwnRouteMissing => "mesh_node_own_route_missing",
            Self::OwnRouteWaiting(_) => "mesh_node_own_route_waiting",
            Self::OwnHelloSetOverBound => "mesh_node_own_hello_over_bound",
            Self::OwnRouteContested(_) => "mesh_node_own_route_contested",
            Self::PinnedMismatch(t) => t,
            Self::OwnRouteNotNode(_) => "mesh_node_own_route_not_node",
            Self::EventsTaken => "mesh_node_events_taken",
            Self::Dial(e) => e.token(),
            Self::NoLink => "mesh_node_no_link",
            Self::OtherRecipient => TOKEN_OTHER_RECIPIENT,
            Self::Request(_) => "mesh_node_request_refused",
            Self::SendFailed => "mesh_node_send_failed",
            Self::Timeout => "mesh_node_timeout",
            Self::Shutdown => "mesh_node_shutdown",
            Self::RoomsOpen(_) => "mesh_node_rooms_open",
            Self::OnionHopKey => "mesh_node_onion_hop_key",
            Self::ConsumerExists => "mesh_node_consumer_exists",
            Self::IdleTimeoutTooShort => "mesh_node_idle_timeout_too_short",
            Self::PersonRows(_) => "mesh_node_person_rows",
        }
    }
}

/// What a consumer does when its queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    /// Drop the frame and count `mesh_node_consumer_full`.
    Drop,
    /// Drop it, count it, and close the link it came on.
    CloseLink,
}

/// A consumer of inbound frames, registered with
/// [`MeshHandle::register_consumer`]. Replication is built in and takes the
/// frames no registered consumer accepts (`Have`, `Want`, `Row`, `Miss`);
/// every other frame no consumer accepts is counted `mesh_peer_no_consumer`
/// and dropped.
#[derive(Debug, Clone, Copy)]
pub struct ConsumerSpec {
    /// A unique name.
    pub name: &'static str,
    /// Whether this consumer takes a frame.
    pub accepts: fn(&Frame) -> bool,
    /// Frames it may have queued.
    pub capacity: usize,
    /// What a full queue does. A consumer never stalls another.
    pub when_full: WhenFull,
}

/// One frame routed to a consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routed {
    /// The link it arrived on.
    pub link: LinkHandle,
    /// The attributed peer; `None` on a link that is not attributed.
    pub peer: Option<PeerRef>,
    /// The frame.
    pub frame: Frame,
}

struct Consumer {
    spec: ConsumerSpec,
    tx: mpsc::Sender<Routed>,
}

/// An attributed link, as the call side and other adapters see it.
#[derive(Debug)]
pub struct AttributedLink {
    /// The peer.
    pub peer: PeerRef,
    /// The link.
    pub link: LinkHandle,
    /// The id both ends derived for the link.
    pub link_id: Option<[u8; 16]>,
    /// The peer's destination hash, if known.
    pub destination: Option<[u8; 16]>,
    /// True when this node dialled the link.
    pub initiator: bool,
    /// Where the link's packets travel now.
    pub path: PathKind,
    /// Frames to seal and send on this link.
    pub frames_out: mpsc::Sender<Frame>,
    /// The media endpoint, with the shared seal for hop keys and the phase
    /// watch. Handed over once, here.
    pub media: Option<LinkMedia>,
}

/// An event of [`MeshHandle::links`].
#[derive(Debug)]
pub enum LinkOut {
    /// A link became attributed.
    Up(Box<AttributedLink>),
    /// An attributed link closed.
    Down {
        /// The peer.
        peer: PeerRef,
        /// The link.
        link: LinkHandle,
    },
}

/// One link, as [`MeshHandle::peers`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// The attributed peer, if there is one.
    pub peer: Option<PeerRef>,
    /// The peer's destination hash, if known.
    pub destination: Option<[u8; 16]>,
    /// The link.
    pub link: LinkHandle,
    /// Where the link is.
    pub state: LinkState,
    /// The clock reading when the link was handed up.
    pub since_ms: u64,
}

struct LinkInfo {
    destination: Option<[u8; 16]>,
    /// The peer the handshake named: a claim, for the pairing code only.
    claimed: Option<PeerRef>,
    state: LinkState,
    since_ms: u64,
    out: mpsc::Sender<Frame>,
    transcript: watch::Receiver<Option<[u8; 32]>>,
    /// The transcript before the link's promotion, once promoted.
    earlier_transcript: watch::Receiver<Option<[u8; 32]>>,
    /// The plane the link was opened for (0 identity, 1 media).
    plane: u8,
    /// Whether this node dialled it.
    initiator: bool,
    /// Where it was keyed here, in [`Inner::link_order`].
    keyed_at: u64,
    /// Where the far end's replication session was first heard on it (its
    /// policy kept the link), in [`Inner::link_order`].
    far_kept_at: Option<u64>,
    /// The last request looked at on it was one of this peer, which this node refuses, as
    /// it was when last looked at (ms):
    /// what the request door answers by itself (`Busy`, an answer kept) is not
    /// sent either.
    refused: Option<(PeerRef, u64)>,
}

/// A person fetch for one (target, identity): under way, or done at a time.
#[derive(Debug, Clone, Copy)]
enum PersonMark {
    InFlight,
    DoneAt(u64),
}

/// Clears a fetch's `InFlight` mark when the fetch ends without completing,
/// including when its future is dropped.
struct PersonMarkGuard<'a> {
    sh: &'a Shared,
    key: Option<([u8; 16], String)>,
}

impl PersonMarkGuard<'_> {
    /// The fetch completed: the mark becomes `DoneAt(now)`.
    fn done(&mut self, now: u64) {
        if let Some(key) = self.key.take() {
            self.sh
                .person_fetches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, PersonMark::DoneAt(now));
        }
    }
}

impl Drop for PersonMarkGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.sh
                .person_fetches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&key);
        }
    }
}

impl Shared {
    /// The turn this node's person fetches to `target` take one at a time.
    fn person_turn(&self, target: [u8; 16]) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.person_turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(target)
                .or_default(),
        )
    }

    /// Drop the turns no fetch holds or waits on, so the map stays as small
    /// as the fetches under way.
    fn forget_idle_person_turns(&self) {
        self.person_turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, t| Arc::strong_count(t) > 1);
    }
}

struct Inner {
    links: HashMap<LinkHandle, LinkInfo>,
    /// One order for a link's keying and for the far end's first session
    /// frame on it, so a restarted peer's dead link is told from a crossing
    /// ([`far_end_kept`], [`redialled_over`]).
    link_order: u64,
    door: RequestDoor,
    pending: PendingRequests,
    waiters: HashMap<[u8; 16], oneshot::Sender<Outcome>>,
    handlers: HashMap<u32, Arc<dyn RequestHandler>>,
    /// Identity-link sessions kept for a resume, bounded ([`super::kept`]).
    sessions: KeptSessions,
    consumers: Vec<Consumer>,
    /// A link just attributed waits here for the dial policy's verdict: true
    /// when the policy keeps it, false when it orders it closed.
    verdicts: HashMap<LinkHandle, oneshot::Sender<bool>>,
    /// Join requests held for the owner's pairing decision.
    held_requests: HashMap<[u8; 16], IncomingRequest>,
    accord_tx: HashMap<LinkHandle, mpsc::Sender<AccordItem>>,
    /// This node's outstanding requests, with the link each went out on, so
    /// one whose link closes under it is proven again on a live link to the
    /// same destination ([`fold`]).
    asked: HashMap<[u8; 16], fold::Asked>,
    /// Closed links and the live link to the same peer that carries on for
    /// each ([`fold`]): a handle the host holds is still understood.
    superseded: fold::Superseded,
    /// Closed links whose code moved holding a join request, and that
    /// request: a host decision on such a link binds that request ([`fold`]).
    moves: fold::Moves,
}

#[allow(clippy::struct_excessive_bools)] // the node's independent switches
struct Shared {
    /// The limit on what strangers leave in the store.
    strangers: Arc<StrangerGate>,
    layer: Arc<dyn LinkLayer>,
    store: Arc<dyn StorePort>,
    clock: Arc<dyn Clock>,
    signer: Arc<dyn RequestSigner>,
    verifier: Arc<dyn ProofVerifier + Send + Sync>,
    own_key_record: Arc<[u8]>,
    driver_cfg: DriverConfig,
    host_counters: Arc<Counters>,
    rec: Arc<Recorder>,
    admitted: Arc<AdmittedWake>,
    changed: Arc<AdmittedWake>,
    links_changed: watch::Sender<u64>,
    /// When this node last started a dial to each destination, for spotting a
    /// crossing.
    accord_budget: AccordBudgetHook,
    direct: Option<Arc<DirectWire>>,
    anchors: Arc<CodeAnchors>,
    hidden: Option<Arc<Hidden>>,
    mail_cmd: mpsc::Sender<MailInput>,
    shape_tx: Option<mpsc::Sender<ShapeCmd>>,
    onion: Option<Mutex<OnionWire>>,
    onion_tx: Option<mpsc::Sender<OnionMsg>>,
    shaped: Mutex<std::collections::HashSet<LinkHandle>>,
    /// Each link's agreed shaped rate (bytes per second), for its replication
    /// session: `None` while the link is unshaped.
    link_rates: Mutex<HashMap<LinkHandle, watch::Sender<Option<u32>>>>,
    /// Shaped links whose peer asked for shaping (it is shaped-only): the
    /// peer holds no call.
    peer_shaped_only: Mutex<std::collections::HashSet<LinkHandle>>,
    media_plane: bool,
    media_provisional_max: usize,
    row_facts: bool,
    row_book: Arc<RowBook>,
    bulk_repl: bool,
    /// This node reads sealed streams ([`WireConfig::streams`]).
    read_streams: bool,
    /// What the host was told the uplink takes ([`WireConfig::uplink_bps`]).
    uplink_told: Option<u64>,
    person_pace_ms: u64,
    accord_bundles: AccordBundles,
    /// Which peer was handed which accord frames (CIRISEdge#1210).
    accord_shown: Mutex<super::accord::AccordShown>,
    /// The host's serve seats and a count bumped on every change.
    host_seats: Mutex<(u64, Vec<PeerRef>)>,
    /// One walk at a time across this node's sessions; `None` on a seat.
    walk_gate: Option<Arc<super::driver::WalkGate>>,
    /// This node, as peers name it.
    me: PeerRef,
    own_shaped_only: bool,
    announced: Arc<super::peer::Announced>,
    owner_exchanges: std::sync::Mutex<OwnerExchanges>,
    bulk: Arc<BulkBook>,
    /// Which peer reads streams, and the port of each attributed link.
    streams: streams::StreamHub,
    bulk_sessions: Mutex<KeptSessions>,
    /// Replication sessions running now: identity lane, bulk lane.
    live_sessions: [AtomicU64; 2],
    /// The ids PERSON_ROWS fetches offer to peers' replication sessions.
    offers: Arc<OfferBook>,
    /// Person fetches under way or just done, by (target, identity).
    person_fetches: Mutex<HashMap<([u8; 16], String), PersonMark>>,
    /// One turn per target for this node's person fetches: the target's door
    /// holds one pending request per asker key and refuses a second as busy,
    /// which the asker cannot tell from a rate refusal and would wait a
    /// minute on. Two fetches to one target take turns instead.
    person_turns: Mutex<HashMap<[u8; 16], Arc<tokio::sync::Mutex<()>>>>,
    /// Test only: a fetch that has an answer with ids it lacks signals
    /// `reached` and waits for `proceed` before it looks for a session, so a
    /// witness can take the session away at exactly that point.
    #[cfg(test)]
    offer_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Bumped when a peer newly says it carries replication on the bulk link.
    agreed_tx: watch::Sender<u64>,
    provisional: Mutex<HashMap<LinkHandle, PeerRef>>,
    planes: PlaneClaims,
    /// How many proofs of others, and of its own, this node has refused.
    proofs_refused: AtomicU64,
    own_proofs_refused: AtomicU64,
    media: Mutex<MediaTable>,
    media_state: Mutex<MediaState>,
    /// The path to a peer moved: the media keeper looks now, not at its tick.
    media_wake: tokio::sync::Notify,
    /// Bumped when a newer media link takes over from an older one.
    media_moved: watch::Sender<u64>,
    /// Bumped each time a replication session with a peer starts.
    session_came: watch::Sender<u64>,
    stash: Mutex<HashMap<LinkHandle, Stashed>>,
    blob: OnceLock<Arc<BlobWire>>,
    blobs: OnceLock<Blobs>,
    call: OnceLock<Arc<CallWire>>,
    /// The pacer's budget reading, once the pacer exists.
    egress: OnceLock<watch::Receiver<BudgetReading>>,
    rooms: Option<Arc<RoomsWire>>,
    rooms_tx: mpsc::Sender<RoomsOut>,
    rooms_rx: Mutex<Option<mpsc::Receiver<RoomsOut>>>,
    #[cfg(feature = "rooms-mls")]
    mls: Option<Arc<MlsWire>>,
    #[cfg(feature = "rooms-mls")]
    mls_tx: mpsc::Sender<MlsOut>,
    #[cfg(feature = "rooms-mls")]
    mls_rx: Mutex<Option<mpsc::Receiver<MlsOut>>>,
    /// A host verb ran: the MLS task runs a full round.
    #[cfg(feature = "rooms-mls")]
    mls_wake: tokio::sync::Notify,
    pacers: Arc<Mutex<LinkPacers>>,
    pace_routes: PaceRoutes,
    pace_wake: Arc<tokio::sync::Notify>,
    own_kid: [u8; 32],
    pairing: Mutex<PairingBook>,
    pairing_tx: mpsc::Sender<PairingEvent>,
    pairing_rx: Mutex<Option<mpsc::Receiver<PairingEvent>>>,
    recent_dials: Mutex<HashMap<[u8; 16], tokio::time::Instant>>,
    /// The keys dials took from the store, kept until the store changes.
    route_keys_memo: Mutex<route_keys_memo::RouteKeysMemo>,
    crossing_settle: Duration,
    /// The links an identity replication session runs on now, each with
    /// how many (a fold can start the survivor's before the folded link's
    /// has ended, so a link is counted, not just named).
    repl_links: Mutex<HashMap<LinkHandle, u32>>,
    links_out: mpsc::Sender<LinkOut>,
    links_rx: Mutex<Option<mpsc::Receiver<LinkOut>>>,
    dial_tx: mpsc::UnboundedSender<DialEvent>,
    /// The suspend gate, the kick, the load ladder and what they share.
    life: LifeState,
    shutdown_tx: watch::Sender<bool>,
    inner: Mutex<Inner>,
    /// Every task the node spawned, with where it was spawned (named when a
    /// shutdown runs out its deadline).
    handles: Mutex<Vec<(&'static std::panic::Location<'static>, JoinHandle<()>)>>,
}

impl Shared {
    /// A shaped link closed: its shaped mark, rate and peer flag go.
    fn forget_shaped(&self, link: LinkHandle) {
        self.shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link);
        self.link_rates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link);
        self.peer_shaped_only
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&link);
    }

    /// The sender of a link's agreed shaped rate, made on first use.
    fn link_rate_tx(&self, link: LinkHandle) -> watch::Sender<Option<u32>> {
        self.link_rates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(link)
            .or_insert_with(|| watch::channel(None).0)
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_shutdown(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    /// Run a task the shutdown will wait for, then abort.
    #[track_caller]
    fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        if self.is_shutdown() {
            return;
        }
        let at = std::panic::Location::caller();
        let h = tokio::spawn(fut);
        let mut g = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.retain(|(_, h)| !h.is_finished());
        g.push((at, h));
    }

    /// The scope of a link: its peer when attributed, else the link.
    fn scope_of(&self, link: LinkHandle) -> Scope {
        match self.lock().links.get(&link).map(|i| i.state.clone()) {
            Some(LinkState::Attributed { peer }) => Scope::Peer(peer),
            _ => Scope::Link(link),
        }
    }

    /// The store holds a row it did not hold before: the one place every plane
    /// hears of it, whoever wrote the row (CIRISEdge#1153). A new plane
    /// subscribes to `changed` or is called here, and bounds its own reads.
    ///
    /// | plane | hears by | reads |
    /// |---|---|---|
    /// | replication, media links waiting to open | `changed` | at once |
    /// | dial policy | `changed` | one per `HELD_RECHECK_MS` |
    /// | mailbox, rooms voice | `changed` | on their own tick |
    /// | MLS | `changed` | one per `MLS_READ_GAP_MS` |
    /// | late reader (disclosures) | `changed`, `admitted` | its own pace |
    /// | direct | called here | standing of the peers it has |
    /// | blob | called here | one per 500 ms; owed files one per 30 s |
    /// | onion | not told: reads its relays every 30 s | |
    /// | call roster | not told: the host hands it over | |
    ///
    /// Told of: a host's write, rows admitted by replication or from the accord
    /// set, the blob plane's own receipts, and the MLS rows the node places.
    /// Returns the count `changed` fired to, so a plane can tell its own fire.
    fn store_moved(&self) -> u64 {
        let at = self.changed.bump_get();
        // HOOKUP direct: standing may have changed.
        if let Some(d) = &self.direct {
            d.standing_changed(None);
        }
        // HOOKUP blob: parked pulls ask again, owed blobs are scanned.
        if let Some(b) = self.blob.get() {
            b.store_changed();
        }
        at
    }

    fn bump_links(&self) {
        self.links_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn dial_event(&self, ev: DialEvent) {
        let _ = self.dial_tx.send(ev);
    }
}

pub mod device_list;
mod fold;
mod lifecycle;
mod route_keys_memo;
pub mod streams;
use super::pressure::{sleep_unless_quiet, tick_unless_quiet};
use lifecycle::{ladder_tick, LifeState};
pub use route_keys_memo::{
    TOKEN_KEYS_MEMO as TOKEN_DIAL_KEYS_MEMO, TOKEN_KEYS_READ as TOKEN_DIAL_KEYS_READ,
};

/// The runtime. Start one with [`Mesh::start`].
#[derive(Debug, Clone, Copy)]
pub struct Mesh;

/// A running node.
pub struct MeshHandle {
    sh: Arc<Shared>,
    destination: [u8; 16],
}

impl std::fmt::Debug for MeshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshHandle")
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

fn pinned_views(
    route: &crate::store_port::NodeRoute,
    layer_dest: [u8; 16],
    loaded: &[u8; 1216],
) -> (PinnedView, PinnedView) {
    let own = PinnedView {
        reticulum_ed25519: route.reticulum_ed25519_pubkey,
        reticulum_x25519: route.reticulum_x25519_pubkey,
        destination_hash: layer_dest,
        transit_xwing: Box::new(*loaded),
        onion_hop_xwing: None,
    };
    let row = PinnedView {
        reticulum_ed25519: route.reticulum_ed25519_pubkey,
        reticulum_x25519: route.reticulum_x25519_pubkey,
        destination_hash: route.destination_hash,
        transit_xwing: route.transit_xwing_pubkey.clone(),
        onion_hop_xwing: None,
    };
    (own, row)
}

impl Mesh {
    /// Start a node. See the module docs for what it reads and runs.
    ///
    /// # Errors
    /// [`MeshError`]: a key that cannot resolve, a pinned route that does
    /// not match, a missing own route, a store failure, or a link layer whose
    /// events were already taken.
    #[allow(clippy::too_many_lines)] // one straight sequence of start-up steps
    pub async fn start(cfg: MeshConfig) -> Result<MeshHandle, MeshError> {
        let MeshConfig {
            store,
            layer,
            me,
            own_kid,
            mut link_keys,
            prefer,
            mut dialer,
            mut driver,
            mut session,
            request_door,
            admit,
            mut wire,
            signer,
            verifier,
            own_key_record,
            clock,
            announced,
            owned,
            mail_opt_out,
            shaping,
            onion,
            layer_idle_timeout,
        } = cfg;
        // Time spent suspended is not time: every deadline in the runtime is
        // read on this clock (see `mesh::awake`).
        let awake = super::awake::AwakeClock::new(clock);
        let clock: Arc<dyn Clock> = awake.clone();
        if let Some(idle) = layer_idle_timeout {
            if !idle_covers(idle, driver.replicate.readvertise_max_ms) {
                return Err(MeshError::IdleTimeoutTooShort);
            }
        }
        let own_policy = link_keys.own_route;
        let static_key = link_keys.transit.resolve()?;
        let onion_hop = match link_keys.onion_hop.take() {
            Some(src) => Some(
                OwnHopKey::resolve(src, &static_key.public())
                    .map_err(|_| MeshError::OnionHopKey)?,
            ),
            None => None,
        };
        let announced = super::peer::Announced::new(announced);
        let own_destination = layer.own_destination();
        let route = match store.node_route(&me, clock.wall_ms()).await? {
            RouteAnswer::Usable { route, .. } => Some(route),
            // The own set is over the hello bound: the start fails by name.
            RouteAnswer::Unusable(t) if t == crate::store_port::ROUTE_ADMISSION_TOO_LARGE => {
                return Err(MeshError::OwnHelloSetOverBound);
            }
            // A route that cannot be dialled is no route to publish.
            RouteAnswer::NoRoute | RouteAnswer::Unusable(_) => None,
            // A wait or a contest is not "no route": each fails the start
            // under its own name, and the node does not start on a guess.
            RouteAnswer::Waiting(w) => return Err(MeshError::OwnRouteWaiting(w)),
            RouteAnswer::Contested(n) => return Err(MeshError::OwnRouteContested(n)),
        };
        // Only a node key is a transit identity (#1082): a route of `me` is
        // used only where `me` is a node key and the route is `me`'s. The
        // store reads the identity type. Only its two certain answers refuse
        // the start; a wait starts (counted and logged below), so a node is
        // never kept down by what the store cannot say yet.
        let key_type_wait = match route.as_ref() {
            Some(r) => match store.transit_key(&me, &r.row_id).await? {
                TransitKey::Node => None,
                TransitKey::NotANode => return Err(MeshError::OwnRouteNotNode(OWN_KEY_NOT_A_NODE)),
                TransitKey::OtherKey => {
                    return Err(MeshError::OwnRouteNotNode(OWN_ROUTE_OF_ANOTHER_KEY));
                }
                TransitKey::Waiting(w) => Some(w),
            },
            None => None,
        };
        match (own_policy, route.as_ref()) {
            (OwnRoute::Pinned { .. }, None) => {
                return Err(MeshError::PinnedMismatch("own_route_pinned_missing"));
            }
            (OwnRoute::Pinned { row_id }, Some(r)) => {
                let (own, row) = pinned_views(r, own_destination, &static_key.public());
                check_pinned(&own, &row, &r.row_id.0, &row_id)
                    .map_err(|m| MeshError::PinnedMismatch(m.token()))?;
            }
            (OwnRoute::Publish, None) => return Err(MeshError::OwnRouteMissing),
            (OwnRoute::Publish, Some(_)) => {}
        }
        let hello: Vec<(RowId, Arc<[u8]>)> = route
            .as_ref()
            .map(|r| {
                r.statements
                    .iter()
                    .map(|s| (s.row_id, s.bytes.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if hello.len() > MAX_HELLO_STATEMENTS
            || hello.iter().map(|(_, b)| b.len()).sum::<usize>() > MAX_HELLO_LEN
        {
            return Err(MeshError::OwnHelloSetOverBound);
        }
        let identity = Arc::new(NodeIdentity {
            me: me.clone(),
            destination: own_destination,
            static_key,
            hello,
            announced: Arc::clone(&announced),
        });
        let events = layer.take_events().ok_or(MeshError::EventsTaken)?;
        // A layer that carries no streams hands none: the node then says
        // nothing of streams and opens none, as a node of 47.10.0.
        let streams_in = layer.take_streams();
        // Everything the node asks of the layer goes through the suspend gate.
        let gate = Arc::new(Lifecycle::default());
        let layer: Arc<dyn LinkLayer> = Arc::new(GuardedLayer {
            inner: layer,
            life: Arc::clone(&gate),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (dial_tx, dial_rx) = mpsc::unbounded_channel();
        let (links_changed, _) = watch::channel(0u64);
        let (links_out, links_rx) = mpsc::channel(LINKS_QUEUE);
        let (pairing_tx, pairing_rx) = mpsc::channel(PAIRING_QUEUE);
        session.shaping = shaping.is_some();
        let own_shaped_only = shaping.as_ref().is_some_and(|p| p.shaped_only);
        // The node's device class, for the blob plane's owed-scan bound.
        let own_class = shaping.as_ref().map(|p| p.class);
        let (shape_tx, shape_cmd_rx) = match &shaping {
            Some(_) => {
                let (t, r) = mpsc::channel::<ShapeCmd>(SHAPE_CMDS);
                (Some(t), Some(r))
            }
            None => (None, None),
        };
        let (onion_wire, onion_tx, onion_rx, bare_tx, bare_rx) = match onion {
            Some(cfg) => {
                let (t, r) = mpsc::channel::<OnionMsg>(ONION_QUEUE);
                let (bt, br) = mpsc::channel::<(LinkHandle, Vec<u8>)>(ONION_QUEUE);
                (
                    Some(OnionWire::new(me.clone(), cfg, onion_hop)),
                    Some(t),
                    Some(r),
                    Some(bt),
                    Some(br),
                )
            }
            None => (None, None, None, None, None),
        };
        let (mail_cmd, mail_cmd_rx) = mpsc::channel::<MailInput>(MAIL_CMDS);
        let prefer_for_mail = prefer.clone();
        // The late reader's re-wants reach every session, and a deletion duty
        // is remembered across them.
        if driver.rewants.is_none() {
            driver.rewants = Some(tokio::sync::broadcast::channel(REWANT_BACKLOG).0);
        }
        if driver.first.is_none() {
            driver.first = Some(tokio::sync::broadcast::channel(REWANT_BACKLOG).0);
        }
        #[cfg(feature = "rooms-mls")]
        let first = driver.first.clone();
        if driver.finals.is_none() {
            driver.finals = Some(FinalBook::new(driver.replicate.max_given_up));
        }
        let host_counters = Arc::clone(&driver.counters);
        // The recorder's gate verdicts expire on the host's clock: a host's
        // "for ten minutes" is the world's ten minutes, asleep or not.
        let rec = Arc::new(Recorder::new(awake.host()));
        if let Some(w) = &key_type_wait {
            rec.count(TOKEN_OWN_KEY_TYPE_WAITING, Scope::Node);
            // Which read waits, by its kind only: a key the store cannot type
            // (none of its own records verifies alone, or its own records
            // state different types; the store's read does not tell these two
            // apart), or a route row it cannot read yet.
            let why = match w {
                WaitKind::MissingKey(_) => {
                    "the key's own records give no one identity type \
                     (none verifies alone, or they disagree)"
                }
                WaitKind::MissingRow(_) => "the route row does not read yet",
                WaitKind::Other(_) => "the store waits",
            };
            tracing::warn!(
                token = TOKEN_OWN_KEY_TYPE_WAITING,
                why,
                "mesh node: started without knowing whether its key is a node key"
            );
        }
        let peer_stats = Arc::new(PeerStats::with_recorder(Arc::clone(&rec)));
        // HOOKUP direct: the wire and its task, before events are taken.
        let (notice_tx, notice_rx) = mpsc::channel::<DirectNotice>(64);
        let (direct, direct_task) = match wire.direct {
            Some(c) => {
                let counter_rec = Arc::clone(&rec);
                let count: CountFn = Arc::new(move |t| counter_rec.count(t, Scope::Node));
                let (w, task) = DirectWire::new(
                    c,
                    layer.clone(),
                    store.clone(),
                    clock.clone(),
                    notice_tx,
                    count,
                    shutdown_tx.subscribe(),
                );
                let path_rec = Arc::clone(&rec);
                // The standing read is "may THIS node's address be shown".
                let task = task.with_me(me.clone());
                let task = task.with_path_events(Arc::new(move |link, peer, kind| {
                    count_path_event(&path_rec, link, peer.as_ref(), &kind);
                    path_rec.path_event(Some(link), peer, kind);
                }));
                (Some(Arc::new(w)), Some(task))
            }
            None => (None, None),
        };
        // HOOKUP rooms: the room keys, loaded once from the sealed state.
        let (rooms_tx, rooms_rx) = mpsc::channel(ROOMS_QUEUE);
        // HOOKUP mls: the room groups over the same sealed state.
        #[cfg(feature = "rooms-mls")]
        let (mls_tx, mls_rx) = mpsc::channel(MLS_QUEUE);
        #[cfg(feature = "rooms-mls")]
        let mls = match (wire.room_state.clone(), wire.mls.take()) {
            (Some(state), Some(cfg)) => {
                let count_rec = Arc::clone(&rec);
                let wire = MlsWire::open(
                    Arc::clone(&store),
                    state,
                    cfg,
                    Arc::new(move |t| count_rec.count(t, Scope::Node)),
                )
                .await
                .map_err(|e| MeshError::RoomsOpen(e.to_string()))?;
                if let Some(first) = first {
                    wire.tell_rows(first);
                }
                Some(Arc::new(wire))
            }
            _ => None,
        };
        let rooms = match wire.room_state.take() {
            Some(state) => Some(Arc::new(
                RoomsWire::open(state, me.to_string(), wire.rooms)
                    .await
                    .map_err(|e| MeshError::RoomsOpen(e.to_string()))?,
            )),
            None => None,
        };
        // HOOKUP anchor: the book of contact-code dials in flight.
        let anchors = {
            let mut c = AnchorConfig::new(session.handshake_timeout_ms);
            c.owner_wait_ms = wire.code_dial_owner_wait_ms;
            c.max_dials = wire.code_dials_max;
            Arc::new(CodeAnchors::new(c))
        };
        // A serve seat walks for everyone and is not paced; any other node
        // walks one session at a time (the host's list counts too).
        let own_seat = store.serve_seats().await.is_ok_and(|s| s.contains(&me))
            || wire.serve_seats.contains(&me);
        let strangers = {
            let mut cfg = wire.stranger_rows.clone();
            if cfg.counter_file.is_none() {
                cfg.counter_file = layer.state_dir().map(|d| d.join("stranger_rows"));
            }
            let seat = own_seat;
            StrangerGate::new(
                me.clone(),
                store.clone(),
                clock.clone(),
                Arc::clone(&rec),
                Some(Arc::clone(&anchors)),
                prefer.clone(),
                &cfg,
                Limit::of(own_class, seat),
            )
        };
        let sh = Arc::new(Shared {
            owner_exchanges: std::sync::Mutex::default(),
            strangers,
            layer: layer.clone(),
            store: store.clone(),
            clock: clock.clone(),
            signer,
            verifier,
            own_key_record,
            driver_cfg: driver,
            host_counters,
            rec,
            admitted: Arc::new(AdmittedWake::new()),
            changed: Arc::new(AdmittedWake::new()),
            links_changed,
            accord_budget: AccordBudgetHook::new(wire.accord_budget),
            direct: direct.clone(),
            anchors: Arc::clone(&anchors),
            hidden: wire.hidden.clone(),
            mail_cmd,
            shape_tx: shape_tx.clone(),
            onion: onion_wire.map(Mutex::new),
            onion_tx: onion_tx.clone(),
            shaped: Mutex::new(std::collections::HashSet::new()),
            link_rates: Mutex::new(HashMap::new()),
            peer_shaped_only: Mutex::new(std::collections::HashSet::new()),
            media_plane: wire.media_plane,
            media_provisional_max: wire.media_provisional_max,
            row_facts: wire.row_facts,
            row_book: Arc::new(RowBook::default()),
            bulk_repl: wire.bulk_repl,
            read_streams: wire.streams == streams::Streams::Read && streams_in.is_some(),
            uplink_told: wire.uplink_bps.filter(|u| *u > 0),
            person_pace_ms: wire.person_pace_ms,
            accord_bundles: wire.accord_bundles,
            accord_shown: Mutex::new(super::accord::AccordShown::default()),
            host_seats: Mutex::new((0, wire.serve_seats.clone())),
            walk_gate: (!own_seat).then(Arc::default),
            me: me.clone(),
            own_shaped_only: shaping.as_ref().is_some_and(|p| p.shaped_only),
            bulk: BulkBook::new(),
            streams: streams::StreamHub::default(),
            bulk_sessions: Mutex::new(KeptSessions::new(wire.kept_sessions)),
            live_sessions: [AtomicU64::new(0), AtomicU64::new(0)],
            offers: OfferBook::new(),
            person_fetches: Mutex::new(HashMap::new()),
            person_turns: Mutex::new(HashMap::new()),
            #[cfg(test)]
            offer_gate: Mutex::new(None),
            agreed_tx: watch::channel(0).0,
            provisional: Mutex::new(HashMap::new()),
            planes: Arc::new(Mutex::new(HashMap::new())),
            proofs_refused: AtomicU64::new(0),
            own_proofs_refused: AtomicU64::new(0),
            media: Mutex::new(MediaTable::new()),
            media_state: Mutex::new(MediaState::default()),
            media_wake: tokio::sync::Notify::new(),
            media_moved: watch::channel(0).0,
            session_came: watch::channel(0).0,
            stash: Mutex::new(HashMap::new()),
            blob: OnceLock::new(),
            blobs: OnceLock::new(),
            call: OnceLock::new(),
            egress: OnceLock::new(),
            rooms,
            rooms_tx,
            rooms_rx: Mutex::new(Some(rooms_rx)),
            #[cfg(feature = "rooms-mls")]
            mls,
            #[cfg(feature = "rooms-mls")]
            mls_tx,
            #[cfg(feature = "rooms-mls")]
            mls_rx: Mutex::new(Some(mls_rx)),
            #[cfg(feature = "rooms-mls")]
            mls_wake: tokio::sync::Notify::new(),
            pacers: Arc::new(Mutex::new(LinkPacers::new(wire.pacer))),
            pace_routes: Arc::new(Mutex::new(HashMap::new())),
            pace_wake: Arc::new(tokio::sync::Notify::new()),
            announced,
            own_kid,
            pairing: Mutex::new(PairingBook::new(wire.pairing)),
            pairing_tx,
            pairing_rx: Mutex::new(Some(pairing_rx)),
            recent_dials: Mutex::new(HashMap::new()),
            route_keys_memo: Mutex::new(route_keys_memo::RouteKeysMemo::default()),
            crossing_settle: Duration::from_millis(session.crossing_settle_ms),
            repl_links: Mutex::new(HashMap::new()),
            links_out,
            links_rx: Mutex::new(Some(links_rx)),
            dial_tx,
            life: LifeState::new(gate, awake.clone()),
            shutdown_tx,
            inner: Mutex::new(Inner {
                links: HashMap::new(),
                door: RequestDoor::new(request_door, own_kid),
                pending: PendingRequests::default(),
                waiters: HashMap::new(),
                handlers: HashMap::new(),
                sessions: KeptSessions::new(wire.kept_sessions),
                consumers: Vec::new(),
                verdicts: HashMap::new(),
                link_order: 0,
                held_requests: HashMap::new(),
                accord_tx: HashMap::new(),
                asked: HashMap::new(),
                superseded: fold::Superseded::default(),
                moves: fold::Moves::default(),
            }),
            handles: Mutex::new(Vec::new()),
        });

        let (up_tx, up_rx) = mpsc::channel::<LinkUp>(16);
        let (ann_tx, ann_rx) = mpsc::channel::<LinkNote>(256);

        // The link bring-up loop.
        {
            let opts = RunOptions {
                wall: Arc::clone(&sh.clock),
                notes: Some(ann_tx),
                shutdown: Some(shutdown_rx.clone()),
                events: Some(events),
                datagrams: None,
                streams: streams_in,
                admit: Some(admit),
                direct: direct.clone().map(super::peer::DirectSink),
                anchors: Some(super::peer::AnchorSink(Arc::clone(&sh.anchors))),
                shape: shape_tx.clone().map(super::peer::ShapeSink),
                planes: Some(Arc::clone(&sh.planes)),
                onion: bare_tx.map(super::peer::OnionSink),
                quiet: Some(sh.life.quiet.subscribe()),
                strangers: Some(Arc::clone(&sh.strangers)),
                pacing: Some(super::peer::Pacing {
                    pacers: Arc::clone(&sh.pacers),
                    routes: Arc::clone(&sh.pace_routes),
                    wake: Arc::clone(&sh.pace_wake),
                }),
            };
            let (layer, store) = (layer.clone(), store.clone());
            let cfg = session;
            let rec = Arc::clone(&sh.rec);
            sh.spawn(async move {
                if run_links_full(identity, layer, store, up_tx, cfg, peer_stats, opts)
                    .await
                    .is_err()
                {
                    rec.count("mesh_node_run_links_failed", Scope::Node);
                }
            });
        }
        // A node that was told its uplink has its rate from the start, with
        // or without a pacer task.
        if sh.uplink_told.is_some() {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s
            sh.set_uplink(
                None,
                super::budget::FLOOR_MIN_BPS as u64,
                super::pace::VIDEO_STALE_MS,
            );
        }
        // HOOKUP blob and call: the one pacer task they offer to, its sink, and
        // the two wires. (The per-link frame pacing above is separate: it
        // paces the frames the layer above sends; this one paces blob pieces
        // and call media.)
        let mut keeper_started = false;
        if wire.blob.is_some() || wire.call.is_some() {
            let gate = PieceGate::new();
            let (done_tx, done_rx) = mpsc::channel(256);
            let sink: Arc<dyn PaceSink> = Arc::new(RuntimePaceSink {
                sh: Arc::clone(&sh),
            });
            let (ptask, phandle) = PacerTask::with_gate(
                Arc::new(LayerEgress {
                    sh: Arc::clone(&sh),
                    refused: AtomicU64::new(0),
                }),
                sink,
                Some(gate.clone()),
                Some(done_tx),
            );
            let budget_rec = Arc::clone(&sh.rec);
            let mut ptask =
                ptask
                    .with_clock(clock.clone())
                    .with_budget_events(Arc::new(move |kind| {
                        budget_rec.count(budget_token(&kind), Scope::Node);
                        budget_rec.path_event(None, None, kind);
                    }));
            let _ = sh.egress.set(ptask.budget_watch());
            let mut sd = shutdown_rx.clone();
            ptask.set_quiet(sh.life.quiet.subscribe());
            sh.spawn(async move {
                tokio::select! {
                    _ = ptask.run() => {}
                    () = wait_true(&mut sd) => {}
                }
            });
            if let Some(mut bcfg) = wire.blob.take() {
                bcfg.device_class = bcfg.device_class.or(own_class);
                let hub: Arc<dyn BlobHub> = Arc::new(RuntimeHub {
                    sh: Arc::clone(&sh),
                });
                let counter_rec = Arc::clone(&sh.rec);
                let count: BlobCountFn = Arc::new(move |t| counter_rec.count(t, Scope::Node));
                let (w, blobs, task) = BlobWire::new(
                    bcfg,
                    hub,
                    store.clone(),
                    clock.clone(),
                    phandle.clone(),
                    gate,
                    done_rx,
                    count,
                    shutdown_rx.clone(),
                    me.clone(),
                );
                let mut task = task;
                task.set_quiet(sh.life.quiet.subscribe());
                let node = Arc::downgrade(&sh);
                task.set_on_write(Arc::new(move || {
                    if let Some(sh) = node.upgrade() {
                        sh.store_moved();
                    }
                }));
                sh.spawn(task.run());
                let _ = sh.blob.set(Arc::new(w));
                let _ = sh.blobs.set(blobs);
            }
            if let Some(ccfg) = wire.call.take() {
                let cw = CallWire::new(ccfg);
                cw.set_quiet(sh.life.quiet.subscribe());
                if own_shaped_only {
                    cw.refuse_calls("call_refused_shaped_only");
                }
                cw.set_pacer(phandle);
                cw.set_pictures(sh.read_streams);
                if let Some(budget) = sh.egress.get() {
                    cw.set_gauges(Arc::new(MeshCallGauges::new(
                        budget.clone(),
                        layer.clone(),
                        clock.clone(),
                    )));
                }
                if sh.media_plane {
                    cw.set_media_links(Arc::new(RuntimeMedia {
                        sh: Arc::clone(&sh),
                    }));
                    sh.spawn(media_keeper(Arc::clone(&sh), shutdown_rx.clone()));
                    keeper_started = true;
                }
                #[cfg(feature = "rooms-mls")]
                if sh.mls.is_some() {
                    cw.set_call_groups(Arc::new(NodeCallGroups(Arc::clone(&sh))));
                }
                let _ = sh.call.set(Arc::new(cw));
                // A call whose start waited for the store asks again.
                let (sh2, mut sd2) = (Arc::clone(&sh), shutdown_rx.clone());
                let quiet = sh.life.quiet.subscribe();
                sh.spawn(async move {
                    let mut tick = tokio::time::interval(CALL_RETRY);
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            () = tick_unless_quiet(&mut tick, &quiet) => {
                                if let Some(c) = sh2.call.get() {
                                    c.retry_pending().await;
                                }
                            }
                            () = wait_true(&mut sd2) => break,
                        }
                    }
                });
            }
        }
        // HOOKUP late reader: rows held bare whose set may now be read.
        if let Some(lcfg) = wire.late_reader.take() {
            let host = Arc::new(NodeLateHost {
                sh: Arc::clone(&sh),
            });
            let reader = LateReader::new(lcfg, store.clone(), host);
            let wakes = vec![sh.changed.subscribe(), sh.admitted.subscribe()];
            let sd = shutdown_rx.clone();
            sh.spawn(super::late_reader::run(
                reader,
                wakes,
                sh.session_came.subscribe(),
                sh.life.quiet.subscribe(),
                sd,
            ));
        }
        // HOOKUP owner rows (#1104): a node dialled by a contact code hands
        // the dialler the rows that tie it to its person.
        sh.lock().handlers.insert(
            super::owner_rows::OWNER_ROWS_KIND,
            Arc::new(OwnerRowsHandler {
                sh: Arc::downgrade(&sh),
                incoming: Mutex::new(HashMap::new()),
            }),
        );
        // HOOKUP device list: asks answered, notices taken, and the two tasks
        // that ask contacts' nodes and tell contacts to ask.
        {
            let (to, notices) = mpsc::channel(device_list::NOTICES_WAITING);
            let weak = Arc::downgrade(&sh);
            let mut g = sh.lock();
            g.handlers.insert(
                super::device_list::DEVICE_LIST_KIND,
                Arc::new(device_list::AskHandler { sh: weak.clone() }),
            );
            g.handlers.insert(
                super::device_list::DEVICE_LIST_NOTICE_KIND,
                Arc::new(device_list::NoticeHandler { sh: weak, to }),
            );
            drop(g);
            sh.spawn(device_list::ask_loop(
                Arc::clone(&sh),
                notices,
                shutdown_rx.clone(),
            ));
            sh.spawn(device_list::notice_loop(
                Arc::clone(&sh),
                shutdown_rx.clone(),
            ));
        }
        // The streams statement: this node reads sealed streams, and says so
        // when asked.
        if sh.read_streams {
            sh.lock().handlers.insert(
                streams::STREAMS_STATEMENT_KIND,
                Arc::new(streams::StatementHandler {
                    sh: Arc::downgrade(&sh),
                }),
            );
        }
        if sh.bulk_repl {
            // The bulk statement: a node that carries replication on the bulk
            // link says so when asked, and notes who asked.
            sh.lock().handlers.insert(
                BULK_STATEMENT_KIND,
                Arc::new(BulkStatementHandler {
                    sh: Arc::downgrade(&sh),
                }),
            );
            if sh.media_plane && !keeper_started {
                sh.spawn(media_keeper(Arc::clone(&sh), shutdown_rx.clone()));
            }
        }
        // HOOKUP onion: the one task that owns the tier's wire.
        if let (Some(rx), Some(bare)) = (onion_rx, bare_rx) {
            sh.spawn(onion_loop(Arc::clone(&sh), rx, bare, shutdown_rx.clone()));
        }
        // HOOKUP shaper: the one task that owns the book and the shapers. Built
        // only when the host passed a policy.
        if let (Some(policy), Some(cmds)) = (shaping, shape_cmd_rx) {
            let seed_of: ShapeSeedFn = Arc::new(os_seed);
            let wire = ShapeWire::new(policy, os_seed(), seed_of);
            sh.spawn(shape_loop(Arc::clone(&sh), wire, cmds, shutdown_rx.clone()));
        }
        // HOOKUP mailbox: the consumer, the host, and the one task that owns the
        // wire. ON for every node; it holds only on an owned node.
        {
            let (tx, rx) = mpsc::channel(MAIL_CONSUMER.capacity);
            sh.lock().consumers.push(Consumer {
                spec: MAIL_CONSUMER,
                tx,
            });
            let sh_s = Arc::clone(&sh);
            let sender_of: MailSenderOf =
                Arc::new(move |l| sh_s.lock().links.get(&l).map(|i| i.out.clone()));
            let host: Arc<dyn MailHost> = Arc::new(RuntimeMailHost {
                sh: Arc::clone(&sh),
                inner: wire.mail_host.take(),
                prefer: prefer_for_mail,
            });
            sh.spawn(mail_loop(
                Arc::clone(&sh),
                MailWire::for_node(owned, mail_opt_out, sender_of, host),
                rx,
                mail_cmd_rx,
                shutdown_rx.clone(),
            ));
        }
        // HOOKUP rooms: expiry sweeps and mint-due events, once a second; and
        // the voice grant (CIRISEdge#1085), read after a store change.
        if let Some(r) = sh.rooms.clone() {
            let (sh2, mut sd) = (Arc::clone(&sh), shutdown_rx.clone());
            let quiet = sh.life.quiet.subscribe();
            let mut store_changed = sh.changed.subscribe();
            // The host stamps a room key's age with its own clock, and a key is
            // kept for a window of the world's time: the sweep reads the same.
            let host = sh.life.awake.host();
            sh.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut changed = false;
                let tell = |events: Vec<RoomsOut>| {
                    for e in events {
                        let grants = match &e {
                            RoomsOut::VoiceKeyGrants { grants, .. } => grants.len(),
                            _ => 0,
                        };
                        if sh2.rooms_tx.try_send(e).is_err() {
                            sh2.rec.count("mesh_rooms_events_dropped", Scope::Node);
                            // Each grant is made again after its pending window.
                            for _ in 0..grants {
                                sh2.rec
                                    .count("mesh_rooms_voice_grants_dropped", Scope::Node);
                            }
                        }
                    }
                };
                loop {
                    tokio::select! {
                        () = tick_unless_quiet(&mut tick, &quiet) => {
                            match r.on_tick(host.now_ms()).await {
                                Ok(events) => tell(events),
                                Err(_) => sh2.rec.count("mesh_rooms_tick_failed", Scope::Node),
                            }
                            let seen = std::mem::take(&mut changed);
                            tell(r.voice_pass(sh2.store.as_ref(), host.now_ms(), seen).await);
                        },
                        c = store_changed.changed() => {
                            if c.is_err() { break }
                            changed = true;
                        },
                        r = sd.changed() => if r.is_err() || *sd.borrow() { break },
                    }
                }
            });
        }
        // HOOKUP mls: a round on every store change, and a timer round for
        // duties whose time comes with no change. Parks while quiet.
        #[cfg(feature = "rooms-mls")]
        if let Some(m) = sh.mls.clone() {
            sh.spawn(mls_loop(Arc::clone(&sh), m, shutdown_rx.clone()));
        }
        // HOOKUP pacer: the one task that releases what the pacers hold.
        sh.spawn(pace_loop(Arc::clone(&sh), shutdown_rx.clone()));
        // HOOKUP kept sessions: the idle bound holds with no session ending.
        sh.spawn(kept_sweep_loop(Arc::clone(&sh), shutdown_rx.clone()));
        // HOOKUP direct: the task, and the notices it sends the runtime.
        if let Some(mut task) = direct_task {
            task.set_quiet(sh.life.quiet.subscribe());
            sh.spawn(task.run());
        }
        {
            let sh2 = Arc::clone(&sh);
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                let mut notice_rx = notice_rx;
                loop {
                    tokio::select! {
                        n = notice_rx.recv() => match n {
                            Some(n) => direct_notice(&sh2, n),
                            None => break,
                        },
                        r = sd.changed() => if r.is_err() || *sd.borrow() { break },
                    }
                }
            });
        }
        // Handing keyed links to their tasks.
        {
            let sh2 = Arc::clone(&sh);
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                let mut up_rx = up_rx;
                loop {
                    tokio::select! {
                        up = up_rx.recv() => match up {
                            Some(up) => {
                                let sh3 = Arc::clone(&sh2);
                                if sh2.is_shutdown() {
                                    sh2.rec.count(TOKEN_LINK_DROPPED, Scope::Node);
                                } else if sh2.life.is_quiet() {
                                    // Suspended: nothing new comes up. The
                                    // peer dials again after resume (a wait).
                                    sh2.rec.count(TOKEN_LINK_CLOSED_SUSPENDED, Scope::Node);
                                    let layer = Arc::clone(&sh2.layer);
                                    let link = up.link;
                                    sh2.spawn(async move { layer.close(link).await });
                                } else {
                                    sh2.spawn(link_task(sh3, up));
                                }
                            }
                            None => break,
                        },
                        r = sd.changed() => if r.is_err() || *sd.borrow() { break },
                    }
                }
            });
        }
        // Admitted rows wake every peer session.
        {
            let sh2 = Arc::clone(&sh);
            let mut rx = sh.admitted.subscribe();
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                let mut files = 0;
                loop {
                    tokio::select! {
                        r = rx.changed() => {
                            if r.is_err() { break }
                            let now = sh2.admitted.files();
                            if std::mem::replace(&mut files, now) != now {
                                if let Some(b) = sh2.blob.get() {
                                    b.file_row_came();
                                }
                            }
                            sh2.store_moved();
                        }
                        r = sd.changed() => if r.is_err() || *sd.borrow() { break },
                    }
                }
            });
        }
        // The dial policy.
        {
            dialer.prefer.extend(prefer);
            let sh2 = Arc::clone(&sh);
            let sd = shutdown_rx.clone();
            sh.spawn(dial_loop(
                sh2,
                Dialer::new(own_destination, dialer),
                dial_rx,
                ann_rx,
                sd,
            ));
        }
        sh.dial_event(DialEvent::Start {
            now_ms: sh.clock.now_ms(),
        });
        Ok(MeshHandle {
            sh,
            destination: own_destination,
        })
    }
}

#[allow(clippy::too_many_lines)] // one event loop with its arms
async fn dial_loop(
    sh: Arc<Shared>,
    mut dialer: Dialer,
    mut dial_rx: mpsc::UnboundedReceiver<DialEvent>,
    mut ann_rx: mpsc::Receiver<LinkNote>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut egress_lost = EgressLost::default();
    let mut ticker = tokio::time::interval(Duration::from_millis(DIAL_TICK_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    // Rule 9 of the dial policy: after a store change the held destinations
    // are looked up again, at most once per `HELD_RECHECK_MS`.
    let mut store_changed = sh.changed.subscribe();
    let mut changed_gone = false;
    let mut recheck_due = false;
    let mut last_recheck: Option<u64> = None;
    loop {
        let actions = tokio::select! {
            r = store_changed.changed(), if !changed_gone => {
                match r {
                    Ok(()) => recheck_due = true,
                    Err(_) => changed_gone = true,
                }
                continue;
            }
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { return }
                continue;
            }
            ev = dial_rx.recv() => match ev {
                Some(ev) => {
                    let attributed = match &ev {
                        DialEvent::LinkAttributed { link, .. } => Some(*link),
                        _ => None,
                    };
                    let parks = match &ev {
                        DialEvent::Suspend { .. } => Some(true),
                        DialEvent::Resume { .. } => Some(false),
                        _ => None,
                    };
                    let acts = dialer.on(ev);
                    if let Some(parked) = parks {
                        sh.life.dial_parked.store(parked, Ordering::Release);
                        // Held destinations are looked up again after a
                        // resume, whatever came in while we slept.
                        recheck_due |= !parked;
                    }
                    if let Some(l) = attributed {
                        // The verdict for the link just attributed: kept unless
                        // the policy ordered this very link closed, and not
                        // yet when the policy holds it (rule 1: the survivor
                        // is ours and the far end may not have finished it;
                        // a `Release` answers it later).
                        let held = acts.iter().any(|a| {
                            matches!(a, DialAction::HoldDuplicate { link, .. } if *link == l)
                        });
                        let keep = !acts.iter().any(|a| {
                            matches!(a, DialAction::CloseLink { link, .. } if *link == l)
                        });
                        if !held {
                            if let Some(tx) = sh.lock().verdicts.remove(&l) {
                                let _ = tx.send(keep);
                            }
                        }
                    }
                    acts
                }
                None => return,
            },
            Some(note) = ann_rx.recv() => match note {
                // The layer stored the announce's path before it told us: one
                // hop is a neighbour, more came through a transport node. A
                // distance it cannot tell is treated as relayed.
                LinkNote::Announce { destination, .. } => {
                    if let Some(d) = &sh.direct {
                        d.route_landed();
                    }
                    let now_ms = sh.clock.now_ms();
                    if sh.layer.hops_to(destination).is_some_and(|h| h <= 1) {
                        dialer.on(DialEvent::Announce {
                            destination,
                            now_ms,
                        })
                    } else {
                        dialer.on(DialEvent::AnnounceRelayed {
                            destination,
                            now_ms,
                        })
                    }
                }
                LinkNote::NoAnchor { destination } => dialer.on(DialEvent::NoAnchor {
                    destination,
                    now_ms: sh.clock.now_ms(),
                }),
                LinkNote::CarrierBack => {
                    sh.rec.count(TOKEN_CARRIER_BACK, Scope::Node);
                    dialer.on(DialEvent::CarrierBack {
                        now_ms: sh.clock.now_ms(),
                    })
                }
                LinkNote::RawClosed { destination } => {
                    fold::dial_lost(&sh, destination);
                    dialer.on(DialEvent::RawLinkClosed {
                        destination,
                        now_ms: sh.clock.now_ms(),
                    })
                }
            },
            () = tick_unless_quiet(&mut ticker, &quiet) => {
                sh.rec.sweep();
                count_egress_lost(&sh, &mut egress_lost);
                ladder_tick(&sh);
                // One small file, at most once in ten seconds.
                if sh.strangers.write_due() {
                    let limit = Arc::clone(&sh.strangers);
                    tokio::task::spawn_blocking(move || limit.write_if_due(false));
                }
                // HOOKUP hidden: keys whose overlap ended retire.
                if let Some(h) = &sh.hidden {
                    let now = sh.clock.now_ms();
                    if h.poll_timeout().is_some_and(|t| now >= t) {
                        for t in h.on_tick(now).counts {
                            sh.rec.count(t, Scope::Node);
                        }
                    }
                }
                // HOOKUP pairing: codes the host left undecided expire.
                let due = sh
                    .pairing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .tick(sh.clock.now_ms());
                pairing_act(&sh, due, None);
                let now = sh.clock.now_ms();
                if recheck_due && last_recheck.is_none_or(|t| now.saturating_sub(t) >= HELD_RECHECK_MS) {
                    recheck_due = false;
                    last_recheck = Some(now);
                    let held = dialer.held();
                    if !held.is_empty() {
                        let sh2 = Arc::clone(&sh);
                        sh.spawn(async move {
                            for destination in held {
                                if route_keys(&sh2, destination).await.is_some() {
                                    sh2.dial_event(DialEvent::AnchorFound {
                                        destination,
                                        now_ms: sh2.clock.now_ms(),
                                    });
                                }
                            }
                        });
                    }
                }
                dialer.on(DialEvent::Tick { now_ms: now })
            }
        };
        for a in actions {
            match a {
                DialAction::Dial { destination } => {
                    let (reason, redial, fails) = dialer.dial_reason(&destination);
                    tracing::debug!(reason, redial, fails, "mesh node: dial started");
                    sh.rec.count(TOKEN_DIAL_STARTED, Scope::Node);
                    // Which class of destination the node is dialling: a seat
                    // that dials with no peer connected must be able to say
                    // whom.
                    sh.rec.count(
                        match reason {
                            "preferred" => TOKEN_DIAL_PREFERRED,
                            "wanted" => TOKEN_DIAL_WANTED,
                            "heard_announce" => TOKEN_DIAL_HEARD_ANNOUNCE,
                            _ => TOKEN_DIAL_UNKNOWN,
                        },
                        Scope::Node,
                    );
                    if redial {
                        sh.rec.count(TOKEN_DIAL_REDIAL, Scope::Node);
                    }
                    sh.recent_dials
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(destination, sh.life.awake.instant());
                    let sh2 = Arc::clone(&sh);
                    let gate = Arc::clone(&sh.life.gate);
                    sh.spawn(async move {
                        let Some(result) = gate
                            .run_task(Task::Dial, dial_keyed(&sh2, destination))
                            .await
                        else {
                            // Suspended while it ran: abandoned, not failed.
                            // The dial policy is parked and forgets it.
                            sh2.rec.count(TOKEN_DIAL_ABANDONED, Scope::Node);
                            return;
                        };
                        let ok = result.is_ok();
                        if let Err(e) = &result {
                            sh2.rec.count(TOKEN_DIAL_FAILED, Scope::Node);
                            if matches!(e, LinkError::IdentityMismatch) {
                                // The route row's keys do not make the
                                // destination: a refusal, named and counted.
                                // It is a failed dial like any other, so the
                                // policy backs off and the route is read
                                // again at the next try.
                                sh2.rec.refused(e.token(), Scope::Node);
                            } else {
                                sh2.rec.count(e.token(), Scope::Node);
                            }
                        }
                        sh2.dial_event(DialEvent::DialResult {
                            destination,
                            ok,
                            now_ms: sh2.clock.now_ms(),
                        });
                    });
                }
                DialAction::CloseLink { link, token } => {
                    // A link closed because the node is full is a refusal; the
                    // other closes (a duplicate, an eviction) are policy.
                    if token == super::dialer::FULL {
                        sh.rec.refused(token, sh.scope_of(link));
                    } else {
                        sh.rec.count(token, sh.scope_of(link));
                    }
                    let sh2 = Arc::clone(&sh);
                    sh.spawn(async move { sh2.layer.close(link).await });
                }
                DialAction::AnnounceNow => {
                    let sh2 = Arc::clone(&sh);
                    sh.spawn(async move {
                        match sh2.layer.announce(Vec::new()).await {
                            Ok(()) => {}
                            // Suspended while it ran (or before it started):
                            // abandoned, not failed, as a dial is. The dial
                            // policy announces again at resume.
                            Err(LinkError::Suspended) => {
                                sh2.rec.count(TOKEN_ANNOUNCE_ABANDONED, Scope::Node);
                            }
                            Err(e) => {
                                sh2.rec.count(e.token(), Scope::Node);
                                sh2.rec.count(TOKEN_ANNOUNCE_FAILED, Scope::Node);
                            }
                        }
                    });
                }
                DialAction::WakeAt { .. } | DialAction::HoldDuplicate { .. } => {}
                // A held link is now its peer's only link: its session starts.
                DialAction::Release { link } => {
                    if let Some(tx) = sh.lock().verdicts.remove(&link) {
                        let _ = tx.send(true);
                    }
                }
                DialAction::Count { token } => sh.rec.count(token, Scope::Node),
            }
        }
    }
}

/// The Reticulum keys of the route row the store holds for `destination`. A
/// route read decides at the wall instant. Anything but exactly one node with
/// a usable route is `None`: no keys are made up.
///
/// The store is read once per destination per store change
/// ([`route_keys_memo`]): `node_at` reads every node's route, and a seat that
/// redials a destination that is gone must not pay that on every try.
async fn route_keys(sh: &Shared, destination: [u8; 16]) -> Option<PeerKeys> {
    let read_gen = sh.changed.count();
    let kept = sh
        .route_keys_memo
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(read_gen, &destination, sh.clock.now_ms());
    if let route_keys_memo::Kept::Answer(keys) = kept {
        sh.rec.count(TOKEN_DIAL_KEYS_MEMO, Scope::Node);
        return keys;
    }
    sh.rec.count(TOKEN_DIAL_KEYS_READ, Scope::Node);
    let at_ms = sh.clock.wall_ms();
    let (keys, answered) = match sh.store.node_at(&destination, at_ms).await {
        Ok(NodeAtAnswer::One(node)) => match sh.store.node_route(&node, at_ms).await {
            Ok(RouteAnswer::Usable { route, .. }) => (
                Some(PeerKeys {
                    reticulum_x25519: route.reticulum_x25519_pubkey,
                    reticulum_ed25519: route.reticulum_ed25519_pubkey,
                }),
                true,
            ),
            Ok(RouteAnswer::Waiting(_)) | Err(_) => (None, false),
            Ok(_) => (None, true),
        },
        Ok(NodeAtAnswer::Waiting(_)) | Err(_) => (None, false),
        Ok(_) => (None, true),
    };
    // Only what the store SAID is kept: a wait or a failed read is asked
    // again at the next dial.
    if answered {
        sh.route_keys_memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(
                read_gen,
                sh.changed.count(),
                destination,
                keys,
                sh.clock.now_ms(),
            );
    }
    keys
}

/// Dial a destination with the Reticulum keys of its route row when the store
/// holds one, so no announce need have been heard; a plain dial otherwise.
/// Keys that do not make the destination are
/// [`LinkError::IdentityMismatch`] and nothing is sent.
async fn dial_keyed(sh: &Shared, destination: [u8; 16]) -> Result<LinkHandle, LinkError> {
    let to = Destination { hash: destination };
    let keys = route_keys(sh, destination).await;
    tracing::debug!(has_route = keys.is_some(), "mesh node: dialling");
    match keys {
        Some(k) => sh.layer.dial_with_identity(&to, &k).await,
        None => sh.layer.dial(&to).await,
    }
}

/// Whether an idle bound covers the longest keepalive: the Reticulum layer's
/// own rule where it exists, the same arithmetic where it does not.
#[cfg(feature = "transport-reticulum")]
fn idle_covers(idle: Duration, longest_keepalive_ms: u64) -> bool {
    super::rns::idle_timeout_covers(idle, longest_keepalive_ms)
}

/// The layer's rule, restated for a build without the Reticulum layer: the
/// bound must exceed the keepalive by twice the reaper's cadence (a quarter of
/// the bound, within 250 ms and 30 s).
#[cfg(not(feature = "transport-reticulum"))]
fn idle_covers(idle: Duration, longest_keepalive_ms: u64) -> bool {
    let tick = (idle / 4).clamp(Duration::from_millis(250), Duration::from_secs(30));
    idle >= Duration::from_millis(longest_keepalive_ms).saturating_add(tick * 2)
}

/// The MLS runtime's task. A store change (a row admitted, the host wrote
/// one) or a host verb runs a full round: Welcomes, Commits, forks, owed
/// Commits, the pool. Between them a timer round runs only the duties whose
/// time came, and reads nothing when none did. Two clocks, never mixed:
/// patience (a coalescing window, a deferral to the proposer) reads the awake
/// clock, `sh.clock`, which does not count time suspended; the world's time (a
/// vouch's term, a row's `asserted_at`) reads the host's clock,
/// `sh.life.awake.host()`, as POSIX ms (`wall_ms`). Both kinds of round park
/// while the node is quiet; a change seen while quiet is read on waking.
///
/// Rows the runtime places itself (a Commit, a Welcome, a pool KeyPackage, a
/// vouch, in a round or a host verb) are announced as a host's write is: one
/// `changed` bump after the round that placed them. The loop does not wake on
/// its own bump: the wake is a count, so a count that is exactly its own fire,
/// with nothing unread before it, is skipped; any other change runs a round.
#[cfg(feature = "rooms-mls")]
async fn mls_loop(sh: Arc<Shared>, m: Arc<MlsWire>, mut sd: watch::Receiver<bool>) {
    let quiet = sh.life.quiet.subscribe();
    let host = sh.life.awake.host();
    let mut changed = sh.changed.subscribe();
    let mut tick = tokio::time::interval(Duration::from_millis(MLS_TIMER_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first round reads everything the node already holds.
    let mut reads = true;
    // The last change count read, the rows placed when last announced, and
    // the loop's own unread fire: (the count read before it, its count).
    let mut seen = *changed.borrow_and_update();
    let mut announced = m.rows_placed();
    let mut own: Option<(u64, u64)> = None;
    // A read round runs at most once per `MLS_READ_GAP_MS`: rows admitted
    // meanwhile (of any family) are read by the one round after the gap,
    // never one round each.
    let mut next_read = tokio::time::Instant::now();
    let mut owed: VecDeque<MlsOut> = VecDeque::new();
    'rounds: loop {
        let world = u64::try_from(host.wall_ms()).unwrap_or(0);
        let events = if reads {
            m.on_tick(sh.clock.now_ms(), world).await
        } else {
            m.on_timer(sh.clock.now_ms(), world).await
        };
        owed.extend(events);
        for _ in 0..tell_owed(&sh.mls_tx, &mut owed) {
            sh.rec.count("mesh_mls_events_dropped", Scope::Node);
        }
        let placed = m.rows_placed();
        if placed != announced {
            announced = placed;
            own = Some((seen, sh.store_moved()));
        }
        let woken = loop {
            break tokio::select! {
                r = changed.changed() => {
                    if r.is_err() { break 'rounds }
                    let now = *changed.borrow_and_update();
                    let only_own = own
                        .take()
                        .is_some_and(|(before, mine)| now == mine && before.wrapping_add(1) == mine);
                    seen = now;
                    if only_own {
                        continue;
                    }
                    Some(true)
                }
                // A host verb is read at once.
                () = sh.mls_wake.notified() => Some(false),
                () = tick_unless_quiet(&mut tick, &quiet) => None,
                r = sd.changed() => {
                    if r.is_err() || *sd.borrow() { break 'rounds }
                    continue;
                }
            };
        };
        if woken == Some(true) {
            // Rows admitted: read no sooner than the gap after the last read
            // round, so admissions inside it are read by one round.
            tokio::select! {
                () = tokio::time::sleep_until(next_read) => {}
                r = sd.changed() => if r.is_err() || *sd.borrow() { break 'rounds },
            }
        }
        let woken = woken.is_some();
        if woken {
            // A change while quiet is read once the node wakes.
            let mut q = quiet.clone();
            if *q.borrow_and_update() {
                tokio::select! {
                    _ = q.wait_for(|q| !*q) => {}
                    r = sd.changed() => if r.is_err() || *sd.borrow() { break 'rounds },
                }
            }
            // This read covers every change made before it starts.
            seen = *changed.borrow_and_update();
            next_read = tokio::time::Instant::now() + Duration::from_millis(MLS_READ_GAP_MS);
        }
        reads = woken;
    }
}

/// Tell the host what is owed, in order, as far as its queue takes it; keep
/// the rest for a later round, so an event told once is not lost on a full
/// queue. Past [`MLS_EVENTS_OWED_MAX`] the oldest epoch is dropped first (the
/// next epoch tells it again); returns how many were dropped.
#[cfg(feature = "rooms-mls")]
fn tell_owed(tx: &mpsc::Sender<MlsOut>, owed: &mut VecDeque<MlsOut>) -> usize {
    let mut dropped = 0;
    while owed.len() > MLS_EVENTS_OWED_MAX {
        let at = owed
            .iter()
            .position(|e| matches!(e, MlsOut::Epoch { .. }))
            .unwrap_or(0);
        owed.remove(at);
        dropped += 1;
    }
    while let Some(e) = owed.pop_front() {
        match tx.try_send(e) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(e)) => {
                owed.push_front(e);
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                owed.clear();
                break;
            }
        }
    }
    dropped
}

/// The pacer's one task: release what the pacers hold when it is due, feed
/// them the layer's reading every observe tick, and sleep until the next wake
/// or an offer. Released units go to their link's task, which seals them in
/// order.
async fn pace_loop(sh: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    use super::pace::{PaceOut, OBSERVE_EVERY_MS};
    let mut observe = tokio::time::interval(Duration::from_millis(OBSERVE_EVERY_MS));
    observe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    loop {
        let now = sh.clock.now_ms();
        let polled = sh
            .pacers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .poll(now);
        for out in polled.out {
            match out {
                PaceOut::Send(q) => {
                    let route = sh
                        .pace_routes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&q.link)
                        .cloned();
                    match route {
                        Some(tx) => {
                            let link = q.link;
                            if tx.send(super::peer::PaceBack::Send(q)).is_err() {
                                sh.rec.count("mesh_pacer_route_closed", Scope::Link(link));
                            }
                        }
                        None => sh.rec.count("mesh_pacer_link_unknown", Scope::Node),
                    }
                }
                PaceOut::Drop { item, why } => {
                    // Counted by the pacer's own name; not a refusal of a peer.
                    sh.rec.count(why, sh.scope_of(item.link));
                    // The link's task counts its held bulk units; tell it this
                    // one will never come back.
                    let route = sh
                        .pace_routes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&item.link)
                        .cloned();
                    if let Some(tx) = route {
                        let _ = tx.send(super::peer::PaceBack::Dropped(item.class));
                    }
                }
                PaceOut::Wake(_) => {}
            }
        }
        let wait = polled
            .wake_at
            .map_or(1_000, |t| t.saturating_sub(now))
            .max(1);
        tokio::select! {
            () = sleep_unless_quiet(Duration::from_millis(wait), &quiet) => {}
            () = sh.pace_wake.notified() => {}
            () = tick_unless_quiet(&mut observe, &quiet) => {
                // The links' pacers read the layer's queue. They set nothing
                // at the layer: the node's rate has one setter
                // ([`Shared::set_uplink`]).
                sh.pacers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .on_tick(sh.clock.now_ms(), sh.layer.egress_age_ms());
            }
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

/// What the onion task is told.
#[derive(Debug)]
enum OnionMsg {
    /// A `CONP` frame, from a shaped link's cell (`shaped`) or bare.
    Frame {
        link: LinkHandle,
        shaped: bool,
        bytes: Vec<u8>,
    },
    /// Send a payload through the tier.
    Submit { payload: Vec<u8>, carry: Carry },
    /// A shaped link came up to this peer.
    Evidence { peer: PeerRef },
}

/// The one task that owns the onion wire's inputs: frames, the host's sends,
/// liveness evidence, the relay set read each period and the timer for the
/// packets held out their mixing delay. Outputs are carried out here, never
/// under the wire's lock.
async fn onion_loop(
    sh: Arc<Shared>,
    mut cmds: mpsc::Receiver<OnionMsg>,
    mut bare: mpsc::Receiver<(LinkHandle, Vec<u8>)>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut fetch = tokio::time::interval(ONION_FETCH_EVERY);
    fetch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    loop {
        let Some(wire) = sh.onion.as_ref() else {
            return;
        };
        let wake = wire
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_wake();
        let now = onion_now(&sh);
        let sleep = wake.map_or(Duration::from_millis(500), |at| {
            Duration::from_millis(at.saturating_sub(now))
        });
        let outs = tokio::select! {
            m = cmds.recv() => match m {
                Some(OnionMsg::Frame { link, shaped, bytes }) => {
                    let _ = link;
                    onion_on(&sh, OnionIn::Frame { from: link, shaped, frame: &bytes, now_ms: onion_now(&sh) })
                }
                Some(OnionMsg::Submit { payload, carry }) => {
                    onion_on(&sh, OnionIn::Submit { payload: &payload, carry, now_ms: onion_now(&sh) })
                }
                Some(OnionMsg::Evidence { peer }) => onion_on(
                    &sh,
                    OnionIn::Evidence {
                        relay: peer,
                        kind: LivenessEvidence::ShapedLinkUp,
                        now_ms: onion_now(&sh),
                    },
                ),
                None => return,
            },
            b = bare.recv() => match b {
                Some((link, bytes)) => onion_on(
                    &sh,
                    OnionIn::Frame { from: link, shaped: false, frame: &bytes, now_ms: onion_now(&sh) },
                ),
                None => return,
            },
            () = tick_unless_quiet(&mut fetch, &quiet) => {
                let ev = fetch_onion_relays(sh.store.as_ref(), onion_now(&sh)).await;
                onion_on(&sh, ev)
            }
            () = sleep_unless_quiet(sleep, &quiet) => onion_on(&sh, OnionIn::Tick { now_ms: onion_now(&sh) }),
            () = wait_true(&mut shutdown) => return,
        };
        onion_carry_out(&sh, outs).await;
    }
}

fn onion_now(sh: &Shared) -> u64 {
    u64::try_from(sh.clock.wall_ms()).unwrap_or(0)
}

fn onion_on(sh: &Shared, ev: OnionIn<'_>) -> Vec<OnionOut> {
    match sh.onion.as_ref() {
        Some(w) => w
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on(ev),
        None => Vec::new(),
    }
}

/// Carry out what the onion wire asked for.
async fn onion_carry_out(sh: &Arc<Shared>, outs: Vec<OnionOut>) {
    for o in outs {
        match o {
            OnionOut::Count { token } => sh.rec.count(token, Scope::Node),
            OnionOut::Exit { payload } => {
                let token = onion_exit(sh.store.as_ref(), &payload).await;
                sh.rec.count(token, Scope::Node);
            }
            OnionOut::SendShaped {
                next_dest,
                frame,
                own,
            } => {
                // The shaped identity link to that node, never any other.
                let link = {
                    let shaped = sh
                        .shaped
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    sh.lock()
                        .links
                        .iter()
                        .find(|(l, i)| {
                            i.plane == 0 && i.destination == Some(next_dest) && shaped.contains(l)
                        })
                        .map(|(l, _)| *l)
                };
                match (link, &sh.shape_tx) {
                    (Some(link), Some(tx)) => {
                        if tx.try_send(ShapeCmd::EnqueueOnion { link, frame }).is_err() {
                            sh.rec.count("onion_shape_queue_full", Scope::Link(link));
                        }
                    }
                    _ => sh.rec.count(
                        if own {
                            crate::onion::tokens::FIRST_HOP_UNSHAPED
                        } else {
                            crate::onion::tokens::NEXT_HOP_UNROUTABLE
                        },
                        Scope::Node,
                    ),
                }
            }
        }
    }
}

/// How often the shaper reads the store's seats in force again.
const SHAPE_SEATS_READ_MS: u64 = 60_000;
/// Count: the shaper's seat list changed.
const TOKEN_SHAPE_SEATS_CHANGED: &str = "mesh_shape_seats_changed";

/// The serve seats as the shaper knows them: the store's seats in force
/// joined with the host's, less this node.
#[derive(Default)]
struct ShapeSeats {
    known: std::collections::HashSet<PeerRef>,
    read_ms: Option<u64>,
    host_gen: Option<u64>,
}

impl ShapeSeats {
    /// Read again if the host's list changed or the last read is old. The new
    /// list when it differs from the one the book has.
    async fn refresh(&mut self, sh: &Shared) -> Option<Vec<PeerRef>> {
        let now = sh.clock.now_ms();
        let (gen, host) = {
            let g = sh
                .host_seats
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (g.0, g.1.clone())
        };
        let stale = self
            .read_ms
            .is_none_or(|at| now.saturating_sub(at) >= SHAPE_SEATS_READ_MS);
        if !stale && self.host_gen == Some(gen) {
            return None;
        }
        self.read_ms = Some(now);
        self.host_gen = Some(gen);
        // A failed read keeps the host's list: the store's part comes back
        // on the next read.
        let stored = sh.store.serve_seats().await.unwrap_or_default();
        let next: std::collections::HashSet<PeerRef> = stored
            .into_iter()
            .chain(host)
            .filter(|p| *p != sh.me)
            .collect();
        if next == self.known {
            return None;
        }
        self.known = next;
        sh.rec.count(TOKEN_SHAPE_SEATS_CHANGED, Scope::Node);
        let mut list: Vec<PeerRef> = self.known.iter().cloned().collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        Some(list)
    }
}

impl ShapeSeats {
    /// The facts of a link to `peer`: a seat when the list (refreshed first,
    /// and handed to the book if it changed) names it.
    async fn facts_of(
        &mut self,
        sh: &Arc<Shared>,
        wire: &mut ShapeWire,
        routes: &mut HashMap<LinkHandle, mpsc::Sender<ShapeToLink>>,
        peer: &PeerRef,
    ) -> PeerFacts {
        if let Some(list) = self.refresh(sh).await {
            let outs = wire.handle(ShapeInput::Seats(list), sh.clock.now_ms());
            apply_shape(sh, routes, outs);
        }
        PeerFacts {
            seat: self.known.contains(peer),
            ..PeerFacts::UNRESOLVED
        }
    }
}

/// A fresh 32-byte seed from the OS.
fn os_seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// The one task that owns the shaping book and the shapers. A link task tells
/// it what its link needs; it answers each link on that link's own channel.
/// Nothing here waits on a link.
async fn shape_loop(
    sh: Arc<Shared>,
    mut wire: ShapeWire,
    mut cmds: mpsc::Receiver<ShapeCmd>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut routes: HashMap<LinkHandle, mpsc::Sender<ShapeToLink>> = HashMap::new();
    let mut pending: HashMap<LinkHandle, VecDeque<Frame>> = HashMap::new();
    let mut refused_rows: HashMap<(LinkHandle, [u8; 32]), u8> = HashMap::new();
    let mut seats = ShapeSeats::default();
    let quiet = sh.life.quiet.subscribe();
    loop {
        let now = sh.clock.now_ms();
        let sleep = wire.next_wake().map_or(Duration::from_millis(500), |at| {
            Duration::from_millis(at.saturating_sub(now))
        });
        let input = tokio::select! {
            c = cmds.recv() => match c {
                Some(c) => match c {
                    ShapeCmd::Keyed { link, peer, initiator, part_size, direct, back } => {
                        routes.insert(link, back);
                        let facts = seats.facts_of(&sh, &mut wire, &mut routes, &peer).await;
                        Some(ShapeInput::Keyed {
                            link,
                            peer: Some(peer),
                            initiator,
                            part_size,
                            direct,
                            identity_plane: true,
                            facts,
                        })
                    }
                    ShapeCmd::Control { link, initiator, bytes } => Some(if initiator {
                        ShapeInput::Answer { link, bytes }
                    } else {
                        ShapeInput::Offer { link, bytes }
                    }),
                    ShapeCmd::Cell { link, plaintext } => {
                        Some(ShapeInput::Cell { link, plaintext })
                    }
                    ShapeCmd::Enqueue { link, frame } => {
                        let q = pending.entry(link).or_default();
                        if q.len() >= SHAPE_PENDING_MAX {
                            send_shape(&sh, &mut routes, link, ShapeToLink::Close("mesh_shape_backlog"));
                        } else {
                            q.push_back(frame);
                        }
                        None
                    }
                    ShapeCmd::EnqueueOnion { link, frame } => {
                        Some(ShapeInput::EnqueueOnion { link, frame })
                    }
                    ShapeCmd::DirectLost { link } => Some(ShapeInput::DirectLost { link }),
                    ShapeCmd::Closed { link } => {
                        routes.remove(&link);
                        pending.remove(&link);
                        refused_rows.retain(|(l, _), _| *l != link);
                        sh.forget_shaped(link);
                        Some(ShapeInput::Closed { link })
                    }
                },
                None => return,
            },
            () = sleep_unless_quiet(sleep, &quiet) => Some(ShapeInput::Tick),
            () = wait_true(&mut shutdown) => return,
        };
        let now = sh.clock.now_ms();
        if let Some(input) = input {
            let outs = wire.handle(input, now);
            note_peer_shaped_only(&sh, &wire, &outs);
            maybe_probe_bulk(&sh, &wire, &outs);
            apply_shape(&sh, &mut routes, outs);
        }
        // Frames waiting for lane room go in while there is room, in order.
        let links: Vec<LinkHandle> = pending.keys().copied().collect();
        for link in links {
            while let Some(frame) = pending.get(&link).and_then(|q| q.front().cloned()) {
                if !wire.is_shaped(link) {
                    // Not shaped (yet or any more): the frames wait for the
                    // release, or go with the link.
                    break;
                }
                let facts = row_facts_of(&sh, link, &frame);
                let missed = row_miss_for(&frame);
                let outs = wire.handle(
                    ShapeInput::Enqueue {
                        link,
                        frame,
                        row: facts,
                    },
                    now,
                );
                answer_refused_row(&sh, link, missed, &outs, &mut refused_rows);
                let full = outs.iter().any(
                    |o| matches!(o, ShapeOut::Refused { link: l, retry: true, .. } if *l == link),
                );
                apply_shape(&sh, &mut routes, outs);
                if full {
                    break;
                }
                if let Some(q) = pending.get_mut(&link) {
                    q.pop_front();
                }
            }
        }
    }
}

/// The plane facts of a row frame: the lane it rides (contact, as every row
/// did), the family the store named for it and its whole size. `None` while
/// the switch is off, for a frame that is not a row, and for a row whose
/// family the store has not named (it rides as before).
fn row_facts_of(sh: &Shared, link: LinkHandle, frame: &Frame) -> Option<RowFacts> {
    if !sh.row_facts {
        return None;
    }
    let Frame::Row {
        statement_id,
        statement,
        ..
    } = frame
    else {
        return None;
    };
    let family = sh.row_book.family_of(&statement_id.0)?;
    Some(RowFacts {
        lane: RowLane::Contact,
        family,
        whole_size: u64::try_from(statement.len()).unwrap_or(u64::MAX),
        bulk_link: link_peer(sh, link).is_some_and(|(p, _)| sh.bulk.is_up(&p)),
    })
}

/// Most `Miss` replies one refused row gets on one link. The wire has no final
/// form of "not on this link" (a `Miss` carries no reason on purpose), so the
/// peer's want for it backs off by the clamped hint and tries again; after this
/// many replies the node stops answering that row on that link and counts it
/// once, and the peer's want times out on its own backoff.
const ROW_REFUSED_MISSES: u8 = 5;
/// Most (link, row) pairs remembered for that count.
const ROW_REFUSED_TRACKED: usize = 4_096;

/// A row the plane rule (or the shaper's size bound) refused on this link is
/// never sent; the peer is told it is not available (a `Miss`) so its want
/// backs off by the hint instead of timing out and asking again at once. The
/// session carries on.
fn answer_refused_row(
    sh: &Arc<Shared>,
    link: LinkHandle,
    miss: Option<Frame>,
    outs: &[ShapeOut],
    refused_rows: &mut HashMap<(LinkHandle, [u8; 32]), u8>,
) {
    use crate::store_port::plane::{TOKEN_REFUSED_FRAME_LIMIT, TOKEN_REFUSED_TOO_LARGE};
    let Some(miss) = miss else { return };
    let refused = outs.iter().any(|o| {
        matches!(o, ShapeOut::Refused { token, .. }
            if *token == TOKEN_REFUSED_TOO_LARGE
                || *token == TOKEN_REFUSED_FRAME_LIMIT
                || *token == crate::mesh::shape::shaper::TOKEN_TOO_LARGE
                || *token == crate::mesh::shape::book::TOKEN_FILE_TOO_LARGE)
    });
    if !refused {
        return;
    }
    let Frame::Miss { ids, .. } = &miss else {
        return;
    };
    let Some(id) = ids.first().map(|i| i.0) else {
        return;
    };
    if refused_rows.len() >= ROW_REFUSED_TRACKED {
        refused_rows.clear();
    }
    let n = refused_rows.entry((link, id)).or_insert(0);
    if *n >= ROW_REFUSED_MISSES {
        if *n == ROW_REFUSED_MISSES {
            *n = n.saturating_add(1);
            sh.rec.count("mesh_row_refused_capped", Scope::Link(link));
        }
        return;
    }
    *n += 1;
    if let Some(out) = sh.lock().links.get(&link).map(|i| i.out.clone()) {
        let _ = out.try_send(miss);
    }
}

/// How long a peer is told to wait before asking again for a row this link
/// refuses by the plane rule (it is clamped to the peer's own retry bounds).
const ROW_REFUSED_RETRY_MS: u32 = 60_000;

/// The `Miss` that answers a row frame the plane rule may refuse.
fn row_miss_for(frame: &Frame) -> Option<Frame> {
    let Frame::Row { statement_id, .. } = frame else {
        return None;
    };
    Some(Frame::Miss {
        ids: vec![*statement_id],
        retry_after_ms: ROW_REFUSED_RETRY_MS,
    })
}

/// Queue one message for a link. A link whose queue is full is closed under
/// a named token and forgotten: the task never waits on a link.
fn send_shape(
    sh: &Arc<Shared>,
    routes: &mut HashMap<LinkHandle, mpsc::Sender<ShapeToLink>>,
    link: LinkHandle,
    m: ShapeToLink,
) {
    let Some(tx) = routes.get(&link) else { return };
    match tx.try_send(m) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            routes.remove(&link);
            sh.rec.refused("mesh_shape_link_backlog", Scope::Link(link));
            let sh2 = Arc::clone(sh);
            sh.spawn(async move { sh2.layer.close(link).await });
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            routes.remove(&link);
        }
    }
}

/// Carry out what the shaping wire asked for.
fn apply_shape(
    sh: &Arc<Shared>,
    routes: &mut HashMap<LinkHandle, mpsc::Sender<ShapeToLink>>,
    outs: Vec<ShapeOut>,
) {
    for o in outs {
        match o {
            ShapeOut::SendControl { link, bytes } => {
                send_shape(sh, routes, link, ShapeToLink::Control(bytes));
            }
            // A referral needs the store's key and route rows; until that is
            // read, the refused peer gets the next message alone, counted.
            ShapeOut::BuildReferral { link, then, .. } => {
                sh.rec.count("mesh_shape_referral_skipped", Scope::Node);
                send_shape(sh, routes, link, ShapeToLink::Control(then));
            }
            ShapeOut::Release { link, shaped, rate } => {
                if shaped {
                    sh.link_rate_tx(link).send_replace(rate);
                    sh.shaped
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(link);
                    // HOOKUP onion: a shaped link up to a peer is liveness
                    // evidence for it, if it is a relay.
                    let peer = sh.lock().links.get(&link).and_then(|i| match &i.state {
                        LinkState::Attributed { peer } => Some(peer.clone()),
                        _ => None,
                    });
                    if let (Some(tx), Some(peer)) = (&sh.onion_tx, peer) {
                        let _ = tx.try_send(OnionMsg::Evidence { peer });
                    }
                    // The blob plane learns the link is shaped: it carries no
                    // blob frames, and a file over the shaped tier's bound is
                    // refused by name where the pull is.
                    if let (Some(b), Some((p, d))) = (sh.blob.get(), link_peer(sh, link)) {
                        b.link_up(link, p, link_facts(sh, link, Some(d)));
                    }
                }
                send_shape(sh, routes, link, ShapeToLink::Release { shaped });
            }
            ShapeOut::CloseLink { link, token } => {
                send_shape(sh, routes, link, ShapeToLink::Close(token));
            }
            ShapeOut::EmitCell { link, plaintext } => {
                send_shape(sh, routes, link, ShapeToLink::Cell(plaintext));
            }
            ShapeOut::Deliver { link, frame } => {
                send_shape(sh, routes, link, ShapeToLink::Deliver(frame));
            }
            ShapeOut::Refused { link, token, retry } => {
                if !retry {
                    sh.rec.refused(token, Scope::Link(link));
                }
            }
            ShapeOut::Count { token } => sh.rec.count(token, Scope::Node),
            // HOOKUP onion: a CONP frame out of a shaped link's cell.
            ShapeOut::DeliverOnion { link, frame } => {
                if let Some(tx) = &sh.onion_tx {
                    if tx
                        .try_send(OnionMsg::Frame {
                            link,
                            shaped: true,
                            bytes: frame,
                        })
                        .is_err()
                    {
                        sh.rec.count("onion_intake_full", Scope::Link(link));
                    }
                } else {
                    sh.rec.count("onion_unshaped_link", Scope::Link(link));
                }
            }
        }
    }
}

/// The mailbox's host: the embedding host's words where it gave any, and the
/// runtime's own where it did not (counts, and the preferred peers as the
/// forwarders).
struct RuntimeMailHost {
    sh: Arc<Shared>,
    inner: Option<Arc<dyn MailHost>>,
    prefer: Vec<[u8; 16]>,
}

impl MailHost for RuntimeMailHost {
    fn deliver(&self, id: [u8; 16], recipient: [u8; RECIPIENT_LEN], bytes: Arc<[u8]>) {
        match &self.inner {
            Some(h) => h.deliver(id, recipient, bytes),
            None => self
                .sh
                .rec
                .count("mesh_mail_delivered_no_host", Scope::Node),
        }
    }

    fn outcome(&self, id: [u8; 16], outcome: SendOutcome) {
        if let Some(h) = &self.inner {
            h.outcome(id, outcome);
        }
    }

    fn count(&self, token: &'static str) {
        self.sh.rec.count(token, Scope::Node);
    }

    fn is_forwarder(&self, peer: &PeerRef) -> bool {
        if let Some(h) = &self.inner {
            return h.is_forwarder(peer);
        }
        self.sh.lock().links.values().any(|i| {
            i.plane == 0
                && matches!(&i.state, LinkState::Attributed { peer: p } if p == peer)
                && i.destination.is_some_and(|d| self.prefer.contains(&d))
        })
    }

    fn is_carrier(&self, peer: &PeerRef) -> bool {
        self.inner.as_ref().is_some_and(|h| h.is_carrier(peer))
    }
}

/// The one task that owns the mailbox wire: frames from its consumer, the
/// host's commands, the live link set every second, and the core's own wake.
async fn mail_loop(
    sh: Arc<Shared>,
    mut wire: MailWire,
    mut routed: mpsc::Receiver<Routed>,
    mut cmds: mpsc::Receiver<MailInput>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut live = tokio::time::interval(MAIL_LIVE_EVERY);
    live.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    let store_changes = sh.changed.subscribe();
    // An envelope's ttl is the world's time, asleep or not: the mailbox reads
    // the host's clock, not the awake one.
    let host = sh.life.awake.host();
    loop {
        let now = host.now_ms();
        let sleep = wire.next_wake().map_or(MAIL_LIVE_EVERY, |at| {
            Duration::from_millis(at.saturating_sub(now))
        });
        let input = tokio::select! {
            r = routed.recv() => match r { Some(r) => MailInput::Routed(r), None => return },
            c = cmds.recv() => match c { Some(c) => c, None => return },
            () = tick_unless_quiet(&mut live, &quiet) => {
                MailInput::Live(sh.lock().links.keys().copied().collect())
            }
            () = sleep_unless_quiet(sleep, &quiet) => MailInput::Tick,
            () = wait_true(&mut shutdown) => return,
        };
        if let MailInput::Routed(r) = &input {
            if mail_of_refused(&sh, r).await {
                sh.rec.count(TOKEN_MAIL_REFUSED_PEER, Scope::Node);
                continue;
            }
        }
        let now = host.now_ms();
        wire.handle(input, now);
        // Each membership ask is answered from the store: the mailbox's "room"
        // is a room KEY's thumbprint, `room_of_key` gives its group, and the
        // link's peer (a node) stands in that group by `node_member`. Anything
        // the store cannot say is `Unknown`, never `NotMember`: nothing is
        // announced on a guess, and the ask is made again later.
        let asks = wire.membership_asks(now);
        for ask in asks {
            let member = mail_membership(sh.store.as_ref(), &ask).await;
            wire.handle(
                MailInput::Membership {
                    link: ask.link,
                    room: ask.room,
                    member,
                },
                host.now_ms(),
            );
        }
        // Each recipient id a link claims is checked against the store before
        // any envelope is routed on it: a peer cannot take another's mail by
        // claiming its id.
        // A claim the store refused or could not place is put to it again
        // only after the store has changed: an idle link costs no read.
        wire.store_changed_to(*store_changes.borrow());
        let asks = wire.claim_asks(now);
        for ask in asks {
            let holds = mail_claim(sh.store.as_ref(), &ask).await;
            wire.handle(
                MailInput::Claim {
                    link: ask.link,
                    id: ask.id,
                    holds,
                },
                host.now_ms(),
            );
        }
    }
}

/// Whether `r` is sealed mail this node does not take: its link's peer is
/// refused, and it is not addressed to a key of a room both are in (CC 3.4:
/// "a message outside a room both are in"). The row inside an envelope that
/// somebody else carried here meets the refusal at the store.
async fn mail_of_refused(sh: &Shared, r: &Routed) -> bool {
    use crate::store_port::{peer_thumbprint, NodeStanding};
    let (Some(peer), Frame::Sealed { recipient, .. }) = (&r.peer, &r.frame) else {
        return false;
    };
    if !refuses(sh, peer).await {
        return false;
    }
    let Ok(Some(group)) = sh.store.room_of_key(recipient).await else {
        return true;
    };
    for node in [&sh.me, peer] {
        let Some(node) = peer_thumbprint(node) else {
            return true;
        };
        if !matches!(
            sh.store.node_member(&group, &node).await,
            Ok(NodeStanding::Itself(_) | NodeStanding::Through { .. })
        ) {
            return true;
        }
    }
    false
}

/// The store's word on one claimed recipient id: does the link's peer (a
/// node) answer for it. An identity key: the node's own key, or a key of the
/// person who owns the node (`node_answers_for`). A room key: the node stands
/// in that key's room (`room_of_key`, `node_member`), the rule a room id is
/// announced by. `Unknown` for anything the store cannot say; never `Holds`
/// on a guess.
pub(crate) async fn mail_claim(
    store: &dyn crate::store_port::StorePort,
    ask: &crate::mesh::wire::mailbox::ClaimAsk,
) -> crate::mesh::wire::mailbox::Claim {
    use crate::mesh::wire::mailbox::Claim;
    use crate::store_port::{AnswersFor, NodeStanding};
    let Some(node) = crate::store_port::peer_thumbprint(&ask.peer) else {
        return Claim::Unknown;
    };
    let by_identity = store.node_answers_for(&node, &ask.id).await;
    if matches!(by_identity, Ok(AnswersFor::Yes)) {
        return Claim::Holds;
    }
    match store.room_of_key(&ask.id).await {
        Ok(Some(group)) => match store.node_member(&group, &node).await {
            Ok(NodeStanding::Itself(_) | NodeStanding::Through { .. }) => Claim::Holds,
            Ok(NodeStanding::NotMember) => Claim::Refused,
            Ok(NodeStanding::Waiting(_)) | Err(_) => Claim::Unknown,
        },
        // Not a room key the store knows: the identity answer stands. A key
        // the store holds nothing about is nobody's it can name: unverifiable.
        Ok(None) => match by_identity {
            Ok(AnswersFor::No) => Claim::Refused,
            Ok(AnswersFor::UnknownKey) => Claim::Unverifiable,
            _ => Claim::Unknown,
        },
        Err(_) => Claim::Unknown,
    }
}

/// The store's word on one mailbox membership ask: is the link's peer (a node)
/// in the room the presented room key belongs to. `Unknown` for anything the
/// store cannot say (a room key with no held record naming a room, a wait, an
/// unavailable read).
pub(crate) async fn mail_membership(
    store: &dyn crate::store_port::StorePort,
    ask: &crate::mesh::wire::mailbox::MemberAsk,
) -> Membership {
    use crate::store_port::NodeStanding;
    let Some(node) = crate::store_port::peer_thumbprint(&ask.peer) else {
        return Membership::Unknown;
    };
    let Ok(Some(group)) = store.room_of_key(&ask.room).await else {
        return Membership::Unknown;
    };
    match store.node_member(&group, &node).await {
        Ok(NodeStanding::Itself(_) | NodeStanding::Through { .. }) => Membership::Member,
        Ok(NodeStanding::NotMember) => Membership::NotMember,
        Ok(NodeStanding::Waiting(_)) | Err(_) => Membership::Unknown,
    }
}

/// Resolves when the shutdown value is true (or its sender is gone).
async fn wait_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Count what the link layer lost of this node's packets since `seen`
/// ([`LinkLayer::egress_lost`]); it was counted there and read by nobody
/// (CIRISServer#1122).
fn count_egress_lost(sh: &Shared, seen: &mut EgressLost) {
    let now = sh.layer.egress_lost();
    for (token, all, before) in [
        (
            TOKEN_EGRESS_REFUSED_AUDIO,
            now.refused_audio,
            seen.refused_audio,
        ),
        (
            TOKEN_EGRESS_REFUSED_VIDEO,
            now.refused_video,
            seen.refused_video,
        ),
        (
            TOKEN_EGRESS_REFUSED_OTHER,
            now.refused_other,
            seen.refused_other,
        ),
        (TOKEN_EGRESS_AGED_MEDIA, now.aged_media, seen.aged_media),
        (TOKEN_INGRESS_SHED, now.shed_in, seen.shed_in),
        (TOKEN_INGRESS_UNKNOWN, now.unknown_in, seen.unknown_in),
        (TOKEN_INGRESS_EVENTS, now.events_in, seen.events_in),
        (
            TOKEN_REQUEST_OVER_SOURCE,
            now.requests_over_source,
            seen.requests_over_source,
        ),
        (
            TOKEN_REQUEST_OVER_INTERFACE,
            now.requests_over_interface,
            seen.requests_over_interface,
        ),
    ] {
        // A layer that was built anew counts from nothing again.
        let n = all.checked_sub(before).unwrap_or(all);
        if n > 0 {
            sh.rec.count_by(token, Scope::Node, n);
        }
    }
    *seen = now;
}

/// The pacer task's egress port: how far behind the way out is, and the one
/// way a rate reaches the link layer ([`Shared::set_uplink`]). The links'
/// pacers (`pace_loop`) set nothing there.
///
/// The layer's own age says nothing while no rate is set, and a rate was set only
/// once it said something: a call on a line too narrow for it was never told
/// (CIRISServer#1130). So the call's far ends say it ([`CallWire::line`]);
/// and where they are too old to, media that a full queue refused does.
struct LayerEgress {
    sh: Arc<Shared>,
    /// Media refused so far.
    refused: AtomicU64,
}

/// What refused media reads as (ms): over the budget's bound.
const REFUSED_READS_MS: u64 = super::budget::MD_ABOVE_MS + 50;

impl EgressPort for LayerEgress {
    fn egress_age_ms(&self) -> Option<u64> {
        let lost = self.sh.layer.egress_lost();
        let refused = lost.refused_audio + lost.refused_video;
        let more = refused > self.refused.swap(refused, Ordering::Relaxed);
        self.sh
            .layer
            .egress_age_ms()
            .max(more.then_some(REFUSED_READS_MS))
    }

    fn line(&self) -> Option<super::budget::LineReading> {
        self.sh.call.get()?.line()
    }

    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        self.sh.set_uplink(rate_bps, floor_bps, media_age_bound_ms);
    }
}

/// Counted each time the link layer is given another rate.
pub const TOKEN_UPLINK_RATE_SET: &str = "mesh_uplink_rate_set";

impl Shared {
    /// Give the link layer its rate for everything this node sends, with the
    /// bulk floor and the age bound of media. The node's one call of
    /// [`LinkLayer::set_egress`].
    ///
    /// The link layer orders what waits in the node by rank (control, sound,
    /// pictures, then streams by theirs), and something waits there only
    /// under a rate. The rate is:
    ///
    /// - what the host was told the uplink takes
    ///   ([`WireConfig::uplink_bps`]), less five in a hundred: the layer
    ///   counts its own frames and not what the network adds to them;
    /// - else `pacer_bps`, what the pacer's budget asks of the layer while
    ///   it is in force. That is above the budget itself on purpose: a rate
    ///   at or under what the pacer hands over would make the node's own
    ///   queue read as a full line, and the budget would cut for ever. The
    ///   budget is not a measure of the uplink; the link layer is to find
    ///   that itself, and this is where its number will go;
    /// - else none: nothing limits the node, packets leave as the interfaces
    ///   take them and nothing waits in the node.
    ///
    /// Streams are not charged to the pacer and are not held by it: each
    /// link's session paces itself, under this rate.
    fn set_uplink(&self, pacer_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        let rate = match self.uplink_told {
            Some(told) => Some((told.saturating_mul(95) / 100).max(1)),
            None => pacer_bps,
        };
        if rate.is_some() {
            self.rec.count(TOKEN_UPLINK_RATE_SET, Scope::Node);
        }
        self.layer.set_egress(rate, floor_bps, media_age_bound_ms);
    }
}

/// Where the pacer task sends what it releases: media units to the call,
/// blob pieces to their link's frame queue.
struct RuntimePaceSink {
    sh: Arc<Shared>,
}

#[async_trait]
impl PaceSink for RuntimePaceSink {
    async fn send(&self, item: Queued) {
        match item.lane {
            super::pace::Lane::Datagram => match self.sh.call.get() {
                Some(c) => c.pace_sink().send(item).await,
                None => self
                    .sh
                    .rec
                    .count("mesh_pace_datagram_unrouted", self.sh.scope_of(item.link)),
            },
            super::pace::Lane::Channel => {
                let link = item.link;
                if let Some(frame) = unit_frame(&item) {
                    let out = self.sh.lock().links.get(&link).map(|i| i.out.clone());
                    if let Some(out) = out {
                        // PaceDone::Sent follows either way.
                        let _ = out.try_send(frame);
                    }
                } else {
                    self.sh
                        .rec
                        .count("mesh_pace_channel_unrouted", self.sh.scope_of(link));
                }
            }
        }
    }

    fn dropped(&self, item: Queued, why: &'static str) {
        match item.lane {
            super::pace::Lane::Datagram => {
                if let Some(c) = self.sh.call.get() {
                    c.pace_sink().dropped(item, why);
                    return;
                }
                self.sh.rec.count(why, self.sh.scope_of(item.link));
            }
            super::pace::Lane::Channel => self.sh.rec.count(why, self.sh.scope_of(item.link)),
        }
    }
}

/// The blob plane's view of the runtime: which link reaches a peer, its
/// facts, its frame queue, and asking for a link.
struct RuntimeHub {
    sh: Arc<Shared>,
}

impl BlobHub for RuntimeHub {
    fn link_to(&self, peer: &PeerRef) -> Option<(LinkHandle, LinkFacts)> {
        let g = self.sh.lock();
        let of_peer = |plane: u8| {
            g.links.iter().find(|(_, i)| {
                i.plane == plane
                    && matches!(&i.state, LinkState::Attributed { peer: p } if p == peer)
            })
        };
        // With a bulk link up that carries replication, blob frames ride it:
        // a shaped identity link carries none.
        let (link, info) = if self.sh.bulk.is_up(peer) {
            of_peer(PLANE_MEDIA).or_else(|| of_peer(0))?
        } else {
            of_peer(0)?
        };
        Some((*link, link_facts(&self.sh, *link, info.destination)))
    }

    fn out(&self, link: LinkHandle) -> Option<mpsc::Sender<Frame>> {
        self.sh.lock().links.get(&link).map(|i| i.out.clone())
    }

    fn stream_port(&self, link: LinkHandle) -> Option<crate::mesh::streams::StreamPort> {
        self.sh.stream_port(link)
    }

    fn shaped_file_max(&self) -> Option<u64> {
        self.sh
            .own_shaped_only
            .then_some(crate::store_port::plane::SHAPED_FILE_MAX)
    }

    /// No bulk link will ever come up to `peer` on this link: this node is
    /// shaped-only, the peer is, or the peer declined the bulk statement.
    fn bulk_never(&self, peer: &PeerRef) -> bool {
        if self.sh.own_shaped_only || self.sh.bulk.is_declined(peer) {
            return true;
        }
        let dest = self.sh.lock().links.values().find_map(|i| match &i.state {
            LinkState::Attributed { peer: p } if i.plane == 0 && p == peer => i.destination,
            _ => None,
        });
        dest.is_some_and(|d| peer_is_shaped_only(&self.sh, &d))
    }

    fn want_link(&self, peer: &PeerRef, _room: Option<RoomRef>) {
        // The identity link: the dial policy dials the peer's destination.
        let (sh, peer) = (Arc::clone(&self.sh), peer.clone());
        self.sh.spawn(async move {
            if let Ok(RouteAnswer::Usable { route, .. }) =
                sh.store.node_route(&peer, sh.clock.wall_ms()).await
            {
                sh.dial_event(DialEvent::WantPeer {
                    destination: route.destination_hash,
                });
            }
        });
    }
}

/// What the blob plane needs to know of a link: how good its path is (direct
/// 0, neighbour 1, forwarded or unknown 2), the longest piece it carries, and
/// whether it is shaped (no shaper is wired: never).
fn link_facts(sh: &Shared, link: LinkHandle, destination: Option<[u8; 16]>) -> LinkFacts {
    let path = destination.map_or(PathKind::Unknown, |d| sh.layer.path_of(link, d));
    LinkFacts {
        path_rank: match path {
            PathKind::Direct => 0,
            PathKind::Neighbour => 1,
            PathKind::Forwarded { .. } | PathKind::Unknown => 2,
        },
        piece_max: blob_piece_max(sh.layer.part_size(link)),
        shaped: sh
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&link),
    }
}

/// What the direct-link wire tells the runtime: a path change goes to the dial
/// policy (not a close, no backoff); a re-profile is counted here (the
/// replication session and the media port read the part size live).
// The pump hands each notice over; the match takes it apart by value.
#[allow(clippy::needless_pass_by_value)]
fn direct_notice(sh: &Arc<Shared>, n: DirectNotice) {
    match n {
        DirectNotice::PathIs { link, path } => {
            sh.dial_event(DialEvent::PathChanged {
                link,
                path,
                now_ms: sh.clock.now_ms(),
            });
            sh.rec.count("mesh_node_path_changed", sh.scope_of(link));
            media_path_moved(sh, link, path);
            if let Some(c) = sh.call.get() {
                c.on_path_changed(link, path);
            }
        }
        DirectNotice::Reprofile { link, profile, .. } => {
            // HOOKUP pacer and blob: the path moved, so the budget forgets the
            // old path's estimate and reads the new profile, and the blob
            // plane takes the link's new piece size.
            let attributed = sh.lock().links.get(&link).and_then(|i| match &i.state {
                LinkState::Attributed { peer } => Some((peer.clone(), i.destination)),
                _ => None,
            });
            if let (Some(tx), Some((_, Some(dest)))) = (&sh.shape_tx, &attributed) {
                if !matches!(
                    sh.layer.path_of(link, *dest),
                    PathKind::Neighbour | PathKind::Direct
                ) {
                    let _ = tx.try_send(ShapeCmd::DirectLost { link });
                }
            }
            if let (Some(b), Some((peer, dest))) = (sh.blob.get(), attributed) {
                b.link_up(link, peer, link_facts(sh, link, dest));
            }
            sh.pacers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .on_path_changed(sh.clock.now_ms(), link, profile);
            sh.pace_wake.notify_one();
            sh.rec.count("mesh_node_reprofile", sh.scope_of(link));
        }
    }
}

/// The counter a budget transition is booked under.
fn budget_token(kind: &PathEventKind) -> &'static str {
    match kind {
        PathEventKind::BudgetEngaged { .. } => TOKEN_BUDGET_ENGAGED,
        PathEventKind::BudgetCut { .. } => TOKEN_BUDGET_CUT,
        _ => TOKEN_BUDGET_LIFTED,
    }
}

/// Book a path event's counter where it has one, under the peer when the link
/// is attributed (else the link).
fn count_path_event(
    rec: &Recorder,
    link: LinkHandle,
    peer: Option<&PeerRef>,
    kind: &PathEventKind,
) {
    let token = match kind {
        PathEventKind::DirectUp { .. } => TOKEN_DIRECT_UP,
        PathEventKind::DirectDown { .. } => TOKEN_DIRECT_DOWN,
        PathEventKind::DirectProposed {
            proposed_by_us: true,
            ..
        } => TOKEN_DIRECT_PROPOSED,
        PathEventKind::DirectProposed { .. } => TOKEN_DIRECT_ACCEPTED,
        _ => return,
    };
    let scope = peer.map_or(Scope::Link(link), |p| Scope::Peer(p.clone()));
    rec.count(token, scope);
}

/// The dial policy's event for a link that closed, by the layer's reason.
/// The idle reaper and this node's own close are not failures and start no
/// backoff; the peer's close, the stall guard, a vanished link and an
/// unknown reason follow the failure path (a link that died young is one).
#[must_use]
pub fn close_event(reason: Option<CloseReason>, link: LinkHandle, now_ms: u64) -> DialEvent {
    match reason {
        Some(CloseReason::IdleReap | CloseReason::LocalClose) => {
            DialEvent::LinkClosedClean { link, now_ms }
        }
        _ => DialEvent::LinkClosed { link, now_ms },
    }
}

/// How long a media link with no call using it is kept.
const MEDIA_IDLE: Duration = Duration::from_secs(15);
/// How long the end that did not dial keeps one opened before it is in a call. The end
/// that dialled closes it after [`MEDIA_IDLE`]; this one cannot know that it rings.
const MEDIA_IDLE_OPENED_TO: Duration = Duration::from_secs(90);
/// How long a call that rings holds its links at most, should nobody say that it is over.
const EXPECTED_FOR: Duration = Duration::from_secs(90);
/// How long the same call may ring in all, however often it is said again: a phone that
/// is rung at for hours can't rest.
const EXPECTED_IN_ALL: Duration = Duration::from_mins(3);
/// To how many nodes one call that rings opens links ahead, and how many calls may ring.
const EXPECTED_NODES: usize = 8;
const EXPECTED_CALLS: usize = 4;
/// How often the media keeper looks.
const MEDIA_KEEP_EVERY: Duration = Duration::from_millis(500);
/// Counted for each media dial that outlived its window and was dropped for a
/// retry.
pub const TOKEN_MEDIA_DIAL_WINDOW_EXPIRED: &str = "mesh_media_dial_window_expired";
/// Forget every dial in flight for [`MEDIA_DIAL_WINDOW`] or longer, so the
/// keeper dials again; how many were forgotten.
fn forget_expired_dials(
    dialling: &mut HashMap<[u8; 16], tokio::time::Instant>,
    now: tokio::time::Instant,
) -> u64 {
    let before = dialling.len();
    dialling.retain(|_, t| now.duration_since(*t) < MEDIA_DIAL_WINDOW);
    u64::try_from(before - dialling.len()).unwrap_or(u64::MAX)
}

/// How long a dial for a media link may be in flight before another is tried.
const MEDIA_DIAL_WINDOW: Duration = Duration::from_secs(10);
/// The longest a peer that could not open a media link is not asked again.
const NO_MEDIA_FOR: Duration = Duration::from_mins(10);
/// How long it is not asked the first time: two failed dials can be a busy
/// moment, not a peer with no media plane. The wait doubles each time the
/// peer is barred again, up to [`NO_MEDIA_FOR`], and starts over once a media
/// link to it has stayed up.
const NO_MEDIA_FIRST: Duration = Duration::from_secs(10);
/// Media link dials that fail before attribution, before a peer is taken to
/// be one that cannot open a media link.
const MEDIA_FAILS_TO_FALLBACK: u32 = 2;
/// How long a responder holds a media open whose standing read cannot answer
/// yet (a wait), or whose peer the running call's roster does not name yet,
/// re-reading it, before it refuses. A wait is never a refusal: the dialler's
/// early close of a refused open counts as a failed dial, and two of them bar
/// the peer. The hold ends early the moment the peer is noted as agreed to
/// carry bulk replication, or the roster names it. Longer than the dialler's
/// early-close bound, so a hold that does run out is not counted against the
/// dialler.
const MEDIA_OPEN_HOLD: Duration = Duration::from_secs(8);
/// The refusal token of an open whose standing read cannot answer yet.
const MEDIA_WAIT_STANDING: &str = "mesh_media_wait_standing";
/// The refusal of an open from a peer the running call's roster does not
/// name. Answered only once [`MEDIA_OPEN_HOLD`] has run out with the peer
/// still off the roster: the roster the host supplies can lag the dialler's
/// (a joiner, a restarted callee), and a refusal at once would bar the peer.
const MEDIA_REFUSED_NOT_ON_ROSTER: &str = "mesh_media_refused_not_on_roster";
/// Counted each time an open from a peer off the roster is held for the
/// roster to change.
const MEDIA_OPEN_HELD_ROSTER: &str = "mesh_media_open_held_roster";
/// How long a call waits before asking the store's standing read again.
const MEDIA_STANDING_RETRY: Duration = Duration::from_secs(5);
/// A media link this end dialled that ends sooner than this after it came up
/// is a failed dial.
const MEDIA_EARLY_CLOSE_MS: u64 = 5_000;
// A held open that runs out is closed after the dialler's early-close bound,
// so it never counts as a failed dial there (a 47.0.2 dialler included).
const _: () = assert!(MEDIA_OPEN_HOLD.as_millis() > MEDIA_EARLY_CLOSE_MS as u128);

/// How long the media link a newer one took over from stays open at the end
/// that dialled both: what was sent on it before the far end changed over
/// still arrives.
const MEDIA_MOVE_LINGER: Duration = Duration::from_secs(3);
/// By when the far end must have changed over. One that still sends on the
/// older link then has not taken the newer one, which is closed instead.
const MEDIA_MOVE_PROVEN_BY: Duration = Duration::from_secs(12);
/// The end that did not dial closes neither of the two, unless the dialler has
/// not closed the older one by then.
const MEDIA_MOVE_FAR_BOUND: Duration = Duration::from_secs(30);
/// How often a link that is being left is looked at.
const MEDIA_MOVE_CHECK: Duration = Duration::from_secs(1);
/// The longest wait between two tries to move a call to a peer's new path.
const MEDIA_MOVE_RETRY_MAX: Duration = Duration::from_mins(1);
// The newer link is handed to the call a crossing settle after it is
// attributed, and the open may be held: both fit before the verdict.
const _: () = assert!(MEDIA_MOVE_PROVEN_BY.as_millis() > MEDIA_OPEN_HOLD.as_millis());

/// A dial that moves a running call onto the path its peer is reached by now.
struct MoveTry {
    /// Tries so far in this episode.
    tries: u32,
    /// The dial under way, since when.
    since: Option<tokio::time::Instant>,
    /// No other try before this.
    next: tokio::time::Instant,
    /// The link the last dial came up as.
    link: Option<LinkHandle>,
}

/// Whether the media link in use should give way to one on another path: a
/// relayed one once the peer is reached directly (`direct`) and a new dial
/// would go that way (`dials_direct`); one on the punched path once that path
/// is gone, whatever way is left. The end that dialled the link moves it, so
/// the two ends never both dial.
fn media_move_due(held: MediaHeld, direct: bool, dials_direct: impl FnOnce() -> bool) -> bool {
    held.initiator
        && match held.path {
            PathKind::Neighbour => false,
            PathKind::Direct => !direct,
            _ => direct && dials_direct(),
        }
}

/// The identity link `link` travels `path` now: the keeper moves a running
/// call's media link after it.
fn media_path_moved(sh: &Arc<Shared>, link: LinkHandle, path: PathKind) {
    let Some(dest) = sh.lock().links.get(&link).and_then(|i| i.destination) else {
        return;
    };
    {
        let mut st = sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if path == PathKind::Direct {
            st.direct.insert(link, dest);
        } else if st.direct.remove(&link).is_some() && st.dialling.remove(&dest).is_some() {
            // It went out over the path that is gone, and nobody hears it there: the next
            // goes the way that is left, at once.
            sh.rec.count(TOKEN_MEDIA_DIAL_PATH_GONE, Scope::Node);
        }
        st.moves.remove(&dest);
    }
    sh.media_wake.notify_one();
}

/// A call's link on a direct path has gone silent, and the peer was asked for life.
pub const TOKEN_MEDIA_PATH_ASKED: &str = "mesh_media_path_asked";
/// A call's dial was given up with the direct path it went out over.
pub const TOKEN_MEDIA_DIAL_PATH_GONE: &str = "mesh_media_dial_path_gone";

/// Say something on the link between the two nodes that the far end's transport confirms. A
/// punched path that is gone shows by that in a second or two, and the link goes back to the
/// relay; by silence alone it shows after fifteen (#1276). The frame says nothing: it is a
/// `Miss` of no statement, which every version takes.
fn ask_for_life(sh: &Shared, dest: [u8; 16]) {
    let between: Vec<_> = sh
        .lock()
        .links
        .values()
        .filter(|i| {
            i.plane == 0
                && i.destination == Some(dest)
                && matches!(i.state, LinkState::Attributed { .. })
        })
        .map(|i| i.out.clone())
        .collect();
    for out in between {
        let _ = out.try_send(Frame::Miss {
            ids: Vec::new(),
            retry_after_ms: 0,
        });
    }
    sh.rec.count(TOKEN_MEDIA_PATH_ASKED, Scope::Node);
}

/// How often a call's link is looked at for life.
const MEDIA_HUSH_LOOK: Duration = Duration::from_millis(500);
/// How long nothing comes in on one that travels a direct path until the peer is asked, and
/// asked again.
const MEDIA_HUSH: Duration = Duration::from_millis(1_500);

/// Whether anything comes in on a call's link.
struct Hush {
    heard: u64,
    since: tokio::time::Instant,
    next: tokio::time::Instant,
}

impl Hush {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            heard: 0,
            since: now,
            next: now + MEDIA_HUSH_LOOK,
        }
    }

    /// One look: whether it has been silent for so long that the peer is to be asked.
    fn look(&mut self, port: Option<&MediaPort>) -> bool {
        let now = tokio::time::Instant::now();
        self.next = now + MEDIA_HUSH_LOOK;
        let heard = port.map_or(0, |p| p.counters().delivered);
        if heard != self.heard {
            (self.heard, self.since) = (heard, now);
        }
        let ask = now.duration_since(self.since) >= MEDIA_HUSH;
        if ask {
            self.since = now;
        }
        ask
    }
}

/// An identity link kept for a call to a peer that cannot open a media link.
struct Stashed {
    dest: [u8; 16],
    input: CallLinkInput,
}

/// What the media keeper tracks. One lock, never held across an await.
#[derive(Default)]
struct MediaState {
    /// Peers a call needs a media link to now.
    wanted: std::collections::HashSet<PeerRef>,
    /// Calls that ring, and whom they are for ([`MeshHandle::expect_call`]).
    expected: HashMap<crate::call::types::CallId, Expected>,
    /// The room each wanted peer is wanted for.
    rooms: HashMap<PeerRef, crate::call::types::RoomRef>,
    /// Where each wanted peer is dialled.
    dests: HashMap<PeerRef, [u8; 16]>,
    /// When a destination was last wanted or last had a call use it.
    last_used: HashMap<[u8; 16], tokio::time::Instant>,
    /// Dials in flight.
    dialling: HashMap<[u8; 16], tokio::time::Instant>,
    /// Failed dials in a row, and when to try next.
    fails: HashMap<[u8; 16], (u32, tokio::time::Instant)>,
    /// When each destination's media link was first seen up (a link that
    /// stays up long enough clears its failed dials).
    up_since: HashMap<[u8; 16], tokio::time::Instant>,
    /// Peers that cannot open a media link, until.
    no_media: HashMap<[u8; 16], tokio::time::Instant>,
    /// How many times in a row each peer was barred from media (a media link
    /// that stays up clears it): the bar's length doubles with it.
    bars: HashMap<[u8; 16], u32>,
    /// Peers that agreed to carry replication on a bulk link, by destination:
    /// the keeper holds a link to each (the lower destination dials).
    bulk_dests: std::collections::HashSet<[u8; 16]>,
    /// When something was last said on the bulk link to each only to keep it.
    bulk_said: HashMap<[u8; 16], tokio::time::Instant>,
    /// The identity links on a punched path, with their destination. That path
    /// is the link's own: it is gone when the link is.
    direct: HashMap<LinkHandle, [u8; 16]>,
    /// Calls being moved to their peer's new path.
    moves: HashMap<[u8; 16], MoveTry>,
}

/// Whom a call that rings is for.
struct Expected {
    room: crate::call::types::RoomRef,
    peers: Vec<PeerRef>,
    since: tokio::time::Instant,
    /// When it was last said.
    told: tokio::time::Instant,
    until: tokio::time::Instant,
}

impl MediaState {
    /// The peers a media link is held to: those in a call, and those one rings at.
    fn needed(&self, now: tokio::time::Instant) -> std::collections::HashSet<PeerRef> {
        let rung = self.expected.values().filter(|e| e.until > now);
        let rung = rung.flat_map(|e| &e.peers);
        self.wanted.iter().chain(rung).cloned().collect()
    }

    /// Whether `dest` is reached over a punched path now.
    fn is_direct(&self, dest: &[u8; 16]) -> bool {
        self.direct.values().any(|d| d == dest)
    }

    /// Start a try to move the call with `dest`, unless one is under way or the
    /// wait after the last is not over.
    fn try_move(&mut self, dest: [u8; 16], now: tokio::time::Instant) -> bool {
        let m = self.moves.entry(dest).or_insert(MoveTry {
            tries: 0,
            since: None,
            next: now,
            link: None,
        });
        if m.since
            .is_some_and(|s| now.duration_since(s) < MEDIA_DIAL_WINDOW)
            || now < m.next
        {
            return false;
        }
        m.since = Some(now);
        m.next = now + Duration::from_secs(1u64 << m.tries.min(6)).min(MEDIA_MOVE_RETRY_MAX);
        m.tries = m.tries.saturating_add(1);
        true
    }

    /// Bar `dest` from media dials after failed dials: for [`NO_MEDIA_FIRST`]
    /// the first time, doubling each time in a row, up to [`NO_MEDIA_FOR`].
    /// Returns when the bar ends.
    fn bar(&mut self, dest: [u8; 16], now: tokio::time::Instant) -> tokio::time::Instant {
        let n = self.bars.entry(dest).or_insert(0);
        *n = n.saturating_add(1);
        let shift = n.saturating_sub(1).min(16);
        let wait = NO_MEDIA_FIRST
            .saturating_mul(1u32 << shift)
            .min(NO_MEDIA_FOR);
        let until = now + wait;
        self.no_media.insert(dest, until);
        self.fails.remove(&dest);
        until
    }

    /// A media link to `dest` stayed up: its failed dials and bars are over.
    fn stayed_up(&mut self, dest: &[u8; 16]) {
        self.fails.remove(dest);
        self.bars.remove(dest);
    }
}

/// The node's MLS runtime as a call asks it. Each verb wakes the MLS loop, so
/// a join or an add is a round now and not at the next tick.
#[cfg(feature = "rooms-mls")]
struct NodeCallGroups(Arc<Shared>);

#[cfg(feature = "rooms-mls")]
#[async_trait::async_trait]
impl crate::call::group::CallGroups for NodeCallGroups {
    async fn enter(
        &self,
        room: &crate::call::types::RoomRef,
        call: crate::call::types::CallId,
        opened: bool,
    ) -> Result<crate::call::group::EnteredGroup, crate::call::group::CallGroupError> {
        use crate::call::group::{CallGroupError, EnteredGroup};
        let m = self.0.mls.as_ref().ok_or(CallGroupError::NoSeat)?;
        let world = u64::try_from(self.0.life.awake.host().wall_ms()).unwrap_or(0);
        let view = if opened {
            m.start_call_group(room, call, world).await
        } else {
            m.enter_call(room, call, world).await
        }
        .map_err(|e| match e {
            MlsWireError::NoSeat => CallGroupError::NoSeat,
            e => CallGroupError::Unavailable(e.to_string()),
        })?;
        let group = crate::rooms::mls::ids::GroupRef::Call {
            room: room.to_string(),
            call,
        }
        .group_id()
        .map_err(|_| CallGroupError::NoSeat)?;
        self.0.mls_wake.notify_one();
        Ok(EnteredGroup { group, view })
    }

    async fn let_in(
        &self,
        room: &crate::call::types::RoomRef,
        call: crate::call::types::CallId,
        member: &str,
        device: &str,
    ) {
        if let Some(m) = self.0.mls.as_ref() {
            // Refused or not answered: the device asks again.
            if m.call_add(room, &call, member, device, self.0.clock.now_ms())
                .await
                .is_ok()
            {
                self.0.mls_wake.notify_one();
            }
        }
    }

    async fn reach(
        &self,
        room: &crate::call::types::RoomRef,
        call: crate::call::types::CallId,
        reach: crate::call::group::CallReach,
    ) {
        if let Some(m) = self.0.mls.as_ref() {
            m.call_reach(room, &call, reach, self.0.clock.now_ms())
                .await;
            self.0.mls_wake.notify_one();
        }
    }

    async fn can_be_let_in(
        &self,
        room: &crate::call::types::RoomRef,
        member: &str,
        device: &str,
    ) -> Option<bool> {
        self.0
            .mls
            .as_ref()?
            .can_be_let_in(room, member, device)
            .await
    }

    async fn leave(&self, room: &crate::call::types::RoomRef, call: crate::call::types::CallId) {
        if let Some(m) = self.0.mls.as_ref() {
            m.leave_call(room, &call).await;
        }
    }
}

/// The call's request for media-plane links, as the runtime carries it out.
struct RuntimeMedia {
    sh: Arc<Shared>,
}

impl MediaLinks for RuntimeMedia {
    fn want(&self, peer: &PeerRef, room: &crate::call::types::RoomRef) {
        let mut st = self
            .sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.wanted.insert(peer.clone());
        st.rooms.insert(peer.clone(), room.clone());
    }

    fn release(&self, peer: &PeerRef) {
        let mut st = self
            .sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.wanted.remove(peer);
        if let Some(d) = st.dests.get(peer).copied() {
            st.last_used.insert(d, self.sh.life.awake.instant());
        }
    }
}

/// Hand a stashed identity link to the call when its peer cannot open a media
/// link and the link is not shaped. A shaped one is a named wait.
fn media_fallback_if_needed(sh: &Arc<Shared>, dest: [u8; 16]) {
    let barred = sh
        .media_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .no_media
        .get(&dest)
        .is_some_and(|until| *until > sh.life.awake.instant());
    if !barred {
        return;
    }
    let Some(c) = sh.call.get() else { return };
    let taken: Vec<(LinkHandle, Stashed)> = {
        let mut g = sh
            .stash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ids: Vec<LinkHandle> = g
            .iter()
            .filter(|(_, v)| v.dest == dest)
            .map(|(l, _)| *l)
            .collect();
        ids.into_iter()
            .filter_map(|l| g.remove(&l).map(|v| (l, v)))
            .collect()
    };
    for (link, st) in taken {
        let shaped = sh
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&link);
        if shaped {
            sh.rec
                .count("mesh_media_wait_peer_unsupported_shaped", Scope::Link(link));
        } else {
            sh.rec
                .count("mesh_media_fallback_identity", Scope::Link(link));
            c.on_link_attributed(st.input);
        }
    }
}

/// The one task that opens media links the call wants and closes the ones no
/// call uses any more. Dials are spawned, never awaited here.
#[allow(clippy::too_many_lines)] // one tick, read top to bottom
async fn media_keeper(sh: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(MEDIA_KEEP_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    loop {
        tokio::select! {
            () = tick_unless_quiet(&mut tick, &quiet) => {}
            () = sh.media_wake.notified(), if !*quiet.borrow() => {}
            () = wait_true(&mut shutdown) => return,
        }
        let now = sh.life.awake.instant();
        // Resolve the peers a call wants to destinations.
        let unresolved: Vec<PeerRef> = {
            let mut st = sh
                .media_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // One that ran out is remembered while it is still said, so that it can't be
            // begun anew.
            st.expected
                .retain(|_, e| now.duration_since(e.told) < EXPECTED_IN_ALL);
            let mut needed = st.needed(now);
            needed.retain(|p| !st.dests.contains_key(p));
            needed.into_iter().collect()
        };
        for p in unresolved {
            match sh.store.node_route(&p, sh.clock.wall_ms()).await {
                Ok(RouteAnswer::Usable { route, .. }) => {
                    sh.media_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .dests
                        .insert(p, route.destination_hash);
                }
                _ => sh.rec.count("mesh_media_waiting_route", Scope::Node),
            }
        }
        let own = sh.layer.own_destination();
        let mut to_dial: Vec<([u8; 16], PeerRef, Option<crate::call::types::RoomRef>)> = Vec::new();
        let mut to_close: Vec<LinkHandle> = Vec::new();
        let mut to_bulk_dial: Vec<[u8; 16]> = Vec::new();
        let mut to_keep: Vec<LinkHandle> = Vec::new();
        let mut to_move: Vec<[u8; 16]> = Vec::new();
        let mut learned: Vec<(LinkHandle, PathKind)> = Vec::new();
        {
            let mut st = sh
                .media_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let needed = st.needed(now);
            let wanted_dests: std::collections::HashSet<[u8; 16]> = needed
                .iter()
                .filter_map(|p| st.dests.get(p).copied())
                .collect();
            // A dial past its window is forgotten and retried below: count it
            // first, so the retry is not silent.
            let expired = forget_expired_dials(&mut st.dialling, now);
            if expired > 0 {
                sh.rec
                    .count_by(TOKEN_MEDIA_DIAL_WINDOW_EXPIRED, Scope::Node, expired);
            }
            st.no_media.retain(|_, until| *until > now);
            let mut table = sh
                .media
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for d in &wanted_dests {
                st.last_used.insert(*d, now);
                if table.link_to(d).is_some() || *d == own {
                    st.dialling.remove(d);
                    let since = *st.up_since.entry(*d).or_insert(now);
                    if now.duration_since(since) >= Duration::from_millis(MEDIA_EARLY_CLOSE_MS) {
                        st.stayed_up(d);
                    }
                    if let Some(mut held) = table.held(d) {
                        // The route came after the link: the call's account of
                        // its paths names it from here on.
                        if held.path == PathKind::Unknown {
                            held.path = sh.layer.path_of(held.link, *d);
                            if held.path != PathKind::Unknown {
                                table.path_known(held.link, held.path);
                                learned.push((held.link, held.path));
                            }
                        }
                        if !media_move_due(held, st.is_direct(d), || sh.layer.dials_direct(*d)) {
                            // Not before the older link is gone: until then the
                            // newer can still turn out refused.
                            if !table.is_moving(d) {
                                st.moves.remove(d);
                            }
                        } else if st.try_move(*d, now) {
                            to_move.push(*d);
                        }
                    }
                    continue;
                }
                st.up_since.remove(d);
                if st.dialling.contains_key(d) || st.no_media.contains_key(d) {
                    continue;
                }
                // A peer that only shapes holds no call: refused by name,
                // asked again later (it may change its setting).
                if peer_is_shaped_only(&sh, d) {
                    if st.fails.get(d).is_none_or(|(_, at)| *at <= now) {
                        sh.rec.count("call_refused_peer_shaped_only", Scope::Node);
                        st.fails.insert(*d, (0, now + MEDIA_STANDING_RETRY));
                    }
                    continue;
                }
                if st.fails.get(d).is_some_and(|(_, at)| *at > now) {
                    continue;
                }
                let Some(peer) = needed.iter().find(|p| st.dests.get(*p) == Some(d)).cloned()
                else {
                    continue;
                };
                st.dialling.insert(*d, now);
                let rung = st.expected.values().find(|e| e.peers.contains(&peer));
                let room = st.rooms.get(&peer).or(rung.map(|e| &e.room)).cloned();
                to_dial.push((*d, peer, room));
            }
            // Peers that carry replication on the bulk link keep one while an
            // identity link to them stands; the lower destination dials.
            let live: std::collections::HashSet<[u8; 16]> = sh
                .lock()
                .links
                .values()
                .filter(|i| i.plane == 0 && matches!(i.state, LinkState::Attributed { .. }))
                .filter_map(|i| i.destination)
                .collect();
            st.bulk_dests.retain(|d| live.contains(d));
            let bulk_dests = st.bulk_dests.clone();
            st.bulk_said.retain(|d, _| bulk_dests.contains(d));
            for d in &bulk_dests {
                let Some(l) = table.link_to(d) else { continue };
                let said = st.bulk_said.entry(*d).or_insert(now);
                if now.duration_since(*said) >= BULK_ALIVE {
                    *said = now;
                    to_keep.push(l);
                }
            }
            let bulk_held = sh.life.bulk_held.load(Ordering::Acquire);
            for d in &bulk_dests {
                if *d == own
                    || own > *d
                    || table.link_to(d).is_some()
                    || st.dialling.contains_key(d)
                    || st.no_media.contains_key(d)
                    || st.fails.get(d).is_some_and(|(_, at)| *at > now)
                {
                    continue;
                }
                if bulk_held {
                    // The ladder's top tier holds new bulk-plane dials: a
                    // wait, asked again on the next pass, counted once per
                    // episode.
                    if !sh.life.bulk_held_counted.swap(true, Ordering::AcqRel) {
                        sh.rec.count(TOKEN_BULK_DIAL_HELD, Scope::Node);
                    }
                    continue;
                }
                st.dialling.insert(*d, now);
                to_bulk_dial.push(*d);
            }
            // Links no call wants: closed after the idle bound.
            let held: Vec<([u8; 16], LinkHandle)> = table.entries();
            drop(table);
            for (d, l) in held {
                if wanted_dests.contains(&d) || bulk_dests.contains(&d) {
                    continue;
                }
                let last = *st.last_used.entry(d).or_insert(now);
                let opened_to = sh
                    .provisional
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains_key(&l);
                let idle = if opened_to {
                    MEDIA_IDLE_OPENED_TO
                } else {
                    MEDIA_IDLE
                };
                if now.duration_since(last) >= idle {
                    to_close.push(l);
                }
            }
        }
        for (d, peer, room) in to_dial {
            let sh2 = Arc::clone(&sh);
            sh.spawn(async move {
                // The caller reads its own store's standing first. Yes: dial.
                // No: not dialled, counted (a refusal). A store that cannot
                // say yet is a WAIT, never a refusal: with an unshaped
                // identity link already attributed the call rides it at once,
                // without waiting out failed opens; a shaped one never does.
                match media_caller_standing(&sh2, &peer, room.as_ref()).await {
                    Standing::Yes => {}
                    Standing::No => {
                        sh2.rec.count("mesh_media_no_standing", Scope::Node);
                        sh2.media_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .dialling
                            .remove(&d);
                        return;
                    }
                    Standing::Wait => {
                        media_standing_wait(&sh2, d);
                        return;
                    }
                }
                sh2.planes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(d, PLANE_MEDIA);
                sh2.rec.count("mesh_media_dial_started", Scope::Node);
                if dial_keyed(&sh2, d).await.is_err() && still_dialling(&sh2, d, now) {
                    sh2.planes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&d);
                    media_dial_failed(&sh2, d);
                }
            });
        }
        if let Some(c) = sh.call.get() {
            for (link, path) in learned {
                c.on_path_changed(link, path);
            }
        }
        for d in to_move {
            // The call's own standing was read when its link was opened, and
            // the path is one the two nodes already share: nothing is shown
            // here that the peer does not have.
            let sh2 = Arc::clone(&sh);
            sh.spawn(async move {
                sh2.planes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(d, PLANE_MEDIA);
                sh2.rec.count("mesh_media_move_started", Scope::Node);
                if dial_keyed(&sh2, d).await.is_err() {
                    sh2.planes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&d);
                    // The link in use still is: no failed media dial, only
                    // another try after its wait.
                    if let Some(m) = sh2
                        .media_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .moves
                        .get_mut(&d)
                    {
                        m.since = None;
                    }
                    sh2.rec.count("mesh_media_move_failed", Scope::Node);
                }
            });
        }
        for d in to_bulk_dial {
            let sh2 = Arc::clone(&sh);
            sh.spawn(async move {
                sh2.planes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(d, PLANE_MEDIA);
                sh2.rec.count("mesh_bulk_dial_started", Scope::Node);
                if dial_keyed(&sh2, d).await.is_err() && still_dialling(&sh2, d, now) {
                    sh2.planes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&d);
                    media_dial_failed(&sh2, d);
                }
            });
        }
        for l in to_keep {
            keep_bulk_link(&sh, l);
        }
        for l in to_close {
            sh.rec.count("mesh_media_link_idle_closed", Scope::Link(l));
            let sh2 = Arc::clone(&sh);
            sh.spawn(async move { sh2.layer.close(l).await });
        }
    }
}

/// The destination and key of the attributed identity link `link`.
fn link_peer(sh: &Shared, link: LinkHandle) -> Option<(PeerRef, [u8; 16])> {
    let g = sh.lock();
    let i = g.links.get(&link)?;
    match (&i.state, i.destination, i.plane) {
        (LinkState::Attributed { peer }, Some(d), 0) => Some((peer.clone(), d)),
        _ => None,
    }
}

/// Answers OWNER_ROWS (`mesh::owner_rows`): this node's owner rows, to one that shows that
/// it knows the person, on any link (where both ends dialled at once the one that stays may
/// be this node's own); else to a node that dialled it on that link, if it may know.
struct OwnerRowsHandler {
    sh: std::sync::Weak<Shared>,
    /// The dialler's own owner rows, part by part, per link, until whole.
    /// By who sends them and not by link: where the link changes meanwhile, the parts of one
    /// come over two of them (#1277).
    incoming: Mutex<HashMap<String, Vec<Option<Vec<u8>>>>>,
}

/// The most links whose dialler rows are being put together at once.
const OWNER_ROWS_ASSEMBLING: usize = 32;

#[async_trait]
impl RequestHandler for OwnerRowsHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        use super::owner_rows as or;
        let Some(sh) = self.sh.upgrade() else {
            return (
                Status::Refused(or::REFUSED_UNAVAILABLE.to_owned()),
                Vec::new(),
            );
        };
        let bad = || {
            sh.rec.count(or::TOKEN_BAD_PART, Scope::Node);
            (Status::Refused(or::REFUSED_BAD_PART.to_owned()), Vec::new())
        };
        match or::decode_ask(&req.payload) {
            None => bad(),
            // A part of the dialler's own owner rows: once whole, the person
            // who reached this node by its code is tied to the dialling node
            // here, so that person's request can be checked and shown (a
            // one-sided add).
            Some(or::Ask::Put { i, n, bytes }) => {
                let whole = {
                    let mut m = self
                        .incoming
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !m.contains_key(&req.sender_key_id) && m.len() >= OWNER_ROWS_ASSEMBLING {
                        m.clear();
                    }
                    let slot = m
                        .entry(req.sender_key_id.clone())
                        .or_insert_with(|| vec![None; n]);
                    if slot.len() != n {
                        *slot = vec![None; n];
                    }
                    slot[i] = Some(bytes);
                    if slot.iter().all(Option::is_some) {
                        m.remove(&req.sender_key_id)
                            .map(|v| v.into_iter().flatten().flatten().collect::<Vec<u8>>())
                    } else {
                        None
                    }
                };
                if let Some(enc) = whole {
                    // Told, so the dialler does not take them for delivered.
                    if !take_dialler_rows(&sh, &req, &enc).await {
                        return (Status::Refused(or::REFUSED_PUT_BACK.to_owned()), Vec::new());
                    }
                }
                (Status::Ok, Vec::new())
            }
            Some(or::Ask::Get(_, None)) if !dialled_here(&sh, &req) => {
                sh.rec.count(or::TOKEN_NOT_DIALLED, Scope::Node);
                (
                    Status::Refused(or::REFUSED_NOT_DIALLED.to_owned()),
                    Vec::new(),
                )
            }
            Some(or::Ask::Get(i, knows)) => match sh.store.own_owner_rows().await {
                Ok(Some(rows)) if !may_learn_owner(&sh, &req, &rows, knows).await => {
                    sh.rec.count(or::TOKEN_WITHHELD, Scope::Node);
                    (Status::Refused(or::REFUSED_NONE.to_owned()), Vec::new())
                }
                Ok(Some(rows)) => {
                    let enc = or::encode(&rows.key_record, &rows.binding, &rows.occurrences);
                    match or::parts(&enc) {
                        Some(ps) if i < ps.len() => {
                            if i == 0 {
                                sh.rec.count(or::TOKEN_SERVED, Scope::Node);
                            }
                            (Status::Ok, or::encode_part(ps.len(), &ps[i]))
                        }
                        _ => bad(),
                    }
                }
                Ok(None) => {
                    sh.rec.count(or::TOKEN_NONE, Scope::Node);
                    (Status::Refused(or::REFUSED_NONE.to_owned()), Vec::new())
                }
                Err(_) => {
                    sh.rec.count(or::TOKEN_UNAVAILABLE, Scope::Node);
                    (
                        Status::Refused(or::REFUSED_UNAVAILABLE.to_owned()),
                        Vec::new(),
                    )
                }
            },
        }
    }
}

/// Whether the asker dialled this node on the link it asks on.
fn dialled_here(sh: &Shared, req: &IncomingRequest) -> bool {
    let g = sh.lock();
    g.links.get(&req.link).is_some_and(|i| !i.initiator)
}

/// Whether the asker may hear whose node this is (`mesh::owner_rows`).
async fn may_learn_owner(
    sh: &Shared,
    req: &IncomingRequest,
    rows: &crate::store_port::OwnerRows,
    knows: Option<super::owner_rows::Knows>,
) -> bool {
    use crate::store_port::{MayReceive, MayShow};
    let asker = PeerRef::new(&req.sender_key_id);
    if let Some(k) = knows {
        let ids = (thumbprint_of(&asker), thumbprint_of(&rows.owner));
        let (Some(asker), Some(person)) = ids else {
            return false;
        };
        return super::owner_rows::Knows::of(k.nonce, &asker, &sh.own_kid, &person) == k;
    }
    // Nobody gets a sealed link to one that never announced itself without its code, or
    // as the person's own node.
    if !sh.announced.ever() {
        return true;
    }
    if req.peer.as_ref() != Some(&asker) {
        return false;
    }
    if let Some(voice) = rows.binding.first() {
        if let Ok(Some((id, _))) = sh.store.id_of(voice).await {
            if matches!(sh.store.may_receive(&asker, &id).await, Ok(MayReceive::Yes)) {
                return true;
            }
        }
    }
    matches!(
        sh.store.may_go_direct(&sh.me, &asker).await,
        Ok(MayShow::Yes)
    )
}

/// The dialler's own owner rows, whole: its key record (from the request)
/// first, then the rows admitted for the link's peer, then the device
/// occurrence kept (`owner_rows::take_from_dialler`).
/// False when the limit on strangers' rows put them back.
async fn take_dialler_rows(sh: &Arc<Shared>, req: &IncomingRequest, enc: &[u8]) -> bool {
    use super::owner_rows as or;
    let peer = req
        .peer
        .clone()
        .unwrap_or_else(|| PeerRef::new(&req.sender_key_id));
    let limit = sh.strangers.for_link(req.link, req.peer.clone());
    let taken =
        or::take_from_dialler(sh.store.as_ref(), &peer, &req.key_record, enc, Some(&limit)).await;
    let put_back = taken.tokens.contains(&or::TOKEN_PUT_BACK);
    for t in taken.tokens {
        sh.rec.count(t, Scope::Node);
    }
    if let Some(occurrences) = taken.occurrences {
        keep_occurrences(sh, occurrences, Some(&limit)).await;
        MeshHandle {
            sh: Arc::clone(sh),
            destination: sh.layer.own_destination(),
        }
        .store_changed();
    }
    !put_back
}

/// Keep the device occurrence voices that came with admitted owner rows.
async fn keep_occurrences(sh: &Shared, occurrences: Vec<Arc<[u8]>>, strangers: Option<&LinkGate>) {
    for v in occurrences {
        let permit = match strangers {
            None => None,
            Some(g) => {
                let Some(p) = g.admit(&v, Why::OwnerRows).await else {
                    sh.rec
                        .count(super::owner_rows::TOKEN_OCCURRENCE_NOT_KEPT, Scope::Node);
                    continue;
                };
                Some(p)
            }
        };
        let put = sh.store.put(v, None).await;
        if let (Some(p), Ok(o)) = (permit, &put) {
            p.settle(o);
        }
        match put {
            Ok(PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. }) => {}
            _ => sh
                .rec
                .count(super::owner_rows::TOKEN_OCCURRENCE_NOT_KEPT, Scope::Node),
        }
    }
}

/// After so many tries, this far apart, the owner rows count as not got. It is tried on
/// after that, in gaps that double up to the longest, for as long as the link is up: whoever
/// added the person was told that it is done.
const OWNER_ROWS_TRIES: u32 = 5;
const OWNER_ROWS_GAP_MS: u64 = 2_000;
const OWNER_ROWS_GAP_MAX_MS: u64 = 10 * 60 * 1_000;
/// A part that was refused because another request is pending is asked for again this soon,
const OWNER_ROWS_BUSY_MS: u64 = 400;
/// one that was over the budget of a minute this soon, seldom enough not to fill it itself,
const OWNER_ROWS_RATE_MS: u64 = 15_000;
/// and for so long.
const OWNER_ROWS_WAITS_MS: u64 = 75_000;

fn owner_rows_gap(tries: u32) -> u64 {
    OWNER_ROWS_GAP_MS
        .saturating_mul(1 << tries.saturating_sub(OWNER_ROWS_TRIES - 1).min(16))
        .min(OWNER_ROWS_GAP_MAX_MS)
}

/// The exchanges of owner rows under way, one with each node at a time: two dials to one
/// node each began their own, the second one's parts were refused while one of the first was
/// pending, and it began anew until the budget was spent (#1275).
#[derive(Default)]
struct OwnerExchanges {
    busy: std::collections::HashSet<PeerRef>,
}

/// This task's turn with one node.
struct OwnerTurn {
    sh: Arc<Shared>,
    peer: PeerRef,
}

impl OwnerTurn {
    /// Waits for it. `None` once `link` is gone.
    async fn wait(sh: &Arc<Shared>, link: LinkHandle) -> Option<Self> {
        loop {
            let (peer, _) = link_peer(sh, link)?;
            if sh.owner_exchanges().busy.insert(peer.clone()) {
                let sh = Arc::clone(sh);
                return Some(Self { sh, peer });
            }
            tokio::time::sleep(Duration::from_millis(OWNER_ROWS_BUSY_MS)).await;
        }
    }
}

impl Drop for OwnerTurn {
    fn drop(&mut self) {
        self.sh.owner_exchanges().busy.remove(&self.peer);
    }
}

impl Shared {
    fn owner_exchanges(&self) -> std::sync::MutexGuard<'_, OwnerExchanges> {
        self.owner_exchanges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Ask `kid` at `dest` for or about one part. A refusal that only says "not now" is waited
/// out here: begun anew, each try cost the ten requests of a whole exchange.
async fn ask_owner_rows(
    me: &MeshHandle,
    dest: [u8; 16],
    kid: &[u8; 32],
    ask: &super::owner_rows::Ask,
) -> Result<(Status, Vec<u8>), MeshError> {
    use super::owner_rows as or;
    use super::request as rq;
    let payload = or::encode_ask(ask);
    let timeout = Duration::from_millis(DEFAULT_ASK_TIMEOUT_MS);
    let mut waited = 0;
    loop {
        let answer = me.request(dest, kid, or::OWNER_ROWS_KIND, payload.clone(), timeout);
        let answer = answer.await;
        let wait = match &answer {
            Ok((Status::Refused(t), _)) => match t.as_str() {
                rq::TOKEN_OWNER_ROWS_KEY_PENDING | rq::TOKEN_OWNER_ROWS_PENDING_FULL => {
                    OWNER_ROWS_BUSY_MS
                }
                rq::TOKEN_OWNER_ROWS_RATE_KEY | rq::TOKEN_OWNER_ROWS_RATE_LINK => {
                    OWNER_ROWS_RATE_MS
                }
                _ => return answer,
            },
            _ => return answer,
        };
        if waited >= OWNER_ROWS_WAITS_MS {
            return answer;
        }
        waited += wait;
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }
}

/// The owner rows of the node `kid` at `dest`, part by part, for who shows that they know
/// `person`.
async fn fetch_owner_rows(
    sh: &Shared,
    me: &MeshHandle,
    dest: [u8; 16],
    kid: &[u8; 32],
    person: Option<&PeerRef>,
) -> Option<Vec<u8>> {
    use super::owner_rows as or;
    let mut knows = person.and_then(thumbprint_of).map(|person| {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        or::Knows::of(nonce, &sh.own_kid, kid, &person)
    });
    let mut first = ask_owner_rows(me, dest, kid, &or::Ask::Get(0, knows)).await;
    let older = matches!(&first, Ok((Status::Refused(t), _)) if t == or::REFUSED_BAD_PART);
    if knows.is_some() && older {
        // A release before 47.10.1 knows the plain ask alone.
        knows = None;
        first = ask_owner_rows(me, dest, kid, &or::Ask::Get(0, None)).await;
    }
    let Ok((Status::Ok, first)) = first else {
        return None;
    };
    let (n, mut all) = or::decode_part(&first)?;
    for i in 1..n {
        let Ok((Status::Ok, part)) = ask_owner_rows(me, dest, kid, &or::Ask::Get(i, knows)).await
        else {
            return None;
        };
        let (_, bytes) = or::decode_part(&part).filter(|(m, _)| *m == n)?;
        all.extend(bytes);
    }
    Some(all)
}

/// The asks that hand over `rows`, part by part. `None` where they are too large for that.
fn puts_of(rows: &crate::store_port::OwnerRows) -> Option<Vec<super::owner_rows::Ask>> {
    use super::owner_rows as or;
    let parts = or::parts(&or::encode(
        &rows.key_record,
        &rows.binding,
        &rows.occurrences,
    ))?;
    let n = parts.len();
    let put = |(i, bytes)| or::Ask::Put { i, n, bytes };
    Some(parts.into_iter().enumerate().map(put).collect())
}

/// A `user`-code dial's owner step (#1104): ask the dialled node for its
/// owner rows and put them to the code's owner check. A refusal by the check
/// closes the link (the node is not the code's person's); an answer that
/// does not come is counted and leaves the link as it is, and is asked for again.
async fn code_owner_rows(sh: Arc<Shared>, link: LinkHandle) {
    use super::owner_rows as or;
    use super::wire::anchor::Verdict as V;
    let me = MeshHandle {
        sh: Arc::clone(&sh),
        destination: sh.layer.own_destination(),
    };
    // Kept: where another link takes this one's place, the dial moves on to that one.
    let person = sh.anchors.person_of(link);
    // Of this exchange alone. One on another link hands them over again: a node of 47.10.0 or
    // before puts the parts together by link, and says yes to each also where the first ones
    // came on the link that is gone.
    let mut told = false;
    for tries in 1.. {
        let Some(turn) = OwnerTurn::wait(&sh, link).await else {
            return;
        };
        let Some((peer, dest)) = link_peer(&sh, link) else {
            return;
        };
        let Some(kid) = thumbprint_of(&peer) else {
            return;
        };
        sh.rec.count(or::TOKEN_ASKED, Scope::Node);
        // This node's own owner rows go first, part by part: the dialled
        // person learns who reached it. Once all parts were taken they are
        // not sent again on a later try.
        let mine = if told {
            None
        } else {
            sh.store.own_owner_rows().await.ok().flatten()
        };
        if let Some(puts) = mine.and_then(|r| puts_of(&r)) {
            told = true;
            for put in puts {
                let answer = ask_owner_rows(&me, dest, &kid, &put).await;
                told = matches!(answer, Ok((Status::Ok, _)));
                if !told {
                    break;
                }
            }
        }
        if link_peer(&sh, link).is_none() {
            // The exchange on the link that took this one's place does all of it.
            return;
        }
        // Then the dialled node's.
        let body = fetch_owner_rows(&sh, &me, dest, &kid, person.as_ref()).await;
        if let Some(body) = body {
            let Some((record, binding, occurrences)) = or::decode(&body) else {
                sh.rec.count(or::TOKEN_NOT_GOT, Scope::Node);
                return;
            };
            let verdict = sh
                .anchors
                .on_owner_rows(sh.store.as_ref(), link, record, binding, sh.clock.now_ms())
                .await;
            if matches!(verdict, V::NotCodeDial) {
                // Meanwhile it is asked on the link that took this one's place.
                return;
            }
            if let V::Close { token } = verdict {
                sh.rec.count(or::TOKEN_REFUSED, Scope::Node);
                sh.rec.count(token, Scope::Node);
                sh.layer.close(link).await;
            } else {
                sh.rec.count(or::TOKEN_ADMITTED, Scope::Node);
                // This node dialled by the code: nothing is counted.
                keep_occurrences(&sh, occurrences, None).await;
                // The person is now tied to the node here: what was addressed
                // to it, and whether the link may go direct, read again.
                me.store_changed();
            }
            return;
        }
        drop(turn);
        if tries == OWNER_ROWS_TRIES {
            sh.rec.count(or::TOKEN_NOT_GOT, Scope::Node);
        }
        tokio::time::sleep(Duration::from_millis(owner_rows_gap(tries))).await;
    }
}

/// Answers the bulk statement: this node carries replication on the bulk link.
/// The asker is noted as one that does too (it asked).
/// How many re-want lists a session may lag behind before it misses one.
const REWANT_BACKLOG: usize = 64;

/// The late reader's hands in the node.
struct NodeLateHost {
    sh: Arc<Shared>,
}

#[async_trait::async_trait]
impl LateHost for NodeLateHost {
    fn rewant(&self, ids: Vec<StatementId>) -> usize {
        self.sh
            .driver_cfg
            .rewants
            .as_ref()
            .map_or(0, |tx| tx.send(ids).unwrap_or(0))
    }

    async fn fetch(&self, row: RowId) -> u32 {
        let Some(blob) = self.sh.blob.get() else {
            self.sh.rec.count(
                super::wire::disclosure::TOKEN_FETCH_NO_BULK_LINK,
                Scope::Node,
            );
            return 0;
        };
        blob.fetch_disclosures(row).await.unwrap_or(0)
    }

    fn count(&self, token: &'static str) {
        self.sh.rec.count(token, Scope::Node);
    }

    fn now_ms(&self) -> u64 {
        self.sh.clock.now_ms()
    }
}

struct BulkStatementHandler {
    sh: std::sync::Weak<Shared>,
}

#[async_trait]
impl RequestHandler for BulkStatementHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Some(sh) = self.sh.upgrade() else {
            return (Status::Refused(NO_HANDLER.to_owned()), Vec::new());
        };
        if sh.own_shaped_only {
            // A shaped-only node carries rows only: no plane-1 session, no
            // blob frames. A clear name, and the link stays up.
            sh.rec
                .count(TOKEN_BULK_REFUSED_SHAPED_ONLY, Scope::Link(req.link));
            return (
                Status::Refused(BULK_REFUSED_SHAPED_ONLY.to_owned()),
                Vec::new(),
            );
        }
        if req.payload != BULK_STATEMENT_V1 {
            sh.rec
                .count("mesh_bulk_statement_unknown_version", Scope::Link(req.link));
            return (
                Status::Refused("bulk_statement_version".to_owned()),
                Vec::new(),
            );
        }
        if let (Some(peer), Some((_, dest))) = (req.peer.as_ref(), link_peer(&sh, req.link)) {
            note_bulk_agreed(&sh, peer, dest);
        }
        (Status::Ok, BULK_STATEMENT_V1.to_vec())
    }
}

/// `peer` (at `dest`) carries replication on the bulk link.
fn note_bulk_agreed(sh: &Arc<Shared>, peer: &PeerRef, dest: [u8; 16]) {
    let was = sh.bulk.agreed(peer);
    if sh.bulk.agree(peer) {
        if !was {
            // A media link already up to this peer starts its session now.
            sh.agreed_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
        sh.media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .bulk_dests
            .insert(dest);
        sh.rec.count("mesh_bulk_agreed", Scope::Node);
    }
}

/// After a shaped link is released between two offering nodes, ask the peer
/// whether it carries replication on the bulk link. Only an unshaped-offering
/// pair (neither end asks for shaping) is asked.
fn maybe_probe_bulk(sh: &Arc<Shared>, wire: &ShapeWire, outs: &[ShapeOut]) {
    if !sh.bulk_repl {
        return;
    }
    for o in outs {
        if let ShapeOut::Release {
            link, shaped: true, ..
        } = o
        {
            if wire.one_end_shaped_only(*link) {
                sh.rec.count("mesh_bulk_not_offering", Scope::Link(*link));
                continue;
            }
            let (sh2, link) = (Arc::clone(sh), *link);
            sh.spawn(async move { probe_bulk(sh2, link).await });
        }
    }
}

/// Send the bulk statement and read the answer: `Ok` is agreement, a refusal
/// by name is a decline (the peer stays on the identity link, as it always
/// did), and anything else is a failed probe. Nothing but the statement is
/// sent toward the bulk link before this.
async fn probe_bulk(sh: Arc<Shared>, link: LinkHandle) {
    let Some((peer, dest)) = link_peer(&sh, link) else {
        return;
    };
    let Some(kid) = thumbprint_of(&peer) else {
        return;
    };
    sh.bulk.clear_decline(&peer);
    let me = MeshHandle {
        sh: Arc::clone(&sh),
        destination: sh.layer.own_destination(),
    };
    // A refusal other than the named decline (the peer's key not yet held, a
    // rate limit) is a wait: asked again a few times with a growing gap, not on
    // a beat. The named decline is final for this link's life.
    let quiet = sh.life.quiet.subscribe();
    for attempt in 0..BULK_PROBE_TRIES {
        // Suspended: no agreement request is asked (the next link asks).
        if link_peer(&sh, link).is_none() || sh.life.is_quiet() {
            return;
        }
        match me
            .request(
                dest,
                &kid,
                BULK_STATEMENT_KIND,
                BULK_STATEMENT_V1.to_vec(),
                BULK_PROBE_TIMEOUT,
            )
            .await
        {
            Ok((Status::Ok, body)) if body == BULK_STATEMENT_V1 => {
                note_bulk_agreed(&sh, &peer, dest);
                return;
            }
            Ok((Status::Refused(name), _)) if name == BULK_REFUSED_SHAPED_ONLY => {
                sh.bulk.forget(&peer);
                sh.bulk.decline(&peer);
                give_back_later(&sh, &peer);
                sh.rec
                    .count(TOKEN_BULK_DECLINED_SHAPED_ONLY, Scope::Link(link));
                return;
            }
            Ok((Status::Refused(name), _)) if name == NO_HANDLER => {
                sh.bulk.forget(&peer);
                sh.bulk.decline(&peer);
                give_back_later(&sh, &peer);
                sh.rec.count("mesh_bulk_declined", Scope::Link(link));
                return;
            }
            _ => sh.rec.count("mesh_bulk_probe_failed", Scope::Link(link)),
        }
        sleep_unless_quiet(Duration::from_secs(1 << attempt), &quiet).await;
    }
}

/// Most times the bulk statement is sent on one link.
const BULK_PROBE_TRIES: u32 = 4;
/// The refusal name a shaped-only node answers the bulk statement with.
pub const BULK_REFUSED_SHAPED_ONLY: &str = "bulk_refused_shaped_only";
/// Counted at a shaped-only node that refused the bulk statement.
pub const TOKEN_BULK_REFUSED_SHAPED_ONLY: &str = "mesh_bulk_refused_shaped_only";
/// Counted at a requester that read that refusal: final for the link's life.
pub const TOKEN_BULK_DECLINED_SHAPED_ONLY: &str = "mesh_bulk_declined_shaped_only";

/// How long the bulk statement waits for its answer.
const BULK_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The peer's flag (`CSHO` bit 0), read where the book is, once its link is
/// shaped.
fn note_peer_shaped_only(sh: &Shared, wire: &ShapeWire, outs: &[ShapeOut]) {
    for o in outs {
        if let ShapeOut::Release {
            link, shaped: true, ..
        } = o
        {
            if wire.peer_shaped_only(*link) {
                sh.peer_shaped_only
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(*link);
            }
        }
    }
}

/// Whether the peer at `dest` asked for shaping on its shaped identity link
/// (it is shaped-only): the call toward it is refused by name at the caller.
fn peer_is_shaped_only(sh: &Shared, dest: &[u8; 16]) -> bool {
    let flagged = sh
        .peer_shaped_only
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    sh.lock()
        .links
        .iter()
        .any(|(l, i)| i.plane == 0 && i.destination.as_ref() == Some(dest) && flagged.contains(l))
}

/// The caller's reading of whether a media link to `peer` is for a member.
enum Standing {
    Yes,
    No,
    Wait,
}

/// `may_show_address` rules when it answers. When it cannot (the real store:
/// persist names no read for it) the caller knows the call's room and asks the store's
/// own `room_member(room, peer)`: a member is dialled, a non-member is not, and
/// a store that cannot say yet is a wait. A room that names no group is a wait.
async fn media_caller_standing(
    sh: &Arc<Shared>,
    peer: &PeerRef,
    room: Option<&crate::call::types::RoomRef>,
) -> Standing {
    match sh.store.may_show_address(peer).await {
        Ok(MayShow::Yes) => return Standing::Yes,
        Ok(MayShow::No) => return Standing::No,
        Ok(MayShow::Waiting(_)) | Err(_) => {}
    }
    // The running call's roster decides, as it does at the responder: a peer
    // on it has standing for this call's media link, one not on it has none.
    // The store's `room_member` is never asked with a node key here: in a
    // private room the members are room keys, and a node stands in the room
    // only through an in-room binding.
    let _ = room;
    match sh.call.get().map(|c| c.roster_state(peer)) {
        Some(RosterState::OnRoster) => {
            sh.rec.count("mesh_media_standing_room_member", Scope::Node);
            Standing::Yes
        }
        Some(RosterState::NotOnRoster) => Standing::No,
        Some(RosterState::NoCall) | None => Standing::Wait,
    }
}

/// The store cannot say yet whether this peer shares a room or contact (a
/// wait). With an unshaped identity link to it the call rides that link now;
/// otherwise the call waits, named, and asks again.
fn media_standing_wait(sh: &Arc<Shared>, dest: [u8; 16]) {
    let now = sh.life.awake.instant();
    let have_unshaped = {
        let stash = sh
            .stash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shaped = sh
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stash
            .iter()
            .any(|(l, v)| v.dest == dest && !shaped.contains(l))
    };
    {
        let mut st = sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.dialling.remove(&dest);
        // A wait is never a refusal: the standing is read again after
        // `MEDIA_STANDING_RETRY` either way. With an unshaped identity link
        // the call rides it meanwhile; it does not give up on a media link
        // for the length of a bar.
        if have_unshaped {
            st.no_media.insert(dest, now + MEDIA_STANDING_RETRY);
        } else {
            st.fails.insert(dest, (0, now + MEDIA_STANDING_RETRY));
        }
    }
    sh.rec.count("mesh_media_wait_standing", Scope::Node);
    if have_unshaped {
        sh.rec
            .count("mesh_media_standing_wait_identity", Scope::Node);
        media_fallback_if_needed(sh, dest);
    }
}

/// Whether the dial to `dest` that began at `began` is the one that counts: not one that was
/// given up for a newer one, whose end says nothing of the peer.
fn still_dialling(sh: &Shared, dest: [u8; 16], began: tokio::time::Instant) -> bool {
    let st = sh
        .media_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    st.dialling.get(&dest).is_none_or(|t| *t == began)
}

/// A media dial failed, or its link closed before it was attributed. A peer
/// that fails twice in a row is taken not to open media links for a while
/// ([`MediaState::bar`]: 10 s the first time, doubling to 10 min), and a call
/// to it rides its identity link meanwhile if that is not shaped.
fn media_dial_failed(sh: &Arc<Shared>, dest: [u8; 16]) {
    let now = sh.life.awake.instant();
    let barred = {
        let mut st = sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.dialling.remove(&dest);
        let n = st.fails.get(&dest).map_or(0, |(n, _)| *n) + 1;
        st.fails.insert(
            dest,
            (n, now + Duration::from_secs(u64::from(n.min(5)) * 2)),
        );
        if n >= MEDIA_FAILS_TO_FALLBACK {
            st.bar(dest, now);
            true
        } else {
            false
        }
    };
    sh.rec.count("mesh_media_dial_failed", Scope::Node);
    if barred {
        sh.rec.count("mesh_media_peer_unsupported", Scope::Node);
        media_fallback_if_needed(sh, dest);
    }
}

/// A media open while no call runs: kept provisionally only if the peer holds
/// an ATTRIBUTED identity link to this node, at most one per peer and
/// `media_provisional_max` in all; refused over a bound by a fixed token.
fn media_provisional(sh: &Arc<Shared>, link: LinkHandle, peer: &PeerRef) -> Option<&'static str> {
    let has_identity = sh.lock().links.values().any(|i| {
        i.plane == 0 && matches!(&i.state, LinkState::Attributed { peer: p } if p == peer)
    });
    let mut prov = sh
        .provisional
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let refused = provisional_refusal(
        has_identity,
        prov.values().any(|p| p == peer),
        prov.len(),
        sh.media_provisional_max,
    );
    if refused.is_none() {
        prov.insert(link, peer.clone());
        sh.rec.count("mesh_media_open_provisional", Scope::Node);
    }
    refused
}

/// The three refusals of a provisional media link, in order: no attributed
/// identity link from the peer; the peer already holds a provisional link;
/// `max` provisional links already held.
pub(crate) fn provisional_refusal(
    has_identity_link: bool,
    peer_already_held: bool,
    held: usize,
    max: usize,
) -> Option<&'static str> {
    if !has_identity_link {
        Some("mesh_media_refused_no_identity_link")
    } else if peer_already_held {
        Some("mesh_media_refused_provisional_peer")
    } else if held >= max {
        Some("mesh_media_refused_provisional_full")
    } else {
        None
    }
}

/// Why a bulk-plane link is refused at open, if it is: a stable token.
async fn media_open_refusal(
    sh: &Arc<Shared>,
    link: LinkHandle,
    initiator: bool,
    peer: &PeerRef,
) -> Option<&'static str> {
    if !sh.media_plane {
        return Some("mesh_media_refused_off");
    }
    if initiator {
        return None;
    }
    // A peer that said it carries replication on the bulk link is let in: the
    // identity link is attributed to it and shapes as an offering pair; each
    // row it asks for is still asked of the store (`may_receive`).
    if sh.bulk_repl && sh.bulk.agreed(peer) {
        return None;
    }
    match sh.store.may_show_address(peer).await {
        Ok(MayShow::Yes) => None,
        Ok(MayShow::No) => Some("mesh_media_refused_stranger"),
        // The responder does not know the room. While the standing read cannot
        // answer, the running call's roster decides: a peer not on it is
        // refused; one on it is let in; with no call yet the link is kept
        // provisionally (the call decides when it starts, and an unused link
        // is closed after the idle bound).
        Ok(MayShow::Waiting(_)) | Err(_) => match sh.call.get().map(|c| c.roster_state(peer)) {
            Some(RosterState::NotOnRoster) => Some(MEDIA_REFUSED_NOT_ON_ROSTER),
            Some(RosterState::OnRoster) => None,
            // Somebody this node's person refuses is answered as everybody: closing the
            // link would tell them of it (CC 5.4.6), and nothing goes over it.
            Some(RosterState::NoCall) => media_provisional(sh, link, peer),
            None => Some(MEDIA_WAIT_STANDING),
        },
    }
}

/// `media_open_refusal`, with a WAIT held rather than refused: while the
/// answer is the standing-wait token, or the peer is off the running call's
/// roster, the open is read again (woken by the peer's agreement, a store
/// change or a roster change, never by a poll) until `MEDIA_OPEN_HOLD` runs
/// out. The peer's own probe answer and this node's read of it cross in
/// flight; the open can arrive between them. Likewise the dialler's roster
/// can name this node before the host hands this node a roster naming the
/// dialler. The hold admits no one: an open goes through only when the read
/// itself says so, and one still off the roster at the bound is refused by
/// name.
async fn media_open_held(
    sh: &Arc<Shared>,
    link: LinkHandle,
    initiator: bool,
    peer: &PeerRef,
    agreed_rx: &watch::Receiver<u64>,
) -> Option<&'static str> {
    let mut rx = agreed_rx.clone();
    let mut store_rx = sh.changed.subscribe();
    // Subscribed before the first read: a roster handed between the read and
    // the wait still wakes it.
    let mut roster_rx = sh.call.get().map(|c| c.roster_watch());
    let deadline = tokio::time::Instant::now() + MEDIA_OPEN_HOLD;
    loop {
        let r = media_open_refusal(sh, link, initiator, peer).await;
        let held = match r {
            Some(MEDIA_WAIT_STANDING) => "mesh_media_open_held",
            Some(MEDIA_REFUSED_NOT_ON_ROSTER) => MEDIA_OPEN_HELD_ROSTER,
            _ => return r,
        };
        if tokio::time::Instant::now() >= deadline {
            return r;
        }
        sh.rec.count(held, Scope::Link(link));
        // Every event that can change the answer wakes the read, and the hold
        // bound is the only timer: the agreement of the peer, a change of the
        // store (a row admitted by replication, or written by the host), and
        // a change of the call's roster or attendees (the host's).
        tokio::select! {
            _ = rx.changed() => {}
            _ = store_rx.changed() => {}
            moved = async {
                match roster_rx.as_mut() {
                    Some(w) => w.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                // The wire is gone: no roster can move any more.
                if moved.is_err() {
                    roster_rx = None;
                }
            }
            () = tokio::time::sleep_until(deadline) => {}
        }
    }
}

/// A media link a newer one to the same peer took over from.
struct Leaving {
    since: tokio::time::Instant,
    /// What had come in on it at the last look.
    heard: u64,
    next: tokio::time::Instant,
}

impl Leaving {
    /// `link`, if a newer one took over from it.
    fn of(sh: &Shared, link: LinkHandle, port: Option<&MediaPort>) -> Option<Self> {
        sh.media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .taken_over_by(link)?;
        let now = tokio::time::Instant::now();
        Some(Self {
            since: now,
            heard: port.map_or(0, |p| p.counters().delivered),
            next: now + MEDIA_MOVE_CHECK,
        })
    }

    /// When it is looked at next; never, if no link is being left.
    async fn due(this: Option<&Self>) {
        match this {
            Some(l) => tokio::time::sleep_until(l.next).await,
            None => std::future::pending().await,
        }
    }

    /// One look. The end that dialled both closes the older link once the far
    /// end no longer sends on it, or the newer one if the far end never left
    /// the older. `None` ends the watch.
    fn look(
        mut self,
        sh: &Arc<Shared>,
        link: LinkHandle,
        initiator: bool,
        port: Option<&MediaPort>,
    ) -> Option<Self> {
        // The newer link died: this one is in use again.
        let newer = sh
            .media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .taken_over_by(link)?;
        let now = tokio::time::Instant::now();
        let heard = port.map_or(0, |p| p.counters().delivered);
        let silent = heard == self.heard;
        let age = now.duration_since(self.since);
        let (close, token) = if !initiator {
            if age < MEDIA_MOVE_FAR_BOUND {
                (None, "")
            } else {
                (Some(link), "mesh_media_move_old_link_closed")
            }
        } else if silent && age >= MEDIA_MOVE_LINGER {
            (Some(link), "mesh_media_move_done")
        } else if age >= MEDIA_MOVE_PROVEN_BY {
            for m in sh
                .media_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .moves
                .values_mut()
                .filter(|m| m.link == Some(newer))
            {
                m.next = now + MEDIA_MOVE_RETRY_MAX;
            }
            (Some(newer), "mesh_media_move_not_taken")
        } else {
            (None, "")
        };
        if let Some(l) = close {
            sh.rec.count(token, Scope::Link(l));
            let sh2 = Arc::clone(sh);
            sh.spawn(async move { sh2.layer.close(l).await });
            return None;
        }
        self.heard = heard;
        self.next = now + MEDIA_MOVE_CHECK;
        Some(self)
    }
}

/// One media-plane link, from hand-up to close. It carries call frames and
/// media datagrams only, takes no part in the dial policy, replication, the
/// accord set, the mailbox, blobs or shaping, and has one per peer.
#[allow(clippy::too_many_lines)] // one select loop with its set-up
async fn media_link_task(sh: Arc<Shared>, up: LinkUp) {
    let LinkUp {
        link,
        destination,
        initiator,
        link_id,
        claimed,
        mut frames_in,
        frames_out,
        mut state,
        media,
        streams: link_streams,
        transcript,
        earlier_transcript,
        ..
    } = up;
    let mut media = media;
    let mut link_streams = streams::LinkSide::new(link_streams);
    let mut shutdown = sh.shutdown_tx.subscribe();
    let current = state.borrow().clone();
    let since_ms = sh.clock.now_ms();
    sh.lock().links.insert(
        link,
        LinkInfo {
            destination,
            claimed,
            state: current.clone(),
            since_ms,
            out: frames_out.clone(),
            transcript,
            earlier_transcript,
            plane: PLANE_MEDIA,
            initiator,
            keyed_at: 0,
            far_kept_at: None,
            refused: None,
        },
    );
    sh.bump_links();
    let mut attributed = false;
    let mut state_open = true;
    let mut bulk_tx: Option<mpsc::Sender<Frame>> = None;
    // Frames for the bulk session while its queue is full, in their order.
    let mut bulk_held: std::collections::VecDeque<Frame> = std::collections::VecDeque::new();
    let mut bulk_peer: Option<PeerRef> = None;
    let mut agreed_rx = sh.agreed_tx.subscribe();
    let mut agreed_open = true;
    let mut moved_rx = sh.media_moved.subscribe();
    let mut leaving: Option<Leaving> = None;
    let mut hush = Hush::new();
    let port = media.as_ref().map(|m| m.port.clone());
    let mut cur = current;
    loop {
        if let (LinkState::Attributed { peer }, false) = (&cur, attributed) {
            attributed = true;
            // HOOKUP streams: the link's port and its reader. The peer says
            // whether it reads streams on the identity link.
            link_streams.attributed(&sh, link, peer, false);
            // A node that carries no media plane refuses a bulk link at open,
            // by name; a responder also refuses one from a key that shares no
            // room or contact with it (the store's standing read; a store that
            // cannot say yet is a wait, never a guess).
            if let Some(token) = media_open_held(&sh, link, initiator, peer, &agreed_rx).await {
                sh.rec.count(token, Scope::Link(link));
                let sh2 = Arc::clone(&sh);
                sh.spawn(async move { sh2.layer.close(link).await });
                break;
            }
            if let (Some(dest), Some(lid), Some(m)) = (destination, link_id, media.take()) {
                {
                    let path = sh.layer.path_of(link, dest);
                    let verdict = sh
                        .media
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .attributed(
                            sh.layer.own_destination(),
                            dest,
                            link,
                            path,
                            initiator,
                            sh.clock.now_ms(),
                        );
                    let drop_link = |l: LinkHandle| {
                        let sh2 = Arc::clone(&sh);
                        sh.spawn(async move { sh2.layer.close(l).await });
                    };
                    match verdict {
                        MediaVerdict::CloseNew => {
                            sh.rec.count("mesh_media_duplicate_link", Scope::Link(link));
                            drop_link(link);
                        }
                        MediaVerdict::Keep { close, beside } => {
                            if let Some(old) = beside {
                                sh.rec.count("mesh_media_link_taken_over", Scope::Link(old));
                                sh.media_moved.send_modify(|n| *n = n.wrapping_add(1));
                            }
                            if let Some(old) = close {
                                sh.rec.count("mesh_media_duplicate_link", Scope::Link(old));
                                drop_link(old);
                            }
                            let dial_ms = {
                                let mut st = sh
                                    .media_state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let moving = st.moves.get_mut(&dest).and_then(|m| {
                                    m.link = Some(link);
                                    m.since.take()
                                });
                                let dial = st.dialling.remove(&dest).or(moving).map(|t| {
                                    u64::try_from(sh.life.awake.since(t).as_millis())
                                        .unwrap_or(u64::MAX)
                                });
                                st.last_used.insert(dest, sh.life.awake.instant());
                                dial
                            };
                            // The call sees a member's link go down before the
                            // replacing link comes up, and never hands over a link
                            // that is still inside its crossing window.
                            if let (Some(old), Some(c)) = (close, sh.call.get()) {
                                c.on_link_closed(old);
                            }
                            // A call moves to a path that is not direct only when
                            // its direct one is gone: one end dials, so nothing
                            // crosses, and every moment of waiting is silence.
                            let path_lost = beside.is_some() && path != PathKind::Direct;
                            if sh.crossing_settle > Duration::ZERO && !path_lost {
                                tokio::time::sleep(sh.crossing_settle).await;
                            }
                            let still = sh
                                .media
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .link_to(&dest)
                                == Some(link)
                                && !matches!(*state.borrow(), LinkState::Closed { .. });
                            if !still {
                                continue;
                            }
                            sh.rec.count("mesh_media_link_up", Scope::Link(link));
                            maybe_start_bulk(
                                &sh,
                                link,
                                peer,
                                destination,
                                &frames_out,
                                &mut bulk_tx,
                                &mut bulk_peer,
                            );
                            if let Some(c) = sh.call.get() {
                                c.on_link_attributed(CallLinkInput {
                                    link,
                                    peer: peer.clone(),
                                    link_id: lid,
                                    frames_out: frames_out.clone(),
                                    media: m.port,
                                    media_in: m.inbound,
                                    seal: m.seal,
                                    shaped: false,
                                    streams: sh.call_stream_port(link),
                                    path,
                                    dial_ms,
                                });
                            }
                        }
                    }
                }
            } else {
                sh.rec.count("mesh_media_link_unusable", Scope::Link(link));
                let sh2 = Arc::clone(&sh);
                sh.spawn(async move { sh2.layer.close(link).await });
            }
        }
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { break }
            }
            // The far end's agreement can come after this link is up (its own
            // statement was asked for again, or its answer was slow): the bulk
            // session starts then, on the link already standing.
            r = agreed_rx.changed(), if agreed_open => {
                if r.is_err() {
                    agreed_open = false;
                } else if let (true, LinkState::Attributed { peer }, Some(dest)) =
                    (attributed, &cur, destination)
                {
                    let ours = sh
                        .media
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .link_to(&dest)
                        == Some(link);
                    if ours {
                        maybe_start_bulk(
                            &sh,
                            link,
                            peer,
                            destination,
                            &frames_out,
                            &mut bulk_tx,
                            &mut bulk_peer,
                        );
                    }
                }
            }
            // A newer link took over from this one: it is watched until the
            // far end sends on the newer one, then closed.
            _ = moved_rx.changed(), if leaving.is_none() => {
                leaving = Leaving::of(&sh, link, port.as_ref());
            }
            () = Leaving::due(leaving.as_ref()) => {
                leaving = leaving.take().and_then(|l| l.look(&sh, link, initiator, port.as_ref()));
            }
            () = tokio::time::sleep_until(hush.next), if attributed && leaving.is_none() => {
                if let (true, Some(d)) = (hush.look(port.as_ref()), destination) {
                    if sh.layer.path_of(link, d) == PathKind::Direct {
                        ask_for_life(&sh, d);
                    }
                }
            }
            r = state.changed(), if state_open => {
                if r.is_err() {
                    state_open = false;
                } else {
                    cur = state.borrow_and_update().clone();
                    if matches!(cur, LinkState::Closed { .. }) { break }
                }
            }
            // The bulk session has room for the oldest frame held for it.
            room = async {
                match &bulk_tx {
                    Some(tx) => tx.clone().reserve_owned().await.ok(),
                    None => None,
                }
            }, if !bulk_held.is_empty() => match (room, bulk_held.pop_front()) {
                (Some(room), Some(f)) => {
                    room.send(f);
                }
                // The session is gone: nobody takes what was held for it.
                _ => bulk_held.clear(),
            },
            inb = streams::next_inbound(&mut frames_in, &mut link_streams), if bulk_held.len() < BULK_HELD_MAX => match inb {
                None => break,
                Some(Inbound { frame: Frame::Call { bytes }, .. }) => match sh.call.get() {
                    Some(c) => c.on_call_frame(link, &bytes),
                    None => sh.rec.count("mesh_media_call_frame_no_call", Scope::Link(link)),
                },
                Some(Inbound {
                    frame: f @ (Frame::Have { .. } | Frame::Want { .. } | Frame::Row { .. } | Frame::Miss { .. }),
                    ..
                }) => match &bulk_tx {
                    // Replication frames go to the bulk session, and only
                    // once the far end has said it carries them. A session
                    // that is behind holds up no call: what does not fit is
                    // held here, and the link's other frames go on.
                    Some(tx) if bulk_held.is_empty() => match tx.try_send(f) {
                        Err(mpsc::error::TrySendError::Full(f)) => bulk_held.push_back(f),
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                    },
                    Some(_) => bulk_held.push_back(f),
                    None => sh.rec.refused(
                        super::peer::TOKEN_MEDIA_PLANE_FRAME,
                        Scope::Link(link),
                    ),
                },
                // Blob frames ride the bulk link under the same agreement.
                Some(Inbound {
                    frame: Frame::Blob(b),
                    peer: p,
                }) => match (&bulk_tx, sh.blob.get()) {
                    (Some(_), Some(w)) => w.on_frame(link, p, b),
                    _ => sh.rec.refused(
                        super::peer::TOKEN_MEDIA_PLANE_FRAME,
                        Scope::Link(link),
                    ),
                },
                Some(_) => sh.rec.refused(
                    super::peer::TOKEN_MEDIA_PLANE_FRAME,
                    Scope::Link(link),
                ),
            },
        }
    }
    // The bulk link is gone: its session ends with the channel, and the
    // statements it owned fall back to the identity session.
    drop(bulk_tx);
    if let Some(p) = &bulk_peer {
        if let Some(b) = sh.blob.get() {
            b.link_down(link, p.clone());
        }
    }
    sh.provisional
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&link);
    sh.streams.link_down(link);
    sh.lock().links.remove(&link);
    sh.bump_links();
    let other = {
        let mut t = sh
            .media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.closed(link);
        destination.and_then(|d| t.link_to(&d))
    };
    if let (Some(p), None) = (&bulk_peer, other) {
        bulk_link_gone(&sh, p);
    }
    if let Some(c) = sh.call.get() {
        c.on_link_closed(link);
    }
    // The next one is dialled over the direct path again: is it still there?
    let over = destination.filter(|d| {
        let st = sh.media_state.lock();
        let st = st.unwrap_or_else(std::sync::PoisonError::into_inner);
        attributed && other.is_none() && st.is_direct(d)
    });
    if let Some(d) = over {
        ask_for_life(&sh, d);
    }
    // A dial this end made counts as failed when the link ended before it
    // was attributed, or soon after (a peer that refuses a bulk link at open
    // closes it once it is up) and no other media link to that peer took
    // its place (a crossing loser is not a failure).
    if let (true, Some(d)) = (initiator, destination) {
        let replaced = sh
            .media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .link_to(&d)
            .is_some();
        let early = sh.clock.now_ms().saturating_sub(since_ms) < MEDIA_EARLY_CLOSE_MS;
        if !replaced && (!attributed || early) {
            media_dial_failed(&sh, d);
        }
    }
}

/// One keyed link, from hand-up to close.
#[allow(clippy::too_many_lines)] // one select loop with its set-up
async fn link_task(sh: Arc<Shared>, up: LinkUp) {
    let _counted = sh.life.gate.task(Task::Link);
    if up.plane == PLANE_MEDIA {
        media_link_task(sh, up).await;
        return;
    }
    let LinkUp {
        link,
        peer: keyed_peer,
        destination,
        initiator,
        link_id,
        claimed,
        mut frames_in,
        frames_out,
        mut state,
        media,
        streams: link_streams,
        transcript,
        earlier_transcript,
        mut closed,
        plane: _,
    } = up;
    // Handed to the link stream once, when the link is attributed; kept for
    // the life of the link until then.
    let mut media = media;
    // The link's sealed streams: handed to the node's stream hub once, when
    // the link is attributed.
    let mut link_streams = streams::LinkSide::new(link_streams);
    let mut shutdown = sh.shutdown_tx.subscribe();
    let since_ms = sh.clock.now_ms();
    let current = state.borrow().clone();
    // Every sender but the accord set (replication, the mail wire, call, blob,
    // the host) gets this gated queue, not the link's own: nothing leaves the
    // link before the accord frames do. The gate opens once they are queued,
    // or the frames are dropped with the link.
    let (others_out, mut gate_rx) = mpsc::channel::<Frame>(OUTBOUND_GATE);
    let (release_tx, release_rx) = oneshot::channel::<()>();
    {
        let real = frames_out.clone();
        let mut stop = sh.shutdown_tx.subscribe();
        sh.spawn(async move {
            // The gate's senders live on in the link's records, so the queue
            // never ends by itself: a stop ends it (CIRISServer#1085).
            let run = async move {
                if release_rx.await.is_err() {
                    return;
                }
                while let Some(f) = gate_rx.recv().await {
                    if real.send(f).await.is_err() {
                        return;
                    }
                }
            };
            tokio::select! {
                () = run => {}
                _ = stop.wait_for(|s| *s) => {}
            }
        });
    }
    let mut release_tx = Some(release_tx);
    {
        let mut g = sh.lock();
        g.link_order += 1;
        let keyed_at = g.link_order;
        g.links.insert(
            link,
            LinkInfo {
                destination,
                claimed: claimed.clone(),
                state: current.clone(),
                since_ms,
                out: others_out.clone(),
                transcript,
                earlier_transcript,
                plane: 0,
                initiator,
                keyed_at,
                far_kept_at: None,
                refused: None,
            },
        );
    }
    sh.bump_links();
    // The accord set is the first thing each end hands the other on a new
    // link, attributed or not, before any Have: the replication session
    // starts only after these are queued. A link that finds another link to
    // the same destination already up is the second of a crossing and may be
    // closed as the duplicate: its set goes out only once the dial policy has
    // kept it. The first link always sends at once, so a survivor always has
    // its set sent, and a lone link (the common case) is unchanged.
    // Only a link this end has already attributed can defer: an unattributed
    // link (a stranger's) gets no keep verdict, so its gate would never open.
    let accord_deferred = keyed_peer.is_some()
        && destination.is_some_and(|d| {
            sh.lock()
                .links
                .iter()
                .any(|(h, i)| *h != link && i.destination == Some(d))
        });
    if !accord_deferred {
        send_accord_first(&sh, link, keyed_peer.as_ref(), &frames_out).await;
        if let Some(r) = release_tx.take() {
            let _ = r.send(());
        }
    }
    // A deferred link's gate opens, with its accord set, when the policy keeps
    // the link; the handle waits in this slot for the verdict task.
    let release_slot = Arc::new(Mutex::new(release_tx.take()));
    let (repl_tx, repl_rx) = mpsc::channel::<Frame>(REPL_CHANNEL);
    let mut repl_rx = Some(repl_rx);
    let mut state_open = true;
    let mut attributed: Option<PeerRef> = None;
    let mut far_kept = false;
    let on_state = |sh: &Arc<Shared>,
                    s: LinkState,
                    attributed: &mut Option<PeerRef>,
                    repl_rx: &mut Option<mpsc::Receiver<Frame>>,
                    media: &mut Option<LinkMedia>,
                    link_streams: &mut streams::LinkSide| {
        {
            let mut g = sh.lock();
            if let Some(i) = g.links.get_mut(&link) {
                i.state = s.clone();
            }
        }
        sh.bump_links();
        if let (LinkState::Attributed { peer }, None) = (&s, &*attributed) {
            *attributed = Some(peer.clone());
            sh.rec.attributed(link, peer);
            // HOOKUP fold: a request of ours whose link closed with no other
            // to carry it is proven again here, whichever end dialled.
            fold::link_up(sh, link, peer, destination);
            sh.strangers.proved(link, peer);
            // HOOKUP direct: the wire hears the link is attributed.
            if let Some(d) = &sh.direct {
                d.attributed(link, peer.clone(), initiator, destination);
            }
            // HOOKUP owner rows (#1104): a `user`-code dial asks the dialled
            // node for the rows that tie it to its person, and runs the
            // code's owner check on them.
            if initiator && sh.anchors.wants_owner_rows(link) {
                sh.spawn(code_owner_rows(Arc::clone(sh), link));
            }
            // The dial policy hears of the link first. A session starts only
            // on a link the policy keeps: the loser of a crossing never gets
            // one.
            // A link that may cross another (we dialled this destination
            // within one handshake window) also waits a settle period, so the
            // policy has seen both before a session starts.
            let crossing = destination.is_some_and(|d| {
                sh.recent_dials
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&d)
                    .is_some_and(|t| sh.life.awake.since(*t) < CROSSING_WINDOW)
            });
            // Rule 1, a restarted peer: a link the far end dialled again
            // after its session ran on an older dial of its own is one it
            // left. Told before the attribution, so the new link is ruled
            // against the links the far end still holds.
            if let (false, Some(d)) = (initiator, destination) {
                for left in redialled_over(sh, link, d) {
                    sh.dial_event(DialEvent::FarEndLeft {
                        link: left,
                        now_ms: sh.clock.now_ms(),
                    });
                }
            }
            let verdict = destination.map(|d| {
                let (tx, rx) = oneshot::channel();
                sh.lock().verdicts.insert(link, tx);
                sh.dial_event(DialEvent::LinkAttributed {
                    destination: d,
                    link,
                    link_id: link_id.unwrap_or([0; 16]),
                    initiator,
                    now_ms: sh.clock.now_ms(),
                });
                // A contact dialled by its code is redialled until the host
                // unwants it, and what its later links bring is not counted.
                if initiator && sh.anchors.is_code_dial(link, d) {
                    sh.strangers.invite(d);
                    sh.dial_event(DialEvent::KeepPeer { destination: d });
                }
                rx
            });
            if let Some(rx) = repl_rx.take() {
                match verdict {
                    None => start_replication(sh, link, peer.clone(), rx, frames_out.clone()),
                    Some(v) => {
                        let (sh2, peer2, out2) = (Arc::clone(sh), peer.clone(), frames_out.clone());
                        let release = Arc::clone(&release_slot);
                        sh.spawn(async move {
                            let verdict = v.await;
                            // Say which way the policy went, per link, so a
                            // link that never starts is told apart from one
                            // that was told to go.
                            sh2.rec.count(
                                match verdict {
                                    Ok(true) => "mesh_node_verdict_kept",
                                    Ok(false) => "mesh_node_verdict_closed",
                                    Err(_) => "mesh_node_verdict_unanswered",
                                },
                                Scope::Link(link),
                            );
                            let keep = verdict.unwrap_or(false);
                            if keep && crossing {
                                tokio::time::sleep(sh2.crossing_settle).await;
                            }
                            // The policy may have closed it while we waited.
                            let alive = sh2.lock().links.contains_key(&link);
                            if keep && !alive {
                                sh2.rec
                                    .count("mesh_node_verdict_kept_but_gone", Scope::Link(link));
                            }
                            if keep && alive {
                                if accord_deferred {
                                    send_accord_first(&sh2, link, Some(&peer2), &out2).await;
                                }
                                let opened = release
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .take();
                                if let Some(r) = opened {
                                    let _ = r.send(());
                                }
                                start_replication(&sh2, link, peer2, rx, out2);
                            } else {
                                sh2.rec.count(TOKEN_REPL_SKIPPED, sh2.scope_of(link));
                            }
                        });
                    }
                }
            }
            // HOOKUP streams: the link's port, its reader, and the statement.
            // Before the blob wire hears of the link, so a piece it serves
            // finds the port.
            link_streams.attributed(sh, link, peer, true);
            // HOOKUP blob: the link and its facts.
            if let Some(b) = sh.blob.get() {
                b.link_up(link, peer.clone(), link_facts(sh, link, destination));
            }
            // HOOKUP call: the link, with its media endpoint and seal. The
            // call takes the media; the link stream then carries none.
            if let (Some(c), Some(lid)) = (sh.call.get(), link_id) {
                if let Some(m) = media.take() {
                    let input = CallLinkInput {
                        link,
                        peer: peer.clone(),
                        link_id: lid,
                        frames_out: others_out.clone(),
                        media: m.port,
                        media_in: m.inbound,
                        seal: m.seal,
                        shaped: false,
                        streams: sh.call_stream_port(link),
                        path: destination.map_or(PathKind::Unknown, |d| sh.layer.path_of(link, d)),
                        dial_ms: None,
                    };
                    match (sh.media_plane, destination) {
                        // Calls ride a media-plane link. This link is kept
                        // for a peer that cannot open one.
                        (true, Some(d)) => {
                            sh.stash
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .insert(link, Stashed { dest: d, input });
                            media_fallback_if_needed(sh, d);
                        }
                        _ => c.on_link_attributed(input),
                    }
                }
            }
            // HOOKUP mailbox: the wire learns the attributed link at once (a
            // copy without the media), so a send never waits for a frame.
            let _ = sh
                .mail_cmd
                .try_send(MailInput::Link(LinkOut::Up(Box::new(AttributedLink {
                    peer: peer.clone(),
                    link,
                    link_id,
                    destination,
                    initiator,
                    path: PathKind::Unknown,
                    frames_out: others_out.clone(),
                    media: None,
                }))));
            let up = AttributedLink {
                peer: peer.clone(),
                link,
                link_id,
                destination,
                initiator,
                path: destination.map_or(PathKind::Unknown, |d| sh.layer.path_of(link, d)),
                frames_out: others_out.clone(),
                media: media.take(),
            };
            if sh.links_out.try_send(LinkOut::Up(Box::new(up))).is_err() {
                sh.rec.count(TOKEN_LINKS_DROPPED, Scope::Peer(peer.clone()));
            }
        }
    };
    on_state(
        &sh,
        current,
        &mut attributed,
        &mut repl_rx,
        &mut media,
        &mut link_streams,
    );
    loop {
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { break }
            }
            r = state.changed(), if state_open => {
                if r.is_err() {
                    state_open = false;
                } else {
                    let s = state.borrow_and_update().clone();
                    on_state(
                        &sh,
                        s,
                        &mut attributed,
                        &mut repl_rx,
                        &mut media,
                        &mut link_streams,
                    );
                }
            }
            inb = streams::next_inbound(&mut frames_in, &mut link_streams) => match inb {
                None => break,
                Some(inb) => {
                    // The far end's session, heard here for the first time:
                    // its policy kept this link, so it holds no link it ran a
                    // session on before this one was keyed.
                    if !far_kept
                        && attributed.is_some()
                        && inb.peer.is_some()
                        && matches!(
                            inb.frame,
                            Frame::Have { .. } | Frame::Want { .. } | Frame::Miss { .. }
                        )
                    {
                        far_kept = true;
                        if let Some(d) = destination {
                            for left in far_end_kept(&sh, link, d) {
                                sh.dial_event(DialEvent::FarEndLeft {
                                    link: left,
                                    now_ms: sh.clock.now_ms(),
                                });
                            }
                        }
                    }
                    route_inbound(&sh, link, &repl_tx, inb);
                }
            },
        }
    }
    sh.stash
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&link);
    sh.streams.link_down(link);
    let door_left = {
        let mut g = sh.lock();
        g.links.remove(&link);
        g.accord_tx.remove(&link);
        // A verdict still waiting (a link the policy held) is answered: gone.
        if let Some(tx) = g.verdicts.remove(&link) {
            let _ = tx.send(false);
        }
        g.door.on_link_closed(link)
    };
    sh.bump_links();
    // HOOKUP fold: the state this link carried for its peer carries on on the
    // live link to the same peer (a fold closed this one, or it dropped).
    fold::link_closed(&sh, link, attributed.as_ref(), &door_left);
    if let Some(peer) = &attributed {
        let _ = sh.mail_cmd.try_send(MailInput::Link(LinkOut::Down {
            peer: peer.clone(),
            link,
        }));
        let _ = sh.links_out.try_send(LinkOut::Down {
            peer: peer.clone(),
            link,
        });
    }
    if let Some(peer) = &attributed {
        sh.accord_shown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .link_closed(peer, link, sh.clock.now_ms());
    }
    // HOOKUP blob and call: the link is gone.
    if let (Some(b), Some(p)) = (sh.blob.get(), &attributed) {
        b.link_down(link, p.clone());
    }
    if let Some(c) = sh.call.get() {
        c.on_link_closed(link);
    }
    // HOOKUP pairing: a closed link withdraws a code holding nothing. A held
    // request is the asker's: it waits for the asker on its live link (moved
    // there by `fold::link_closed` or by the asker's re-proof), or expires.
    let (gone, kept) = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .on_link_closed(link);
    if kept {
        sh.rec.count(
            super::wire::pairing::TOKEN_HELD_LINK_CLOSED,
            Scope::Link(link),
        );
    }
    pairing_act(&sh, gone, None);
    // HOOKUP direct: the link closed (attributed or not).
    if let Some(d) = &sh.direct {
        d.closed(link);
    }
    let was_direct = sh
        .media_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .direct
        .remove(&link)
        .is_some();
    if was_direct {
        // Its punched path went with it, and with that a call's media link.
        sh.media_wake.notify_one();
    }
    // The session may have found the link gone before the layer said why: it says so, or
    // ends, soon ([`super::peer::REASON_WAIT`]).
    let said = tokio::time::timeout(
        super::peer::REASON_WAIT * 2,
        closed.wait_for(Option::is_some),
    );
    let reason = said.await.ok().and_then(|r| r.ok().and_then(|r| *r));
    if let Some(r) = reason {
        sh.rec.count(r.token(), sh.scope_of(link));
    }
    if attributed.is_some() {
        sh.dial_event(close_event(reason, link, sh.clock.now_ms()));
    } else if let (true, Some(destination)) = (initiator, destination) {
        // Keyed, never attributed: the dialled raw link is over.
        sh.dial_event(DialEvent::RawLinkClosed {
            destination,
            now_ms: sh.clock.now_ms(),
        });
    }
}

/// Rule 1, a restarted peer ([`super::dialer`]): `link`, which the far end
/// dialled, is attributed. The other identity links to `destination` that the
/// far end also dialled, and on which its session was heard before `link` was
/// keyed here, are links it has left: it dialled again while holding no link
/// (a restart, or a link lost with no close reaching this end), or it dialled
/// a contact code over a live link. Either way, when one end dialled both
/// links it holds the loser and never closes, so this end decides alone, and
/// the newer link is kept.
fn redialled_over(sh: &Shared, link: LinkHandle, destination: [u8; 16]) -> Vec<LinkHandle> {
    let g = sh.lock();
    let Some(keyed) = g.links.get(&link).map(|i| i.keyed_at) else {
        return Vec::new();
    };
    g.links
        .iter()
        .filter(|(h, i)| {
            **h != link
                && i.plane == 0
                && !i.initiator
                && i.destination == Some(destination)
                && i.far_kept_at.is_some_and(|k| k < keyed)
        })
        .map(|(h, _)| *h)
        .collect()
}

/// The far end's replication session was heard on `link` for the first time:
/// its dial policy kept `link`. Had it still held an older link to this node
/// on which its session ran, its own rule 1 would have closed or held `link`
/// and no session would run here, so every such link whose session was heard
/// before `link` was keyed here is one it has left. The order is causal, not a
/// clock: a crossing, where the far end ran a session on the new link first
/// and dropped it once the old one was finished, keys the new link here
/// before the old link's session can be heard.
fn far_end_kept(sh: &Shared, link: LinkHandle, destination: [u8; 16]) -> Vec<LinkHandle> {
    let mut g = sh.lock();
    g.link_order += 1;
    let at = g.link_order;
    let Some(info) = g.links.get_mut(&link) else {
        return Vec::new();
    };
    info.far_kept_at = Some(at);
    let keyed = info.keyed_at;
    g.links
        .iter()
        .filter(|(h, i)| {
            **h != link
                && i.plane == 0
                && i.destination == Some(destination)
                && i.far_kept_at.is_some_and(|k| k < keyed)
        })
        .map(|(h, _)| *h)
        .collect()
}

/// Ask the store for the accord set, guard it, count what the plan says
/// under the link's scope, and queue its frames in the store's order, less
/// what crossed to `peer` on an earlier link. A link whose peer is not known
/// by its key is handed the whole set.
async fn send_accord_first(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: Option<&PeerRef>,
    out: &mpsc::Sender<Frame>,
) {
    let rec = Arc::clone(&sh.rec);
    let counters = Counters::forwarding_by(Arc::new(move |token, n| {
        rec.count_by(token, Scope::Link(link), n);
    }));
    let mut frames = accord_frames_of(sh.store.as_ref(), &counters, sh.accord_bundles).await;
    if let Some(peer) = peer {
        let now = sh.clock.now_ms();
        let shown;
        (frames, shown) = sh
            .accord_shown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_send(peer, link, frames, now);
        if shown > 0 {
            counters.add_by(super::accord::TOKEN_ACCORD_SHOWN, shown);
        }
    }
    count_accord_sent(&frames, &counters);
    for f in frames {
        if out.send(f).await.is_err() {
            return;
        }
    }
}

fn start_replication(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: PeerRef,
    frames_in: mpsc::Receiver<Frame>,
    frames_out: mpsc::Sender<Frame>,
) {
    spawn_session(sh, link, peer, frames_in, frames_out, Lane::Identity);
}

/// Run one replication session for `peer` on `link`: the identity link's, or
/// (`Lane::Bulk`) the bulk link's. With `bulk_repl` on, each session names its
/// lane so a statement is advertised by exactly one of them.
#[allow(clippy::too_many_lines)] // the one place a session is assembled
fn spawn_session(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: PeerRef,
    frames_in: mpsc::Receiver<Frame>,
    frames_out: mpsc::Sender<Frame>,
    lane: Lane,
) {
    let bulk = lane == Lane::Bulk;
    if sh.life.is_quiet() {
        // Suspended: no round starts. The peer's session is kept for resume.
        sh.rec.count(TOKEN_REPL_SKIPPED, Scope::Peer(peer));
        return;
    }
    let resume = if bulk {
        sh.bulk_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(&peer)
    } else {
        sh.lock().sessions.take(&peer)
    }
    .map(|kept| PeerSession::resume(kept, sh.driver_cfg.replicate.clone()));
    sh.live_sessions[usize::from(bulk)].fetch_add(1, Ordering::Relaxed);
    sh.rec.count(
        if bulk {
            TOKEN_BULK_REPL_STARTED
        } else {
            TOKEN_REPL_STARTED
        },
        Scope::Peer(peer.clone()),
    );
    sh.session_came.send_modify(|n| *n = n.wrapping_add(1));
    if !bulk {
        *sh.repl_links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(link)
            .or_insert(0) += 1;
    }
    let sh2 = Arc::clone(sh);
    // The identity session takes the ids a person fetch offers its peer. It
    // is known as running from here, before its task first runs.
    let offer_wake = (!bulk).then(|| sh.offers.session_up(&peer));
    let lane_again = (sh.bulk_repl && !bulk).then(|| {
        let again = sh.bulk.listen(&peer);
        give_back_later(sh, &peer);
        again
    });
    // Counted from now, not from when the task first runs: a suspend that
    // lands between sees it.
    let counted = sh.life.gate.task(Task::Session);
    sh.spawn(async move {
        let _counted = counted;
        let ch = PeerChannels {
            peer: peer.clone(),
            frames_in,
            frames_out,
        };
        // The driver's counts carry this peer; the host's own counters get
        // them too.
        let mut dcfg = sh2.driver_cfg.clone();
        if !bulk {
            dcfg.link_rate = Some(sh2.link_rate_tx(link).subscribe());
        }
        dcfg.row_book = Some(Arc::clone(&sh2.row_book));
        dcfg.offers = offer_wake.map(|wake| OfferFeed {
            book: Arc::clone(&sh2.offers),
            wake,
        });
        dcfg.strangers = Some(sh2.strangers.for_link(link, Some(peer.clone())));
        // The node's kick (one per resume) and the ladder's page cap.
        dcfg.pulse = Some(DriverPulse {
            kick: sh2.life.kick.subscribe(),
            page_pause_ms: Arc::clone(&sh2.life.page_pause_ms),
            walk_gate: sh2.walk_gate.clone(),
        });
        if sh2.bulk_repl {
            let (book, p) = (Arc::clone(&sh2.bulk), peer.clone());
            dcfg.lane = Some(LanePolicy {
                lane,
                of: Arc::new(move |family, size| book.lane_of(&p, family, size)),
            });
            dcfg.lane_changed = lane_again;
        }
        let (rec, host, scope) = (
            Arc::clone(&sh2.rec),
            Arc::clone(&sh2.host_counters),
            Scope::Peer(peer.clone()),
        );
        // HOOKUP replication counters: amounts (bytes, ids) in one step.
        dcfg.counters = Arc::new(Counters::forwarding_by(Arc::new(move |token, n| {
            host.add_by(token, n);
            // The accord counters are the LINK's: which link carried a set is
            // the question they answer. The rest are the peer's.
            let at = if token.starts_with("mesh_accord_") {
                Scope::Link(link)
            } else {
                scope.clone()
            };
            if REPLICATION_REFUSALS.contains(&token) {
                for _ in 0..n {
                    rec.refused(token, at.clone());
                }
            } else {
                rec.count_by(token, at.clone(), n);
            }
            // The rows the bulk session served, apart from the identity
            // session's: what crossed the bulk link.
            if bulk && token == "mesh_row_served" {
                rec.count_by(TOKEN_BULK_ROW_SERVED, at, n);
            }
        })));
        let session = run_peer(
            ch,
            Arc::clone(&sh2.store),
            sh2.changed.subscribe(),
            Arc::clone(&sh2.admitted),
            Arc::clone(&sh2.clock),
            dcfg,
            resume,
            sh2.shutdown_tx.subscribe(),
        )
        .await;
        if !bulk {
            sh2.offers.session_down(&peer);
        }
        // Only the cursors are kept (#1117): the id sets go with the
        // session, here, off any lock.
        let kept = session.into_kept();
        let now = sh2.clock.now_ms();
        sh2.live_sessions[usize::from(bulk)].fetch_sub(1, Ordering::Relaxed);
        if bulk {
            sh2.rec
                .count(TOKEN_BULK_REPL_ENDED, Scope::Peer(peer.clone()));
            let swept = sh2
                .bulk_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keep(kept, now);
            count_swept(&sh2, swept);
        } else {
            sh2.rec.count(TOKEN_REPL_ENDED, Scope::Peer(peer.clone()));
            let swept = sh2.lock().sessions.keep(kept, now);
            count_swept(&sh2, swept);
            // Off the link last: a reader that sees it gone sees it counted.
            let mut on = sh2
                .repl_links
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(n) = on.get_mut(&link) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    on.remove(&link);
                }
            }
        }
    });
}

/// Count what a keep or a sweep of the kept sessions dropped.
fn count_swept(sh: &Shared, swept: Swept) {
    if swept.evicted > 0 {
        sh.rec
            .count_by(TOKEN_KEPT_EVICTED, Scope::Node, swept.evicted);
    }
    if swept.expired > 0 {
        sh.rec
            .count_by(TOKEN_KEPT_EXPIRED, Scope::Node, swept.expired);
    }
}

/// Drop kept sessions past the idle bound when no session ends to do it.
/// Parks while the node is quiet.
async fn kept_sweep_loop(sh: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_millis(KEPT_SWEEP_EVERY_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let quiet = sh.life.quiet.subscribe();
    loop {
        tokio::select! {
            () = tick_unless_quiet(&mut tick, &quiet) => {
                let now = sh.clock.now_ms();
                let swept = sh.lock().sessions.sweep(now);
                count_swept(&sh, swept);
                let swept = sh
                    .bulk_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .sweep(now);
                count_swept(&sh, swept);
            }
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

/// Start the bulk session on this standing media link when the far end has
/// said it carries replication on the bulk link and none runs yet.
fn maybe_start_bulk(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: &PeerRef,
    destination: Option<[u8; 16]>,
    frames_out: &mpsc::Sender<Frame>,
    bulk_tx: &mut Option<mpsc::Sender<Frame>>,
    bulk_peer: &mut Option<PeerRef>,
) {
    // Suspended: no bulk session starts (the link is closing).
    if sh.life.is_quiet() || !(sh.bulk_repl && sh.bulk.agreed(peer) && bulk_tx.is_none()) {
        return;
    }
    *bulk_tx = Some(start_bulk_replication(sh, link, peer, frames_out.clone()));
    *bulk_peer = Some(peer.clone());
    if let Some(b) = sh.blob.get() {
        b.link_up(link, peer.clone(), link_facts(sh, link, destination));
    }
}

/// The bulk link to `peer` is up and carries replication: its session starts,
/// the lanes move (the bulk families leave the identity session) and the
/// frames the link receives for it go to the returned sender.
fn start_bulk_replication(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: &PeerRef,
    frames_out: mpsc::Sender<Frame>,
) -> mpsc::Sender<Frame> {
    let (tx, rx) = mpsc::channel::<Frame>(BULK_INBOUND);
    sh.bulk.set_up(peer, true);
    spawn_session(sh, link, peer.clone(), rx, frames_out, Lane::Bulk);
    tx
}

/// The bulk link to `peer` is gone: what comes from now on is the identity session's, and
/// what that has passed over too if the link stays away ([`BulkBook::give_back`]).
fn bulk_link_gone(sh: &Arc<Shared>, peer: &PeerRef) {
    if sh.bulk.set_up(peer, false) {
        give_back_later(sh, peer);
    }
}

/// How long a bulk link that is gone may take to be back.
const BULK_BACK_WITHIN: Duration = Duration::from_secs(10);
/// Count: a bulk link stayed away, and the peer's identity session reads its feed again.
pub const TOKEN_BULK_GIVEN_BACK: &str = "mesh_bulk_given_back";

fn give_back_later(sh: &Arc<Shared>, peer: &PeerRef) {
    let Some(gone) = sh.bulk.owed(peer) else {
        return;
    };
    let (sh2, peer) = (Arc::clone(sh), peer.clone());
    let mut shutdown = sh.shutdown_tx.subscribe();
    sh.spawn(async move {
        tokio::select! {
            () = tokio::time::sleep(BULK_BACK_WITHIN) => {}
            () = wait_true(&mut shutdown) => return,
        }
        if sh2.bulk.give_back(&peer, gone) {
            sh2.rec.count(TOKEN_BULK_GIVEN_BACK, Scope::Peer(peer));
        }
    });
}

/// How often something is said on a bulk link. The transport closes a link nothing was said
/// on for a quarter of an hour, at either end, and this one is dialled again at once.
const BULK_ALIVE: Duration = Duration::from_mins(5);
/// Count: something was said on a bulk link only to keep it.
pub const TOKEN_BULK_ALIVE: &str = "mesh_bulk_alive";

/// Say something on the bulk link `link` that means nothing ([`ask_for_life`]).
fn keep_bulk_link(sh: &Shared, link: LinkHandle) {
    let out = sh.lock().links.get(&link).and_then(|i| match &i.state {
        // To an end that runs a bulk session there: another refuses the frame.
        LinkState::Attributed { peer } if sh.bulk.is_up(peer) => Some(i.out.clone()),
        _ => None,
    });
    let nothing = Frame::Miss {
        ids: Vec::new(),
        retry_after_ms: 0,
    };
    if out.is_some_and(|o| o.try_send(nothing).is_ok()) {
        sh.rec.count(TOKEN_BULK_ALIVE, Scope::Link(link));
    }
}

fn route_inbound(sh: &Arc<Shared>, link: LinkHandle, repl: &mpsc::Sender<Frame>, inb: Inbound) {
    let Inbound { peer, frame } = inb;
    if matches!(frame, Frame::Row { .. }) {
        sh.rec.count(TOKEN_LINK_ROW_IN, Scope::Link(link));
    }
    match &frame {
        Frame::Request { .. } => handle_request(sh, link, peer, &frame),
        Frame::Response { .. } => {
            let now = sh.clock.now_ms();
            let waiter = {
                let mut g = sh.lock();
                match g.pending.on_response(&frame, now) {
                    Some(out) => g.waiters.remove(&out.request_id).map(|w| (w, out)),
                    None => None,
                }
            };
            if let Some((w, out)) = waiter {
                let _ = w.send(out);
            }
        }
        _ => route_other(sh, link, repl, peer, frame),
    }
}

/// One accord item from a link that is not attributed.
#[derive(Clone)]
enum AccordItem {
    Row(RowId, Arc<[u8]>),
    Object(Vec<Arc<[u8]>>),
}

/// Accord intake from a stranger. The node-wide budget bounds it: the bytes
/// held while we work and the statements that reach the door per window. A
/// statement the store already holds never reaches the door (`id_of`, then
/// `has`). A refused budget is a refusal, counted; the store's door decides
/// the rest.
///
/// `first` is the item's first pass: it is counted and charged once. The
/// answer is true when the store's door is WAITING on something the item
/// cites (a row or object not here yet), so the caller tries it again after
/// the next item lands. `wrote` is set when the store took a row it did not
/// hold.
#[allow(clippy::too_many_lines)] // one intake worker with its retry loop
async fn accord_intake_unattributed(
    sh: Arc<Shared>,
    link: LinkHandle,
    item: AccordItem,
    first: bool,
    wrote: &mut bool,
) -> bool {
    use super::replicate::{
        TOKEN_ACCORD_ALREADY_HELD, TOKEN_ACCORD_BUDGET_BYTES, TOKEN_ACCORD_BUDGET_STATEMENTS,
        TOKEN_ACCORD_OBJECT_APPLIED, TOKEN_ACCORD_OBJECT_RECEIVED, TOKEN_ACCORD_OBJECT_REFUSED,
        TOKEN_ACCORD_ROW_RECEIVED,
    };
    // Accord counters are the link's, whether or not it is attributed.
    let scope = Scope::Link(link);
    let statements: Vec<Arc<[u8]>> = match &item {
        AccordItem::Row(_, b) => vec![Arc::clone(b)],
        AccordItem::Object(v) => v.clone(),
    };
    let budget = sh.accord_budget.for_link(false);
    let total: usize = statements.iter().map(|b| b.len()).sum();
    let reserved = match &budget {
        Some(b) => {
            if !b.try_reserve_bytes(total) {
                sh.rec.refused(TOKEN_ACCORD_BUDGET_BYTES, scope);
                return false;
            }
            total
        }
        None => 0,
    };
    let release = |n: usize| {
        if let (Some(b), true) = (&budget, n > 0) {
            b.release_bytes(n);
        }
    };
    // The same counters the replication session bumps for the same set, so an
    // operator reads one meaning whichever path carried it.
    if first {
        sh.rec.count(
            match &item {
                AccordItem::Row(..) => TOKEN_ACCORD_ROW_RECEIVED,
                AccordItem::Object(_) => TOKEN_ACCORD_OBJECT_RECEIVED,
            },
            scope.clone(),
        );
    }
    // Held check: no signature work, a hash and a lookup.
    let mut all_held = true;
    for b in &statements {
        let held = match sh.store.id_of(b).await {
            Ok(Some((sid, _))) => sh.store.has(&sid).await.unwrap_or(false),
            _ => false,
        };
        if !held {
            all_held = false;
            break;
        }
    }
    if all_held {
        sh.rec
            .count_by(TOKEN_ACCORD_ALREADY_HELD, scope, statements.len() as u64);
        release(reserved);
        return false;
    }
    if let (Some(b), true) = (&budget, first) {
        if !b.try_charge_statements(sh.clock.now_ms(), statements.len()) {
            sh.rec.refused(TOKEN_ACCORD_BUDGET_STATEMENTS, scope);
            release(reserved);
            return false;
        }
    }
    let mut waiting = false;
    let from = PeerRef::new(super::peer::UNATTRIBUTED_PEER);
    match item {
        AccordItem::Row(row, bytes) => {
            let q = super::peer::StoreQuery::Apply {
                from,
                rows: vec![(row, bytes)],
            };
            let gate = sh.strangers.for_link(link, None);
            let at_ms = sh.clock.wall_ms();
            let (ans, extra) =
                super::peer::answer_query(sh.store.as_ref(), q, at_ms, Some(&gate)).await;
            for t in extra {
                sh.rec.count(t, scope.clone());
            }
            if let super::peer::StoreAnswer::Applied { tokens } = ans {
                waiting = tokens.contains(&"mesh_peer_apply_waiting");
                *wrote |= tokens.contains(&"mesh_peer_apply_admitted");
                // The link closed first: its peer hands the set over again on the next.
                if tokens.contains(&super::peer::TOKEN_APPLY_PUT_BACK) && gate.closed() {
                    sh.rec.count(TOKEN_ACCORD_LINK_GONE, scope.clone());
                } else if !waiting {
                    sh.rec.count(accord_row_outcome(&tokens), scope.clone());
                }
                for t in tokens {
                    if t == super::peer::TOKEN_APPLY_REFUSED {
                        sh.rec.refused(t, scope.clone());
                    } else {
                        sh.rec.count(t, scope.clone());
                    }
                }
            }
        }
        AccordItem::Object(statements) => match sh.store.apply_object(&from, &statements).await {
            Ok(out) => match accord_object_verdict(&out) {
                ObjectVerdict::Applied => {
                    *wrote |= matches!(out, PutOutcome::Admitted);
                    sh.rec.count(TOKEN_ACCORD_OBJECT_APPLIED, scope.clone());
                    sh.rec.count("mesh_peer_apply_admitted", scope);
                }
                ObjectVerdict::Retry => waiting = true,
                ObjectVerdict::Refused => {
                    sh.rec.count(TOKEN_ACCORD_OBJECT_REFUSED, scope.clone());
                    sh.rec.refused(super::peer::TOKEN_APPLY_REFUSED, scope);
                }
            },
            Err(_) => sh.rec.count("mesh_peer_store_unavailable", scope),
        },
    }
    release(reserved);
    waiting
}

/// One link's accord items, applied in the order they arrived, one at a time:
/// a row a bundle cites must be at the door before the bundle. An item the
/// door answers WAITING on is tried again after the next item lands. The
/// worker ends with the link's queue.
async fn accord_worker(sh: Arc<Shared>, link: LinkHandle, mut rx: mpsc::Receiver<AccordItem>) {
    let mut waiting: Vec<AccordItem> = Vec::new();
    let mut passes = 0u32;
    // When the planes are told of the rows taken since they last were: one
    // wake for the whole set, not one a row.
    let mut tell_at: Option<tokio::time::Instant> = None;
    loop {
        // With items waiting the worker also wakes on a timer, so a bundle
        // that is the LAST item of the set is tried again without another
        // item having to arrive.
        let item = tokio::select! {
            i = rx.recv() => {
                let Some(i) = i else {
                    if tell_at.is_some() {
                        sh.admitted.bump();
                    }
                    return;
                };
                Some(i)
            }
            () = tokio::time::sleep(ACCORD_RETRY), if !waiting.is_empty() => None,
            () = async {
                match tell_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                tell_at = None;
                sh.admitted.bump();
                continue;
            }
        };
        let mut wrote = false;
        let progressed = if let Some(item) = item {
            if accord_intake_unattributed(Arc::clone(&sh), link, item.clone(), true, &mut wrote)
                .await
            {
                waiting.push(item);
                false
            } else {
                true
            }
        } else {
            passes += 1;
            true
        };
        if progressed && !waiting.is_empty() {
            let mut still = Vec::new();
            for w in waiting.drain(..) {
                if accord_intake_unattributed(Arc::clone(&sh), link, w.clone(), false, &mut wrote)
                    .await
                {
                    still.push(w);
                }
            }
            waiting = still;
        }
        if wrote && tell_at.is_none() {
            tell_at = Some(tokio::time::Instant::now() + ACCORD_TELL);
        }
        if passes >= ACCORD_RETRY_PASSES && !waiting.is_empty() {
            sh.rec.count_by(
                "mesh_accord_waiting_dropped",
                Scope::Link(link),
                waiting.len() as u64,
            );
            waiting.clear();
        }
        if waiting.is_empty() {
            passes = 0;
        }
    }
}

/// Queue an accord item for its link's worker, starting the worker with the
/// first. A full queue is a refusal (`mesh_accord_intake_backlog`).
fn accord_enqueue(sh: &Arc<Shared>, link: LinkHandle, item: AccordItem) {
    // Only this link's own task routes its frames, so there is no race here.
    let existing = sh.lock().accord_tx.get(&link).cloned();
    let tx = if let Some(tx) = existing {
        tx
    } else {
        let (tx, rx) = mpsc::channel(ACCORD_INTAKE_QUEUE);
        sh.lock().accord_tx.insert(link, tx.clone());
        sh.spawn(accord_worker(Arc::clone(sh), link, rx));
        tx
    };
    if tx.try_send(item).is_err() {
        sh.rec
            .refused("mesh_accord_intake_backlog", Scope::Link(link));
    }
}

/// What an accord object's outcome means. The same reading as the session's:
/// kept (admitted, already held, HELD: kept and completes by itself) is
/// applied; the store waiting, or refusing retryably, is tried again;
/// anything else is refused by name. Nothing is left uncounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectVerdict {
    Applied,
    Retry,
    Refused,
}

fn accord_object_verdict(out: &PutOutcome) -> ObjectVerdict {
    match out {
        PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. } => {
            ObjectVerdict::Applied
        }
        PutOutcome::Waiting { .. }
        | PutOutcome::Refused {
            retryable: true, ..
        } => ObjectVerdict::Retry,
        PutOutcome::Refused { .. } => ObjectVerdict::Refused,
    }
}

/// The session's word for what became of an accord row, read off the store
/// door's tokens: kept (admitted, already held, held) is applied; anything
/// else is not kept.
fn accord_row_outcome(tokens: &[&'static str]) -> &'static str {
    use super::replicate::{TOKEN_ACCORD_ROW_APPLIED, TOKEN_ACCORD_ROW_NOT_KEPT};
    let kept = tokens.iter().any(|t| {
        matches!(
            *t,
            "mesh_peer_apply_admitted" | "mesh_peer_apply_already_held" | "mesh_peer_apply_held"
        )
    });
    if kept {
        TOKEN_ACCORD_ROW_APPLIED
    } else {
        TOKEN_ACCORD_ROW_NOT_KEPT
    }
}

/// A frame that is not a request or a response: a registered consumer
/// first, then replication, else counted and dropped. Nothing here waits.
fn route_other(
    sh: &Arc<Shared>,
    link: LinkHandle,
    repl: &mpsc::Sender<Frame>,
    peer: Option<PeerRef>,
    frame: Frame,
) {
    // HOOKUP blob and call: their frames go to their wires, when there are any.
    match &frame {
        Frame::Blob(b) => {
            match sh.blob.get() {
                Some(w) => w.on_frame(link, peer, b.clone()),
                None => sh.rec.count("mesh_blob_unrouted", sh.scope_of(link)),
            }
            return;
        }
        Frame::Call { bytes } => {
            if let Some(c) = sh.call.get() {
                c.on_call_frame(link, bytes);
                return;
            }
        }
        _ => {}
    }
    let taken = {
        let g = sh.lock();
        g.consumers
            .iter()
            .find(|c| (c.spec.accepts)(&frame))
            .map(|c| (c.spec, c.tx.clone()))
    };
    if let Some((spec, tx)) = taken {
        let routed = Routed { link, peer, frame };
        match tx.try_send(routed) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                sh.rec.count(TOKEN_CONSUMER_FULL, sh.scope_of(link));
                if spec.when_full == WhenFull::CloseLink {
                    let layer = Arc::clone(&sh.layer);
                    tokio::spawn(async move { layer.close(link).await });
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                sh.lock().consumers.retain(|c| c.spec.name != spec.name);
                sh.rec.refused(TOKEN_NO_CONSUMER, sh.scope_of(link));
            }
        }
        return;
    }
    // HOOKUP accord intake from a link that is not attributed: the node-wide
    // accord budget (`wire::accord_budget`), a held check, then the door.
    if let (None, Frame::Object { statements, .. }) = (&peer, &frame) {
        accord_enqueue(sh, link, AccordItem::Object(statements.clone()));
        return;
    }
    if let (
        None,
        Frame::Row {
            row_id, statement, ..
        },
    ) = (&peer, &frame)
    {
        accord_enqueue(
            sh,
            link,
            AccordItem::Row(RowId(row_id.0), Arc::clone(statement)),
        );
        return;
    }
    if matches!(
        frame,
        Frame::Have { .. }
            | Frame::Want { .. }
            | Frame::Row { .. }
            | Frame::Miss { .. }
            | Frame::Object { .. }
    ) {
        // Replication frames only flow on an attributed link.
        if peer.is_none() {
            sh.rec.refused(TOKEN_REPL_UNATTRIBUTED, Scope::Link(link));
        } else {
            let kind = match &frame {
                Frame::Have { .. } => "mesh_node_repl_fed_have",
                Frame::Want { .. } => "mesh_node_repl_fed_want",
                Frame::Miss { .. } => "mesh_node_repl_fed_miss",
                Frame::Row { .. } => "mesh_node_repl_fed_row",
                _ => "mesh_node_repl_fed_object",
            };
            // Per LINK, by kind: which link took which frames, and which
            // refused them (full: a backlog; closed: the link's session was
            // never started or has gone).
            match repl.try_send(frame) {
                Ok(()) => sh.rec.count(kind, Scope::Link(link)),
                Err(mpsc::error::TrySendError::Full(f)) => {
                    // By kind too: a dropped Row is what this node asked for.
                    sh.rec.count(TOKEN_REPL_BACKLOG, Scope::Link(link));
                    sh.rec.count(
                        match f {
                            Frame::Row { .. } => "mesh_node_repl_backlog_row",
                            Frame::Want { .. } => "mesh_node_repl_backlog_want",
                            Frame::Have { .. } => "mesh_node_repl_backlog_have",
                            _ => "mesh_node_repl_backlog_other",
                        },
                        Scope::Link(link),
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    sh.rec.count("mesh_node_repl_closed", Scope::Link(link));
                }
            }
        }
    } else {
        sh.rec.refused(TOKEN_NO_CONSUMER, sh.scope_of(link));
    }
}

fn send_on(sh: &Arc<Shared>, link: LinkHandle, frame: Frame) {
    let out = sh.lock().links.get(&link).map(|i| i.out.clone());
    match out {
        Some(out) => {
            if out.try_send(frame).is_err() {
                sh.rec.count(TOKEN_RESPONSE_DROPPED, sh.scope_of(link));
            }
        }
        None => sh.rec.count(TOKEN_RESPONSE_DROPPED, Scope::Link(link)),
    }
}

/// The "same key" seam of the pairing check. `verified` is the key id the
/// host's verifier returned for a request's proof: by the host contract,
/// Verify's identity reference of the signing key. `claimed` is the key the
/// link's handshake named, an identity reference too. They are the same key
/// when both parse with Verify's `identity_ref_thumbprint` and name the same
/// 32-byte thumbprint; a verified id that does not parse is never the claimed
/// key.
fn signer_is_claimed(verified: &str, claimed: &PeerRef) -> bool {
    use ciris_verify_core::edition2::identity_ref_thumbprint;
    matches!(
        (identity_ref_thumbprint(verified), identity_ref_thumbprint(&claimed.0)),
        (Some(v), Some(c)) if v == c
    )
}

/// Whether the request `request_id` on `link`, verified as signed by
/// `sender`, is refused because it is a join (or `link` shows a pairing code)
/// and `sender` is not the key the link's handshake named. On a refusal the
/// code is withdrawn and the request, and anything the code held, is answered
/// `mesh_pairing_signer_not_claimed`. A link whose handshake named no key
/// shows no code; a join on it is refused `mesh_pairing_no_code` after this.
fn pairing_signer_refused(
    sh: &Arc<Shared>,
    link: LinkHandle,
    kind: u32,
    sender: &str,
    request_id: [u8; 16],
) -> bool {
    let shows = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .code(link)
        .is_some();
    if kind != JOIN_REQUEST_KIND && !shows {
        return false;
    }
    let Some(claimed) = sh.lock().links.get(&link).and_then(|i| i.claimed.clone()) else {
        return false;
    };
    if signer_is_claimed(sender, &claimed) {
        return false;
    }
    let (gone, held) = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .withdraw(link);
    sh.rec
        .refused(TOKEN_PAIRING_SIGNER_NOT_CLAIMED, sh.scope_of(link));
    answer_refused(sh, link, request_id, TOKEN_PAIRING_SIGNER_NOT_CLAIMED);
    if let Some(id) = held {
        sh.lock().held_requests.remove(&id);
        answer_refused(sh, link, id, TOKEN_PAIRING_SIGNER_NOT_CLAIMED);
    }
    pairing_act(sh, gone, None);
    true
}

/// HOOKUP pairing: requests held for a key whose link closed under them,
/// replaced by that key's new request (on `link`), are withdrawn: each code
/// goes, and nothing can release them later.
/// `stale`: the door replaced a join the same key had pending on another
/// link (a restarted device); counted here, after the lock is let go.
fn withdraw_replaced(sh: &Arc<Shared>, link: LinkHandle, replaced: Vec<[u8; 16]>, stale: bool) {
    if stale {
        sh.rec
            .count(TOKEN_KEY_PENDING_STALE_REPLACED, sh.scope_of(link));
    }
    for id in replaced {
        sh.lock().held_requests.remove(&id);
        let ev = sh
            .pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .withdraw_replaced(&id);
        pairing_act(sh, ev, None);
        sh.rec
            .count(super::request::TOKEN_ORPHAN_REPLACED, sh.scope_of(link));
    }
}

/// A keyed link's transcripts, newest first: the current one, then the one
/// before its promotion (a request the far end signed just before it read the
/// promotion message carries that one). `None` while the link is not keyed.
fn link_transcripts(i: &LinkInfo) -> Option<Vec<[u8; 32]>> {
    let now = (*i.transcript.borrow())?;
    Some(
        std::iter::once(now)
            .chain(*i.earlier_transcript.borrow())
            .collect(),
    )
}

/// A pending request was replaced by the same key's new request on another
/// link: an asker that restarted while its old link was not yet known closed.
const TOKEN_KEY_PENDING_STALE_REPLACED: &str = "mesh_request_key_pending_stale_replaced";

/// Count: a request was not sent, for the peer on the link is not the recipient named.
pub const TOKEN_OTHER_RECIPIENT: &str = "mesh_request_other_recipient";

/// Whether `link` is attributed to another than `named`: counted, and logged with the kind.
fn other_recipient(sh: &Shared, link: LinkHandle, named: &[u8; 32], kind: u32) -> bool {
    let peer = sh.lock().links.get(&link).and_then(|i| match &i.state {
        LinkState::Attributed { peer } => Some(peer.clone()),
        _ => None,
    });
    let Some(there) = peer.as_ref().and_then(thumbprint_of).filter(|t| t != named) else {
        return false;
    };
    sh.rec.count(TOKEN_OTHER_RECIPIENT, sh.scope_of(link));
    tracing::info!(
        kind = format_args!("{kind:#x}"),
        named = %hex::encode(&named[..4]),
        there = %hex::encode(&there[..4]),
        "mesh node: a request was not sent: the node there is not the recipient named"
    );
    true
}

/// The count of a refused proof by the kind of the request, for the refusal does not say it.
const fn bad_proof_of(kind: u32) -> &'static str {
    match kind {
        JOIN_REQUEST_KIND => "mesh_request_bad_proof_join",
        BULK_STATEMENT_KIND => "mesh_request_bad_proof_bulk",
        super::owner_rows::OWNER_ROWS_KIND => "mesh_request_bad_proof_owner_rows",
        super::person_rows::PERSON_ROWS_KIND => "mesh_request_bad_proof_person_rows",
        super::device_list::DEVICE_LIST_KIND | super::device_list::DEVICE_LIST_NOTICE_KIND => {
            "mesh_request_bad_proof_device_list"
        }
        _ => "mesh_request_bad_proof_other",
    }
}

#[allow(clippy::too_many_lines)] // the door's one decision, answered arm by arm
fn handle_request(sh: &Arc<Shared>, link: LinkHandle, peer: Option<PeerRef>, frame: &Frame) {
    let now = sh.clock.now_ms();
    let attributed = peer.is_some();
    let by = peer.clone();
    let verdict = sh.rec.verdict_for(link, peer.as_ref(), attributed);
    let decision = {
        let mut g = sh.lock();
        let Some(transcripts) = g.links.get(&link).and_then(link_transcripts) else {
            // No transcript: the link is not keyed. Nothing to prove over.
            drop(g);
            sh.rec
                .count("mesh_node_request_no_transcript", sh.scope_of(link));
            return;
        };
        let d = g.door.on_request(
            link,
            frame,
            &transcripts,
            attributed,
            verdict,
            now,
            &*sh.verifier,
        );
        let stale = g.door.take_stale_replaced() > 0;
        let why = g.door.take_refused_for();
        (d, g.door.take_replaced(), stale, why)
    };
    let (decision, replaced, stale, why) = decision;
    withdraw_replaced(sh, link, replaced, stale);
    let bulk = matches!(frame, Frame::Request { kind, .. } if *kind == BULK_STATEMENT_KIND);
    // A peer this node refuses hears nothing (`request_of_refused`).
    let silent = !bulk
        && sh
            .lock()
            .links
            .get(&link)
            .is_some_and(|i| i.refused.is_some());
    match decision {
        RequestDecision::Refused { token, respond } => {
            // The first request from a key the door has not admitted yet waits
            // for the key (the asker repeats it). For the bulk statement that
            // is a wait, counted by name, not a refusal of the peer.
            if bulk && token == super::request::TOKEN_KEY_PENDING {
                sh.rec
                    .count("mesh_bulk_statement_key_pending", sh.scope_of(link));
            } else if token == super::request::TOKEN_STREAMS_KEY_PENDING {
                // The same for the streams statement, which a node makes on
                // each of its links at once.
                sh.rec
                    .count(streams::TOKEN_STATEMENT_KEY_PENDING, sh.scope_of(link));
            } else {
                sh.rec.refused(token, sh.scope_of(link));
                if token == super::request::TOKEN_BAD_PROOF {
                    let kind = match frame {
                        Frame::Request { kind, .. } => *kind,
                        _ => 0,
                    };
                    sh.rec.count(bad_proof_of(kind), sh.scope_of(link));
                    let n = sh.proofs_refused.fetch_add(1, Ordering::Relaxed) + 1;
                    if n.is_power_of_two() {
                        tracing::info!(
                            link = link.0,
                            peer = %by.as_ref().map(device_list::short).unwrap_or_default(),
                            kind = format_args!("{kind:#x}"),
                            why = why.unwrap_or("-"),
                            count = n,
                            "mesh node: the proof of a request is refused"
                        );
                    }
                }
            }
            match respond {
                Some(f) if silent => tell_unless_refused(sh, link, f),
                Some(f) => send_on(sh, link, f),
                None => {}
            }
        }
        RequestDecision::AnswerAgain { .. } if silent => {
            sh.rec.count(TOKEN_REQUEST_REFUSED_PEER, Scope::Node);
        }
        // HOOKUP fold: the asker proved a pending or answered request again
        // here (its link to us changed).
        RequestDecision::Reproven { request_id } => fold::reproven(sh, link, &request_id),
        RequestDecision::AnswerAgain { respond } => fold::answer_again(sh, link, respond),
        RequestDecision::Deliver {
            request_id,
            kind,
            sender_key_id,
            key_record,
            payload,
        } => {
            // HOOKUP pairing: the code is computed from the key the link's
            // handshake named; a join, and anything on a link that shows a
            // code, must be signed by that key.
            if pairing_signer_refused(sh, link, kind, &sender_key_id, request_id) {
                return;
            }
            let req = IncomingRequest {
                link,
                peer,
                request_id,
                kind,
                sender_key_id,
                key_record,
                payload,
            };
            if kind == JOIN_REQUEST_KIND {
                // Looked at before a code is shown for it.
                let sh2 = Arc::clone(sh);
                sh.spawn(async move {
                    if !request_of_refused(&sh2, &req).await {
                        hold_join(&sh2, req);
                    }
                });
                return;
            }
            run_request(sh, req);
        }
    }
}

/// HOOKUP pairing: a device-join request (kind 2) is ALWAYS held until the
/// owner has matched the two screens, attributed link or not (attribution
/// proves who the link is with, not that the human approved this device). Any
/// other kind is never held. The code is shown here, from the join request
/// itself. With no host listening (the receiver was never taken) nobody can
/// confirm, so the join is refused by name: it fails closed.
fn hold_join(sh: &Arc<Shared>, req: IncomingRequest) {
    let (link, request_id, now) = (req.link, req.request_id, sh.clock.now_ms());
    let listens = sh
        .pairing_rx
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_none();
    if !listens {
        sh.rec.refused(TOKEN_PAIRING_NO_LISTENER, sh.scope_of(link));
        answer_refused(sh, link, request_id, TOKEN_PAIRING_NO_LISTENER);
        return;
    }
    show_pairing_code(sh, link);
    let held = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .on_request_delivered(now, link, request_id);
    match held {
        Ok(None) => {
            sh.lock().held_requests.insert(request_id, req);
        }
        Ok(Some(ev)) => pairing_act(sh, vec![ev], Some(req)),
        // The link closed while the store was asked: the asker proves its
        // request again on its next link, where it is looked at anew.
        Err(PairingError::UnknownLink) if !sh.lock().links.contains_key(&link) => {
            sh.lock().door.release(&request_id);
        }
        // No code on this link (its handshake named no peer): the join cannot
        // be matched, so it is refused, never run.
        Err(PairingError::UnknownLink) => {
            sh.rec.refused(TOKEN_PAIRING_NO_CODE, sh.scope_of(link));
            answer_refused(sh, link, request_id, TOKEN_PAIRING_NO_CODE);
        }
        Err(e) => {
            sh.rec.refused(e.token(), sh.scope_of(link));
            answer_refused(sh, link, request_id, e.token());
        }
    }
}

/// Show the pairing code of a link, from the two thumbprints (ours and the one
/// the handshake named). Both ends call it when a join request is sent or
/// received; a second call changes nothing.
fn show_pairing_code(sh: &Arc<Shared>, link: LinkHandle) {
    let claimed = sh.lock().links.get(&link).and_then(|i| i.claimed.clone());
    let Some(peer_kid) = claimed.as_ref().and_then(thumbprint_of) else {
        return;
    };
    let now = sh.clock.now_ms();
    let shown = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .on_keyed(now, link, &sh.own_kid, &peer_kid);
    match shown {
        Ok(ev) => pairing_act(sh, vec![ev], None),
        Err(e) => sh.rec.refused(e.token(), Scope::Link(link)),
    }
}

/// Answer a pending request with a refusal name, on its link.
fn answer_refused(sh: &Arc<Shared>, link: LinkHandle, request_id: [u8; 16], token: &str) {
    let now = sh.clock.now_ms();
    let answer = sh.lock().door.answer_on_links(
        &request_id,
        Status::Refused(token.to_owned()),
        Vec::new(),
        now,
    );
    if let Ok(Some((links, f))) = answer {
        send_answer(sh, link, &links, &f);
    }
    // Expired or unknown: nothing to send. The asker has its own timeout.
}

/// Send an answer on every live link its request was proven on. With none
/// (they all closed) the door keeps the answer for the asker's re-proof.
fn send_answer(sh: &Arc<Shared>, link: LinkHandle, links: &[LinkHandle], f: &Frame) {
    if links.is_empty() {
        sh.rec.count(fold::TOKEN_ANSWER_KEPT, Scope::Link(link));
        return;
    }
    for l in links {
        send_on(sh, *l, f.clone());
    }
}

/// Count: a request of a peer this node refuses was dropped. It gets no
/// answer: a visible no would tell the asker of the refusal (CC 5.4.6).
pub const TOKEN_REQUEST_REFUSED_PEER: &str = "mesh_request_refused_peer";
/// Count: sealed mail from a peer this node refuses was dropped, for this node
/// or to be carried, outside a room both are in (CC 3.4). No ack.
pub const TOKEN_MAIL_REFUSED_PEER: &str = "mesh_mail_refused_peer";

/// Whether this node refuses `peer`. What the store cannot say yet is not a
/// refusal.
async fn refuses(sh: &Shared, peer: &PeerRef) -> bool {
    matches!(
        sh.store.refuses(&sh.me, peer).await,
        Ok(crate::store_port::Refuses::Yes)
    )
}

/// Whether `req` is a request of a peer this node refuses: its signer, or the
/// peer whose link it came on (a refused peer that signs with a fresh key is
/// that peer still). Such a request is dropped here: the door lets go of it,
/// and what the door says by itself on that link is not sent either, until a
/// request on it is found to be nobody's this node refuses.
async fn request_of_refused(sh: &Shared, req: &IncomingRequest) -> bool {
    let signer = PeerRef::new(&req.sender_key_id);
    let refused = if refuses(sh, &signer).await {
        Some(signer)
    } else {
        match &req.peer {
            Some(p) if *p != signer && refuses(sh, p).await => Some(p.clone()),
            _ => None,
        }
    };
    let (is, now) = (refused.is_some(), sh.clock.now_ms());
    let mut g = sh.lock();
    if let Some(i) = g.links.get_mut(&req.link) {
        i.refused = refused.map(|who| (who, now));
    }
    if is {
        g.door.release(&req.request_id);
        drop(g);
        sh.rec.count(TOKEN_REQUEST_REFUSED_PEER, Scope::Node);
    }
    is
}

/// So often at most (ms) it is looked again whether a peer is still refused: each time
/// reads the store, and it is they who say how often they ask.
const REFUSED_LOOK_AGAIN_MS: u64 = 5_000;

/// The door turned a request away on a link that a refused peer asked on when it was last
/// looked at. It is looked at again: the owner may have taken the block back since, and a
/// request that never gets to a handler would not find out. Only then the far end is told
/// (#1269).
fn tell_unless_refused(sh: &Arc<Shared>, link: LinkHandle, f: Frame) {
    let now = sh.clock.now_ms();
    let who = {
        let mut g = sh.lock();
        let noted = g.links.get_mut(&link).and_then(|i| i.refused.as_mut());
        let due = noted.filter(|(_, at)| now.saturating_sub(*at) >= REFUSED_LOOK_AGAIN_MS);
        let Some((who, at)) = due else { return };
        *at = now;
        who.clone()
    };
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        if refuses(&sh2, &who).await {
            return;
        }
        // Unless another was refused meanwhile.
        let cleared = {
            let mut g = sh2.lock();
            let i = g.links.get_mut(&link);
            i.and_then(|i| i.refused.take_if(|(w, _)| *w == who))
        };
        if cleared.is_some() {
            send_on(&sh2, link, f);
        }
    });
}

/// Hand a delivered request to its handler, and answer it.
fn run_request(sh: &Arc<Shared>, req: IncomingRequest) {
    let handler = sh.lock().handlers.get(&req.kind).cloned();
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        let (link, request_id) = (req.link, req.request_id);
        // The bulk plane carries the rows of rooms both are in, which are
        // taken from a refused peer too; everything else is a request of
        // theirs, and is dropped as if it had not come.
        if req.kind != BULK_STATEMENT_KIND && request_of_refused(&sh2, &req).await {
            return;
        }
        let (status, body) = match handler {
            Some(h) => h.handle(req).await,
            None => (Status::Refused(NO_HANDLER.to_owned()), Vec::new()),
        };
        let now = sh2.clock.now_ms();
        let mut answer = sh2
            .lock()
            .door
            .answer_on_links(&request_id, status, body, now);
        if answer.is_err() {
            sh2.rec.count(TOKEN_ANSWER_TOO_LARGE, sh2.scope_of(link));
            answer = sh2.lock().door.answer_on_links(
                &request_id,
                Status::Refused("answer_too_large".to_owned()),
                Vec::new(),
                now,
            );
        }
        if let Ok(Some((links, f))) = answer {
            send_answer(&sh2, link, &links, &f);
        }
    });
}

/// Act on what the pairing book says: show a code to the host, release a held
/// join request (confirmed: to its handler; denied or expired: refused by
/// name), or note a decision made before the request came. `fresh` is the
/// request that has just been delivered, for a decision made before it.
fn pairing_act(sh: &Arc<Shared>, events: Vec<PairingEvent>, mut fresh: Option<IncomingRequest>) {
    for ev in events {
        match &ev {
            PairingEvent::Show(_) | PairingEvent::Gone { .. } | PairingEvent::Moved { .. } => {
                if let PairingEvent::Moved { from, to, .. } = &ev {
                    sh.lock().superseded.record(*from, *to);
                    sh.rec
                        .count(super::wire::pairing::TOKEN_MOVED, Scope::Link(*to));
                }
                if sh.pairing_tx.try_send(ev.clone()).is_err() {
                    sh.rec.count("mesh_pairing_events_dropped", Scope::Node);
                }
            }
            PairingEvent::Decided {
                link,
                request_id,
                verdict,
            } => {
                let (link, verdict) = (*link, *verdict);
                let Some(id) = *request_id else {
                    // A decision made before the request: kept by the book.
                    let _ = sh.pairing_tx.try_send(ev.clone());
                    continue;
                };
                let req = match fresh.take() {
                    Some(r) if r.request_id == id => Some(r),
                    other => {
                        fresh = other;
                        sh.lock().held_requests.remove(&id)
                    }
                };
                match (verdict.token(), req) {
                    (None, Some(r)) => run_request(sh, r),
                    (Some(token), _) => {
                        sh.rec.refused(token, sh.scope_of(link));
                        answer_refused(sh, link, id, token);
                    }
                    (None, None) => sh.rec.count("mesh_pairing_request_gone", sh.scope_of(link)),
                }
            }
        }
    }
}

/// The keyed identity link to `target` a request goes out on: an attributed
/// one first, then the lowest handle.
fn keyed_link_in(
    sh: &Shared,
    target: &[u8; 16],
) -> Option<(LinkHandle, mpsc::Sender<Frame>, [u8; 32])> {
    let g = sh.lock();
    let mut best: Option<(LinkHandle, bool, [u8; 32])> = None;
    for (h, i) in &g.links {
        if i.destination.as_ref() != Some(target) || i.plane != 0 {
            continue;
        }
        // A link that closes loses its transcript before it leaves the table:
        // nothing can be proven over it, and another may be up already.
        let Some(transcript) = *i.transcript.borrow() else {
            continue;
        };
        let attributed = matches!(i.state, LinkState::Attributed { .. });
        let better = match &best {
            None => true,
            Some((bh, ba, _)) => {
                (attributed, std::cmp::Reverse(h.0)) > (*ba, std::cmp::Reverse(bh.0))
            }
        };
        if better {
            best = Some((*h, attributed, transcript));
        }
    }
    best.and_then(|(h, _, t)| g.links.get(&h).map(|i| (h, i.out.clone(), t)))
}

/// The 32-byte key thumbprint inside an identity reference
/// (`urn:ietf:params:oauth:ckt:sha-256:` plus the base64url of the
/// thumbprint). Never made up from other text: anything else is `None`.
fn thumbprint_of(peer: &PeerRef) -> Option<[u8; 32]> {
    crate::store_port::peer_thumbprint(peer)
}

impl MeshHandle {
    /// Install the handler for one kind of request, replacing any before it.
    /// A kind with no handler is answered `Refused` with the name
    /// [`NO_HANDLER`].
    pub fn on_request(&self, kind: u32, handler: Arc<dyn RequestHandler>) {
        self.sh.lock().handlers.insert(kind, handler);
    }

    #[allow(clippy::type_complexity)]
    fn keyed_link_to(
        &self,
        target: &[u8; 16],
    ) -> Option<(LinkHandle, mpsc::Sender<Frame>, [u8; 32])> {
        keyed_link_in(&self.sh, target)
    }

    /// The handler for PERSON_ROWS over this node's own store, counting into
    /// this node's recorder. The host installs it with
    /// `on_request(PERSON_ROWS_KIND, …)`.
    #[must_use]
    pub fn person_rows_handler(&self) -> Arc<dyn RequestHandler> {
        let rec = Arc::clone(&self.sh.rec);
        Arc::new(PersonRowsHandler::new(
            Arc::clone(&self.sh.store),
            Arc::new(move |t| rec.count(t, Scope::Node)),
        ))
    }

    /// Fetch the rows held about `identity` from `target`, page by page, and
    /// offer the statement ids this node does not hold to the target's
    /// replication session. The rows arrive as ordinary replication does and
    /// enter the store's door with the target as presenter; the host learns
    /// they landed from `StoreChanged` and the store's person directory, not
    /// from here.
    ///
    /// At most one fetch runs per (target, identity), and an identity that
    /// completed is not fetched again from the same target for a minute
    /// (`mesh_person_rows_reask_suppressed`): that answer reads as an empty,
    /// complete fetch.
    ///
    /// # Errors
    /// [`MeshError`] of the request, [`MeshError::Store`], or
    /// [`MeshError::PersonRows`] for a refusal by name or an answer that is
    /// not the answer's shape.
    pub async fn fetch_person(
        &self,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        identity: &str,
    ) -> Result<PersonFetch, MeshError> {
        self.fetch_person_from(target, recipient_kid, identity, None)
            .await
    }

    /// [`Self::fetch_person`] resuming at `resume`, a cursor an earlier fetch
    /// returned when it stopped short.
    ///
    /// # Errors
    /// As [`Self::fetch_person`].
    pub async fn fetch_person_from(
        &self,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        identity: &str,
        resume: Option<WireCursor>,
    ) -> Result<PersonFetch, MeshError> {
        let sh = &self.sh;
        let key = (target, identity.to_owned());
        {
            let now = sh.clock.now_ms();
            let mut m = sh
                .person_fetches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let held = match m.get(&key) {
                Some(PersonMark::InFlight) => true,
                Some(PersonMark::DoneAt(t)) => now.saturating_sub(*t) < prow::PERSON_ROWS_REASK_MS,
                None => false,
            };
            if held {
                drop(m);
                sh.rec.count(prow::TOKEN_REASK_SUPPRESSED, Scope::Node);
                return Ok(PersonFetch::Fetched {
                    pages: 0,
                    offered: 0,
                    already_held: 0,
                    complete: true,
                    resume: None,
                });
            }
            if m.len() >= 1_024 {
                m.retain(|_, v| match v {
                    PersonMark::InFlight => true,
                    PersonMark::DoneAt(t) => now.saturating_sub(*t) < prow::PERSON_ROWS_REASK_MS,
                });
            }
            m.insert(key.clone(), PersonMark::InFlight);
        }
        // A host that drops this future mid-fetch must not leave the mark
        // under way: every later fetch of this identity from this target
        // would read as under way until restart.
        let mut mark = PersonMarkGuard { sh, key: Some(key) };
        // Asked for: rows naming this identity are requested from now on
        // (CC 5.2), whichever link they arrive on.
        sh.offers.ask_about(identity);
        let turn = sh.person_turn(target);
        let r = {
            let _turn = turn.lock().await;
            self.person_fetch_inner(target, recipient_kid, identity, resume)
                .await
        };
        drop(turn);
        sh.forget_idle_person_turns();
        if matches!(&r, Ok(PersonFetch::Fetched { complete: true, .. })) {
            mark.done(sh.clock.now_ms());
        }
        r
    }

    #[allow(clippy::too_many_lines)] // one loop: ask, decide, offer, advance
    async fn person_fetch_inner(
        &self,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        identity: &str,
        resume: Option<WireCursor>,
    ) -> Result<PersonFetch, MeshError> {
        use base64::Engine as _;
        let sh = &self.sh;
        let peer = PeerRef::new(&format!(
            "urn:ietf:params:oauth:ckt:sha-256:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(recipient_kid)
        ));
        let starts_at_the_front = resume.is_none();
        let mut cursor = resume;
        let (mut pages, mut offered, mut held, mut paced) = (0u32, 0u32, 0u32, 0u32);
        loop {
            if pages >= prow::PERSON_ROWS_MAX_PAGES {
                sh.rec.count(prow::TOKEN_PAGE_CAP, Scope::Node);
                return Ok(PersonFetch::Fetched {
                    pages,
                    offered,
                    already_held: held,
                    complete: false,
                    resume: cursor,
                });
            }
            let payload = prow::encode_request(identity, cursor.as_ref());
            let (status, body) = self
                .request(
                    target,
                    recipient_kid,
                    PERSON_ROWS_KIND,
                    payload,
                    Duration::from_millis(DEFAULT_ASK_TIMEOUT_MS),
                )
                .await?;
            match status {
                Status::Ok => {}
                Status::Busy => {
                    paced += 1;
                    if paced > prow::PERSON_ROWS_MAX_PACED {
                        return Err(MeshError::Timeout);
                    }
                    sh.rec.count(prow::TOKEN_PACED, Scope::Node);
                    tokio::time::sleep(Duration::from_millis(sh.person_pace_ms)).await;
                    continue;
                }
                Status::Refused(token) => return Err(MeshError::PersonRows(token)),
            }
            let Some(answer) = prow::decode_answer(&body) else {
                return Err(MeshError::PersonRows(
                    "person_rows_answer_malformed".to_owned(),
                ));
            };
            pages += 1;
            // Decided from the answer alone: no session check, no want, no
            // wait. A person who is self-only and one who does not exist end
            // here the same way.
            if starts_at_the_front
                && pages == 1
                && answer.entries.is_empty()
                && answer.next.is_none()
            {
                sh.rec.count(prow::TOKEN_NOT_REACHABLE, Scope::Node);
                return Ok(PersonFetch::NotReachableWithoutCode);
            }
            let mut fresh = Vec::new();
            for (id, class) in &answer.entries {
                if sh.store.has(id).await.map_err(MeshError::Store)? {
                    held += 1;
                } else {
                    fresh.push((*id, *class));
                }
            }
            if !fresh.is_empty() {
                #[cfg(test)]
                {
                    let gate = sh
                        .offer_gate
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some((reached, proceed)) = gate {
                        reached.notify_one();
                        proceed.notified().await;
                    }
                }
                // A running session takes the ids now. A link that is keyed
                // but not yet attributed keeps them for the session that
                // starts. With neither, there is nobody to want them from.
                if prow::offerable(
                    sh.offers.has_session(&peer),
                    self.keyed_link_to(&target).is_some(),
                ) == prow::Offerable::Nowhere
                {
                    sh.rec.count(prow::TOKEN_NO_SESSION, Scope::Node);
                    return Ok(PersonFetch::NoSession);
                }
                let kept = sh.offers.offer(&peer, &fresh, sh.clock.now_ms());
                let kept32 = u32::try_from(kept).unwrap_or(u32::MAX);
                offered = offered.saturating_add(kept32);
                sh.rec
                    .count_by(prow::TOKEN_OFFERED, Scope::Node, u64::from(kept32));
            }
            match answer.next {
                None => {
                    return Ok(PersonFetch::Fetched {
                        pages,
                        offered,
                        already_held: held,
                        complete: true,
                        resume: None,
                    })
                }
                Some(next) => {
                    if Some(next) == cursor {
                        sh.rec.count(prow::TOKEN_CURSOR_STUCK, Scope::Node);
                        return Ok(PersonFetch::Fetched {
                            pages,
                            offered,
                            already_held: held,
                            complete: false,
                            resume: Some(next),
                        });
                    }
                    cursor = Some(next);
                }
            }
        }
    }

    /// Send a request to `target` and wait for its response.
    ///
    /// Dials the target when there is no link, and waits for the link to be
    /// keyed (a stranger's link is). A link opened only for this request is
    /// closed afterwards unless it has become attributed.
    ///
    /// # Errors
    /// [`MeshError::Dial`], [`MeshError::NoLink`], [`MeshError::Request`],
    /// [`MeshError::SendFailed`], [`MeshError::Timeout`],
    /// [`MeshError::Shutdown`].
    pub async fn request(
        &self,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        kind: u32,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<(Status, Vec<u8>), MeshError> {
        let started = tokio::time::Instant::now();
        let deadline = started + timeout;
        let mut opened: Option<LinkHandle> = None;
        let result = self
            .request_inner(
                target,
                recipient_kid,
                kind,
                payload,
                deadline,
                &mut opened,
                None,
            )
            .await;
        if let Some(link) = opened {
            let attributed = self
                .sh
                .lock()
                .links
                .get(&link)
                .is_some_and(|i| matches!(i.state, LinkState::Attributed { .. }));
            if !attributed {
                // Forget it at once: its task would only notice later, and a
                // new request must not find a link that is closing.
                self.sh.lock().links.remove(&link);
                self.sh.layer.close(link).await;
            }
        }
        result
    }

    /// [`Self::request`] on a named link (resolved through the fold table:
    /// a link folded into another names the survivor). Never dials:
    /// [`MeshError::NoLink`] when neither is up.
    pub(crate) async fn request_on(
        &self,
        link: LinkHandle,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        kind: u32,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<(Status, Vec<u8>), MeshError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut opened = None;
        self.request_inner(
            target,
            recipient_kid,
            kind,
            payload,
            deadline,
            &mut opened,
            Some(link),
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn request_inner(
        &self,
        target: [u8; 16],
        recipient_kid: &[u8; 32],
        kind: u32,
        payload: Vec<u8>,
        deadline: tokio::time::Instant,
        opened: &mut Option<LinkHandle>,
        via: Option<LinkHandle>,
    ) -> Result<(Status, Vec<u8>), MeshError> {
        let sh = &self.sh;
        if sh.is_shutdown() {
            return Err(MeshError::Shutdown);
        }
        let mut changes = sh.links_changed.subscribe();
        let named = via.and_then(|l| {
            let l = self.current_link(l)?;
            let g = sh.lock();
            let i = g.links.get(&l)?;
            let transcript = (*i.transcript.borrow())?;
            Some((l, i.out.clone(), transcript))
        });
        if via.is_some() && named.is_none() {
            return Err(MeshError::NoLink);
        }
        let (sent_on, out, transcript) =
            if let Some((h, out, tr)) = named.or_else(|| self.keyed_link_to(&target)) {
                if kind == JOIN_REQUEST_KIND {
                    // HOOKUP pairing: the device end shows its code as it sends.
                    show_pairing_code(sh, h);
                }
                (h, out, tr)
            } else {
                let dialled = tokio::time::timeout_at(deadline, dial_keyed(sh, target))
                    .await
                    .map_err(|_| MeshError::NoLink)?;
                *opened = dialled.as_ref().ok().copied();
                // Any keyed link to the target will do, not only the one just
                // dialled: where both ends dial at once one of the two links
                // is folded into the other, and waiting for that one would
                // last until the deadline.
                loop {
                    if let Some((h, o, t)) = self.keyed_link_to(&target) {
                        if kind == JOIN_REQUEST_KIND {
                            show_pairing_code(sh, h);
                        }
                        break (h, o, t);
                    }
                    if let Err(e) = dialled {
                        return Err(MeshError::Dial(e));
                    }
                    if sh.is_shutdown() {
                        return Err(MeshError::Shutdown);
                    }
                    tokio::time::timeout_at(deadline, changes.changed())
                        .await
                        .map_err(|_| MeshError::NoLink)?
                        .map_err(|_| MeshError::Shutdown)?;
                }
            };
        if other_recipient(sh, sent_on, recipient_kid, kind) {
            return Err(MeshError::OtherRecipient);
        }
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let now = sh.clock.now_ms();
        let (tx, rx) = oneshot::channel();
        // A hardware signer may take its time, and the node does not wait on it.
        let made = signed_apart(sh, id, kind, *recipient_kid, payload.clone(), transcript);
        let frame = tokio::time::timeout_at(deadline, made)
            .await
            .map_err(|_| MeshError::Timeout)?
            .map_err(MeshError::Request)?;
        let peer_now = sh.lock().links.get(&sent_on).and_then(|i| match &i.state {
            LinkState::Attributed { peer } => Some(peer.clone()),
            _ => None,
        });
        {
            let mut g = sh.lock();
            g.pending.remember(id, now).map_err(MeshError::Request)?;
            g.waiters.insert(id, tx);
            // HOOKUP fold: remembered with its link, so a fold of that link
            // before the answer proves it again on the survivor.
            g.asked.insert(
                id,
                fold::Asked {
                    link: sent_on,
                    target,
                    peer: peer_now,
                    kind,
                    recipient_kid: *recipient_kid,
                    payload,
                },
            );
        }
        let sent = tokio::time::timeout_at(deadline, out.send(frame)).await;
        // Sent, or the link closed as we sent: either way the request is
        // outstanding and carried on by `fold` (on the survivor at the close,
        // or on the next link to the target that comes up), so the answer is
        // waited for until the deadline.
        if matches!(sent, Ok(Err(_))) {
            // The link was gone before the frame left: carried on now, in
            // case its close was seen before this request was remembered.
            fold::carry_on(sh, sent_on, id);
        }
        let result = if sent.is_err() {
            Err(MeshError::Timeout)
        } else {
            // An answer can be given on a link that is gone at the far end
            // while this end still holds it up: nothing would send it again.
            // So a request with no answer is asked again, re-signed for the
            // live link, at a doubling gap until its deadline (#1175).
            let mut rx = rx;
            let mut gap = Duration::from_millis(fold::ASK_AGAIN_FIRST_MS);
            loop {
                let next = (tokio::time::Instant::now() + gap).min(deadline);
                match tokio::time::timeout_at(next, &mut rx).await {
                    Ok(Ok(o)) => break Ok((o.status, o.payload)),
                    Ok(Err(_)) => break Err(MeshError::Shutdown),
                    Err(_) if next >= deadline => break Err(MeshError::Timeout),
                    Err(_) => {
                        let _ = tokio::time::timeout_at(deadline, fold::ask_again(sh, id)).await;
                        gap = (gap * 2).min(Duration::from_millis(fold::ASK_AGAIN_MAX_MS));
                    }
                }
            }
        };
        {
            let mut g = sh.lock();
            g.waiters.remove(&id);
            g.asked.remove(&id);
            if result.is_err() {
                g.pending.forget(&id);
            }
        }
        result
    }

    /// Register a consumer of inbound frames. Its queue is its own: a full
    /// queue drops (or closes the link, per the spec) and never delays
    /// another consumer or replication.
    ///
    /// # Errors
    /// [`MeshError::ConsumerExists`] when the name is taken.
    pub fn register_consumer(
        &self,
        spec: ConsumerSpec,
    ) -> Result<mpsc::Receiver<Routed>, MeshError> {
        let mut g = self.sh.lock();
        if g.consumers.iter().any(|c| c.spec.name == spec.name) {
            return Err(MeshError::ConsumerExists);
        }
        let (tx, rx) = mpsc::channel(spec.capacity.max(1));
        g.consumers.push(Consumer { spec, tx });
        Ok(rx)
    }

    /// The stream of attributed links, for adapters such as the call side:
    /// each link comes up once, with its frame sender, its media endpoint
    /// (and through it the shared seal's hop keys and phase watch) and its
    /// path, and goes down once. It can be taken once. A full queue drops
    /// the event and counts `mesh_node_links_dropped`.
    #[must_use]
    pub fn links(&self) -> Option<mpsc::Receiver<LinkOut>> {
        self.sh
            .links_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The host pushes a verdict the request door reads: `scope` is the
    /// node, one link, one peer, or links not yet known. It holds until
    /// `ttl` has passed on the runtime's clock.
    ///
    /// # Errors
    /// [`GateError::Full`] when the table holds 4,096 verdicts.
    pub fn set_gate(
        &self,
        scope: Scope,
        verdict: GateVerdict,
        ttl: Duration,
    ) -> Result<(), GateError> {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let until = self.sh.life.awake.host().now_ms().saturating_add(ttl_ms);
        self.sh.rec.set_gate(scope, verdict, until)
    }

    /// Remove the host's verdict for `scope`.
    pub fn clear_gate(&self, scope: &Scope) {
        self.sh.rec.clear_gate(scope);
    }

    /// Tests: what each link's sender still holds, and its rate.
    #[cfg(test)]
    pub(crate) fn sending(&self) -> String {
        use super::budget::Class;
        let links: Vec<(LinkHandle, u8, String)> = self
            .sh
            .lock()
            .links
            .iter()
            .map(|(h, i)| (*h, i.plane, format!("{:?}", i.state)))
            .collect();
        let p = self
            .sh
            .pacers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let each: Vec<String> = links
            .iter()
            .map(|(h, plane, state)| {
                format!(
                    "{h:?} plane {plane} {state}: rate {:?} bulk {} blob {}",
                    p.rate_bps(*h),
                    p.queued(*h, Class::Bulk),
                    p.queued(*h, Class::Blob)
                )
            })
            .collect();
        format!("{each:?} {:?}", p.stats())
    }

    /// Tests: how many times the node's change wake has fired.
    #[cfg(test)]
    pub(crate) fn change_count(&self) -> u64 {
        self.sh.changed.count()
    }

    /// A receiver whose value changes each time replication admits a row.
    #[must_use]
    pub fn admitted(&self) -> watch::Receiver<u64> {
        self.sh.admitted.subscribe()
    }

    /// Ask for `row`'s disclosure set from up to three peers an UNSHAPED link
    /// reaches (never a shaped link); how many were asked, zero when no
    /// unshaped link is up (counted `mesh_disclosure_fetch_no_bulk_link`).
    pub async fn fetch_disclosures(&self, row: RowId) -> u32 {
        let Some(blob) = self.sh.blob.get() else {
            self.sh.rec.count(
                super::wire::disclosure::TOKEN_FETCH_NO_BULK_LINK,
                Scope::Node,
            );
            return 0;
        };
        blob.fetch_disclosures(row).await.unwrap_or(0)
    }

    /// The host wrote a row: wake every peer session now.
    pub fn store_changed(&self) {
        self.sh.strangers.standing_changed();
        self.sh.store_moved();
    }

    /// The key the seal of `link` gives the carrier, where a stream may be
    /// opened there now.
    #[cfg(all(test, feature = "transport-reticulum"))]
    pub(crate) fn carrier_key_for_test(&self, link: LinkHandle) -> Option<[u8; 32]> {
        self.sh.carrier_key_for_test(link)
    }

    /// Every link that is keyed, in link order.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerInfo> {
        let g = self.sh.lock();
        let mut v: Vec<PeerInfo> = g
            .links
            .iter()
            .filter(|(_, i)| i.plane == 0)
            .map(|(h, i)| PeerInfo {
                peer: match &i.state {
                    LinkState::Attributed { peer } => Some(peer.clone()),
                    _ => None,
                },
                destination: i.destination,
                link: *h,
                state: i.state.clone(),
                since_ms: i.since_ms,
            })
            .collect();
        v.sort_by_key(|p| p.link.0);
        v
    }

    /// The node's replication sessions now: running and kept, per lane, the
    /// kept entries' bytes, and how many kept ones were dropped by the count
    /// bound and by the idle bound ([`super::kept`]).
    #[must_use]
    pub fn replication_sessions(&self) -> ReplicationSessions {
        let (kept, kept_bytes, mut evicted, mut expired) = {
            let g = self.sh.lock();
            (
                g.sessions.len(),
                g.sessions.bytes(),
                g.sessions.evicted(),
                g.sessions.expired(),
            )
        };
        let b = self
            .sh
            .bulk_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evicted = evicted.saturating_add(b.evicted());
        expired = expired.saturating_add(b.expired());
        ReplicationSessions {
            live: self.sh.live_sessions[0].load(Ordering::Relaxed),
            live_bulk: self.sh.live_sessions[1].load(Ordering::Relaxed),
            kept: kept as u64,
            kept_bulk: b.len() as u64,
            kept_bytes: (kept_bytes.saturating_add(b.bytes())) as u64,
            evicted,
            expired,
        }
    }

    /// Whether a link is attributed to `peer` now, or a replication session
    /// for it is kept.
    #[must_use]
    pub fn knows_peer(&self, peer: &PeerRef) -> bool {
        let g = self.sh.lock();
        g.sessions.contains(peer)
            || g.links
                .values()
                .any(|i| matches!(&i.state, LinkState::Attributed { peer: p } if p == peer))
    }

    /// The links attributed to `peer` now, each with the rows that have
    /// arrived on it so far. A test reading that needs no link-layer count:
    /// take one as a mark, and rows crossed on a link since the mark when
    /// its number grew. Read at both ends, it says which link each end
    /// attributed and that rows crossed it both ways.
    #[cfg(any(test, feature = "mesh-harness"))]
    #[must_use]
    pub fn attributed_links(&self, peer: &PeerRef) -> Vec<(LinkHandle, u64)> {
        let mut links: Vec<LinkHandle> = self
            .sh
            .lock()
            .links
            .iter()
            .filter(|(_, i)| matches!(&i.state, LinkState::Attributed { peer: p } if p == peer))
            .map(|(l, _)| *l)
            .collect();
        links.sort_unstable_by_key(|l| l.0);
        let snap = self.sh.rec.snapshot();
        links
            .into_iter()
            .map(|l| {
                let rows = snap
                    .iter()
                    .filter(|((t, sc), _)| *t == TOKEN_LINK_ROW_IN && *sc == Scope::Link(l))
                    .map(|(_, n)| *n)
                    .sum();
                (l, rows)
            })
            .collect()
    }

    /// Every counter from every layer, by token and scope. The table is
    /// bounded (see [`super::metrics`]).
    #[must_use]
    pub fn metrics_snapshot(&self) -> BTreeMap<(&'static str, Scope), u64> {
        self.sh.rec.snapshot()
    }

    /// Every counter summed over its scopes.
    #[must_use]
    pub fn metrics_totals(&self) -> BTreeMap<&'static str, u64> {
        self.sh.rec.totals()
    }

    /// The rooms wire: room keys, grants, sealing and opening of bodies, and
    /// removal (see [`wire::rooms`](super::wire::rooms)). `None` without a
    /// `room_state`.
    #[must_use]
    pub fn rooms(&self) -> Option<&RoomsWire> {
        self.sh.rooms.as_deref()
    }

    /// The MLS runtime: install seats, found a room's chat group, accept an
    /// invitation, report roster heads (see [`wire::mls`](super::wire::mls)).
    /// `None` without `room_state` and `WireConfig::mls`.
    #[cfg(feature = "rooms-mls")]
    #[must_use]
    pub fn mls(&self) -> Option<&MlsWire> {
        self.sh.mls.as_deref()
    }

    /// Install the member's seat in `room` (the host re-supplies seats at
    /// every start): the device's signer, the room's kind and voice, the
    /// X-Wing secret its Welcomes open with. Places what the room's groups
    /// still owe from before a restart. The world's time is the node's.
    ///
    /// # Errors
    /// No MLS runtime (`Off`); the sealed state.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_install_seat(&self, room: &str, seat: MlsSeat) -> Result<(), MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        m.install_seat(room, seat, self.world_ms()).await?;
        self.sh.mls_wake.notify_one();
        Ok(())
    }

    /// Found `room`'s chat group with this member as its first leaf. Returns
    /// the group's epoch.
    ///
    /// # Errors
    /// No seat; the own leaf's vouch row; the group.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_start_chat_group(&self, room: &str) -> Result<u64, MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        let e = m.start_chat_group(room, self.world_ms()).await?;
        self.sh.mls_wake.notify_one();
        Ok(e)
    }

    /// Accept an invitation to `room`: mint and put this member's KeyPackage.
    /// The host cites the returned row (`refs.also.cites`) in the acceptance
    /// it drafts; the Welcome comes back as a row and is joined on its own.
    ///
    /// # Errors
    /// No seat; the own leaf's vouch row; the KeyPackage row.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_accept_invitation(&self, room: &str) -> Result<KeyPackageOut, MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        let k = m.accept_invitation(room, self.world_ms()).await?;
        self.sh.mls_wake.notify_one();
        Ok(k)
    }

    /// Re-add `member`'s stale leaf in `room` (the host learned its device
    /// asked to rejoin: `MlsOut::RejoinRequested` there). The runtime picks a
    /// package of that device with both checks at use and commits the
    /// removal and add in one Commit on its next round. See
    /// [`MlsWire::readd`].
    ///
    /// # Errors
    /// [`MlsWireError::Off`]; no seat in `room`; `member` is this member.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_readd(&self, room: &str, member: &str) -> Result<(), MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        m.readd(room, member).await?;
        self.sh.mls_wake.notify_one();
        Ok(())
    }

    /// Ask for this device to be added to `room`'s chat group again (CC 5.1):
    /// the host's own reason to, such as a line this node cannot follow
    /// ([`MlsOut::RejoinRequested`]). On its next round the runtime places a
    /// fresh vouch, a fresh KeyPackage and the withdrawal of the earlier vouch.
    /// See [`MlsWire::ask_again`].
    ///
    /// # Errors
    /// [`MlsWireError::Off`]; no seat in `room`.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_ask_again(&self, room: &str) -> Result<(), MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        m.ask_again(room).await?;
        self.sh.mls_wake.notify_one();
        Ok(())
    }

    /// The host read a roster head of `room`: who it seats, who it removes, who
    /// proposed it. Removals coalesce over one window on the node's awake
    /// clock; a member that did not propose waits one window more.
    ///
    /// # Errors
    /// No seat.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_note_roster(&self, room: &str, note: RosterNote) -> Result<(), MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        m.note_roster(room, note, self.sh.clock.now_ms()).await?;
        self.sh.mls_wake.notify_one();
        Ok(())
    }

    /// This device leaves `room` for good, as when its person resigned: its
    /// vouch there is withdrawn, so the others commit its leaf out, and its
    /// seat, the room's groups (chat and calls) and every secret of them are
    /// dropped, also at rest. Leave a running call first, and do not install
    /// the seat again. Safe to repeat, also with no seat installed. A roster
    /// head that says this member is out does the same by itself, once the
    /// store reads it so. See [`MlsWire::leave_seat`].
    ///
    /// # Errors
    /// [`MlsWireError::Off`]; the sealed state: call it again.
    #[cfg(feature = "rooms-mls")]
    pub async fn mls_leave_seat(&self, room: &str) -> Result<(), MlsWireError> {
        let m = self.sh.mls.as_ref().ok_or(MlsWireError::Off)?;
        let left = m.leave_seat(room, self.world_ms()).await;
        self.sh.mls_wake.notify_one();
        left
    }

    /// The world's time as the MLS runtime reads it: the host's clock, POSIX
    /// ms (a vouch's term).
    #[cfg(feature = "rooms-mls")]
    fn world_ms(&self) -> u64 {
        u64::try_from(self.sh.life.awake.host().wall_ms()).unwrap_or(0)
    }

    /// What the MLS runtime tells the host: joined, epochs, KeyPackages wanted,
    /// a rejoin asked, a Commit refused, a group left. Taken once; a full queue
    /// drops the event and counts `mesh_mls_events_dropped`.
    #[cfg(feature = "rooms-mls")]
    #[must_use]
    pub fn mls_events(&self) -> Option<mpsc::Receiver<MlsOut>> {
        self.sh
            .mls_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// What the rooms wire asks the host: a mint is due, keys expired. Taken
    /// once; a full queue drops the event and counts it.
    #[must_use]
    pub fn rooms_events(&self) -> Option<mpsc::Receiver<RoomsOut>> {
        self.sh
            .rooms_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Hidden groups: the host installed, dropped or rotated a room key. The
    /// call diffs against what the node holds. A no-op while hidden groups
    /// are off.
    pub fn hidden_sync_room(&self, room: &str, held: &[HeldKey]) -> HiddenReport {
        let Some(h) = &self.sh.hidden else {
            return HiddenReport::default();
        };
        let report = h.sync_room(self.sh.clock.now_ms(), room, held);
        for t in &report.counts {
            self.sh.rec.count(t, Scope::Node);
        }
        report
    }

    /// Hidden groups: the host left a room.
    pub fn hidden_leave_room(&self, room: &str) -> HiddenReport {
        let Some(h) = &self.sh.hidden else {
            return HiddenReport::default();
        };
        let report = h.leave_room(self.sh.clock.now_ms(), room);
        for t in &report.counts {
            self.sh.rec.count(t, Scope::Node);
        }
        report
    }

    /// Hidden groups: the addresses to try for a peer of a room, from held keys
    /// only. Sends nothing.
    #[must_use]
    pub fn hidden_resolve(&self, room: &str, peer: &PeerRef, round: usize) -> HiddenResolve {
        match &self.sh.hidden {
            Some(h) => h.resolve(room, peer, round),
            None => HiddenResolve::Miss(crate::mesh::hidden::resolve::Miss::NoKey),
        }
    }

    /// Dial a contact code. The dial is registered with the book before this
    /// returns, so the plain Hello that follows is held until the store has
    /// said the code's node and route are the ones the code names.
    ///
    /// # Errors
    /// [`DialError::Waiting`] is a named wait, never a refusal: report it and
    /// call again. [`DialError::Refused`] and [`DialError::Link`] name why not.
    pub async fn dial_contact_code(&self, code: &ContactCode) -> Result<LinkHandle, DialError> {
        let sh = &self.sh;
        let dialled = sh
            .anchors
            .dial_contact_code(
                sh.layer.as_ref(),
                sh.store.as_ref(),
                code,
                sh.clock.now_ms(),
                sh.clock.wall_ms(),
            )
            .await;
        // What became of the code's address hints (attached, held, not
        // resolved, not up): counts, never refusals, and never an address.
        for (token, n) in sh.anchors.take_hint_counts() {
            sh.rec.count_by(token, Scope::Node, n);
        }
        dialled.map(|d: Dialled| d.link).inspect_err(|e| {
            // HOOKUP anchor: a refused dial is a refusal in the runtime's
            // totals too (a wait is not).
            match e {
                // Suspended is a wait (the host is in the background).
                DialError::Link(LinkError::Suspended) => {
                    sh.rec.count(LinkError::Suspended.token(), Scope::Node);
                }
                DialError::Link(le) => sh.rec.refused(le.token(), Scope::Node),
                DialError::Refused(t) => sh.rec.refused(t, Scope::Node),
                DialError::Waiting(_) => {}
            }
        })
    }

    /// What the contact-code dials have to tell the host (waits, keying,
    /// closes). Taken, so each is read once.
    #[must_use]
    pub fn code_dial_notices(&self) -> Vec<CodeDialNotice> {
        self.sh.anchors.take_notices()
    }

    /// The pairing code a keyed, unattributed link shows, for the host to put
    /// on screen. The same digits and words show at the other end.
    #[must_use]
    pub fn pairing_code(&self, link: LinkHandle) -> Option<PairingCode> {
        let book = self
            .sh
            .pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = book.code(link) {
            return Some(c);
        }
        drop(book);
        // A closed link's code is shown only for the request it was shown
        // for, wherever that moved (`fold::decide`'s rule).
        let at = fold::shown_for(&self.sh, link)?;
        self.sh
            .pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .code(at)
    }

    /// The owner matched the two screens: release the held join request.
    ///
    /// # Errors
    /// [`PairingError`] when the link has no code.
    ///
    /// A link whose code moved to the asker's live link
    /// ([`PairingEvent::Moved`]) is understood: the join request that code
    /// was shown for is confirmed where it is now, and never a later request
    /// from the same key ([`PairingError::UnknownLink`]).
    pub async fn confirm_pairing(&self, link: LinkHandle) -> Result<(), PairingError> {
        let now = self.sh.clock.now_ms();
        let ev = fold::decide(&self.sh, link, |book, l| book.confirm(now, l))?;
        pairing_act(&self.sh, ev, None);
        Ok(())
    }

    /// The owner says the screens do not match: refuse the held join request.
    ///
    /// # Errors
    /// [`PairingError`] when the link has no code.
    ///
    /// A link whose code moved is understood, as for
    /// [`Self::confirm_pairing`].
    pub async fn deny_pairing(&self, link: LinkHandle) -> Result<(), PairingError> {
        let now = self.sh.clock.now_ms();
        let ev = fold::decide(&self.sh, link, |book, l| book.deny(now, l))?;
        pairing_act(&self.sh, ev, None);
        Ok(())
    }

    /// The pairing events (codes to show, decisions). Taken once; a full
    /// queue drops the event and counts `mesh_pairing_events_dropped`.
    #[must_use]
    pub fn pairing_events(&self) -> Option<mpsc::Receiver<PairingEvent>> {
        self.sh
            .pairing_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Send a payload through the anonymous tier. Refused unless anonymous
    /// mode is on and the tier is up on this node's own deal.
    ///
    /// # Errors
    /// The token it is refused under: `onion_not_configured`,
    /// `onion_tier_not_opted_in`, or the tier's floor and liveness tokens.
    pub fn onion_submit(&self, payload: Vec<u8>, carry: Carry) -> Result<(), &'static str> {
        let (Some(w), Some(tx)) = (&self.sh.onion, &self.sh.onion_tx) else {
            return Err("onion_not_configured");
        };
        let now = onion_now(&self.sh);
        {
            let mut g = w.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !g.is_anonymous() {
                return Err(crate::onion::tokens::NOT_OPTED_IN);
            }
            if let Some(t) = g.tier_input(now).unavailable() {
                return Err(t);
            }
        }
        tx.try_send(OnionMsg::Submit { payload, carry })
            .map_err(|_| "onion_intake_full")
    }

    /// The tier's availability on this node's own deal and liveness now: the
    /// per-layer relay counts and whether liveness holds. `None` without an
    /// onion config.
    #[must_use]
    pub fn onion_tier(&self) -> Option<TierInput> {
        let w = self.sh.onion.as_ref()?;
        let now = onion_now(&self.sh);
        Some(
            w.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .tier_input(now),
        )
    }

    /// Enable anonymous mode: refused below the floor or without liveness,
    /// with the token, the served string and the per-layer counts, and
    /// nothing changes. On success the node holds no call.
    ///
    /// # Errors
    /// [`AnonymousRefusal`] (`Err` with the string `onion_not_configured` in
    /// its token when there is no onion config).
    pub fn onion_enable_anonymous(&self) -> Result<&'static str, AnonymousRefusal> {
        let Some(w) = self.sh.onion.as_ref() else {
            return Err(AnonymousRefusal {
                token: "onion_not_configured",
                served: crate::onion::tokens::UNAVAILABLE_SERVED,
                relays_per_layer: [0; 3],
            });
        };
        let now = onion_now(&self.sh);
        let r = {
            let mut g = w.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let tier = g.tier_input(now);
            g.enable_anonymous_mode(&tier)
        };
        match &r {
            Ok(_) => {
                if let Some(c) = self.sh.call.get() {
                    c.refuse_calls(crate::onion::tokens::ANONYMOUS_NO_MEDIA);
                }
            }
            Err(a) => self.sh.rec.count(a.token, Scope::Node),
        }
        r
    }

    /// The 1,216 bytes this node's route row carries as
    /// `onion_hop_xwing_pubkey`, if it holds a hop key. The host builds the
    /// row; edge never does.
    #[must_use]
    pub fn onion_hop_key(&self) -> Option<[u8; 1216]> {
        self.sh
            .onion
            .as_ref()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hop_key_bytes()
    }

    /// Whether the peer's shaped identity link says the peer is shaped-only
    /// (its `CSHO` offer asked for shaping): it holds no call, and a call
    /// toward it is refused by name (`call_refused_peer_shaped_only`).
    #[must_use]
    pub fn peer_shaped_only(&self, peer: &PeerRef) -> bool {
        let flagged = self
            .sh
            .peer_shaped_only
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.sh.lock().links.iter().any(|(l, i)| {
            i.plane == 0
                && flagged.contains(l)
                && matches!(&i.state, LinkState::Attributed { peer: p } if p == peer)
        })
    }

    /// How many media-plane links this node holds now.
    #[must_use]
    pub fn media_links(&self) -> usize {
        self.sh
            .media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// How many links this node has open now, shaped or not (a crossing of two
    /// dials is two until the duplicate rule closes one).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn open_links(&self) -> usize {
        self.sh.lock().links.len()
    }

    /// This node has one keyed link and exactly one identity replication
    /// session, running on that link: after a fold, the folded link's
    /// session has ended and the survivor's has started.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn replicates_on_its_one_link(&self) -> bool {
        let links: Vec<LinkHandle> = self.sh.lock().links.keys().copied().collect();
        let on = self
            .sh
            .repl_links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        links.len() == 1 && on.len() == 1 && links.first().and_then(|l| on.get(l)) == Some(&1)
    }

    /// How many links carry only shaped cells now.
    #[must_use]
    pub fn shaped_links(&self) -> usize {
        self.sh
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// The frame queue of a link, attributed or not: what the mailbox sends a
    /// stranger's `SealedAck` on.
    #[must_use]
    ///
    /// A link folded into another names the survivor ([`Self::current_link`]).
    pub fn frame_sender(&self, link: LinkHandle) -> Option<mpsc::Sender<Frame>> {
        let l = self.current_link(link)?;
        self.sh.lock().links.get(&l).map(|i| i.out.clone())
    }

    /// The live link a handle names now: the handle itself while it is up;
    /// after its link closed, the live link to the same peer that carries on
    /// for it (the survivor of a fold, or the link a held request moved to),
    /// followed through later folds; `None` when nothing carries on. A
    /// handle `dial_contact_code` returned stays usable through a fold.
    #[must_use]
    pub fn current_link(&self, link: LinkHandle) -> Option<LinkHandle> {
        fold::current(&self.sh, link)
    }

    /// Send a sealed envelope through the mailbox. It reaches the recipient's
    /// node, or a forwarder that holds it; the host hears the outcome.
    ///
    /// # Errors
    /// [`MeshError::Shutdown`] when the node is stopping or its mailbox queue
    /// is full.
    pub fn send_sealed(
        &self,
        id: [u8; 16],
        recipient: [u8; RECIPIENT_LEN],
        ttl_s: u32,
        scope: SealedScope,
        bytes: Arc<[u8]>,
    ) -> Result<(), MeshError> {
        self.mail_input(MailInput::Send {
            id,
            recipient,
            ttl_s,
            scope,
            bytes,
        })
    }

    /// The identity-key recipient ids this node answers for.
    ///
    /// # Errors
    /// As [`Self::send_sealed`].
    pub fn set_identity_recipients(&self, ids: Vec<[u8; RECIPIENT_LEN]>) -> Result<(), MeshError> {
        self.mail_input(MailInput::Identities(ids))
    }

    /// Ask for a link to `peer` (a node key), however far it is: the dial
    /// policy dials its destination as a WANTED one, through a transport node
    /// if need be. Under the default
    /// [`DialAnnounced::DirectOnly`](crate::mesh::dialer::DialAnnounced::DirectOnly) rule a
    /// node heard only through a relay is never dialled on its announce, so
    /// the host calls this for every node it needs a link to: a room
    /// member's node, a contact's node, the person's other devices.
    /// `Ok(false)` when the store holds no usable route for the node yet (ask
    /// again when its rows land).
    ///
    /// # Errors
    /// [`MeshError::Shutdown`] after shutdown.
    pub async fn want_peer(&self, peer: &PeerRef) -> Result<bool, MeshError> {
        if self.sh.is_shutdown() {
            return Err(MeshError::Shutdown);
        }
        match self
            .sh
            .store
            .node_route(peer, self.sh.clock.wall_ms())
            .await
        {
            Ok(RouteAnswer::Usable { route, .. }) => {
                self.sh.strangers.invite(route.destination_hash);
                self.sh.strangers.choose(peer);
                self.sh.dial_event(DialEvent::KeepPeer {
                    destination: route.destination_hash,
                });
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// No longer ask for a link to `peer` (a removed contact, a room left).
    /// A link it has stays until it closes or is evicted for room; it is not
    /// dialled again unless it is wanted again or the announced rule dials
    /// it. `Ok(false)` when the store holds no usable route for the node.
    ///
    /// # Errors
    /// [`MeshError::Shutdown`] after shutdown.
    pub async fn unwant_peer(&self, peer: &PeerRef) -> Result<bool, MeshError> {
        if self.sh.is_shutdown() {
            return Err(MeshError::Shutdown);
        }
        self.sh.strangers.unchoose(peer);
        match self
            .sh
            .store
            .node_route(peer, self.sh.clock.wall_ms())
            .await
        {
            Ok(RouteAnswer::Usable { route, .. }) => {
                self.sh.strangers.uninvite(route.destination_hash);
                self.sh.dial_event(DialEvent::UnwantPeer {
                    destination: route.destination_hash,
                });
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Whether this node is announced from now on. `MeshConfig::announced` is read at the
    /// start; a node whose owner decides later calls this. With `false` a new link gets no
    /// hello, so nobody opens one who does not hold the node's route already. A route
    /// somebody has stays with them: they can still open a link, and are not told whose
    /// node it is (`mesh::owner_rows`).
    pub fn set_announced(&self, announced: bool) {
        self.sh.announced.set(announced);
    }

    /// Tell the mailbox whether this node is owned NOW. `MeshConfig::owned`
    /// is read at the start; a node claimed later calls this, and holds mail
    /// for recipients that are away from then on, with no restart (unless
    /// `MeshConfig::mail_opt_out` was set). `false` stops new holds.
    ///
    /// # Errors
    /// As [`Self::send_sealed`].
    pub fn set_owned(&self, owned: bool) -> Result<(), MeshError> {
        self.mail_input(MailInput::Owned(owned))
    }

    /// The 32-byte kids of this node's own room keys, from the store's key
    /// records; edge derives none. The mailbox announces them only to member
    /// links.
    ///
    /// # Errors
    /// As [`Self::send_sealed`].
    pub fn set_room_recipients(&self, ids: Vec<[u8; RECIPIENT_LEN]>) -> Result<(), MeshError> {
        self.mail_input(MailInput::Rooms(ids))
    }

    fn mail_input(&self, input: MailInput) -> Result<(), MeshError> {
        if self.sh.is_shutdown() {
            return Err(MeshError::Shutdown);
        }
        self.sh
            .mail_cmd
            .try_send(input)
            .map_err(|_| MeshError::Shutdown)
    }

    /// The blob plane's host handle: `publish`, `pull`, `reader`,
    /// `received_by`. `None` without a `blob` config.
    #[must_use]
    pub fn blobs(&self) -> Option<Blobs> {
        self.sh.blobs.get().cloned()
    }

    /// Hold back (`true`) or let go on (`false`) the file pulls nobody asked
    /// for ([`Blobs::hold_owed`], CIRISEdge#1154). Messages, calls and the
    /// files a host opens go on. Nothing to hold without a `blob` config.
    pub fn hold_owed(&self, on: bool) {
        if let Some(b) = self.sh.blobs.get() {
            b.hold_owed(on);
        }
    }

    /// Whether the host holds those pulls back ([`Self::hold_owed`]).
    #[must_use]
    pub fn owed_held(&self) -> bool {
        self.sh.blobs.get().is_some_and(Blobs::owed_held)
    }

    /// The call wire: `join`, `end_call`, `publish_track`, `push_media`,
    /// `subscribe_track`, `look_at_track` and the rest. `None` without a
    /// `call` config.
    #[must_use]
    pub fn call(&self) -> Option<&CallWire> {
        self.sh.call.get().map(AsRef::as_ref)
    }

    /// The call `call` in `room` rings at `nodes`: their media links are opened now, so
    /// that nobody waits for one when they answer. Nothing of the call goes over them
    /// before that, and the app is told nothing: that a device can be reached before
    /// anybody answered is nothing the caller should learn.
    ///
    /// A link goes where the identity link to the node goes. It shows an address and may
    /// go direct only as any other link may. A node this one's person refuses is left
    /// out. One whose person refuses this node's shows no difference. At most eight nodes,
    /// and for 90 seconds, unless it is said again, up to three minutes in all; harmless
    /// when repeated.
    pub async fn expect_call(
        &self,
        room: &crate::call::types::RoomRef,
        call: crate::call::types::CallId,
        nodes: &[PeerRef],
    ) {
        let sh = &self.sh;
        let mut peers = Vec::new();
        for p in nodes.iter().filter(|p| **p != sh.me).take(EXPECTED_NODES) {
            if refuses(sh, p).await {
                sh.rec.count("mesh_call_expected_refused", Scope::Node);
            } else {
                peers.push(p.clone());
            }
        }
        {
            let mut st = sh
                .media_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = sh.life.awake.instant();
            let ring = st.expected.values().filter(|e| e.until > now).count();
            let since = st.expected.get(&call).map(|e| e.since);
            if since.is_none() && ring >= EXPECTED_CALLS {
                sh.rec.count("mesh_call_expected_over", Scope::Node);
                return;
            }
            let since = since.unwrap_or(now);
            let ring = Expected {
                room: room.clone(),
                peers,
                since,
                told: now,
                until: (now + EXPECTED_FOR).min(since + EXPECTED_IN_ALL),
            };
            st.expected.insert(call, ring);
        }
        sh.rec.count("mesh_call_expected", Scope::Node);
        sh.media_wake.notify_one();
    }

    /// It no longer rings ([`Self::expect_call`]): answered, declined, given up. A link
    /// no call uses is closed as any other. Harmless when repeated or late.
    pub fn forget_expected(&self, call: &crate::call::types::CallId) {
        let mut st = self
            .sh
            .media_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.expected.remove(call);
    }

    /// The stream of path and egress events: NAT probes, direct upgrades up,
    /// failed and down, path changes, budget engaged, cut and lifted, and tier
    /// changes, each with the node's clock and, for a link, the link and its
    /// attributed peer (never an address). It can be taken once. The runtime
    /// never waits on it: a full queue (256) drops the new event and counts
    /// `mesh_path_events_dropped`.
    #[must_use]
    pub fn path_events(&self) -> Option<mpsc::Receiver<PathEvent>> {
        self.sh.rec.take_path_events()
    }

    /// The pacer's budget reading, republished every 100 ms: the rate in
    /// force, the media share, the egress backlog, what the uplink delivered
    /// and the per-class queues and drops. `None` unless the node has a
    /// `blob` or `call` wire (those are what the pacer paces).
    #[must_use]
    pub fn egress(&self) -> Option<watch::Receiver<BudgetReading>> {
        self.sh.egress.get().cloned()
    }

    /// What the pacers counted: unknown links, a full table, path changes.
    #[must_use]
    pub fn pacer_stats(&self) -> PacerStats {
        self.sh
            .pacers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stats()
    }

    /// Links on a punched path now (0 without the direct-link wire).
    #[must_use]
    pub fn direct_links(&self) -> usize {
        self.sh.direct.as_ref().map_or(0, |d| d.direct_count())
    }

    /// Why `peer`'s identity link is or is not on a direct path: the peer's
    /// refusal, this node's own standing answer and what its store lacked, no
    /// facilitator, an unknown path, or when the next try begins. Never an
    /// address. `None` without the direct-link wire.
    pub async fn direct_status(&self, peer: &PeerRef) -> Option<super::wire::direct::DirectStatus> {
        self.sh.direct.as_ref()?.status(peer.clone()).await
    }

    /// What the limit on strangers' rows reads now ([`super::strangers`]).
    #[must_use]
    pub fn stranger_rows(&self) -> StrangerRowsReading {
        self.sh.strangers.reading()
    }

    /// Accord bytes held by intake from unattributed links now.
    #[must_use]
    pub fn accord_budget_bytes(&self) -> usize {
        self.sh.accord_budget.bytes_in_use()
    }

    /// Every refusal counted so far, by token, summed over scopes.
    #[must_use]
    pub fn refusal_totals(&self) -> BTreeMap<&'static str, u64> {
        self.sh.rec.refusal_totals()
    }

    /// The stream of refusals, `{ token, scope, at_ms }`. It can be taken
    /// once. The transport never waits on it: a full queue drops the event
    /// and counts `mesh_telemetry_events_dropped`.
    #[must_use]
    pub fn events(&self) -> Option<mpsc::Receiver<TelemetryEvent>> {
        self.sh.rec.take_events()
    }

    /// This node's destination hash.
    #[must_use]
    pub fn own_destination(&self) -> [u8; 16] {
        self.destination
    }

    /// Stop. Every task is told, then given until `deadline` to finish, then
    /// aborted.
    pub async fn shutdown(self, deadline: Duration) {
        let left = self.shutdown_report(deadline).await;
        if !left.is_empty() {
            tracing::warn!(
                tasks = left.len(),
                at = %left.join(", "),
                "mesh shutdown: tasks still running at the deadline were aborted"
            );
        }
    }

    /// [`Self::shutdown`], answering where each task still running at the
    /// deadline was spawned (empty when every task ended by itself).
    pub(crate) async fn shutdown_report(self, deadline: Duration) -> Vec<String> {
        let sh = self.sh;
        let _ = sh.shutdown_tx.send(true);
        let started = tokio::time::Instant::now();
        let drain = async {
            loop {
                let hs: Vec<(&'static std::panic::Location<'static>, JoinHandle<()>)> =
                    std::mem::take(
                        &mut *sh
                            .handles
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    );
                if hs.is_empty() {
                    break;
                }
                let mut waiting = Vec::new();
                for (at, h) in hs {
                    if h.is_finished() {
                        continue;
                    }
                    waiting.push((at, h));
                }
                // Put back what still runs, so a timeout can name it.
                sh.handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(waiting);
                let any_left = sh
                    .handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .any(|(_, h)| !h.is_finished());
                if !any_left {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let mut left = Vec::new();
        if tokio::time::timeout(deadline, drain).await.is_err() {
            let g = std::mem::take(
                &mut *sh
                    .handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            for (at, h) in g {
                if !h.is_finished() {
                    left.push(format!("{}:{}", at.file(), at.line()));
                    h.abort();
                }
            }
            left.sort();
        }
        sh.rec.count(
            if left.is_empty() {
                "mesh_node_shutdown_clean"
            } else {
                "mesh_node_shutdown_aborted"
            },
            Scope::Node,
        );
        tracing::debug!(
            ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "mesh shutdown: done"
        );
        let limit = Arc::clone(&sh.strangers);
        let _ = tokio::task::spawn_blocking(move || limit.write_if_due(true)).await;
        left
    }
}

#[cfg(test)]
#[path = "node/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod wire_witness_anchor;

#[cfg(test)]
mod wire_witness_person;

#[cfg(test)]
mod wire_witness_device_list;

#[cfg(all(test, feature = "rooms-mls"))]
mod wire_witness_mls;
