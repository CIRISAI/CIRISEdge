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
//!    `mesh_node_own_route_missing` under `Publish`). The route's statements
//!    become the hello set sent to strangers, in the order the store gave
//!    them.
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
//!
//! The Reticulum keys are not reachable through [`LinkLayer`], so the pinned
//! check compares the row id, the transit key and the layer's own destination
//! against the stored route, and takes the Reticulum keys from the route
//! itself.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use rand::RngCore;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};

use super::dialer::{DialAction, DialEvent, Dialer, DialerConfig};
use super::driver::{run_peer, AdmittedWake, Clock, Counters, DriverConfig, PeerChannels};
use super::frame::{Frame, Status, MAX_HELLO_LEN, MAX_HELLO_STATEMENTS};
use super::gauge::GateVerdict;
use super::keys::{check_pinned, KeyError, NodeLinkKeys, OwnRoute, PinnedView};
use super::link::{Destination, LinkError, LinkHandle, LinkLayer};
use super::metrics::{Recorder, Scope, TelemetryEvent};
use super::peer::{
    run_links_full, Inbound, LinkNote, LinkState, LinkUp, NodeIdentity, PeerStats, RunOptions,
    SessionConfig,
};
use super::replicate::PeerSession;
use super::request::{
    Outcome, PendingRequests, ProofVerifier, RequestDecision, RequestDoor, RequestDoorConfig,
    StartError,
};
use crate::store_port::{PeerRef, PortError, RouteAnswer, RowId, StorePort};

/// Count: a frame for replication was dropped because its task is behind.
pub const TOKEN_REPL_BACKLOG: &str = "mesh_node_repl_backlog";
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
/// Count: a dial failed.
pub const TOKEN_DIAL_FAILED: &str = "mesh_node_dial_failed";
/// The name a request is refused with when no handler holds its kind.
pub const NO_HANDLER: &str = "no_handler";

const DIAL_TICK_MS: u64 = 100;
const REPL_CHANNEL: usize = 256;

/// Signs a request's proof preimage with the node key.
pub trait RequestSigner: Send + Sync {
    /// Sign `preimage`.
    ///
    /// # Errors
    /// A stable lowercase token naming why the signer refused.
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str>;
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

/// Everything [`Mesh::start`] needs.
pub struct MeshConfig {
    /// The store.
    pub store: Arc<dyn StorePort>,
    /// The link layer: Reticulum in production, in-memory in tests.
    pub layer: Arc<dyn LinkLayer>,
    /// This node's identity reference.
    pub me: PeerRef,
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
    /// Signs this node's requests.
    pub signer: Arc<dyn RequestSigner>,
    /// Checks the proof of requests this node receives.
    pub verifier: Arc<dyn ProofVerifier + Send + Sync>,
    /// This node's key record statement, sent with its requests.
    pub own_key_record: Arc<[u8]>,
    /// The time source.
    pub clock: Arc<dyn Clock>,
    /// True for an announced node, which hands its hello set to any dialler
    /// as a plain `Hello`. False for an unannounced node (its route is for
    /// its owner's devices): it keys only a dialler that holds its route.
    pub announced: bool,
}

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
    /// The link layer's events were already taken.
    #[error("mesh node: link layer events already taken")]
    EventsTaken,
    /// The dial failed.
    #[error("mesh node: dial failed: {0}")]
    Dial(LinkError),
    /// No keyed link to the target came up in time.
    #[error("mesh node: no keyed link to the target")]
    NoLink,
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
    /// A key id is not an identity reference
    /// (`urn:ietf:params:oauth:ckt:sha-256:` plus the base64url of a 32-byte
    /// thumbprint), so no thumbprint can be taken from it.
    #[error("mesh node: key id is not an identity reference")]
    KeyIdNotAnIdentityRef,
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
            Self::EventsTaken => "mesh_node_events_taken",
            Self::Dial(e) => e.token(),
            Self::NoLink => "mesh_node_no_link",
            Self::Request(_) => "mesh_node_request_refused",
            Self::SendFailed => "mesh_node_send_failed",
            Self::Timeout => "mesh_node_timeout",
            Self::Shutdown => "mesh_node_shutdown",
            Self::KeyIdNotAnIdentityRef => "mesh_node_key_id_not_identity_ref",
        }
    }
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
    state: LinkState,
    since_ms: u64,
    out: mpsc::Sender<Frame>,
    /// The link's handshake transcript hash, current.
    transcript: watch::Receiver<Option<[u8; 32]>>,
}

struct Inner {
    links: HashMap<LinkHandle, LinkInfo>,
    door: RequestDoor,
    pending: PendingRequests,
    waiters: HashMap<[u8; 16], oneshot::Sender<Outcome>>,
    handlers: HashMap<u32, Arc<dyn RequestHandler>>,
    sessions: HashMap<PeerRef, PeerSession>,
}

struct Shared {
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
    dial_tx: mpsc::UnboundedSender<DialEvent>,
    shutdown_tx: watch::Sender<bool>,
    inner: Mutex<Inner>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_shutdown(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    /// Run a task the shutdown will wait for, then abort.
    fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        if self.is_shutdown() {
            return;
        }
        let h = tokio::spawn(fut);
        let mut g = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.retain(|h| !h.is_finished());
        g.push(h);
    }

    /// The scope of a link: its peer when attributed, else the link.
    fn scope_of(&self, link: LinkHandle) -> Scope {
        match self.lock().links.get(&link).map(|i| i.state.clone()) {
            Some(LinkState::Attributed { peer }) => Scope::Peer(peer),
            _ => Scope::Link(link),
        }
    }

    fn bump_links(&self) {
        self.links_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn dial_event(&self, ev: DialEvent) {
        let _ = self.dial_tx.send(ev);
    }
}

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
            link_keys,
            prefer,
            mut dialer,
            driver,
            session,
            request_door,
            signer,
            verifier,
            own_key_record,
            clock,
            announced,
        } = cfg;
        let own_policy = link_keys.own_route;
        let static_key = link_keys.transit.resolve()?;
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
            plain_hello: announced,
        });
        let events = layer.take_events().ok_or(MeshError::EventsTaken)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (dial_tx, dial_rx) = mpsc::unbounded_channel();
        let (links_changed, _) = watch::channel(0u64);
        let host_counters = Arc::clone(&driver.counters);
        let rec = Arc::new(Recorder::new(clock.clone()));
        let peer_stats = Arc::new(PeerStats::with_recorder(Arc::clone(&rec)));
        let sh = Arc::new(Shared {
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
            dial_tx,
            shutdown_tx,
            inner: Mutex::new(Inner {
                links: HashMap::new(),
                door: RequestDoor::new(request_door, kid_thumbprint(me.0.as_ref())?),
                pending: PendingRequests::default(),
                waiters: HashMap::new(),
                handlers: HashMap::new(),
                sessions: HashMap::new(),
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
                loop {
                    tokio::select! {
                        r = rx.changed() => {
                            if r.is_err() { break }
                            sh2.changed.bump();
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

async fn dial_loop(
    sh: Arc<Shared>,
    mut dialer: Dialer,
    mut dial_rx: mpsc::UnboundedReceiver<DialEvent>,
    mut ann_rx: mpsc::Receiver<LinkNote>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(DIAL_TICK_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let actions = tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() { return }
                continue;
            }
            ev = dial_rx.recv() => match ev {
                Some(ev) => dialer.on(ev),
                None => return,
            },
            Some(note) = ann_rx.recv() => match note {
                LinkNote::Announce { destination, .. } => dialer.on(DialEvent::Announce {
                    destination,
                    now_ms: sh.clock.now_ms(),
                }),
                LinkNote::RawClosed { destination } => dialer.on(DialEvent::RawLinkClosed {
                    destination,
                    now_ms: sh.clock.now_ms(),
                }),
            },
            _ = ticker.tick() => {
                sh.rec.sweep();
                dialer.on(DialEvent::Tick { now_ms: sh.clock.now_ms() })
            }
        };
        for a in actions {
            match a {
                DialAction::Dial { destination } => {
                    let sh2 = Arc::clone(&sh);
                    sh.spawn(async move {
                        let ok = sh2
                            .layer
                            .dial(&Destination { hash: destination })
                            .await
                            .is_ok();
                        if !ok {
                            sh2.rec.count(TOKEN_DIAL_FAILED, Scope::Node);
                        }
                        sh2.dial_event(DialEvent::DialResult {
                            destination,
                            ok,
                            now_ms: sh2.clock.now_ms(),
                        });
                    });
                }
                DialAction::CloseLink { link, token } => {
                    sh.rec.count(token, sh.scope_of(link));
                    let sh2 = Arc::clone(&sh);
                    sh.spawn(async move { sh2.layer.close(link).await });
                }
                DialAction::AnnounceNow => {
                    let sh2 = Arc::clone(&sh);
                    sh.spawn(async move {
                        let _ = sh2.layer.announce(Vec::new()).await;
                    });
                }
                DialAction::WakeAt { .. } => {}
                DialAction::Count { token } => sh.rec.count(token, Scope::Node),
            }
        }
    }
}

/// One keyed link, from hand-up to close.
async fn link_task(sh: Arc<Shared>, up: LinkUp) {
    let LinkUp {
        link,
        peer: _,
        destination,
        initiator,
        link_id,
        transcript,
        mut frames_in,
        frames_out,
        mut state,
    } = up;
    let mut shutdown = sh.shutdown_tx.subscribe();
    let since_ms = sh.clock.now_ms();
    let current = state.borrow().clone();
    {
        let mut g = sh.lock();
        g.links.insert(
            link,
            LinkInfo {
                destination,
                state: current.clone(),
                since_ms,
                out: frames_out.clone(),
                transcript,
            },
        );
    }
    sh.bump_links();
    let (repl_tx, repl_rx) = mpsc::channel::<Frame>(REPL_CHANNEL);
    let mut repl_rx = Some(repl_rx);
    let mut state_open = true;
    let mut attributed: Option<PeerRef> = None;
    let on_state = |sh: &Arc<Shared>,
                    s: LinkState,
                    attributed: &mut Option<PeerRef>,
                    repl_rx: &mut Option<mpsc::Receiver<Frame>>| {
        {
            let mut g = sh.lock();
            if let Some(i) = g.links.get_mut(&link) {
                i.state = s.clone();
            }
        }
        sh.bump_links();
        if let (LinkState::Attributed { peer }, None) = (&s, &*attributed) {
            *attributed = Some(peer.clone());
            if let Some(d) = destination {
                sh.dial_event(DialEvent::LinkAttributed {
                    destination: d,
                    link,
                    link_id: link_id.unwrap_or([0; 16]),
                    initiator,
                    now_ms: sh.clock.now_ms(),
                });
            }
            if let Some(rx) = repl_rx.take() {
                start_replication(sh, peer.clone(), rx, frames_out.clone());
            }
        }
    };
    on_state(&sh, current, &mut attributed, &mut repl_rx);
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
                    on_state(&sh, s, &mut attributed, &mut repl_rx);
                }
            }
            inb = frames_in.recv() => match inb {
                None => break,
                Some(inb) => route_inbound(&sh, link, &repl_tx, inb),
            },
        }
    }
    {
        let mut g = sh.lock();
        g.links.remove(&link);
        g.door.on_link_closed(link);
    }
    sh.bump_links();
    if attributed.is_some() {
        sh.dial_event(DialEvent::LinkClosed {
            link,
            now_ms: sh.clock.now_ms(),
        });
    } else if let (true, Some(destination)) = (initiator, destination) {
        // Keyed, never attributed: the dialled raw link is over.
        sh.dial_event(DialEvent::RawLinkClosed {
            destination,
            now_ms: sh.clock.now_ms(),
        });
    }
}

fn start_replication(
    sh: &Arc<Shared>,
    peer: PeerRef,
    frames_in: mpsc::Receiver<Frame>,
    frames_out: mpsc::Sender<Frame>,
) {
    let resume = sh.lock().sessions.remove(&peer);
    sh.rec.count(TOKEN_REPL_STARTED, Scope::Peer(peer.clone()));
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        let ch = PeerChannels {
            peer: peer.clone(),
            frames_in,
            frames_out,
        };
        // The driver's counts carry this peer; the host's own counters get
        // them too.
        let mut dcfg = sh2.driver_cfg.clone();
        let (rec, host, scope) = (
            Arc::clone(&sh2.rec),
            Arc::clone(&sh2.host_counters),
            Scope::Peer(peer.clone()),
        );
        dcfg.counters = Arc::new(Counters::forwarding(Arc::new(move |token| {
            host.add(token);
            rec.count(token, scope.clone());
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
        sh2.rec.count(TOKEN_REPL_ENDED, Scope::Peer(peer.clone()));
        sh2.lock().sessions.insert(peer, session);
    });
}

fn route_inbound(sh: &Arc<Shared>, link: LinkHandle, repl: &mpsc::Sender<Frame>, inb: Inbound) {
    let Inbound { peer, frame } = inb;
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
        _ => {
            // Replication frames only flow on an attributed link.
            if peer.is_some() && repl.try_send(frame).is_err() {
                sh.rec.count(TOKEN_REPL_BACKLOG, sh.scope_of(link));
            }
        }
    }
}

/// The 32-byte key thumbprint inside an identity reference,
/// `urn:ietf:params:oauth:ckt:sha-256:<base64url>`.
///
/// # Errors
/// [`MeshError::KeyIdNotAnIdentityRef`] for anything else: a thumbprint is
/// never made up from other text.
fn kid_thumbprint(kid: &str) -> Result<[u8; 32], MeshError> {
    use base64::Engine as _;
    const CKT: &str = "urn:ietf:params:oauth:ckt:sha-256:";
    let rest = kid
        .strip_prefix(CKT)
        .ok_or(MeshError::KeyIdNotAnIdentityRef)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(rest)
        .map_err(|_| MeshError::KeyIdNotAnIdentityRef)?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| MeshError::KeyIdNotAnIdentityRef)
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

fn handle_request(sh: &Arc<Shared>, link: LinkHandle, peer: Option<PeerRef>, frame: &Frame) {
    let now = sh.clock.now_ms();
    let decision = {
        let mut g = sh.lock();
        // The link's own transcript and state; a link with no transcript yet
        // has no handshake to bind a proof to, and the door refuses the proof.
        let (transcript, attributed) = g.links.get(&link).map_or(([0; 32], false), |i| {
            (
                (*i.transcript.borrow()).unwrap_or([0; 32]),
                matches!(i.state, LinkState::Attributed { .. }),
            )
        });
        g.door.on_request(
            link,
            frame,
            &transcript,
            attributed,
            GateVerdict::Allow,
            now,
            &*sh.verifier,
        )
    };
    match decision {
        RequestDecision::Refused { token, respond } => {
            sh.rec.count(token, sh.scope_of(link));
            if let Some(f) = respond {
                send_on(sh, link, f);
            }
        }
        RequestDecision::Deliver {
            request_id,
            kind,
            sender_key_id,
            key_record,
            payload,
        } => {
            let handler = sh.lock().handlers.get(&kind).cloned();
            let sh2 = Arc::clone(sh);
            sh.spawn(async move {
                let (status, body) = match handler {
                    Some(h) => {
                        h.handle(IncomingRequest {
                            link,
                            peer,
                            request_id,
                            kind,
                            sender_key_id,
                            key_record,
                            payload,
                        })
                        .await
                    }
                    None => (Status::Refused(NO_HANDLER.to_owned()), Vec::new()),
                };
                let now = sh2.clock.now_ms();
                let mut answer = sh2.lock().door.answer(&request_id, status, body, now);
                if answer.is_err() {
                    sh2.rec.count(TOKEN_ANSWER_TOO_LARGE, sh2.scope_of(link));
                    answer = sh2.lock().door.answer(
                        &request_id,
                        Status::Refused("answer_too_large".to_owned()),
                        Vec::new(),
                        now,
                    );
                }
                if let Ok(Some((l, f))) = answer {
                    send_on(&sh2, l, f);
                }
            });
        }
    }
}

impl MeshHandle {
    /// Install the handler for one kind of request, replacing any before it.
    /// A kind with no handler is answered `Refused` with the name
    /// [`NO_HANDLER`].
    pub fn on_request(&self, kind: u32, handler: Arc<dyn RequestHandler>) {
        self.sh.lock().handlers.insert(kind, handler);
    }

    fn keyed_link_to(&self, target: &[u8; 16]) -> Option<(LinkHandle, mpsc::Sender<Frame>)> {
        let g = self.sh.lock();
        let mut best: Option<(LinkHandle, bool, mpsc::Sender<Frame>)> = None;
        for (h, i) in &g.links {
            if i.destination.as_ref() != Some(target) {
                continue;
            }
            let attributed = matches!(i.state, LinkState::Attributed { .. });
            let better = match &best {
                None => true,
                Some((bh, ba, _)) => {
                    (attributed, std::cmp::Reverse(h.0)) > (*ba, std::cmp::Reverse(bh.0))
                }
            };
            if better {
                best = Some((*h, attributed, i.out.clone()));
            }
        }
        best.map(|(h, _, o)| (h, o))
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
    /// [`MeshError::Shutdown`], [`MeshError::KeyIdNotAnIdentityRef`].
    pub async fn request(
        &self,
        target: [u8; 16],
        recipient_key_id: &str,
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
                recipient_key_id,
                kind,
                payload,
                deadline,
                &mut opened,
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

    async fn request_inner(
        &self,
        target: [u8; 16],
        recipient_key_id: &str,
        kind: u32,
        payload: Vec<u8>,
        deadline: tokio::time::Instant,
        opened: &mut Option<LinkHandle>,
    ) -> Result<(Status, Vec<u8>), MeshError> {
        let sh = &self.sh;
        if sh.is_shutdown() {
            return Err(MeshError::Shutdown);
        }
        let mut changes = sh.links_changed.subscribe();
        let (req_link, out) = if let Some(found) = self.keyed_link_to(&target) {
            found
        } else {
            let handle =
                tokio::time::timeout_at(deadline, sh.layer.dial(&Destination { hash: target }))
                    .await
                    .map_err(|_| MeshError::NoLink)?
                    .map_err(MeshError::Dial)?;
            *opened = Some(handle);
            loop {
                let found = sh.lock().links.get(&handle).map(|i| i.out.clone());
                if let Some(o) = found {
                    break (handle, o);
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
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let now = sh.clock.now_ms();
        let (tx, rx) = oneshot::channel();
        let transcript = sh
            .lock()
            .links
            .get(&req_link)
            .and_then(|i| *i.transcript.borrow())
            .ok_or(MeshError::NoLink)?;
        let recipient_thumbprint = kid_thumbprint(recipient_key_id)?;
        let frame = {
            let mut g = sh.lock();
            let f = g
                .pending
                .start(
                    id,
                    kind,
                    &recipient_thumbprint,
                    Arc::clone(&sh.own_key_record),
                    payload,
                    &transcript,
                    now,
                    |pre| sh.signer.sign(pre),
                )
                .map_err(MeshError::Request)?;
            g.waiters.insert(id, tx);
            f
        };
        let sent = tokio::time::timeout_at(deadline, out.send(frame)).await;
        if !matches!(sent, Ok(Ok(()))) {
            sh.lock().waiters.remove(&id);
            return Err(if sent.is_err() {
                MeshError::Timeout
            } else {
                MeshError::SendFailed
            });
        }
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(o)) => Ok((o.status, o.payload)),
            Ok(Err(_)) => Err(MeshError::Shutdown),
            Err(_) => {
                sh.lock().waiters.remove(&id);
                Err(MeshError::Timeout)
            }
        }
    }

    /// A receiver whose value changes each time replication admits a row.
    #[must_use]
    pub fn admitted(&self) -> watch::Receiver<u64> {
        self.sh.admitted.subscribe()
    }

    /// The host wrote a row: wake every peer session now.
    pub fn store_changed(&self) {
        self.sh.changed.bump();
    }

    /// Every link that is keyed, in link order.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerInfo> {
        let g = self.sh.lock();
        let mut v: Vec<PeerInfo> = g
            .links
            .iter()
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

    /// Whether a link is attributed to `peer` now, or a replication session
    /// for it is kept.
    #[must_use]
    pub fn knows_peer(&self, peer: &PeerRef) -> bool {
        let g = self.sh.lock();
        g.sessions.contains_key(peer)
            || g.links
                .values()
                .any(|i| matches!(&i.state, LinkState::Attributed { peer: p } if p == peer))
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
        let sh = self.sh;
        let _ = sh.shutdown_tx.send(true);
        let aborts: Vec<AbortHandle> = sh
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(JoinHandle::abort_handle)
            .collect();
        let drain = async {
            loop {
                let hs: Vec<JoinHandle<()>> = std::mem::take(
                    &mut *sh
                        .handles
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                if hs.is_empty() {
                    break;
                }
                for h in hs {
                    let _ = h.await;
                }
            }
        };
        if tokio::time::timeout(deadline, drain).await.is_err() {
            for a in aborts {
                a.abort();
            }
            let rest: Vec<AbortHandle> = sh
                .handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(JoinHandle::abort_handle)
                .collect();
            for a in rest {
                a.abort();
            }
        }
    }
}

#[cfg(test)]
#[path = "node/tests.rs"]
mod tests;
