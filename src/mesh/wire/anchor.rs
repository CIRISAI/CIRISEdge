//! Contact-code dials, connected to the runtime: "dial this contact code".
//!
//! `mesh::anchor` is the pure core of ONE checked dial. This file is
//! the state the runtime keeps for every code dial in flight, and the calls it
//! makes on its events. It does no link work of its own beyond the dial, and it
//! never touches `node.rs` or `peer.rs`.
//!
//! # What a code dial does
//!
//! 1. [`CodeAnchors::dial_contact_code`] asks the store for the code's dial
//!    hints ([`StorePort::record_dial_hints`]). When the code carries the
//!    peer's Reticulum keys (`transport_identity`, 64 bytes, not all zero) the
//!    destination is derived from them ([`LinkLayer::destination_for`]) and the
//!    dial goes out with [`LinkLayer::dial_with_identity`], so a peer that
//!    never announced can be reached. A code that carries no keys is dialled
//!    plain ([`LinkLayer::dial`]) at the destination of the node's route row
//!    ([`StorePort::node_route`]).
//! 2. The dialled end's plain hello is NOT applied. [`CodeAnchors::on_hello`]
//!    puts it to the store ([`StorePort::admit_dialled_hello`]) first, and the
//!    link is keyed to the code's node and to no other
//!    ([`CodeAnchors::on_keyed`]).
//! 3. After the seal, for a `user` code, [`CodeAnchors::on_owner_rows`] runs
//!    the owner check ([`StorePort::admit_contact_owner`]).
//!
//! # Refused, waiting, unavailable
//!
//! A refusal closes the link with the store's own token (`code_node_key_mismatch`,
//! `code_route_signer_mismatch`, `code_route_carries_no_transit_key`,
//! `code_owner_mismatch`, `code_owner_binding_not_for_node`); the runtime
//! closes the link and nothing the hello carried is used. A wait is never a
//! refusal: a store that answers `Waiting` or `Unavailable` (the real adapter
//! answers `Unavailable` for these three verbs today) holds the dial, bounded
//! by the handshake deadline, and the host is told by a [`CodeDialNotice`]
//! naming the wait (`mesh_anchor_waiting_rows`, `mesh_anchor_waiting_store`,
//! `mesh_code_dial_waiting_hints`, `mesh_code_dial_waiting_route`). A wait that
//! outlasts the deadline closes with `mesh_anchor_deadline`, which is not a
//! `code_*` token.
//!
//! No clock is read here: every call carries `now_ms`. No address, key or
//! destination appears in a notice, a token or a counter.
//!
//! # RUNTIME HOOKUP
//!
//! The integrator adds `pub mod wire { pub mod anchor; }` (or the matching
//! `mod` line); this file adds none.
//!
//! ## `MeshConfig` fields to add
//!
//! * `code_dial_handshake_timeout_ms: u64`, handed to [`AnchorConfig`]. Use
//!   the session's `handshake_timeout_ms` (the dial's wait before keying).
//! * `code_dial_owner_wait_ms: u64`, handed to [`AnchorConfig`] (default
//!   [`DEFAULT_OWNER_WAIT_MS`]).
//! * `code_dials_max: usize` (default [`DEFAULT_MAX_DIALS`]).
//!
//! Build one `CodeAnchors` at `Mesh::start` from them and keep it in the
//! runtime's shared state.
//!
//! ## `MeshHandle` method to add
//!
//! ```ignore
//! pub async fn dial_contact_code(&self, code: &ContactCode) -> Result<LinkHandle, DialError>
//!   // = self.anchors.dial_contact_code(&*layer, &*store, code, now_ms, clock.wall_ms()).await
//!   // (`at_ms` is the mesh `Clock`'s wall instant, taken by the caller. NoRoute, Waiting
//!   // and a store that cannot answer wait as `mesh_code_dial_waiting_route`; Contested
//!   // waits as `mesh_code_dial_route_contested`; Unusable(token) is `Refused(token)`:
//!   // a route in force that cannot be dialled has nothing to wait for.)
//!   //   .map(|d| d.link)
//! pub fn code_dial_notices(&self) -> Vec<CodeDialNotice>   // = anchors.take_notices()
//! ```
//!
//! `DialError::Waiting(token)` is a named wait: report it to the host and let
//! the host call again; it is never a refusal. The `Dialled::hints` are the
//! plain transport targets the code carried (opaque tag + body, no
//! interpretation here): the runtime hands them to whatever brings interfaces
//! up before the dial.
//!
//! ## Events
//!
//! * `LinkEvent::Up` at the dialling end of a code dial: nothing to call; the
//!   link is registered by `dial_contact_code` before it returns.
//! * The dialling end receives the plain `Frame::Hello` (peer.rs, the
//!   `AwaitingHello` / plain-hello arm, BEFORE the hello is applied or any
//!   route is looked up): call `on_hello(store, link, peer_destination,
//!   statements, now_ms)` and act on the [`Verdict`]:
//!   `NotCodeDial` -> the existing rule, unchanged;
//!   `Proceed{peer}` -> apply the hello and key the link to `peer` (the code's
//!   node) and to no other;
//!   `Hold{..}` -> do not apply the hello; keep waiting;
//!   `Redeliver{at_ms}` -> the dial is registering: call `on_hello` again with
//!   the same hello at `at_ms` (a hello that outruns the registration);
//!   `Close{token}` -> close the link with that token, apply nothing.
//!   While `hello_usable(link)` is false, no statement of that hello may be
//!   applied, stored, or used to look up a route.
//! * The handshake keys the link (peer.rs `Keyed`): call `on_keyed(link,
//!   &peer, now_ms)`. `Close{PEER_MISMATCH}` means it keyed to someone else.
//! * After the link is attributed, for a code dial: call `on_owner_rows(store,
//!   link, owner_key_record, binding, now_ms)` with the owner rows the keyed
//!   link delivered (only when the code is a `user` code; for a `node` code
//!   the answer is `NoOwnerCheck`). `Close{token}` closes the link.
//! * A held dial needs waking: call `on_retry(store, now_ms)` when the store's
//!   `admitted` watch moves or a hello's missing rows arrive, and
//!   `on_tick(store, now_ms)` at `next_wake_ms()` (and on the node's tick).
//!   Both return `(link, Verdict)` pairs: act on `Proceed` and `Close` as above.
//! * `LinkEvent::Closed` for any link: `on_closed(link)`.
//!
//! ## Store-port verbs used
//!
//! `record_dial_hints`, `node_route` (plain dial only), `admit_dialled_hello`,
//! `admit_contact_owner`. On the real adapter the first, third and fourth
//! answer `PortError::Unavailable` today: the dial waits, named, and the host
//! is told; the witnesses run on `MemStore`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::mesh::anchor::{
    run_query, Anchor, AnchorAction, DialAnchor, Event, QueryAnswer, PEER_MISMATCH, STORE_CORRUPT,
};
use crate::mesh::link::{
    Destination, HintAddr, HintTransport, LinkError, LinkHandle, LinkLayer, PeerKeys,
};
use crate::store_port::{
    ContactCode, ContactKind, DialHint, PeerRef, PortError, RouteAnswer, RowId, StorePort,
};

/// Dials of this kind kept at once, closed ones included.
pub const DEFAULT_MAX_DIALS: usize = 64;
/// The post-seal owner check's wait.
pub const DEFAULT_OWNER_WAIT_MS: u64 = 30_000;
/// How long a closed dial's entry is kept (so a late hello still reads as
/// closed, never as an ordinary dial) when the runtime has not called
/// [`CodeAnchors::on_closed`].
pub const CLOSED_KEPT_MS: u64 = 60_000;
/// How soon a hello that outran its dial's registration is delivered again.
pub const REDELIVER_MS: u64 = 50;
/// Most notices kept for the host; the oldest go first.
pub const MAX_NOTICES: usize = 256;

/// The dial waits: the store cannot give the code's dial hints yet.
pub const WAIT_HINTS: &str = "mesh_code_dial_waiting_hints";
/// The dial waits: the code carries no keys and the node's route is not held,
/// or the store cannot say yet.
pub const WAIT_ROUTE: &str = "mesh_code_dial_waiting_route";
/// The dial waits: several bindings contest the node's route and none was
/// chosen. Counted apart from [`WAIT_ROUTE`]; never a refusal.
pub const WAIT_ROUTE_CONTESTED: &str = "mesh_code_dial_route_contested";
/// A dial holds: the store waits on rows.
pub const WAIT_ROWS: &str = "mesh_anchor_waiting_rows";
/// A dial holds: the store cannot answer now.
pub const WAIT_STORE: &str = "mesh_anchor_waiting_store";
/// No room for another code dial.
pub const TOO_MANY: &str = "mesh_code_dial_too_many";
/// The code's keys give no destination under this layer.
pub const NO_DESTINATION: &str = "mesh_code_dial_no_destination";

/// What the runtime gives the hook at construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorConfig {
    /// Bounds every wait before the link is keyed.
    pub handshake_timeout_ms: u64,
    /// Bounds the post-seal owner check.
    pub owner_wait_ms: u64,
    /// Most dials kept at once.
    pub max_dials: usize,
}

impl AnchorConfig {
    /// A config with the default owner wait and dial bound.
    #[must_use]
    pub fn new(handshake_timeout_ms: u64) -> Self {
        Self {
            handshake_timeout_ms,
            owner_wait_ms: DEFAULT_OWNER_WAIT_MS,
            max_dials: DEFAULT_MAX_DIALS,
        }
    }
}

/// Why a code dial did not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialError {
    /// A named wait. Never a refusal: the host asks again.
    Waiting(&'static str),
    /// The dial is refused, by name.
    Refused(&'static str),
    /// The link layer refused the dial.
    Link(LinkError),
}

impl DialError {
    /// The stable name.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::Waiting(t) | Self::Refused(t) => t,
            Self::Link(e) => e.token(),
        }
    }

    /// Is this a wait, not a refusal?
    #[must_use]
    pub fn is_wait(&self) -> bool {
        matches!(self, Self::Waiting(_))
    }
}

/// A code dial that started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dialled {
    /// The raw link.
    pub link: LinkHandle,
    /// The plain transport targets the code carried, most preferred first.
    pub hints: Vec<DialHint>,
    /// Whether the dial went out with the code's keys (`dial_with_identity`).
    pub keyed_dial: bool,
}

/// What the runtime does next with a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not a code dial: the existing rule applies.
    NotCodeDial,
    /// A hello that outran the dial's registration: deliver it again then.
    Redeliver {
        /// When, in the caller's ms.
        at_ms: u64,
    },
    /// Hold; apply nothing. Wake at `wake_at_ms` at the latest, when known.
    Hold {
        /// The latest wake.
        wake_at_ms: Option<u64>,
    },
    /// Anchored (or keyed to the anchored peer): go on, keyed to this peer.
    Proceed {
        /// The code's node.
        peer: PeerRef,
    },
    /// Close the link with this token; use nothing the hello carried.
    Close {
        /// The store's spelling for a refusal, or a `mesh_anchor_*` name.
        token: &'static str,
    },
    /// The owner check settled.
    Settled {
        /// Whether the node's owner resolves to the code's identity yet.
        resolved: bool,
    },
    /// A `node` code: there is no owner check.
    NoOwnerCheck,
}

/// Where a code dial stands, as the host is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeDialStatus {
    /// Dialled; the hello has not been checked.
    Dialling,
    /// Held, for this named reason. Not a refusal.
    Waiting(&'static str),
    /// The hello matched the code.
    Anchored,
    /// Keyed to the anchored peer.
    Keyed,
    /// The owner check settled.
    Settled {
        /// Whether the node's owner resolves to the code's identity.
        resolved: bool,
    },
    /// Closed with this token.
    Closed(&'static str),
    /// The dial's link was folded into another live link to the same peer
    /// (the dial policy keeps one link per peer): `by` carries on, and the
    /// handle the dial returned names it (`MeshHandle::current_link`). Not a
    /// failure: the code's peer is reached.
    Superseded {
        /// The live link that carries on.
        by: LinkHandle,
    },
}

/// One thing told to the host. Carries a handle and a name, never an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDialNotice {
    /// The link, once there is one.
    pub link: Option<LinkHandle>,
    /// The status.
    pub status: CodeDialStatus,
}

struct CodeDial {
    anchor: DialAnchor,
    kind: Option<ContactKind>,
    /// The person the code names.
    person: Option<PeerRef>,
    status: CodeDialStatus,
    wake_ms: Option<u64>,
    closed: Option<(&'static str, u64)>,
    /// The plain hello was put to the core already. A runtime that holds the
    /// hello and offers it again is asking again, not sending a second one.
    hello_seen: bool,
    /// The peer the link keyed to. A promotion re-keys the same link and the
    /// runtime says so again: the same peer is the same answer, another peer
    /// closes.
    keyed: Option<PeerRef>,
    /// The rows of the person came, and the check of them took them.
    owner_known: bool,
    /// The node the code commits to.
    node: PeerRef,
}

impl CodeDial {
    /// Whether the rows of the person are still to come, from `peer`.
    fn awaits(&self, peer: &PeerRef) -> bool {
        self.kind == Some(ContactKind::User)
            && self.closed.is_none()
            && !self.owner_known
            && self.node == *peer
    }
}

#[derive(Default)]
struct State {
    dials: HashMap<LinkHandle, CodeDial>,
    /// Destinations being dialled now, before their link is registered.
    pending: HashMap<[u8; 16], usize>,
    notices: VecDeque<CodeDialNotice>,
    counts: BTreeMap<&'static str, u64>,
    /// What became of the address hints the dials connected, by token, since
    /// the host last took them.
    hint_counts: BTreeMap<&'static str, u64>,
    /// Code-dial links closed lately, so a fold reported after the close is
    /// still told to the host. Bounded by [`MAX_NOTICES`].
    gone: VecDeque<(LinkHandle, CodeDial)>,
}

/// The code dials of one node.
pub struct CodeAnchors {
    cfg: AnchorConfig,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl State {
    fn notify(&mut self, link: Option<LinkHandle>, status: CodeDialStatus) {
        if self.notices.len() >= MAX_NOTICES {
            self.notices.pop_front();
        }
        self.notices.push_back(CodeDialNotice { link, status });
    }

    /// Set a dial's status and tell the host when it changed.
    fn set_status(&mut self, link: LinkHandle, status: CodeDialStatus) {
        let changed = match self.dials.get_mut(&link) {
            Some(d) if d.status != status => {
                d.status = status.clone();
                true
            }
            _ => false,
        };
        if changed {
            self.notify(Some(link), status);
        }
    }

    fn close(&mut self, link: LinkHandle, token: &'static str, now_ms: u64) {
        if let Some(d) = self.dials.get_mut(&link) {
            if d.closed.is_none() {
                d.closed = Some((token, now_ms));
                d.wake_ms = None;
                *self.counts.entry(token).or_insert(0) += 1;
            }
        }
        self.set_status(link, CodeDialStatus::Closed(token));
    }
}

/// The 64 bytes of a code's transport identity as keys, if it carries any.
/// The most address hints of one code a dial connects.
const MAX_HINTS_CONNECTED: usize = 4;
/// Count: a hint of a kind that is not an address to connect (auto, rnode,
/// i2p and the rest), or one that does not parse.
pub const HINT_NOT_AN_ADDRESS: &str = "mesh_code_hint_not_an_address";

/// The address a TCP or UDP hint names, as the code format states it
/// (CC 2.6.8). Any other kind, or a body that does not parse, is `None`.
fn hint_addr(h: &DialHint) -> Option<HintAddr> {
    use ciris_verify_core::edition2::fedcode::{parse_hint, Hint};
    match parse_hint(h.tag, &h.body).ok()? {
        Hint::Tcp { host, port } => Some(HintAddr {
            transport: HintTransport::Tcp,
            host,
            port,
        }),
        Hint::Udp { host, port } => Some(HintAddr {
            transport: HintTransport::Udp,
            host,
            port,
        }),
        _ => None,
    }
}

fn keys_of(identity: &[u8; 64]) -> Option<PeerKeys> {
    if identity.iter().all(|b| *b == 0) {
        return None;
    }
    let mut x = [0u8; 32];
    let mut e = [0u8; 32];
    x.copy_from_slice(&identity[..32]);
    e.copy_from_slice(&identity[32..]);
    Some(PeerKeys {
        reticulum_x25519: x,
        reticulum_ed25519: e,
    })
}

impl CodeAnchors {
    /// A hook with no dials.
    #[must_use]
    pub fn new(cfg: AnchorConfig) -> Self {
        Self {
            cfg,
            state: Mutex::new(State::default()),
        }
    }

    /// How many dials are held, closed ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.state).dials.len()
    }

    /// Whether no dial is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Everything told to the host since the last call.
    pub fn take_notices(&self) -> Vec<CodeDialNotice> {
        lock(&self.state).notices.drain(..).collect()
    }

    /// How many dials closed with each token.
    #[must_use]
    pub fn refusal_counts(&self) -> BTreeMap<&'static str, u64> {
        lock(&self.state).counts.clone()
    }

    /// What became of the address hints the dials connected since this was
    /// last called, by token (none is a refusal). Taken, so each is counted
    /// once by the runtime.
    #[must_use]
    pub fn take_hint_counts(&self) -> BTreeMap<&'static str, u64> {
        std::mem::take(&mut lock(&self.state).hint_counts)
    }

    /// Where a dial stands; `None` for a link that is not a code dial.
    #[must_use]
    pub fn status(&self, link: LinkHandle) -> Option<CodeDialStatus> {
        lock(&self.state).dials.get(&link).map(|d| d.status.clone())
    }

    /// May the hello of `link` be applied or used? True for a link that is not
    /// a code dial (the existing rule decides); for a code dial only once the
    /// store anchored it, and never after a refusal.
    #[must_use]
    pub fn hello_usable(&self, link: LinkHandle) -> bool {
        lock(&self.state)
            .dials
            .get(&link)
            .is_none_or(|d| d.closed.is_none() && d.anchor.hello_usable())
    }

    /// The earliest time a held dial needs waking, if any.
    #[must_use]
    pub fn next_wake_ms(&self) -> Option<u64> {
        lock(&self.state)
            .dials
            .values()
            .filter(|d| d.closed.is_none())
            .filter_map(|d| d.wake_ms)
            .min()
    }

    /// The link is gone: forget it.
    pub fn on_closed(&self, link: LinkHandle) {
        let mut st = lock(&self.state);
        if let Some(d) = st.dials.remove(&link) {
            if st.gone.len() >= MAX_NOTICES {
                st.gone.pop_front();
            }
            st.gone.push_back((link, d));
        }
    }

    /// The link of a code dial (open, or closed lately) was folded into `by`,
    /// a live link to the same peer: tell the host, once. A link that was not
    /// a code dial is not told. True where the owner check of a `user` code was
    /// still to be made: it is to be made on `by`, which stands for the dial now.
    pub fn on_superseded(&self, link: LinkHandle, by: LinkHandle) -> bool {
        let mut st = lock(&self.state);
        let open = st.dials.remove(&link);
        let was = st.gone.iter().position(|(l, _)| *l == link);
        let was = was.and_then(|i| st.gone.remove(i)).map(|(_, d)| d);
        let Some(d) = open.or(was) else {
            return false;
        };
        st.notify(Some(link), CodeDialStatus::Superseded { by });
        let goes_on = d.kind == Some(ContactKind::User)
            && d.closed.is_none()
            && d.keyed.is_some()
            && !d.owner_known
            && !st.dials.contains_key(&by);
        if goes_on {
            st.dials.insert(by, d);
        }
        goes_on
    }

    /// `link` stands and is attributed to `peer`. A code dial of that node may have lost its
    /// own link with the rows of the person still to come: then `link` stands for it, and they
    /// are asked for there (true).
    ///
    /// Where both ends dial at once the far end keeps one link and closes the other, and on a
    /// slow device that is before the handshake of the dial is through, or before the link
    /// that stays is attributed here: [`Self::on_superseded`] goes on with neither (#1281).
    /// A dial whose link is still up, or coming up, goes on by itself and is left alone.
    pub fn take_over(&self, link: LinkHandle, peer: &PeerRef) -> bool {
        let mut st = lock(&self.state);
        if st.dials.contains_key(&link) {
            return false;
        }
        let gone = std::mem::take(&mut st.gone);
        let (lost, rest): (VecDeque<_>, VecDeque<_>) =
            gone.into_iter().partition(|(_, d)| d.awaits(peer));
        let mut lost = Vec::from(lost);
        st.gone = rest;
        // The app may have dialled the same code more than once: one stands for all.
        let Some((was, mut d)) = lost.pop() else {
            return false;
        };
        for l in lost.into_iter().map(|(l, _)| l).chain([was]) {
            st.notify(Some(l), CodeDialStatus::Superseded { by: link });
        }
        if d.keyed.is_none() {
            // The code names this node, and this link has proven to be to it.
            d.anchor.stands_for(peer);
            d.hello_seen = true;
            d.keyed = Some(peer.clone());
        }
        st.dials.insert(link, d);
        true
    }

    /// Dial a contact code.
    ///
    /// # Errors
    /// [`DialError::Waiting`] with a named wait when the store cannot yet give
    /// the hints or the route; [`DialError::Refused`] when no room is left, the
    /// layer cannot name a destination for the keys, or the store's data is
    /// corrupt; [`DialError::Link`] when the layer refuses the dial (a key that
    /// does not make the destination is `link_identity_mismatch`, before
    /// anything is sent).
    ///
    /// `at_ms` is the wall instant a route read decides at, from the host's
    /// `Clock::wall_ms()`; nothing here reads a system clock.
    pub async fn dial_contact_code(
        &self,
        layer: &dyn LinkLayer,
        store: &dyn StorePort,
        code: &ContactCode,
        now_ms: u64,
        at_ms: i64,
    ) -> Result<Dialled, DialError> {
        if lock(&self.state).dials.len() >= self.cfg.max_dials {
            return Err(DialError::Refused(TOO_MANY));
        }
        let hints = match store.record_dial_hints(code).await {
            Ok(h) => h,
            Err(PortError::Unavailable(_)) => return Err(self.wait(WAIT_HINTS)),
            Err(PortError::Corrupt(_)) => return Err(DialError::Refused(STORE_CORRUPT)),
        };
        let keyed = keys_of(&hints.transport_identity);
        let (to, keys) = match keyed {
            Some(k) => {
                let Some(dest) = layer.destination_for(&k) else {
                    return Err(DialError::Refused(NO_DESTINATION));
                };
                (dest, Some(k))
            }
            None => match store.node_route(&hints.node, at_ms).await {
                Ok(RouteAnswer::Usable { route, .. }) => (
                    Destination {
                        hash: route.destination_hash,
                    },
                    None,
                ),
                Ok(RouteAnswer::NoRoute | RouteAnswer::Waiting(_))
                | Err(PortError::Unavailable(_)) => return Err(self.wait(WAIT_ROUTE)),
                // A route in force that cannot be dialled: nothing to wait for.
                Ok(RouteAnswer::Unusable(token)) => return Err(DialError::Refused(token)),
                Ok(RouteAnswer::Contested(_)) => return Err(self.wait(WAIT_ROUTE_CONTESTED)),
                Err(PortError::Corrupt(_)) => return Err(DialError::Refused(STORE_CORRUPT)),
            },
        };
        // Two nodes that share no interface have no path, whatever the code
        // carries, unless the code's own addresses are connected: attach an
        // interface to each address hint the store checked for this code
        // (TCP and UDP; the other kinds are not this layer's to dial), most
        // preferred first, before the dial. Each outcome is counted by name.
        for h in hints.hints.iter().take(MAX_HINTS_CONNECTED) {
            let token = match hint_addr(h) {
                Some(addr) => layer.connect_hint(&addr).await.token(),
                None => HINT_NOT_AN_ADDRESS,
            };
            *lock(&self.state).hint_counts.entry(token).or_insert(0) += 1;
        }
        // From here to the registration a hello for this destination is told
        // to come again, so no hello of a code dial reaches the existing rule.
        *lock(&self.state).pending.entry(to.hash).or_insert(0) += 1;
        let dialled = match &keys {
            Some(k) => layer.dial_with_identity(&to, k).await,
            None => layer.dial(&to).await,
        };
        let mut st = lock(&self.state);
        if let Some(n) = st.pending.get_mut(&to.hash) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.pending.remove(&to.hash);
            }
        }
        let link = match dialled {
            Ok(l) => l,
            Err(e) => {
                // A refused dial is counted by its name.
                *st.counts.entry(e.token()).or_insert(0) += 1;
                return Err(DialError::Link(e));
            }
        };
        st.dials.insert(
            link,
            CodeDial {
                anchor: DialAnchor::new(
                    Anchor::Code(code.clone()),
                    now_ms,
                    self.cfg.handshake_timeout_ms,
                    self.cfg.owner_wait_ms,
                ),
                kind: hints.kind,
                person: hints.identity,
                status: CodeDialStatus::Dialling,
                wake_ms: None,
                closed: None,
                hello_seen: false,
                keyed: None,
                owner_known: false,
                node: hints.node.clone(),
            },
        );
        st.notify(Some(link), CodeDialStatus::Dialling);
        Ok(Dialled {
            link,
            hints: hints.hints,
            keyed_dial: keys.is_some(),
        })
    }

    fn wait(&self, reason: &'static str) -> DialError {
        lock(&self.state).notify(None, CodeDialStatus::Waiting(reason));
        DialError::Waiting(reason)
    }

    /// The dialling end received the plain hello of `link`, before anything of
    /// it is applied.
    pub async fn on_hello(
        &self,
        store: &dyn StorePort,
        link: LinkHandle,
        peer_destination: Option<[u8; 16]>,
        statements: Vec<(RowId, Arc<[u8]>)>,
        now_ms: u64,
    ) -> Verdict {
        let first = {
            let mut st = lock(&self.state);
            let pending = peer_destination.is_some_and(|d| st.pending.contains_key(&d));
            let Some(d) = st.dials.get_mut(&link) else {
                return if pending {
                    Verdict::Redeliver {
                        at_ms: now_ms.saturating_add(REDELIVER_MS),
                    }
                } else {
                    Verdict::NotCodeDial
                };
            };
            if let Some((token, _)) = d.closed {
                return Verdict::Close { token };
            }
            if d.hello_seen {
                // The same hello offered again (the runtime holds it while
                // the store waits): an anchored dial proceeds, any other asks
                // the store again. Never the core's second-hello refusal.
                if d.anchor.hello_usable() {
                    if let Some(peer) = d.anchor.peer() {
                        return Verdict::Proceed { peer: peer.clone() };
                    }
                }
                d.anchor.on(Event::Retry { now_ms })
            } else {
                d.hello_seen = true;
                d.anchor.on(Event::Hello { now_ms, statements })
            }
        };
        self.drive(store, link, first, now_ms).await
    }

    /// The handshake keyed `link` to `peer`.
    pub fn on_keyed(&self, link: LinkHandle, peer: &PeerRef, now_ms: u64) -> Verdict {
        let mut st = lock(&self.state);
        let Some(d) = st.dials.get_mut(&link) else {
            return Verdict::NotCodeDial;
        };
        if let Some((token, _)) = d.closed {
            return Verdict::Close { token };
        }
        if let Some(k) = &d.keyed {
            if k == peer {
                return Verdict::Proceed { peer: peer.clone() };
            }
            st.close(link, PEER_MISMATCH, now_ms);
            return Verdict::Close {
                token: PEER_MISMATCH,
            };
        }
        let acts = d.anchor.on(Event::Keyed { peer: peer.clone() });
        for a in acts {
            if let AnchorAction::Close { token } = a {
                st.close(link, token, now_ms);
                return Verdict::Close { token };
            }
        }
        if let Some(d) = st.dials.get_mut(&link) {
            d.keyed = Some(peer.clone());
        }
        st.set_status(link, CodeDialStatus::Keyed);
        Verdict::Proceed { peer: peer.clone() }
    }

    /// Whether `link` to `destination` is a contact-code dial of this node's,
    /// also before the dial has registered its link.
    #[must_use]
    pub fn is_code_dial(&self, link: LinkHandle, destination: [u8; 16]) -> bool {
        let st = lock(&self.state);
        st.dials.contains_key(&link) || st.pending.contains_key(&destination)
    }

    /// Whether `link` is a live dial of a `user` code: its owner rows are
    /// owed (the runtime asks the dialled node for them).
    #[must_use]
    pub fn wants_owner_rows(&self, link: LinkHandle) -> bool {
        lock(&self.state)
            .dials
            .get(&link)
            .is_some_and(|d| d.closed.is_none() && d.kind == Some(ContactKind::User))
    }

    /// The person whose code `link` was dialled by.
    pub fn person_of(&self, link: LinkHandle) -> Option<PeerRef> {
        lock(&self.state).dials.get(&link)?.person.clone()
    }

    /// The owner rows of a keyed, attributed code dial arrived.
    pub async fn on_owner_rows(
        &self,
        store: &dyn StorePort,
        link: LinkHandle,
        owner_key_record: Arc<[u8]>,
        binding: Vec<Arc<[u8]>>,
        now_ms: u64,
    ) -> Verdict {
        let first = {
            let mut st = lock(&self.state);
            let Some(d) = st.dials.get_mut(&link) else {
                return Verdict::NotCodeDial;
            };
            if let Some((token, _)) = d.closed {
                return Verdict::Close { token };
            }
            if d.kind != Some(ContactKind::User) {
                return Verdict::NoOwnerCheck;
            }
            d.anchor.begin_post_seal(now_ms, owner_key_record, binding)
        };
        let v = self.drive(store, link, first, now_ms).await;
        if let (false, Some(d)) = (
            matches!(v, Verdict::Close { .. }),
            lock(&self.state).dials.get_mut(&link),
        ) {
            d.owner_known = true;
        }
        v
    }

    /// More rows arrived or the store moved: ask again for every held dial.
    pub async fn on_retry(&self, store: &dyn StorePort, now_ms: u64) -> Vec<(LinkHandle, Verdict)> {
        self.each(store, now_ms, |_| Event::Retry { now_ms }).await
    }

    /// Time passed: close the dials whose wait ran out, and forget closed
    /// entries the runtime never reported.
    pub async fn on_tick(&self, store: &dyn StorePort, now_ms: u64) -> Vec<(LinkHandle, Verdict)> {
        lock(&self.state).dials.retain(|_, d| {
            d.closed
                .is_none_or(|(_, at)| now_ms < at.saturating_add(CLOSED_KEPT_MS))
        });
        self.each(store, now_ms, |_| Event::Tick { now_ms }).await
    }

    async fn each(
        &self,
        store: &dyn StorePort,
        now_ms: u64,
        make: impl Fn(LinkHandle) -> Event,
    ) -> Vec<(LinkHandle, Verdict)> {
        let links: Vec<LinkHandle> = lock(&self.state)
            .dials
            .iter()
            .filter(|(_, d)| d.closed.is_none())
            .map(|(l, _)| *l)
            .collect();
        let mut out = Vec::new();
        for link in links {
            let acts = {
                let mut st = lock(&self.state);
                let Some(d) = st.dials.get_mut(&link) else {
                    continue;
                };
                d.anchor.on(make(link))
            };
            if acts.is_empty() {
                continue;
            }
            let v = self.drive(store, link, acts, now_ms).await;
            out.push((link, v));
        }
        out
    }

    /// Run the core's actions to the end: ask the store, feed the answer back,
    /// and fold what comes out into one verdict.
    async fn drive(
        &self,
        store: &dyn StorePort,
        link: LinkHandle,
        first: Vec<AnchorAction>,
        now_ms: u64,
    ) -> Verdict {
        let mut todo: VecDeque<AnchorAction> = first.into();
        let mut verdict = Verdict::Hold { wake_at_ms: None };
        while let Some(action) = todo.pop_front() {
            match action {
                AnchorAction::Close { token } => {
                    lock(&self.state).close(link, token, now_ms);
                    return Verdict::Close { token };
                }
                AnchorAction::Proceed { peer } => {
                    lock(&self.state).set_status(link, CodeDialStatus::Anchored);
                    verdict = Verdict::Proceed { peer };
                }
                AnchorAction::WakeAt(t) => {
                    let mut st = lock(&self.state);
                    if let Some(d) = st.dials.get_mut(&link) {
                        d.wake_ms = Some(t);
                    }
                    verdict = Verdict::Hold {
                        wake_at_ms: Some(t),
                    };
                }
                AnchorAction::OwnerSettled { resolved } => {
                    lock(&self.state).set_status(link, CodeDialStatus::Settled { resolved });
                    verdict = Verdict::Settled { resolved };
                }
                AnchorAction::ApplyHelloUnderExistingRule { .. } => {}
                AnchorAction::AskStore(q) => {
                    let next = match run_query(store, &q).await {
                        Ok(QueryAnswer::Hello(outcome)) => {
                            let waiting =
                                matches!(outcome, crate::store_port::AnchorOutcome::Waiting(_));
                            if waiting {
                                lock(&self.state)
                                    .set_status(link, CodeDialStatus::Waiting(WAIT_ROWS));
                            }
                            self.feed(link, |d| d.on(Event::Answered { now_ms, outcome }))
                        }
                        Ok(QueryAnswer::Owner(o)) => {
                            if matches!(o, crate::store_port::OwnerOutcome::Waiting(_)) {
                                lock(&self.state)
                                    .set_status(link, CodeDialStatus::Waiting(WAIT_ROWS));
                            }
                            self.feed(link, |d| d.post_seal_check(now_ms, &o))
                        }
                        Err(error) => {
                            if matches!(error, PortError::Unavailable(_)) {
                                lock(&self.state)
                                    .set_status(link, CodeDialStatus::Waiting(WAIT_STORE));
                            }
                            self.feed(link, |d| d.on(Event::Failed { now_ms, error }))
                        }
                    };
                    todo.extend(next);
                }
            }
        }
        verdict
    }

    fn feed(
        &self,
        link: LinkHandle,
        f: impl FnOnce(&mut DialAnchor) -> Vec<AnchorAction>,
    ) -> Vec<AnchorAction> {
        lock(&self.state)
            .dials
            .get_mut(&link)
            .map(|d| f(&mut d.anchor))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::anchor::{
        CODE_NODE_KEY_MISMATCH, CODE_OWNER_BINDING_NOT_FOR_NODE, CODE_OWNER_MISMATCH,
        CODE_ROUTE_CARRIES_NO_TRANSIT_KEY, CODE_ROUTE_SIGNER_MISMATCH, DEADLINE, PEER_MISMATCH,
    };
    use crate::mesh::link::mem::MemNet;
    use crate::mesh::link::LinkEvent;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{AnchorOutcome, DialHints, NodeRoute, OwnerOutcome, WaitKind};

    const T0: u64 = 1_000;
    const AT_MS: i64 = 1_000_000;
    const HS: u64 = 10_000;

    fn code() -> ContactCode {
        ContactCode::new(b"node-code-of-bob")
    }
    fn bob() -> PeerRef {
        PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:BOB")
    }
    fn carol() -> PeerRef {
        PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:CAROL")
    }
    fn keys_b() -> PeerKeys {
        PeerKeys {
            reticulum_x25519: [0x42; 32],
            reticulum_ed25519: [0x43; 32],
        }
    }
    // The dial hints carry the transport identity boxed.
    #[allow(clippy::unnecessary_box_returns)]
    fn identity_of(k: &PeerKeys) -> Box<[u8; 64]> {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&k.reticulum_x25519);
        b[32..].copy_from_slice(&k.reticulum_ed25519);
        Box::new(b)
    }
    fn hints(identity: Box<[u8; 64]>, kind: Option<ContactKind>) -> DialHints {
        DialHints {
            node: bob(),
            transport_identity: identity,
            hints: vec![DialHint {
                tag: 1,
                body: b"opaque".to_vec(),
            }],
            identity: None,
            kind,
        }
    }
    fn hello() -> Vec<(RowId, Arc<[u8]>)> {
        vec![
            (RowId([1; 32]), Arc::from(&b"key-record"[..])),
            (RowId([2; 32]), Arc::from(&b"occurrence-bind"[..])),
        ]
    }
    fn route(dest: [u8; 16]) -> NodeRoute {
        NodeRoute {
            reticulum_x25519_pubkey: [1; 32],
            reticulum_ed25519_pubkey: [2; 32],
            destination_hash: dest,
            app_name: "ciris".into(),
            aspects: vec!["edge".into()],
            transit_xwing_pubkey: Box::new([3; 1216]),
            row_id: RowId([4; 32]),
            statements: Vec::new(),
        }
    }

    struct World {
        a: Arc<crate::mesh::link::mem::MemLink>,
        eb: tokio::sync::mpsc::Receiver<LinkEvent>,
        store: MemStore,
        hook: CodeAnchors,
        _net: MemNet,
    }

    /// `a` dials; `b` (destination `[2; 16]`, keys `keys_b`) never announces.
    fn world() -> World {
        let net = MemNet::new(1);
        let a = net.node([1; 16]);
        let b = net.node_with_keys([2; 16], keys_b());
        let eb = b.take_events().unwrap();
        World {
            a,
            eb,
            store: MemStore::new(IdRule::Sha256),
            hook: CodeAnchors::new(AnchorConfig::new(HS)),
            _net: net,
        }
    }

    async fn up_at_b(eb: &mut tokio::sync::mpsc::Receiver<LinkEvent>) -> LinkHandle {
        loop {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(10), eb.recv())
                .await
                .expect("an event")
                .expect("open");
            if let LinkEvent::Up { link, .. } = ev {
                return link;
            }
        }
    }

    async fn dialled(w: &mut World) -> LinkHandle {
        w.store.program_hints(
            code(),
            hints(identity_of(&keys_b()), Some(ContactKind::Node)),
        );
        let d = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .expect("dialled");
        d.link
    }

    /// A layer that only records what a code dial asks of it, in order.
    #[derive(Default)]
    struct Recording {
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl LinkLayer for Recording {
        async fn dial(&self, _to: &Destination) -> Result<LinkHandle, LinkError> {
            self.calls.lock().unwrap().push("dial".into());
            Err(LinkError::Unreachable)
        }
        async fn dial_with_identity(
            &self,
            _to: &Destination,
            _keys: &PeerKeys,
        ) -> Result<LinkHandle, LinkError> {
            self.calls.lock().unwrap().push("dial_with_identity".into());
            Err(LinkError::DialTimeout)
        }
        async fn send(&self, _link: LinkHandle, _bytes: Vec<u8>) -> Result<(), LinkError> {
            Err(LinkError::Closed)
        }
        async fn close(&self, _link: LinkHandle) {}
        fn part_size(&self, _link: LinkHandle) -> usize {
            400
        }
        async fn announce(&self, _app_data: Vec<u8>) -> Result<(), LinkError> {
            Ok(())
        }
        fn own_destination(&self) -> [u8; 16] {
            [9; 16]
        }
        fn take_events(&self) -> Option<tokio::sync::mpsc::Receiver<LinkEvent>> {
            None
        }
        fn destination_for(&self, _keys: &PeerKeys) -> Option<Destination> {
            Some(Destination { hash: [2; 16] })
        }
        async fn connect_hint(&self, hint: &HintAddr) -> crate::mesh::link::HintPath {
            self.calls.lock().unwrap().push(format!(
                "connect {:?} {}:{}",
                hint.transport, hint.host, hint.port
            ));
            crate::mesh::link::HintPath::Opened
        }
    }

    fn addr_hint(tag: u8, host: &str, port: u16) -> DialHint {
        let mut body = port.to_be_bytes().to_vec();
        body.extend_from_slice(host.as_bytes());
        DialHint { tag, body }
    }

    /// Catches a code dial that never connects the addresses its code
    /// carries: two nodes that share no interface then have no path and the
    /// dial times out with nothing sent to the peer. Each TCP and UDP hint
    /// the store gave for the code is connected, most preferred first and
    /// before the dial; a hint that is not an address is counted and skipped;
    /// no more than four are connected.
    #[tokio::test]
    async fn a_code_dial_connects_the_codes_address_hints_before_it_dials() {
        let store = MemStore::new(IdRule::Sha256);
        let hook = CodeAnchors::new(AnchorConfig::new(HS));
        let mut h = hints(identity_of(&keys_b()), Some(ContactKind::Node));
        h.hints = vec![
            addr_hint(1, "node.example", 4242),
            // An auto (LAN multicast) hint: not an address to connect.
            DialHint {
                tag: 3,
                body: vec![0],
            },
            addr_hint(2, "192.0.2.7", 4243),
            addr_hint(1, "a.example", 1),
            addr_hint(1, "b.example", 2),
        ];
        store.program_hints(code(), h);
        let layer = Recording::default();
        let got = hook
            .dial_contact_code(&layer, &store, &code(), T0, AT_MS)
            .await;
        assert_eq!(got.unwrap_err(), DialError::Link(LinkError::DialTimeout));
        assert_eq!(
            *layer.calls.lock().unwrap(),
            vec![
                "connect Tcp node.example:4242".to_owned(),
                "connect Udp 192.0.2.7:4243".to_owned(),
                "connect Tcp a.example:1".to_owned(),
                "dial_with_identity".to_owned(),
            ],
            "the first four hints, addresses connected, then the dial"
        );
        let counts = hook.take_hint_counts();
        assert_eq!(counts.get("mesh_code_hint_opened"), Some(&3));
        assert_eq!(counts.get(HINT_NOT_AN_ADDRESS), Some(&1));
        assert!(hook.take_hint_counts().is_empty(), "taken once");
    }

    /// Catches a code that carries the keys being dialled plain: B never
    /// announced, so a plain dial of the same destination is Unreachable, and
    /// the keyed dial must come up.
    #[tokio::test]
    async fn a_code_with_the_peers_keys_is_dialled_with_them_and_reaches_a_node_that_never_announced(
    ) {
        let mut w = world();
        w.store.program_hints(
            code(),
            hints(identity_of(&keys_b()), Some(ContactKind::Node)),
        );
        let d = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap();
        assert!(d.keyed_dial);
        assert_eq!(d.hints.len(), 1);
        up_at_b(&mut w.eb).await;
        assert_eq!(w.store.hint_calls(), vec![code()]);
        assert_eq!(w.hook.status(d.link), Some(CodeDialStatus::Dialling));
    }

    /// Catches keys that do not make the destination being used anyway: the
    /// hint's keys name no node of this layer, so nothing is dialled.
    #[tokio::test]
    async fn keys_the_layer_cannot_name_a_destination_for_are_refused_and_nothing_is_sent() {
        let mut w = world();
        let other = PeerKeys {
            reticulum_x25519: [9; 32],
            reticulum_ed25519: [8; 32],
        };
        w.store
            .program_hints(code(), hints(identity_of(&other), Some(ContactKind::Node)));
        let e = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap_err();
        assert_eq!(e, DialError::Refused(NO_DESTINATION));
        assert!(!e.is_wait());
        assert!(w.hook.is_empty());
        assert!(w.eb.try_recv().is_err(), "nothing reached b");
    }

    /// Catches a code with no keys failing: it is dialled plain at the node's
    /// route destination.
    #[tokio::test]
    async fn a_code_without_keys_is_dialled_plain_at_the_nodes_route() {
        let mut w = world();
        w.store
            .program_hints(code(), hints(Box::new([0; 64]), Some(ContactKind::Node)));
        w.store.set_node_route(bob(), route([2; 16]));
        let d = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap();
        assert!(!d.keyed_dial);
        up_at_b(&mut w.eb).await;
    }

    /// Catches a missing route or missing hints being a refusal: both are
    /// named waits, reported to the host, and no dial is held.
    #[tokio::test]
    async fn a_store_that_cannot_give_hints_or_a_route_is_a_named_wait_not_a_refusal() {
        let w = world();
        // Nothing programmed: the hints are unavailable.
        let e = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap_err();
        assert_eq!(e, DialError::Waiting(WAIT_HINTS));
        assert!(e.is_wait() && !e.token().starts_with("code_"));
        // Hints without keys and no route held.
        w.store
            .program_hints(code(), hints(Box::new([0; 64]), None));
        let e = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap_err();
        assert_eq!(e, DialError::Waiting(WAIT_ROUTE));
        assert!(w.hook.is_empty());
        assert_eq!(
            w.hook.take_notices(),
            vec![
                CodeDialNotice {
                    link: None,
                    status: CodeDialStatus::Waiting(WAIT_HINTS)
                },
                CodeDialNotice {
                    link: None,
                    status: CodeDialStatus::Waiting(WAIT_ROUTE)
                },
            ]
        );
    }

    /// Catches a pre-seal refusal that is not the store's exact token, or one
    /// after which the hello is still usable.
    #[tokio::test]
    async fn each_pre_seal_refusal_closes_with_its_exact_token_and_the_hello_is_never_usable() {
        for token in [
            CODE_NODE_KEY_MISMATCH,
            CODE_ROUTE_SIGNER_MISMATCH,
            CODE_ROUTE_CARRIES_NO_TRANSIT_KEY,
        ] {
            let mut w = world();
            let link = dialled(&mut w).await;
            w.store.program_anchor(AnchorOutcome::Refused { token });
            assert!(!w.hook.hello_usable(link), "not before the anchor");
            let v = w
                .hook
                .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
                .await;
            assert_eq!(v, Verdict::Close { token });
            assert!(!w.hook.hello_usable(link));
            assert_eq!(w.hook.status(link), Some(CodeDialStatus::Closed(token)));
            assert_eq!(w.hook.refusal_counts().get(token), Some(&1));
            // A second hello still reads as closed, never as an ordinary dial.
            let again = w
                .hook
                .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 6)
                .await;
            assert_eq!(again, Verdict::Close { token });
            assert_eq!(w.store.anchor_calls().len(), 1, "the store was asked once");
            // And nothing keys it.
            assert_eq!(
                w.hook.on_keyed(link, &bob(), T0 + 7),
                Verdict::Close { token }
            );
        }
    }

    /// Catches an anchored hello that is not applied, a link keyed to another
    /// peer that is let through, and the store not being given the whole set.
    #[tokio::test]
    async fn an_anchored_hello_proceeds_keyed_to_the_codes_node_and_no_other() {
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        let v = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
            .await;
        assert_eq!(v, Verdict::Proceed { peer: bob() });
        assert!(w.hook.hello_usable(link));
        assert_eq!(w.hook.status(link), Some(CodeDialStatus::Anchored));
        let calls = w.store.anchor_calls();
        assert_eq!((calls[0].0.clone(), calls[0].1.clone()), (code(), hello()));
        assert_eq!(
            w.hook.on_keyed(link, &bob(), T0 + 6),
            Verdict::Proceed { peer: bob() }
        );
        assert_eq!(w.hook.status(link), Some(CodeDialStatus::Keyed));
        // A second dial, keyed to someone else, is closed.
        let mut w2 = world();
        let l2 = dialled(&mut w2).await;
        w2.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        w2.hook
            .on_hello(&w2.store, l2, Some([2; 16]), hello(), T0)
            .await;
        assert_eq!(
            w2.hook.on_keyed(l2, &carol(), T0 + 1),
            Verdict::Close {
                token: PEER_MISMATCH
            }
        );
    }

    /// Catches a store wait read as a refusal, a wait that never wakes, and a
    /// wait that never ends.
    #[tokio::test]
    async fn a_wait_holds_then_resolves_on_retry_and_one_that_outlasts_the_deadline_closes() {
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Waiting(WaitKind::Other("rows".into())));
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        let v = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
            .await;
        assert_eq!(
            v,
            Verdict::Hold {
                wake_at_ms: Some(T0 + HS)
            }
        );
        assert!(!w.hook.hello_usable(link));
        assert_eq!(w.hook.next_wake_ms(), Some(T0 + HS));
        assert_eq!(
            w.hook.status(link),
            Some(CodeDialStatus::Waiting(WAIT_ROWS))
        );
        let r = w.hook.on_retry(&w.store, T0 + 500).await;
        assert_eq!(r, vec![(link, Verdict::Proceed { peer: bob() })]);
        assert!(w.hook.hello_usable(link));

        // A wait that never resolves closes at the deadline, not with a code token.
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Waiting(WaitKind::Other("rows".into())));
        w.hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
            .await;
        assert!(w.hook.on_tick(&w.store, T0 + HS - 1).await.is_empty());
        let t = w.hook.on_tick(&w.store, T0 + HS).await;
        assert_eq!(t, vec![(link, Verdict::Close { token: DEADLINE })]);
        assert!(!DEADLINE.starts_with("code_"));
    }

    /// The real adapter answers Unavailable for these verbs today: the dial
    /// holds and the host is told by name, never a refusal.
    #[tokio::test]
    async fn an_unavailable_store_holds_the_dial_and_tells_the_host_it_is_waiting() {
        let mut w = world();
        let link = dialled(&mut w).await;
        // Nothing programmed for admit_dialled_hello: Unavailable.
        let v = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
            .await;
        assert_eq!(
            v,
            Verdict::Hold {
                wake_at_ms: Some(T0 + HS)
            }
        );
        assert!(!w.hook.hello_usable(link));
        let notices = w.hook.take_notices();
        assert!(notices.contains(&CodeDialNotice {
            link: Some(link),
            status: CodeDialStatus::Waiting(WAIT_STORE)
        }));
        assert!(notices.iter().all(|n| !matches!(
            n.status,
            CodeDialStatus::Closed(t) if t.starts_with("code_")
        )));
        assert!(w.hook.refusal_counts().is_empty());
    }

    /// Catches an owner refusal that is not the store's exact token, an owner
    /// check run for a node code, and one run before the seal.
    #[tokio::test]
    async fn the_owner_check_of_a_user_code_refuses_by_name_and_a_node_code_has_none() {
        for token in [CODE_OWNER_MISMATCH, CODE_OWNER_BINDING_NOT_FOR_NODE] {
            let w = world();
            w.store.program_hints(
                code(),
                hints(identity_of(&keys_b()), Some(ContactKind::User)),
            );
            let link = w
                .hook
                .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
                .await
                .unwrap()
                .link;
            w.store
                .program_anchor(AnchorOutcome::Anchored { peer: bob() });
            w.store.program_owner(OwnerOutcome::Refused { token });
            w.hook
                .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
                .await;
            w.hook.on_keyed(link, &bob(), T0 + 1);
            let v = w
                .hook
                .on_owner_rows(
                    &w.store,
                    link,
                    Arc::from(&b"owner-key"[..]),
                    vec![Arc::from(&b"voice"[..])],
                    T0 + 2,
                )
                .await;
            assert_eq!(v, Verdict::Close { token });
            assert_eq!(w.store.owner_calls().len(), 1);
        }
        // An admitted owner settles.
        let w = world();
        w.store.program_hints(
            code(),
            hints(identity_of(&keys_b()), Some(ContactKind::User)),
        );
        let link = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap()
            .link;
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        w.store
            .program_owner(OwnerOutcome::Admitted { resolved: true });
        w.hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        w.hook.on_keyed(link, &bob(), T0 + 1);
        let v = w
            .hook
            .on_owner_rows(&w.store, link, Arc::from(&b"k"[..]), Vec::new(), T0 + 2)
            .await;
        assert_eq!(v, Verdict::Settled { resolved: true });
        // A node code asks nothing.
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        w.hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        w.hook.on_keyed(link, &bob(), T0 + 1);
        let v = w
            .hook
            .on_owner_rows(&w.store, link, Arc::from(&b"k"[..]), Vec::new(), T0 + 2)
            .await;
        assert_eq!(v, Verdict::NoOwnerCheck);
        assert!(w.store.owner_calls().is_empty());
    }

    /// Catches a link that is not a code dial being touched, and a hello that
    /// outruns its dial's registration reaching the existing rule.
    #[tokio::test]
    async fn a_link_that_is_not_a_code_dial_is_left_to_the_existing_rule_and_an_early_hello_is_told_to_come_again(
    ) {
        let w = world();
        let stranger = LinkHandle(99);
        assert!(w.hook.hello_usable(stranger));
        assert_eq!(
            w.hook
                .on_hello(&w.store, stranger, Some([7; 16]), hello(), T0)
                .await,
            Verdict::NotCodeDial
        );
        assert_eq!(w.hook.on_keyed(stranger, &bob(), T0), Verdict::NotCodeDial);
        // A destination being dialled right now.
        lock(&w.hook.state).pending.insert([2; 16], 1);
        assert_eq!(
            w.hook
                .on_hello(&w.store, stranger, Some([2; 16]), hello(), T0)
                .await,
            Verdict::Redeliver {
                at_ms: T0 + REDELIVER_MS
            }
        );
        assert!(w.store.anchor_calls().is_empty());
    }

    /// Catches the table growing without bound and a closed link left behind.
    #[tokio::test]
    async fn the_table_is_bounded_and_a_closed_link_is_forgotten() {
        let mut w = world();
        w.hook = CodeAnchors::new(AnchorConfig {
            max_dials: 1,
            ..AnchorConfig::new(HS)
        });
        let link = dialled(&mut w).await;
        let e = w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap_err();
        assert_eq!(e, DialError::Refused(TOO_MANY));
        w.hook.on_closed(link);
        assert!(w.hook.is_empty());
        assert!(w
            .hook
            .dial_contact_code(&*w.a, &w.store, &code(), T0, AT_MS)
            .await
            .is_ok());
    }

    /// Catches a closed entry kept for ever when the runtime never reports it.
    #[tokio::test]
    async fn a_closed_entry_the_runtime_never_reported_is_dropped_by_the_tick() {
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store.program_anchor(AnchorOutcome::Refused {
            token: CODE_NODE_KEY_MISMATCH,
        });
        w.hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        assert_eq!(w.hook.len(), 1);
        w.hook.on_tick(&w.store, T0 + CLOSED_KEPT_MS - 1).await;
        assert_eq!(w.hook.len(), 1);
        w.hook.on_tick(&w.store, T0 + CLOSED_KEPT_MS + 1).await;
        assert!(w.hook.is_empty());
    }

    /// Catches a runtime that holds the hello and offers it again being met
    /// with the core's second-hello refusal: the same hello again is a retry,
    /// an anchored one proceeds, and the store is asked again, not the dial closed.
    #[tokio::test]
    async fn the_same_hello_offered_again_is_a_retry_not_a_second_hello() {
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Waiting(WaitKind::Other("rows".into())));
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        let first = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 5)
            .await;
        assert!(matches!(first, Verdict::Hold { .. }));
        let again = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 50)
            .await;
        assert_eq!(again, Verdict::Proceed { peer: bob() });
        assert_eq!(w.store.anchor_calls().len(), 2, "asked again, once");
        // And once anchored, offering it again asks nothing.
        let third = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 60)
            .await;
        assert_eq!(third, Verdict::Proceed { peer: bob() });
        assert_eq!(w.store.anchor_calls().len(), 2);
    }

    /// Catches a refused keyed dial that leaves no count.
    #[allow(clippy::items_after_statements)] // a local layer used by this one test
    #[tokio::test]
    async fn a_dial_the_layer_refuses_is_counted_by_its_name() {
        let w = world();
        let other = PeerKeys {
            reticulum_x25519: [9; 32],
            reticulum_ed25519: [8; 32],
        };
        // The layer names B for any keys here, so the mismatch is the layer's.
        struct Names(Arc<crate::mesh::link::mem::MemLink>);
        #[async_trait::async_trait]
        impl LinkLayer for Names {
            async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
                self.0.dial(to).await
            }
            async fn dial_with_identity(
                &self,
                to: &Destination,
                keys: &PeerKeys,
            ) -> Result<LinkHandle, LinkError> {
                self.0.dial_with_identity(to, keys).await
            }
            async fn send(&self, l: LinkHandle, b: Vec<u8>) -> Result<(), LinkError> {
                self.0.send(l, b).await
            }
            async fn close(&self, l: LinkHandle) {
                self.0.close(l).await;
            }
            fn part_size(&self, l: LinkHandle) -> usize {
                self.0.part_size(l)
            }
            async fn announce(&self, a: Vec<u8>) -> Result<(), LinkError> {
                self.0.announce(a).await
            }
            fn own_destination(&self) -> [u8; 16] {
                self.0.own_destination()
            }
            fn take_events(&self) -> Option<tokio::sync::mpsc::Receiver<LinkEvent>> {
                self.0.take_events()
            }
            fn destination_for(&self, _: &PeerKeys) -> Option<Destination> {
                Some(Destination { hash: [2; 16] })
            }
        }
        w.store
            .program_hints(code(), hints(identity_of(&other), Some(ContactKind::Node)));
        let layer = Names(w.a.clone());
        let e = w
            .hook
            .dial_contact_code(&layer, &w.store, &code(), T0, AT_MS)
            .await
            .unwrap_err();
        assert_eq!(e, DialError::Link(LinkError::IdentityMismatch));
        assert_eq!(
            w.hook.refusal_counts().get("link_identity_mismatch"),
            Some(&1)
        );
        assert!(w.hook.is_empty(), "no dial is held");
    }

    /// Catches a promotion that re-keys the same link and says so again being
    /// closed as "keyed before anchored": the same peer twice is the same
    /// answer, and another peer is still a mismatch.
    #[tokio::test]
    async fn the_same_peer_keyed_twice_is_one_answer_and_another_peer_still_closes() {
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        w.hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        let first = w.hook.on_keyed(link, &bob(), T0 + 1);
        assert_eq!(first, Verdict::Proceed { peer: bob() });
        assert_eq!(
            w.hook.on_keyed(link, &bob(), T0 + 2),
            Verdict::Proceed { peer: bob() },
            "a re-key of the same link"
        );
        assert!(w.hook.refusal_counts().is_empty());
        assert_eq!(
            w.hook.on_keyed(link, &carol(), T0 + 3),
            Verdict::Close {
                token: PEER_MISMATCH
            }
        );
    }

    /// Both orders of anchoring and keying, driven through the hook. Anchored
    /// then keyed (and keyed again after a promotion) proceeds. Keyed first is
    /// not an order that may proceed: the link would key on a hello the store
    /// has not checked against the code, so it closes by name, stays closed, and
    /// a later answer from the store cannot revive it.
    #[tokio::test]
    async fn anchored_then_keyed_proceeds_and_keyed_first_closes_and_stays_closed() {
        use crate::mesh::anchor::KEYED_BEFORE_ANCHORED;
        // Anchored, then keyed, then keyed again.
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        let v = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        assert_eq!(v, Verdict::Proceed { peer: bob() });
        assert_eq!(
            w.hook.on_keyed(link, &bob(), T0 + 1),
            Verdict::Proceed { peer: bob() }
        );
        assert_eq!(
            w.hook.on_keyed(link, &bob(), T0 + 2),
            Verdict::Proceed { peer: bob() }
        );
        assert!(w.hook.refusal_counts().is_empty());
        // Keyed while the store has not anchored the hello: closed by name.
        let mut w = world();
        let link = dialled(&mut w).await;
        w.store
            .program_anchor(AnchorOutcome::Waiting(WaitKind::Other("rows".into())));
        let held = w
            .hook
            .on_hello(&w.store, link, Some([2; 16]), hello(), T0)
            .await;
        assert!(matches!(held, Verdict::Hold { .. }));
        assert_eq!(
            w.hook.on_keyed(link, &bob(), T0 + 1),
            Verdict::Close {
                token: KEYED_BEFORE_ANCHORED
            }
        );
        // The store answers afterwards: the dial stays closed.
        w.store
            .program_anchor(AnchorOutcome::Anchored { peer: bob() });
        assert_eq!(
            w.hook
                .on_hello(&w.store, link, Some([2; 16]), hello(), T0 + 2)
                .await,
            Verdict::Close {
                token: KEYED_BEFORE_ANCHORED
            }
        );
        assert!(!w.hook.hello_usable(link));
    }
}
