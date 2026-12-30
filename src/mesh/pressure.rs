//! What the mobile lifecycle and the load ladder ask of the node, as pure
//! cores and one thin wrapper.
//!
//! - [`ShedPlan`]: for a [`ServiceTier`], the levers the 47 node pulls. A pure
//!   function of the tier and the configured feed page; the node applies the
//!   plan and counts what each lever holds.
//! - `GuardedLayer`: the link layer behind the suspend gate. Every dial,
//!   send, announce and direct-link proposal the node makes goes through
//!   `Lifecycle::guard`, so a suspend refuses new ones and cancels the ones
//!   in flight, and `suspend` can count them.
//!
//! # What each tier sheds (`set_load_pressure`)
//!
//! The host's `Normal | Warning | Critical` maps to tier 0, 1, 2 and the
//! ladder lowers one step at a time after its cooldowns
//! ([`crate::load_ladder`]); the plan follows the EFFECTIVE tier.
//!
//! | lever                                   | tier 0 | tier 1 (Warning) | tier 2 (Critical) |
//! |-----------------------------------------|--------|------------------|-------------------|
//! | announcing (periodic and on change)     | on     | held             | held              |
//! | dialling of announced strangers         | on     | held             | held              |
//! | wait between replication feed pages     | none   | 250 ms           | 1 s               |
//! | new bulk-plane dials (`mesh_bulk_dial`) | on     | on               | held              |
//! | new blob pulls                          | on     | on               | held              |
//!
//! Held is a wait, never a refusal of a peer: an announce that came due goes
//! out the moment the hold lifts, a stranger is dialled the moment it lifts,
//! a feed page waits and is then read whole, a bulk dial is asked
//! again on the next keeper pass, and a blob pull answers `PullError::Paused`
//! for the host to ask again. Each hold is counted by name (tokens below).
//!
//! **What no tier touches**: identity and trust rows (the identity lane is not
//! a lever), a link's accord set, links already up, preferred and wanted
//! peers' dials, replication sessions already running, and joins to a pull
//! already in progress. [`ShedPlan`] has no field for any of them, so no plan
//! can name one.

use std::sync::Arc;

use std::time::Duration;

use tokio::sync::{mpsc, watch};

use super::link::{
    Datagram, DatagramError, Destination, DirectAnswer, EgressLost, LinkError, LinkEvent,
    LinkHandle, LinkLayer, LinkProfile, PathKind, PeerKeys, StreamError, StreamIn, StreamMeta,
    StreamOptions, StreamOut,
};
use crate::load_ladder::ServiceTier;
use crate::transport::lifecycle::Lifecycle;

/// Count: the ladder entered tier 0 (`load_tier:0`).
pub const TOKEN_TIER_FULL: &str = "mesh_load_tier_full";
/// Count: the ladder entered tier 1 (`load_tier:1`).
pub const TOKEN_TIER_AUDIO_FILES: &str = "mesh_load_tier_audio_files";
/// Count: the ladder entered tier 2 (`load_tier:2`).
pub const TOKEN_TIER_CHAT_CONTACTS: &str = "mesh_load_tier_chat_contacts";
/// Count: the host reported `Normal`.
pub const TOKEN_PRESSURE_NORMAL: &str = "mesh_load_pressure_normal";
/// Count: the host reported `Warning`.
pub const TOKEN_PRESSURE_WARNING: &str = "mesh_load_pressure_warning";
/// Count: the host reported `Critical`.
pub const TOKEN_PRESSURE_CRITICAL: &str = "mesh_load_pressure_critical";
/// Count: a new bulk-plane dial was held back (tier 2), once per episode.
pub const TOKEN_BULK_DIAL_HELD: &str = "mesh_load_bulk_dial_held";
/// Count: a new blob pull was answered `Paused` (tier 2).
pub const TOKEN_BLOB_PULL_PAUSED: &str = "mesh_load_blob_pull_paused";

/// Count: `suspend` ended a running call (a signed `Backgrounded` end).
pub const TOKEN_CALL_ENDED_SUSPENDED: &str = "mesh_node_call_ended_suspended";
/// Count: `suspend` was called.
pub const TOKEN_SUSPENDED: &str = "mesh_node_suspended";
/// Count: `suspend` reached quiescence before its deadline.
pub const TOKEN_SUSPEND_QUIESCENT: &str = "mesh_node_suspend_quiescent";
/// Count: `suspend` hit its deadline first; what remained was cancelled.
pub const TOKEN_SUSPEND_DEADLINE: &str = "mesh_node_suspend_deadline";
/// Count: `suspend` reached its deadline with link closes still running;
/// they were cut and the transport stop closes those links.
pub const TOKEN_SUSPEND_CLOSES_CUT: &str = "mesh_node_suspend_closes_cut";
/// Count: the transport stop of a `suspend` ran past the deadline; `suspend`
/// returned on time (not quiescent) and the stop finished on its own task,
/// which the next `resume` waits for.
pub const TOKEN_SUSPEND_STOP_LATE: &str = "mesh_node_suspend_stop_late";
/// Count: `resume` was called.
pub const TOKEN_RESUMED: &str = "mesh_node_resumed";
/// The host said the network changed, and the connections were made anew.
pub const TOKEN_NETWORK_CHANGED: &str = "mesh_node_network_changed";
/// The host said so again inside the gap: one more run follows at its end.
pub const TOKEN_NETWORK_COALESCED: &str = "mesh_node_network_coalesced";
/// Links closed because they ran over a connection of the old network.
pub const TOKEN_NETWORK_LINKS_CLOSED: &str = "mesh_node_network_links_closed";
/// Count: a link that came up while suspended was closed (a wait: the peer
/// dials again after resume).
pub const TOKEN_LINK_CLOSED_SUSPENDED: &str = "mesh_node_link_closed_suspended";
/// Count: a dial was abandoned because the node suspended.
pub const TOKEN_DIAL_ABANDONED: &str = "mesh_node_dial_abandoned";

/// The levers the 47 node pulls at one tier. See the module table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // the independent levers of one table
pub struct ShedPlan {
    /// Announcing (periodic and on change) is held.
    pub announce_held: bool,
    /// Dialling of announced strangers is held.
    pub strangers_held: bool,
    /// The least time between two feed reads of one session, in
    /// milliseconds; `None` is no wait. The page itself is never made
    /// smaller: a page has a fixed cost (a feed read, an audience context),
    /// so a smaller page makes the same walk cost MORE. A lever sheds by
    /// doing the work later. The identity class's pages never wait.
    pub page_pause_ms: Option<u64>,
    /// New bulk-plane dials are held.
    pub bulk_dials_held: bool,
    /// New blob pulls are held.
    pub blob_pulls_held: bool,
}

impl ShedPlan {
    /// The plan for `tier`.
    #[must_use]
    pub fn of(tier: ServiceTier) -> Self {
        match tier {
            ServiceTier::FullOps => Self {
                announce_held: false,
                strangers_held: false,
                page_pause_ms: None,
                bulk_dials_held: false,
                blob_pulls_held: false,
            },
            ServiceTier::AudioAndFiles => Self {
                announce_held: true,
                strangers_held: true,
                page_pause_ms: Some(250),
                bulk_dials_held: false,
                blob_pulls_held: false,
            },
            ServiceTier::ChatAndContacts => Self {
                announce_held: true,
                strangers_held: true,
                page_pause_ms: Some(1_000),
                bulk_dials_held: true,
                blob_pulls_held: true,
            },
        }
    }

    /// The token counted when the ladder enters `tier`.
    #[must_use]
    pub const fn tier_token(tier: ServiceTier) -> &'static str {
        match tier {
            ServiceTier::FullOps => TOKEN_TIER_FULL,
            ServiceTier::AudioAndFiles => TOKEN_TIER_AUDIO_FILES,
            ServiceTier::ChatAndContacts => TOKEN_TIER_CHAT_CONTACTS,
        }
    }
}

/// The link layer behind the suspend gate.
pub(crate) struct GuardedLayer {
    pub(crate) inner: Arc<dyn LinkLayer>,
    pub(crate) life: Arc<Lifecycle>,
}

#[async_trait::async_trait]
impl LinkLayer for GuardedLayer {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.life
            .guard(self.inner.dial(to), || LinkError::Suspended)
            .await
    }

    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.life
            .guard(self.inner.dial_with_identity(to, keys), || {
                LinkError::Suspended
            })
            .await
    }

    async fn connect_hint(
        &self,
        hint: &crate::mesh::link::HintAddr,
    ) -> crate::mesh::link::HintPath {
        // A suspended node opens nothing.
        if self.life.is_suspended() {
            return crate::mesh::link::HintPath::Suspended;
        }
        self.inner.connect_hint(hint).await
    }

    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        self.life
            .guard(self.inner.send(link, bytes), || LinkError::Suspended)
            .await
    }

    async fn close(&self, link: LinkHandle) {
        // Never gated: a suspend closes links through here.
        self.inner.close(link).await;
    }

    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }

    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.life
            .guard(self.inner.announce(app_data), || LinkError::Suspended)
            .await
    }

    fn state_dir(&self) -> Option<std::path::PathBuf> {
        self.inner.state_dir()
    }

    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }

    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
    }

    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> {
        self.inner.datagram_mtu(link)
    }

    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        if self.life.is_suspended() {
            return Err(DatagramError::Closed);
        }
        self.inner.try_send_datagram(link, bytes)
    }

    fn try_send_datagram_as(
        &self,
        link: LinkHandle,
        bytes: &[u8],
        kind: crate::mesh::link::DatagramKind,
    ) -> Result<u32, DatagramError> {
        if self.life.is_suspended() {
            return Err(DatagramError::Closed);
        }
        self.inner.try_send_datagram_as(link, bytes, kind)
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        self.inner.take_datagrams()
    }

    async fn open_stream(
        &self,
        link: LinkHandle,
        options: StreamOptions,
        meta: StreamMeta,
    ) -> Result<Box<dyn StreamOut>, StreamError> {
        // A suspended node opens nothing. A stream already open ends with
        // its link, which the suspend closes.
        self.life
            .guard(self.inner.open_stream(link, options, meta), || {
                StreamError::Closed
            })
            .await
    }

    fn set_stream_key(&self, link: LinkHandle, key: &[u8; 32]) -> Result<(), StreamError> {
        self.inner.set_stream_key(link, key)
    }

    fn take_streams(&self) -> Option<mpsc::Receiver<Box<dyn StreamIn>>> {
        self.inner.take_streams()
    }

    fn egress_age_ms(&self) -> Option<u64> {
        self.inner.egress_age_ms()
    }

    fn egress_lost(&self) -> EgressLost {
        self.inner.egress_lost()
    }

    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        self.inner
            .set_egress(rate_bps, floor_bps, media_age_bound_ms);
    }

    async fn propose_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.life
            .guard(self.inner.propose_direct(link), || LinkError::Suspended)
            .await
    }

    async fn answer_direct(&self, link: LinkHandle, answer: DirectAnswer) -> Result<(), LinkError> {
        self.life
            .guard(self.inner.answer_direct(link, answer), || {
                LinkError::Suspended
            })
            .await
    }

    async fn show_address(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.inner.show_address(link).await
    }

    async fn end_direct(&self, link: LinkHandle, answer: DirectAnswer) -> Result<(), LinkError> {
        self.inner.end_direct(link, answer).await
    }

    async fn retire_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.inner.retire_direct(link).await
    }

    fn set_escalation(&self, link: LinkHandle, allowed: bool) {
        self.inner.set_escalation(link, allowed);
    }

    fn set_upgrade_guard(&self, link: LinkHandle, on: bool) {
        self.inner.set_upgrade_guard(link, on);
    }

    fn link_profile(&self, link: LinkHandle) -> LinkProfile {
        self.inner.link_profile(link)
    }

    fn destination_for(&self, keys: &PeerKeys) -> Option<Destination> {
        self.inner.destination_for(keys)
    }

    fn hops_to(&self, destination: [u8; 16]) -> Option<u8> {
        self.inner.hops_to(destination)
    }

    fn path_of(&self, link: LinkHandle, peer: [u8; 16]) -> PathKind {
        self.inner.path_of(link, peer)
    }

    fn dials_direct(&self, destination: [u8; 16]) -> bool {
        self.inner.dials_direct(destination)
    }

    async fn suspend_transport(&self) {
        self.inner.suspend_transport().await;
    }

    async fn resume_transport(&self) {
        self.inner.resume_transport().await;
    }

    async fn network_changed(&self) -> Vec<LinkHandle> {
        self.inner.network_changed().await
    }
}

/// The receiver a task holds before the node gives it the real one: never
/// quiet (its sender is gone, which the helpers read as "not suspended").
#[must_use]
pub fn never_quiet() -> watch::Receiver<bool> {
    watch::channel(false).1
}

/// How far a parked interval is moved out: it can never fire while parked.
const PARKED_FOR: Duration = Duration::from_hours(24 * 365);

/// Wait for the next tick of `tick`, never while `quiet`: a suspended node has
/// no running timer. A tick that was armed when the suspend came is moved a
/// year out (an armed timer would otherwise fire once and wake the task for
/// nothing); on resume the interval restarts. Cancel-safe.
pub async fn tick_unless_quiet(tick: &mut tokio::time::Interval, quiet: &watch::Receiver<bool>) {
    let mut quiet = quiet.clone();
    loop {
        if *quiet.borrow_and_update() {
            tick.reset_after(PARKED_FOR);
            let _ = quiet.wait_for(|q| !*q).await;
            tick.reset();
            continue;
        }
        tokio::select! {
            _ = tick.tick() => return,
            r = quiet.changed() => {
                if r.is_err() {
                    tick.tick().await;
                    return;
                }
            }
        }
    }
}

/// `tokio::time::sleep(d)`, except that while `quiet` it parks with no timer
/// (the armed sleep is dropped, so it cannot fire) and returns when the node
/// resumes: a spurious wake the caller's loop absorbs, since it recomputes
/// what is due. Cancel-safe.
pub async fn sleep_unless_quiet(d: Duration, quiet: &watch::Receiver<bool>) {
    let mut quiet = quiet.clone();
    let mut sleep = Some(Box::pin(tokio::time::sleep(d)));
    loop {
        if *quiet.borrow_and_update() {
            // Dropping the armed sleep is what makes the park silent.
            drop(sleep.take());
            let _ = quiet.wait_for(|q| !*q).await;
            return;
        }
        let Some(armed) = sleep.as_mut() else { return };
        tokio::select! {
            () = armed => return,
            r = quiet.changed() => {
                if r.is_err() {
                    if let Some(armed) = sleep.take() {
                        armed.await;
                    }
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tier 0 sheds nothing; tier 1 holds announcing and strangers and
    /// lowers the page; tier 2 adds the bulk dials and the blob pulls.
    #[test]
    fn each_tier_sheds_exactly_its_documented_levers() {
        let t0 = ShedPlan::of(ServiceTier::FullOps);
        assert_eq!(
            t0,
            ShedPlan {
                announce_held: false,
                strangers_held: false,
                page_pause_ms: None,
                bulk_dials_held: false,
                blob_pulls_held: false
            }
        );
        let t1 = ShedPlan::of(ServiceTier::AudioAndFiles);
        assert_eq!(
            t1,
            ShedPlan {
                announce_held: true,
                strangers_held: true,
                page_pause_ms: Some(250),
                bulk_dials_held: false,
                blob_pulls_held: false
            }
        );
        let t2 = ShedPlan::of(ServiceTier::ChatAndContacts);
        assert_eq!(
            t2,
            ShedPlan {
                announce_held: true,
                strangers_held: true,
                page_pause_ms: Some(1_000),
                bulk_dials_held: true,
                blob_pulls_held: true
            }
        );
    }

    /// Catches a wrapper that drops a layer's streams: every node's layer is
    /// behind this gate, so a method it does not pass on does not exist for
    /// the node. Suspended, it opens none.
    #[tokio::test]
    async fn the_gate_passes_streams_on_and_opens_none_while_suspended() {
        use crate::mesh::link::mem::MemNet;
        use crate::mesh::link::StreamOptions;

        let net = MemNet::new(1);
        let (a, b) = (net.node([1; 16]), net.node([2; 16]));
        let life = Arc::new(Lifecycle::default());
        let guarded = GuardedLayer {
            inner: a,
            life: Arc::clone(&life),
        };
        let far = GuardedLayer {
            inner: b,
            life: Arc::new(Lifecycle::default()),
        };
        let mut incoming = far.take_streams().expect("the layer's streams");
        assert!(far.take_streams().is_none(), "taken once");
        let mut far_events = far.take_events().expect("the far end's events");
        let link = guarded
            .dial(&Destination { hash: [2; 16] })
            .await
            .expect("dial");

        let far_link = match far_events.recv().await {
            Some(crate::mesh::link::LinkEvent::Up { link, .. }) => link,
            other => panic!("Up at the far end: {other:?}"),
        };
        // The key passes the guard, as the stream does.
        guarded.set_stream_key(link, &[3; 32]).expect("the key");
        far.set_stream_key(far_link, &[3; 32]).expect("the key");

        let mut out = guarded
            .open_stream(
                link,
                StreamOptions::default(),
                crate::mesh::link::fixed_meta(b"meta"),
            )
            .await
            .expect("a stream through the gate");
        out.write(vec![5; 3]).await.expect("write");
        let mut got = incoming.recv().await.expect("the stream at the far end");
        assert_eq!(got.meta(), b"meta");
        assert_eq!(got.next().await, Ok(Some(vec![5; 3])));

        life.close_gate();
        assert_eq!(
            guarded
                .open_stream(
                    link,
                    StreamOptions::default(),
                    crate::mesh::link::fixed_meta(b"meta"),
                )
                .await
                .err(),
            Some(StreamError::Closed)
        );
        assert_eq!(net.streams_opened([1; 16]), 1);
    }

    /// Catches a lever that makes the same walk cost more: no tier makes a
    /// feed page smaller (a page has a fixed cost), and a shed tier waits
    /// between pages, longer at the deeper tier.
    #[test]
    fn a_shed_tier_waits_between_pages_and_never_shrinks_one() {
        assert_eq!(ShedPlan::of(ServiceTier::FullOps).page_pause_ms, None);
        let t1 = ShedPlan::of(ServiceTier::AudioAndFiles).page_pause_ms;
        let t2 = ShedPlan::of(ServiceTier::ChatAndContacts).page_pause_ms;
        assert!(t1.is_some_and(|ms| ms > 0));
        assert!(t2 > t1, "the deeper tier waits longer");
    }
}
