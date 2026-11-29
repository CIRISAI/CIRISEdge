//! CIRISEdge#805 item 4 — **the A/V plane on the live node.**
//!
//! # What was missing
//!
//! The A/V spine (`av_spine`, `realtime_av_*`) is complete over the
//! dispatcher's transport-blind seam, and its real-RNS half
//! (`LeviculumAvSender` / `LinkDataPump`) wants a leviculum node's
//! `EventReceiver`. A node that also replicates cannot hand one over: the
//! Reticulum transport's listener owns the only one, and every
//! `LinkDataReceived` / `MessageReceived` it sees goes to replication
//! and attribution. So a call could only run on a second node, beside the
//! one the federation knows — the mesh harness carried its media on the
//! Resource path through `Transport::send` instead.
//!
//! # The shape
//!
//! The transport owns an [`AvSink`] and demultiplexes A/V link data into
//! it on its own event loop, the same loop replication uses:
//!
//! ```text
//!   NodeEvent::{MessageReceived, LinkDataReceived}
//!     └─ the link's PLANE, fixed at establishment (FSD §3.5/§3.6)
//!          ├─ Identity | Scoped ─► reassemble ─► attribute ─► replication sink
//!          └─ Av ────────────────► attribute (#393, same gate) ─► AvSink
//!                                     ├─ link claimed (we dialled it) ─► its queue
//!                                     └─ first frame of a peer-opened link ─► AvArrival
//! ```
//!
//! **Which plane a link is on** is decided once, from the destination it
//! was dialled to: an address the `ScopeAddressTable` resolves into a
//! group in the [`crate::av_addressing::AV_STREAM_GROUP_PREFIX`]
//! namespace makes it an A/V link for life. Nothing in a frame chooses
//! its route, so an A/V frame cannot reach the replication router and a
//! replication frame cannot reach this sink: the event loop's dispatch is
//! a match on the plane, and the replication path's entry point takes a
//! plane type that has no A/V variant.
//!
//! **Attribution** runs the same `Rooted ∧ owns_key` + hybrid
//! transport-binding gate (CIRISEdge#393) as a replication frame, per
//! frame. An A/V frame from a link whose peer does not pass is dropped
//! and counted; there is no unattributed A/V path.
//!
//! **Backpressure** never reaches the event loop. Each link has a bounded
//! queue ([`AV_LINK_QUEUE_DEPTH`]) and a full queue drops the newest
//! frame — the A/V drop policy `LinkDataPump` already had, now one type
//! ([`AvLinkQueue`]) both use. The drop is counted, logged at DEBUG
//! (routine realtime churn, CIRISEdge#460), and reported to the consumer
//! with the next frame so its hop counter skips past it rather than
//! desyncing ([`crate::transport::realtime_av_dispatcher::InboundWireFrame`]).
//! The sink's lock is a `std::sync::Mutex`, taken and released inside one
//! synchronous call: no guard exists across an `.await` (CIRISEdge#217).
//!
//! [`AV_LINK_QUEUE_DEPTH`]: crate::transport::realtime_av_runtime::AV_LINK_QUEUE_DEPTH

use std::collections::HashMap;
use std::sync::Mutex;

use leviculum_core::link::LinkId;
use tokio::sync::mpsc;

use crate::scope_addressing::InboundAddress;
use crate::transport::av_transit_handshake::LinkTransit;
use crate::transport::realtime_av_runtime::{
    AvLinkQueue, LeviculumAvSender, PumpReceiver, QueueOffer,
};
use crate::transport::SourceKeyId;

/// Bound on peer-opened A/V links waiting for the consumer to take them.
/// A link that finds this full is not admitted on that frame; its next
/// frame tries again.
pub const AV_ARRIVALS_DEPTH: usize = 64;

/// An A/V link a PEER opened to one of this node's A/V addresses, handed
/// to the consumer once the link is keyed (its transit KEX answered by the
/// link layer, CC 5.3.3.5 E1) and attributed, or on its first attributed
/// frame.
///
/// Carries both halves of the link: the inbound queue (already holding
/// that first frame) and a sender, because the far end of a peer-dialled
/// link is often where this node must push — a subscriber dials its
/// relay, and the relay fans the stream out on the subscriber's link.
pub struct AvArrival {
    /// The link (leviculum's 16-byte truncated hash).
    pub link_id: [u8; 16],
    /// The peer the link is attributed to — through the #393 gate.
    pub peer: SourceKeyId,
    /// The A/V address the peer dialled: its group names the stream, its
    /// member is this node. `None` only when that address was sealed out of
    /// the table before the link's first frame (a live link outlives its
    /// epoch's window by design); the link is on the A/V plane either way.
    pub address: Option<InboundAddress>,
    /// The link's inbound frames.
    pub inbound: PumpReceiver,
    /// A sender on the same link.
    pub sender: LeviculumAvSender,
}

/// An A/V link THIS node dialled ([`ReticulumTransport::open_av_link`]):
/// both halves, held for the call.
///
/// [`ReticulumTransport::open_av_link`]: crate::transport::reticulum::ReticulumTransport::open_av_link
pub struct AvLink {
    /// The link (leviculum's 16-byte truncated hash).
    pub link_id: [u8; 16],
    /// The peer it was dialled to.
    pub peer: String,
    /// Frames the peer sends back on the link, through the #393 gate.
    pub inbound: PumpReceiver,
    /// The Channel-path sender.
    pub sender: LeviculumAvSender,
    /// CIRISEdge#805 — the LINK's transit keys, from the handshake this node
    /// sent as the link's first message (this node dialled, so it is the
    /// INITIATOR; CC 5.3.3.5 E1, one KEX per link): seal what it sends with
    /// [`LinkTransit::seal_key`], open what the peer sends back with
    /// [`LinkTransit::open_key`].
    pub transit: LinkTransit,
}

/// A peer-opened A/V link accepted by
/// [`ReticulumTransport::accept_av_arrival`]: the link layer answered its
/// transit KEX (CC 5.3.3.5 E1), its claim matched the link's attributed peer,
/// and `transit` holds this node's RESPONDER keys for the link.
///
/// [`ReticulumTransport::accept_av_arrival`]: crate::transport::reticulum::ReticulumTransport::accept_av_arrival
#[derive(Debug)]
pub struct AcceptedAvArrival {
    /// The link, its inbound queue past the handshake, and its sender.
    pub arrival: AvArrival,
    /// The hop's transit keys, as the responder.
    pub transit: LinkTransit,
}

impl std::fmt::Debug for AvLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvLink")
            .field("link_id", &hex::encode(self.link_id))
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AvArrival {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvArrival")
            .field("link_id", &hex::encode(self.link_id))
            .field("peer", &self.peer.as_str())
            .field(
                "group",
                &self
                    .address
                    .as_ref()
                    .map(|a| a.group().group_id().to_owned()),
            )
            .field("epoch", &self.address.as_ref().map(InboundAddress::epoch))
            .finish_non_exhaustive()
    }
}

/// What [`AvSink::deliver`] did with one frame. Every arm is named, and
/// the caller counts each one (CIRISEdge#425).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AvDelivery {
    /// Queued on a claimed or already-arrived link.
    Queued,
    /// The first frame of a peer-opened link: the link was handed to the
    /// consumer as an [`AvArrival`] with this frame queued.
    Arrived,
    /// The link's consumer is a full queue behind; dropped.
    DroppedFull,
    /// The link's consumer dropped its receiver; dropped. The link stays
    /// recorded (a tombstone) until it closes, so its later frames are
    /// `ConsumerGone` too and it is never re-admitted as a fresh arrival.
    ConsumerGone,
    /// A peer-opened link found the arrivals queue FULL: the consumer is
    /// [`AV_ARRIVALS_DEPTH`] links behind. Dropped, and remembered for the
    /// link, so the frame that does arrive reports it
    /// (`InboundWireFrame::dropped_before`) and the hop resyncs past it.
    ArrivalsFull,
    /// A peer-opened link and no consumer will ever take it (the arrivals
    /// receiver was never taken, or was dropped); dropped.
    NoConsumer,
}

/// Bound on links remembered as "dropped before arrival" while the arrivals
/// queue is full: leviculum's own link cap, so the map can never outgrow the
/// links that could be sending. Past it a link's pre-arrival drops are still
/// counted on the ledger but not gap-reported.
pub const AV_PENDING_ARRIVAL_LINKS_MAX: usize = 1024;

/// The transport's A/V sink. See the module docs.
pub struct AvSink {
    links: Mutex<SinkLinks>,
    /// Test seam — datagrams still to lose on arrival, as the wire would
    /// (leviculum#102). 0 in production.
    lose_datagrams: std::sync::atomic::AtomicU64,
    /// Test seam — microseconds the event loop spends before it handles each
    /// arriving datagram: a receiver whose event loop is loaded (another
    /// build on the box, a slow phone). 0 in production.
    datagram_handling_delay_us: std::sync::atomic::AtomicU64,
    /// Test seam — `(every, hold, next)`: the event loop holds one event for
    /// `hold` every `every` (a starved host). `None` in production.
    loop_hold:
        std::sync::Mutex<Option<(std::time::Duration, std::time::Duration, std::time::Instant)>>,
    arrivals_tx: mpsc::Sender<AvArrival>,
    arrivals_rx: Mutex<Option<mpsc::Receiver<AvArrival>>>,
    /// Test seam — `(lag, links)`: an A/V link a peer dialled after the seam
    /// was set reads as unattributed for `lag` from its establishment (the
    /// responder's binding landing after the dialler's keying). `None` in
    /// production.
    attribution_lag: AttributionLag,
    /// The per-link attribution verdicts the event loop serves from.
    verdicts: crate::transport::av_attribution::AvVerdicts,
}

type AttributionLag = Mutex<Option<(std::time::Duration, HashMap<LinkId, std::time::Instant>)>>;

/// The sink's per-link state, under ONE lock so a link moves from "dropped
/// before arrival" to "arrived" atomically.
#[derive(Default)]
struct SinkLinks {
    /// Links with a consumer: claimed (we dialled) or arrived.
    queues: HashMap<LinkId, AvLinkQueue>,
    /// Peer-opened links not yet handed over, and how many of their frames
    /// were dropped because the arrivals queue was full.
    dropped_before_arrival: HashMap<LinkId, u64>,
    /// leviculum#102 — the newest datagram sequence number seen per A/V link.
    datagram_highest: HashMap<LinkId, u32>,
}

/// leviculum#102 — where a datagram's sequence number puts it on its link
/// ([`AvSink::order_datagram`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatagramOrder {
    /// The next one (or the link's first): deliver it.
    Next,
    /// This many sequence numbers were skipped before it (lost or shed on
    /// the way): reported to the hop counter, then deliver it.
    Gap(u64),
    /// At or behind the newest already seen: the hop counter is past it.
    Behind,
}

/// Largest forward jump in a datagram sequence read as loss rather than as a
/// stale datagram from before a wrap (RFC 1982 serial arithmetic: half the
/// `u32` space).
const DATAGRAM_SERIAL_HALF: u32 = 1 << 31;

impl SinkLinks {
    /// `n` frames of `link_id` lost before the sink: reported with the link's
    /// next queued frame, or carried to its first when it has no consumer yet.
    fn note_dropped(&mut self, link_id: LinkId, n: u64) {
        if let Some(queue) = self.queues.get_mut(&link_id) {
            queue.note_dropped_n(n);
            return;
        }
        let tracked = self.dropped_before_arrival.len();
        match self.dropped_before_arrival.get_mut(&link_id) {
            Some(d) => *d = d.saturating_add(n),
            None if tracked < AV_PENDING_ARRIVAL_LINKS_MAX => {
                self.dropped_before_arrival.insert(link_id, n);
            }
            None => {}
        }
    }
}

impl Default for AvSink {
    fn default() -> Self {
        Self::new()
    }
}

impl AvSink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        let (arrivals_tx, arrivals_rx) = mpsc::channel(AV_ARRIVALS_DEPTH);
        Self {
            links: Mutex::new(SinkLinks::default()),
            lose_datagrams: std::sync::atomic::AtomicU64::new(0),
            datagram_handling_delay_us: std::sync::atomic::AtomicU64::new(0),
            loop_hold: std::sync::Mutex::new(None),
            arrivals_tx,
            arrivals_rx: Mutex::new(Some(arrivals_rx)),
            attribution_lag: Mutex::new(None),
            verdicts: crate::transport::av_attribution::AvVerdicts::default(),
        }
    }

    /// The per-link attribution verdicts
    /// ([`crate::transport::av_attribution`]).
    pub(crate) fn verdicts(&self) -> &crate::transport::av_attribution::AvVerdicts {
        &self.verdicts
    }

    /// Test seam — every A/V link a peer dials from now on reads as
    /// unattributed for `lag` after it is established (`Duration::ZERO`
    /// ends it).
    pub(crate) fn set_attribution_lag(&self, lag: std::time::Duration) {
        *self
            .attribution_lag
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (!lag.is_zero()).then(|| (lag, HashMap::new()));
    }

    /// Test seam — a peer-dialled A/V link was established now
    /// ([`Self::set_attribution_lag`]).
    pub(crate) fn note_link_for_attribution_lag(&self, link_id: LinkId) {
        if let Some((_, links)) = self
            .attribution_lag
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            links.insert(link_id, std::time::Instant::now());
        }
    }

    /// Test seam — whether `link_id` still reads as unattributed
    /// ([`Self::set_attribution_lag`]). Always `false` in production.
    pub(crate) fn attribution_lagging(&self, link_id: LinkId) -> bool {
        self.attribution_lag
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|(lag, links)| links.get(&link_id).map(|at| at.elapsed() < *lag))
            .unwrap_or(false)
    }

    /// Take the receiver of peer-opened A/V links. Once: the A/V plane has
    /// one consumer per node, as replication has one inbound sink.
    pub fn take_arrivals(&self) -> Option<mpsc::Receiver<AvArrival>> {
        self.arrivals_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Register the inbound queue of a link THIS node dialled, before any
    /// frame can arrive on it.
    pub(crate) fn claim(&self, link_id: LinkId) -> PumpReceiver {
        let (queue, rx) = AvLinkQueue::new(link_id);
        self.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queues
            .insert(link_id, queue);
        rx
    }

    /// Route one attributed frame. Never awaits.
    ///
    /// `arrival` builds the hand-off for a link no consumer holds yet —
    /// called at most once per call, and only on that branch.
    ///
    /// CC 5.3.3.5 E1 — `bytes` is `None` when a peer-dialled link has just
    /// been keyed: the link is handed over with an empty queue (a link
    /// already held is left as it is).
    pub(crate) fn deliver(
        &self,
        link_id: LinkId,
        bytes: Option<Vec<u8>>,
        arrival: impl FnOnce(PumpReceiver) -> AvArrival,
    ) -> AvDelivery {
        let mut links = self
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(queue) = links.queues.get_mut(&link_id) {
            let Some(bytes) = bytes else {
                return AvDelivery::Queued;
            };
            return match queue.offer(bytes) {
                QueueOffer::Queued => AvDelivery::Queued,
                QueueOffer::DroppedFull => AvDelivery::DroppedFull,
                // The queue entry STAYS: it is the record that this link
                // was claimed or arrived. Removing it would send the next
                // frame down the unclaimed-link branch and re-surface the
                // link as a fresh `AvArrival` — a rejected peer link
                // reappearing, or a link THIS node dialled presented as
                // peer-opened (Codex on #813). `forget` drops it at
                // `LinkClosed`, which bounds the map by the live links.
                QueueOffer::ConsumerGone => AvDelivery::ConsumerGone,
            };
        }
        // A peer-opened link's first deliverable frame: it carries every frame
        // of this link dropped while the arrivals queue was full, so the
        // consumer's hop counter starts past them.
        let dropped = links
            .dropped_before_arrival
            .get(&link_id)
            .copied()
            .unwrap_or(0);
        let (mut queue, rx) = AvLinkQueue::with_dropped(link_id, dropped);
        // A fresh queue has room; this cannot be refused.
        if let Some(bytes) = bytes {
            let _first = queue.offer(bytes);
        }
        match self.arrivals_tx.try_send(arrival(rx)) {
            Ok(()) => {
                links.dropped_before_arrival.remove(&link_id);
                links.queues.insert(link_id, queue);
                AvDelivery::Arrived
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let tracked = links.dropped_before_arrival.len();
                match links.dropped_before_arrival.get_mut(&link_id) {
                    Some(n) => *n = n.saturating_add(1),
                    None if tracked < AV_PENDING_ARRIVAL_LINKS_MAX => {
                        links.dropped_before_arrival.insert(link_id, 1);
                    }
                    None => {}
                }
                AvDelivery::ArrivalsFull
            }
            Err(mpsc::error::TrySendError::Closed(_)) => AvDelivery::NoConsumer,
        }
    }

    /// Record a frame dropped on `link_id` BEFORE it reached the sink — the
    /// #393 gate refused it (Codex on #813). The binding cache may hold a stale
    /// refusal for seconds, which at frame cadence is far past the resync
    /// slack; counted here, the gap is reported with the link's next
    /// delivered frame and the hop counter skips past it. A link with no
    /// consumer yet carries it to its first frame, as an arrivals-full drop
    /// does. Never awaits.
    pub(crate) fn note_dropped_before_sink(&self, link_id: LinkId) {
        self.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note_dropped(link_id, 1);
    }

    /// Test seam — lose the next `n` datagrams that arrive, as a shed or a
    /// lossy path would: numbered by the sender, never seen here.
    pub(crate) fn lose_next_datagrams(&self, n: u64) {
        self.lose_datagrams
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test seam — the event loop takes `delay` before it handles each
    /// arriving datagram, so it drains leviculum's data plane slower than a
    /// loopback link fills it (`Duration::ZERO` ends it).
    pub(crate) fn set_datagram_handling_delay(&self, delay: std::time::Duration) {
        self.datagram_handling_delay_us.store(
            u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Test seam — hold the event loop for `hold` every `every`
    /// (`every` zero ends it).
    pub(crate) fn set_loop_hold(&self, every: std::time::Duration, hold: std::time::Duration) {
        *self
            .loop_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (!every.is_zero()).then(|| (every, hold, std::time::Instant::now() + every));
    }

    /// Test seam — the hold due now, if any ([`Self::set_loop_hold`]).
    pub(crate) fn take_loop_hold(&self) -> Option<std::time::Duration> {
        let mut h = self
            .loop_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (every, hold, next) = (*h)?;
        let now = std::time::Instant::now();
        if now < next {
            return None;
        }
        *h = Some((every, hold, now + every));
        Some(hold)
    }

    /// Test seam — the delay [`Self::set_datagram_handling_delay`] set, if any.
    pub(crate) fn datagram_handling_delay(&self) -> Option<std::time::Duration> {
        match self
            .datagram_handling_delay_us
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            0 => None,
            us => Some(std::time::Duration::from_micros(us)),
        }
    }

    /// Test seam — whether to lose this arriving datagram ([`Self::lose_next_datagrams`]).
    pub(crate) fn take_datagram_loss(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.lose_datagrams
            .fetch_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    /// leviculum#102 — place one datagram on its link by its sequence number,
    /// and report a gap before it to the link's hop counter.
    ///
    /// Every media frame on a datagram leg rides a datagram and every
    /// datagram is a media frame (`MediaTtl::set_datagrams` is one-way), so
    /// the sender's hop counter and leviculum's sequence advance together: a
    /// gap of `n` is exactly `n` frames the consumer will never see, counted
    /// like a drop below the sink ([`Self::note_dropped_before_sink`]). A
    /// datagram at or behind the newest is [`DatagramOrder::Behind`]: its hop
    /// counter is already spent, so it could never open. Never awaits.
    pub(crate) fn order_datagram(&self, link_id: LinkId, sequence: u32) -> DatagramOrder {
        let mut links = self
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let order = match links.datagram_highest.get(&link_id).copied() {
            None => DatagramOrder::Next,
            Some(highest) => {
                let ahead = sequence.wrapping_sub(highest);
                if ahead == 0 || ahead >= DATAGRAM_SERIAL_HALF {
                    DatagramOrder::Behind
                } else if ahead == 1 {
                    DatagramOrder::Next
                } else {
                    DatagramOrder::Gap(u64::from(ahead - 1))
                }
            }
        };
        if order == DatagramOrder::Behind {
            return order;
        }
        // Bounded by the links that could be sending, as the arrival map is.
        if links.datagram_highest.contains_key(&link_id)
            || links.datagram_highest.len() < AV_PENDING_ARRIVAL_LINKS_MAX
        {
            links.datagram_highest.insert(link_id, sequence);
        }
        if let DatagramOrder::Gap(lost) = order {
            links.note_dropped(link_id, lost);
        }
        order
    }

    /// Forget a closed link: its consumer's receiver then reports the link
    /// closed instead of waiting forever.
    pub(crate) fn forget(&self, link_id: &LinkId) {
        let mut links = self
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        links.queues.remove(link_id);
        links.dropped_before_arrival.remove(link_id);
        links.datagram_highest.remove(link_id);
        drop(links);
        self.verdicts.forget(link_id);
    }

    /// leviculum#102 — the A/V links the sink routes for (claimed or
    /// arrived): the links whose datagram counters the transport folds.
    pub(crate) fn link_ids(&self) -> Vec<LinkId> {
        self.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queues
            .keys()
            .copied()
            .collect()
    }

    /// Links the sink currently routes for (tests + diagnostics).
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queues
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::realtime_av_dispatcher::AvLinkReceiver;

    fn link(n: u8) -> LinkId {
        LinkId::new([n; 16])
    }

    /// leviculum#102 — a datagram's sequence number places it: the next one
    /// passes, a gap reaches the hop counter with the next queued frame, one
    /// overtaken is behind, and the serial arithmetic holds across the wrap.
    #[tokio::test]
    async fn datagram_sequence_gaps_reach_the_hop_and_stale_ones_are_behind() {
        let sink = AvSink::new();
        let rx = sink.claim(link(7));
        let deliver = |b: u8| {
            assert_eq!(
                sink.deliver(link(7), Some(vec![b]), |_| unreachable!("claimed")),
                AvDelivery::Queued
            );
        };
        assert_eq!(sink.order_datagram(link(7), 10), DatagramOrder::Next);
        deliver(10);
        assert_eq!(sink.order_datagram(link(7), 11), DatagramOrder::Next);
        deliver(11);
        // 12, 13 and 14 lost on the wire.
        assert_eq!(sink.order_datagram(link(7), 15), DatagramOrder::Gap(3));
        deliver(15);
        // 13 arrives late: behind, and it moves nothing.
        assert_eq!(sink.order_datagram(link(7), 13), DatagramOrder::Behind);
        assert_eq!(sink.order_datagram(link(7), 15), DatagramOrder::Behind);
        assert_eq!(sink.order_datagram(link(7), 16), DatagramOrder::Next);
        deliver(16);
        let got: Vec<(u8, u64)> = {
            let mut v = Vec::new();
            for _ in 0..4 {
                let f = rx.recv_frame().await.expect("frame");
                v.push((f.bytes[0], f.dropped_before));
            }
            v
        };
        assert_eq!(got, vec![(10, 0), (11, 0), (15, 3), (16, 0)]);
        // Across the u32 wrap.
        assert_eq!(
            sink.order_datagram(link(8), u32::MAX - 1),
            DatagramOrder::Next
        );
        assert_eq!(sink.order_datagram(link(8), 1), DatagramOrder::Gap(2));
        assert_eq!(
            sink.order_datagram(link(8), u32::MAX),
            DatagramOrder::Behind
        );
        // A closed link starts over.
        sink.forget(&link(8));
        assert_eq!(sink.order_datagram(link(8), 0), DatagramOrder::Next);
    }

    #[tokio::test]
    async fn a_claimed_link_queues_in_order() {
        let sink = AvSink::new();
        let rx = sink.claim(link(1));
        for i in 0..3u8 {
            let d = sink.deliver(link(1), Some(vec![i]), |_| unreachable!("claimed link"));
            assert_eq!(d, AvDelivery::Queued);
        }
        for i in 0..3u8 {
            let f = rx.recv_frame().await.expect("frame");
            assert_eq!(f.bytes, vec![i]);
            assert_eq!(f.dropped_before, 0);
        }
    }

    /// The never-block policy: a consumer a full queue behind loses the
    /// NEWEST frames, `deliver` returns at once, and the next frame that
    /// is queued carries the count so the hop counter can skip past it.
    #[tokio::test]
    async fn overflow_drops_newest_without_blocking_and_reports_the_gap() {
        use crate::transport::realtime_av_runtime::AV_LINK_QUEUE_DEPTH;
        let sink = AvSink::new();
        let rx = sink.claim(link(2));
        for i in 0..AV_LINK_QUEUE_DEPTH {
            assert_eq!(
                sink.deliver(link(2), Some(i.to_be_bytes().to_vec()), |_| unreachable!()),
                AvDelivery::Queued
            );
        }
        for _ in 0..5 {
            assert_eq!(
                sink.deliver(link(2), Some(b"over".to_vec()), |_| unreachable!()),
                AvDelivery::DroppedFull
            );
        }
        // Drain one, then the next delivered frame carries the gap.
        let _ = rx.recv_frame().await.expect("first");
        assert_eq!(
            sink.deliver(link(2), Some(b"after".to_vec()), |_| unreachable!()),
            AvDelivery::Queued
        );
        let mut last = None;
        for _ in 0..AV_LINK_QUEUE_DEPTH {
            last = Some(rx.recv_frame().await.expect("frame"));
        }
        let last = last.expect("drained");
        assert_eq!(last.bytes, b"after");
        assert_eq!(
            last.dropped_before, 5,
            "the five dropped frames are reported"
        );
    }

    /// 45.2.0 — a control frame is never shed with media: with the media
    /// queue full, an ALM C3 frame is still queued and is the next frame
    /// the consumer takes, ahead of the media waiting. Mutation (one queue
    /// for both): it was dropped as the newest frame, and a listener behind
    /// a media flood lost answers the transport had delivered.
    #[tokio::test]
    async fn a_control_frame_is_never_shed_with_media_and_goes_first() {
        use crate::transport::realtime_av_alm::controller::wire::{encode_caps, is_control_frame};
        use crate::transport::realtime_av_runtime::AV_LINK_QUEUE_DEPTH;
        let sink = AvSink::new();
        let rx = sink.claim(link(3));
        for i in 0..=AV_LINK_QUEUE_DEPTH {
            let _ = sink.deliver(link(3), Some(i.to_be_bytes().to_vec()), |_| unreachable!());
        }
        let control = encode_caps(1);
        assert!(is_control_frame(&control));
        assert_eq!(
            sink.deliver(link(3), Some(control.clone()), |_| unreachable!()),
            AvDelivery::Queued,
            "queued though the media queue is full"
        );
        let first = rx.recv_frame().await.expect("frame");
        assert_eq!(first.bytes, control, "the control frame is taken first");
    }

    fn test_node() -> std::sync::Arc<leviculum_std::driver::ReticulumNode> {
        let mut priv_bytes = [0u8; 64];
        for (i, b) in priv_bytes.iter_mut().enumerate() {
            *b = u8::try_from(i)
                .expect("index < 64")
                .wrapping_mul(29)
                .wrapping_add(3);
        }
        let identity =
            leviculum_core::Identity::from_private_key_bytes(&priv_bytes).expect("identity");
        let storage =
            std::env::temp_dir().join(format!("ciris-edge-av-sink-test-{}", uuid::Uuid::new_v4()));
        std::sync::Arc::new(
            leviculum_std::driver::ReticulumNodeBuilder::new()
                .identity(identity)
                .storage_path(storage)
                .build_sync()
                .expect("test node"),
        )
    }

    fn test_seals() -> std::sync::Arc<crate::transport::link_seal::LinkSeals> {
        std::sync::Arc::new(crate::transport::link_seal::LinkSeals::new(
            crate::transport::transit_kex_custody::TransitKexSecret::from_root_seed(&[9; 64])
                .expect("transit secret"),
            "av-sink-test",
        ))
    }

    fn av_address() -> InboundAddress {
        use crate::scope_addressing::{ScopeAddressTable, ScopePrivacyDeriver};
        let table = ScopeAddressTable::new(std::sync::Arc::new(ScopePrivacyDeriver));
        let group = crate::av_addressing::stream_group_id(crate::transport::realtime_av::StreamId(
            [0x5a; 32],
        ));
        table
            .install_group(
                &crate::CohortScope::SelfOnly,
                &group,
                1,
                &[0x42; 32],
                &["me", "peer"],
            )
            .expect("install");
        let me = table
            .send_address(&crate::CohortScope::SelfOnly, &group, "me")
            .expect("address");
        table.accepts_inbound(me.as_bytes()).expect("reverse index")
    }

    /// A peer-opened link is handed to the consumer ONCE, with its first
    /// frame already queued; later frames queue on the same receiver.
    #[tokio::test]
    async fn a_peer_opened_link_arrives_once_then_queues() {
        let node = test_node();
        let sink = AvSink::new();
        let mut arrivals = sink.take_arrivals().expect("arrivals");
        assert!(sink.take_arrivals().is_none(), "one consumer per node");
        let arrive = |rx: PumpReceiver| AvArrival {
            link_id: link(3).into_bytes(),
            peer: SourceKeyId::transport_authenticated("peer"),
            address: Some(av_address()),
            inbound: rx,
            sender: LeviculumAvSender::new(std::sync::Arc::clone(&node), link(3), test_seals()),
        };
        assert_eq!(
            sink.deliver(link(3), Some(b"first".to_vec()), arrive),
            AvDelivery::Arrived
        );
        assert_eq!(
            sink.deliver(link(3), Some(b"second".to_vec()), |_| unreachable!(
                "arrived once"
            )),
            AvDelivery::Queued
        );
        let arrival = arrivals.recv().await.expect("arrival");
        assert_eq!(arrival.peer.as_str(), "peer");
        let address = arrival.address.as_ref().expect("address");
        assert!(crate::av_addressing::is_av_stream_group(
            address.group().group_id()
        ));
        assert_eq!(arrival.inbound.recv().await.expect("first"), b"first");
        assert_eq!(arrival.inbound.recv().await.expect("second"), b"second");
    }

    /// With nobody to take a peer-opened link, its frame is `NoConsumer` —
    /// named and counted by the caller — and nothing is registered.
    #[tokio::test]
    async fn a_peer_opened_link_with_no_consumer_is_named() {
        let node = test_node();
        let sink = AvSink::new();
        drop(sink.take_arrivals());
        let d = sink.deliver(link(5), Some(b"x".to_vec()), |rx| AvArrival {
            link_id: link(5).into_bytes(),
            peer: SourceKeyId::transport_authenticated("peer"),
            address: Some(av_address()),
            inbound: rx,
            sender: LeviculumAvSender::new(std::sync::Arc::clone(&node), link(5), test_seals()),
        });
        assert_eq!(d, AvDelivery::NoConsumer);
        assert_eq!(sink.link_count(), 0);
    }

    /// The review's ask (#813): a peer-opened link whose frames find the
    /// arrivals queue FULL is dropped by name (`ArrivalsFull`), the drops are
    /// remembered for that link, and its first delivered frame reports them —
    /// so a real subscriber's hop counter resyncs past them and opens it.
    #[tokio::test]
    async fn an_arrivals_full_drop_is_named_and_the_hop_resyncs() {
        use crate::transport::realtime_av::{
            seal_av_inner, seal_av_outer, ChunkLayer, ChunkSeq, Epoch, EpochDek, StreamId,
            CODEC_OPAQUE,
        };
        use crate::transport::realtime_av_dispatcher::{
            AvDispatcher, AvDispatcherConfig, AvInboundLink, AvRole,
        };
        let node = test_node();
        let sink = AvSink::new();
        let mut arrivals = sink.take_arrivals().expect("arrivals");
        let arrive = |id: LinkId| {
            let node = std::sync::Arc::clone(&node);
            move |rx: PumpReceiver| AvArrival {
                link_id: id.into_bytes(),
                peer: SourceKeyId::transport_authenticated("peer"),
                address: Some(av_address()),
                inbound: rx,
                sender: LeviculumAvSender::new(node, id, test_seals()),
            }
        };
        // Fill the arrivals queue with links nobody has taken yet.
        for n in 0..AV_ARRIVALS_DEPTH {
            let mut bytes = [0x10u8; 16];
            bytes[1] = u8::try_from(n).expect("< 256");
            let id = LinkId::new(bytes);
            assert_eq!(
                sink.deliver(id, Some(b"f".to_vec()), arrive(id)),
                AvDelivery::Arrived
            );
        }
        // The link under test: its hop's frames at link_seq 0, 1 and 2.
        let dek = EpochDek::from_bytes([0x66; 32]);
        let transit = [0x77u8; 32];
        let wire = |seq: u64| {
            let inner = seal_av_inner(
                &[0x5a; 24],
                &dek,
                StreamId([3; 32]),
                Epoch(1),
                ChunkSeq(seq),
                CODEC_OPAQUE,
                ChunkLayer::BASE,
            )
            .expect("inner");
            seal_av_outer(&inner, &transit, b"hop", seq)
                .expect("outer")
                .to_bytes()
        };
        let x = link(0xEE);
        // More drops than the resync slack reaches: only the gap report can
        // bring the hop back.
        let drops = crate::transport::realtime_av_dispatcher::HOP_COUNTER_RESYNC_SLACK + 4;
        for seq in 0..drops {
            assert_eq!(
                sink.deliver(x, Some(wire(seq)), arrive(x)),
                AvDelivery::ArrivalsFull,
                "frame {seq} finds the arrivals queue full"
            );
        }
        assert_eq!(
            sink.link_count(),
            AV_ARRIVALS_DEPTH,
            "x is not registered yet"
        );
        // The consumer takes one link; x's next frame arrives.
        let _first = arrivals.recv().await.expect("one arrival");
        assert_eq!(
            sink.deliver(x, Some(wire(drops)), arrive(x)),
            AvDelivery::Arrived
        );
        let mut x_arrival = None;
        while let Ok(a) = arrivals.try_recv() {
            if a.link_id == x.into_bytes() {
                x_arrival = Some(a);
            }
        }
        let x_arrival = x_arrival.expect("x arrived");
        // A real subscriber on x's inbound: the first frame reports the drops,
        // so the hop counter starts past them and the frame opens.
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: StreamId([3; 32]),
            local_role: AvRole::Subscriber,
            epoch_dek: Some([0x66; 32]),
            initial_subscribers: vec![],
            inbound_links: vec![AvInboundLink {
                transit_key: transit,
                link_id: b"hop".to_vec(),
                inbound_recv: Box::new(x_arrival.inbound),
            }],
        })
        .expect("subscriber");
        let mut out = d.spawn_subscriber_loop();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
            .await
            .expect("in time")
            .expect("opened");
        assert_eq!(
            got.chunk_seq,
            ChunkSeq(drops),
            "the hop resynced past the drops"
        );
    }

    /// Codex on #813: a link whose consumer is gone is never re-admitted as
    /// a fresh arrival — neither a peer-opened link whose arrival was dropped,
    /// nor a link THIS node dialled and whose inbound half it dropped.
    #[tokio::test]
    async fn a_link_whose_consumer_is_gone_never_arrives_again() {
        let node = test_node();
        let sink = AvSink::new();
        let mut arrivals = sink.take_arrivals().expect("arrivals");
        let arrive = |id: LinkId| {
            let node = std::sync::Arc::clone(&node);
            move |rx: PumpReceiver| AvArrival {
                link_id: id.into_bytes(),
                peer: SourceKeyId::transport_authenticated("peer"),
                address: Some(av_address()),
                inbound: rx,
                sender: LeviculumAvSender::new(node, id, test_seals()),
            }
        };

        // A link we dialled, whose unused inbound half the caller dropped.
        let dialled = link(0x31);
        drop(sink.claim(dialled));
        for _ in 0..3 {
            assert_eq!(
                sink.deliver(dialled, Some(b"reverse".to_vec()), arrive(dialled)),
                AvDelivery::ConsumerGone
            );
        }

        // A peer-opened link the consumer took and then rejected.
        let peer = link(0x32);
        assert_eq!(
            sink.deliver(peer, Some(b"first".to_vec()), arrive(peer)),
            AvDelivery::Arrived
        );
        drop(arrivals.recv().await.expect("the one arrival"));
        for _ in 0..3 {
            assert_eq!(
                sink.deliver(peer, Some(b"again".to_vec()), arrive(peer)),
                AvDelivery::ConsumerGone
            );
        }

        assert!(
            arrivals.try_recv().is_err(),
            "neither link was surfaced again as a fresh arrival"
        );
        // Closing the links is what clears the record.
        sink.forget(&dialled);
        sink.forget(&peer);
        assert_eq!(sink.link_count(), 0);
    }

    /// Codex on #813: frames the #393 gate refuses while a binding is stale
    /// never reach the queue, so they must still be counted — or the first
    /// frame admitted after recovery is far past the slack and the hop never
    /// authenticates again. A stretch of gated frames (more than the slack)
    /// on a live hop, then recovery: a real subscriber opens the next frame.
    #[tokio::test]
    async fn frames_refused_by_the_gate_still_resync_the_hop() {
        use crate::transport::realtime_av::{
            seal_av_inner, seal_av_outer, ChunkLayer, ChunkSeq, Epoch, EpochDek, StreamId,
            CODEC_OPAQUE,
        };
        use crate::transport::realtime_av_dispatcher::{
            AvDispatcher, AvDispatcherConfig, AvInboundLink, AvRole, HOP_COUNTER_RESYNC_SLACK,
        };
        let dek = EpochDek::from_bytes([0x46; 32]);
        let transit = [0x47u8; 32];
        let wire = |seq: u64| {
            let inner = seal_av_inner(
                &[0x5a; 24],
                &dek,
                StreamId([4; 32]),
                Epoch(1),
                ChunkSeq(seq),
                CODEC_OPAQUE,
                ChunkLayer::BASE,
            )
            .expect("inner");
            seal_av_outer(&inner, &transit, b"hop", seq)
                .expect("outer")
                .to_bytes()
        };
        let sink = AvSink::new();
        let hop = link(0x44);
        let rx = sink.claim(hop);
        assert_eq!(
            sink.deliver(hop, Some(wire(0)), |_| unreachable!()),
            AvDelivery::Queued
        );
        // ~3 s at 15 fps — every one sent, every one refused at the gate.
        let gated = HOP_COUNTER_RESYNC_SLACK * 5 + 5;
        for _ in 0..gated {
            sink.note_dropped_before_sink(hop);
        }
        assert_eq!(
            sink.deliver(hop, Some(wire(1 + gated)), |_| unreachable!()),
            AvDelivery::Queued
        );
        let mut d = AvDispatcher::new(AvDispatcherConfig {
            stream_id: StreamId([4; 32]),
            local_role: AvRole::Subscriber,
            epoch_dek: Some([0x46; 32]),
            initial_subscribers: vec![],
            inbound_links: vec![AvInboundLink {
                transit_key: transit,
                link_id: b"hop".to_vec(),
                inbound_recv: Box::new(rx),
            }],
        })
        .expect("subscriber");
        let mut out = d.spawn_subscriber_loop();
        for want in [0, 1 + gated] {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), out.recv())
                .await
                .unwrap_or_else(|_| panic!("chunk {want}: the hop never re-authenticated"))
                .expect("opened");
            assert_eq!(got.chunk_seq, ChunkSeq(want));
        }
    }

    #[tokio::test]
    async fn forgetting_a_link_closes_its_consumer() {
        let sink = AvSink::new();
        let rx = sink.claim(link(4));
        sink.forget(&link(4));
        assert!(rx.recv_frame().await.is_err(), "closed link ⇒ recv error");
        assert_eq!(sink.link_count(), 0);
    }
}
