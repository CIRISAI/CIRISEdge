//! Tests of the direct-link wire. Run with `-- mesh::wire::direct`.
//!
//! Time is tokio's paused clock: `pass(ms)` moves it, and every sleep in the
//! task fires in order. The link layer is a recording fake.

use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use crate::mesh::link::{Destination, DirectFailure, LinkError};
use crate::mesh::path_events::PathEventKind;
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::{MayShow, PortError, WaitKind};

#[derive(Debug)]
struct TClock(tokio::time::Instant);

impl Clock for TClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> i64 {
        i64::try_from(self.now_ms()).unwrap_or(i64::MAX)
    }
}

struct Fake {
    calls: Mutex<Vec<String>>,
    path: Mutex<PathKind>,
    part: AtomicUsize,
    propose_fails: AtomicBool,
    not_yet_unsupported: AtomicBool,
}

impl Fake {
    fn log(&self, s: String) {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(s);
    }
}

#[async_trait]
impl LinkLayer for Fake {
    async fn dial(&self, _to: &Destination) -> Result<LinkHandle, LinkError> {
        Err(LinkError::Unreachable)
    }
    async fn send(&self, _link: LinkHandle, _bytes: Vec<u8>) -> Result<(), LinkError> {
        Ok(())
    }
    async fn close(&self, _link: LinkHandle) {}
    fn part_size(&self, _link: LinkHandle) -> usize {
        self.part.load(Ordering::Relaxed)
    }
    async fn announce(&self, _app_data: Vec<u8>) -> Result<(), LinkError> {
        Ok(())
    }
    fn own_destination(&self) -> [u8; 16] {
        [0; 16]
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        None
    }
    async fn propose_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.log(format!("propose {}", link.0));
        if self.propose_fails.load(Ordering::Relaxed) {
            return Err(LinkError::Layer("cooldown".into()));
        }
        Ok(())
    }
    async fn answer_direct(
        &self,
        link: LinkHandle,
        accept: crate::mesh::link::DirectAnswer,
    ) -> Result<(), LinkError> {
        if accept == crate::mesh::link::DirectAnswer::NotYet
            && self.not_yet_unsupported.load(Ordering::Relaxed)
        {
            return Err(LinkError::Unsupported);
        }
        let name = match accept {
            crate::mesh::link::DirectAnswer::Accept => "accept",
            crate::mesh::link::DirectAnswer::Reject => "reject",
            crate::mesh::link::DirectAnswer::NotYet => "not_yet",
        };
        self.log(format!("answer {} {name}", link.0));
        Ok(())
    }
    async fn show_address(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.log(format!("show {}", link.0));
        Ok(())
    }
    async fn end_direct(
        &self,
        link: LinkHandle,
        answer: crate::mesh::link::DirectAnswer,
    ) -> Result<(), LinkError> {
        self.log(format!("end {} {answer:?}", link.0));
        Ok(())
    }
    async fn retire_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        self.log(format!("retire {}", link.0));
        Ok(())
    }
    fn set_escalation(&self, link: LinkHandle, allowed: bool) {
        self.log(format!("escalation {} {allowed}", link.0));
    }
    fn set_upgrade_guard(&self, link: LinkHandle, on: bool) {
        self.log(format!("guard {} {on}", link.0));
    }
    fn path_of(&self, _link: LinkHandle, _peer: [u8; 16]) -> PathKind {
        *self
            .path
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A path event as the sink saw it: link, peer, what.
type Seen = (LinkHandle, Option<PeerRef>, PathEventKind);

struct Rig {
    wire: DirectWire,
    layer: Arc<Fake>,
    store: Arc<MemStore>,
    notices: mpsc::Receiver<DirectNotice>,
    counts: Arc<Mutex<Vec<&'static str>>>,
    events: Arc<Mutex<Vec<Seen>>>,
    _shutdown: watch::Sender<bool>,
}

const FWD: PathKind = PathKind::Forwarded { hops: 3 };
const DEST: [u8; 16] = [9; 16];

fn peer(n: u8) -> PeerRef {
    PeerRef::new(&format!("urn:test:peer:{n}"))
}

/// `peer(n)`, for a place where `peer` names something else.
fn peer_ref(n: u8) -> PeerRef {
    peer(n)
}

fn link(n: u64) -> LinkHandle {
    LinkHandle(n)
}

fn rig(core: DirectConfig, path: PathKind) -> Rig {
    let layer = Arc::new(Fake {
        calls: Mutex::new(Vec::new()),
        path: Mutex::new(path),
        part: AtomicUsize::new(1_321),
        propose_fails: AtomicBool::new(false),
        not_yet_unsupported: AtomicBool::new(false),
    });
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    let counts: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&counts);
    let count: CountFn = Arc::new(move |t| {
        sink.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(t);
    });
    let (notice_tx, notices) = mpsc::channel(64);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (wire, task) = DirectWire::new(
        DirectWireConfig { core, inbox: 64 },
        layer.clone(),
        store.clone(),
        Arc::new(TClock(tokio::time::Instant::now())),
        notice_tx,
        count,
        shutdown_rx,
    );
    let events: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let esink = Arc::clone(&events);
    let task = task.with_path_events(Arc::new(move |l, p, k| {
        esink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((l, p, k));
    }));
    tokio::spawn(task.run());
    Rig {
        wire,
        layer,
        store,
        notices,
        counts,
        events,
        _shutdown: shutdown_tx,
    }
}

impl Rig {
    fn calls(&self) -> Vec<String> {
        self.layer
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn count(&self, token: &str) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|t| **t == token)
            .count()
    }

    /// Every path event so far, oldest first.
    fn events(&self) -> Vec<Seen> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn kinds(&self) -> Vec<PathEventKind> {
        self.events().into_iter().map(|e| e.2).collect()
    }

    fn proposes(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.starts_with("propose"))
            .count()
    }

    fn notices(&mut self) -> Vec<DirectNotice> {
        let mut v = Vec::new();
        while let Ok(n) = self.notices.try_recv() {
            v.push(n);
        }
        v
    }

    /// An attributed initiator link that is proposed on (the store says Yes).
    async fn proposing(&self, l: u64) {
        self.store.set_may_show(peer(1), MayShow::Yes);
        self.wire.attributed(link(l), peer(1), true, Some(DEST));
        pass(10).await;
    }
}

async fn pass(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn requested(l: u64) -> LinkEvent {
    LinkEvent::DirectRequested { link: link(l) }
}

/// A request from an attributed peer with standing is accepted, with the
/// escalation and the upgrade guard set BEFORE the answer (`D8`, `D10`).
/// Catches an answer that races its own gate.
#[tokio::test(start_paused = true)]
async fn a_request_from_a_peer_with_standing_is_accepted_with_escalation_and_guard_set_first() {
    let r = rig(DirectConfig::default(), FWD);
    r.store.set_may_show(peer(1), MayShow::Yes);
    r.wire.attributed(link(1), peer(1), false, Some(DEST));
    pass(10).await;
    r.wire.link_event(requested(1));
    pass(10).await;
    assert_eq!(
        r.calls(),
        vec!["escalation 1 true", "guard 1 true", "answer 1 accept"]
    );
}

/// On an unattributed link the answer is "not yet" at once, and nothing is shown.
#[tokio::test(start_paused = true)]
async fn a_request_on_an_unattributed_link_is_answered_not_yet_at_once() {
    let r = rig(DirectConfig::default(), FWD);
    r.wire.link_event(requested(5));
    pass(10).await;
    assert_eq!(r.calls(), vec!["answer 5 not_yet"]);
    assert_eq!(r.count("direct_request_unattributed"), 1);
}

/// `DirectStanding`/`PunchTrust`: a request held for a standing that is only
/// waiting is answered not-yet at the 4 s deadline (inside the layer's 5 s),
/// answered `NotYet` (the proposer waits at the base, it is not refused). Catches an answer that
/// comes after the layer's own refusal, or one that shows an address on a wait.
#[tokio::test(start_paused = true)]
async fn a_request_held_while_the_store_waits_is_answered_not_yet_inside_the_layers_5_seconds() {
    let r = rig(DirectConfig::default(), FWD);
    r.store.set_may_show(
        peer(1),
        MayShow::Waiting(WaitKind::Other(Arc::from("room"))),
    );
    r.wire.attributed(link(1), peer(1), false, Some(DEST));
    pass(10).await;
    r.wire.link_event(requested(1));
    pass(3_900).await;
    assert!(r.calls().is_empty(), "held, not answered: {:?}", r.calls());
    pass(300).await;
    assert_eq!(r.calls(), vec!["answer 1 not_yet"]);
    assert_eq!(r.count(NOT_YET_AS_REJECT), 0);
    assert_eq!(r.count("direct_request_not_yet"), 1);
}

/// Two members never join a call at the same instant: a held request is
/// accepted when the store's answer turns Yes inside the window.
#[tokio::test(start_paused = true)]
async fn a_held_request_is_accepted_when_the_store_says_yes_inside_the_window() {
    let r = rig(DirectConfig::default(), FWD);
    r.store.set_may_show(
        peer(1),
        MayShow::Waiting(WaitKind::Other(Arc::from("room"))),
    );
    r.wire.attributed(link(1), peer(1), false, Some(DEST));
    pass(10).await;
    r.wire.link_event(requested(1));
    pass(1_000).await;
    r.store.set_may_show(peer(1), MayShow::Yes);
    pass(400).await;
    assert_eq!(
        r.calls(),
        vec!["escalation 1 true", "guard 1 true", "answer 1 accept"]
    );
}

/// Proposing is ON: an attributed initiator on a forwarded path proposes
/// after the store says Yes, gate first.
#[tokio::test(start_paused = true)]
async fn an_attributed_initiator_on_a_forwarded_path_proposes_after_the_store_says_yes() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    assert_eq!(
        r.calls(),
        vec!["escalation 1 true", "guard 1 true", "propose 1"]
    );
}

/// A neighbour link is never proposed on (`D2`).
#[tokio::test(start_paused = true)]
async fn a_neighbour_link_is_never_proposed_on() {
    let r = rig(DirectConfig::default(), PathKind::Neighbour);
    r.proposing(1).await;
    pass(60_000).await;
    assert!(r.calls().is_empty());
}

/// No standing: nothing is proposed and the refusal is counted by name.
/// An unavailable store is a wait, never a no and never a yes: it proposes
/// nothing, counts no refusal, and proposes when the store can answer.
#[tokio::test(start_paused = true)]
async fn no_standing_proposes_nothing_and_an_unavailable_store_is_a_wait_not_a_no() {
    let r = rig(DirectConfig::default(), FWD);
    r.wire.attributed(link(1), peer(1), true, Some(DEST));
    pass(10).await;
    assert!(r.calls().is_empty());
    assert_eq!(
        r.count("direct_skipped_no_standing"),
        1,
        "the default is No"
    );
    // Unavailable.
    let r = rig(DirectConfig::default(), FWD);
    r.store
        .set_may_show_error(peer(1), PortError::Unavailable("busy".into()));
    r.wire.attributed(link(1), peer(1), true, Some(DEST));
    pass(10).await;
    assert!(r.calls().is_empty());
    assert_eq!(
        r.count("direct_skipped_no_standing"),
        0,
        "a wait is not a no"
    );
    r.store.set_may_show(peer(1), MayShow::Yes);
    pass(5_100).await;
    assert_eq!(r.proposes(), 1, "proposed when the store could answer");
}

/// `DirectUp` tells the runtime to re-read: the new part size and the link's
/// profile, and the new path. Catches a move that leaves the runtime with the
/// old, larger part size (D13).
#[tokio::test(start_paused = true)]
async fn direct_up_tells_the_runtime_to_re_read_the_part_size_and_the_profile() {
    let mut r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.layer.part.store(1_321, Ordering::Relaxed);
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(10).await;
    let n = r.notices();
    assert!(n.contains(&DirectNotice::PathIs {
        link: link(1),
        path: PathKind::Direct
    }));
    let re = n.iter().find_map(|x| match x {
        DirectNotice::Reprofile {
            part_size, profile, ..
        } => Some((*part_size, profile.mtu)),
        DirectNotice::PathIs { .. } => None,
    });
    assert_eq!(re, Some((1_321, 1_321)));
    assert_eq!(r.wire.direct_count(), 1);
}

/// The punched path going down is reported as the relayed path it came from,
/// and the guard is not left on.
#[tokio::test(start_paused = true)]
async fn direct_down_reports_the_relayed_path_again() {
    let mut r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(10).await;
    r.notices();
    r.layer.part.store(16_000, Ordering::Relaxed);
    r.wire.link_event(LinkEvent::DirectDown { link: link(1) });
    pass(10).await;
    let n = r.notices();
    assert!(n.contains(&DirectNotice::PathIs {
        link: link(1),
        path: FWD
    }));
    assert_eq!(r.wire.direct_count(), 0);
    assert!(r.calls().contains(&"guard 1 false".to_string()));
}

/// A failed proposal is retried at the base (60 s plus or minus 25 percent),
/// and asks the store again first: never before 45 s, always by 75 s.
#[tokio::test(start_paused = true)]
async fn a_failed_proposal_is_retried_at_the_base_after_asking_the_store_again() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    assert_eq!(r.proposes(), 1);
    r.wire.link_event(LinkEvent::DirectFailed {
        link: link(1),
        failure: DirectFailure::Timeout,
        proposed: true,
        punch: PunchStats::default(),
    });
    pass(44_000).await;
    assert_eq!(r.proposes(), 1, "not before the shortest backoff");
    pass(32_000).await;
    assert_eq!(r.proposes(), 2, "by the longest");
}

/// `PunchTrust` `DirectBound`/`DirectSettled`: when the peer's standing is
/// lost the direct link is retired to the relay and escalation is withdrawn
/// first; nothing is proposed again.
#[tokio::test(start_paused = true)]
async fn a_lost_standing_retires_the_direct_link_and_withdraws_escalation_first() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(10).await;
    r.store.set_may_show(peer(1), MayShow::No);
    r.wire.standing_changed(Some(peer(1)));
    pass(10).await;
    let c = r.calls();
    let esc = c.iter().position(|x| x == "escalation 1 false");
    let ret = c.iter().position(|x| x == "retire 1");
    assert!(esc.is_some() && ret.is_some(), "{c:?}");
    assert!(esc < ret, "the gate is withdrawn before the retire: {c:?}");
    assert_eq!(r.count("direct_link_retired_no_standing"), 1);
    pass(600_000).await;
    assert_eq!(r.proposes(), 1, "no re-proposal follows");
}

/// A proposal the layer refuses (cooldown, busy) is not the peer's failure:
/// the base, no sooner, and not at once.
#[tokio::test(start_paused = true)]
async fn a_proposal_the_layer_refuses_is_retried_at_the_base_not_at_once() {
    let r = rig(DirectConfig::default(), FWD);
    r.layer.propose_fails.store(true, Ordering::Relaxed);
    r.proposing(1).await;
    assert_eq!(r.proposes(), 1);
    assert_eq!(r.count(PROPOSE_FAILED), 1);
    pass(40_000).await;
    assert_eq!(r.proposes(), 1);
    pass(40_000).await;
    assert_eq!(r.proposes(), 2);
}

/// Proposing with no facilitator proposes nothing and counts it by name; a
/// request is refused for the same reason.
#[tokio::test(start_paused = true)]
async fn with_no_facilitator_nothing_is_proposed_and_it_is_counted() {
    let core = DirectConfig {
        has_facilitator: false,
        ..DirectConfig::default()
    };
    let r = rig(core, FWD);
    r.proposing(1).await;
    assert!(r.calls().is_empty());
    assert_eq!(r.count("direct_link_off_no_facilitator"), 1);
    r.wire.link_event(requested(1));
    pass(10).await;
    assert_eq!(r.calls(), vec!["answer 1 reject"]);
}

/// The one-sided punch (field incident 2026-10-31): one end moved and the
/// other did not, so frames stall. The stall guard reports it; the link is
/// retired to the relay and not proposed on again before the base.
#[tokio::test(start_paused = true)]
async fn a_one_sided_punch_reported_by_the_stall_guard_is_retired_and_backs_off() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(10).await;
    r.wire.stalled(link(1));
    pass(10).await;
    assert!(r.calls().contains(&"retire 1".to_string()));
    assert_eq!(r.count("direct_link_retired_stalled"), 1);
    r.wire.link_event(LinkEvent::DirectDown { link: link(1) });
    pass(40_000).await;
    assert_eq!(r.proposes(), 1, "backs off by the base");
}

/// A request that cannot be queued (the task is gone or the inbox is full) is
/// refused directly and counted, never left to the layer's timeout.
#[tokio::test(start_paused = true)]
async fn a_request_that_cannot_be_queued_is_refused_directly() {
    let layer = Arc::new(Fake {
        calls: Mutex::new(Vec::new()),
        path: Mutex::new(FWD),
        part: AtomicUsize::new(1_321),
        propose_fails: AtomicBool::new(false),
        not_yet_unsupported: AtomicBool::new(false),
    });
    let counts: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&counts);
    let count: CountFn = Arc::new(move |t| {
        sink.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(t);
    });
    let (notice_tx, _notices) = mpsc::channel(4);
    let (_s, shutdown_rx) = watch::channel(false);
    let (wire, task) = DirectWire::new(
        DirectWireConfig::default(),
        layer.clone(),
        Arc::new(MemStore::new(IdRule::Sha256)),
        Arc::new(TClock(tokio::time::Instant::now())),
        notice_tx,
        count,
        shutdown_rx,
    );
    drop(task);
    wire.link_event(requested(3));
    pass(10).await;
    let calls = layer
        .calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(calls, vec!["answer 3 reject"]);
    let c = counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(c.contains(&INBOX_FULL) && c.contains(&REQUEST_REFUSED_DIRECT));
}

/// A layer that cannot carry "not yet" changes nothing and says so; the wire
/// then refuses the request and counts it, so the cost is visible. Catches a
/// wire that leaves the request unanswered or hides the downgrade.
#[tokio::test(start_paused = true)]
async fn a_layer_that_cannot_carry_not_yet_gets_a_counted_reject_instead() {
    let r = rig(DirectConfig::default(), FWD);
    r.layer.not_yet_unsupported.store(true, Ordering::Relaxed);
    r.store.set_may_show(
        peer(1),
        MayShow::Waiting(WaitKind::Other(Arc::from("room"))),
    );
    r.wire.attributed(link(1), peer(1), false, Some(DEST));
    pass(10).await;
    r.wire.link_event(requested(1));
    pass(4_300).await;
    assert_eq!(r.calls(), vec!["answer 1 reject"]);
    assert_eq!(r.count(NOT_YET_AS_REJECT), 1);
}

// ---- the host's path events (M-2)

const PUNCH: PunchStats = PunchStats {
    knocks: 14,
    sprayed_ports: 6,
    birthday_sockets: 2,
};

/// An upgrade this node proposed reports `DirectProposed` at the proposal and
/// `DirectUp` at the move, naming the side that proposed, the time from the
/// proposal, and what the punch sent; an upgrade it accepted names the other
/// side. Both carry the link and the attributed peer.
#[tokio::test(start_paused = true)]
async fn direct_up_event_names_the_side_that_proposed_and_the_time_to_establish() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    pass(700).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PUNCH,
    });
    pass(10).await;
    let ev = r.events();
    assert!(ev.iter().all(|e| e.0 == link(1) && e.1 == Some(peer(1))));
    let kinds = r.kinds();
    assert_eq!(
        kinds[0],
        PathEventKind::DirectProposed {
            proposed_by_us: true,
            attempt: 1
        }
    );
    let PathEventKind::DirectUp {
        proposed_by_us,
        took_ms,
        knocks,
        sprayed_ports,
        birthday_sockets,
    } = kinds[1].clone()
    else {
        panic!("DirectUp second: {kinds:?}")
    };
    assert!(proposed_by_us);
    assert!(
        (700..=720).contains(&took_ms),
        "from the proposal, not from the attribution: {took_ms}"
    );
    assert_eq!((knocks, sprayed_ports, birthday_sockets), (14, 6, 2));
    assert_eq!(
        kinds[2],
        PathEventKind::PathChanged {
            from: FWD,
            to: PathKind::Direct
        }
    );
    // The accepting side: the peer proposed, this node said yes.
    let r = rig(DirectConfig::default(), FWD);
    r.store.set_may_show(peer(2), MayShow::Yes);
    r.wire.attributed(link(2), peer(2), false, Some(DEST));
    pass(10).await;
    r.wire.link_event(requested(2));
    pass(300).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(2),
        proposed: false,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(10).await;
    let kinds = r.kinds();
    assert_eq!(
        kinds[0],
        PathEventKind::DirectProposed {
            proposed_by_us: false,
            attempt: 1
        }
    );
    assert!(matches!(
        kinds[1],
        PathEventKind::DirectUp {
            proposed_by_us: false,
            took_ms: 300..=320,
            ..
        }
    ));
}

/// A failed upgrade keeps the peer's reject reason byte (`Rejected(0x12)` is
/// not `Rejected(0x10)`), the attempt count, when the core will try again, and
/// what the punch sent; a not-yet is a wait, not an attempt.
#[tokio::test(start_paused = true)]
async fn direct_failed_event_keeps_the_reject_reason_byte_and_the_next_retry() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectFailed {
        link: link(1),
        failure: DirectFailure::Rejected(crate::mesh::link::REJECT_HOLDING),
        proposed: true,
        punch: PUNCH,
    });
    pass(10).await;
    let PathEventKind::DirectFailed {
        failure,
        reject_reason,
        proposed_by_us,
        attempt,
        retry_in_ms,
        knocks,
        sprayed_ports,
        birthday_sockets,
    } = r.kinds().pop().unwrap()
    else {
        panic!("a DirectFailed");
    };
    assert_eq!(failure, "direct_failed_rejected_holding");
    assert_eq!(reject_reason, Some(0x12));
    assert!(proposed_by_us);
    assert_eq!(attempt, 1);
    let retry = retry_in_ms.expect("a retry is scheduled");
    assert!(
        (44_000..=75_000).contains(&retry),
        "the base, plus or minus a quarter: {retry}"
    );
    assert_eq!((knocks, sprayed_ports, birthday_sockets), (14, 6, 2));
    assert_eq!(r.count("direct_failed_rejected_holding"), 1);
    // A plain reject is `_other`; a not-yet is `_not_yet`.
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectFailed {
        link: link(1),
        failure: DirectFailure::Rejected(0x10),
        proposed: true,
        punch: PunchStats::default(),
    });
    pass(10).await;
    let k = r.kinds().pop().unwrap();
    assert!(matches!(
        k,
        PathEventKind::DirectFailed {
            failure: "direct_failed_rejected_other",
            reject_reason: Some(0x10),
            attempt: 1,
            ..
        }
    ));
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectFailed {
        link: link(1),
        failure: DirectFailure::Rejected(crate::mesh::link::REJECT_NOT_YET),
        proposed: true,
        punch: PunchStats::default(),
    });
    pass(10).await;
    assert!(matches!(
        r.kinds().pop().unwrap(),
        PathEventKind::DirectFailed {
            failure: "direct_failed_rejected_not_yet",
            reject_reason: Some(0x13),
            attempt: 1,
            ..
        }
    ));
}

/// A punched path that goes down reports how long it was up and the relayed
/// path the link is back on; the path change is reported too.
#[tokio::test(start_paused = true)]
async fn direct_down_event_names_the_relayed_path_it_fell_back_to_and_how_long_it_was_up() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectUp {
        link: link(1),
        proposed: true,
        part_size: 1_321,
        punch: PunchStats::default(),
    });
    pass(5_000).await;
    r.wire.link_event(LinkEvent::DirectDown { link: link(1) });
    pass(10).await;
    let kinds = r.kinds();
    let down = kinds
        .iter()
        .find_map(|k| match k {
            PathEventKind::DirectDown {
                up_for_ms,
                back_on,
                cause,
            } => Some((*up_for_ms, *back_on, *cause)),
            _ => None,
        })
        .expect("a DirectDown");
    assert!((5_000..=5_020).contains(&down.0), "up for {}", down.0);
    assert_eq!(down.1, FWD, "the relayed path it came from");
    assert_eq!(down.2, "lost");
    assert!(kinds.contains(&PathEventKind::PathChanged {
        from: PathKind::Direct,
        to: FWD
    }));
}

/// The NAT probe's class, evidence, prediction and birthday flag reach the
/// host; the event has no address or port to carry (its fields are exactly
/// these four).
#[tokio::test(start_paused = true)]
async fn nat_probe_event_carries_the_class_and_evidence_and_never_an_address() {
    let r = rig(DirectConfig::default(), FWD);
    r.proposing(1).await;
    r.wire.link_event(LinkEvent::DirectProbed {
        link: link(1),
        class: "endpoint_dependent",
        evidence: "two_observer",
        predicted: 3,
        birthday: true,
    });
    pass(10).await;
    let ev = r.events().pop().unwrap();
    assert_eq!(ev.1, Some(peer(1)));
    let PathEventKind::NatProbed {
        class,
        evidence,
        predicted,
        birthday,
    } = ev.2.clone()
    else {
        panic!("NatProbed");
    };
    assert_eq!(
        (class, evidence, predicted, birthday),
        ("endpoint_dependent", "two_observer", 3, true)
    );
    let text = format!("{ev:?}");
    assert!(
        !text.contains("SocketAddr") && !text.contains("addr"),
        "{text}"
    );
}

/// Catches a node on the real store that never goes direct: the wire asked
/// the call plane's read (`may_show_address`), which the persist adapter
/// cannot answer, so every standing read was a wait and nothing was ever
/// proposed. A wire that knows its node asks `may_go_direct(me, peer)`:
/// "may a link between this node and that peer go direct".
#[tokio::test(start_paused = true)]
async fn a_wire_that_knows_its_node_asks_whether_its_address_may_be_shown() {
    /// Answers the direct read alone, and Yes for one pair alone. The call
    /// plane's read is the port's default: unavailable, a wait.
    struct RouteOnly(Mutex<Vec<(PeerRef, PeerRef)>>);
    #[async_trait]
    impl StorePort for RouteOnly {
        async fn may_go_direct(&self, me: &PeerRef, peer: &PeerRef) -> Result<MayShow, PortError> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((me.clone(), peer.clone()));
            Ok(
                if *me == PeerRef::new("urn:test:me") && *peer == peer_ref(1) {
                    MayShow::Yes
                } else {
                    MayShow::No
                },
            )
        }
    }
    let build = |me: Option<PeerRef>| {
        let layer = Arc::new(Fake {
            calls: Mutex::new(Vec::new()),
            path: Mutex::new(FWD),
            part: AtomicUsize::new(1_321),
            propose_fails: AtomicBool::new(false),
            not_yet_unsupported: AtomicBool::new(false),
        });
        let store = Arc::new(RouteOnly(Mutex::new(Vec::new())));
        let count: CountFn = Arc::new(|_| {});
        let (notice_tx, notices) = mpsc::channel(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (wire, task) = DirectWire::new(
            DirectWireConfig::default(),
            layer.clone(),
            store.clone(),
            Arc::new(TClock(tokio::time::Instant::now())),
            notice_tx,
            count,
            shutdown_rx,
        );
        let task = match me {
            Some(me) => task.with_me(me),
            None => task,
        };
        tokio::spawn(task.run());
        (wire, layer, store, notices, shutdown_tx)
    };
    let proposes = |layer: &Fake| {
        layer
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|c| c.starts_with("propose"))
            .count()
    };
    // The node is named: the route read is asked with it, and its Yes proposes.
    let (wire, layer, store, _n, _s) = build(Some(PeerRef::new("urn:test:me")));
    wire.attributed(link(1), peer(1), true, Some(DEST));
    pass(10).await;
    assert_eq!(proposes(&layer), 1, "the store said Yes for this node");
    assert_eq!(
        store
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .first(),
        Some(&(PeerRef::new("urn:test:me"), peer(1)))
    );
    // Its No is a No: a peer this node's rows do not reach is not proposed to.
    wire.attributed(link(2), peer(2), true, Some([8; 16]));
    pass(10).await;
    assert_eq!(
        proposes(&layer),
        1,
        "no proposal to a peer the rows do not reach"
    );
    // Not named: the call plane's read is asked, a wait on this store, and
    // nothing is proposed however long it waits.
    let (wire, layer, store, _n, _s) = build(None);
    wire.attributed(link(1), peer(1), true, Some(DEST));
    pass(30_000).await;
    assert_eq!(proposes(&layer), 0, "a wait is never a yes");
    assert!(store
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_empty());
}

/// Catches a refusal nobody can explain (#1149): the host reads which answer
/// this node's store gave and what it lacked, and a wait never reads as a no.
#[tokio::test(start_paused = true)]
async fn status_names_the_answer_and_what_the_store_lacked() {
    let r = rig(DirectConfig::default(), FWD);
    let wait = MayShow::Waiting(WaitKind::MissingKey("urn:test:key:abcdefghijkl".into()));
    r.store.set_may_show(peer(1), wait);
    r.wire.attributed(link(1), peer(1), true, Some(DEST));
    r.wire.attributed(link(2), peer(2), true, Some([8; 16]));
    pass(10).await;
    let s = r.wire.status(peer(1)).await.expect("the task runs");
    assert_eq!(s.not_direct, Some(NotDirect::StandingWaiting));
    assert_eq!(s.lacks.as_deref(), Some("key abcdefgh"));
    let s = r.wire.status(peer(2)).await.expect("the task runs");
    assert_eq!(s.not_direct, Some(NotDirect::NoStanding));
    assert_eq!(s.lacks.as_deref(), Some("no_standing"));
    let s = r.wire.status(peer(3)).await.expect("the task runs");
    assert_eq!(s.not_direct, Some(NotDirect::NoLink));
    assert_eq!(s.lacks, None);
}

/// Catches a standing change lost to a full inbox: a peer answered No is asked
/// again only on a change, so the pair would stay relayed after the accept.
#[tokio::test(start_paused = true)]
async fn a_standing_change_the_full_inbox_cannot_take_still_asks_again() {
    let r = rig(DirectConfig::default(), FWD);
    r.wire.attributed(link(1), peer(1), true, Some(DEST));
    pass(10).await;
    assert_eq!(r.proposes(), 0, "the store said no");
    // Fill the inbox without letting the task run, then accept.
    for _ in 0..64 {
        r.wire.closed(link(99));
    }
    r.store.set_may_show(peer(1), MayShow::Yes);
    r.wire.standing_changed(None);
    assert_eq!(r.count(INBOX_FULL), 1);
    pass(10).await;
    assert_eq!(r.proposes(), 1);
}

/// Catches a link that came up before the peer's route and stays relayed for
/// good: its path is read again on the timer, and at once when a route lands.
#[tokio::test(start_paused = true)]
async fn an_unknown_path_is_read_again_on_the_timer_and_when_a_route_lands() {
    for lands in [false, true] {
        let r = rig(DirectConfig::default(), PathKind::Unknown);
        r.store.set_may_show(peer(1), MayShow::Yes);
        r.wire.attributed(link(1), peer(1), true, Some(DEST));
        pass(10).await;
        assert_eq!(r.proposes(), 0);
        *r.layer
            .path
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = FWD;
        if lands {
            r.wire.route_landed();
            pass(10).await;
        } else {
            pass(PATH_READ_SOON_MS).await;
        }
        assert_eq!(r.proposes(), 1, "lands: {lands}");
    }
}

/// Catches a network change that waits out the old network's failure, and one
/// lost to a full inbox.
#[tokio::test(start_paused = true)]
async fn a_network_change_the_full_inbox_cannot_take_still_ends_the_wait() {
    for full in [false, true] {
        let r = rig(DirectConfig::default(), FWD);
        r.store.set_may_show(peer(1), MayShow::Yes);
        r.wire.attributed(link(1), peer(1), true, Some(DEST));
        pass(10).await;
        r.wire.link_event(LinkEvent::DirectFailed {
            link: link(1),
            failure: DirectFailure::PunchFailed,
            proposed: true,
            punch: PunchStats::default(),
        });
        pass(120_000).await;
        assert_eq!(r.proposes(), 1, "a failed punch waits an hour");
        if full {
            for _ in 0..64 {
                r.wire.closed(link(99));
            }
        }
        r.wire.network_changed();
        pass(DirectConfig::default().network_spread_ms + 10).await;
        assert_eq!(r.proposes(), 2, "full: {full}");
    }
}

/// Standing is asked once more right before an address goes out, and only that
/// answer sends it, for a proposal and for an accept. Would catch a contact
/// removed during the probe, or a store that cannot say, and the address sent
/// on the yes from before it.
#[tokio::test(start_paused = true)]
async fn an_address_goes_out_only_on_the_stores_yes_at_that_moment() {
    let waiting = || MayShow::Waiting(WaitKind::Other(Arc::from("room")));
    for (answer, call, token) in [
        (MayShow::Yes, "show 1", None),
        (MayShow::No, "end 1 NotYet", Some(ADDRESS_HELD_NO)),
        (waiting(), "end 1 NotYet", Some(ADDRESS_HELD_WAITING)),
    ] {
        for by_us in [true, false] {
            let r = rig(DirectConfig::default(), FWD);
            r.store.set_may_show(peer(1), MayShow::Yes);
            r.wire.attributed(link(1), peer(1), by_us, Some(DEST));
            if !by_us {
                r.wire.link_event(requested(1));
            }
            pass(10).await;
            r.store.set_may_show(peer(1), answer.clone());
            let before = r.calls().len();
            r.wire
                .link_event(LinkEvent::DirectAddressDue { link: link(1) });
            pass(10).await;
            let after = r.calls().split_off(before);
            assert_eq!(after.first().map(String::as_str), Some(call), "{by_us}");
            assert_eq!(after.iter().any(|c| c.starts_with("show")), token.is_none());
            if let Some(t) = token {
                assert_eq!(r.count(t), 1);
            }
        }
    }
}

/// A no while the probe runs ends the attempt then, not when the probe is done.
#[tokio::test(start_paused = true)]
async fn a_no_during_the_probe_ends_the_attempt_at_once() {
    for by_us in [true, false] {
        let r = rig(DirectConfig::default(), FWD);
        r.store.set_may_show(peer(1), MayShow::Yes);
        r.wire.attributed(link(1), peer(1), by_us, Some(DEST));
        if !by_us {
            r.wire.link_event(requested(1));
        }
        pass(10).await;
        r.store.set_may_show(peer(1), MayShow::No);
        r.wire.standing_changed(Some(peer(1)));
        pass(10).await;
        assert!(r.calls().contains(&"end 1 NotYet".to_owned()), "{by_us}");
        assert_eq!(r.count("direct_attempt_ended_no_standing"), 1);
        if !by_us {
            continue;
        }
        // Back with standing, it is tried again.
        let before = r.proposes();
        r.store.set_may_show(peer(1), MayShow::Yes);
        r.wire.standing_changed(Some(peer(1)));
        pass(10).await;
        assert_eq!(r.proposes(), before + 1);
    }
}

/// An address for a link nobody is known behind is never sent.
#[tokio::test(start_paused = true)]
async fn an_address_on_an_unattributed_link_is_not_sent() {
    let r = rig(DirectConfig::default(), FWD);
    r.wire
        .link_event(LinkEvent::DirectAddressDue { link: link(5) });
    pass(10).await;
    assert_eq!(r.calls(), ["end 5 Reject"]);
}
