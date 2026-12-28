//! Tests of the host's lifecycle verbs (`suspend`, `resume`,
//! `set_load_pressure`), on `MemNet` and `MemStore`.
//!
//! Every test runs on tokio's paused clock with the node on a `ManualClock`;
//! `step` moves both together, so a window of virtual minutes costs no real
//! time and no deadline is widened. Run them with
//! `cargo test --lib -- mesh::node::tests::lifecycle_tests`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;
use crate::load_ladder::{LoadPressure, ServiceTier};
use crate::mesh::driver::ManualClock;
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::{Datagram, DatagramError, LinkEvent};
use crate::mesh::wire::blob::{BlobWireConfig, PullError};

/// Move the node clock and tokio's paused clock together by `total` ms, in
/// `chunk` ms steps, giving every task a turn after each.
async fn step_by(clock: &ManualClock, total: u64, chunk: u64) {
    let mut left = total;
    while left > 0 {
        let d = left.min(chunk);
        clock.advance(d);
        tokio::time::advance(Duration::from_millis(d)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        left -= d;
    }
}

async fn step(clock: &ManualClock, ms: u64) {
    step_by(clock, ms, 10).await;
}

/// Step until `f` holds, at most `max_ms` of virtual time.
async fn until<F, Fut>(clock: &ManualClock, what: &str, max_ms: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let mut spent = 0;
    while spent <= max_ms {
        if f().await {
            return;
        }
        step(clock, 10).await;
        spent += 10;
    }
    panic!("never true within {max_ms} virtual ms: {what}");
}

struct Pair {
    a: Spec,
    b: Spec,
    ma: MeshHandle,
    mb: MeshHandle,
    clock: Arc<ManualClock>,
}

/// The readvertise interval of the cadence a kicked round must beat: an hour.
const CADENCE_MS: u64 = 3_600_000;

fn cfg_on(
    clock: &Arc<ManualClock>,
    s: &Spec,
    layer: Arc<dyn LinkLayer>,
    prefer: Vec<[u8; 16]>,
) -> MeshConfig {
    let mut c = config(s, layer, prefer);
    c.clock = clock.clone();
    c.driver.replicate.readvertise_ms = CADENCE_MS;
    c.driver.replicate.readvertise_max_ms = CADENCE_MS;
    c
}

/// A prefers B; both know the other's route; links up and attributed.
async fn pair_with(a_layer: impl FnOnce(Arc<MemLink>) -> Arc<dyn LinkLayer>) -> Pair {
    pair_custom(a_layer, |_| {}).await
}

/// [`pair_with`], with `tweak` applied to both nodes' configs.
async fn pair_custom(
    a_layer: impl FnOnce(Arc<MemLink>) -> Arc<dyn LinkLayer>,
    tweak: impl Fn(&mut MeshConfig),
) -> Pair {
    let net = MemNet::new(11);
    let (a, b) = (spec(&net, "a", 0xa1), spec(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let clock = Arc::new(ManualClock::with_wall(1_000, 1_700_000_000_000));
    let la = a_layer(a.layer.clone());
    let mut ca = cfg_on(&clock, &a, la, vec![b.dest]);
    tweak(&mut ca);
    let ma = Mesh::start(ca).await.unwrap();
    let mut cb = cfg_on(&clock, &b, b.layer.clone(), vec![]);
    tweak(&mut cb);
    let mb = Mesh::start(cb).await.unwrap();
    let p = Pair {
        a,
        b,
        ma,
        mb,
        clock,
    };
    until(&p.clock, "a and b attributed", 20_000, || async {
        p.ma.knows_peer(&p.b.me) && p.mb.knows_peer(&p.a.me)
    })
    .await;
    p
}

async fn pair() -> Pair {
    pair_with(|l| l).await
}

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// The counters that say "something started": dials, announces and rounds.
fn starts(m: &MeshHandle) -> [u64; 5] {
    [
        total(m, "mesh_node_dial_started"),
        total(m, "mesh_node_dial_failed"),
        total(m, "mesh_node_announce_failed"),
        total(m, "mesh_node_repl_started"),
        total(m, "mesh_node_repl_ended"),
    ]
}

/// A link layer whose sends can be made to never finish.
struct StuckLayer {
    inner: Arc<MemLink>,
    stuck: Arc<AtomicBool>,
}

/// A link layer whose closes and transport stop are slow (a phone busy
/// applying rows), as the field saw at a 5 s deadline (CIRISEdge#1132).
struct SlowLayer {
    inner: Arc<MemLink>,
    slow: Arc<AtomicBool>,
    close_ms: u64,
    stop_ms: u64,
    /// Set once the inner transport stop has run.
    stopped: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl LinkLayer for SlowLayer {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.inner.dial_with_identity(to, keys).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        if self.slow.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(self.close_ms)).await;
        }
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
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
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        self.inner.take_datagrams()
    }
    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        self.inner.try_send_datagram(link, bytes)
    }
    async fn suspend_transport(&self) {
        if self.slow.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(self.stop_ms)).await;
        }
        self.inner.suspend_transport().await;
        self.stopped.store(true, Ordering::Release);
    }
    async fn resume_transport(&self) {
        self.stopped.store(false, Ordering::Release);
        self.inner.resume_transport().await;
    }
}

#[async_trait::async_trait]
impl LinkLayer for StuckLayer {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.inner.dial_with_identity(to, keys).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if self.stuck.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.inner.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.inner.take_events()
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
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        self.inner.take_datagrams()
    }
    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        self.inner.try_send_datagram(link, bytes)
    }
    async fn suspend_transport(&self) {
        self.inner.suspend_transport().await;
    }
    async fn resume_transport(&self) {
        self.inner.resume_transport().await;
    }
}

/// Would catch a suspend that leaves a link, a round or a dial behind, or a
/// loop that starts one while suspended: with links up and a replication in
/// flight, suspend answers true inside its deadline, every link is closed at
/// both ends, and over ten virtual minutes no counter that says "something
/// started" moves.
#[tokio::test(start_paused = true)]
async fn suspend_closes_every_link_and_nothing_starts_while_suspended() {
    let p = pair().await;
    put(&p.a, &p.ma, b"before").await;
    until(&p.clock, "b holds before", 5_000, || async {
        holds(&p.b, b"before").await
    })
    .await;
    // A round in flight: a row just written, not yet stepped.
    put(&p.a, &p.ma, b"in-flight").await;

    let t0 = tokio::time::Instant::now();
    let report = p.ma.suspend_report(Duration::from_secs(5)).await;
    assert!(report.quiescent, "{report:?}");
    assert!(
        t0.elapsed() <= Duration::from_secs(5),
        "inside the deadline"
    );
    assert_eq!(
        (
            report.links_open,
            report.sends_in_flight,
            report.dials_running,
            report.sessions_running,
            report.link_tasks_running
        ),
        (0, 0, 0, 0, 0),
        "{report:?}"
    );
    step(&p.clock, 500).await;
    assert!(p.ma.peers().is_empty(), "no link at A");
    assert!(p.mb.peers().is_empty(), "no link at B: closed at both ends");
    assert_eq!(total(&p.ma, "mesh_node_suspend_quiescent"), 1);

    // Ten virtual minutes: A starts nothing (B may try; it is unreachable).
    let before = starts(&p.ma);
    step_by(&p.clock, 600_000, 100).await;
    assert_eq!(
        starts(&p.ma),
        before,
        "A started a dial, an announce or a round"
    );
    assert!(p.ma.peers().is_empty());
    assert_eq!(p.ma.sh.life.gate.dials(), 0);
    assert_eq!(p.ma.sh.life.gate.sessions(), 0);
    assert_eq!(p.ma.sh.life.gate.sends_in_flight(), 0);

    // The session was not torn down: the peer table still knows B.
    assert!(
        p.ma.sh.lock().sessions.contains(&p.b.me),
        "B's replication cursor is kept for resume"
    );
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a suspend that waits past its deadline, or that gives up and
/// leaves the stuck send running: a send that never finishes makes suspend
/// answer false exactly at the deadline, and afterwards nothing runs.
#[tokio::test(start_paused = true)]
async fn suspend_with_a_send_that_cannot_finish_answers_false_at_the_deadline_and_leaves_nothing() {
    let stuck = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stuck);
    let p = pair_with(move |inner| Arc::new(StuckLayer { inner, stuck: flag })).await;
    stuck.store(true, Ordering::Release);
    put(&p.a, &p.ma, b"never-leaves").await;
    until(&p.clock, "a send is in flight", 5_000, || async {
        p.ma.sh.life.gate.sends_in_flight() >= 1
    })
    .await;

    let t0 = tokio::time::Instant::now();
    let report = p.ma.suspend_report(Duration::from_secs(1)).await;
    let took = t0.elapsed();
    assert!(!report.quiescent, "{report:?}");
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_millis(1_100),
        "returned at the deadline, not before and not long after: {took:?}"
    );
    assert_eq!(total(&p.ma, "mesh_node_suspend_deadline"), 1);

    step(&p.clock, 500).await;
    assert_eq!(
        p.ma.sh.life.gate.sends_in_flight(),
        0,
        "the stuck send was cancelled"
    );
    assert_eq!(p.ma.sh.life.gate.sessions(), 0);
    assert_eq!(p.ma.sh.life.gate.link_tasks(), 0);
    assert_eq!(p.ma.sh.life.gate.dials(), 0);
    assert!(p.ma.peers().is_empty());
    let before = starts(&p.ma);
    step_by(&p.clock, 120_000, 100).await;
    assert_eq!(starts(&p.ma), before, "nothing runs after the false answer");
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a suspend that waits out each link close in turn and then the
/// transport stop (CIRISEdge#1132: a 5 s deadline took 5,277 ms, and the
/// host's wait gave up first): with a close that takes 3 s and a stop that
/// takes 10 s, suspend at a 1 s deadline returns within the deadline and a
/// fixed 50 ms slack, answers not quiescent, the transport still ends up
/// stopped, and a resume afterwards brings the link back and carries a row.
#[tokio::test(start_paused = true)]
async fn suspend_with_a_slow_close_and_a_slow_stop_returns_on_time_and_resume_works() {
    let slow = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let (flag, done) = (Arc::clone(&slow), Arc::clone(&stopped));
    let p = pair_with(move |inner| {
        Arc::new(SlowLayer {
            inner,
            slow: flag,
            close_ms: 3_000,
            stop_ms: 10_000,
            stopped: done,
        })
    })
    .await;
    slow.store(true, Ordering::Release);

    let t0 = tokio::time::Instant::now();
    let report = p.ma.suspend_report(Duration::from_secs(1)).await;
    let took = t0.elapsed();
    assert!(!report.quiescent, "{report:?}");
    assert!(
        took < Duration::from_millis(1_050),
        "returned within the deadline and a fixed slack: {took:?}"
    );
    assert_eq!(total(&p.ma, "mesh_node_suspend_closes_cut"), 1);
    assert_eq!(total(&p.ma, "mesh_node_suspend_stop_late"), 1);
    assert_eq!(total(&p.ma, "mesh_node_suspend_deadline"), 1);
    assert!(
        !stopped.load(Ordering::Acquire),
        "the stop is still under way"
    );
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(
        stopped.load(Ordering::Acquire),
        "the transport ended up stopped after suspend returned"
    );

    slow.store(false, Ordering::Release);
    p.ma.resume().await;
    put(&p.a, &p.ma, b"after-a-late-stop").await;
    until(
        &p.clock,
        "the row reaches b after resume",
        5_000,
        || async { holds(&p.b, b"after-a-late-stop").await },
    )
    .await;
    assert!(
        !stopped.load(Ordering::Acquire),
        "the transport is open again"
    );
    assert!(!p.ma.peers().is_empty(), "the link is back");
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a resume that lands under a stop a suspend left running: the
/// stop takes 10 s, resume is called at once, and it waits for the stop, so
/// the transport is open after it, never stopped by the late stop.
#[tokio::test(start_paused = true)]
async fn a_resume_right_after_a_late_stop_reopens_the_transport_after_it() {
    let slow = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let (flag, done) = (Arc::clone(&slow), Arc::clone(&stopped));
    let p = pair_with(move |inner| {
        Arc::new(SlowLayer {
            inner,
            slow: flag,
            close_ms: 0,
            stop_ms: 10_000,
            stopped: done,
        })
    })
    .await;
    slow.store(true, Ordering::Release);
    assert!(!p.ma.suspend(Duration::from_secs(1)).await);
    p.ma.resume().await;
    assert!(
        !stopped.load(Ordering::Acquire),
        "resume reopened the transport after the late stop ended"
    );
    slow.store(false, Ordering::Release);
    put(&p.a, &p.ma, b"after-resume").await;
    until(&p.clock, "the row reaches b", 5_000, || async {
        holds(&p.b, b"after-resume").await
    })
    .await;
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a resume that waits for the periodic cadence: the replication
/// round is an hour apart, and a row written while suspended reaches the peer
/// within seconds of resume, over a link that came back.
#[tokio::test(start_paused = true)]
async fn resume_brings_the_links_back_and_a_row_written_while_suspended_arrives_at_once() {
    let p = pair().await;
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    put(&p.a, &p.ma, b"written-while-suspended").await;
    step(&p.clock, 2_000).await;
    assert!(
        !holds(&p.b, b"written-while-suspended").await,
        "nothing crosses while suspended"
    );
    let rounds_before = total(&p.ma, "mesh_node_repl_started");

    p.ma.resume().await;
    let t0 = p.clock.now_ms();
    until(
        &p.clock,
        "the row reaches b after resume",
        5_000,
        || async { holds(&p.b, b"written-while-suspended").await },
    )
    .await;
    let took = p.clock.now_ms() - t0;
    assert!(
        took < 5_000 && took * 100 < CADENCE_MS,
        "kicked, not waited for: {took} ms against a {CADENCE_MS} ms cadence"
    );
    assert!(!p.ma.peers().is_empty(), "the link is back");
    assert!(
        total(&p.ma, "mesh_node_repl_started") > rounds_before,
        "a new session started its round"
    );
    assert_eq!(total(&p.ma, "mesh_node_resumed"), 1);
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a resume that starts a round per call: three resumes in a row
/// give each running session (one per peer and lane) exactly one kick, and a
/// later burst gives one more.
#[tokio::test(start_paused = true)]
async fn resume_kicks_coalesce_to_one_per_peer_and_lane() {
    let p = pair().await;
    step(&p.clock, 500).await;
    let sessions = p.ma.sh.life.gate.sessions() as u64;
    assert_eq!(sessions, 1, "one identity session to B");
    assert_eq!(total(&p.ma, "mesh_node_repl_kicked"), 0);
    p.ma.resume().await;
    p.ma.resume().await;
    p.ma.resume().await;
    step(&p.clock, 200).await;
    assert_eq!(
        total(&p.ma, "mesh_node_repl_kicked"),
        sessions,
        "three resumes, one kick for the one session"
    );
    p.ma.resume().await;
    step(&p.clock, 200).await;
    assert_eq!(total(&p.ma, "mesh_node_repl_kicked"), 2 * sessions);
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a node that dials in a storm when the host reports every flap of
/// the network, or that loses the last report: five calls in a row run once at
/// once and once more at the end of the ten seconds, and replication goes on.
/// Nothing had changed, and nothing is lost by it.
#[tokio::test(start_paused = true)]
async fn network_changes_in_a_row_run_once_and_once_more_at_the_end_of_the_gap() {
    let p = pair().await;
    step(&p.clock, 500).await;
    for _ in 0..5 {
        p.ma.network_changed().await;
    }
    assert_eq!(total(&p.ma, "mesh_node_network_changed"), 1);
    assert_eq!(total(&p.ma, "mesh_node_network_coalesced"), 4);
    put(&p.a, &p.ma, b"after-a-change").await;
    until(&p.clock, "the row reaches b", 5_000, || async {
        holds(&p.b, b"after-a-change").await
    })
    .await;
    step(&p.clock, 60_000).await;
    assert_eq!(
        total(&p.ma, "mesh_node_network_changed"),
        2,
        "the last call was carried out, and nothing after it"
    );
    put(&p.a, &p.ma, b"after-the-last").await;
    until(&p.clock, "the row reaches b", 5_000, || async {
        holds(&p.b, b"after-the-last").await
    })
    .await;
    assert_eq!(p.ma.peers().len(), 1, "one link to the peer");
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a network change that wakes a suspended node, at once or from
/// the end of the gap.
#[tokio::test(start_paused = true)]
async fn a_network_change_does_nothing_on_a_suspended_node() {
    let p = pair().await;
    step(&p.clock, 500).await;
    p.ma.network_changed().await;
    p.ma.network_changed().await;
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    p.ma.network_changed().await;
    let before = starts(&p.ma);
    step(&p.clock, 60_000).await;
    assert_eq!(total(&p.ma, "mesh_node_network_changed"), 1);
    assert_eq!(starts(&p.ma), before);
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a lever that is not documented, a tier that sheds more than
/// its row of the table, or a Normal that does not restore: each tier returns
/// its ServiceTier, sets exactly its levers, never touches an identity row,
/// and the way back is one tier per cooldown until everything is restored.
#[tokio::test(start_paused = true)]
async fn set_load_pressure_sheds_exactly_each_tiers_levers_and_normal_restores_them() {
    let net = MemNet::new(12);
    let (a, b, c) = (
        spec(&net, "a", 0xa1),
        spec(&net, "b", 0xb2),
        spec(&net, "c", 0xc3),
    );
    for (x, y) in [(&a, &b), (&b, &a), (&a, &c), (&c, &a), (&b, &c), (&c, &b)] {
        know(x, y);
    }
    let clock = Arc::new(ManualClock::with_wall(1_000, 1_700_000_000_000));
    let mut ca = cfg_on(&clock, &a, a.layer.clone(), vec![b.dest]);
    ca.wire.blob = Some(BlobWireConfig::default());
    ca.dialer.announce_every_ms = 1_000;
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cfg_on(&clock, &b, b.layer.clone(), vec![]))
        .await
        .unwrap();
    until(&clock, "a and b attributed", 20_000, || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // The ladder's lever on a feed walk is a wait between pages, never a
    // smaller page (a page has a fixed cost).
    let cap = |m: &MeshHandle| m.sh.life.page_pause_ms.load(Ordering::Relaxed);
    let blobs = ma.blobs().expect("blob plane");
    let (row_1, row_2, row_3) = (RowId([7; 32]), RowId([8; 32]), RowId([9; 32]));

    // Tier 0: nothing shed.
    assert_eq!(ma.service_tier(), ServiceTier::FullOps);
    assert_eq!(cap(&ma), 0);
    assert!(!ma.sh.life.bulk_held.load(Ordering::Acquire));

    // Warning: tier 1. Announcing and strangers held, page lowered; bulk
    // dials and blob pulls untouched.
    assert_eq!(
        ma.set_load_pressure(LoadPressure::Warning),
        ServiceTier::AudioAndFiles
    );
    step(&clock, 200).await;
    assert_eq!(cap(&ma), 250);
    assert!(!ma.sh.life.bulk_held.load(Ordering::Acquire));
    assert!(!matches!(
        blobs.pull(row_1, None).await,
        Err(PullError::Paused)
    ));
    // C starts late, announces, and never dials: A hears a stranger and holds
    // the dial.
    let mut cc = cfg_on(&clock, &c, c.layer.clone(), vec![]);
    cc.dialer.max_dials_in_flight = 0;
    let mc = Mesh::start(cc).await.unwrap();
    step(&clock, 3_000).await;
    assert!(
        !ma.knows_peer(&c.me),
        "the stranger is not dialled under warning"
    );
    assert_eq!(total(&ma, "mesh_load_stranger_dial_held"), 1);
    assert!(
        total(&ma, "mesh_load_announce_held") >= 1,
        "A's periodic announce was held"
    );
    // Identity rows are never shed.
    put(&a, &ma, b"identity-row-under-warning").await;
    until(&clock, "b holds the row under warning", 5_000, || async {
        holds(&b, b"identity-row-under-warning").await
    })
    .await;

    // Critical: tier 2. Bulk dials and blob pulls held too; page lower.
    assert_eq!(
        ma.set_load_pressure(LoadPressure::Critical),
        ServiceTier::ChatAndContacts
    );
    step(&clock, 200).await;
    assert_eq!(cap(&ma), 1_000);
    assert!(ma.sh.life.bulk_held.load(Ordering::Acquire));
    assert!(matches!(
        blobs.pull(row_2, None).await,
        Err(PullError::Paused)
    ));
    assert_eq!(total(&ma, "mesh_load_blob_pull_paused"), 1);
    put(&a, &ma, b"identity-row-under-critical").await;
    until(&clock, "b holds the row under critical", 5_000, || async {
        holds(&b, b"identity-row-under-critical").await
    })
    .await;
    assert_eq!(refusals(&ma), 0, "{:?}", ma.metrics_totals());

    // Back to Normal: the ladder lowers one tier per cooldown, and the levers
    // follow the tier. The answer is the tier still applied.
    assert_eq!(
        ma.set_load_pressure(LoadPressure::Normal),
        ServiceTier::ChatAndContacts
    );
    step_by(&clock, 59_000, 100).await;
    assert_eq!(
        ma.service_tier(),
        ServiceTier::ChatAndContacts,
        "cooldown 2 to 1 not yet"
    );
    step_by(&clock, 2_000, 100).await;
    assert_eq!(ma.service_tier(), ServiceTier::AudioAndFiles);
    assert!(
        !ma.sh.life.bulk_held.load(Ordering::Acquire),
        "tier 1 frees the bulk dials"
    );
    assert!(!matches!(
        blobs.pull(row_3, None).await,
        Err(PullError::Paused)
    ));
    assert!(!ma.knows_peer(&c.me), "strangers are still held at tier 1");
    assert_eq!(cap(&ma), 250);
    step_by(&clock, 119_000, 100).await;
    assert_eq!(
        ma.service_tier(),
        ServiceTier::AudioAndFiles,
        "cooldown 1 to 0 not yet"
    );
    step_by(&clock, 2_000, 100).await;
    assert_eq!(ma.service_tier(), ServiceTier::FullOps);
    assert_eq!(cap(&ma), 0, "the wait is gone");
    // The holds lifted: the stranger is dialled, the held announce went out.
    until(
        &clock,
        "the stranger is dialled once restored",
        20_000,
        || async { ma.knows_peer(&c.me) },
    )
    .await;
    assert_eq!(total(&ma, "mesh_load_tier_audio_files"), 2);
    assert_eq!(total(&ma, "mesh_load_tier_chat_contacts"), 1);
    assert_eq!(total(&ma, "mesh_load_tier_full"), 1);
    assert_eq!(total(&ma, "mesh_load_pressure_warning"), 1);
    assert_eq!(total(&ma, "mesh_load_pressure_critical"), 1);
    assert_eq!(total(&ma, "mesh_load_pressure_normal"), 1);
    for m in [ma, mb, mc] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a request, a bulk agreement or a bulk session that starts
/// while suspended: a request dials through the gate and is answered
/// `Suspended` (a wait: no refusal is booked), and a bulk session is not
/// started on a link whose peer agreed, because the node is closing it.
#[tokio::test(start_paused = true)]
async fn a_request_and_a_bulk_start_while_suspended_start_nothing() {
    let p = pair_custom(|l| l, |c| c.wire.bulk_repl = true).await;
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    step(&p.clock, 200).await;
    let kid = crate::store_port::peer_thumbprint(&p.b.me).expect("a thumbprint");
    let r =
        p.ma.request(p.b.dest, &kid, 99, vec![], Duration::from_secs(1))
            .await;
    assert!(
        matches!(r, Err(MeshError::Dial(LinkError::Suspended))),
        "{r:?}"
    );
    assert_eq!(refusals(&p.ma), 0, "{:?}", p.ma.metrics_totals());
    // A bulk start on a link whose peer agreed does nothing while quiet.
    p.ma.sh.bulk.agree(&p.b.me);
    let (tx, _rx) = mpsc::channel(1);
    let (mut bulk_tx, mut bulk_peer) = (None, None);
    maybe_start_bulk(
        &p.ma.sh,
        LinkHandle(9_999),
        &p.b.me,
        None,
        &tx,
        &mut bulk_tx,
        &mut bulk_peer,
    );
    assert!(bulk_tx.is_none() && bulk_peer.is_none());
    assert!(!p.ma.sh.bulk.is_up(&p.b.me));
    assert_eq!(p.ma.sh.life.gate.sessions(), 0);
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a Critical node that still dials a new bulk link: with the
/// peer wanted on the bulk plane, no bulk dial starts at tier 2 (counted
/// once), and it starts once the ladder has come back to tier 0.
#[tokio::test(start_paused = true)]
async fn critical_pressure_holds_a_new_bulk_dial_until_the_tier_comes_back() {
    let p = pair_custom(
        |l| l,
        |c| {
            c.wire.bulk_repl = true;
            c.wire.media_plane = true;
        },
    )
    .await;
    p.ma.set_load_pressure(LoadPressure::Critical);
    p.ma.sh
        .media_state
        .lock()
        .unwrap()
        .bulk_dests
        .insert(p.b.dest);
    step_by(&p.clock, 5_000, 50).await;
    assert_eq!(total(&p.ma, "mesh_bulk_dial_started"), 0, "held at tier 2");
    assert_eq!(total(&p.ma, "mesh_load_bulk_dial_held"), 1);
    p.ma.set_load_pressure(LoadPressure::Normal);
    step_by(&p.clock, 190_000, 100).await;
    assert_eq!(p.ma.service_tier(), ServiceTier::FullOps);
    until(
        &p.clock,
        "the bulk dial starts at tier 0",
        10_000,
        || async { total(&p.ma, "mesh_bulk_dial_started") >= 1 },
    )
    .await;
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

async fn per_second(parks: &impl Fn() -> u64, secs: u64) -> Vec<u64> {
    let mut v = Vec::new();
    for _ in 0..secs {
        let b = parks();
        tokio::time::sleep(Duration::from_secs(1)).await;
        v.push(parks() - b);
    }
    v
}

/// Would catch ANY timer that keeps firing while suspended, named or not.
/// The measure is runtime parks per virtual second (a park is what a timer
/// wake costs a phone). Three windows of one hour, stepped by the second:
/// no nodes at all (the baseline: the test's own sleep), two running nodes,
/// and the same two nodes suspended. The suspended window must equal the
/// baseline second for second once the teardown (the first two seconds, where
/// links close and tasks end) is over: the set of wakes a suspended node owns
/// is EMPTY. The one thing that can run is an inbound link-up, which is
/// closed and counted (`mesh_node_link_closed_suspended`, tested apart).
#[tokio::test(start_paused = true)]
async fn a_suspended_node_owns_no_wake_ups() {
    let parks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .worker_park_count(0)
    };
    let base = per_second(&parks, 3_600).await;
    let base_max = *base.iter().max().expect("steps");

    let p = pair_custom(
        |l| l,
        |c| {
            c.wire.bulk_repl = true;
            c.wire.media_plane = true;
            c.onion = None;
        },
    )
    .await;
    let running = per_second(&parks, 60).await;
    assert!(
        running.iter().sum::<u64>() > 60 * base_max * 2,
        "running nodes wake far more than the baseline: {running:?} against {base_max}"
    );

    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    assert!(p.mb.suspend(Duration::from_secs(5)).await);
    let susp = per_second(&parks, 3_600).await;
    let late: Vec<(usize, u64)> = susp
        .iter()
        .copied()
        .enumerate()
        .skip(2)
        .filter(|(_, n)| *n > base_max)
        .collect();
    assert!(
        late.is_empty(),
        "a timer fired while suspended at these seconds (parks above the baseline {base_max}): {late:?}"
    );
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Time spent suspended is not time. The node's clock stops at the end of a
/// suspend and goes on at the start of the resume, so a deadline stamped
/// before the sleep is read after it as if the sleep had not been; the wall
/// reading, which is the world's time, does not stop. An hour asleep moves
/// the awake reading by exactly nothing and the wall reading by exactly an
/// hour.
#[tokio::test(start_paused = true)]
async fn time_spent_suspended_is_not_awake_time() {
    let p = pair().await;
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    let (awake, wall, instant) = (
        p.ma.sh.clock.now_ms(),
        p.ma.sh.clock.wall_ms(),
        p.ma.sh.life.awake.instant(),
    );
    step_by(&p.clock, 3_600_000, 600_000).await;
    assert_eq!(p.ma.sh.clock.now_ms(), awake, "frozen while suspended");
    p.ma.resume().await;
    assert_eq!(p.ma.sh.clock.now_ms(), awake, "the hour is not in it");
    assert_eq!(p.ma.sh.life.awake.since(instant), Duration::ZERO);
    assert_eq!(
        p.ma.sh.clock.wall_ms(),
        wall + 3_600_000,
        "the world's hour"
    );
    step(&p.clock, 1_000).await;
    assert_eq!(p.ma.sh.clock.now_ms(), awake + 1_000);
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// "This peer cannot open a media link" bars it for ten awake minutes: the
/// bar is a patience window, and an hour asleep does not lift it.
#[tokio::test(start_paused = true)]
async fn the_no_media_bar_is_not_lifted_by_the_time_asleep() {
    let p = pair().await;
    let dest = [0x5a; 16];
    media_dial_failed(&p.ma.sh, dest);
    media_dial_failed(&p.ma.sh, dest);
    let barred = |sh: &Arc<Shared>| {
        sh.media_state
            .lock()
            .unwrap()
            .no_media
            .get(&dest)
            .is_some_and(|until| *until > sh.life.awake.instant())
    };
    assert!(barred(&p.ma.sh), "two failed dials bar the peer");
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    step_by(&p.clock, 3_600_000, 600_000).await;
    p.ma.resume().await;
    assert!(barred(&p.ma.sh), "an hour asleep is not ten minutes awake");
    step_by(&p.clock, 600_000, 60_000).await;
    assert!(!barred(&p.ma.sh), "ten awake minutes lift it");
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// A verdict the host pushes "for ten minutes" is the world's ten minutes:
/// it is over when the host's clock says so, asleep or not.
#[tokio::test(start_paused = true)]
async fn a_host_verdict_ttl_counts_the_time_asleep() {
    let p = pair().await;
    p.ma.set_gate(
        Scope::UnknownLink,
        GateVerdict::Refuse("test_refuse"),
        Duration::from_mins(10),
    )
    .unwrap();
    let verdict = || p.ma.sh.rec.verdict_for(LinkHandle(u64::MAX), None, false);
    assert_eq!(verdict(), GateVerdict::Refuse("test_refuse"));
    assert!(p.ma.suspend(Duration::from_secs(5)).await);
    step_by(&p.clock, 3_600_000, 600_000).await;
    p.ma.resume().await;
    assert_eq!(verdict(), GateVerdict::Allow, "the hour asleep counted");
    for m in [p.ma, p.mb] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// An envelope's lifetime is the world's time. A sealed send waits for a
/// forwarder with a sixty-second ttl; the node sleeps for two minutes; on
/// resume the real `mail_loop` finds it past its ttl and the host hears
/// `Expired`. With the mailbox on the awake clock the sleep would not count
/// and the envelope would wait another minute.
#[tokio::test(start_paused = true)]
async fn a_held_envelopes_ttl_runs_through_the_sleep() {
    let net = MemNet::new(12);
    let a = spec(&net, "a", 0xa1);
    let clock = Arc::new(ManualClock::with_wall(1_000, 1_700_000_000_000));
    let log = Arc::new(super::MailLog::default());
    let mut c = cfg_on(&clock, &a, a.layer.clone(), vec![]);
    c.wire.mail_host = Some(log.clone());
    let m = Mesh::start(c).await.unwrap();
    let id = [0x11u8; 16];
    m.send_sealed(
        id,
        [0x77u8; RECIPIENT_LEN],
        60,
        SealedScope::Stranger,
        Arc::from(&b"held"[..]),
    )
    .unwrap();
    step(&clock, 1_000).await;
    // No forwarder: it waits, and the host is told so once (not final).
    let waiting = vec![(id, SendOutcome::Waiting)];
    assert_eq!(
        *log.outcomes.lock().unwrap(),
        waiting,
        "no forwarder: it waits"
    );
    assert!(m.suspend(Duration::from_secs(5)).await);
    step_by(&clock, 120_000, 10_000).await;
    assert_eq!(
        *log.outcomes.lock().unwrap(),
        waiting,
        "nothing runs while suspended"
    );
    m.resume().await;
    step(&clock, 100).await;
    let got = log.outcomes.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[1].0, id);
    assert!(matches!(got[1].1, SendOutcome::Expired), "{:?}", got[1].1);
    m.shutdown(Duration::from_secs(2)).await;
}

/// Would catch an ended replication session kept whole or kept forever
/// (#1117): while the link is up the gauges show a live session; once the
/// peer is gone the session is kept as one fixed-size entry, and after the
/// idle bound the node's sweep drops it, with no session ending to do it.
#[tokio::test(start_paused = true)]
async fn an_ended_session_is_kept_compact_and_dropped_after_the_idle_bound() {
    const IDLE_MS: u64 = 300_000;
    let p = pair_custom(
        |l| l,
        |c| {
            c.wire.kept_sessions = KeptSessionsConfig {
                max: 4,
                idle_ms: IDLE_MS,
            };
        },
    )
    .await;
    put(&p.a, &p.ma, b"before").await;
    until(&p.clock, "b holds before", 5_000, || async {
        holds(&p.b, b"before").await
    })
    .await;
    let g = p.ma.replication_sessions();
    assert!(g.live >= 1, "{g:?}");
    assert_eq!(g.kept, 0, "{g:?}");

    let Pair {
        a,
        b,
        ma,
        mb,
        clock,
    } = p;
    mb.shutdown(Duration::from_secs(2)).await;
    until(&clock, "a's session ended and was kept", 20_000, || async {
        let g = ma.replication_sessions();
        g.live == 0 && g.kept == 1
    })
    .await;
    let g = ma.replication_sessions();
    assert!(ma.sh.lock().sessions.contains(&b.me));
    assert!(
        g.kept_bytes > 0 && g.kept_bytes < 2_048,
        "one fixed-size entry: {g:?}"
    );
    assert_eq!((g.evicted, g.expired), (0, 0), "{g:?}");

    step_by(&clock, IDLE_MS + KEPT_SWEEP_EVERY_MS, 1_000).await;
    let g = ma.replication_sessions();
    assert_eq!((g.kept, g.kept_bytes, g.expired), (0, 0, 1), "{g:?}");
    assert_eq!(total(&ma, TOKEN_KEPT_EXPIRED), 1);
    assert!(!ma.sh.lock().sessions.contains(&b.me));
    let _ = a;
    ma.shutdown(Duration::from_secs(2)).await;
}
