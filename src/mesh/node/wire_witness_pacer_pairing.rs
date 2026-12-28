//! Node-level witnesses for the pairing code and the pacer, through
//! `Mesh::start` and `MeshHandle` on `MemNet` and `MemStore`.
//!
//! This file is a child of `node::tests` and uses its helpers (`spec`,
//! `config`, `learn`, `know`, `eventually`, `put`, `holds`, `Recorder`). The
//! integrator adds, at the bottom of `src/mesh/node/tests.rs`:
//!
//! ```ignore
//! #[path = "wire_witness_pacer_pairing.rs"]
//! mod wire_witness_pacer_pairing;
//! ```
//!
//! No test-only accessor is needed: everything reads `MeshHandle`'s public
//! surface (`pairing_code`, `confirm_pairing`, `deny_pairing`,
//! `pairing_events`, `refusal_totals`, `metrics_totals`, `request`,
//! `on_request`) and a link-layer wrapper that reports a profile and records
//! what the pacer pushes into `set_egress`.
//!
//! Each test is named as a sentence and says in its doc line what it would
//! catch. Written unbuilt: run them with `cargo test --lib -- mesh::node::tests::wire_witness`.

use std::sync::atomic::AtomicU64;

use super::*;
use crate::mesh::pairing_code::pairing_digits;

/// The join request's kind in these witnesses.
const JOIN_KIND: u32 = 2;

fn thumb(name: &str) -> [u8; 32] {
    sha(format!("id:{name}").as_bytes())
}

/// The stock node with its own key thumbprint set to the one its identity
/// reference carries, so both ends of a link name the same two thumbprints
/// and the pairing code can match.
fn paired(net: &MemNet, name: &'static str, dest: u8) -> Spec {
    let mut s = spec(net, name, dest);
    s.kid = thumb(name);
    s
}

/// The next code shown on a pairing event stream.
async fn next_show(rx: &mut mpsc::Receiver<PairingEvent>) -> PairingCode {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
            Ok(Some(PairingEvent::Show(c))) => return c,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!("no pairing code was shown"),
        }
    }
}

/// What the owner does with the join it is shown.
#[derive(Clone, Copy)]
enum Decision {
    Confirm,
    Deny,
    Nothing,
}

/// The two nodes of a join: B is the owner (it never learns S), S is the
/// device asking to be bound (it learns B's route from B's Hello).
struct Join {
    // Kept alive for the life of the test.
    _net: MemNet,
    b: Spec,
    mb: MeshHandle,
    ms: MeshHandle,
    rec: Arc<Recorder>,
    eb: mpsc::Receiver<PairingEvent>,
    es: mpsc::Receiver<PairingEvent>,
}

async fn join_pair(seed: u64, ttl_ms: Option<u64>) -> Join {
    let net = MemNet::new(seed);
    let (b, s) = (paired(&net, "b", 0xb2), paired(&net, "s", 0x5e));
    learn(&s, &b);
    let mut cb = config(&b, b.layer.clone(), vec![]);
    if let Some(ttl_ms) = ttl_ms {
        cb.wire.pairing = PairingConfig {
            ttl_ms,
            ..PairingConfig::default()
        };
    }
    let mb = Mesh::start(cb).await.unwrap();
    let ms = Mesh::start(config(&s, s.layer.clone(), vec![]))
        .await
        .unwrap();
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(JOIN_KIND, rec.clone());
    let eb = mb.pairing_events().unwrap();
    let es = ms.pairing_events().unwrap();
    Join {
        _net: net,
        b,
        mb,
        ms,
        rec,
        eb,
        es,
    }
}

/// The owner's side while the device's request is in flight: both screens
/// show a code, the request is held, then the owner decides.
async fn owner_side(
    mb: &MeshHandle,
    eb: &mut mpsc::Receiver<PairingEvent>,
    es: &mut mpsc::Receiver<PairingEvent>,
    rec: &Recorder,
    decision: Decision,
) -> (PairingCode, PairingCode) {
    let at_b = next_show(eb).await;
    let at_s = next_show(es).await;
    // The owner has not decided: the request waits, the host handler has
    // seen nothing, and the code is on the owner's handle.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        rec.0.lock().unwrap().is_empty(),
        "a join request is held until the owner decides"
    );
    assert_eq!(mb.pairing_code(at_b.link), Some(at_b.clone()));
    match decision {
        Decision::Confirm => mb.confirm_pairing(at_b.link).await.unwrap(),
        Decision::Deny => mb.deny_pairing(at_b.link).await.unwrap(),
        Decision::Nothing => {}
    }
    (at_b, at_s)
}

fn assert_same_code(at_b: &PairingCode, at_s: &PairingCode) {
    assert_eq!(at_b.digits, at_s.digits, "both screens show one code");
    assert_eq!(at_b.words, at_s.words);
    // The code is the construction over the two nodes' key thumbprints.
    let n = u8::try_from(at_b.digits.len()).unwrap();
    let want = pairing_digits(&thumb("b"), &thumb("s"), n).unwrap();
    assert_eq!(at_b.digits, want);
}

/// Would catch a join that is not gated on the owner, or a code that differs
/// between the screens: both ends show the same code, the request is held
/// until the owner confirms on the dialled end, and then it reaches the host
/// handler with the device's key record and is answered.
#[tokio::test]
async fn node_a_join_shows_one_code_at_both_ends_is_held_and_a_confirm_releases_it() {
    let mut j = join_pair(61, None).await;
    let t = Duration::from_secs(20);
    let (res, (at_b, at_s)) = tokio::join!(
        j.ms.request(j.b.dest, &j.b.kid, JOIN_KIND, b"join-me".to_vec(), t),
        owner_side(&j.mb, &mut j.eb, &mut j.es, &j.rec, Decision::Confirm),
    );
    assert_same_code(&at_b, &at_s);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    {
        let got = j.rec.0.lock().unwrap();
        assert_eq!(got.len(), 1, "released exactly once");
        assert_eq!(got[0].payload, b"join-me");
        assert_eq!(&*got[0].key_record, b"key-record:s");
        assert_eq!(got[0].peer, None, "the device is still a stranger");
    }
    let totals = j.mb.refusal_totals();
    assert!(!totals.contains_key("mesh_pairing_denied"));
    assert!(!totals.contains_key("mesh_pairing_expired"));
    j.ms.shutdown(Duration::from_secs(2)).await;
    j.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a deny that lets the request through, or one the device never
/// hears of: the owner denies, the host handler never sees the request, the
/// device is answered `Refused` by name, and the refusal is counted.
#[tokio::test]
async fn node_a_join_the_owner_denies_is_refused_by_name_and_never_reaches_the_handler() {
    let mut j = join_pair(62, None).await;
    let t = Duration::from_secs(20);
    let (res, (at_b, at_s)) = tokio::join!(
        j.ms.request(j.b.dest, &j.b.kid, JOIN_KIND, b"join-me".to_vec(), t),
        owner_side(&j.mb, &mut j.eb, &mut j.es, &j.rec, Decision::Deny),
    );
    assert_same_code(&at_b, &at_s);
    let (status, _) = res.unwrap();
    assert_eq!(status, Status::Refused("mesh_pairing_denied".to_owned()));
    assert!(j.rec.0.lock().unwrap().is_empty());
    assert_eq!(j.mb.refusal_totals().get("mesh_pairing_denied"), Some(&1));
    j.ms.shutdown(Duration::from_secs(2)).await;
    j.mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a code that waits for ever: the owner never decides, the code
/// expires after its ttl, the request is refused by name (not left hanging),
/// the handler never sees it, and the code is withdrawn from the handle.
#[tokio::test]
async fn node_a_join_nobody_decides_expires_and_is_refused_by_name() {
    let mut j = join_pair(63, Some(1_500)).await;
    let t = Duration::from_secs(20);
    let started = tokio::time::Instant::now();
    let (res, (at_b, at_s)) = tokio::join!(
        j.ms.request(j.b.dest, &j.b.kid, JOIN_KIND, b"join-me".to_vec(), t),
        owner_side(&j.mb, &mut j.eb, &mut j.es, &j.rec, Decision::Nothing),
    );
    assert_same_code(&at_b, &at_s);
    let (status, _) = res.unwrap();
    assert_eq!(status, Status::Refused("mesh_pairing_expired".to_owned()));
    assert!(
        started.elapsed() >= Duration::from_millis(1_400),
        "refused only when the ttl ran out: {:?}",
        started.elapsed()
    );
    assert!(j.rec.0.lock().unwrap().is_empty());
    assert_eq!(j.mb.pairing_code(at_b.link), None, "the code is withdrawn");
    assert_eq!(j.mb.refusal_totals().get("mesh_pairing_expired"), Some(&1));
    j.ms.shutdown(Duration::from_secs(2)).await;
    j.mb.shutdown(Duration::from_secs(2)).await;
}

/// A link layer that reports a profile, a reading the test sets, and records
/// every `set_egress` the pacer pushes.
struct Profiled {
    inner: Arc<MemLink>,
    bitrate: Option<u64>,
    age: AtomicU64,
    pushed: StdMutex<Vec<(Option<u64>, u64, u64)>>,
}

impl Profiled {
    fn new(inner: Arc<MemLink>, bitrate: Option<u64>) -> Self {
        Self {
            inner,
            bitrate,
            age: AtomicU64::new(u64::MAX),
            pushed: StdMutex::new(Vec::new()),
        }
    }

    fn all(&self) -> Vec<(Option<u64>, u64, u64)> {
        self.pushed.lock().unwrap().clone()
    }

    fn last(&self) -> Option<(Option<u64>, u64, u64)> {
        self.pushed.lock().unwrap().last().copied()
    }
}

#[async_trait]
impl LinkLayer for Profiled {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.inner.dial(to).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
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
    fn link_profile(&self, link: LinkHandle) -> crate::mesh::link::LinkProfile {
        crate::mesh::link::LinkProfile {
            bitrate_bps: self.bitrate,
            mtu: self.inner.part_size(link),
            half_duplex: false,
        }
    }
    fn egress_age_ms(&self) -> Option<u64> {
        match self.age.load(Ordering::SeqCst) {
            u64::MAX => None,
            a => Some(a),
        }
    }
    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        self.pushed
            .lock()
            .unwrap()
            .push((rate_bps, floor_bps, media_age_bound_ms));
    }
}

/// The rate in force on each of a node's links, from the node's own pacers.
fn link_rates(m: &MeshHandle) -> Vec<f64> {
    let links: Vec<LinkHandle> = m.peers().iter().map(|p| p.link).collect();
    let g =
        m.sh.pacers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    links.iter().filter_map(|l| g.rate_bps(*l)).collect()
}

/// Would catch a claimed carrier that is not held to its claim, a link with
/// no claim that is held before it has been measured, and a link's pacer that
/// sets a rate at the layer. A link whose layer reports 100 kbit/s is paced at
/// no more than 0.9 of it, however the reading falls; a link whose layer
/// reports no rate is left unpaced (never zero, never held), its rows cross at
/// once with no pacer drop, and its own budget comes into force only when a
/// reading over the bound is measured. None of that reaches the layer: the
/// node's rate has one setter, and these nodes were told no uplink and run no
/// pacer task.
#[tokio::test]
async fn node_a_claimed_link_is_paced_under_its_claim_and_no_links_pacer_sets_the_layers_rate() {
    let net = MemNet::new(71);
    let (a, b) = (paired(&net, "a", 0xa1), paired(&net, "b", 0xb2));
    know(&a, &b);
    know(&b, &a);
    let pa = Arc::new(Profiled::new(a.layer.clone(), Some(100_000)));
    let pb = Arc::new(Profiled::new(b.layer.clone(), None));
    let ma = Mesh::start(config(&a, pa.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(config(&b, pb.clone(), vec![])).await.unwrap();
    eventually("attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;

    // The claimed end: each link's own pacer holds its rate at or under 0.9
    // of that link's 100 kbit/s claim.
    eventually("each of a's links is paced under its claim", || async {
        let rates = link_rates(&ma);
        !rates.is_empty() && rates.iter().all(|r| *r >= 1.0 && *r <= 90_000.0 + 1e-6)
    })
    .await;

    // The unclaimed end: unpaced, never zero, nothing held. Rows cross both
    // ways at once and no pacer drop is counted.
    assert!(link_rates(&mb).is_empty(), "no claim and no measurement");
    put(&a, &ma, b"row-from-a").await;
    put(&b, &mb, b"row-from-b").await;
    eventually("rows cross both ways", || async {
        holds(&b, b"row-from-a").await && holds(&a, b"row-from-b").await
    })
    .await;
    for t in ["pace_stale", "pace_overflow", "pace_blob_full"] {
        assert!(!ma.metrics_totals().contains_key(t), "{t}");
        assert!(!mb.metrics_totals().contains_key(t), "{t}");
    }

    // The first measurement brings the unclaimed link's own budget into force
    // (never zero); the claimed link stays under its claim whatever it reads.
    pb.age.store(1_000, Ordering::SeqCst);
    pa.age.store(1_000, Ordering::SeqCst);
    eventually("b's own measurement paces its link", || async {
        let rates = link_rates(&mb);
        !rates.is_empty() && rates.iter().all(|r| *r >= 64_000.0)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let rates = link_rates(&ma);
    assert!(
        rates.iter().all(|r| *r <= 90_000.0 + 1e-6),
        "no link of a rises above its claim, whatever it reads: {rates:?}"
    );
    // And through all of it nothing was set at either layer.
    assert!(pa.all().is_empty(), "{:?}", pa.all());
    assert!(pb.all().is_empty(), "{:?}", pb.all());
    assert_eq!(total_of(&ma, crate::mesh::node::TOKEN_UPLINK_RATE_SET), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

fn total_of(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// Would catch a server whose rate is not set, is set to the whole of what
/// its line takes, or is taken away or changed by a pacer. A node that was
/// told its uplink gives the layer that less five in a hundred from the
/// start, before any link and with no pacer task; with a pacer task, whose
/// budget is first out of force, then in force on a reading over the bound,
/// then lifted, every call still carries that one rate.
#[tokio::test]
async fn node_told_its_uplink_gives_the_layer_that_less_five_in_a_hundred_and_nothing_else() {
    let net = MemNet::new(72);
    // No pacer task: the rate is there all the same.
    let s = paired(&net, "s", 0x51);
    let ps = Arc::new(Profiled::new(s.layer.clone(), None));
    let mut cs = config(&s, ps.clone(), vec![]);
    cs.wire.uplink_bps = Some(2_000_000);
    let ms = Mesh::start(cs).await.unwrap();
    assert_eq!(ps.all(), vec![(Some(1_900_000), 8_000, 800)]);
    ms.shutdown(Duration::from_secs(2)).await;

    // With one (the blob plane is on).
    let a = paired(&net, "a", 0xa1);
    let pa = Arc::new(Profiled::new(a.layer.clone(), None));
    let mut ca = config(&a, pa.clone(), vec![]);
    ca.wire.uplink_bps = Some(20_000_000);
    ca.wire.blob = Some(crate::mesh::wire::blob::BlobWireConfig::default());
    let ma = Mesh::start(ca).await.unwrap();
    assert_eq!(pa.all().first(), Some(&(Some(19_000_000), 8_000, 800)));
    // The pacer's budget comes into force on a reading over the bound, and
    // says so to the layer with its floor.
    pa.age.store(1_000, Ordering::SeqCst);
    eventually("the pacer's budget is in force", || async {
        total_of(&ma, "mesh_budget_engaged") >= 1
    })
    .await;
    eventually("the pacer said so to the layer", || async {
        pa.all().len() >= 2
    })
    .await;
    // And lifts again.
    pa.age.store(u64::MAX, Ordering::SeqCst);
    eventually("the budget lifted", || async {
        total_of(&ma, "mesh_budget_lifted") >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        pa.all()
            .iter()
            .all(|(r, _, b)| *r == Some(19_000_000) && *b == 800),
        "one rate, whatever the pacer has: {:?}",
        pa.all()
    );
    ma.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a rate that is taken away again, which on leviculum
/// 0.36.0+ciris.3 can drop what the node passes on for others. A node that
/// was told no uplink has no rate until its pacer's budget is in force; it
/// then has the pacer's; and when the budget lifts it keeps a rate, one that
/// holds nothing back, and is never without one again.
#[tokio::test]
async fn node_whose_pacers_budget_lifts_keeps_a_rate_at_the_layer() {
    let net = MemNet::new(73);
    let a = paired(&net, "a", 0xa1);
    let pa = Arc::new(Profiled::new(a.layer.clone(), None));
    let mut ca = config(&a, pa.clone(), vec![]);
    ca.wire.blob = Some(crate::mesh::wire::blob::BlobWireConfig::default());
    let ma = Mesh::start(ca).await.unwrap();
    // Out of force: the pacer says so, and the layer is given no rate.
    eventually("the pacer spoke", || async { !pa.all().is_empty() }).await;
    assert!(
        pa.all().iter().all(|(r, _, _)| r.is_none()),
        "{:?}",
        pa.all()
    );
    assert_eq!(total_of(&ma, crate::mesh::node::TOKEN_UPLINK_RATE_SET), 0);

    pa.age.store(1_000, Ordering::SeqCst);
    eventually("the layer has the pacer's rate", || async {
        pa.last()
            .is_some_and(|(r, _, _)| r.is_some_and(|r| r >= 64_000))
    })
    .await;
    let set_at = pa.all().iter().position(|(r, _, _)| r.is_some()).unwrap();

    pa.age.store(u64::MAX, Ordering::SeqCst);
    eventually("the budget lifted", || async {
        total_of(&ma, "mesh_budget_lifted") >= 1
    })
    .await;
    eventually("the layer keeps a rate that holds nothing back", || async {
        pa.last().map(|(r, _, _)| r) == Some(Some(10_000_000_000))
    })
    .await;
    assert!(
        pa.all()[set_at..].iter().all(|(r, _, _)| r.is_some()),
        "never without a rate again: {:?}",
        pa.all()
    );
    assert!(total_of(&ma, crate::mesh::node::TOKEN_UPLINK_RATE_SET) >= 2);
    ma.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a first-contact join whose code names a key that never signed
/// it. B (the owner) never learns S, so S's link confirms as possession only
/// and the code at B is computed from the key S's handshake CLAIMS; S's join
/// is validly signed by another key ("mallory"). It is refused
/// `mesh_pairing_signer_not_claimed`: never held, never run, and no code for
/// it reaches the owner as one to confirm.
#[tokio::test]
async fn node_a_first_contact_join_signed_by_another_key_than_the_claim_is_refused() {
    let net = MemNet::new(68);
    let (b, s) = (paired(&net, "b", 0xb2), paired(&net, "s", 0x5e));
    learn(&s, &b);
    let mb = Mesh::start(config(&b, b.layer.clone(), vec![]))
        .await
        .unwrap();
    let mut cs = config(&s, s.layer.clone(), vec![]);
    let mallory: &[u8] = b"key-record:mallory";
    cs.signer = Arc::new(FakeSigner(mallory.to_vec()));
    cs.own_key_record = Arc::from(mallory);
    let ms = Mesh::start(cs).await.unwrap();
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mb.on_request(JOIN_KIND, rec.clone());
    let mut eb = mb.pairing_events().unwrap();
    let _es = ms.pairing_events().unwrap();
    let res = ms
        .request(
            b.dest,
            &b.kid,
            JOIN_KIND,
            b"join-me".to_vec(),
            Duration::from_secs(10),
        )
        .await;
    let r = mb.refusal_totals();
    let st = match res {
        Ok((st, _)) => st,
        Err(e) => panic!("the join was not refused: {e:?}; owner refusals {r:?}"),
    };
    assert_eq!(
        st,
        Status::Refused("mesh_pairing_signer_not_claimed".to_owned()),
        "owner refusals {r:?}"
    );
    assert_eq!(r.get("mesh_pairing_signer_not_claimed"), Some(&1), "{r:?}");
    assert!(!mb.knows_peer(&s.me), "the link stayed first contact");
    assert!(rec.0.lock().unwrap().is_empty(), "never run");
    while let Ok(ev) = eb.try_recv() {
        if let PairingEvent::Show(c) = &ev {
            assert_eq!(mb.pairing_code(c.link), None, "a code shown is withdrawn");
        }
        assert!(
            !matches!(ev, PairingEvent::Decided { .. }),
            "nothing about it was decided: {ev:?}"
        );
    }
    mb.shutdown(Duration::from_secs(2)).await;
    ms.shutdown(Duration::from_secs(2)).await;
}
