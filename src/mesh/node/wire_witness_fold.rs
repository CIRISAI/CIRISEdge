//! Node-level witnesses of a link fold (one link per peer, rule 1 of the dial
//! policy) under per-link state: a join held for the owner, a request in
//! flight, the handle a contact-code dial returned. Through `Mesh::start` on
//! `MemNet` and `MemStore`.
//!
//! Every witness orders the events itself: the owner dials the device (link
//! one, the owner the dialler), the device then dials the owner's contact code
//! (link two, the device the dialler). The two links have different diallers,
//! so the fold is the ruled tie-break on the dialler's destination hash and
//! nothing else: with the owner's hash above the device's, the NEW link wins;
//! below, the OLD one. No announce is heard by anyone, so no other dial runs.
//!
//! A child of `node::tests`; uses its helpers (`spec`, `config`, `learn`,
//! `eventually`, `Recorder`).

use std::sync::atomic::AtomicBool;

use super::*;
use crate::mesh::wire::anchor::{CodeDialNotice, CodeDialStatus};
use crate::store_port::{AnchorOutcome, ContactCode, ContactKind, DialHints};

/// The owner's destination byte when the new (code) link wins the fold.
const OWNER_HIGH: u8 = 0xb2;
/// The owner's destination byte when the old link wins the fold.
const OWNER_LOW: u8 = 0x11;
/// The device's destination byte.
const DEVICE: u8 = 0x5e;

fn thumb(name: &str) -> [u8; 32] {
    sha(format!("id:{name}").as_bytes())
}

fn code() -> ContactCode {
    ContactCode::new(b"owner-node-code")
}

/// A node's layer: it announces to nobody (only the dials a witness orders
/// happen), and it can swallow what this node sends on one link (a frame
/// lost in flight on a link that is about to close).
struct Quiet {
    inner: Arc<MemLink>,
    swallow: StdMutex<Option<LinkHandle>>,
    swallowed: AtomicBool,
}

impl Quiet {
    fn new(inner: Arc<MemLink>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            swallow: StdMutex::new(None),
            swallowed: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl LinkLayer for Quiet {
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
        if *self.swallow.lock().unwrap() == Some(link) {
            self.swallowed.store(true, Ordering::SeqCst);
            return Ok(());
        }
        self.inner.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        self.inner.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.inner.part_size(link)
    }
    async fn announce(&self, _app_data: Vec<u8>) -> Result<(), LinkError> {
        Ok(())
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
}

struct Fold {
    _net: MemNet,
    o: Spec,
    d: Spec,
    mo: MeshHandle,
    md: MeshHandle,
    ld: Arc<Quiet>,
    rec: Arc<Recorder>,
    eo: mpsc::Receiver<PairingEvent>,
    /// Link one, as the owner and the device name it.
    o_l1: LinkHandle,
    d_l1: LinkHandle,
}

/// The identity links of `m` to `dest`, in handle order.
fn links_to(m: &MeshHandle, dest: [u8; 16]) -> Vec<LinkHandle> {
    m.peers()
        .iter()
        .filter(|p| p.destination == Some(dest))
        .map(|p| p.link)
        .collect()
}

fn dups(m: &MeshHandle) -> u64 {
    m.metrics_totals()
        .get("mesh_dial_duplicate_link")
        .copied()
        .unwrap_or(0)
}

/// Owner and device with link one up and attributed at both ends, the owner
/// its dialler. The device's store knows the owner's contact code and anchors
/// the owner's hello to it.
async fn fold_pair(seed: u64, owner_dest: u8) -> Fold {
    let net = MemNet::new(seed);
    let mut o = spec(&net, "owner", owner_dest);
    o.kid = thumb("owner");
    let mut d = spec(&net, "device", DEVICE);
    d.kid = thumb("device");
    learn(&o, &d);
    learn(&d, &o);
    let lo = Quiet::new(o.layer.clone());
    let ld = Quiet::new(d.layer.clone());
    let mo = Mesh::start(config(&o, lo, vec![d.dest])).await.unwrap();
    let md = Mesh::start(config(&d, ld.clone(), vec![])).await.unwrap();
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mo.on_request(JOIN_REQUEST_KIND, rec.clone());
    let eo = mo.pairing_events().unwrap();
    // The device listens too (a join is refused where nobody listens).
    let _ = md.pairing_events().unwrap();
    eventually("link one is attributed at both ends", || async {
        mo.knows_peer(&d.me) && md.knows_peer(&o.me)
    })
    .await;
    let (o_l1, d_l1) = (links_to(&mo, d.dest), links_to(&md, o.dest));
    assert_eq!((o_l1.len(), d_l1.len()), (1, 1), "one link each way");
    let mut id = [0u8; 64];
    id[..32].copy_from_slice(&o.route.reticulum_x25519_pubkey);
    id[32..].copy_from_slice(&o.route.reticulum_ed25519_pubkey);
    d.store.program_hints(
        code(),
        DialHints {
            node: o.me.clone(),
            transport_identity: Box::new(id),
            hints: vec![],
            identity: None,
            kind: Some(ContactKind::Node),
        },
    );
    d.store
        .program_anchor(AnchorOutcome::Anchored { peer: o.me.clone() });
    Fold {
        _net: net,
        o,
        d,
        mo,
        md,
        ld,
        rec,
        eo,
        o_l1: o_l1[0],
        d_l1: d_l1[0],
    }
}

/// The next code shown to the owner.
async fn next_show(rx: &mut mpsc::Receiver<PairingEvent>) -> PairingCode {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
            Ok(Some(PairingEvent::Show(c))) => return c,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!("no pairing code was shown"),
        }
    }
}

/// The next move of a code the owner is told of.
async fn next_moved(rx: &mut mpsc::Receiver<PairingEvent>) -> (LinkHandle, LinkHandle) {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
            Ok(Some(PairingEvent::Moved { from, to, code })) => {
                assert_eq!(code.link, to);
                return (from, to);
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!("the owner was never told the code moved"),
        }
    }
}

/// Wait until the fold is done: one link each way, and it is not `gone`.
async fn folded(owner: &MeshHandle, device: &MeshHandle, o: [u8; 16], d: [u8; 16]) {
    eventually("the fold left one link each way", || async {
        let (a, b) = (links_to(owner, d), links_to(device, o));
        a.len() == 1 && b.len() == 1 && dups(owner) + dups(device) >= 1
    })
    .await;
}

/// Replication sessions running for the peer now: started less ended.
fn live_sessions(m: &MeshHandle) -> i64 {
    let t = m.metrics_totals();
    let n = |k: &str| i64::try_from(t.get(k).copied().unwrap_or(0)).unwrap();
    n("mesh_node_repl_started") - n("mesh_node_repl_ended")
}

/// After a fold: exactly one replication session runs at each end, on the
/// survivor, and a row written at either end reaches the other.
async fn survivor_replicates(o: &Spec, mo: &MeshHandle, d: &Spec, md: &MeshHandle, tag: &str) {
    eventually("one live replication session at each end", || async {
        live_sessions(mo) == 1 && live_sessions(md) == 1
    })
    .await;
    let (ro, rd) = (
        format!("row-from-owner-{tag}"),
        format!("row-from-device-{tag}"),
    );
    put(o, mo, ro.as_bytes()).await;
    put(d, md, rd.as_bytes()).await;
    eventually_dumping(
        "rows cross the survivor both ways",
        &[mo, md],
        &[o, d],
        || async { holds(d, ro.as_bytes()).await && holds(o, rd.as_bytes()).await },
    )
    .await;
}

fn no_denial(m: &MeshHandle) {
    let r = m.refusal_totals();
    assert!(
        !r.contains_key("mesh_pairing_denied"),
        "a fold is not the owner's denial: {r:?}"
    );
    assert!(!r.contains_key("mesh_pairing_unknown_link"), "{r:?}");
}

/// Witness one of the field report, new link wins. Would catch the held join
/// dying with the link it came on: the device asks on link one, the owner is
/// shown the code on link one and the join is held; the device then dials the
/// owner's contact code, the new link wins the fold and link one closes at
/// both ends. The owner is told the code moved, confirms on the handle it was
/// SHOWN (now closed), and the join is released exactly once and answered.
#[tokio::test]
async fn node_fold_new_link_wins_the_held_join_moves_and_the_owner_confirms_on_the_shown_handle() {
    let f = fold_pair(91, OWNER_HIGH).await;
    let Fold {
        o,
        d,
        mo,
        md,
        rec,
        mut eo,
        o_l1,
        ..
    } = f;
    let device = md.request(
        o.dest,
        &o.kid,
        JOIN_REQUEST_KIND,
        b"join-me".to_vec(),
        Duration::from_secs(20),
    );
    let owner = async {
        let shown = next_show(&mut eo).await;
        assert_eq!(shown.link, o_l1, "the join came on link one");
        assert!(rec.0.lock().unwrap().is_empty(), "held for the owner");
        let code_link = md.dial_contact_code(&code()).await.expect("dialled");
        folded(&mo, &md, o.dest, d.dest).await;
        assert!(!links_to(&mo, d.dest).contains(&o_l1), "link one lost");
        let (from, to) = next_moved(&mut eo).await;
        assert_eq!(from, o_l1);
        assert_eq!(links_to(&mo, d.dest), vec![to], "moved to the survivor");
        mo.confirm_pairing(shown.link)
            .await
            .expect("the handle the owner was shown is still understood");
        code_link
    };
    let (res, code_link) = tokio::join!(device, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1, "released exactly once");
    no_denial(&mo);
    // The code dial's link is the survivor here: its handle stays live.
    assert_eq!(md.current_link(code_link), Some(code_link));
    survivor_replicates(&o, &mo, &d, &md, "new-wins").await;
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// Witness one, old link wins. Would catch a join stranded on the link the
/// fold closes when that is the NEW link: the device asks on the code link
/// it just dialled (ordered onto it by handle), link one (older) wins the
/// fold and the code link closes. Whichever way the frames race the fold, the
/// join reaches the owner on the survivor, the owner confirms on the handle
/// it was shown, and the join is released exactly once and answered.
#[tokio::test]
async fn node_fold_old_link_wins_a_join_sent_on_the_code_link_is_confirmed_on_the_survivor() {
    let f = fold_pair(92, OWNER_LOW).await;
    let Fold {
        o,
        d,
        mo,
        md,
        rec,
        mut eo,
        o_l1,
        ..
    } = f;
    let code_link = md.dial_contact_code(&code()).await.expect("dialled");
    eventually("the code link is keyed (or already folded)", || async {
        md.current_link(code_link).is_some()
    })
    .await;
    let device = md.request_on(
        code_link,
        o.dest,
        &o.kid,
        JOIN_REQUEST_KIND,
        b"join-me".to_vec(),
        Duration::from_secs(20),
    );
    let owner = async {
        let shown = next_show(&mut eo).await;
        folded(&mo, &md, o.dest, d.dest).await;
        assert_eq!(links_to(&mo, d.dest), vec![o_l1], "link one survived");
        mo.confirm_pairing(shown.link)
            .await
            .expect("the handle the owner was shown is still understood");
    };
    let (res, ()) = tokio::join!(device, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1, "released exactly once");
    no_denial(&mo);
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// A fold in mid-request loses no request. Would catch a request lost with
/// the link it was in flight on: the device's join on link one never leaves
/// (the layer swallows it, as a frame queued on a closing link is lost), the
/// code dial's new link wins the fold, and the device proves the same request
/// again on the survivor. The owner is shown it there, confirms, and the
/// device is answered, the request run once.
#[tokio::test]
async fn node_fold_a_request_lost_in_flight_on_the_folded_link_is_proven_again_on_the_survivor() {
    let f = fold_pair(93, OWNER_HIGH).await;
    let Fold {
        o,
        d,
        mo,
        md,
        ld,
        rec,
        mut eo,
        d_l1,
        ..
    } = f;
    *ld.swallow.lock().unwrap() = Some(d_l1);
    let device = md.request(
        o.dest,
        &o.kid,
        JOIN_REQUEST_KIND,
        b"join-me".to_vec(),
        Duration::from_secs(20),
    );
    let owner = async {
        eventually("the join went out on link one, and was lost", || async {
            ld.swallowed.load(Ordering::SeqCst)
        })
        .await;
        let _code_link = md.dial_contact_code(&code()).await.expect("dialled");
        let shown = next_show(&mut eo).await;
        folded(&mo, &md, o.dest, d.dest).await;
        assert_eq!(links_to(&mo, d.dest), vec![shown.link], "on the survivor");
        mo.confirm_pairing(shown.link).await.expect("confirmed");
    };
    let (res, ()) = tokio::join!(device, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1, "run once");
    assert!(
        md.metrics_totals()
            .get("mesh_request_reissued")
            .copied()
            .unwrap_or(0)
            >= 1,
        "proven again: {:?}",
        md.metrics_totals()
    );
    no_denial(&mo);
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// Witness two. Would catch a contact-code dial that hands the host a handle
/// the fold then closes, with nothing to say so: link one (older) wins, the
/// code link is folded away; the handle the dial returned still names a live
/// link (the survivor), still gives a frame sender, and the host is told the
/// dial was superseded, by which link.
#[tokio::test]
async fn node_fold_the_handle_a_code_dial_returned_names_the_survivor_after_the_fold() {
    let f = fold_pair(94, OWNER_LOW).await;
    let Fold {
        o, d, mo, md, d_l1, ..
    } = f;
    let code_link = md.dial_contact_code(&code()).await.expect("dialled");
    assert_ne!(code_link, d_l1, "the dial made a second link");
    folded(&mo, &md, o.dest, d.dest).await;
    assert_eq!(links_to(&md, o.dest), vec![d_l1], "link one survived");
    assert!(
        md.frame_sender(code_link).is_some(),
        "the dial's handle still sends"
    );
    assert_eq!(md.current_link(code_link), Some(d_l1));
    let mut told: Vec<CodeDialNotice> = Vec::new();
    eventually("the host is told the dial was superseded", || {
        told.extend(md.code_dial_notices());
        let hit = told.iter().any(|n| {
            n.link == Some(code_link) && n.status == CodeDialStatus::Superseded { by: d_l1 }
        });
        async move { hit }
    })
    .await;
    survivor_replicates(&o, &mo, &d, &md, "old-wins").await;
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// The lead's crossing: both ends dial each other at start (each prefers the
/// other; every delivery is delayed 5 to 20 ms, so both dials are out before
/// either link is up). Two links, different diallers: the link dialled by the
/// lower destination hash survives at both ends, whichever end folds first
/// and whichever close arrives first. Would catch a replication session that
/// belonged to the folded link and never (re)starts on the survivor: one live
/// session at each end, rows cross both ways.
async fn crossing(seed: u64, a_dest: u8, b_dest: u8) {
    let net = MemNet::new(seed);
    net.delay_ms(5..=20);
    let (a, b) = (spec(&net, "a", a_dest), spec(&net, "b", b_dest));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(config(&a, Quiet::new(a.layer.clone()), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(config(&b, Quiet::new(b.layer.clone()), vec![a.dest]))
        .await
        .unwrap();
    folded(&ma, &mb, a.dest, b.dest).await;
    survivor_replicates(&a, &ma, &b, &mb, "crossing").await;
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn node_fold_a_crossing_won_by_the_first_started_end_replicates_on_the_survivor() {
    crossing(95, 0x11, 0xb2).await;
}

#[tokio::test]
async fn node_fold_a_crossing_won_by_the_second_started_end_replicates_on_the_survivor() {
    crossing(96, 0xb2, 0x11).await;
}
