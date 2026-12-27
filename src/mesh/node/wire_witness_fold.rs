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

use std::sync::atomic::{AtomicBool, AtomicU64};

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
/// lost in flight on a link that is about to close). Armed with
/// [`Quiet::hold_next_confirmation`], the next link this node dials delivers
/// nothing this node sends once the far end has sent its first frame (the
/// handshake's answer): the confirmation never arrives, so the far end's
/// handshake on that link times out while this end has it keyed.
struct Quiet {
    inner: Arc<MemLink>,
    swallow: StdMutex<Option<LinkHandle>>,
    swallowed: AtomicBool,
    hold_armed: AtomicBool,
    held_link: Arc<StdMutex<Option<LinkHandle>>>,
    answered: Arc<AtomicBool>,
    held_frames: AtomicU64,
}

impl Quiet {
    fn new(inner: Arc<MemLink>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            swallow: StdMutex::new(None),
            swallowed: AtomicBool::new(false),
            hold_armed: AtomicBool::new(false),
            held_link: Arc::new(StdMutex::new(None)),
            answered: Arc::new(AtomicBool::new(false)),
            held_frames: AtomicU64::new(0),
        })
    }

    fn hold_next_confirmation(&self) {
        self.hold_armed.store(true, Ordering::SeqCst);
    }

    fn dialled(&self, r: Result<LinkHandle, LinkError>) -> Result<LinkHandle, LinkError> {
        if let Ok(h) = &r {
            if self.hold_armed.swap(false, Ordering::SeqCst) {
                *self.held_link.lock().unwrap() = Some(*h);
            }
        }
        r
    }
}

#[async_trait]
impl LinkLayer for Quiet {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        let r = self.inner.dial(to).await;
        self.dialled(r)
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        let r = self.inner.dial_with_identity(to, keys).await;
        self.dialled(r)
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if *self.held_link.lock().unwrap() == Some(link) && self.answered.load(Ordering::SeqCst) {
            self.held_frames.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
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
        // Every event passes through; the first frame the far end sends on
        // the held link (its answer) arms the hold before this node reads it.
        let mut inner = self.inner.take_events()?;
        let (tx, rx) = mpsc::channel(4096);
        let (held, answered) = (Arc::clone(&self.held_link), Arc::clone(&self.answered));
        tokio::spawn(async move {
            while let Some(ev) = inner.recv().await {
                if let LinkEvent::Data { link, .. } = &ev {
                    if *held.lock().unwrap() == Some(*link) {
                        answered.store(true, Ordering::SeqCst);
                    }
                }
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
        });
        Some(rx)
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
    fold_pair_signed(seed, owner_dest, None).await
}

/// [`fold_pair`], the device signing with `device_signer` when given.
async fn fold_pair_signed(
    seed: u64,
    owner_dest: u8,
    device_signer: Option<Arc<dyn RequestSigner>>,
) -> Fold {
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
    let mut dc = config(&d, ld.clone(), vec![]);
    if let Some(sg) = device_signer {
        dc.signer = sg;
    }
    let md = Mesh::start(dc).await.unwrap();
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
    let (mark_a, mark_b) = (ma.attributed_links(&b.me), mb.attributed_links(&a.me));
    survivor_replicates(&a, &ma, &b, &mb, "crossing").await;
    // `attributed_links`: each end names the one survivor it attributed, and
    // rows arrived on it at both ends after the mark.
    let (now_a, now_b) = (ma.attributed_links(&b.me), mb.attributed_links(&a.me));
    assert_eq!((now_a.len(), now_b.len()), (1, 1), "{now_a:?} {now_b:?}");
    assert_eq!(now_a[0].0, links_to(&ma, b.dest)[0]);
    assert_eq!(now_b[0].0, links_to(&mb, a.dest)[0]);
    let before = |m: &[(LinkHandle, u64)], l: LinkHandle| {
        m.iter().find(|(h, _)| *h == l).map_or(0, |(_, n)| *n)
    };
    assert!(now_a[0].1 > before(&mark_a, now_a[0].0));
    assert!(now_b[0].1 > before(&mark_b, now_b[0].0));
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

/// F2 of the fold review, end to end. Would catch a held join stranded by a
/// plain drop (no fold: no other link is up when its link closes, as when a
/// phone moves networks). The device's join is held on link one; link one
/// drops; the owner (who prefers the device) dials again. The device proves
/// its outstanding join again on the new link the moment it is up, the held
/// join follows it there, and the owner's confirm on the code it was SHOWN is
/// delivered once. No `Busy`, no second confirm, no denial.
#[tokio::test]
async fn node_a_held_join_whose_link_dropped_is_proven_again_when_a_link_comes_up() {
    let f = fold_pair(94, OWNER_HIGH).await;
    let Fold {
        _net: net,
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
        Duration::from_secs(25),
    );
    let owner = async {
        let shown = next_show(&mut eo).await;
        assert_eq!(shown.link, o_l1, "the join came on link one");
        assert!(rec.0.lock().unwrap().is_empty(), "held for the owner");
        // Link one drops at both ends; no other link is up.
        net.set_drop_link(o.dest, d.dest);
        let (from, to) = next_moved(&mut eo).await;
        assert_eq!(from, o_l1);
        assert_ne!(to, o_l1);
        // The join moves when the device proves it again on the new link;
        // the owner reaps the dropped link in its own step, which may come
        // just after. What must hold is that only the new link is left.
        eventually("only the new link is left", || async {
            links_to(&mo, d.dest) == vec![to]
        })
        .await;
        mo.confirm_pairing(shown.link)
            .await
            .expect("the handle the owner was shown is still understood");
    };
    let (res, ()) = tokio::join!(device, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1, "released exactly once");
    no_denial(&mo);
    let r = mo.refusal_totals();
    assert!(
        !r.contains_key(crate::mesh::request::TOKEN_KEY_PENDING),
        "{r:?}"
    );
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// F6 of the fold review: a decision binds the request it was shown for.
/// Would catch a confirm from a stale screen releasing a LATER join: the
/// device's first join is confirmed on link one; a fold then replaces link
/// one; the same device asks again on the survivor. A second confirm on link
/// one's handle (the owner's old screen) is refused and the new join stays
/// held until the owner confirms the code shown for it.
#[tokio::test]
async fn node_a_stale_confirm_never_releases_a_later_join_from_the_same_key() {
    let f = fold_pair(95, OWNER_HIGH).await;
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
    let first = md.request(
        o.dest,
        &o.kid,
        JOIN_REQUEST_KIND,
        b"join-a".to_vec(),
        Duration::from_secs(20),
    );
    let owner = async {
        let shown = next_show(&mut eo).await;
        assert_eq!(shown.link, o_l1);
        mo.confirm_pairing(shown.link).await.expect("confirmed");
    };
    let (res, ()) = tokio::join!(first, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 1);
    let _code_link = md.dial_contact_code(&code()).await.expect("dialled");
    folded(&mo, &md, o.dest, d.dest).await;
    let l2 = links_to(&mo, d.dest)[0];
    assert_ne!(l2, o_l1, "the new link won");
    let second = md.request(
        o.dest,
        &o.kid,
        JOIN_REQUEST_KIND,
        b"join-b".to_vec(),
        Duration::from_secs(20),
    );
    let owner = async {
        let shown = next_show(&mut eo).await;
        assert_eq!(shown.link, l2, "the second join is shown on the survivor");
        assert!(
            mo.confirm_pairing(o_l1).await.is_err(),
            "a confirm for the first join's screen never releases the second"
        );
        assert_eq!(rec.0.lock().unwrap().len(), 1, "still held");
        mo.confirm_pairing(shown.link).await.expect("confirmed");
    };
    let (res, ()) = tokio::join!(second, owner);
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    assert_eq!(rec.0.lock().unwrap().len(), 2, "each join released once");
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// A signer that, once closed, blocks in `sign` until opened again (a
/// hardware signer waiting on its user), and says when it is blocked.
struct GatedSigner {
    inner: FakeSigner,
    closed: StdMutex<bool>,
    opened: std::sync::Condvar,
    entered: AtomicBool,
}

impl RequestSigner for GatedSigner {
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut c = self.closed.lock().unwrap();
        while *c {
            self.entered.store(true, Ordering::SeqCst);
            c = self.opened.wait(c).unwrap();
        }
        drop(c);
        self.inner.sign(preimage)
    }
}

impl GatedSigner {
    fn open(&self) {
        let mut c = self
            .closed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *c = false;
        drop(c);
        self.opened.notify_all();
    }
}

/// Opens the signer after a while, from outside the runtime, and says so: a node that
/// stands still with its signer never comes to a check of its own.
fn opens_after(gated: &Arc<GatedSigner>, secs: u64) -> Arc<AtomicBool> {
    let (gated, stood) = (Arc::clone(gated), Arc::new(AtomicBool::new(false)));
    let said = Arc::clone(&stood);
    std::thread::spawn(move || {
        let from = std::time::Instant::now();
        while !gated.entered.load(Ordering::SeqCst) && from.elapsed().as_secs() < 60 {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_secs(secs));
        if *gated.closed.lock().unwrap() {
            said.store(true, Ordering::SeqCst);
            gated.open();
        }
    });
    stood
}

/// A signer that waits (for its user, say) stops nothing else in the node (#1173): with one
/// thread to run everything, the clock goes on and the links stay up while the signature of a
/// first request is waited for. Would catch a signer called on a thread of the runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn node_a_signer_that_waits_stops_nothing_else() {
    let gated = Arc::new(GatedSigner {
        inner: FakeSigner(b"key-record:device".to_vec()),
        closed: StdMutex::new(false),
        opened: std::sync::Condvar::new(),
        entered: AtomicBool::new(false),
    });
    let f = fold_pair_signed(98, OWNER_HIGH, Some(gated.clone())).await;
    let (md, links) = (Arc::new(f.md), f.d_l1);
    let _open = OpensAtTheEnd(gated.clone());
    *gated.closed.lock().unwrap() = true;
    let stood = opens_after(&gated, 10);
    let (md2, dest, kid) = (Arc::clone(&md), f.o.dest, f.o.kid);
    let asked = tokio::spawn(async move {
        let wait = Duration::from_secs(20);
        md2.request(dest, &kid, 77, b"any".to_vec(), wait).await
    });
    let waits = || gated.entered.load(Ordering::SeqCst);
    eventually("the request is at the signer", || async { waits() }).await;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!stood.load(Ordering::SeqCst), "the node stood still");
    assert!(
        links_to(&md, f.o.dest).contains(&links),
        "and lost its link"
    );
    let late = md.request(dest, &kid, 77, vec![], Duration::from_secs(1));
    let late = late.await.unwrap_err();
    assert!(matches!(late, MeshError::Timeout), "{late:?}");
    gated.open();
    let got = asked.await.unwrap().expect("asked and answered");
    assert_eq!(got.0, Status::Refused("no_handler".to_owned()));
}

/// Opens the signer when the test ends, however it does. A check that failed with the
/// signer closed left a thread blocked in it, and the runtime waited for that thread for
/// good: the run hung for hours and never said what had failed (CIRISEdge#1173).
struct OpensAtTheEnd(Arc<GatedSigner>);

impl Drop for OpensAtTheEnd {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// F5 of the fold review: teardown never waits on another link, and the node
/// is never locked while a request is signed again. Would catch the closed
/// link's cleanup awaiting the re-issue, and the re-issue signing under the
/// node's lock: the device's join is outstanding on link one, its signer
/// then blocks (a hardware signer waiting on its user), and a fold closes
/// link one. While the re-issue's signature is blocked, the node still
/// answers (`peers()` takes its lock) and link one's teardown runs to the end
/// (its close reason is counted, the last thing teardown does). One thread runs the node, so
/// a signer called on it stands in everything's way every time, not once in 2,000 runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn node_a_blocked_signer_holds_neither_the_node_nor_the_closed_links_teardown() {
    let gated = Arc::new(GatedSigner {
        inner: FakeSigner(b"key-record:device".to_vec()),
        closed: StdMutex::new(false),
        opened: std::sync::Condvar::new(),
        entered: AtomicBool::new(false),
    });
    let f = fold_pair_signed(96, OWNER_HIGH, Some(gated.clone())).await;
    let Fold {
        o,
        d,
        mo,
        md,
        mut eo,
        o_l1,
        d_l1,
        ..
    } = f;
    let md = Arc::new(md);
    let md2 = Arc::clone(&md);
    let (o_dest, o_kid) = (o.dest, o.kid);
    let device = tokio::spawn(async move {
        md2.request(
            o_dest,
            &o_kid,
            JOIN_REQUEST_KIND,
            b"join-me".to_vec(),
            Duration::from_secs(20),
        )
        .await
    });
    let shown = next_show(&mut eo).await;
    assert_eq!(shown.link, o_l1);
    // From here on: dropped before all that could wait for the signer.
    let _open = OpensAtTheEnd(gated.clone());
    *gated.closed.lock().unwrap() = true;
    let stood = opens_after(&gated, 15);
    let closes_before = md
        .metrics_totals()
        .iter()
        .filter(|(k, _)| k.starts_with("link_closed_"))
        .map(|(_, v)| *v)
        .sum::<u64>();
    let _ = md.dial_contact_code(&code()).await.expect("dialled");
    // The re-issue reaches the signer and blocks there.
    let mut entered = false;
    for _ in 0..600 {
        if gated.entered.load(Ordering::SeqCst) {
            entered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        entered,
        "the fold re-issued the join and it reached the signer"
    );
    // From another thread: the node's lock is free, and link one's teardown
    // finished, while the signature is still blocked.
    let (tx, rx) = std::sync::mpsc::channel();
    let probe = Arc::clone(&md);
    std::thread::spawn(move || {
        let _ = probe.peers();
        let _ = tx.send(());
    });
    let free = rx.recv_timeout(Duration::from_secs(5)).is_ok();
    if !free {
        // Open the signer first, so nothing is left blocked.
        gated.open();
        panic!("the node's lock is held while a request is signed");
    }
    let mut torn_down = false;
    for _ in 0..100 {
        let closes = md
            .metrics_totals()
            .iter()
            .filter(|(k, _)| k.starts_with("link_closed_"))
            .map(|(_, v)| *v)
            .sum::<u64>();
        if closes > closes_before && !links_to(&md, o.dest).contains(&d_l1) {
            torn_down = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !torn_down {
        println!("DIAG links before {d_l1:?}, now {:?}, owner's {:?} (one was {o_l1:?}), closes before {closes_before}", links_to(&md, o.dest), links_to(&mo, d.dest));
        println!("DIAG device {:?}", md.metrics_totals());
        println!("DIAG owner {:?}", mo.metrics_totals());
    }
    gated.open();
    assert!(!stood.load(Ordering::SeqCst), "the node stood still");
    assert!(torn_down, "link one's teardown waited on the re-issue");
    mo.confirm_pairing(shown.link).await.expect("confirmed");
    let res = device.await.unwrap();
    assert_eq!(res.unwrap(), (Status::Ok, b"pong".to_vec()));
    let _ = (o, d);
    mo.shutdown(Duration::from_secs(2)).await;
}

/// Run 10 of the persist adapter's loaded runs, held at the layer. Would
/// catch a fold that leaves the pair with no link: link one is up (the owner
/// its dialler); the device dials the owner's code (link two) and the device's
/// confirmation on it never arrives. The device has the lower hash, so link
/// two is the ruled survivor, and the device attributes it at its `Keyed`
/// step. A device that closes link one then loses both when the owner's
/// handshake on link two times out. The device cannot know the owner finished
/// link two, so it closes nothing; link two dies at the owner's deadline and
/// link one, never closed, still carries the pair at both ends.
#[tokio::test]
async fn node_a_fold_onto_a_link_the_far_end_never_finished_keeps_the_pair_linked() {
    let net = MemNet::new(97);
    let mut o = spec(&net, "owner", OWNER_HIGH);
    o.kid = thumb("owner");
    let mut d = spec(&net, "device", DEVICE);
    d.kid = thumb("device");
    learn(&o, &d);
    learn(&d, &o);
    let lo = Quiet::new(o.layer.clone());
    let ld = Quiet::new(d.layer.clone());
    let mut oc = config(&o, lo, vec![d.dest]);
    oc.session.handshake_timeout_ms = 2_000;
    let mo = Mesh::start(oc).await.unwrap();
    let md = Mesh::start(config(&d, ld.clone(), vec![])).await.unwrap();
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
    ld.hold_next_confirmation();
    let l2 = md.dial_contact_code(&code()).await.expect("dialled");
    eventually(
        "link two is keyed at the device, then dies at the owner's deadline",
        || async {
            ld.held_frames.load(Ordering::SeqCst) > 0 && !links_to(&md, o.dest).contains(&l2)
        },
    )
    .await;
    let (dd, od) = (dups(&md), dups(&mo));
    assert_eq!(
        (links_to(&mo, d.dest), links_to(&md, o.dest)),
        (o_l1.clone(), d_l1.clone()),
        "link one carries the pair at both ends (duplicate closes: device {dd}, owner {od}; \
         device {:?}, owner {:?})",
        md.metrics_totals(),
        mo.metrics_totals()
    );
    assert_eq!((dd, od), (0, 0), "nothing was folded away");
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a pairing code that names a key the join was not signed by.
/// The device's handshake names the device's key, so the owner's code is
/// computed from it, but its join is validly signed by another key
/// ("mallory"). The join is refused by name, never held and never run, and
/// no code for it reaches the owner: nothing the owner could confirm.
#[tokio::test]
async fn node_a_join_signed_by_another_key_than_the_link_claims_is_refused_and_no_code_is_shown() {
    let net = MemNet::new(98);
    let mut o = spec(&net, "owner", OWNER_HIGH);
    o.kid = thumb("owner");
    let mut d = spec(&net, "device", DEVICE);
    d.kid = thumb("device");
    learn(&o, &d);
    learn(&d, &o);
    let mo = Mesh::start(config(&o, Quiet::new(o.layer.clone()), vec![d.dest]))
        .await
        .unwrap();
    let mut dc = config(&d, Quiet::new(d.layer.clone()), vec![]);
    let mallory: &[u8] = b"key-record:mallory";
    dc.signer = Arc::new(FakeSigner(mallory.to_vec()));
    dc.own_key_record = Arc::from(mallory);
    let md = Mesh::start(dc).await.unwrap();
    let rec = Arc::new(Recorder(StdMutex::new(vec![])));
    mo.on_request(JOIN_REQUEST_KIND, rec.clone());
    let mut eo = mo.pairing_events().unwrap();
    let _ = md.pairing_events().unwrap();
    eventually("link one is attributed at both ends", || async {
        mo.knows_peer(&d.me) && md.knows_peer(&o.me)
    })
    .await;
    let o_l1 = links_to(&mo, d.dest);
    let res = md
        .request(
            o.dest,
            &o.kid,
            JOIN_REQUEST_KIND,
            b"join-me".to_vec(),
            Duration::from_secs(20),
        )
        .await;
    assert_eq!(
        res.unwrap().0,
        Status::Refused("mesh_pairing_signer_not_claimed".to_owned()),
        "owner refusals {:?}",
        mo.refusal_totals()
    );
    assert!(rec.0.lock().unwrap().is_empty(), "never run");
    assert_eq!(
        mo.refusal_totals().get("mesh_pairing_signer_not_claimed"),
        Some(&1)
    );
    for l in o_l1 {
        assert_eq!(mo.pairing_code(l), None, "no code stands for it");
    }
    while let Ok(ev) = eo.try_recv() {
        assert!(
            !matches!(ev, PairingEvent::Show(_) | PairingEvent::Decided { .. }),
            "the owner was shown or told of a join it must never see: {ev:?}"
        );
    }
    mo.shutdown(Duration::from_secs(2)).await;
    md.shutdown(Duration::from_secs(2)).await;
}
