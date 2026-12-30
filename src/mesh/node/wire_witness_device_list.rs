//! Node-level witnesses of the device list: a person's nodes, contacts and
//! strangers as real nodes through `Mesh::start`, on `MemNet` and `MemStore`.
//!
//! The rows of the list are addressed to the person's own nodes only, so
//! ordinary replication never carries them to anybody else: a contact that
//! holds one got it by asking. Each test says what it would catch.

#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Mutex as StdMutex;

use super::tests::{config, know, learn, spec, Spec};
use super::*;
use crate::mesh::device_list::book::BookConfig;
use crate::mesh::device_list::{
    decode_ask, empty_answer, encode_ask, encode_notice, Ask, DEVICE_LIST_KIND,
    DEVICE_LIST_NOTICE_KIND,
};
use crate::mesh::link::mem::MemNet;
use crate::mesh::strangers::{StrangerRowsConfig, TOKEN_FULL};
use crate::store_port::{Audience, MayShow, RowId};

fn person(n: u8) -> PeerRef {
    PeerRef::new(&ciris_verify_core::edition2::identity_ref(&[n; 32]))
}

fn p() -> PeerRef {
    person(1)
}

const FIRST: &[u8] = b"list:the phone and the server are mine";
const SECOND: &[u8] = b"list:so is the tablet";
const REMOVAL: &[u8] = b"list:the tablet no longer is";

fn row(s: &Spec, bytes: &[u8]) -> RowId {
    s.store.ids_for(bytes).unwrap().1
}

async fn holds(s: &Spec, bytes: &[u8]) -> bool {
    let (id, _) = s.store.ids_for(bytes).unwrap();
    s.store.has(&id).await.unwrap()
}

/// A node; list rows on it are addressed to `own` (the person's nodes).
fn node(net: &MemNet, name: &'static str, dest: u8, own: &[&PeerRef]) -> Spec {
    let s = spec(net, name, dest);
    let own: BTreeSet<PeerRef> = own.iter().map(|o| (*o).clone()).collect();
    s.store.audience_when(Arc::new(move |b: &[u8]| {
        b.starts_with(b"list:").then(|| Audience::Keys(own.clone()))
    }));
    s
}

/// `s` is a node of person 1, and owes the list (these rows, once held) to
/// `owed`.
fn of_person(s: &Spec, rows: &[&[u8]], owed: &[&Spec]) {
    s.store.set_own_person(Some(p()));
    s.store
        .set_device_list(&p(), rows.iter().map(|b| row(s, b)).collect());
    for o in owed {
        s.store.owe_device_list(&p(), &o.me);
    }
}

async fn put(s: &Spec, rows: &[&[u8]]) {
    for b in rows {
        s.store.put(Arc::from(*b), None).await.unwrap();
    }
}

/// Start `s`, dialling `to`. A node's key is the key its identity names, as
/// in production.
async fn start(s: &Spec, to: &[&Spec]) -> MeshHandle {
    let mut c = config(s, s.layer.clone(), to.iter().map(|t| t.dest).collect());
    c.own_kid = thumbprint_of(&s.me).unwrap();
    for t in to {
        know(s, t);
        learn(s, t);
        learn(t, s);
    }
    Mesh::start(c).await.unwrap()
}

async fn eventually<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(Duration::from_secs(30), what, f).await;
}

async fn within<F, Fut>(d: Duration, what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + d;
    while tokio::time::Instant::now() < end {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not within {d:?}: {what}");
}

async fn linked(a: &MeshHandle, b: &Spec) {
    eventually("linked", || async { a.knows_peer(&b.me) }).await;
}

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

async fn stop(meshes: Vec<MeshHandle>) {
    for m in meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// How long a change may take to reach a linked contact.
const SECONDS: Duration = Duration::from_secs(8);

/// Records what it is asked; answers with `with`, or through `inner`, the
/// answer to ask number `late` held back until the asker has given up on it.
struct Recording {
    asks: StdMutex<Vec<Vec<u8>>>,
    /// The link each ask came on, in the order of `asks`.
    links: StdMutex<Vec<LinkHandle>>,
    with: Option<(Status, Vec<u8>)>,
    inner: Option<Arc<dyn RequestHandler>>,
    late: usize,
}

impl Recording {
    fn answering(status: Status, body: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            asks: StdMutex::new(Vec::new()),
            links: StdMutex::new(Vec::new()),
            with: Some((status, body)),
            inner: None,
            late: 0,
        })
    }

    fn asks(&self) -> Vec<Vec<u8>> {
        self.asks.lock().unwrap().clone()
    }
}

#[async_trait]
impl RequestHandler for Recording {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let n = {
            let mut g = self.asks.lock().unwrap();
            g.push(req.payload.clone());
            self.links.lock().unwrap().push(req.link);
            g.len()
        };
        if let Some(w) = &self.with {
            return w.clone();
        }
        let out = self.inner.as_ref().unwrap().handle(req).await;
        if n == self.late {
            // The ask waits ten seconds.
            tokio::time::sleep(Duration::from_millis(10_500)).await;
        }
        out
    }
}

/// An older node, for one kind.
fn older() -> Arc<Recording> {
    Recording::answering(Status::Refused(NO_HANDLER.to_owned()), Vec::new())
}

/// Person 1's phone, and a contact owed the list.
struct Pair {
    net: MemNet,
    phone: Spec,
    contact: Spec,
}

fn pair() -> Pair {
    let net = MemNet::new(7);
    let phone = node(&net, "phone", 0xa1, &[]);
    let contact = node(&net, "contact", 0xc1, &[]);
    of_person(&phone, &[FIRST, SECOND, REMOVAL], &[&contact]);
    Pair {
        net,
        phone,
        contact,
    }
}

impl Pair {
    /// Both up and linked, the contact holding the list as it is.
    async fn up(&self) -> (MeshHandle, MeshHandle) {
        put(&self.phone, &[FIRST, SECOND]).await;
        let mp = start(&self.phone, &[]).await;
        let mc = start(&self.contact, &[&self.phone]).await;
        eventually("the contact has the list", || async {
            holds(&self.contact, FIRST).await && holds(&self.contact, SECOND).await
        })
        .await;
        (mp, mc)
    }

    /// The person removes the tablet, on the phone.
    async fn remove(&self, mp: &MeshHandle) {
        put(&self.phone, &[REMOVAL]).await;
        mp.store_changed();
    }
}

/// A peer linked while it was owed nothing, and owed the list only later (a
/// contact accepted after the link came up, the list itself unchanged), is
/// told and gets the list after the next store change. Would catch a node
/// that reads what a peer is owed only when its list changes or a link comes
/// up (Server's add-device-then-contact: every owed read answered 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_reaches_a_peer_owed_it_only_after_its_link_came_up() {
    let net = MemNet::new(17);
    let phone = node(&net, "phone", 0xa1, &[]);
    let contact = node(&net, "contact", 0xc1, &[]);
    of_person(&phone, &[FIRST, SECOND], &[]);
    put(&phone, &[FIRST, SECOND]).await;
    let mp = start(&phone, &[]).await;
    let mc = start(&contact, &[&phone]).await;
    eventually("linked", || async {
        mp.knows_peer(&contact.me) && mc.knows_peer(&phone.me)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!holds(&contact, FIRST).await, "owed nothing yet");
    // The contact is accepted: it is owed the list from now on.
    phone.store.owe_device_list(&p(), &contact.me);
    mp.store_changed();
    // Owed reads are redone at most every 15 s after store changes, and the
    // start's own changes may have just used one: one gap, then the usual.
    within(
        SECONDS + Duration::from_secs(15),
        "the list arrives",
        || async { holds(&contact, FIRST).await && holds(&contact, SECOND).await },
    )
    .await;
    stop(vec![mp, mc]).await;
}

/// A contact holding a message of P's second device, and no list, learns the
/// list from that device, which its store cannot tie to P.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_reaches_a_contact_that_holds_only_a_message() {
    let w = pair();
    put(&w.contact, &[b"msg:from the second device"]).await;
    w.contact
        .store
        .need_device_list(&p(), vec![row(&w.contact, FIRST)]);
    let (mp, mc) = w.up().await;
    assert!(total(&mc, device_list::TOKEN_ASKED_UNTIED) >= 1);
    assert!(w
        .contact
        .store
        .device_lists_missing()
        .await
        .unwrap()
        .is_empty());
    stop(vec![mp, mc]).await;
}

/// P removes a device while the contact is linked: with nothing lacking that
/// the contact could know of, the notice alone brings it the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_change_reaches_a_linked_contact_by_the_notice_alone() {
    let w = pair();
    let (mp, mc) = w.up().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!holds(&w.contact, REMOVAL).await);
    w.remove(&mp).await;
    within(SECONDS, "the removal arrives", || {
        holds(&w.contact, REMOVAL)
    })
    .await;
    assert!(w
        .contact
        .store
        .device_lists_missing()
        .await
        .unwrap()
        .is_empty());
    stop(vec![mp, mc]).await;
}

/// The same with every notice refused: a row the contact's store knows it
/// lacks is the only trigger.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_change_reaches_a_linked_contact_by_the_rows_lacking_alone() {
    let w = pair();
    put(&w.phone, &[FIRST, SECOND]).await;
    w.contact
        .store
        .set_node_identities(w.phone.me.clone(), &[&p().0]);
    w.contact
        .store
        .need_device_list(&p(), vec![row(&w.contact, FIRST)]);
    let mp = start(&w.phone, &[]).await;
    let mc = start(&w.contact, &[&w.phone]).await;
    let deaf = older();
    mc.on_request(DEVICE_LIST_NOTICE_KIND, deaf);
    linked(&mc, &w.phone).await;
    within(SECONDS, "the list arrives", || holds(&w.contact, SECOND)).await;
    w.remove(&mp).await;
    // What is lacking is read at most every thirty seconds: wait until the
    // last reading is that long ago, so the next one is free to come at once.
    let mut reads = w.contact.store.device_reads().missing;
    loop {
        tokio::time::sleep(Duration::from_secs(31)).await;
        let now = w.contact.store.device_reads().missing;
        if now == reads {
            break;
        }
        reads = now;
    }
    let before = total(&mc, device_list::TOKEN_NOTICE_GOT);
    assert!(!holds(&w.contact, REMOVAL).await, "no trigger yet");
    w.contact
        .store
        .need_device_list(&p(), vec![row(&w.contact, REMOVAL)]);
    mc.store_changed();
    within(SECONDS, "the removal arrives", || {
        holds(&w.contact, REMOVAL)
    })
    .await;
    assert_eq!(total(&mc, device_list::TOKEN_NOTICE_GOT), before);
    assert_eq!(total(&mc, device_list::TOKEN_ASKED_UNTIED), 0);
    stop(vec![mp, mc]).await;
}

/// The contact is cut off while P removes the device: it learns on reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_change_made_while_a_contact_was_away_arrives_on_reconnect() {
    let w = pair();
    let (mp, mc) = w.up().await;
    w.net.partition(w.phone.dest, w.contact.dest, true);
    eventually("cut off", || async {
        mp.attributed_links(&w.contact.me).is_empty()
    })
    .await;
    w.remove(&mp).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!holds(&w.contact, REMOVAL).await);
    w.net.partition(w.phone.dest, w.contact.dest, false);
    eventually("the removal arrives", || holds(&w.contact, REMOVAL)).await;
    stop(vec![mp, mc]).await;
}

/// P's phone is off: P's server, which has the removal by ordinary
/// replication, tells the contact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_is_served_by_the_persons_server_when_the_phone_is_off() {
    let net = MemNet::new(8);
    let server_me = spec(&MemNet::new(1), "server", 0xb1).me;
    let phone = node(&net, "phone", 0xa1, &[&server_me]);
    let server = node(&net, "server", 0xb1, &[]);
    let contact = node(&net, "contact", 0xc1, &[]);
    for s in [&phone, &server] {
        of_person(s, &[FIRST, REMOVAL], &[&contact]);
    }
    put(&phone, &[FIRST]).await;
    let ms = start(&server, &[]).await;
    let mp = start(&phone, &[&server]).await;
    let mc = start(&contact, &[&server]).await;
    eventually("the contact has the list", || holds(&contact, FIRST)).await;
    put(&phone, &[REMOVAL]).await;
    mp.store_changed();
    eventually("the server has the removal", || holds(&server, REMOVAL)).await;
    mp.shutdown(Duration::from_secs(2)).await;
    within(SECONDS, "the contact has the removal", || {
        holds(&contact, REMOVAL)
    })
    .await;
    assert!(!mc.knows_peer(&phone.me));
    stop(vec![ms, mc]).await;
}

/// Catches an answer, or a notice, that tells a stranger or a peer that is
/// owed nothing whether this is P's node or whether P exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_asks_of_those_not_owed_get_byte_equal_answers() {
    let net = MemNet::new(9);
    let phone = node(&net, "phone", 0xa1, &[]);
    let contact = node(&net, "contact", 0xc1, &[]);
    let other = node(&net, "other", 0xd1, &[]);
    of_person(&phone, &[FIRST], &[&contact]);
    put(&phone, &[FIRST]).await;
    let mp = start(&phone, &[]).await;
    let mo = start(&other, &[&phone]).await;
    linked(&mo, &phone).await;
    let kid = thumbprint_of(&phone.me).unwrap();
    for who in [p(), person(2), phone.me.clone()] {
        let ask = encode_ask(&Ask {
            person: who,
            seen: None,
            after: None,
        });
        let got = mo
            .request(
                phone.dest,
                &kid,
                DEVICE_LIST_KIND,
                ask,
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(got, (Status::Ok, empty_answer()));
    }
    mp.store_changed();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(total(&mp, device_list::TOKEN_NOTICE_SENT), 0);
    // The same ask by the one owed it does get the list.
    let mc = start(&contact, &[&phone]).await;
    eventually("the contact has the list", || holds(&contact, FIRST)).await;
    stop(vec![mp, mo, mc]).await;
}

/// Catches a device list that goes round the limit on strangers' rows, and one
/// that is lost because the limit was reached. The limit has no room. While
/// P's phone is a stranger, its list is put back, not refused, and asked for
/// again. Once the phone is a contact's, the same list gets through on the
/// same link, with nothing new done at the phone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_of_a_stranger_waits_at_a_full_node_and_a_contacts_gets_through() {
    let net = MemNet::new(10);
    let phone = node(&net, "phone", 0xa1, &[]);
    let full = node(&net, "full", 0xc1, &[]);
    let list = [FIRST, SECOND];
    of_person(&phone, &list, &[&full]);
    put(&phone, &list).await;
    full.store.set_node_identities(phone.me.clone(), &[&p().0]);
    full.store
        .need_device_list(&p(), list.iter().map(|b| row(&full, b)).collect());
    let mut c = config(&full, full.layer.clone(), vec![]);
    c.own_kid = thumbprint_of(&full.me).unwrap();
    c.wire.stranger_rows = StrangerRowsConfig {
        size: Some(0),
        refill_per_day: Some(0),
        counter_file: None,
    };
    let mf = Mesh::start(c).await.unwrap();
    // The phone dials: a node this one dialled itself is not counted.
    let mp = start(&phone, &[&full]).await;
    eventually("the whole list came twice", || async {
        total(&mf, device_list::TOKEN_TAKEN) >= 2
    })
    .await;
    assert!(!holds(&full, FIRST).await && !holds(&full, SECOND).await);
    assert!(total(&mf, TOKEN_FULL) >= 4, "put back by the limit");
    assert_eq!(total(&mf, device_list::TOKEN_REFUSED), 0);
    assert_eq!(total(&mf, device_list::TOKEN_ADMITTED), 0);

    full.store.set_may_show(phone.me.clone(), MayShow::Yes);
    mf.store_changed();
    eventually("the same list from a contact", || async {
        holds(&full, FIRST).await && holds(&full, SECOND).await
    })
    .await;
    assert_eq!(total(&mf, device_list::TOKEN_ADMITTED), 2);
    stop(vec![mp, mf]).await;
}

/// Catches a list that is lost with one answer: the second of several never
/// comes in time, and the list is whole all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_arrives_whole_though_one_answer_is_lost() {
    let w = pair();
    let big: Vec<Vec<u8>> = (0..4)
        .map(|n| {
            let mut v = format!("list:large row {n}").into_bytes();
            v.resize(6_000, b'.');
            v
        })
        .collect();
    let all: Vec<&[u8]> = big.iter().map(Vec::as_slice).collect();
    of_person(&w.phone, &all, &[&w.contact]);
    put(&w.phone, &all).await;
    let mp = start(&w.phone, &[]).await;
    let lossy = Arc::new(Recording {
        asks: StdMutex::new(Vec::new()),
        links: StdMutex::new(Vec::new()),
        with: None,
        inner: Some(Arc::new(device_list::AskHandler {
            sh: Arc::downgrade(&mp.sh),
        })),
        late: 2,
    });
    mp.on_request(DEVICE_LIST_KIND, lossy.clone());
    let mc = start(&w.contact, &[&w.phone]).await;
    eventually("the list is whole", || async {
        for b in &big {
            if !holds(&w.contact, b).await {
                return false;
            }
        }
        true
    })
    .await;
    let asks = lossy.asks();
    let links = lossy.links.lock().unwrap().clone();
    let words: Vec<_> = asks.iter().map(|a| decode_ask(a)).collect();
    // The ask whose answer was late, and the next ask: the same ask again,
    // on whichever link is the peer's now (the place in the list is the
    // peer's, not a link's). One that started over would ask from the start.
    let lost = lossy.late - 1;
    let again = lost + 1;
    assert!(again < asks.len(), "it asks again: {words:?} on {links:?}");
    assert_eq!(
        asks[lost],
        asks[again],
        "the lost answer is asked for again: {words:?} on {links:?}\n{:#?}\n{:#?}",
        mp.metrics_totals(),
        mc.metrics_totals()
    );
    stop(vec![mp, mc]).await;
}

/// Catches an ask per notice on the wire: a burst of notices from P's node
/// costs a few asks, and an idle node reads nothing afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_notices_in_a_burst_cost_few_asks_and_idle_costs_no_reads() {
    let w = pair();
    let (mp, mc) = w.up().await;
    let before = total(&mc, device_list::TOKEN_ASKED);
    let kid = thumbprint_of(&w.contact.me).unwrap();
    for _ in 0..40 {
        let _ = mp
            .request(
                w.contact.dest,
                &kid,
                DEVICE_LIST_NOTICE_KIND,
                encode_notice(&p(), None),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
    }
    assert!(total(&mc, device_list::TOKEN_NOTICE_GOT) >= 3);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let cost = total(&mc, device_list::TOKEN_ASKED) - before;
    assert!((1..=4).contains(&cost), "{cost} asks");
    let reads = || (w.phone.store.device_reads(), w.contact.store.device_reads());
    eventually("the asks are over", || async {
        let at = reads();
        tokio::time::sleep(Duration::from_secs(3)).await;
        at == reads()
    })
    .await;
    let at = reads();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(at, reads(), "an idle node reads nothing");
    stop(vec![mp, mc]).await;
}

/// Catches a list sent again for a mark that moved though the list did not:
/// one notice, one ask, the empty answer, then quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_mark_that_moves_alone_costs_one_notice_one_ask_and_no_rows() {
    let w = pair();
    let (mp, mc) = w.up().await;
    // The list it took ties the phone to P.
    w.contact
        .store
        .set_node_identities(w.phone.me.clone(), &[&p().0]);
    let counts = || {
        (
            total(&mp, device_list::TOKEN_NOTICE_SENT),
            total(&mc, device_list::TOKEN_ASKED),
            total(&mp, crate::mesh::device_list::TOKEN_SERVED),
            total(&mp, crate::mesh::device_list::TOKEN_EMPTY),
        )
    };
    eventually("settled", || async {
        let at = counts();
        tokio::time::sleep(Duration::from_secs(5)).await;
        at == counts()
    })
    .await;
    let (sent, asked, served, empty) = counts();
    w.phone.store.move_device_list_mark();
    mp.store_changed();
    let want = (sent + 1, asked + 1, served, empty + 1);
    within(SECONDS, "one notice and one ask", || async {
        counts() == want
    })
    .await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(counts(), want, "then quiet");
    stop(vec![mp, mc]).await;
}

/// Catches a list passed on: the contact's second device, linked to the first
/// and not to P, learns nothing from it, and asks for itself once it is
/// linked to P.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_is_asked_for_by_each_device_of_the_contact() {
    let w = pair();
    let second = node(&w.net, "contact-two", 0xc2, &[]);
    w.phone.store.owe_device_list(&p(), &second.me);
    let (mp, mc) = w.up().await;
    let m2 = start(&second, &[&w.contact]).await;
    linked(&m2, &w.contact).await;
    mc.store_changed();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!holds(&second, FIRST).await, "nobody passes it on");
    // Each end holds the other's key: a link either dials is attributed at
    // both, so P's node tells the device what it owes it.
    know(&second, &w.phone);
    know(&w.phone, &second);
    learn(&second, &w.phone);
    learn(&w.phone, &second);
    m2.want_peer(&w.phone.me).await.unwrap();
    for _ in 0..1_500 {
        if holds(&second, FIRST).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        holds(&second, FIRST).await,
        "the second device has no list\n{:#?}\n{:#?}",
        mp.metrics_totals(),
        m2.metrics_totals()
    );
    assert!(total(&m2, device_list::TOKEN_ASKED) >= 1);
    assert!(total(&mc, device_list::TOKEN_ASKED) >= 1);
    stop(vec![mp, mc, m2]).await;
}

/// Catches a probe: a stranger sends a notice naming a person this node knows
/// and lacks rows of, and one naming nobody. The asks it gets are the same
/// bytes but for the name it gave, and as many, whether it answers or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_notices_of_a_stranger_tell_it_nothing_about_the_person() {
    // Asked once where it answers, and as often as an ask is made in all where it does not.
    let tries = usize::try_from(BookConfig::default().untied_tries).unwrap();
    for (answer, times) in [
        ((Status::Ok, empty_answer()), 1),
        ((Status::Busy, Vec::new()), tries),
    ] {
        let mut seen = Vec::new();
        for named in [p(), person(2)] {
            let net = MemNet::new(11);
            let stranger = node(&net, "stranger", 0xe1, &[]);
            let contact = node(&net, "contact", 0xc1, &[]);
            contact
                .store
                .need_device_list(&p(), vec![row(&contact, FIRST)]);
            contact.store.set_node_identities(person(9), &[&p().0]);
            let ms = start(&stranger, &[]).await;
            let asks = Recording::answering(answer.0.clone(), answer.1.clone());
            ms.on_request(DEVICE_LIST_KIND, asks.clone());
            let mc = start(&contact, &[&stranger]).await;
            linked(&ms, &contact).await;
            let got = ms
                .request(
                    contact.dest,
                    &thumbprint_of(&contact.me).unwrap(),
                    DEVICE_LIST_NOTICE_KIND,
                    encode_notice(&named, None),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            assert_eq!(got, (Status::Ok, Vec::new()));
            // Counted once they are over: on a busy machine the last one came late, and two
            // counts at a fixed time differed by it.
            eventually("every ask", || async { asks.asks().len() >= times }).await;
            tokio::time::sleep(Duration::from_secs(9)).await;
            let asks = asks.asks();
            let want = encode_ask(&Ask {
                person: named,
                seen: None,
                after: None,
            });
            assert!(asks.iter().all(|a| *a == want));
            seen.push((asks.len(), want.len()));
            stop(vec![ms, mc]).await;
        }
        assert_eq!(seen[0], seen[1]);
        assert_eq!(seen[0].0, times);
    }
}

/// Catches an older node asked or told again on one link: it refuses each kind
/// once, and neither a change nor a row lacking repeats it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_leaves_an_older_node_alone_after_one_refusal() {
    let w = pair();
    put(&w.phone, &[FIRST]).await;
    w.contact
        .store
        .set_node_identities(w.phone.me.clone(), &[&p().0]);
    w.contact
        .store
        .need_device_list(&p(), vec![row(&w.contact, FIRST)]);
    let mp = start(&w.phone, &[]).await;
    let (no_asks, no_notices) = (older(), older());
    mp.on_request(DEVICE_LIST_KIND, no_asks.clone());
    let mut c = config(&w.contact, w.contact.layer.clone(), vec![]);
    c.own_kid = thumbprint_of(&w.contact.me).unwrap();
    let mc = Mesh::start(c).await.unwrap();
    mc.on_request(DEVICE_LIST_NOTICE_KIND, no_notices.clone());
    know(&w.contact, &w.phone);
    learn(&w.contact, &w.phone);
    learn(&w.phone, &w.contact);
    mc.want_peer(&w.phone.me).await.unwrap();
    eventually("each refused once", || async {
        !no_asks.asks().is_empty() && !no_notices.asks().is_empty()
    })
    .await;
    assert!(decode_ask(&no_asks.asks()[0]).is_some());
    w.remove(&mp).await;
    let reads = || w.contact.store.device_reads().missing;
    let read = reads();
    w.contact.store.need_device_list(&p(), vec![RowId([2; 32])]);
    mc.store_changed();
    tokio::time::sleep(Duration::from_secs(33)).await;
    assert!(reads() > read, "the row lacking was read");
    // At most once per link: where both ends dialled at once, the link that
    // stays is a new one and may be asked once more (or not, where it took
    // over before the first ask).
    let links = 1 + total(&mc, "mesh_link_superseded");
    let links = usize::try_from(links).unwrap();
    let (asks, notices) = (no_asks.asks().len(), no_notices.asks().len());
    assert!(
        (1..=links).contains(&asks) && (1..=links).contains(&notices),
        "asks {asks}, notices {notices}, links {links}\n{:#?}\n{:#?}",
        mp.metrics_totals(),
        mc.metrics_totals()
    );
    assert!(mc.knows_peer(&w.phone.me), "the link stays");
    stop(vec![mp, mc]).await;
}

/// Catches a burst of reads on a node with many links: after a change the
/// linked peers are read in batches with a pause between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_reads_for_many_linked_peers_are_paced() {
    const PEERS: u8 = 20;
    let net = MemNet::new(12);
    let server = node(&net, "server", 0xb1, &[]);
    of_person(&server, &[FIRST, REMOVAL], &[]);
    put(&server, &[FIRST]).await;
    let ms = start(&server, &[]).await;
    let mut peers = Vec::new();
    for n in 0..PEERS {
        let name: &'static str = Box::leak(format!("peer-{n}").into_boxed_str());
        let s = node(&net, name, n + 1, &[]);
        let m = start(&s, &[&server]).await;
        peers.push((s, m));
    }
    for (s, _) in &peers {
        linked(&ms, s).await;
    }
    let owed = || server.store.device_reads().owed;
    eventually("the link-up reads are over", || async {
        let at = owed();
        tokio::time::sleep(Duration::from_secs(1)).await;
        at == owed() && at >= u64::from(PEERS)
    })
    .await;
    let base = owed();
    put(&server, &[REMOVAL]).await;
    ms.store_changed();
    eventually("the reads begin", || async { owed() > base }).await;
    let began = tokio::time::Instant::now();
    assert!(owed() - base <= 8 * 2, "a burst: {}", owed() - base);
    eventually("every peer is read", || async {
        owed() - base >= u64::from(PEERS)
    })
    .await;
    assert!(
        began.elapsed() >= Duration::from_millis(100),
        "{:?}",
        began.elapsed()
    );
    stop(vec![ms]).await;
    stop(peers.into_iter().map(|(_, m)| m).collect()).await;
}
