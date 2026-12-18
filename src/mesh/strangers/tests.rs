#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use super::*;
use crate::mesh::driver::ManualClock;
use crate::store_port::{NodeIdentities, PortError, RowId, StatementId, WaitKind};

const DAY: u64 = 86_400_000;
const T0: i64 = 1_700_000_000_000;

/// What a row says, the keys it names, and its signer.
type Facts = (StrangerFacts, Vec<Arc<str>>, &'static str);

#[derive(Debug, Default)]
struct Book {
    facts: HashMap<Vec<u8>, Facts>,
    held: HashSet<[u8; 32]>,
    /// When each key's record was first held.
    keys: HashMap<String, i64>,
    direct: HashSet<String>,
    /// What a row takes out: `None` is "cannot say".
    takes_out: HashMap<Vec<u8>, Option<bool>>,
    naming: HashMap<[u8; 32], Vec<PeerRef>>,
    /// The signers of each held row's statements.
    signers: HashMap<[u8; 32], Vec<PeerRef>>,
    standing_reads: u32,
    members: HashSet<[u8; 32]>,
}

/// A store that answers only what the limit asks.
#[derive(Debug, Default)]
struct Stub(Mutex<Book>);

impl Stub {
    fn b(&self) -> MutexGuard<'_, Book> {
        self.0.lock().unwrap()
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

#[async_trait]
impl StorePort for Stub {
    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
        Ok(Some((StatementId(sha(bytes)), RowId(sha(bytes)))))
    }
    async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
        Ok(self.b().held.contains(&id.0))
    }
    async fn may_go_direct(&self, _me: &PeerRef, peer: &PeerRef) -> Result<MayShow, PortError> {
        self.b().standing_reads += 1;
        Ok(if self.b().direct.contains(&*peer.0) {
            MayShow::Yes
        } else {
            MayShow::No
        })
    }
    async fn serve_seats(&self) -> Result<Vec<PeerRef>, PortError> {
        Ok(vec![PeerRef::new("seat")])
    }
    async fn node_identities(&self, _n: Option<&PeerRef>) -> Result<NodeIdentities, PortError> {
        Ok(NodeIdentities {
            node: Some(PeerRef::new("me")),
            names: vec![Arc::from("me"), Arc::from("my-person")],
        })
    }
    fn stranger_facts(&self, bytes: &[u8]) -> Option<StrangerFacts> {
        self.b().facts.get(bytes).map(|f| f.0.clone())
    }
    fn row_facts(&self, bytes: &[u8]) -> Option<RowFacts> {
        self.b().facts.get(bytes).map(|f| RowFacts {
            everyone: f.0.everyone,
            revocation: false,
            signer: Arc::from("x"),
            family: Arc::from(f.2),
            names: f.1.clone(),
        })
    }
    async fn key_held_since(&self, key: &PeerRef) -> Result<Option<i64>, PortError> {
        Ok(self.b().keys.get(&*key.0).copied())
    }
    async fn takes_out(&self, bytes: &[u8], _at_ms: i64) -> Result<bool, PortError> {
        match self.b().takes_out.get(bytes) {
            Some(None) => Err(PortError::Unavailable("read".into())),
            Some(Some(yes)) => Ok(*yes),
            None => Ok(false),
        }
    }
    async fn signers_naming(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        Ok(self.b().naming.get(&row.0).cloned().unwrap_or_default())
    }
    async fn signers_of(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        Ok(self.b().signers.get(&row.0).cloned().unwrap_or_default())
    }
    async fn rows_signed_by(&self, key: &PeerRef) -> Result<Vec<RowId>, PortError> {
        let b = self.b();
        let by = b.signers.iter().filter(|(_, s)| s.contains(key));
        Ok(by.map(|(r, _)| RowId(*r)).collect())
    }
    async fn node_member(
        &self,
        room: &[u8; 32],
        _node: &[u8; 32],
    ) -> Result<NodeStanding, PortError> {
        Ok(if self.b().members.contains(room) {
            NodeStanding::Itself(RoomMember::Member {
                identity: String::new(),
                verifying_key: Vec::new(),
                over: [0; 32],
            })
        } else {
            NodeStanding::NotMember
        })
    }
}

struct Rig {
    store: Arc<Stub>,
    clock: Arc<ManualClock>,
    rec: Arc<Recorder>,
    gate: Arc<StrangerGate>,
    next_link: std::sync::atomic::AtomicU64,
}

fn rig_with(cfg: &StrangerRowsConfig) -> Rig {
    rig_of(cfg, Limit::PHONE)
}

fn rig_of(cfg: &StrangerRowsConfig, class: Limit) -> Rig {
    let store = Arc::new(Stub::default());
    let clock = Arc::new(ManualClock::with_wall(0, T0));
    let rec = Arc::new(Recorder::new(clock.clone()));
    let gate = StrangerGate::new(
        PeerRef::new("me"),
        store.clone(),
        clock.clone(),
        rec.clone(),
        None,
        vec![[9; 16]],
        cfg,
        class,
    );
    Rig {
        store,
        clock,
        rec,
        gate,
        next_link: std::sync::atomic::AtomicU64::new(1_000),
    }
}

/// Every row of these tests is this long, and is counted as `ROW`.
const LEN: usize = 100;
const ROW: u64 = 270;

/// Room for 160 rows, so 10 per link, and 16 a day; a reserve of 20, so 2 per
/// link.
fn small() -> StrangerRowsConfig {
    StrangerRowsConfig {
        size: Some(160 * ROW),
        refill_per_day: Some(16 * ROW),
        counter_file: None,
    }
}

impl Rig {
    fn row(
        &self,
        name: &str,
        facts: StrangerFacts,
        names: &[&str],
        family: &'static str,
    ) -> Arc<[u8]> {
        let names = names.iter().map(|n| Arc::from(*n)).collect();
        let bytes = format!("{name:<LEN$}").into_bytes();
        self.store
            .b()
            .facts
            .insert(bytes.clone(), (facts, names, family));
        Arc::from(bytes)
    }

    fn public(&self, name: &str) -> Arc<[u8]> {
        self.row(name, everyone(), &[], "scores:x")
    }

    /// Offer a row on `link` and keep it if it is let in.
    async fn keeps(&self, link: u64, peer: Option<&str>, row: &Arc<[u8]>, why: Why) -> bool {
        let g = self.gate.for_link(LinkHandle(link), peer.map(PeerRef::new));
        let Some(p) = g.admit(row, why).await else {
            return false;
        };
        let new = self.store.b().held.insert(sha(row));
        p.settle(if new {
            &PutOutcome::Admitted
        } else {
            &PutOutcome::AlreadyHeld
        });
        true
    }

    /// Fill the bucket, each link a fresh stranger.
    async fn fill(&self) {
        loop {
            let link = self
                .next_link
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.gate.link_up(LinkHandle(link), None);
            let mut any = false;
            for i in 0..11 {
                let r = self.public(&format!("flood-{link}-{i}"));
                any |= self.keeps(link, Some("nobody"), &r, Why::Offered).await;
            }
            self.gate.link_down(LinkHandle(link));
            if !any {
                return;
            }
        }
    }

    fn used(&self) -> u64 {
        self.gate.reading().used / ROW
    }
}

fn everyone() -> StrangerFacts {
    StrangerFacts {
        everyone: true,
        ..StrangerFacts::default()
    }
}

/// Property: many fresh keys on many fresh links never leave more than the
/// bucket, one link never more than its share, and what is put back is
/// counted. After a day exactly the daily amount fits again.
#[tokio::test]
async fn many_strangers_fill_one_bucket_and_it_empties_by_the_day() {
    let r = rig_with(&small());
    r.gate.link_up(LinkHandle(1), None);
    let mut n = 0;
    for i in 0..50 {
        let row = r.public(&format!("a-{i}"));
        n += u32::from(r.keeps(1, Some("stranger"), &row, Why::Offered).await);
    }
    assert_eq!(n, 10, "one link's share");
    r.fill().await;
    assert_eq!(r.used(), 160);
    assert_eq!(r.store.b().held.len(), 160);
    assert!(r.rec.totals()[TOKEN_FULL] >= 40);
    assert!(!r.rec.totals().contains_key(TOKEN_OVER));
    r.clock.advance(DAY);
    r.fill().await;
    assert_eq!(r.store.b().held.len(), 176, "one day's amount more");
}

/// Property: a row already held, and one the store did not keep, cost nothing.
#[tokio::test]
async fn only_a_newly_kept_row_is_counted() {
    let r = rig_with(&small());
    r.gate.link_up(LinkHandle(1), None);
    let row = r.public("one");
    for _ in 0..5 {
        assert!(r.keeps(1, None, &row, Why::Offered).await);
    }
    assert_eq!(r.used(), 1);
    let other = r.public("two");
    let g = r.gate.for_link(LinkHandle(1), None);
    let wait = PutOutcome::Waiting {
        on: WaitKind::Other("".into()),
    };
    g.admit(&other, Why::Offered).await.unwrap().settle(&wait);
    drop(g.admit(&other, Why::Offered).await.unwrap());
    assert_eq!(r.used(), 1);
}

/// Property: while the bucket is full, what this node chose or trusts still
/// gets through, and a plain stranger does not.
#[tokio::test]
async fn while_full_the_trusted_and_the_chosen_get_through() {
    let r = rig_with(&small());
    r.fill().await;
    for (l, d) in [(1, None), (2, Some([9; 16])), (3, Some([7; 16]))] {
        r.gate.link_up(LinkHandle(l), d);
    }
    let plain = r.public("x");
    assert!(!r.keeps(1, Some("stranger"), &plain, Why::Offered).await);
    assert!(
        !r.keeps(3, Some("stranger"), &plain, Why::Offered).await,
        "a destination dialled on its announce alone was not chosen"
    );
    assert!(r.keeps(1, Some("stranger"), &plain, Why::Asked).await);
    let preferred = r.public("y");
    assert!(
        r.keeps(2, None, &preferred, Why::Offered).await,
        "preferred"
    );
    r.gate.invite([7; 16]);
    r.gate.link_up(LinkHandle(4), Some([7; 16]));
    let wanted = r.public("z");
    assert!(r.keeps(4, None, &wanted, Why::Offered).await, "wanted");
    r.store.b().direct.insert("contact".into());
    r.gate.link_up(LinkHandle(5), None);
    let contact = r.public("w");
    assert!(r.keeps(5, Some("contact"), &contact, Why::Offered).await);
    r.gate.link_up(LinkHandle(6), None);
    let seat = r.public("v");
    assert!(r.keeps(6, Some("seat"), &seat, Why::Offered).await);
    assert_eq!(r.used(), 160, "none of it was counted");
}

/// Property: a room member's row passes in its own room alone.
#[tokio::test]
async fn while_full_a_room_row_passes_for_a_member() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    r.store.b().members.insert([1; 32]);
    let peer = ciris_verify_core::edition2::identity_ref(&[3; 32]);
    let in_room = |n: &str, room| {
        r.row(
            n,
            StrangerFacts {
                room: Some(room),
                ..StrangerFacts::default()
            },
            &[],
            "chat",
        )
    };
    let mine = in_room("mine", [1; 32]);
    let other = in_room("other", [2; 32]);
    assert!(r.keeps(1, Some(&peer), &mine, Why::Offered).await);
    assert!(!r.keeps(1, Some(&peer), &other, Why::Offered).await);
}

/// Property: a trusted key's row passes whoever carries it, but only where the
/// store holds that key and so checks the signature.
#[tokio::test]
async fn while_full_a_seats_row_passes_only_where_its_key_is_held() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    let by_seat = StrangerFacts {
        signed_by: Some(Arc::from("seat")),
        ..everyone()
    };
    let row = r.row("by-seat", by_seat, &["seat"], "key:record");
    assert!(!r.keeps(1, None, &row, Why::Offered).await);
    r.store.b().keys.insert("seat".into(), T0);
    assert!(r.keeps(1, None, &row, Why::Offered).await);
}

fn by(key: &str) -> StrangerFacts {
    StrangerFacts {
        key: Some(Arc::from(key)),
        signed_by: Some(Arc::from(key)),
        ..everyone()
    }
}

/// Property (CC 2.7.3): while full, a row that takes something out is taken
/// whoever signed it, and one the store cannot judge as well; both fill the
/// bucket beyond its size. One that takes nothing out, and one by a key this
/// node does not hold, are put back.
#[tokio::test]
async fn while_full_a_row_that_takes_something_out_is_taken_and_counted() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    r.store.b().keys.insert("a-key".into(), T0);
    let cut = |name: &str, key: &str, says: Option<bool>| {
        let facts = StrangerFacts {
            cuts: true,
            rule: true,
            ..by(key)
        };
        let row = r.row(name, facts, &[], "scores:x");
        r.store.b().takes_out.insert(row.to_vec(), says);
        row
    };
    let nothing = cut("takes nothing out", "a-key", Some(false));
    let unknown = cut("by an unknown key", "no-key", Some(true));
    for row in [&nothing, &unknown] {
        assert!(!r.keeps(1, None, row, Why::Offered).await);
    }
    assert_eq!(r.used(), 160);
    let yes = cut("takes a row out", "a-key", Some(true));
    let doubt = cut("cannot be read", "a-key", None);
    for row in [&yes, &doubt] {
        assert!(r.keeps(1, None, row, Why::Offered).await);
    }
    assert_eq!(r.used(), 162, "counted beyond the size");
    assert_eq!(r.rec.totals()[TOKEN_OVER], 2);
    // Put back, and taken once there is room.
    r.clock.advance(DAY);
    r.gate.link_up(LinkHandle(2), None);
    assert!(r.keeps(2, None, &nothing, Why::Offered).await);
}

/// Property (CC 5.2): while full, a stranger's row that a held row by a
/// trusted key names is taken; one that only strangers name is not.
#[tokio::test]
async fn while_full_a_row_a_trusted_key_names_is_taken() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    r.store.b().direct.insert("contact".into());
    let named = |name: &str, signers: &[&str]| {
        let row = r.row(name, by("author"), &[], "scores:x");
        let signers = signers.iter().map(|s| PeerRef::new(s)).collect();
        r.store.b().naming.insert(sha(&row), signers);
        row
    };
    let by_strangers = named("by strangers", &["x", "y"]);
    assert!(!r.keeps(1, None, &by_strangers, Why::Offered).await);
    for (name, signer) in [("by a seat", "seat"), ("by a contact", "contact")] {
        let row = named(name, &["x", signer]);
        assert!(r.keeps(1, None, &row, Why::Offered).await, "{name}");
    }
    assert_eq!(r.used(), 162);
}

/// Property: while full, the key record of who signed a row that a trusted key
/// names comes with that row, and only once. A record alone has no such claim.
/// Statements of one row that cannot be checked are taken up to a bound.
#[tokio::test]
async fn while_full_the_signers_record_comes_with_a_named_row() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    let seat = vec![PeerRef::new("seat")];
    let record = r.row("record", by("author"), &[], "key:record");
    assert!(!r.keeps(1, None, &record, Why::Offered).await, "alone");
    let row = r.row("named", by("author"), &[], "scores:x");
    r.store.b().naming.insert(sha(&row), seat.clone());
    assert!(r.keeps(1, None, &row, Why::Offered).await);
    let author = vec![PeerRef::new("author")];
    r.store.b().signers.insert(sha(&row), author);
    assert!(r.keeps(1, None, &record, Why::Offered).await, "with it");
    r.store.b().keys.insert("author".into(), T0);
    let second = r.row("second record", by("author"), &[], "key:record");
    assert!(!r.keeps(1, None, &second, Why::Offered).await, "one");
    // Another statement of a named row.
    let again = r.row("again", by("author"), &[], "scores:x");
    let other = r.row("other", by("no-key"), &[], "scores:x");
    let told = |row: &Arc<[u8]>, by: &[&str]| {
        let by = by.iter().map(|k| PeerRef::new(k)).collect();
        let mut b = r.store.b();
        b.naming.insert(sha(row), seat.clone());
        b.signers.insert(sha(row), by);
    };
    told(&again, &["author"]);
    assert!(!r.keeps(1, None, &again, Why::Offered).await, "by one key");
    told(&other, &["a", "b", "c", "d"]);
    assert!(!r.keeps(1, None, &other, Why::Offered).await, "the bound");
    told(&other, &["no-key"]);
    assert!(!r.keeps(1, None, &other, Why::Offered).await, "twice");
    told(&other, &["a", "b", "c"]);
    assert!(r.keeps(1, None, &other, Why::Offered).await);
}

/// Property: where both ends dialled and the far end's link is the one that
/// stays, the rows of the node this one chose are still not counted; another
/// key on a link like it is, and so is the chosen one once it is unwanted.
#[tokio::test]
async fn a_chosen_nodes_rows_are_free_on_the_link_it_dialled_itself() {
    let r = rig_with(&small());
    r.fill().await;
    let chosen = PeerRef::new("chosen");
    r.gate.invite([9; 16]);
    r.gate.link_up(LinkHandle(1), Some([9; 16]));
    r.gate.proved(LinkHandle(1), &chosen);
    r.gate.link_up(LinkHandle(2), None);
    r.gate.proved(LinkHandle(2), &PeerRef::new("other"));
    r.gate.link_down(LinkHandle(1));
    let row = |n: &str| r.row(n, by("author"), &[], "scores:x");
    let (a, b, c) = (row("a"), row("b"), row("c"));
    assert!(r.keeps(2, Some("chosen"), &a, Why::Offered).await);
    assert!(!r.keeps(2, Some("other"), &b, Why::Offered).await);
    assert!(!r.keeps(2, None, &b, Why::Offered).await);
    r.gate.unchoose(&chosen);
    assert!(!r.keeps(2, Some("chosen"), &c, Why::Offered).await);
}

/// Property: who has standing is not read for every row, and an answer kept
/// ends at once when a rule row of this node's person lands, when a row that
/// takes something out lands, and when the host wrote to the store.
#[tokio::test]
async fn a_change_of_standing_counts_at_once() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    r.gate.link_up(LinkHandle(2), Some([9; 16]));
    let n = std::cell::Cell::new(0);
    let offer = async |peer: &str| {
        n.set(n.get() + 1);
        let row = r.public(&format!("offer {}", n.get()));
        r.keeps(1, Some(peer), &row, Why::Offered).await
    };
    let rule = |name: &str, facts: StrangerFacts| {
        let facts = StrangerFacts {
            rule: true,
            ..facts
        };
        r.row(name, facts, &["friend"], "self:delegates_to")
    };
    assert!(!offer("friend").await);
    r.store.b().direct.insert("friend".into());
    assert!(
        !offer("friend").await,
        "the answer is kept for a short time"
    );
    // This person's own row arrives from another of its devices.
    let accept = rule("accept", by("my-person"));
    assert!(r.keeps(2, None, &accept, Why::Offered).await);
    assert!(offer("friend").await, "accepted counts at once");
    r.store.b().direct.clear();
    assert!(offer("friend").await);
    let removed = StrangerFacts {
        cuts: true,
        ..by("a-device")
    };
    let removed = rule("removed", removed);
    assert!(r.keeps(2, None, &removed, Why::Offered).await);
    assert!(!offer("friend").await, "removed counts at once");
    r.store.b().direct.insert("friend".into());
    r.gate.standing_changed();
    assert!(offer("friend").await, "the host's own write");
    let reads = r.store.b().standing_reads;
    for _ in 0..20 {
        assert!(offer("friend").await);
    }
    assert_eq!(r.store.b().standing_reads, reads);
}

/// Property: many new keys on one day take only half of a seat's bucket. A key
/// whose record the seat held before that day still has the other half; one
/// first held the same day does not. The log speaks once an hour.
#[tokio::test]
async fn a_seat_keeps_half_for_the_keys_it_knew_before_today() {
    let class = Limit {
        seat: true,
        ..Limit::PHONE
    };
    let r = rig_of(
        &StrangerRowsConfig {
            size: Some(320 * ROW),
            refill_per_day: Some(160 * ROW),
            counter_file: None,
        },
        class,
    );
    r.fill().await;
    assert_eq!(r.used(), 160, "half of the seat's bucket");
    let said = r.gate.lock().said_ms;
    assert!(said.is_some());
    let day = i64::try_from(DAY).unwrap();
    {
        let mut b = r.store.b();
        b.keys.insert("known".into(), T0 - T0 % day - 1);
        b.keys.insert("new".into(), T0 - T0 % day);
    }
    r.gate.link_up(LinkHandle(1), None);
    let new = r.row("by new", by("new"), &[], "scores:x");
    let known = r.row("by known", by("known"), &[], "scores:x");
    assert!(!r.keeps(1, None, &new, Why::Offered).await);
    assert!(r.keeps(1, None, &known, Why::Offered).await);
    assert_eq!(r.gate.reading().known_used, ROW);
    assert_eq!(r.gate.lock().said_ms, said, "not again within the hour");
    r.clock.advance(HOUR_MS);
    let new = r.row("by new again", by("no-key"), &[], "scores:x");
    r.fill().await;
    assert!(!r.keeps(1, None, &new, Why::Offered).await);
    assert!(r.gate.lock().said_ms > said);
}

/// Property: while full, a person can still reach this node's person: the
/// addressed row and the key rows with it use the reserve. Strangers can use
/// the reserve up (the known limit on an announced node); it then recovers.
#[tokio::test]
async fn the_reserve_lets_a_person_through_and_recovers_after_it_is_used_up() {
    let r = rig_with(&small());
    r.fill().await;
    r.gate.link_up(LinkHandle(1), None);
    let to_us = |n: &str| {
        r.row(
            n,
            StrangerFacts::default(),
            &["somebody", "my-person"],
            "self:delegates_to",
        )
    };
    let key = r.row("their-key", everyone(), &["somebody"], "key:record");
    assert!(
        !r.keeps(1, Some("somebody"), &key, Why::Offered).await,
        "a key row alone has no claim on the reserve"
    );
    assert!(
        r.keeps(1, Some("somebody"), &to_us("ask"), Why::Offered)
            .await
    );
    assert!(r.keeps(1, Some("somebody"), &key, Why::Offered).await);
    assert!(
        !r.keeps(1, Some("somebody"), &to_us("more"), Why::Offered)
            .await,
        "one link's share of the reserve"
    );
    for l in 2..40 {
        r.gate.link_up(LinkHandle(l), None);
        for i in 0..3 {
            let row = to_us(&format!("ask-{l}-{i}"));
            r.keeps(l, Some("x"), &row, Why::Offered).await;
        }
    }
    assert_eq!(r.gate.reading().reserve_used, 20 * ROW);
    assert_eq!(r.used(), 180, "what the reserve takes fills the bucket too");
    r.gate.link_up(LinkHandle(99), None);
    let late = to_us("late");
    assert!(!r.keeps(99, Some("late"), &late, Why::Offered).await);
    assert!(!r.keeps(99, Some("late"), &late, Why::OwnerRows).await);
    r.clock.advance(DAY);
    r.gate.link_up(LinkHandle(100), None);
    assert!(r.keeps(100, Some("late"), &late, Why::OwnerRows).await);
}

/// Property: the reserve is part of the daily amount, not on top of it. While
/// strangers fill the bucket and use the reserve up every day, what is kept
/// after the first day is what the bucket empties by.
#[tokio::test]
async fn the_reserve_is_part_of_the_daily_amount() {
    const DAYS: u64 = 30;
    let r = rig_with(&small());
    let (mut kept, mut link) = (0u64, 1u64 << 32);
    for day in 0..=DAYS {
        for i in 0..60 {
            link += 1;
            r.gate.link_up(LinkHandle(link), None);
            for n in 0..3 {
                let any = r.public(&format!("any-{day}-{i}-{n}"));
                let to_us = r.row(
                    &format!("ask-{day}-{i}-{n}"),
                    StrangerFacts::default(),
                    &["somebody", "my-person"],
                    "self:delegates_to",
                );
                for row in [&any, &to_us] {
                    kept += u64::from(r.keeps(link, Some("x"), row, Why::Offered).await);
                }
            }
        }
        r.clock.advance(DAY);
    }
    let once = 160 + 20;
    assert!(kept >= once + DAYS * 15, "{kept}");
    assert!(kept <= once + DAYS * 16, "{kept}");
}

/// Property: a restart does not grant a new bucket, and a clock set back does
/// not empty it.
#[tokio::test]
async fn a_restart_keeps_the_count() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StrangerRowsConfig {
        counter_file: Some(dir.path().join("stranger_rows")),
        ..small()
    };
    let r = rig_with(&cfg);
    r.fill().await;
    r.gate.write_if_due(true);
    let again = rig_with(&cfg);
    assert_eq!(again.used(), 160);
    again.clock.set_wall_ms(T0 - 1_000_000_000);
    assert_eq!(again.used(), 160);
    assert!(!again.rec.totals().contains_key(TOKEN_FILE_FAILED));
    std::fs::write(dir.path().join("stranger_rows"), "not the count").unwrap();
    let bad = rig_with(&cfg);
    assert_eq!(bad.used(), 0);
    assert_eq!(bad.rec.totals()[TOKEN_FILE_FAILED], 1);
}
