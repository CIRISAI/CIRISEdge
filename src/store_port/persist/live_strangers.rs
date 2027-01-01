//! What the limit on strangers' rows (`mesh::strangers`) asks of the REAL
//! persist adapter: which rows it may not decline (CC 2.7.3), and what a row
//! takes on disk. A child of `live_person`; uses its keys.

use ciris_persist::ask::produce::{
    accept_invitation, content_row, content_withdraw, counted_removal, counted_widening, file_row,
    found_room, propose_member, resign, revoke_key, revoke_owner_binding, takedown_notice, Change,
    ContentFacts, FileAddress, FileBody, Founder, Founding, GrantPlacement, GroupKind,
    KeyRevocation, Proposal, ResignRefs, Retraction, RoomVoice, TakedownNotice, VoiceEntries,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId as EngineRow;
use sha2::{Digest, Sha256};

use super::super::live_tests::open_composite_pub;
use super::*;
use crate::mesh::driver::SystemClock;
use crate::mesh::link::LinkHandle;
use crate::mesh::metrics::Recorder;
use crate::mesh::strangers::{
    disk_cost, Limit, StrangerGate, StrangerRowsConfig, Why, TOKEN_FULL, TOKEN_OVER,
};
use crate::store_port::{RoomMember, RowId};

fn row(statement: &[u8]) -> EngineRow {
    EngineRow::of_statement(statement).expect("a row")
}

/// A public community: C founds it and holds `takedown`, P is a member and
/// posted a file. X is a key with no part in it.
struct Town {
    c: Signer,
    p: Signer,
    x: Signer,
    /// The key records.
    keys: Vec<Vec<u8>>,
    /// The founding, and P's way in.
    room: Vec<Vec<u8>>,
    group: String,
    /// The roster head after P came in.
    head: EngineRow,
    post: Vec<u8>,
    file: [u8; 32],
    base: u64,
}

async fn town(seed: u8) -> Town {
    town_with(seed, b"a small file").await
}

/// [`town`], with P's file of `bytes`: carried in its row up to 16 KiB, one
/// blob beyond.
async fn town_with(seed: u8, bytes: &[u8]) -> Town {
    let (c, p, x) = (
        signer_of(seed).await,
        signer_of(seed + 1).await,
        signer_of(seed + 2).await,
    );
    let base = now_ms() - 600_000;
    let mut keys = Vec::new();
    for s in [&c, &p, &x] {
        let draft = key_record_draft(&s.key, &["user"], base, None, None).unwrap();
        keys.push(s.sign(&draft).await);
    }
    let founders = [Founder {
        key: c.pen.iss.clone(),
        role: None,
    }];
    let holders: [&str; 1] = [c.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 3] = [
        ("founding", &holders),
        ("moderate", &holders),
        ("takedown", &holders),
    ];
    let founded = found_room(
        &c.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a town",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: base + 100,
            nonce: &[seed; 32],
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("founding");
    let group = founded.group.clone();
    let founding = c.sign(&founded.draft).await;
    let at = row(&founding);
    let proposal = Proposal {
        kind: GroupKind::Community,
        group: &group,
        head: &at.0,
        role: None,
        asserted_at_ms: base + 200,
        expires_at_ms: base + 9_000_000,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let prop = propose_member(&c.pen, &p.pen.iss, &proposal).expect("proposal");
    let prop = c.sign(&prop).await;
    let acc = accept_invitation(
        &p.pen,
        GroupKind::Community,
        &group,
        &row(&prop).0,
        None,
        &RoomVoice::Public,
        &[row(&keys[1]).0],
        base + 300,
    )
    .expect("acceptance");
    let acc = p.sign(&acc).await;
    let change = Change {
        further_heads: &[],
        kind: GroupKind::Community,
        group: &group,
        member: &p.pen.iss,
        head: &at.0,
        effective_at_ms: base + 400,
        asserted_at_ms: base + 400,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let wid = counted_widening(&c.pen, &change, &row(&acc).0, None, base + 400).expect("widening");
    let wid = c.sign(&wid).await;
    let head = row(&wid);
    let file: [u8; 32] = Sha256::digest(bytes).into();
    let post = file_row(
        &p.pen,
        FileAddress::Digest(&format!("sha256:{}", hex::encode(file))),
        bytes.len() as u64,
        (bytes.len() <= 16_384).then_some(bytes),
        &FileBody::Public {
            format: "text/plain",
            name: "f.txt",
            codec: None,
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &group,
            head: &head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: base + 1_000,
        },
    )
    .expect("a file row");
    let post = p.sign_blind(&post).await;
    Town {
        c,
        p,
        x,
        keys,
        room: vec![founding, prop, acc, wid],
        group,
        head,
        post,
        file,
        base,
    }
}

impl Town {
    /// P leaves.
    async fn leaves(&self) -> Vec<u8> {
        let refs = ResignRefs::PublicRoom {
            head: &self.head.0,
            // P has one key, so its own list begins and ends at its record.
            voice: Some(&row(&self.keys[1]).0),
            cites: &[],
            trusted_through: &[],
        };
        let at = self.base + 3_000;
        let d = resign(
            &self.p.pen,
            GroupKind::Community,
            &self.group,
            &refs,
            None,
            at,
        );
        self.p.sign(&d.expect("a resignation")).await
    }

    /// `by`'s voice for the removal of P.
    async fn removes(&self, by: &Signer) -> Vec<u8> {
        let at = self.base + 3_000;
        let change = Change {
            further_heads: &[],
            kind: GroupKind::Community,
            group: &self.group,
            member: &self.p.pen.iss,
            head: &self.head.0,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: RoomVoice::Public,
            voice_entries: VoiceEntries::NoneCited,
        };
        let d = counted_removal(&by.pen, &change, at, &[], None).expect("a removal");
        by.sign(&d).await
    }

    /// `by`'s takedown notice against P's file.
    async fn takes_down(&self, by: &Signer) -> Vec<u8> {
        let d = takedown_notice(
            &by.pen,
            &TakedownNotice {
                legal_basis: "community_standards",
                kind: GroupKind::Community,
                group: &self.group,
                head: &self.head.0,
                content_row: &row(&self.post).0,
                content_sha256: &self.file,
                content_holders: &[&self.p.pen.iss],
                claimant: &by.pen.iss,
                jurisdiction: "US",
                good_faith_statement: "in good faith",
                claim_text: "breaks the room's standards",
                counter_notice_channel: None,
                expires_at_ms: None,
                voice: RoomVoice::Public,
                asserted_at_ms: self.base + 3_000,
            },
        )
        .expect("a notice");
        by.sign(&d).await
    }

    /// P withdraws its file.
    async fn withdraws(&self) -> Vec<u8> {
        let d = content_withdraw(
            &self.p.pen,
            &Retraction {
                target_statement: &self.post,
                head: &self.head.0,
                voice: RoomVoice::Public,
                asserted_at_ms: self.base + 3_000,
            },
        );
        self.p.sign(&d.expect("a withdrawal")).await
    }
}

/// `by` revokes the key `key`.
async fn revokes(by: &Signer, key: &str) -> Vec<u8> {
    let d = revoke_key(&by.pen, &revocation(key)).expect("a revocation");
    by.sign(&d).await
}

fn revocation(key: &str) -> KeyRevocation<'_> {
    KeyRevocation {
        revoked_key: key,
        revoked_after_ms: None,
        placement: GrantPlacement::Federation,
        trusted_through: &[],
        cites: &[],
        asserted_at_ms: now_ms(),
    }
}

/// A node whose limit leaves no room at all, with one stranger's link.
struct Full {
    node: RealNode,
    rec: Arc<Recorder>,
    gate: Arc<StrangerGate>,
}

const LINK: LinkHandle = LinkHandle(1);

async fn full(seed: u8) -> Full {
    let node = real_node(seed).await;
    let wall = i64::try_from(now_ms()).unwrap();
    let clock = Arc::new(SystemClock::with_wall_base(wall));
    let rec = Arc::new(Recorder::new(clock.clone()));
    let gate = StrangerGate::new(
        PeerRef::new(&node.key),
        node.store.clone(),
        clock,
        rec.clone(),
        None,
        vec![],
        &StrangerRowsConfig {
            size: Some(0),
            refill_per_day: Some(0),
            counter_file: None,
        },
        Limit::SEAT,
    );
    gate.link_up(LINK, None);
    Full { node, rec, gate }
}

impl Full {
    /// Held before: not through the limit.
    async fn has(&self, rows: &[Vec<u8>]) {
        for r in rows {
            put_kept(&self.node.store, "held before", r).await;
        }
    }

    /// Offer a row as a stranger's link does; whether it landed.
    async fn lands(&self, statement: &[u8]) -> bool {
        let bytes: Arc<[u8]> = Arc::from(statement);
        let link = self.gate.for_link(LINK, None);
        let Some(permit) = link.admit(&bytes, Why::Offered).await else {
            return false;
        };
        let o = self.node.store.put(bytes, None).await.expect("put");
        permit.settle(&o);
        assert_stored(&self.node.store, "let in", statement).await;
        true
    }

    /// Whether the store reads P as a member of the town.
    async fn seats_p(&self, t: &Town) -> bool {
        let room = group_id32(&t.group).expect("a group");
        match self.node.store.room_member(&room, &t.p.pen.kid).await {
            Ok(RoomMember::Member { .. }) => true,
            Ok(RoomMember::NotMember) => false,
            other => panic!("the roster is read: {other:?}"),
        }
    }

    fn count(&self, token: &str) -> u64 {
        self.rec.totals().get(token).copied().unwrap_or(0)
    }
}

/// Would catch a takedown that is told as a fault of the store: a fault is
/// asked again, and the bytes of a file that is taken down here would be sent
/// to this node for as long as the takedown stood. The store's receive door
/// says it by name, before a byte and for the bytes whole, and that name is a
/// refusal that ends the pull (CC 4.5.3; persist `NotKept::TakenDown`).
#[tokio::test]
async fn persist_adapter_a_blob_of_a_file_taken_down_here_is_refused_by_name() {
    use crate::store_port::{
        AdoptItem, AdoptOutcome, BlobId, MayServe, ReceiveBegun, RefusalName, BLOB_TAKEN_DOWN,
    };
    let bytes = vec![7u8; 20_000];
    let t = town_with(0x30, &bytes).await;
    let n = real_node(0x34).await;
    for r in t.keys.iter().chain(&t.room).chain([&t.post]) {
        put_kept(&n.store, "held", r).await;
    }
    let (file, id) = (RowId(row(&t.post).0), BlobId(t.file));
    let from = PeerRef::new(&t.p.pen.iss);
    let begin = || n.store.receive_begin(&file, &id, 20_000, &from);

    // Before: the door opens for the file's one blob.
    match begin().await.expect("the door answers") {
        ReceiveBegun::Open(r) => n.store.receive_abort(r).await,
        ReceiveBegun::Decided(o) => panic!("the door opens before the takedown: {o:?}"),
    }

    // The notice of the member who holds the duty, carried out at this node.
    let notice = t.takes_down(&t.c).await;
    put_kept(&n.store, "the notice", &notice).await;
    let done = n.store.engine.takedown_tombstone(&row(&notice)).await;
    done.expect("the takedown is carried out");

    let down = AdoptOutcome::Refused {
        name: RefusalName::new(BLOB_TAKEN_DOWN),
        retryable: false,
    };
    // By the door's contract a blob that is not here is refused when its
    // bytes are in (`finish`), and one that is here before a byte.
    let streamed = match begin().await.expect("the door answers") {
        ReceiveBegun::Decided(o) => o,
        ReceiveBegun::Open(mut r) => {
            let took = n.store.receive_write(&mut r, &bytes).await;
            assert_eq!(took, Ok(true), "the bytes are the declared ones");
            n.store.receive_finish(r).await.expect("the door answers")
        }
    };
    assert_eq!(streamed, down, "received in steps");
    let whole = AdoptItem {
        id,
        bytes: Arc::from(&bytes[..]),
        from: from.clone(),
    };
    let out = n.store.adopt_blobs(&file, &[whole]).await.expect("adopt");
    assert_eq!(out, vec![down], "the bytes whole");
    let link = crate::store_port::BlobLink {
        shaped: false,
        whole_size: 20_000,
    };
    // What starts a pull is the owed list, and the file is off it: no pull
    // begins for it, and the answer above ends one that was under way.
    let owed = n.store.owed_blobs(None, 64, None).await.expect("owed");
    assert!(!owed.contains(&file), "a file taken down here is not owed");
    let serve = n.store.may_serve_blob(&from, &file, &id).await;
    assert!(
        matches!(serve, Ok(MayServe::No(_))),
        "not served: {serve:?}"
    );
    // Seen, not pinned: the two gates wait for the row.
    let recv = n.store.may_receive_blob(&from, &file, &id, &link).await;
    let offer = n.store.may_offer_blob(&from, &file, &id, &link, false);
    println!(
        "taken down: receive gate {recv:?}, offer gate {:?}",
        offer.await
    );
    let held = n.store.has_blobs(&file, &[id]).await.expect("has");
    assert_eq!(held, vec![false], "nothing of it is kept");
}

/// Would catch a full node that puts back what it may not decline (CC 2.7.3):
/// a seat's end by the member and by the members' count, a takedown notice, a
/// withdrawal and a revocation, each by a key this node does not trust, land
/// where what they take out is held.
#[tokio::test]
async fn persist_adapter_a_full_node_takes_the_rows_that_take_something_out() {
    let t = town(0x20).await;
    // Anything else is put back: the limit is reached.
    let n = full(0x24).await;
    n.has(&t.keys).await;
    n.has(&t.room).await;
    assert!(!n.lands(&t.post).await, "an ordinary row is put back");
    assert_eq!((n.count(TOKEN_FULL), n.count(TOKEN_OVER)), (1, 0));
    n.has(std::slice::from_ref(&t.post)).await;

    // (c) The takedown notice of the member who holds the duty.
    assert!(!n.lands(&t.takes_down(&t.x).await).await, "by no member");
    assert!(n.lands(&t.takes_down(&t.c).await).await, "the takedown");
    // (b) The end of a seat, by the members' count.
    assert!(!n.lands(&t.removes(&t.x).await).await, "by no member");
    assert!(n.lands(&t.removes(&t.c).await).await, "the removal");
    assert_eq!(n.count(TOKEN_OVER), 2);

    // (b) The end of a seat, by the member; and its withdrawal.
    let m = full(0x25).await;
    m.has(&t.keys).await;
    m.has(&t.room).await;
    m.has(std::slice::from_ref(&t.post)).await;
    assert!(m.lands(&t.withdraws().await).await, "the withdrawal");
    assert!(m.seats_p(&t).await, "P has its seat");
    assert!(m.lands(&t.leaves().await).await, "the resignation");
    assert!(!m.seats_p(&t).await, "and it counts: P has left");
    // A key revokes itself; no other key does it for it. The second one of the
    // same key takes nothing more out.
    let p = &t.p.pen.iss;
    assert!(!m.lands(&revokes(&t.x, p).await).await, "by another key");
    assert!(m.lands(&revokes(&t.p, p).await).await, "the revocation");
    assert!(!m.lands(&revokes(&t.p, p).await).await, "once more");
}

/// Would catch the same kinds taken where nothing they take out is held: a way
/// to fill a node that is full. Each is put back.
#[tokio::test]
async fn persist_adapter_a_full_node_puts_back_a_row_that_takes_nothing_out() {
    let t = town(0x28).await;
    let n = full(0x2c).await;
    n.has(&t.keys).await;
    let y = signer_of(0x2d).await;
    for (what, st) in [
        ("a takedown", t.takes_down(&t.c).await),
        ("a withdrawal", t.withdraws().await),
        ("a resignation", t.leaves().await),
        ("a removal", t.removes(&t.c).await),
        (
            "a revocation of a key not held",
            revokes(&t.p, &y.pen.iss).await,
        ),
        (
            "a revocation by a key not held",
            revokes(&y, &y.pen.iss).await,
        ),
    ] {
        assert!(!n.lands(&st).await, "{what}");
    }
    assert_eq!((n.count(TOKEN_FULL), n.count(TOKEN_OVER)), (6, 0));
}

/// Would catch a reply nobody here can follow: this node's own row answers a
/// stranger's, and the node is full. The row it names is taken, and its
/// signer's key record with it; the record alone, and another key's, are not.
#[tokio::test]
async fn persist_adapter_a_full_node_takes_a_row_it_named_with_its_signers_record() {
    use ciris_verify_core::cde::Value;
    let t = town(0x40).await;
    let n = full(0x44).await;
    let (c, p) = (&t.keys[0], &t.keys[1]);
    assert!(!n.lands(&t.post).await, "nobody names it");
    let (kid, iss) = signer_identity(&n.node.signer).await.expect("identity");
    let body = Value::Map(vec![(
        Value::Text("text".into()),
        Value::Text("seen".into()),
    )]);
    let reply = content_row(
        &Pen { kid, iss },
        "chat:message:v1",
        &body,
        &ContentFacts {
            kind: GroupKind::Community,
            group: &t.group,
            head: &t.head.0,
            prev: None,
            further_prev: &[],
            answers: Some(&row(&t.post).0),
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        },
    );
    let reply = n.node.store.engine.sign_blind_draft(&reply.unwrap()).await;
    keep(&n.node.store, &reply.unwrap()).await;
    assert!(!n.lands(p).await, "the record alone");
    assert!(n.lands(&t.post).await, "the row this node named");
    assert!(n.lands(p).await, "its signer's record");
    assert!(!n.lands(c).await, "the record of another key");
}

/// Would catch a person who cannot end a lost device at a full node: the
/// owner's revocation of its node's key (a revocation by another key, which
/// has standing over it) lands where the binding is held, and is put back
/// where it is not.
#[tokio::test]
async fn persist_adapter_a_full_node_takes_an_owners_revocation_of_its_node() {
    let (u, c) = (real_node_as(0x30, "user").await, real_node(0x31).await);
    let (n, without) = (full(0x32).await, full(0x33).await);
    for x in [&n, &without] {
        keep(&x.node.store, &u.record).await;
        keep(&x.node.store, &c.record).await;
    }
    let binding = bind_at(&n.node.store, &u, &c, &BindingScope::Federation).await;
    let (kid, iss) = signer_identity(&u.signer).await.expect("identity");
    let d = revoke_owner_binding(&Pen { kid, iss }, &revocation(&c.key), &row(&binding).0);
    let st = u.store.engine.sign_draft(&d.unwrap()).await.unwrap();
    assert!(!without.lands(&st).await, "no binding held");
    assert!(n.lands(&st).await, "the owner's revocation");
}

/// Would catch a limit on strangers' rows that cannot tell a contact request
/// on the real store: the addressed binding is for no one else, names the
/// person, is in no room, is signed by its own keys and takes nothing out. A
/// held row that names another is found with the keys that signed it.
#[tokio::test]
async fn persist_adapter_reads_what_the_limit_on_strangers_rows_asks() {
    let p = real_node_as(0xe3, "user").await;
    let nb = real_node(0xe4).await;
    let a = real_node_as(0xe5, "user").await;
    let na = real_node(0xe6).await;
    let store = &nb.store;
    let since = |k: &str| {
        let k = PeerRef::new(k);
        async move { store.key_held_since(&k).await.unwrap() }
    };
    assert!(since(&a.key).await.is_none());
    for x in [&p, &a, &na] {
        keep(store, &x.record).await;
    }
    let at = since(&a.key).await.expect("held now");
    let now = i64::try_from(now_ms()).unwrap();
    assert!((now - 60_000..=now).contains(&at), "{at} at {now}");
    // This node is P's (bound at `self`): a row addressed to P is held only
    // by P's nodes and the signer's (CC 6.1.9).
    bind_at(store, &p, &nb, &BindingScope::SelfScope).await;
    address_to(store, &a, &na, &p.key).await;
    let mut signers = Vec::new();
    for i in store.since(None, 1000).await.unwrap().items {
        let bytes = store.get(&i.statement_id).await.unwrap().unwrap().bytes;
        let facts = store.stranger_facts(&bytes).expect("a row");
        let names = store.row_facts(&bytes).unwrap().names;
        if facts.everyone || !names.iter().any(|n| **n == *p.key) {
            continue;
        }
        // This node's own binding by its person is not the request.
        if facts
            .signed_by
            .as_ref()
            .is_some_and(|k| [&p.key, &nb.key].contains(&&k.to_string()))
        {
            continue;
        }
        assert_eq!((facts.room, facts.cuts, facts.rule), (None, false, true));
        assert!(!store.takes_out(&bytes, now).await.unwrap());
        signers.push(facts.signed_by.expect("signed by its own key").to_string());
    }
    signers.sort();
    let mut want = vec![a.key.clone(), na.key.clone()];
    want.sort();
    assert_eq!(signers, want, "the two voices of the request");
    // A held row that names another is found with the key that signed it:
    // this node's occurrence names its key record. (An owner binding, the
    // addressed one too, names no row.)
    let naming = store.signers_naming(&RowId(row(&nb.record).0)).await;
    let naming: Vec<String> = naming.unwrap().iter().map(|k| k.0.to_string()).collect();
    assert_eq!(naming, vec![nb.key.clone()], "its occurrence's signer");
}

/// The bytes the store's database takes, as the store says it: the pages of
/// its last commit, whether they are in the file yet or not
/// (`Engine::storage_summary`). The test asks the store and reads no file of
/// it, so it holds for whatever keeps the rows.
async fn database_bytes(store: &crate::store_port::persist::PersistStore) -> u64 {
    store
        .engine
        .storage_summary()
        .await
        .expect("the store says what it takes")
        .total_disk_bytes
}

/// Would catch a limit that counts far less than the rows take on disk, or far
/// more: many new keys, each with its record and one more row.
#[tokio::test]
async fn persist_adapter_the_limit_counts_about_what_rows_take_on_disk() {
    const KEYS: u8 = 80;
    let (live, _) = open_composite_pub(0xf0).await;
    let before = database_bytes(&live.store).await;
    let (mut rows, mut counted) = (0u64, 0u64);
    let mut last: Option<Signer> = None;
    for seed in 0..KEYS {
        let s = signer_of(seed).await;
        let mut new = Vec::new();
        let record = key_record_draft(&s.key, &["user"], now_ms(), None, None).unwrap();
        new.push(s.sign(&record).await);
        if let Some(l) = &last {
            let to = ["infra:serve".to_owned()];
            let d = owner_binding(&s.pen, &l.pen.iss, &to, &BindingScope::Federation, now_ms());
            new.push(s.sign(&d.expect("a binding")).await);
        }
        for st in new {
            keep(&live.store, &st).await;
            rows += st.len() as u64;
            counted += disk_cost(st.len());
        }
        last = Some(s);
    }
    let grew = database_bytes(&live.store).await - before;
    println!("{rows} bytes of rows take {grew} on disk and are counted as {counted}");
    assert!(
        grew < counted * 2 && counted < grew * 2,
        "grew {grew}, counted {counted}"
    );
}
