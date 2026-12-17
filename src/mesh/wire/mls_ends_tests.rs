//! The end of a leaf's vouch (W5, CC 5.1): what a committer removes, and how a
//! device asks to be added again, over the store double of [`super`].

use super::*;

const TERM: u64 = VOUCH_MAX_TERM_MS;
/// A day past half of a vouch taken at [`NOW`]: a leaf renewed here is not due
/// again when that vouch ends.
const HALF: u64 = NOW + TERM / 2 + 24 * 60 * 60 * 1_000;

/// Alice (who proposed the roster head), bob and carol in one group, each of
/// them told that head, and each holding its seat.
async fn three(w: &World) -> (Node, Node, Node) {
    let (a, mut o) = seated(w, &["bob", "carol"]).await;
    let c = o.pop().unwrap();
    let b = o.pop().unwrap();
    for n in [&a, &b, &c] {
        told(n).await;
    }
    w.seat_devices(&["alice", "bob", "carol"]);
    (a, b, c)
}

async fn told(n: &Node) {
    n.wire
        .note_roster(&room(), roster("alice", &[], &[]), 0)
        .await
        .unwrap();
}

/// The withdrawals `device` placed, in order: the row and the vouch it ends.
fn withdrawals_of(w: &World, device: &str) -> Vec<(RowId, [u8; 32])> {
    let l = w.ledger.lock().unwrap();
    l.order
        .iter()
        .filter_map(|r| match &l.held[r] {
            Facts::Withdraw { iss, target } if iss == device => Some((RowId(*r), *target)),
            _ => None,
        })
        .collect()
}

/// The Commit that names `row` under its cites.
fn commit_naming(w: &World, row: RowId) -> Option<CommitRow> {
    w.commits().into_iter().find(|c| c.spends.contains(&row))
}

async fn same_secret(a: &Node, b: &Node) {
    assert_eq!(a.epoch().await, b.epoch().await, "one epoch");
    let (ga, gb) = (a.chat().await.unwrap(), b.chat().await.unwrap());
    assert_eq!(ga.head_row().await, gb.head_row().await, "one line");
    assert!(
        gb.is_active().await,
        "{}: {:?}",
        b.name,
        b.wire.counts.lock().unwrap()
    );
}

/// Alice and bob renew at half term; carol is offline.
async fn all_but_carol_renew(w: &World, a: &Node, b: &Node) {
    w.set_now(HALF);
    for _ in 0..2 {
        a.wire.on_tick(0, HALF).await;
        b.wire.on_tick(0, HALF).await;
    }
    a.wire.on_tick(0, HALF).await;
    assert_eq!(a.wire.counted(MLS_VOUCH_RENEWED), 1);
    assert_eq!(b.wire.counted(MLS_VOUCH_RENEWED), 1);
    assert_eq!(a.epoch().await, b.epoch().await);
}

/// CC 5.1 "Asking to be added again": the device places a fresh vouch, a fresh
/// KeyPackage, then the withdrawal of its earlier vouch; the next committer
/// names the withdrawal, removes the old leaf and adds the device from that
/// package in one Commit; its Welcome is a start ("Asked") though the device
/// signed Commits of the group. Would catch: an ask in another order or with
/// no package; a withdrawal named with the leaf kept; the removal and the Add
/// in two Commits; an ask placed twice.
#[tokio::test]
async fn ends_a_device_that_asks_is_replaced_and_added_back_in_one_commit() {
    let w = world();
    let (a, b, c) = three(&w).await;
    // Carol signs a Commit of the group, so only an ask gives her a start.
    let rc = c.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&c, &rc).await;
    a.tick(0).await;
    b.tick(0).await;
    let old = w.last_vouch_of("carol");
    c.wire.ask_again(&room()).await.unwrap();
    let mut out = c.tick(0).await;
    out.extend(c.tick(0).await);
    c.wire.ask_again(&room()).await.unwrap();
    out.extend(c.tick(0).await);
    let placed = withdrawals_of(&w, "carol");
    assert_eq!(placed.len(), 1, "one ask: {out:?}");
    assert_eq!(placed[0].1, old, "of her earlier vouch");
    assert_eq!(
        out.iter()
            .filter(|o| matches!(o, MlsOut::AskPlaced { .. }))
            .count(),
        1
    );
    // Vouch, then package, then withdrawal.
    let fresh = w.last_vouch_of("carol");
    assert_ne!(fresh, old);
    {
        let l = w.ledger.lock().unwrap();
        let at = |r: [u8; 32]| l.order.iter().position(|o| *o == r).unwrap();
        let ask = at(placed[0].0 .0);
        assert!(at(fresh) < ask);
        assert!(
            l.order[at(fresh)..ask]
                .iter()
                .any(|r| matches!(&l.held[r], Facts::Kp(k, ..) if k.device == "carol")),
            "a package under the fresh vouch before the ask"
        );
    }
    let before = w.commits().len();
    let e = a.epoch().await.unwrap();
    a.tick(0).await;
    assert_eq!(w.commits().len(), before + 1, "one Commit");
    assert_eq!(a.epoch().await, Some(e + 1));
    assert!(commit_naming(&w, placed[0].0).is_some(), "it names the ask");
    assert_eq!(a.members().await, vec!["alice", "bob", "carol"]);
    assert_eq!(a.wire.counted(MLS_ENDED_LEAF_REMOVED), 1);
    assert_eq!(a.wire.counted(MLS_ASK_ANSWERED), 1);
    let out = c.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?} {:?}",
        c.wire.counts()
    );
    b.tick(0).await;
    same_secret(&a, &b).await;
    same_secret(&a, &c).await;
    // The ask is over: nobody commits or asks again, and carol commits.
    for n in [&a, &b, &c] {
        n.tick(60_000).await;
    }
    assert_eq!(w.commits().len(), before + 1);
    assert_eq!(withdrawals_of(&w, "carol").len(), 1);
    c.wire
        .note_roster(&room(), roster("carol", &[], &["bob"]), 60_000)
        .await
        .unwrap();
    c.tick(70_000).await;
    assert_eq!(c.members().await, vec!["alice", "carol"]);
}

/// CC formal `members_remove_a_leaf_that_stays_lapsed`,
/// `a_live_leaf_is_not_removed_as_lapsed` and
/// `after_a_removal_the_device_comes_back_by_another_members_add`. Carol is
/// offline from before half her term. At the last instant of it she keeps her
/// leaf; at its end alice removes it with no store change to wake her. Back,
/// carol applies that Commit, still holds her seat, asks (the withdrawal of a
/// lapsed vouch is an ask), and is added again. Would catch: a removal one
/// instant early; a lapse noticed only when a row arrives; a device whose leaf
/// was removed told it has left.
#[tokio::test]
async fn ends_a_lapsed_leaf_is_removed_at_its_end_and_its_device_comes_back_by_an_add() {
    let w = world();
    let (a, b, c) = three(&w).await;
    all_but_carol_renew(&w, &a, &b).await;
    let commits = w.commits().len();
    let end = NOW + TERM;
    w.set_now(end - 1);
    a.wire.on_tick(0, end - 1).await;
    assert_eq!(w.commits().len(), commits, "live to the last instant");
    w.set_now(end);
    a.wire.on_timer(0, end).await;
    assert_eq!(a.members().await, vec!["alice", "bob"]);
    assert_eq!(a.wire.counted(MLS_ENDED_LEAF_REMOVED), 1);
    b.wire.on_tick(0, end).await;
    same_secret(&a, &b).await;
    let out = c.wire.on_tick(0, end).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::AskPlaced { .. })),
        "{out:?} {:?}",
        c.wire.counts()
    );
    assert!(!out.iter().any(|o| matches!(o, MlsOut::Left { .. })));
    a.wire.on_tick(0, end).await;
    let out = c.wire.on_tick(0, end).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?} {:?}",
        c.wire.counts()
    );
    b.wire.on_tick(0, end).await;
    same_secret(&a, &c).await;
    same_secret(&a, &b).await;
}

/// CC formal `offline_past_the_end_then_back_by_its_own_update`: carol, offline
/// past the end of her vouch and back before any member removed her leaf,
/// replaces it by her own Update ("a lapsed leaf's signature is accepted on
/// exactly an Update that replaces it"). Would catch: a device whose vouch is
/// over committing nothing at all, or another Commit of hers going first.
#[tokio::test]
async fn ends_a_device_back_after_its_vouchs_end_renews_by_its_own_update() {
    let w = world();
    let (a, b, c) = three(&w).await;
    all_but_carol_renew(&w, &a, &b).await;
    let late = NOW + TERM + 1_000;
    w.set_now(late);
    c.wire
        .note_roster(&room(), roster("carol", &[], &["bob"]), 0)
        .await
        .unwrap();
    let commits = w.commits().len();
    c.wire.on_tick(0, late).await;
    assert_eq!(c.wire.counted(MLS_VOUCH_RENEWED), 1);
    assert_eq!(w.commits().len(), commits + 1, "the Update alone");
    a.wire.on_tick(0, late).await;
    b.wire.on_tick(0, late).await;
    assert_eq!(a.wire.counted(MLS_ENDED_LEAF_REMOVED), 0);
    same_secret(&a, &c).await;
    same_secret(&a, &b).await;
    assert_eq!(a.members().await, vec!["alice", "bob", "carol"]);
}

/// A node whose vouches run `term`.
async fn node_with_term(w: &World, name: &str, term: u64) -> Node {
    let mut n = w.node(name, MlsVoice::Public).await;
    reopen_with_term(w, &mut n, term).await;
    n
}

/// `n` restarted with vouches of `term` from now on.
async fn reopen_with_term(w: &World, n: &mut Node, term: u64) {
    let mut cfg = MlsWireConfig::new(Arc::new(NodeDoor {
        door: Arc::clone(&w.door),
        store: Arc::clone(&n.store),
    }) as Arc<dyn LeafDoorPort>);
    cfg.vouch_term_ms = term;
    n.wire = MlsWire::open(
        Arc::clone(&n.store) as Arc<dyn StorePort>,
        Arc::clone(&n.kv) as Arc<dyn RoomStateStore>,
        cfg,
        Arc::new(|_| {}),
    )
    .await
    .unwrap();
    n.seat(MlsVoice::Public).await;
}

/// CC formal `accepted_with_a_shorter_term` and `a_renewal_takes_a_shorter_term`:
/// a joiner whose vouch runs a third of the cap is added, and its renewal under
/// a vouch of a sixth is applied. Would catch: a term read against the cap, or
/// a renewal required to run as long as the vouch it replaces.
#[tokio::test]
async fn ends_a_shorter_term_is_accepted_at_the_door_and_at_a_renewal() {
    let w = world();
    let (a, _) = seated(&w, &[]).await;
    let mut d = node_with_term(&w, "dave", TERM / 3).await;
    d.wire.accept_invitation(&room(), NOW).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["dave"], &[]), 0)
        .await
        .unwrap();
    a.tick(0).await;
    d.tick(0).await;
    same_secret(&a, &d).await;
    reopen_with_term(&w, &mut d, TERM / 6).await;
    told(&d).await;
    let at = NOW + TERM / 6;
    w.set_now(at);
    d.wire.on_tick(0, at).await;
    assert_eq!(d.wire.counted(MLS_VOUCH_RENEWED), 1);
    let v = w.last_vouch_of("dave");
    assert!(matches!(
        w.ledger.lock().unwrap().held[&v],
        Facts::Vouch { from, until, .. } if from == at && until == at + TERM / 6
    ));
    a.wire.on_tick(0, at).await;
    same_secret(&a, &d).await;
}

/// CC formal `a_withdrawn_leaf_is_replaced_by_its_own_update`: an Update that
/// replaces a withdrawn vouch's leaf, naming the withdrawal, stands at every
/// member: its tree no longer carries that vouch's leaf. Would catch: a Commit
/// refused for a withdrawal in its past whatever its tree carries.
#[tokio::test]
async fn ends_an_update_that_replaces_a_withdrawn_leaf_is_applied() {
    let w = world();
    let (a, _b, c) = three(&w).await;
    let ask = w.withdraw("carol", w.last_vouch_of("carol"));
    let leaf = {
        let mut rt = c.wire.rt.lock().await;
        let seat = rt.rooms[&room()].seat.clone().unwrap();
        c.wire
            .mint_leaf(&mut rt, &room(), &seat, NOW)
            .await
            .unwrap()
    };
    let g = c.chat().await.unwrap();
    let prev = g.head_row().await.map(RowId);
    let e = a.epoch().await.unwrap();
    let rc = g
        .renew_leaf(leaf.signer.clone(), &leaf.presentation)
        .await
        .unwrap();
    commit_by_hand_spending(&c, rc.commit(), prev, vec![], vec![ask]).await;
    // Bob never ticks: alice alone reads it, before she would answer the ask.
    a.wire
        .ingest_commits(&mut *a.wire.rt.lock().await, &a.chat().await.unwrap())
        .await
        .unwrap();
    assert_eq!(a.epoch().await, Some(e + 1), "applied");
    assert_eq!(a.wire.counted(MLS_COMMIT_CARRIES_ENDED_LEAF), 0);
}

/// A device whose vouch is withdrawn signs no Commit: carol asked, and is told
/// to remove bob as the roster head's proposer. Would catch: a Commit under a
/// vouch its signer withdrew, which no member that holds the ask may follow.
#[tokio::test]
async fn ends_a_device_that_asked_makes_no_commit() {
    let w = world();
    let (_a, _b, c) = three(&w).await;
    c.wire.ask_again(&room()).await.unwrap();
    c.tick(0).await;
    assert_eq!(withdrawals_of(&w, "carol").len(), 1);
    let commits = w.commits().len();
    c.wire
        .note_roster(&room(), roster("carol", &[], &["bob"]), 0)
        .await
        .unwrap();
    c.tick(10_000).await;
    c.wire.on_timer(20_000, HALF).await;
    c.tick(30_000).await;
    assert_eq!(w.commits().len(), commits);
}

/// `name`, a second device of `member`, accepted and added by `a` by hand (a
/// seated member's second device has no roster head of its own to add it by).
async fn second_device_joins(w: &World, a: &Node, name: &str) -> Node {
    let n = w.node(name, MlsVoice::Public).await;
    let kp = n.wire.accept_invitation(&room(), NOW).await.unwrap();
    let MlsRead::Answer(Some(m)) = n.store.mls_key_package_message(&kp.row).await.unwrap() else {
        panic!("her package");
    };
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member(member_of(name), key_package_from_bytes(&m).unwrap())
        .await
        .unwrap();
    let row = place_spending(a, &rc, vec![kp.row]).await;
    welcome_by_hand(a, &n, row, rc.welcome().unwrap()).await;
    n.tick(0).await;
    assert!(n.chat().await.is_some(), "{:?}", n.wire.counts());
    n
}

/// Each Welcome names the member and opens under its own KeyPackage's key
/// (CC 5.4.4). Two are held at once for one member; each node joins by its
/// own, whichever was placed first. Would catch: a Welcome sealed or listed
/// under a key's own name, or one that does not open read as a failure.
#[tokio::test]
async fn ends_each_welcome_opens_under_its_own_key_package() {
    for names in [["bob", "bob#2"], ["bob#2", "bob"]] {
        let w = world();
        let a = w.node("alice", MlsVoice::Public).await;
        a.wire.start_chat_group(&room(), NOW).await.unwrap();
        let mut joining = Vec::new();
        for name in names {
            let n = w.node(name, MlsVoice::Public).await;
            let kp = n.wire.accept_invitation(&room(), NOW).await.unwrap();
            let MlsRead::Answer(Some(m)) = n.store.mls_key_package_message(&kp.row).await.unwrap()
            else {
                panic!("its package");
            };
            joining.push((n, kp.row, key_package_from_bytes(&m).unwrap()));
        }
        for (n, kp, package) in &joining {
            let g = a.chat().await.unwrap();
            let rc = g.add_member("bob", package.clone()).await.unwrap();
            let row = place_spending(&a, &rc, vec![*kp]).await;
            welcome_by_hand(&a, n, row, rc.welcome().unwrap()).await;
        }
        assert_eq!(
            w.welcomes()
                .iter()
                .map(|x| x.joiner.clone())
                .collect::<Vec<_>>(),
            ["bob", "bob"]
        );
        for (n, ..) in &joining {
            n.tick(0).await;
            n.tick(0).await;
            assert_eq!(n.epoch().await, a.epoch().await, "{:?}", n.wire.counts());
            assert_eq!(n.members().await, ["alice", "bob", "bob#2"]);
            assert_eq!(n.wire.counted(MLS_WELCOME_REFUSED), 0);
            assert_eq!(n.wire.counted(MLS_WELCOME_UNOPENED), 1, "the other one");
        }
    }
}

/// One of two devices removed: its leaf goes, the epoch advances, the other
/// device stays and reads on. Bob ends the key of his second device, with no
/// row from that device. Would catch: only a withdrawal or a lapse read as an
/// end, or only a key's own revocation; every leaf of the member removed for
/// one device's end; the device added back from a package it left behind; a
/// Commit that removes the leaf and does not name what ended it, so that a
/// reader finds no reason in its past.
#[tokio::test]
async fn ends_one_of_two_devices_removed_goes_and_the_other_reads_on() {
    one_of_two_goes(|w| w.evict("bob", "bob#2")).await;
}

/// The same where the device revoked its own key.
#[tokio::test]
async fn ends_a_device_that_revoked_its_key_goes_and_the_other_reads_on() {
    one_of_two_goes(|w| w.revoke("bob#2")).await;
}

async fn one_of_two_goes(end: fn(&World) -> RowId) {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let b2 = second_device_joins(&w, &a, "bob#2").await;
    b.tick(0).await;
    b2.tick(0).await;
    for n in [&a, &b, &b2] {
        told(n).await;
    }
    assert_eq!(b.members().await, vec!["alice", "bob", "bob#2"]);
    w.seat_devices(&["alice", "bob"]);
    let ended_by = end(&w);
    let e = a.epoch().await.unwrap();
    a.tick(0).await;
    assert_eq!(a.epoch().await, Some(e + 1), "the epoch advances");
    assert_eq!(a.members().await, vec!["alice", "bob"]);
    assert_eq!(a.wire.counted(MLS_ENDED_LEAF_REMOVED), 1);
    assert!(commit_naming(&w, ended_by).is_some(), "it names the end");
    let out = b.tick(0).await;
    assert!(!out.iter().any(|o| matches!(o, MlsOut::Left { .. })));
    same_secret(&a, &b).await;
    let out = b2.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Left { .. })),
        "{out:?}"
    );
    assert!(
        withdrawals_of(&w, "bob#2").is_empty(),
        "it asks for nothing"
    );
    // It stays out, and the group goes on.
    for n in [&a, &b] {
        n.tick(60_000).await;
    }
    assert_eq!(a.epoch().await, Some(e + 1));
    assert_eq!(a.members().await, vec!["alice", "bob"]);
}

/// The same, committed by the device's own person: bob removes his other
/// device's leaf himself when nobody else does. Alice, who proposed the head,
/// is offline; bob waits his turn of one window. Would catch: an end only the
/// proposer commits, or every member committing it at once.
#[tokio::test]
async fn ends_a_member_commits_an_end_a_window_after_the_proposer_did_not() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let _b2 = second_device_joins(&w, &a, "bob#2").await;
    told(&b).await;
    b.tick(0).await;
    w.seat_devices(&["alice", "bob"]);
    w.evict("bob", "bob#2");
    let commits = w.commits().len();
    b.tick(0).await;
    b.wire.on_timer(MLS_COALESCE_MS - 1, NOW).await;
    assert_eq!(w.commits().len(), commits, "alice's turn first");
    b.wire.on_timer(MLS_COALESCE_MS, NOW).await;
    assert_eq!(w.commits().len(), commits + 1);
    assert_eq!(b.members().await, vec!["alice", "bob"]);
}

/// "A committer that holds the withdrawal and no fresh KeyPackage of the device
/// removes the leaf only", and the device is added once its package is held,
/// with no second withdrawal. Would catch: an ask with no package waited for
/// without end, or forgotten once a Commit named it.
#[tokio::test]
async fn ends_an_ask_with_no_package_is_removed_then_added_when_one_arrives() {
    let w = world();
    let (a, _b, c) = three(&w).await;
    let known: HashSet<RowId> = packages_by(&w, "carol").into_iter().collect();
    c.wire.ask_again(&room()).await.unwrap();
    c.tick(0).await;
    let late: Vec<[u8; 32]> = packages_by(&w, "carol")
        .into_iter()
        .filter(|r| !known.contains(r))
        .map(|r| r.0)
        .collect();
    assert!(!late.is_empty());
    a.store.hidden.lock().unwrap().extend(&late);
    let commits = w.commits().len();
    a.tick(0).await;
    assert_eq!(w.commits().len(), commits, "one window for the package");
    a.wire.on_timer(MLS_COALESCE_MS, NOW).await;
    assert_eq!(
        a.members().await,
        vec!["alice", "bob"],
        "then it is removed"
    );
    assert_eq!(a.wire.counted(MLS_ASK_NO_KEY_PACKAGE), 1);
    let out = c.tick(3_000).await;
    assert!(!out.iter().any(|o| matches!(o, MlsOut::Left { .. })));
    a.store.hidden.lock().unwrap().clear();
    a.tick(3_000).await;
    assert_eq!(a.members().await, vec!["alice", "bob", "carol"]);
    let out = c.tick(3_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?} {:?}",
        c.wire.counts()
    );
    assert_eq!(withdrawals_of(&w, "carol").len(), 1, "one ask");
    same_secret(&a, &c).await;
}

/// "So a committer MUST remove, in the Commit it places, every leaf whose vouch
/// has ended": alice's Add of dave, made when carol's vouch is over, takes
/// carol's leaf out too, and bob applies it. Would catch: a Commit made for a
/// join that keeps an ended leaf, which no member lets stand.
#[tokio::test]
async fn ends_a_joins_commit_takes_an_ended_leaf_out_too() {
    let w = world();
    let (a, b, _c) = three(&w).await;
    all_but_carol_renew(&w, &a, &b).await;
    let end = NOW + TERM;
    w.set_now(end);
    let d = w.node("dave", MlsVoice::Public).await;
    d.wire.accept_invitation(&room(), end).await.unwrap();
    a.wire
        .note_roster(&room(), roster("alice", &["dave"], &[]), 0)
        .await
        .unwrap();
    let commits = w.commits().len();
    a.wire.on_tick(0, end).await;
    assert_eq!(w.commits().len(), commits + 1, "one Commit does both");
    assert_eq!(a.members().await, vec!["alice", "bob", "dave"]);
    b.wire.on_tick(0, end).await;
    same_secret(&a, &b).await;
}

/// A vouch of the tree whose row alice does not hold: the store waits, so she
/// cannot know what has ended. No Commit is made, the wait is counted once, and
/// the Commit is made when the row arrives. Would catch: a wait read as "no
/// end".
#[tokio::test]
async fn ends_a_commit_waits_while_the_store_cannot_read_a_vouch() {
    let w = world();
    let (a, _b, _c) = three(&w).await;
    a.store
        .hidden
        .lock()
        .unwrap()
        .insert(w.last_vouch_of("carol"));
    let commits = w.commits().len();
    a.wire
        .note_roster(&room(), roster("alice", &[], &["bob"]), 0)
        .await
        .unwrap();
    for t in [2_000, 4_000] {
        a.tick(t).await;
        a.wire.on_timer(t + 1, NOW).await;
    }
    assert_eq!(w.commits().len(), commits);
    assert_eq!(a.wire.counted(MLS_COMMIT_WAITS_ENDS), 1, "counted once");
    a.store.hidden.lock().unwrap().clear();
    a.tick(6_000).await;
    assert_eq!(a.members().await, vec!["alice", "carol"]);
}

/// A Commit made and not signed before a stop is signed after the restart as it
/// was planned: the same withdrawal named, at the instant the ends were read.
/// Would catch: a replay that drops the withdrawal (the Commit then removes a
/// leaf whose end it does not name) or asserts a later instant, at which
/// another vouch may be over.
#[tokio::test]
async fn ends_a_replayed_commit_names_its_withdrawal_at_its_own_instant() {
    let w = world();
    let (mut a, b, c) = three(&w).await;
    c.wire.ask_again(&room()).await.unwrap();
    c.tick(0).await;
    let ask = withdrawals_of(&w, "carol")[0].0;
    w.ledger.lock().unwrap().wait_commits = 1;
    a.wire.on_tick(0, NOW + 1_000).await;
    assert!(commit_naming(&w, ask).is_none(), "not placed");
    // The stop fell before the row was signed.
    let owed = a.kv.list(NS_INTENT, b"").await.unwrap();
    assert_eq!(owed.len(), 1);
    let mut i: Intent = serde_json::from_slice(&owed[0].1).unwrap();
    assert!(i.statement.take().is_some());
    a.kv.put(NS_INTENT, &owed[0].0, &serde_json::to_vec(&i).unwrap())
        .await
        .unwrap();
    w.restart(&mut a, MlsVoice::Public).await;
    told(&a).await;
    a.wire.on_tick(0, NOW + 5_000).await;
    let row = commit_naming(&w, ask).expect("placed, naming the ask").row;
    assert_eq!(w.ledger.lock().unwrap().instants[&row.0], NOW + 1_000);
    b.tick(0).await;
    c.tick(0).await;
    same_secret(&a, &b).await;
    same_secret(&a, &c).await;
}

/// An ask begun and stopped before its withdrawal was placed goes on after a
/// restart: the withdrawal kept is the one placed, once. Would catch: a second
/// withdrawal signed by a restarted device (CC 5.1: at most one unanswered).
#[tokio::test]
async fn ends_an_ask_stopped_midway_goes_on_after_a_restart() {
    let w = world();
    let (a, _b, mut c) = three(&w).await;
    // The store takes the fresh vouch and makes the KeyPackage wait.
    w.ledger.lock().unwrap().wait_packages = 1;
    c.wire.ask_again(&room()).await.unwrap();
    c.tick(0).await;
    assert!(withdrawals_of(&w, "carol").is_empty(), "no package, no ask");
    let vouches = vouch_rows(&w);
    w.restart(&mut c, MlsVoice::Public).await;
    told(&c).await;
    c.tick(0).await;
    assert_eq!(withdrawals_of(&w, "carol").len(), 1);
    assert_eq!(vouch_rows(&w), vouches, "the fresh vouch is kept");
    a.tick(0).await;
    w.restart(&mut c, MlsVoice::Public).await;
    let out = c.tick(0).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
        "{out:?} {:?}",
        c.wire.counts()
    );
    assert_eq!(withdrawals_of(&w, "carol").len(), 1);
}

/// "Only the key that signed a leaf vouch withdraws it": bob's withdrawal of
/// his other device's vouch ends nothing, and no committer is told of it.
/// Would catch: a withdrawal read by member, which lets one device of a person
/// take another's leaf, or bring it back.
#[tokio::test]
async fn ends_a_withdrawal_by_the_members_other_device_ends_nothing() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let b2 = second_device_joins(&w, &a, "bob#2").await;
    for n in [&a, &b, &b2] {
        n.tick(0).await;
        told(n).await;
    }
    w.seat_devices(&["alice", "bob", "bob#2"]);
    w.withdraw("bob", w.last_vouch_of("bob#2"));
    let commits = w.commits().len();
    for at in [0, 60_000, 120_000] {
        for n in [&a, &b, &b2] {
            n.tick(at).await;
        }
    }
    assert_eq!(w.commits().len(), commits, "nothing is owed");
    assert_eq!(a.members().await, vec!["alice", "bob", "bob#2"]);
    assert!(withdrawals_of(&w, "bob#2").is_empty(), "it did not ask");
    // A Commit made for another reason keeps the leaf.
    let rc = a.chat().await.unwrap().rotate().await.unwrap();
    place_by_hand(&a, &rc).await;
    b2.tick(130_000).await;
    b.tick(130_000).await;
    same_secret(&a, &b2).await;
    same_secret(&a, &b).await;
}

/// A removal that is undone: the device asks, and comes back under a new vouch.
/// The vouch its removal ended stays ended. Would catch: a device let back on
/// its old vouch, or one that can never come back.
#[tokio::test]
async fn ends_a_device_whose_removal_is_undone_comes_back_with_a_new_vouch() {
    let w = world();
    let (a, mut o) = seated(&w, &["bob"]).await;
    let b = o.pop().unwrap();
    let b2 = second_device_joins(&w, &a, "bob#2").await;
    for n in [&a, &b, &b2] {
        n.tick(0).await;
        told(n).await;
    }
    w.seat_devices(&["alice", "bob"]);
    w.evict("bob", "bob#2");
    let old = w.last_vouch_of("bob#2");
    a.tick(0).await;
    b.tick(0).await;
    b2.tick(0).await;
    assert_eq!(a.members().await, vec!["alice", "bob"]);
    w.seat_devices(&["alice", "bob", "bob#2"]);
    b2.wire.ask_again(&room()).await.unwrap();
    for at in [60_000, 120_000, 180_000] {
        for n in [&b2, &a, &b] {
            n.tick(at).await;
        }
    }
    b2.tick(181_000).await;
    assert_ne!(w.last_vouch_of("bob#2"), old, "a new vouch");
    assert_eq!(
        a.members().await,
        vec!["alice", "bob", "bob#2"],
        "{:?} {:?}",
        a.wire.counts(),
        b2.wire.counts()
    );
    same_secret(&a, &b2).await;
    same_secret(&a, &b).await;
}

/// "A Commit that lost, or stands on another branch, answers nothing": bob
/// answers carol's ask on one branch while alice commits on another. Alice's
/// next Commit decides for her own branch and answers the ask again. Would
/// catch: an ask counted as answered by any Commit that names it, which takes
/// carol's leaf out and never adds her.
#[tokio::test]
async fn ends_an_ask_only_a_lost_commit_names_is_answered_by_the_next_committer() {
    let w = world();
    let (a, b, c) = three(&w).await;
    c.wire.ask_again(&room()).await.unwrap();
    c.tick(0).await;
    let ask = withdrawals_of(&w, "carol")[0].0;
    // Alice's Commit is made before she reads the ask; bob's answers it.
    let ra = a.chat().await.unwrap().rotate().await.unwrap();
    b.wire
        .note_roster(&room(), roster("bob", &[], &[]), 0)
        .await
        .unwrap();
    b.tick(0).await;
    let lost = commit_naming(&w, ask).expect("bob answers");
    assert_eq!(lost.committer, "bob");
    let row_a = place_by_hand(&a, &ra).await;
    assert_eq!(a.chat().await.unwrap().head_row().await, Some(row_a.0));
    a.tick(0).await;
    a.wire.on_timer(MLS_COALESCE_MS, NOW).await;
    let answer = w
        .commits()
        .into_iter()
        .find(|x| x.prev == Some(row_a))
        .expect("alice commits on her branch");
    assert_eq!(answer.further_prev, vec![lost.row], "and decides the fork");
    assert!(answer.spends.contains(&ask), "naming the ask again");
    b.tick(10_000).await;
    same_secret(&a, &b).await;
    assert_eq!(a.members().await, vec!["alice", "bob", "carol"]);
    // Carol reads both Welcomes. The second gives her no start: a Commit in
    // its past names her package and has her ask (CC 5.1, "Asked"). She stays
    // on the lost line and her host is told; its next ask brings her back.
    let out = c.tick(10_000).await;
    assert!(
        out.iter().any(|o| matches!(o, MlsOut::StartsForked { .. })),
        "{out:?}"
    );
    c.wire.ask_again(&room()).await.unwrap();
    for at in [70_000, 130_000] {
        for n in [&c, &a, &b] {
            n.tick(at).await;
        }
    }
    c.tick(131_000).await;
    assert_eq!(a.members().await, vec!["alice", "bob", "carol"]);
    same_secret(&a, &b).await;
    same_secret(&a, &c).await;
}

// ---- a kept state that does not read ----------------------------------------

/// Rounds of `out` (first) and `others` until an ask is answered and read.
async fn rounds(out: &Node, others: &[&Node]) {
    for at in [0, 60_000, 120_000] {
        out.tick(at).await;
        for n in others {
            n.tick(at).await;
        }
    }
    out.tick(121_000).await;
}

/// The group's kept state does not read after a restart: it counts as none,
/// told once; carol withdraws the vouch her lost leaf had, and one Commit
/// replaces that leaf. Would catch: a seat that is not installed; a room whose
/// every round fails; a second group founded beside the one the others hold; an
/// epoch of the lost state used again; the state that does not read deleted or
/// written over by the new one.
#[tokio::test]
async fn ends_a_device_whose_group_state_does_not_read_asks_and_comes_back() {
    let w = world();
    let (a, b, mut c) = three(&w).await;
    let old = w.last_vouch_of("carol");
    break_group_state(&c.kv).await;
    let broken = broken_records_kept(&c.kv).await;
    w.restart(&mut c, MlsVoice::Public).await;
    assert!(c.chat().await.is_none(), "it counts as none");
    c.wire
        .start_chat_group(&room(), NOW)
        .await
        .expect_err("the others hold a group");
    rounds(&c, &[&a, &b]).await;
    assert_eq!(c.wire.counted(MLS_GROUP_STATE_UNREADABLE), 1);
    assert_eq!(c.wire.counted(MLS_ROOM_ROUND_FAILED), 0);
    let asks = withdrawals_of(&w, "carol");
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].1, old, "the vouch of the leaf she lost");
    assert_eq!(a.members().await, ["alice", "bob", "carol"]);
    same_secret(&a, &c).await;
    same_secret(&a, &b).await;
    // Back in the group, a restart asks for nothing.
    w.restart(&mut c, MlsVoice::Public).await;
    c.tick(180_000).await;
    assert_eq!(withdrawals_of(&w, "carol").len(), 1);
    same_secret(&a, &c).await;
    assert_eq!(broken_records_kept(&c.kv).await, broken);
}

/// The same where the kept records do not open at all. Would catch: a failed
/// seal read as a store that does not answer, which is asked for ever.
#[tokio::test]
async fn ends_a_device_whose_group_state_does_not_open_comes_back() {
    let w = world();
    let (a, b, mut c) = three(&w).await;
    let slot = GroupRef::Chat { room: room() }.slot().unwrap();
    let ns = format!("mls/{slot}/group_state");
    let kept = c.kv.list(&ns, b"").await.unwrap();
    for (k, _) in &kept {
        c.kv.break_seal(&ns, k);
    }
    w.restart(&mut c, MlsVoice::Public).await;
    rounds(&c, &[&a, &b]).await;
    assert_eq!(a.members().await, ["alice", "bob", "carol"]);
    same_secret(&a, &c).await;
    for (k, v) in kept {
        assert_eq!(c.kv.raw(&ns, &k), Some(v), "never touched");
    }
}

/// The own leaf and an ask do not read either; both are kept beside the new
/// ones. The vouch is read from a kept
/// KeyPackage's material. Would catch: a seat refused for either record, or a
/// device that can name no vouch and is never added back.
#[tokio::test]
async fn ends_a_device_with_no_readable_record_of_a_room_still_comes_back() {
    let w = world();
    let (a, b, mut c) = three(&w).await;
    let old = w.last_vouch_of("carol");
    break_group_state(&c.kv).await;
    for ns in [NS_LEAF, ends::NS_ASK] {
        c.kv.put(ns, room().as_bytes(), b"unreadable")
            .await
            .unwrap();
    }
    w.restart(&mut c, MlsVoice::Public).await;
    assert_eq!(c.wire.counted(MLS_LEAF_STATE_UNREADABLE), 2);
    let beside = c.kv.list(NS_UNREAD, b"").await.unwrap();
    assert_eq!(beside.len(), 2, "both records are kept");
    assert!(beside.iter().all(|(_, v)| v == b"unreadable"));
    rounds(&c, &[&a, &b]).await;
    let asks = withdrawals_of(&w, "carol");
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].1, old);
    assert_eq!(a.members().await, ["alice", "bob", "carol"]);
    same_secret(&a, &c).await;
}

/// A device that lost the group starts a call before it has asked, and takes a
/// fresh leaf for it. Would catch: the withdrawal naming the fresh vouch, which
/// no leaf in the group has, so that nobody replaces the one it lost.
#[tokio::test]
async fn ends_a_device_that_took_a_new_leaf_first_still_withdraws_the_lost_one() {
    let w = world();
    let (a, b, mut c) = three(&w).await;
    let old = w.last_vouch_of("carol");
    break_group_state(&c.kv).await;
    c.kv.put(NS_LEAF, room().as_bytes(), b"unreadable")
        .await
        .unwrap();
    w.restart(&mut c, MlsVoice::Public).await;
    c.wire
        .start_call_group(&room(), CallId([0xC1; 32]), NOW)
        .await
        .unwrap();
    assert_ne!(w.last_vouch_of("carol"), old, "a fresh leaf for the call");
    rounds(&c, &[&a, &b]).await;
    let asks = withdrawals_of(&w, "carol");
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].1, old);
    assert_eq!(a.members().await, ["alice", "bob", "carol"]);
    same_secret(&a, &c).await;
}

/// A group nobody else was ever in has nobody to ask: it is founded again.
/// Would catch: the founder's room left without a group for good.
#[tokio::test]
async fn ends_a_founder_alone_founds_again_where_the_state_does_not_read() {
    let w = world();
    let (mut a, _) = seated(&w, &[]).await;
    w.seat_devices(&["alice"]);
    break_group_state(&a.kv).await;
    w.restart(&mut a, MlsVoice::Public).await;
    a.tick(0).await;
    assert_eq!(a.members().await, ["alice"]);
    assert!(withdrawals_of(&w, "alice").is_empty());
}

/// "Only the key that signed a leaf vouch withdraws it": a seat installed with
/// another key of the member, over the state the first key left. Would catch:
/// the first key's vouch withdrawn, or presented, by the second.
#[tokio::test]
async fn ends_a_seat_with_another_key_withdraws_no_vouch_of_the_first() {
    let w = world();
    let (_a, _b, mut c) = three(&w).await;
    let old = w.last_vouch_of("carol");
    c.wire.ask_again(&room()).await.unwrap();
    w.ledger.lock().unwrap().wait_packages = 1;
    c.tick(0).await;
    assert!(withdrawals_of(&w, "carol").is_empty(), "begun, not signed");
    "carol#2".clone_into(&mut c.name);
    w.restart(&mut c, MlsVoice::Public).await;
    w.seat_devices(&["alice", "bob", "carol", "carol#2"]);
    c.tick(60_000).await;
    c.tick(120_000).await;
    let l = w.ledger.lock().unwrap();
    assert!(
        !l.held
            .values()
            .any(|f| matches!(f, Facts::Withdraw { target, .. } if *target == old)),
        "the first key's vouch"
    );
}
