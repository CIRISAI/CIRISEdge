
// ---- the same rows over the mesh ---------------------------------------

use super::live_tests::{layer_of, mesh_config, whole_feed};
use crate::mesh::link::mem::MemNet;
use crate::mesh::node::{Mesh, MeshHandle};
use crate::store_port::{MayReceive, PeerRef, StatementId};
use std::time::Duration;

fn sid(st: &[u8]) -> StatementId {
    StatementId(statement_id_of(st).expect("an id"))
}

async fn until(what: &str, f: impl AsyncFn() -> bool) -> bool {
    for _ in 0..400 {
        if f().await {
            println!("  {what}: yes");
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("  {what}: NO, after 20 s");
    false
}

async fn start(n: &RealNode, net: &MemNet, dials: Vec<[u8; 16]>) -> MeshHandle {
    Mesh::start(mesh_config(n, layer_of(net, n), dials))
        .await
        .unwrap_or_else(|e| panic!("start refused: {}", e.token()))
}

async fn linked(x: &MeshHandle, a: &MeshHandle, kx: &str, ka: &str) -> bool {
    until("the link keys at both ends", async || {
        x.knows_peer(&PeerRef::new(ka)) && a.knows_peer(&PeerRef::new(kx))
    })
    .await
}

fn counted(m: &MeshHandle, who: &str) {
    let t = m.metrics_totals();
    let some: Vec<_> = t
        .iter()
        .filter(|(k, v)| {
            **v > 0
                && ["row", "apply", "withheld", "refus", "reach", "have", "want"]
                    .iter()
                    .any(|w| k.contains(w))
        })
        .collect();
    println!("  {who} counts: {some:?}");
}

/// `x`, whose node has never met founder `a`'s node, holds the founding
/// record and dials `a`. Every store and every check is the production one at
/// both ends.
async fn over_the_mesh(seeds: [u8; 2], net_seed: u64, withdrawal_first: bool) {
    let room = two_founders(seeds[0]).await;
    let x = real_node_as(seeds[1], "user").await;
    let (a, c) = (&room.a, &room.c);
    put(a, "c's key record", &c.record).await;
    put(a, "founding by a", &room.by_a).await;
    put(a, "founding by c", &room.by_c).await;
    let who = [("a", a), ("c", c), ("x", &x)];
    let before = members(a, &room, "at a, before", &who, &[]).await;
    for (what, st) in [
        ("a's key record", &a.record),
        ("c's key record", &c.record),
        ("founding by a", &room.by_a),
        ("founding by c", &room.by_c),
    ] {
        put(&x, what, st).await;
    }
    let voice = signs(&x, &room.by_a).await;
    let wd = withdraws(&x, &room).await;
    if withdrawal_first {
        put(&x, "x's withdrawal at x", &wd).await;
    } else {
        put(&x, "x's statement at x", &voice).await;
    }
    let net = MemNet::new(net_seed);
    let ma = start(a, &net, vec![]).await;
    let mx = start(&x, &net, vec![a.dest]).await;
    assert!(linked(&mx, &ma, &x.key, &a.key).await);
    let held = async |st: &[u8]| a.store.has(&sid(st)).await.unwrap();
    until("a holds x's key record", async || held(&x.record).await).await;
    let steps = if withdrawal_first {
        [("withdrawal", &wd), ("statement", &voice)]
    } else {
        [("statement", &voice), ("withdrawal", &wd)]
    };
    for (i, (what, st)) in steps.into_iter().enumerate() {
        if i == 1 {
            put(&x, "x's second row at x", st).await;
        }
        let peer = PeerRef::new(&a.key);
        println!(
            "  x's store lets a have the {what}: {:?}",
            x.store.may_receive(&peer, &sid(st)).await
        );
        until(&format!("a holds x's {what}"), async || held(st).await).await;
        let row = crate::store_port::RowId(EngineRow::of_statement(st).unwrap().0);
        println!("  held reason at a: {:?}", a.store.held_reason(&row).await);
        members(a, &room, &format!("at a, after the {what}"), &who, &[]).await;
    }
    let after = members(a, &room, "at a, last", &who, &[("withdrawal", &wd)]).await;
    counted(&ma, "a");
    counted(&mx, "x");
    mx.shutdown(Duration::from_secs(2)).await;
    ma.shutdown(Duration::from_secs(2)).await;
    assert_eq!(after, before);
}

#[tokio::test]
async fn room_wire_a_node_never_met_sends_the_statement_then_the_withdrawal() {
    over_the_mesh([0x71, 0x73], 301, false).await;
}

#[tokio::test]
async fn room_wire_a_node_never_met_sends_the_withdrawal_then_the_statement() {
    over_the_mesh([0x75, 0x77], 302, true).await;
}

/// Who a member's node gives the founding record to: the store's answer for
/// each kind of peer, then what a linked stranger's node ends up holding.
#[tokio::test]
async fn room_wire_a_founding_record_is_not_sent_outside_the_room() {
    let room = two_founders(0x79).await;
    let x = real_node_as(0x7b, "user").await;
    let (a, c) = (&room.a, &room.c);
    put(a, "c's key record", &c.record).await;
    put(a, "founding by a", &room.by_a).await;
    put(a, "founding by c", &room.by_c).await;
    put(a, "x's key record", &x.record).await;
    let ask = async |who: &str, k: &str| {
        let peer = PeerRef::new(k);
        let may = a.store.may_receive(&peer, &sid(&room.by_a)).await;
        let got = a.store.get_for_peer(&peer, &sid(&room.by_a)).await;
        println!("  to {who}: may_receive={may:?} served={:?}", got.map(|g| g.is_some()));
        may
    };
    ask("c, a founder", &c.key).await.unwrap();
    for s in a.store.serve_seats().await.unwrap_or_default() {
        ask("a serve seat", &s.0).await.unwrap();
    }
    let to_x = ask("x", &x.key).await.unwrap();
    let net = MemNet::new(303);
    let ma = start(a, &net, vec![]).await;
    let mx = start(&x, &net, vec![a.dest]).await;
    assert!(linked(&mx, &ma, &x.key, &a.key).await);
    // c's key record is placed for everyone and names a party of the room:
    // a fixed wait here only bounds how long x is watched.
    tokio::time::sleep(Duration::from_secs(5)).await;
    for (what, st) in [("founding by a", &room.by_a), ("founding by c", &room.by_c)] {
        println!("  x holds {what}: {}", x.store.has(&sid(st)).await.unwrap());
    }
    println!("  x holds {} statements", whole_feed(&x.store, 1000).await.len());
    counted(&ma, "a");
    mx.shutdown(Duration::from_secs(2)).await;
    ma.shutdown(Duration::from_secs(2)).await;
    // Once x's own statement over the founding payload is held at a.
    let voice = signs(&x, &room.by_a).await;
    put(a, "x's statement over the founding payload", &voice).await;
    ask("x, having signed it", &x.key).await.unwrap();
    assert!(matches!(to_x, MayReceive::No(_)), "{to_x:?}");
}
