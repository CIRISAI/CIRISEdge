//! Node-level witnesses for a running call that follows its peer's path: onto
//! the punched path when the two nodes go direct, and back when it is lost.
//!
//! The nodes are `MemNet` nodes on a relayed path with the direct-link wire on.
//! A link's path is its own there, as on the real layer: a media link dialled
//! before the pair went direct stays relayed, and one dialled over the punched
//! path goes silent when that path does.

use super::*;
use crate::call::core::LegPath;
use crate::mesh::link::mem::DirectScript;
use crate::mesh::link::{LinkHandle, LinkLayer, PathKind};
use crate::mesh::planes::MEDIA_CROSSING_MS;
use crate::mesh::wire::direct::DirectWireConfig;
use crate::store_port::{MayShow, WaitKind};

/// The settle a link waits before the call takes it, as the node ships it.
const SETTLE_MS: u64 = 1_000;

fn standing(c: &Cast, answer: &MayShow) {
    for (i, p) in c.people.iter().enumerate() {
        for q in c.people.iter().filter(|q| q.s.me != p.s.me) {
            p.s.store.set_may_show(q.s.me.clone(), answer.clone());
        }
        c.meshes[i].store_changed();
    }
}

/// Two members with a relayed path between them. Neither store can say yet whether the
/// other may see its address, so the nodes are not direct; `dialler` dials.
async fn relayed(dialler: usize) -> Cast {
    let prefer = if dialler == 0 {
        [Some(1), None]
    } else {
        [None, Some(0)]
    };
    let c = cast_tuned(
        &["alice", "bob"],
        &prefer,
        &[],
        &[0, 1],
        &[true, true],
        false,
        &[],
        &[],
        None,
        false,
        |net, people, cfg| {
            let (a, b) = (&people[0].s, &people[1].s);
            net.set_relayed(a.dest, b.dest, 2);
            net.script_direct(a.dest, b.dest, DirectScript::Accept, None);
            for (p, q) in [(a, b), (b, a)] {
                p.store.set_may_show(
                    q.me.clone(),
                    MayShow::Waiting(WaitKind::Other(Arc::from("not yet"))),
                );
            }
            cfg.session.crossing_settle_ms = SETTLE_MS;
            cfg.wire.direct = Some(DirectWireConfig::default());
        },
    )
    .await;
    attributed(&c, &[(0, 1)]).await;
    c
}

/// [`relayed`], in a call, each publishing.
async fn relayed_call(dialler: usize) -> (Cast, [StreamId; 2]) {
    let c = relayed(dialler).await;
    for i in 0..2usize {
        c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1]))
            .await
            .unwrap();
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 1, 0).await;
    let streams = [publish(&c, 0).await, publish(&c, 1).await];
    for (from, &s) in streams.iter().enumerate() {
        let got = talk_until(&c, from, s, 1 - from, 10, 40, |f| f.stream == s).await;
        assert!(got.len() >= 10, "{from} is heard before anything moves");
    }
    (c, streams)
}

/// Both say a numbered frame every 20 ms for `secs`, then fall quiet for 2 s.
/// The numbers each one was handed of the other's, in order.
/// `each` runs after every frame.
async fn talk_both(
    c: &Cast,
    streams: [StreamId; 2],
    secs: u64,
    word: &str,
    mut each: impl FnMut(),
) -> [Vec<u32>; 2] {
    let mut got: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
    let say_for = u32::try_from(secs * 50).unwrap();
    for n in 0..say_for + 100 {
        each();
        for from in 0..2usize {
            if n < say_for {
                say(c, from, streams[from], &format!("{word}-{n}"));
            }
            for f in heard(c, 1 - from, Duration::from_millis(10)).await {
                let text = String::from_utf8(f.bytes.clone()).unwrap();
                if let (true, Some(k)) = (
                    f.stream == streams[from],
                    text.strip_prefix(word).and_then(|t| t.strip_prefix('-')),
                ) {
                    got[1 - from].push(k.parse().unwrap());
                }
            }
        }
    }
    got
}

fn both(c: &Cast, token: &str) -> u64 {
    c.meshes.iter().map(|m| count_node(m, token)).sum()
}

fn leg_paths(c: &Cast) -> Vec<LegPath> {
    c.meshes
        .iter()
        .flat_map(|m| m.call().unwrap().call_leg_stats())
        .map(|l| l.path)
        .collect()
}

/// Would catch a call that stays on the relay for its whole life because it
/// started before the two nodes went direct (CIRISEdge#1149): the standing
/// arrives in the middle of the call, the nodes go direct, and the call follows
/// without losing one frame either way, whichever end dialled, under fresh
/// keys and counters that the far end opens. The relayed link is closed only
/// afterwards, and the call's own account says how long it was on each path.
#[tokio::test(start_paused = true)]
async fn node_a_running_call_moves_to_the_direct_path_and_loses_no_frame() {
    for dialler in [0usize, 1] {
        let (c, streams) = relayed_call(dialler).await;
        assert!(c.meshes.iter().all(|m| m.direct_links() == 0));
        let links = |c: &Cast| c.meshes.iter().map(MeshHandle::open_links).sum::<usize>();
        let before = links(&c);
        standing(&c, &MayShow::Yes);
        let got = talk_both(&c, streams, 20, "move", || {}).await;
        assert!(c.meshes.iter().all(|m| m.direct_links() == 1));
        for (i, v) in got.iter().enumerate() {
            let odd: Vec<_> = v.windows(2).filter(|w| w[1] != w[0] + 1).collect();
            let counts = c.meshes.iter().map(|m| m.call().unwrap().call_counters());
            assert!(
                v.len() == 1_000 && odd.is_empty(),
                "dialler {dialler}: every frame reached {i}, once and in order: {odd:?} {:?}",
                counts.collect::<Vec<_>>()
            );
        }
        assert_eq!(both(&c, "mesh_media_move_started"), 1, "one end dialled");
        assert_eq!(both(&c, "mesh_media_move_done"), 1, "the relayed link went");
        assert_eq!(both(&c, "mesh_media_move_not_taken"), 0);
        assert_eq!(links(&c), before, "one media link each again");
        for m in &c.meshes {
            for (token, n) in m.call().unwrap().call_counters() {
                assert!(
                    !token.starts_with("av_hop_") || n == 0,
                    "dialler {dialler}: {token} {n}"
                );
            }
        }
        assert_eq!(leg_paths(&c), [LegPath::Direct, LegPath::Direct]);
        for i in 0..2usize {
            c.meshes[i].call().unwrap().end_call().unwrap();
            let ended = drain_until_ended(&c.meshes[i]).await;
            let ms = ended.leg_ms_by_path;
            assert!(ms.direct >= 15_000, "{i}: {ms:?}");
            assert!(ms.forwarded > 0, "{i}: {ms:?}");
            assert_eq!((ms.unknown, ms.neighbour), (0, 0), "{i}: {ms:?}");
        }
        stop(c).await;
    }
}

async fn drain_until_ended(m: &MeshHandle) -> crate::call::core::CallSummary {
    loop {
        let e = tokio::time::timeout(Duration::from_secs(30), m.call().unwrap().next_call_event())
            .await
            .expect("the call ends")
            .expect("the wire is open");
        if let WireEvent::Ended(s) = e {
            return *s;
        }
    }
}

/// Would catch a call left on a path that is gone: what is sent on a link
/// dialled over the punched path is lost with that path, and nothing says so
/// for minutes. The call is back on the relay in seconds, and it goes direct
/// again with the nodes.
#[tokio::test(start_paused = true)]
async fn node_a_call_on_the_direct_path_is_back_on_the_relay_when_that_path_is_lost() {
    let (c, streams) = relayed_call(0).await;
    standing(&c, &MayShow::Yes);
    let got = talk_both(&c, streams, 10, "up", || {}).await;
    assert_eq!(leg_paths(&c), [LegPath::Direct, LegPath::Direct]);
    assert!(got.iter().all(|v| v.len() == 500));
    // The path goes, and the stores no longer vouch: it stays gone.
    for (i, p) in c.people.iter().enumerate() {
        let q = &c.people[1 - i];
        p.s.store.set_may_show(
            q.s.me.clone(),
            MayShow::Waiting(WaitKind::Other(Arc::from("not yet"))),
        );
    }
    c.net.direct_down(c.people[0].s.dest, c.people[1].s.dest);
    let got = talk_both(&c, streams, 20, "down", || {}).await;
    for (i, v) in got.iter().enumerate() {
        // One dial, and no settle: 1 s of 20 ms frames at the very most.
        let first = v.first().copied().unwrap_or(u32::MAX);
        println!("{i} is silent for {} ms", u64::from(first) * 20);
        assert!(first <= 50, "{i} hears again from frame {first}");
        assert_eq!(*v, (first..1_000).collect::<Vec<u32>>(), "{i}");
    }
    assert_eq!(leg_paths(&c), [LegPath::Forwarded { hops: 2 }; 2]);
    stop(c).await;
}

/// The direct path is gone and nothing says so, as where a device at the other end changed
/// its network: whichever end dialled, the call is back on the relay within five seconds.
///
/// Would catch: one that waits until the silence between the two nodes is long enough to give
/// the path up, and dials over it meanwhile (#1276: 22 and 24 seconds on real devices).
#[tokio::test(start_paused = true)]
async fn node_a_call_is_back_soon_when_nobody_says_that_the_direct_path_is_gone() {
    // The call's link is still up, or is closed and dialled again over the path that is gone.
    for (dialler, closed) in [(0usize, false), (1, false), (0, true), (1, true)] {
        let (c, streams) = relayed_call(dialler).await;
        standing(&c, &MayShow::Yes);
        let got = talk_both(&c, streams, 10, "up", || {}).await;
        assert_eq!(leg_paths(&c), [LegPath::Direct, LegPath::Direct]);
        assert!(got.iter().all(|v| v.len() == 500));
        // Once by each in the two seconds of quiet at the end, and never while they talk.
        assert!(both(&c, "mesh_media_path_asked") <= 2);
        for (i, p) in c.people.iter().enumerate() {
            let not_yet = MayShow::Waiting(WaitKind::Other(Arc::from("not yet")));
            let q = c.people[1 - i].s.me.clone();
            p.s.store.set_may_show(q, not_yet);
        }
        let (a, b) = (c.people[0].s.dest, c.people[1].s.dest);
        c.net.direct_lost_unnoticed(a, b);
        if closed {
            c.net.close_newest(a, b);
        }
        let got = talk_both(&c, streams, 20, "down", || {}).await;
        for (i, v) in got.iter().enumerate() {
            let first = v.first().copied().unwrap_or(u32::MAX);
            println!(
                "dialler {dialler}, closed {closed}: {i} silent for {} ms",
                u64::from(first) * 20
            );
            assert!(first <= 250, "{i} hears again from frame {first}");
            assert_eq!(*v, (first..1_000).collect::<Vec<u32>>(), "{i}");
        }
        assert_eq!(leg_paths(&c), [LegPath::Forwarded { hops: 2 }; 2]);
        let gone = both(&c, "mesh_media_dial_path_gone");
        assert_eq!(gone > 0, closed, "{gone} dials given up with their path");
        stop(c).await;
    }
}

/// Would catch a move that takes the call down with it when the newer link is
/// closed at once (the peer refuses it, or the punched path drops it): the call
/// goes on over the link it had, and the tries slow down.
#[tokio::test(start_paused = true)]
async fn node_a_move_the_peer_refuses_leaves_the_call_on_its_link() {
    let (c, streams) = relayed_call(0).await;
    standing(&c, &MayShow::Yes);
    let (a, b) = (c.people[0].s.dest, c.people[1].s.dest);
    let mut seen = 0;
    let got = talk_both(&c, streams, 20, "stay", || {
        let n = both(&c, "mesh_media_link_taken_over");
        if n >= seen + 2 {
            seen = n;
            c.net.close_newest(a, b);
        }
    })
    .await;
    for (i, v) in got.iter().enumerate() {
        assert_eq!(*v, (0..1_000).collect::<Vec<u32>>(), "{i}");
    }
    let tries = both(&c, "mesh_media_move_started");
    assert!((2..=8).contains(&tries), "{tries} tries in 22 s");
    assert_eq!(
        both(&c, "mesh_media_peer_unsupported"),
        0,
        "nobody is barred"
    );
    stop(c).await;
}

/// Would catch a call that stays silent after its device changed network
/// (Wi-Fi to mobile): the links are gone at the device that moved, its peer
/// still holds them and is told nothing, and whichever of the two dialled, the
/// call is back within seconds both ways. What each is handed from then on is
/// complete.
#[tokio::test(start_paused = true)]
async fn node_a_running_call_is_back_seconds_after_one_device_changes_network() {
    for (moved, dialler, direct) in [
        (0usize, 0usize, false),
        (0, 1, false),
        (1, 0, false),
        (1, 1, false),
        (0, 0, true),
        (1, 0, true),
    ] {
        let what = format!("{moved} moved, {dialler} dialled, direct {direct}");
        let (c, streams) = relayed_call(dialler).await;
        if direct {
            standing(&c, &MayShow::Yes);
        }
        let got = talk_both(&c, streams, 20, "before", || {}).await;
        assert!(got.iter().all(|v| v.len() == 1_000), "{what}");
        assert_eq!(
            leg_paths(&c)[0] == LegPath::Direct,
            direct,
            "{what}: {:?}",
            leg_paths(&c)
        );
        c.net.roam(c.people[moved].s.dest);
        let told = async {
            // The system tells the host a moment after the fact.
            tokio::time::sleep(Duration::from_millis(300)).await;
            c.meshes[moved].network_changed().await;
        };
        let ((), got) = tokio::join!(told, talk_both(&c, streams, 20, "after", || {}));
        for (i, v) in got.iter().enumerate() {
            let first = v.first().copied().unwrap_or(u32::MAX);
            println!("{what}: {i} is silent for {} ms", u64::from(first) * 20);
            assert!(first <= 150, "{what}: {i} hears again from frame {first}");
            let last = v.last().copied().unwrap_or(0);
            let seen: Vec<_> = c
                .meshes
                .iter()
                .map(|m| (m.metrics_totals(), m.call().unwrap().call_counters()))
                .collect();
            assert!(
                v.len() == usize::try_from(1_000 - first).unwrap() && last == 999,
                "{what}: {i} heard {} from {first} to {last}\n{seen:#?}",
                v.len()
            );
            assert_eq!(*v, (first..1_000).collect::<Vec<u32>>(), "{what}: {i}");
        }
        assert_eq!(count_node(&c.meshes[moved], "mesh_node_network_changed"), 1);
        assert_eq!(
            leg_paths(&c)[0] == LegPath::Direct,
            direct,
            "{what}: direct again where it was"
        );
        stop(c).await;
    }
}

/// Would catch two who wait for each other for half a minute (CIRISServer#1121). One device
/// hears that the other person is in another call, and asks for no link to them any more.
/// Then its network changes, and meanwhile they come over to its call. The link on which
/// they would have said so is gone with the old network, and to them it still looks alive,
/// so that they dial nobody either.
#[tokio::test(start_paused = true)]
async fn node_who_comes_over_while_the_network_changes_is_reached() {
    for moved in [0usize, 1] {
        let comes = 1 - moved;
        let c = relayed(moved).await;
        // As their hosts do for whoever shares a room: each asks for a link to the other.
        for (i, j) in [(0, 1), (1, 0)] {
            let other = &c.people[j].s.me;
            assert!(c.meshes[i].want_peer(other).await.unwrap());
        }
        let call = |i: usize| c.meshes[i].call().unwrap();
        let join = |i: usize, call_id: CallId, opened: bool| JoinSpec {
            call_id,
            opened,
            ..join_spec(&c.people, i, &[0, 1])
        };
        call(comes)
            .join(join(comes, CallId([9; 32]), true))
            .await
            .unwrap();
        call(moved).join(join(moved, CALL, true)).await.unwrap();
        until("each hears of the other's call", 30, || async {
            (0..2).all(|i| call(i).counts().get("call_leg_other_call") == Some(&1))
        })
        .await;
        c.net.roam(c.people[moved].s.dest);
        call(comes).end_call().unwrap();
        call(comes).join(join(comes, CALL, false)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        c.meshes[moved].network_changed().await;
        let back = Instant::now();
        for (i, j) in [(0, 1), (1, 0)] {
            reaches(&c, i, j).await;
        }
        let took = back.elapsed();
        println!("{moved} moved: they reach each other after {took:?}");
        // The link that is gone is the one the lower destination had dialled. Where that
        // one moved, its new link takes over at once. Else the two may have crossed, and
        // the old one stays until that is ruled out.
        let lower = c.people[moved].s.dest < c.people[comes].s.dest;
        let crossing = Duration::from_millis(if lower { 0 } else { MEDIA_CROSSING_MS });
        let most = crossing + Duration::from_secs(5);
        assert!(took < most, "{moved} moved: {took:?}");
        stop(c).await;
    }
}

/// Who may see whose address, as the two stores say: alice's of bob, and bob's of alice.
/// Alice's call rings at bob over a relayed path; the direct-link wire is on at both, and
/// the path would be there. Each node says at every link whether an address may be shown.
async fn rings_over_a_relay(shows: [MayShow; 2]) -> Cast {
    let c = cast_tuned(
        &["alice", "bob"],
        &[Some(1), None],
        &[],
        &[0, 1],
        &[true, true],
        false,
        &[],
        &[],
        None,
        false,
        |net, people, cfg| {
            let (a, b) = (&people[0].s, &people[1].s);
            net.set_relayed(a.dest, b.dest, 2);
            net.script_direct(a.dest, b.dest, DirectScript::Ask, None);
            for ((p, q), answer) in [(a, b), (b, a)].into_iter().zip(&shows) {
                p.store.set_may_direct(q.me.clone(), answer.clone());
            }
            cfg.wire.direct = Some(DirectWireConfig::default());
        },
    )
    .await;
    standing_unavailable(&c);
    attributed(&c, &[(0, 1)]).await;
    let mut spec = join_spec(&c.people, 0, &[0, 1]);
    spec.attendees = vec![c.people[0].s.me.clone()];
    c.meshes[0].call().unwrap().join(spec).await.unwrap();
    c
}

fn media_link(c: &Cast, from: usize) -> LinkHandle {
    let table = c.meshes[from].sh.media.lock().unwrap();
    let to = c.people[1 - from].s.dest;
    table.link_to(&to).expect("a media link")
}

/// Whether `node` said of any link that its address may be shown on it.
fn showed(c: &Cast, node: usize) -> bool {
    let dest = c.people[node].s.dest;
    (0..64).any(|l| c.net.escalation(dest, LinkHandle(l)) == Some(true))
}

/// Two who only share a room, one of whom rings: nothing goes direct before the answer, and
/// neither shows the other its address, however long it rings, and also where the caller's
/// node is changed and asks for it on the very link of the ring. So it is where only one of
/// the two would show itself. Two contacts are direct, and the ring uses that: the path is
/// there in every case.
///
/// Would catch: a ring that is the occasion for a direct path, and so for an address, in
/// front of somebody who has not answered.
#[tokio::test(start_paused = true)]
async fn node_a_ring_shows_no_address_to_one_who_only_shares_a_room() {
    let (yes, no) = (MayShow::Yes, MayShow::No);
    for (shows, contacts) in [
        ([no.clone(), no.clone()], false),
        ([yes.clone(), no.clone()], false),
        ([no.clone(), yes.clone()], false),
        ([yes.clone(), yes.clone()], true),
    ] {
        let case = format!("{shows:?}");
        let c = rings_over_a_relay(shows.clone()).await;
        let direct = |c: &Cast| c.meshes.iter().map(MeshHandle::direct_links).sum::<usize>();
        // Where both ask at once on two links both are busy, and ask again after a minute.
        tokio::time::sleep(Duration::from_mins(3)).await;
        assert_eq!(direct(&c) > 0, contacts, "{case}: before it rings");
        let (room, nodes) = rung(&c);
        c.meshes[0].expect_call(&room, CALL, &nodes).await;
        until("the link is up", 5, || async { media_up(&c, 0, 1) }).await;
        let (link, to) = (media_link(&c, 0), c.people[1].s.dest);
        let path = |c: &Cast| c.people[0].s.layer.path_of(link, to);
        let was = if contacts {
            PathKind::Direct
        } else {
            PathKind::Forwarded { hops: 2 }
        };
        for s in 0..40 {
            if s == 20 {
                // A changed node: it asks on the link of the ring itself.
                let _ = c.people[0].s.layer.propose_direct(link).await;
            }
            if s % 15 == 0 {
                c.meshes[0].expect_call(&room, CALL, &nodes).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(path(&c), was, "{case}: after {s} s");
            assert_eq!(direct(&c) > 0, contacts, "{case}: after {s} s");
            for (node, shows) in shows.iter().enumerate() {
                let may = *shows == MayShow::Yes;
                assert!(may || !showed(&c, node), "{case}: {node} after {s} s");
            }
        }
        assert_eq!(showed(&c, 0) && showed(&c, 1), contacts, "{case}");
        stop(c).await;
    }
}
