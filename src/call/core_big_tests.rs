//! The two calls the next release has to hold (CIRISEdge#1325), at the call
//! core: a class of 50 whose teacher shows every student, and one slow phone's
//! stream taken by 100 viewers. The members are linked as [`crate::call::cut`]
//! says, and every core is the real one.

use super::*;
use crate::call::cut::Plan;

/// Temporal layer 1: what a viewer of the small picture does not take.
const LARGE: Layer = Layer {
    spatial: 0,
    temporal: 1,
    quality: 0,
};

fn name_of(i: usize) -> String {
    format!("m{i:03}")
}

/// A call of `n` members, linked as the cut says, every one relaying unless
/// `relay` says otherwise. Nothing of what is sent is written down.
fn cut_call(n: usize, relay: &[bool]) -> Net {
    let names: Vec<String> = (0..n).map(name_of).collect();
    let listed: Vec<(&str, u8)> = names
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), u8::try_from(i + 1).unwrap()))
        .collect();
    let mut net = Net::new(&listed, relay, 1);
    net.quiet = true;
    let peers: Vec<PeerRef> = names.iter().map(|s| PeerRef::new(s)).collect();
    let plan = Plan::of(&peers);
    let at = |p: &PeerRef| peers.iter().position(|x| x == p).unwrap();
    for (i, to) in plan.links.iter().enumerate() {
        for j in to {
            let (a, b) = (at(&plan.members[i]), at(&plan.members[*j]));
            if a < b {
                net.connect(a, b);
            }
        }
    }
    net
}

/// How many members each member of a call of `n` has a link to.
fn links_in(n: usize) -> Vec<usize> {
    let peers: Vec<PeerRef> = (0..n).map(|i| PeerRef::new(&name_of(i))).collect();
    Plan::of(&peers).links.iter().map(BTreeSet::len).collect()
}

/// The control messages `node` sent, by kind, and their bytes.
fn said(n: &Net, node: usize) -> String {
    let kinds: Vec<String> = n
        .controls_kind
        .iter()
        .filter(|((from, _), _)| *from == node)
        .map(|((_, kind), c)| format!("{kind:#04x}: {c}"))
        .collect();
    format!(
        "{} messages, {} bytes, by kind {kinds:?}",
        n.controls_of.get(&node).copied().unwrap_or(0),
        n.controls_bytes.get(&node).copied().unwrap_or(0),
    )
}

/// The kind of an OFFER among the control messages.
const OFFER: u8 = 0x07;

/// A picture of two layers: a small one of `small` bytes and the rest of it.
fn layered(n: &mut Net, node: usize, stream: StreamId, i: u32, small: u32, rest: u32) {
    picture(n, node, stream, Layer::BASE, i, small);
    picture(n, node, stream, LARGE, i, rest);
}

/// Frames `node` was handed of `publisher`'s that were sent in the last `ms`.
fn shown(n: &Net, node: usize, publisher: usize, ms: u64) -> Vec<&ReceivedFrame> {
    let who = name_of(publisher);
    n.nodes[node]
        .frames
        .iter()
        .filter(|f| f.publisher.0.as_ref() == who && f.source_ms + ms > n.now)
        .collect()
}

/// Bytes of `stream` that reached `node` as media, and those of them above the
/// base layer.
fn taken(n: &Net, node: usize, stream: StreamId) -> (u64, u64) {
    n.media
        .iter()
        .filter(|((_, to, s), _)| *to == node && *s == stream)
        .fold((0, 0), |a, (_, v)| (a.0 + v.1, a.1 + v.2))
}

/// Bytes of `stream` that `node` sent on.
fn passed(n: &Net, node: usize, stream: StreamId) -> u64 {
    n.media
        .iter()
        .filter(|((from, _, s), _)| *from == node && *s == stream)
        .map(|(_, v)| v.1)
        .sum()
}

/// What the cores counted, summed over the call, for a failing assertion.
fn counted(n: &Net) -> String {
    let mut all: BTreeMap<String, u64> = BTreeMap::new();
    for node in &n.nodes {
        for (k, v) in node.core.counts_all() {
            *all.entry(k.to_string()).or_default() += v;
        }
        for (k, v) in &node.counts {
            *all.entry((*k).to_owned()).or_default() += v;
        }
    }
    format!("{all:?}")
}

/// How deep `node` takes `stream`: 1 from the publisher itself. `None` where it
/// has no parent or the parents make a ring.
fn depth_of(n: &Net, node: usize, stream: StreamId, publisher: usize) -> Option<u32> {
    let mut at = node;
    for depth in 1..=n.nodes.len() as u32 {
        let parent = n.nodes[at]
            .core
            .tree()
            .parents()
            .into_iter()
            .find(|p| p.stream == stream)
            .and_then(|p| p.primary)?;
        let next = n.node_of_ix(at, parent)?;
        if next == publisher {
            return Some(depth);
        }
        at = next;
    }
    None
}

/// A class of 50: the teacher shows all 49 students small, and every student
/// shows the teacher whole.
///
/// Would catch: a call that takes no more than 16 attendees; a stream that does
/// not reach a viewer who has no link to its publisher; a student that is sent
/// the pictures of the other students, which it does not show; a relay that
/// takes a student's whole picture where the teacher asked for the small one;
/// and a table sized for 16 that drops the 65th stream.
#[test]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
fn a_class_of_fifty_the_teacher_shows_every_student() {
    const N: usize = 50;
    const TEACHER: usize = 0;
    let mut n = cut_call(N, &[]);
    for i in 0..N {
        n.nodes[i].view = Some(if i == TEACHER {
            View {
                shown: None,
                cap: Some(LayerPolicy::BLINKING_DOT),
            }
        } else {
            View {
                shown: Some(BTreeSet::from([name_of(TEACHER)])),
                cap: None,
            }
        });
    }
    n.run(300);
    let streams: Vec<StreamId> = (0..N).map(|i| publish_video(&mut n, i)).collect();
    n.run(3_000);
    let began = n.now;
    for t in 0..120u32 {
        for (i, s) in streams.iter().enumerate() {
            layered(&mut n, i, *s, t, 200, 600);
        }
        n.run(70);
    }
    n.run(500);
    let secs = (n.now - began) as f64 / 1_000.0;

    // The teacher shows every student, and only the small picture of each.
    let missing: Vec<usize> = (1..N)
        .filter(|i| shown(&n, TEACHER, *i, 3_000).len() < 15)
        .collect();
    assert!(
        missing.is_empty(),
        "the teacher does not show {} of 49: {missing:?}\n{}",
        missing.len(),
        counted(&n)
    );
    assert!(
        n.nodes[TEACHER]
            .frames
            .iter()
            .all(|f| f.layer == Layer::BASE),
        "the teacher was handed more than the small picture"
    );
    // Every student shows the teacher, whole.
    for i in 1..N {
        let got = shown(&n, i, TEACHER, 3_000);
        assert!(
            got.len() >= 30,
            "student {i} shows {} of the teacher",
            got.len()
        );
        assert!(
            got.iter().any(|f| f.layer == LARGE),
            "student {i}: the small picture only"
        );
    }
    // Nobody is sent a student's picture it neither shows nor passes on, and
    // nobody at all is sent more than the small picture of a student.
    for node in 0..N {
        for (i, s) in streams.iter().enumerate().skip(1) {
            if i == node {
                continue;
            }
            let (all, large) = taken(&n, node, *s);
            assert_eq!(
                large, 0,
                "node {node} was sent the large picture of student {i}"
            );
            if node != TEACHER {
                assert!(
                    all == 0 || passed(&n, node, *s) > 0,
                    "student {node} was sent the picture of student {i}, which it neither shows nor passes on"
                );
            }
        }
    }
    // What it cost, for the record.
    let into_teacher: u64 = streams.iter().map(|s| taken(&n, TEACHER, *s).0).sum();
    // The students' pictures a student passes on toward the teacher, and the
    // teacher's picture it passes on to other students.
    let for_teacher = (1..N)
        .map(|node| {
            streams
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != node && *i != TEACHER)
                .map(|(_, s)| passed(&n, node, *s))
                .sum::<u64>()
        })
        .max()
        .unwrap_or(0);
    let of_teacher = (1..N)
        .map(|node| passed(&n, node, streams[TEACHER]))
        .max()
        .unwrap_or(0);
    // No student carries more than a quarter of what the teacher takes in.
    assert!(
        for_teacher * 4 <= into_teacher,
        "one student passes on {for_teacher} of the {into_teacher} bytes the teacher took in"
    );
    // Nobody offers every stream it carries to every link every second: its
    // own, a few in turn, and those a member takes from it or asked it for.
    let links = links_in(N);
    let whole_secs = (n.now - T0).div_ceil(1_000);
    for node in 0..N {
        let offers = n.controls_kind.get(&(node, OFFER)).copied().unwrap_or(0);
        let most = 6 * links[node] as u64 * whole_secs;
        assert!(
            offers <= most,
            "node {node} with {} links sent {offers} offers in {whole_secs} s: {}",
            links[node],
            said(&n, node)
        );
    }
    let busy = (0..N)
        .max_by_key(|node| n.controls_bytes.get(node).copied().unwrap_or(0))
        .unwrap_or(0);
    let kbit = |bytes: u64| bytes as f64 * 8.0 / secs / 1_000.0;
    println!(
        "class of {N}: the teacher takes in {:.0} kbit/s; the busiest student passes on {:.0} kbit/s of \
         students' pictures and {:.0} kbit/s of the teacher's; the teacher (node {TEACHER}, {} links) said {}; \
         the member that said the most (node {busy}, {} links) said {}; all of that in {whole_secs} s",
        kbit(into_teacher),
        kbit(for_teacher),
        kbit(of_teacher),
        links[TEACHER],
        said(&n, TEACHER),
        links[busy],
        said(&n, busy),
    );
}

/// One slow phone's stream to 100 viewers. The phone's uplink carries one copy
/// of the stream and no more.
///
/// Would catch: a publisher that sends a copy to every member it has a link to
/// while they choose a parent; a stream that stops three deep; and a viewer
/// left without the stream because the members it has links to have no copy to
/// give.
#[test]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
fn one_phones_stream_reaches_a_hundred_viewers_over_one_copy() {
    const N: usize = 101;
    const PHONE: usize = 0;
    // 14 pictures a second of 700 bytes: 78 kbit/s of media, some 150 on the wire.
    const LINE_BPS: u64 = 220_000;
    let mut relay = vec![true; N];
    relay[PHONE] = false;
    let mut n = cut_call(N, &relay);
    n.nodes[PHONE].line_bps = Some(LINE_BPS);
    n.run(300);
    let stream = publish_video(&mut n, PHONE);
    let began = n.now;
    for t in 0..170u32 {
        picture(&mut n, PHONE, stream, Layer::BASE, t, 700);
        n.run(70);
    }
    n.run(500);

    // Every viewer shows the stream at the end.
    let without: Vec<usize> = (1..N)
        .filter(|i| shown(&n, *i, PHONE, 3_000).len() < 25)
        .collect();
    assert!(
        without.is_empty(),
        "{} of 100 viewers are without the stream: {without:?}\n{}",
        without.len(),
        counted(&n)
    );
    // The phone sent one copy: in each second to one member, or to two in a
    // second in which it changed whom it sends to.
    let seconds: Vec<(u64, usize)> = n
        .copies
        .iter()
        .filter(|((from, s, _), _)| *from == PHONE && *s == stream)
        .map(|((_, _, sec), to)| (*sec, to.len()))
        .collect();
    let most = seconds.iter().map(|(_, c)| *c).max().unwrap_or(0);
    let twice = seconds.iter().filter(|(_, c)| *c > 1).count();
    assert!(
        most <= 2 && twice <= 3,
        "the phone sent to {most} members in one second, and to more than one in {twice} seconds: {seconds:?}"
    );
    let deepest = (1..N)
        .filter_map(|i| depth_of(&n, i, stream, PHONE))
        .max()
        .unwrap_or(0);
    let first = (1..N)
        .filter_map(|i| {
            let who = name_of(PHONE);
            n.nodes[i]
                .frames
                .iter()
                .find(|f| f.publisher.0.as_ref() == who)
                .map(|f| f.source_ms)
        })
        .max()
        .unwrap_or(0);
    let whole_secs = (n.now - T0).div_ceil(1_000);
    println!(
        "stream to {} viewers: the deepest is {deepest} deep; the last viewer's first picture was sent {} ms after the start; \
         the phone ({} links) said {} in {whole_secs} s",
        N - 1,
        first.saturating_sub(began),
        links_in(N)[PHONE],
        said(&n, PHONE),
    );
    assert!(deepest <= 5, "a viewer is {deepest} deep");
}

/// A call of 50 starts, every member is told of every stream, and no table is
/// full.
///
/// Would catch a bound sized for 16 people: a call that refuses its 17th
/// attendee, the 65th stream that is not bound or not routed, and the binding
/// that is dropped because sixteen others wait for the store.
#[test]
fn a_call_of_fifty_binds_every_stream() {
    const N: usize = 50;
    let mut n = cut_call(N, &[]);
    n.run(300);
    let streams: Vec<StreamId> = (0..N)
        .flat_map(|i| [publish_video(&mut n, i), n.publish_audio(i)])
        .collect();
    n.run(3_000);
    assert_eq!(streams.len(), 2 * N);
    for node in 0..N {
        let bound = n.nodes[node]
            .events
            .iter()
            .filter(|e| matches!(e, CallEvent::TrackBound { .. }))
            .count();
        assert_eq!(
            bound,
            2 * (N - 1),
            "node {node} was told of {bound} streams\n{}",
            counted(&n)
        );
    }
    for token in [
        "av_binding_table_full",
        "call_attendees_full",
        "call_reorder_streams_full",
        "call_route_refused",
    ] {
        let sum: u64 = (0..N).map(|i| n.count(i, token)).sum();
        assert_eq!(sum, 0, "{token}\n{}", counted(&n));
    }
}
