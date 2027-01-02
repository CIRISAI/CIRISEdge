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

/// The kind of an OFFER among the control messages, and of a whole binding.
const OFFER: u8 = 0x07;
const BINDING: u8 = 0x01;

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

/// A call of 17 members, so that it is larger than one cell, with the links
/// named and no others. Every control message is written down.
fn large_call(links: &[(usize, usize)]) -> Net {
    let names: Vec<String> = (0..17).map(name_of).collect();
    let listed: Vec<(&str, u8)> = names
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), u8::try_from(i + 1).unwrap()))
        .collect();
    let mut net = Net::new(&listed, &[], 1);
    for (a, b) in links {
        net.connect(*a, *b);
    }
    net.run(300);
    net
}

/// How many control messages of `kind` `from` sent `to`.
fn sent_kind(n: &Net, from: usize, to: usize, kind: u8) -> usize {
    n.controls
        .iter()
        .filter(|(f, t, b)| *f == from && *t == to && b.get(1) == Some(&kind))
        .count()
}

fn bound_at(n: &Net, node: usize, stream: StreamId) -> bool {
    n.nodes[node]
        .events
        .iter()
        .any(|e| matches!(e, CallEvent::TrackBound { stream: s, .. } if *s == stream))
}

const HOLDS: u8 = 0x0F;
const NEEDS: u8 = 0x10;

/// In a call larger than one cell a binding is named to a link, and sent
/// whole to the end that asks for it. 0 publishes; 1 has a link to 0 and to
/// 2. 1 gets the binding whole, tells 2 its name, 2 asks, 1 gives it. 2 says
/// nothing of it back to 1, which holds it.
///
/// Would catch: a binding sent whole to every link by everybody who holds it
/// (3,500 bytes each: 3 MB from every member of a call of 50 as it starts); a
/// name nobody asks for; and the end that named a binding being told of it
/// again.
#[test]
fn a_binding_is_named_to_a_link_and_sent_to_the_end_that_lacks_it() {
    let mut n = large_call(&[(0, 1), (1, 2)]);
    let stream = publish_video(&mut n, 0);
    n.run(500);
    assert!(bound_at(&n, 1, stream) && bound_at(&n, 2, stream));
    assert_eq!(
        sent_kind(&n, 0, 1, BINDING),
        1,
        "whole to one of its first links"
    );
    assert_eq!(sent_kind(&n, 1, 2, HOLDS), 1);
    assert_eq!(sent_kind(&n, 2, 1, NEEDS), 1);
    assert_eq!(sent_kind(&n, 1, 2, BINDING), 1);
    assert_eq!(sent_kind(&n, 2, 1, BINDING), 0);
    assert_eq!(sent_kind(&n, 2, 1, HOLDS), 0);
    assert_eq!(sent_kind(&n, 1, 0, BINDING) + sent_kind(&n, 1, 0, HOLDS), 0);
    // Ten seconds on the publisher says its binding again: by name, and
    // nobody asks.
    n.run(11_000);
    assert_eq!(sent_kind(&n, 0, 1, BINDING), 1);
    assert!(sent_kind(&n, 0, 1, HOLDS) >= 1);
    assert_eq!(sent_kind(&n, 1, 0, NEEDS), 0);
    assert_eq!(sent_kind(&n, 1, 2, BINDING), 1);
}

/// A binding that does not come is asked for from the next member that named
/// it. 3 has links to 1 and 2, which both hold 0's binding; 1 names it first
/// and never gives it. A second later 3 asks 2.
///
/// Would catch: a member left without a stream for good because the first end
/// that named its binding is gone or stuck.
#[test]
fn a_binding_that_does_not_come_is_asked_for_from_the_next_member() {
    let mut n = large_call(&[(0, 1), (0, 2), (1, 3), (2, 3)]);
    n.mute.insert((1, 3, BINDING));
    let stream = publish_video(&mut n, 0);
    n.run(600);
    assert!(bound_at(&n, 1, stream) && bound_at(&n, 2, stream));
    assert!(
        !bound_at(&n, 3, stream),
        "the one it asked does not give it"
    );
    assert_eq!(sent_kind(&n, 3, 1, NEEDS) + sent_kind(&n, 3, 2, NEEDS), 1);
    n.run(1_000);
    assert!(bound_at(&n, 3, stream));
    assert_eq!(sent_kind(&n, 3, 1, NEEDS), 1);
    assert_eq!(sent_kind(&n, 3, 2, NEEDS), 1);
    assert_eq!(sent_kind(&n, 2, 3, BINDING), 1);
}

/// A publisher sends a new binding whole to three of its links, and tells the
/// others its name a second later. Where those others have links to the
/// three, they have it by then and the publisher sent three copies. Where
/// they have not, they ask the publisher then.
///
/// Would catch: a phone with thirty links sending each binding thirty times,
/// 100 kB up a line of 220 kbit/s before its first picture, and again at
/// every change of the call's key.
#[test]
fn an_own_binding_goes_whole_to_three_links_and_by_name_to_the_rest() {
    let spokes: Vec<(usize, usize)> = (1..7).map(|i| (0, i)).collect();
    // The six have links to nobody but the publisher.
    let mut n = large_call(&spokes);
    let stream = publish_video(&mut n, 0);
    n.run(500);
    let whole = |n: &Net| (1..7).map(|i| sent_kind(n, 0, i, BINDING)).sum::<usize>();
    let have = |n: &Net| (1..7).filter(|i| bound_at(n, *i, stream)).count();
    assert_eq!((whole(&n), have(&n)), (3, 3));
    n.run(1_000);
    assert_eq!(
        (whole(&n), have(&n)),
        (6, 6),
        "the rest asked when told its name"
    );
    // The six have links to each other too.
    let mut all = spokes.clone();
    for a in 1..7 {
        for b in (a + 1)..7 {
            all.push((a, b));
        }
    }
    let mut n = large_call(&all);
    let stream = publish_video(&mut n, 0);
    n.run(500);
    let have = (1..7).filter(|i| bound_at(&n, *i, stream)).count();
    assert_eq!(have, 6, "the others took it from the three");
    n.run(1_500);
    let whole: usize = (1..7).map(|i| sent_kind(&n, 0, i, BINDING)).sum();
    assert_eq!(whole, 3, "the publisher sent three copies");
}

/// In a call larger than one cell the binding of a new key reaches a member
/// that has no link to its publisher. 2 hears 0 through 1. The call's key
/// changes, 0 binds its stream under the new one, and 2 hears what 0 says
/// after that.
///
/// Would catch: a new key's binding that stops at the publisher's own links,
/// as in a call where every pair is linked it may. Whoever takes the stream
/// through a relay could open nothing of it after the first change of the
/// call's key, which every member who joins or leaves brings.
#[test]
fn the_binding_of_a_new_key_reaches_a_member_with_no_link_to_the_publisher() {
    let mut n = large_call(&[(0, 1), (1, 2)]);
    let sound = n.publish_audio(0);
    n.run(2_000);
    n.say(0, sound, "old key");
    n.run(300);
    assert_eq!(
        n.heard(2, &name_of(0)),
        vec!["old key".to_string()],
        "{}",
        n.dump()
    );
    for i in 0..17 {
        n.nodes[i].keys = keys_for(&[1, 2]);
    }
    n.host(0, HostCmd::UseEpoch(2));
    n.run(300);
    n.say(0, sound, "new key");
    n.run(300);
    assert_eq!(
        n.heard(2, &name_of(0)),
        vec!["old key".to_string(), "new key".to_string()],
        "{}",
        n.dump()
    );
    assert_eq!(sent_kind(&n, 1, 2, HOLDS), 2);
    assert_eq!(sent_kind(&n, 1, 2, BINDING), 2);
}

/// A host is handed of a stream what it asked for, whatever its node takes of
/// it for others. A call of 17: 0 publishes a picture of two layers with
/// sound, 1 has a link to 0 and to 2, and 2 has none to 0. 2 shows 0 whole, so
/// 1 takes the whole of it for 2. 1's own host asked for the sound alone: it
/// is handed the sound and no picture. Then it asks for the small picture: it
/// is handed the base layer and not the rest. 2 is handed both layers and the
/// sound all the while.
///
/// Would catch: a node that hands its host all it receives of a stream the
/// host takes a part of. In a class of 50 where a student spoke, students
/// whose devices passed the speaker's picture on to the teacher were handed
/// it too, 175 pictures in five seconds, though their hosts had asked for the
/// sound alone (CIRISEdge#1334).
#[test]
fn a_host_is_handed_what_it_asked_for_and_not_what_its_node_passes_on() {
    // The sound frames, the base layers and the layers above them that
    // `node` was handed.
    fn handed(n: &Net, node: usize) -> (usize, usize, usize) {
        let of =
            |f: fn(&ReceivedFrame) -> bool| n.nodes[node].frames.iter().filter(|x| f(x)).count();
        (
            of(|f| f.codec == CodecClass::Opaque),
            of(|f| f.codec != CodecClass::Opaque && f.layer == Layer::BASE),
            of(|f| f.codec != CodecClass::Opaque && f.layer != Layer::BASE),
        )
    }
    let mut n = large_call(&[(0, 1), (1, 2)]);
    let shows = |cap| View {
        shown: Some(BTreeSet::from([name_of(0)])),
        cap,
    };
    n.nodes[1].view = Some(shows(Some(LayerPolicy::SOUND_ONLY)));
    n.nodes[2].view = Some(shows(None));
    let stream = publish_video(&mut n, 0);
    n.run(2_000);
    let speak = |n: &mut Net, from: u32| {
        for i in from..from + 10 {
            layered(n, 0, stream, i, 200, 600);
            n.say(0, stream, "word");
            n.run(100);
        }
        n.run(500);
    };
    speak(&mut n, 0);
    assert_eq!(
        handed(&n, 2),
        (10, 10, 10),
        "2 shows it whole: {}",
        n.dump()
    );
    assert_eq!(
        handed(&n, 1),
        (10, 0, 0),
        "1 asked for the sound alone: {}",
        n.dump()
    );
    n.host(
        1,
        HostCmd::Subscribe {
            stream,
            cap: Some(LayerPolicy::BLINKING_DOT),
        },
    );
    n.run(500);
    n.nodes[1].frames.clear();
    n.nodes[2].frames.clear();
    speak(&mut n, 10);
    assert_eq!(
        handed(&n, 2),
        (10, 10, 10),
        "2 shows it whole: {}",
        n.dump()
    );
    assert_eq!(
        handed(&n, 1),
        (10, 10, 0),
        "1 asked for the small picture: {}",
        n.dump()
    );
    // What was not for the host is counted.
    let not_asked = n.nodes[1]
        .core
        .counts_all()
        .get("call_frame_not_asked")
        .copied();
    assert_eq!(
        not_asked,
        Some(30),
        "20 pictures of two layers, then 10 upper layers"
    );
}

/// The call tells its tree when the far ends say its own line has no room,
/// and the tree counts when that begins. A call of 17: a queue of 100 ms
/// stands on node 0's line. It is counted once while that lasts, not again
/// while the line has room, and again when the next one begins; a queue that
/// is on the line now and has not stood yet counts as one. Node 1 heard
/// nothing of its own line and counts nothing; and in a call of one cell the
/// same reading holds nothing and is not counted.
///
/// Would catch: a core that keeps the reading for the encoder's target and
/// does not hand it to the tree, whose probe then widens on a full line.
#[test]
fn a_line_without_room_is_told_to_the_tree() {
    use crate::mesh::budget::LineReading;
    let full = LineReading {
        queue_ms: 100,
        now_ms: 100,
        ..LineReading::default()
    };
    let clear = LineReading::default();
    // What the tree counted, as the driver is handed it.
    let held = |n: &Net, node: usize| {
        let counts = &n.nodes[node].counts;
        counts.get("alm_no_room").copied().unwrap_or(0)
    };
    assert!(!full.has_room() && clear.has_room());

    let mut n = large_call(&[(0, 1)]);
    let told = |n: &mut Net, line: &LineReading| {
        let now = n.now;
        n.nodes[0].core.on_line(now, Some(line));
    };
    assert_eq!(held(&n, 0), 0);
    told(&mut n, &full);
    n.run(5_000);
    assert_eq!(held(&n, 0), 1, "once while it lasts");
    told(&mut n, &clear);
    n.run(5_000);
    assert_eq!(held(&n, 0), 1, "not while it has room");
    told(&mut n, &full);
    n.run(1_000);
    assert_eq!(held(&n, 0), 2, "the next one");
    assert_eq!(held(&n, 1), 0);
    // A queue that is on the line now and has not stood yet.
    let begins = LineReading {
        now_ms: 100,
        ..LineReading::default()
    };
    assert!(begins.has_room() && !begins.is_clear());
    told(&mut n, &clear);
    n.run(5_000);
    told(&mut n, &begins);
    n.run(1_000);
    assert_eq!(held(&n, 0), 3, "a queue that has not stood yet");

    let names: Vec<String> = (0..4).map(name_of).collect();
    let listed: Vec<(&str, u8)> = names
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), u8::try_from(i + 1).unwrap()))
        .collect();
    let mut n = full_mesh(&listed);
    told(&mut n, &full);
    n.run(5_000);
    assert_eq!(held(&n, 0), 0, "a call of one cell");
}

/// A call of one cell says bindings as it always did: whole, to every link,
/// and no message of the two new kinds, which a node up to 47.11.2 does not
/// know.
#[test]
fn a_call_of_one_cell_names_no_binding() {
    let names: Vec<String> = (0..4).map(name_of).collect();
    let listed: Vec<(&str, u8)> = names
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), u8::try_from(i + 1).unwrap()))
        .collect();
    let mut n = full_mesh(&listed);
    let stream = publish_video(&mut n, 0);
    n.run(11_000);
    for i in 1..4 {
        assert!(bound_at(&n, i, stream));
        assert!(
            sent_kind(&n, 0, i, BINDING) >= 2,
            "whole, and again after ten seconds"
        );
    }
    let by_name = n
        .controls
        .iter()
        .filter(|(_, _, b)| matches!(b.get(1), Some(&HOLDS | &NEEDS)))
        .count();
    assert_eq!(by_name, 0);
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
#[allow(clippy::cast_precision_loss)] // the bytes and the milliseconds of thirteen seconds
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
    // Where the devices relay, the asks along the links find every stream:
    // nobody asks for a link beyond the call's plan.
    assert!(
        n.link_wants.is_empty(),
        "links asked for (node, publisher): {:?}",
        n.link_wants
    );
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
    for (node, linked) in links.iter().enumerate() {
        let offers = n.controls_kind.get(&(node, OFFER)).copied().unwrap_or(0);
        let most = 6 * *linked as u64 * whole_secs;
        assert!(
            offers <= most,
            "node {node} with {linked} links sent {offers} offers in {whole_secs} s: {}",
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
    // And no viewer asks for a link to the phone: a hundred links would cost
    // the narrowest line of the call more than the stream does.
    assert!(
        n.link_wants.is_empty(),
        "links asked for (node, publisher): {:?}",
        n.link_wants
    );
}

/// **A class of 50 whose devices pass nothing on.** The class above, but no
/// device relays: each sends its own picture and no other's. No ask finds a
/// way there, because nobody takes a stream for a neighbour, and the teacher
/// would be handed the pictures of the students it has a link to and of no
/// other (18 of 49, measured). After five seconds a member that shows a
/// stream nobody offers asks for a link to the stream's publisher: the
/// teacher to each student it has no link to, and each of those to the
/// teacher. With these links the teacher shows all 49 and all 49 show the
/// teacher. No student asks for a link to another student, whose picture it
/// does not show.
///
/// Would catch: a class that holds only while every device relays.
#[test]
#[ignore = "one of the two calls the release has to hold (CIRISEdge#1325): slow, run with --ignored"]
fn a_class_of_fifty_whose_devices_pass_nothing_on_shows_the_teacher_every_student() {
    const N: usize = 50;
    const TEACHER: usize = 0;
    let mut n = cut_call(N, &[false; N]);
    n.links_on_demand = true;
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
    let of_teacher = |n: &Net| {
        n.linked
            .iter()
            .filter(|(a, b)| *a == TEACHER || *b == TEACHER)
            .count()
    };
    n.run(300);
    let planned = of_teacher(&n);
    let streams: Vec<StreamId> = (0..N).map(|i| publish_video(&mut n, i)).collect();
    let began = n.now;
    n.run(3_000);
    assert!(
        n.link_wants.is_empty(),
        "a link was asked for within three seconds: {:?}",
        n.link_wants
    );
    for t in 0..170u32 {
        for (i, s) in streams.iter().enumerate() {
            layered(&mut n, i, *s, t, 200, 600);
        }
        n.run(70);
    }
    n.run(500);

    let missing: Vec<usize> = (1..N)
        .filter(|i| shown(&n, TEACHER, *i, 3_000).len() < 15)
        .collect();
    assert!(
        missing.is_empty(),
        "the teacher does not show {} of 49: {missing:?}\n{}",
        missing.len(),
        counted(&n)
    );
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
    // The links asked for are between the teacher and a student, and the
    // teacher ends with a link to every student.
    let between: Vec<&(usize, usize)> = n
        .link_wants
        .iter()
        .filter(|(a, b)| *a != TEACHER && *b != TEACHER)
        .collect();
    assert!(
        between.is_empty(),
        "a student asked for a link to another student: {between:?}"
    );
    assert_eq!(of_teacher(&n), N - 1, "the teacher's links");
    // When the last student's picture first reached the teacher.
    let last = (1..N)
        .filter_map(|i| {
            let who = name_of(i);
            n.nodes[TEACHER]
                .frames
                .iter()
                .find(|f| f.publisher.0.as_ref() == who)
                .map(|f| f.source_ms)
        })
        .max()
        .unwrap_or(0);
    println!(
        "class of {N}, nobody relays: the teacher had {planned} links by the plan and asked for {} more; \
         the last student's first picture at the teacher was sent {} ms after the streams were published",
        N - 1 - planned,
        last.saturating_sub(began),
    );
}

/// A call of 50 starts, every member is told of every stream, and no table is
/// full. A binding goes whole to a member about once.
///
/// Would catch a bound sized for 16 people: a call that refuses its 17th
/// attendee, the 65th stream that is not bound or not routed, and the binding
/// that is dropped because sixteen others wait for the store. And a binding
/// that every member sends whole to every link: 3,500 bytes each, 3 MB from
/// each member as the call starts.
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
        "call_binding_names_full",
        "call_binding_needs_over",
        "call_binding_not_given",
    ] {
        let sum: u64 = (0..N).map(|i| n.count(i, token)).sum();
        assert_eq!(sum, 0, "{token}\n{}", counted(&n));
    }
    // Each of the 100 bindings reached 49 members. Whole it went to a member
    // that lacked it, and three times from its publisher: not to every link of
    // every member, which would be some 90,000 sends.
    let whole: u64 = (0..N)
        .map(|i| n.controls_kind.get(&(i, BINDING)).copied().unwrap_or(0))
        .sum();
    let reached = (streams.len() * (N - 1)) as u64;
    let most = (0..N)
        .max_by_key(|i| n.controls_bytes.get(i).copied().unwrap_or(0))
        .unwrap_or(0);
    println!(
        "call of {N}, {} streams: {whole} whole bindings sent for {reached} deliveries; \
         the member that said the most (node {most}) said {}",
        streams.len(),
        said(&n, most),
    );
    assert!(
        whole <= reached * 3 / 2,
        "{whole} whole bindings were sent for {reached} deliveries"
    );
}
