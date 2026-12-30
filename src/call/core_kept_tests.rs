//! Witnesses for keeping an own stream, at the call core (`call::kept`): what
//! the core hands its keeper, against what it sends.

use std::collections::BTreeMap;

use ciris_verify_core::edition2::receipt::tree_root;
use sha2::{Digest, Sha256};

use super::*;
use crate::call::keeper::mem::{pair, MemKept};
use crate::call::keeper::{close_unheaded, HeadSigner, Keep, Keeper, QUEUE_ITEMS};
use crate::call::kept::{
    leaf, Kept, Log, RoomKeeping, HEAD_EVERY_MS, HEAD_EVERY_UNITS, KEEPING_FORBIDDEN,
    KEEPING_NO_STORE, KEEPING_ROOM_UNREAD,
};
use crate::call::replay::{read_kept, ReadError, ReadSummary, Reader};
use crate::call::wire::parse_chunk;

/// Alice and bob, linked; alice has a keeper.
fn two() -> Net {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    n.nodes[0].core.set_keeper(true);
    n
}

fn keep(n: &mut Net, stream: StreamId, on: bool) {
    n.host(0, HostCmd::Keep { stream, on });
}

/// Alice's keys reach `epoch`, bob's too, and alice seals at it from now on.
fn roll(n: &mut Net, epoch: u64) {
    let all: Vec<u64> = (1..=epoch).collect();
    for i in 0..2 {
        n.nodes[i].keys = keys_for(&all);
    }
    n.host(0, HostCmd::UseEpoch(epoch));
}

fn say_some(n: &mut Net, stream: StreamId, tag: &str, count: usize) {
    for i in 0..count {
        n.say(0, stream, &format!("{tag} {i:04}"));
        n.run(20);
    }
}

fn units(kept: &[Kept]) -> Vec<(u64, u64, u64, Vec<u8>)> {
    kept.iter()
        .filter_map(|k| match k {
            Kept::Unit {
                epoch,
                seq,
                at,
                bytes,
                ..
            } => Some((*epoch, *seq, *at, bytes.to_vec())),
            _ => None,
        })
        .collect()
}

fn heads(kept: &[Kept]) -> Vec<(u64, u64, [u8; 32], bool)> {
    kept.iter()
        .filter_map(|k| match k {
            Kept::Head {
                epoch,
                tree_size,
                root,
                sealed,
                ..
            } => Some((*epoch, *tree_size, *root, *sealed)),
            _ => None,
        })
        .collect()
}

/// The verifier's RFC 9162 root over the leaves of `units`: it takes leaf
/// hashes, so the `0x00` prefix is written out here.
fn root_of(units: &[Vec<u8>]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = units
        .iter()
        .map(|u| {
            let mut h = Sha256::new();
            h.update([0x00]);
            h.update(leaf(u));
            h.finalize().into()
        })
        .collect();
    tree_root(&hashes)
}

fn events_of(n: &Net, node: usize) -> Vec<CallEvent> {
    n.nodes[node]
        .events
        .iter()
        .filter(|e| {
            matches!(
                e,
                CallEvent::Keeping { .. } | CallEvent::KeepingStopped { .. }
            )
        })
        .cloned()
        .collect()
}

#[test]
fn a_kept_stream_is_handed_over_as_it_is_sent_across_three_epoch_changes() {
    let mut n = two();
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 5);
    roll(&mut n, 2);
    say_some(&mut n, s, "two", 7);
    roll(&mut n, 3);
    // An epoch in which nothing is said.
    roll(&mut n, 4);
    say_some(&mut n, s, "four", 3);
    n.host(0, HostCmd::Unpublish { stream: s });
    n.run(200);

    let kept = n.nodes[0].kept.clone();
    assert!(kept.iter().all(|k| k.stream() == s));
    // It opens at the stream's first unit, with nothing before it.
    assert_eq!(
        kept[0],
        Kept::Span {
            stream: s,
            from: 0,
            peaks: Vec::new()
        }
    );

    // Bit for bit what went to the pacer for bob, in the order it was sealed.
    let us = units(&kept);
    assert_eq!(us.len(), 15);
    let sent: Vec<Vec<u8>> = n.nodes[0].paced.iter().map(|b| b.to_vec()).collect();
    assert_eq!(
        us.iter().map(|u| u.3.clone()).collect::<Vec<_>>(),
        sent,
        "what is kept is what is sent"
    );
    // Bob heard every one of them: the kept units are the live ones.
    assert_eq!(n.heard(1, "alice").len(), 15);

    // Position: the units of earlier epochs, then the number in the epoch.
    let want: Vec<(u64, u64, u64)> = (0..5)
        .map(|i| (1, i, i))
        .chain((0..7).map(|i| (2, i, 5 + i)))
        .chain((0..3).map(|i| (4, i, 12 + i)))
        .collect();
    assert_eq!(us.iter().map(|u| (u.0, u.1, u.2)).collect::<Vec<_>>(), want);

    // Each epoch is announced before its first unit, with where its unit 0
    // stands and the binding that went out for it.
    let mut epochs = BTreeMap::new();
    let mut seen_units = 0u64;
    for k in &kept {
        match k {
            Kept::Unit { epoch, .. } => {
                assert!(epochs.contains_key(epoch), "an epoch before its units");
                seen_units += 1;
            }
            Kept::Epoch {
                epoch,
                first,
                binding,
                ..
            } => {
                assert_eq!(
                    *first, seen_units,
                    "epoch {epoch} begins where the log stands"
                );
                let b = StreamKeyBinding::parse(binding).unwrap().binding;
                assert_eq!((b.stream, b.epoch), (s, *epoch));
                epochs.insert(*epoch, *first);
            }
            _ => {}
        }
    }
    assert_eq!(
        epochs,
        BTreeMap::from([(1, 0), (2, 5), (3, 12), (4, 12)]),
        "an epoch without a unit moves no position"
    );

    // Heads: one where each epoch that had units ended, naming that epoch and
    // where it ended, and the one that seals. None for the empty epoch.
    let hs = heads(&kept);
    assert_eq!(
        hs.iter().map(|h| (h.0, h.1, h.3)).collect::<Vec<_>>(),
        vec![(1, 5, false), (2, 12, false), (4, 15, true)]
    );
    let all: Vec<Vec<u8>> = us.iter().map(|u| u.3.clone()).collect();
    for (_, size, root, _) in &hs {
        let size = usize::try_from(*size).unwrap();
        assert_eq!(
            *root,
            root_of(&all[..size]),
            "the head over the first {size}"
        );
    }
    assert_eq!(
        events_of(&n, 0),
        vec![CallEvent::Keeping {
            stream: s,
            on: true
        }]
    );
}

/// A node with nowhere to keep hashes nothing of what it sends, so a stream
/// that began then is in no log, and is not kept when a keeper comes later.
/// A stream that begins once there is one is kept from its first unit.
/// Would catch a log whose first units are missing: its heads would match no
/// stored unit.
#[test]
fn a_stream_that_began_with_nowhere_to_keep_is_not_kept_later() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let early = n.publish_audio(0);
    n.run(100);
    say_some(&mut n, early, "one", 3);
    n.nodes[0].core.set_keeper(true);
    keep(&mut n, early, true);
    say_some(&mut n, early, "two", 3);
    assert!(n.nodes[0].kept.is_empty(), "{:?}", n.nodes[0].kept);
    assert_eq!(
        events_of(&n, 0),
        vec![CallEvent::KeepingStopped {
            stream: early,
            reason: KEEPING_NO_STORE
        }]
    );
    let late = publish_video(&mut n, 0);
    n.run(100);
    keep(&mut n, late, true);
    say_some(&mut n, late, "three", 3);
    let kept = units(&n.nodes[0].kept);
    assert!(!kept.is_empty(), "the later stream is kept");
    assert_eq!(kept[0].2, 0, "from its first unit");
    assert_eq!(
        events_of(&n, 0).last(),
        Some(&CallEvent::Keeping {
            stream: late,
            on: true
        })
    );
}

#[test]
fn an_unkept_stream_hands_the_keeper_nothing() {
    let mut n = two();
    let s = n.publish_audio(0);
    n.run(100);
    say_some(&mut n, s, "one", 5);
    roll(&mut n, 2);
    say_some(&mut n, s, "two", 5);
    n.host(0, HostCmd::Unpublish { stream: s });
    n.run(200);
    assert_eq!(n.heard(1, "alice").len(), 10);
    assert!(n.nodes[0].kept.is_empty());
    assert!(events_of(&n, 0).is_empty());
    // Nor does a node keep anything of a stream it only receives.
    n.nodes[1].core.set_keeper(true);
    n.host(
        1,
        HostCmd::Keep {
            stream: s,
            on: true,
        },
    );
    assert!(n.nodes[1].kept.is_empty());
    assert!(events_of(&n, 1).is_empty());
}

#[test]
fn a_room_that_forbids_keeping_refuses_by_name_and_the_stream_goes_on() {
    let mut n = two();
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Forbidden));
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 4);
    assert_eq!(n.heard(1, "alice").len(), 4, "the call goes on");
    assert!(n.nodes[0].kept.is_empty(), "and nothing is handed over");
    assert_eq!(
        events_of(&n, 0),
        vec![CallEvent::KeepingStopped {
            stream: s,
            reason: KEEPING_FORBIDDEN
        }]
    );
    assert_eq!(n.nodes[0].counts.get(KEEPING_FORBIDDEN), Some(&1));
}

#[test]
fn a_room_that_comes_to_forbid_keeping_ends_it_at_once() {
    let mut n = two();
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 3);
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Forbidden));
    say_some(&mut n, s, "two", 3);
    assert_eq!(n.heard(1, "alice").len(), 6);
    assert_eq!(
        units(&n.nodes[0].kept).len(),
        3,
        "nothing after the room forbade it"
    );
    assert_eq!(
        events_of(&n, 0),
        vec![
            CallEvent::Keeping {
                stream: s,
                on: true
            },
            CallEvent::KeepingStopped {
                stream: s,
                reason: KEEPING_FORBIDDEN
            }
        ]
    );
}

/// Would catch a node that keeps where it could not read what the room says
/// (a room that forbids would be passed over for want of an answer), and a
/// host that is not told what the room says or is told the same thing twice.
#[test]
fn a_room_whose_word_could_not_be_read_keeps_nothing_until_it_is() {
    let mut n = two();
    let told = |n: &Net| -> Vec<RoomKeeping> {
        n.nodes[0]
            .events
            .iter()
            .filter_map(|e| match e {
                CallEvent::RoomKeeping { keeping } => Some(*keeping),
                _ => None,
            })
            .collect()
    };
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Unread));
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 3);
    assert_eq!(n.heard(1, "alice").len(), 3);
    assert!(n.nodes[0].kept.is_empty());
    assert_eq!(
        events_of(&n, 0),
        vec![CallEvent::KeepingStopped {
            stream: s,
            reason: KEEPING_ROOM_UNREAD
        }]
    );
    // Read at last, and it allows: the host is told, and may ask again.
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Allowed));
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Allowed));
    assert_eq!(told(&n), vec![RoomKeeping::Unread, RoomKeeping::Allowed]);
    assert!(n.nodes[0].kept.is_empty(), "nothing starts by itself");
    keep(&mut n, s, true);
    say_some(&mut n, s, "two", 2);
    assert_eq!(units(&n.nodes[0].kept).len(), 2);
    // The room's word comes before the want of a keeper.
    n.nodes[0].core.set_keeper(false);
    n.host(0, HostCmd::RoomKeeping(RoomKeeping::Forbidden));
    keep(&mut n, s, true);
    assert_eq!(
        events_of(&n, 0).last(),
        Some(&CallEvent::KeepingStopped {
            stream: s,
            reason: KEEPING_FORBIDDEN
        })
    );
}

#[test]
fn a_node_with_no_keeper_refuses_by_name() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 2);
    assert_eq!(n.heard(1, "alice").len(), 2);
    assert!(n.nodes[0].kept.is_empty());
    assert_eq!(
        events_of(&n, 0),
        vec![CallEvent::KeepingStopped {
            stream: s,
            reason: KEEPING_NO_STORE
        }]
    );
}

#[test]
fn keeping_turned_on_in_the_middle_covers_the_stream_from_its_start() {
    let mut n = two();
    let s = n.publish_audio(0);
    n.run(100);
    say_some(&mut n, s, "one", 5);
    roll(&mut n, 2);
    say_some(&mut n, s, "two", 6);
    // Eleven units went out unkept: five of epoch 1, six of epoch 2.
    let before: Vec<Vec<u8>> = n.nodes[0].paced.iter().map(|b| b.to_vec()).collect();
    assert_eq!(before.len(), 11);
    assert!(n.nodes[0].kept.is_empty());

    keep(&mut n, s, true);
    say_some(&mut n, s, "kept", 4);
    keep(&mut n, s, false);
    say_some(&mut n, s, "after", 2);
    n.host(0, HostCmd::Unpublish { stream: s });
    n.run(200);

    let kept = n.nodes[0].kept.clone();
    let Kept::Span { from, peaks, .. } = &kept[0] else {
        panic!("a span first: {:?}", kept[0]);
    };
    assert_eq!(*from, 11);
    // The epoch it is turned on in, with where that epoch's unit 0 stands: a
    // reader places unit `seq` of epoch 2 at 5 + seq.
    assert!(matches!(
        kept[1],
        Kept::Epoch {
            epoch: 2,
            first: 5,
            ..
        }
    ));
    let us = units(&kept);
    assert_eq!(
        us.iter().map(|u| (u.0, u.1, u.2)).collect::<Vec<_>>(),
        vec![(2, 6, 11), (2, 7, 12), (2, 8, 13), (2, 9, 14)]
    );
    // Turned off: a head over what was kept, then nothing more, though the
    // stream went on and ended.
    assert_eq!(
        heads(&kept)
            .iter()
            .map(|h| (h.0, h.1, h.3))
            .collect::<Vec<_>>(),
        vec![(2, 15, false)]
    );
    assert_eq!(kept.last(), Some(&Kept::Off { stream: s, at: 15 }));
    assert_eq!(n.heard(1, "alice").len(), 17);

    // The head covers the stream from its first unit, the eleven that were
    // not kept too.
    let all: Vec<Vec<u8>> = n.nodes[0].paced.iter().map(|b| b.to_vec()).collect();
    let (_, _, root, _) = heads(&kept)[0];
    assert_eq!(root, root_of(&all[..15]));
    // And a reader that holds only the span's peaks and the kept units comes
    // to the same root.
    let mut log = Log::resume(*from, peaks.clone()).unwrap();
    for u in &us {
        log.push(&leaf(&u.3));
    }
    assert_eq!(log.root(), Some(root));
    assert_eq!(
        events_of(&n, 0),
        vec![
            CallEvent::Keeping {
                stream: s,
                on: true
            },
            CallEvent::Keeping {
                stream: s,
                on: false
            }
        ]
    );
}

#[test]
fn a_head_falls_due_by_count_and_by_time() {
    let mut n = two();
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    // By time: a unit, then one more after the interval.
    n.say(0, s, "first");
    n.run(20);
    assert!(heads(&n.nodes[0].kept).is_empty());
    n.run(HEAD_EVERY_MS);
    n.say(0, s, "second");
    n.run(20);
    assert_eq!(
        heads(&n.nodes[0].kept)
            .iter()
            .map(|h| (h.1, h.3))
            .collect::<Vec<_>>(),
        vec![(2, false)]
    );
    // By count.
    for i in 0..HEAD_EVERY_UNITS {
        n.say(0, s, &format!("{i}"));
        n.run(10);
    }
    let hs = heads(&n.nodes[0].kept);
    assert_eq!(hs.len(), 2);
    assert_eq!(hs[1].1, 2 + HEAD_EVERY_UNITS);
}

#[test]
fn a_stream_the_keeper_lost_is_handed_over_no_more_and_the_host_is_told() {
    let mut n = two();
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 3);
    n.input(
        0,
        CoreIn::KeepLost {
            stream: s,
            reason: crate::call::kept::KEEPING_FELL_BEHIND,
        },
    );
    say_some(&mut n, s, "two", 3);
    assert_eq!(
        n.heard(1, "alice").len(),
        6,
        "the call does not wait for the keeper"
    );
    assert_eq!(units(&n.nodes[0].kept).len(), 3);
    assert_eq!(
        events_of(&n, 0).last(),
        Some(&CallEvent::KeepingStopped {
            stream: s,
            reason: crate::call::kept::KEEPING_FELL_BEHIND
        })
    );
    // The host may ask again: a new span, from where the stream stands.
    keep(&mut n, s, true);
    say_some(&mut n, s, "three", 1);
    let spans: Vec<u64> = n.nodes[0]
        .kept
        .iter()
        .filter_map(|k| match k {
            Kept::Span { from, .. } => Some(*from),
            _ => None,
        })
        .collect();
    assert_eq!(spans, vec![0, 6]);
}

// ------------------------------------------------- stored, and read back

/// Put what `node`'s core handed over in a store, through a keeper, as the
/// call's driver does: each epoch with its key.
async fn store_kept(n: &Net, node: usize) -> Arc<MemKept> {
    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer, QUEUE_ITEMS);
    for (i, k) in n.nodes[node].kept.iter().enumerate() {
        let key = match k {
            Kept::Epoch { epoch, stream, .. } => n.nodes[node].keys.stream_dek(*epoch, stream),
            _ => None,
        };
        assert!(keeper.offer(k.clone(), key), "item {i}");
        if i % 256 == 255 {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }
    drop(keeper);
    task.await.unwrap();
    store
}

fn alices(stream: StreamId) -> Reader {
    Reader::new(
        room(),
        stream,
        PeerRef::new("alice"),
        composite(seed_of("alice")).public_key(),
    )
}

async fn read(
    store: &MemKept,
    reader: Reader,
) -> Result<(Vec<ReceivedFrame>, ReadSummary), ReadError> {
    let mut frames = Vec::new();
    let sum = read_kept(store, reader, |f| frames.push(f)).await?;
    Ok((frames, sum))
}

/// The units `node` gave its pacer for `stream`, in order.
fn sent_of(n: &Net, node: usize, stream: StreamId) -> Vec<Vec<u8>> {
    n.nodes[node]
        .paced
        .iter()
        .filter(|b| parse_chunk(b).is_ok_and(|c| c.header.stream == stream))
        .map(|b| b.to_vec())
        .collect()
}

/// Alice sends bob pictures of several chunks and sounds, kept, through three
/// epoch changes, and ends both streams.
fn a_kept_call() -> (Net, StreamId, StreamId) {
    let names = [("alice", 1), ("bob", 2)];
    let mut n = Net::new_reading(&names, &[true; 2], 1, &[true, true]);
    n.connect(0, 1);
    n.run(300);
    n.nodes[0].core.set_keeper(true);
    let video = publish_video(&mut n, 0);
    let sound = n.publish_audio(0);
    keep(&mut n, video, true);
    keep(&mut n, sound, true);
    n.run(300);
    let mut i = 0;
    for epoch in 1..=4u64 {
        if epoch > 1 {
            roll(&mut n, epoch);
            n.run(100);
        }
        for _ in 0..6 {
            picture(&mut n, 0, video, Layer::BASE, i, 20_000);
            n.say(0, sound, &format!("sound {i}"));
            i += 1;
            n.run(50);
        }
    }
    n.run(500);
    n.host(0, HostCmd::Unpublish { stream: video });
    n.host(0, HostCmd::Unpublish { stream: sound });
    n.run(500);
    (n, video, sound)
}

/// Would catch a kept stream that does not come back as it was seen: a unit
/// stored other than it was sent, a position that does not follow epoch and
/// number over an epoch change, a key kept for the wrong epoch, a head that
/// is not over the stored units, and a reader that opens a kept unit another
/// way than the call opens a live one.
#[tokio::test]
async fn a_kept_call_reads_back_bit_for_bit_as_the_viewer_got_it() {
    let (n, video, sound) = a_kept_call();
    let live = |s: StreamId| -> Vec<ReceivedFrame> {
        n.nodes[1]
            .frames
            .iter()
            .filter(|f| f.stream == s)
            .cloned()
            .collect()
    };
    assert_eq!(live(video).len(), 24, "{}", n.dump());
    assert_eq!(live(sound).len(), 24);
    assert!(live(video).iter().all(|f| f.bytes.len() == 20_000));

    let store = store_kept(&n, 0).await;
    for s in [video, sound] {
        // The stored bytes are the sent bytes, each at its position.
        let sent = sent_of(&n, 0, s);
        let held = store.stream(&s).unwrap();
        assert_eq!(
            held.units.keys().copied().collect::<Vec<_>>(),
            (0..sent.len() as u64).collect::<Vec<_>>()
        );
        let stored: Vec<Vec<u8>> = held.units.values().map(|u| u.2.clone()).collect();
        assert!(stored == sent, "what is stored is what was sent");
        assert_eq!(
            held.epochs.keys().copied().collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );

        // It reads back as bob got it live: every frame, every field.
        let (frames, sum) = read(&store, alices(s)).await.unwrap();
        assert!(frames == live(s), "read back as it was seen");
        assert_eq!(sum.units, sent.len() as u64);
        assert_eq!(sum.frames, 24);
        // A head where each of three epochs ended, and the one that seals:
        // each compared with the stored units as they were read.
        assert_eq!(sum.heads, 4);
        assert_eq!(sum.sealed, Some(sent.len() as u64));
        assert!(sum.refused.is_empty(), "{:?}", sum.refused);
    }
    let chunks = sent_of(&n, 0, video).len();
    assert!(chunks >= 24 * 3, "pictures of several chunks: {chunks}");
}

/// Alice's node stops in the middle of the call: the store holds what the
/// keeper had put there, and no head over the last of it. Read back, the
/// frames are those bob had seen by then, and the reading says how many units
/// no head covers. At the next start a head is signed over them, and the same
/// frames read back with none uncovered.
/// Would catch a reader that says nothing of units no head covers, and a
/// head after a stop that does not fit the units the call had sealed.
#[tokio::test]
async fn a_call_cut_off_by_a_stop_reads_back_to_its_last_stored_unit() {
    let (n, video, _) = a_kept_call();
    let items = &n.nodes[0].kept;
    // The stop: after the item that is video's 40th unit.
    let cut = items
        .iter()
        .enumerate()
        .filter(|(_, k)| matches!(k, Kept::Unit { stream, .. } if *stream == video))
        .nth(39)
        .map(|(i, _)| i + 1)
        .unwrap();
    let of_video = |k: &&Kept| k.stream() == video;
    let covered = items[..cut]
        .iter()
        .filter(of_video)
        .filter_map(|k| match k {
            Kept::Head { tree_size, .. } => Some(*tree_size),
            _ => None,
        })
        .max()
        .unwrap();
    assert!((1..40).contains(&covered), "a head, and units past it");

    let (store, signer) = pair();
    let (keeper, task) = Keeper::start(store.clone(), signer.clone(), QUEUE_ITEMS);
    for k in &items[..cut] {
        let key = match k {
            Kept::Epoch { epoch, stream, .. } => n.nodes[0].keys.stream_dek(*epoch, stream),
            _ => None,
        };
        assert!(keeper.offer(k.clone(), key));
    }
    for _ in 0..2_000 {
        if store.stream(&video).is_some_and(|s| s.units.len() == 40) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    task.abort();
    let _ = task.await;
    drop(keeper);

    let (before, sum) = read(&store, alices(video)).await.unwrap();
    assert_eq!(sum.units, 40);
    assert_eq!(sum.past_heads, 40 - covered);
    assert_eq!(sum.sealed, None);
    let live: Vec<ReceivedFrame> = n.nodes[1]
        .frames
        .iter()
        .filter(|f| f.stream == video)
        .cloned()
        .collect();
    assert!(!before.is_empty());
    assert!(
        before[..] == live[..before.len()],
        "the frames bob had seen"
    );

    let dynamic: Arc<dyn HeadSigner> = signer;
    let closing = close_unheaded(&*store, &*store, &dynamic).await.unwrap();
    assert!(
        closing.closed >= 1 && closing.left.is_empty(),
        "{closing:?}"
    );
    let (after, sum) = read(&store, alices(video)).await.unwrap();
    assert!(after == before, "the same frames as before the head");
    assert_eq!((sum.units, sum.past_heads, sum.sealed), (40, 0, None));
    // The head after the stop is the root over the units as alice sent them.
    let sent = sent_of(&n, 0, video);
    let last = store.stream(&video).unwrap().heads.last().unwrap().0;
    assert_eq!((last.tree_size, last.sealed), (40, false));
    assert_eq!(last.root, root_of(&sent[..40]));
}

/// Would catch a reader that gives frames from a store that changed a unit,
/// moved one, lost an epoch's key record, holds a head over other units, or
/// from a stream another member's key signed.
#[tokio::test]
async fn a_store_that_changed_what_it_holds_does_not_read_back() {
    let (n, video, _) = a_kept_call();
    let fresh = || async { store_kept(&n, 0).await };

    // One bit of one unit.
    let store = fresh().await;
    store.alter(&video, |s| {
        let u = s.units.get_mut(&7).unwrap();
        let last = u.2.len() - 80;
        u.2[last] ^= 1;
    });
    let e = read(&store, alices(video)).await.unwrap_err();
    assert!(matches!(e, ReadError::Unit { at: 7, .. }), "{e}");

    // Two units in each other's place.
    let store = fresh().await;
    store.alter(&video, |s| {
        let (a, b) = (s.units[&3].clone(), s.units[&4].clone());
        s.units.insert(3, b);
        s.units.insert(4, a);
    });
    let e = read(&store, alices(video)).await.unwrap_err();
    assert_eq!(e, ReadError::Position { at: 3, want: 4 });

    // An epoch said to begin elsewhere.
    let store = fresh().await;
    store.alter(&video, |s| s.epochs.get_mut(&2).unwrap().0 += 1);
    let e = read(&store, alices(video)).await.unwrap_err();
    assert!(matches!(e, ReadError::Position { .. }), "{e}");

    // An epoch's record gone.
    let store = fresh().await;
    store.alter(&video, |s| {
        s.epochs.remove(&3);
    });
    let e = read(&store, alices(video)).await.unwrap_err();
    assert!(matches!(e, ReadError::NoEpoch { epoch: 3, .. }), "{e}");

    // A head over other units.
    let store = fresh().await;
    store.alter(&video, |s| s.heads[1].0.root[0] ^= 1);
    let e = read(&store, alices(video)).await.unwrap_err();
    assert!(matches!(e, ReadError::Head { .. }), "{e}");

    // A unit dropped from the end: the sealing head covers what is not held.
    let store = fresh().await;
    store.alter(&video, |s| {
        s.units.pop_last();
    });
    let e = read(&store, alices(video)).await.unwrap_err();
    assert!(matches!(e, ReadError::HeadUncovered { .. }), "{e}");

    // Read as if another member had published it.
    let store = fresh().await;
    let bobs = Reader::new(
        room(),
        video,
        PeerRef::new("alice"),
        composite(seed_of("bob")).public_key(),
    );
    let e = read(&store, bobs).await.unwrap_err();
    assert!(matches!(e, ReadError::Binding { epoch: 1, .. }), "{e}");
}

/// Would catch a stream kept only in part that does not read back in part: a
/// reader that needs the units before the keeping began, or that reads on
/// over the units nobody kept.
#[tokio::test]
async fn a_stream_kept_in_two_parts_reads_back_both_and_its_heads_cover_the_whole() {
    let mut n = two();
    let s = n.publish_audio(0);
    n.run(100);
    say_some(&mut n, s, "unkept", 5);
    roll(&mut n, 2);
    say_some(&mut n, s, "unkept too", 2);
    keep(&mut n, s, true);
    say_some(&mut n, s, "first part", 4);
    keep(&mut n, s, false);
    say_some(&mut n, s, "between", 3);
    roll(&mut n, 3);
    keep(&mut n, s, true);
    say_some(&mut n, s, "second part", 3);
    n.host(0, HostCmd::Unpublish { stream: s });
    n.run(200);

    let store = store_kept(&n, 0).await;
    let held = store.stream(&s).unwrap();
    assert_eq!(
        held.spans.iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![7, 14]
    );
    assert_eq!(
        held.units.keys().copied().collect::<Vec<_>>(),
        vec![7, 8, 9, 10, 14, 15, 16]
    );
    let (frames, sum) = read(&store, alices(s)).await.unwrap();
    let texts: Vec<String> = frames
        .iter()
        .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
        .collect();
    assert_eq!(texts.len(), 7);
    assert!(texts[..4].iter().all(|t| t.starts_with("first part")));
    assert!(texts[4..].iter().all(|t| t.starts_with("second part")));
    // The head where the first part ended, and the one that seals: both over
    // the whole stream, the seventeen units from its first.
    assert_eq!(sum.heads, 2);
    assert_eq!(sum.sealed, Some(17));
    let all = sent_of(&n, 0, s);
    assert_eq!(all.len(), 17);
    assert_eq!(held.heads[0].0.root, root_of(&all[..11]));
    assert_eq!(held.heads[1].0.root, root_of(&all));
    assert_eq!((held.heads[0].0.epoch, held.heads[1].0.epoch), (2, 3));
}

/// Would catch a head that names an epoch none of whose units it covers.
#[test]
fn a_head_names_the_epoch_of_the_last_unit_it_covers() {
    let mut n = two();
    let s = n.publish_audio(0);
    keep(&mut n, s, true);
    n.run(100);
    say_some(&mut n, s, "one", 3);
    roll(&mut n, 2);
    // Nothing is said in epoch 2, and the stream ends in it.
    n.host(0, HostCmd::Unpublish { stream: s });
    n.run(200);
    assert_eq!(
        heads(&n.nodes[0].kept)
            .iter()
            .map(|h| (h.0, h.1, h.3))
            .collect::<Vec<_>>(),
        vec![(1, 3, false), (1, 3, true)]
    );
}
