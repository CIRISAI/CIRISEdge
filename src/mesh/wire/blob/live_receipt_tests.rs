//! The field runs of CIRISEdge#1153 on real stores: a file nobody opens, in a
//! private room of a person with two devices and a member with one. What each
//! store and its gate say, and each frame, is printed with its time.
//!
//! Real stores, so real time: the limit is well under the two minutes a want
//! held at the wrong holder took.
//!
//! With `CIRIS_EDGE_STORE_TIMES` set, each test also prints how long the
//! store took for every call the wire made (see `store_time_tests.rs`), and leaves
//! out its own once-a-second questions of the store, so that every reading
//! counted is the wire's.

use super::*;
use crate::store_port::persist::live_two_devices::{Kept, Poster, TwoDevices, NAMES};

fn now_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap()
}

/// How long a file nobody opens may take to reach every node.
const UNOPENED_MS: u64 = 45_000;

/// One room at a time in the whole process, whichever of these tests run
/// beside each other. A run is timed against a limit, and a room is three
/// nodes on real stores: beside other rooms it is the machine that is timed
/// (four tests of four rooms are 48 stores on a machine of four cores, and no
/// file of chunks was whole by the limit there). And Persist keeps what a
/// store has read for the two newest states of all the stores of a process,
/// so stores side by side throw out each other's: four rooms at once cost 2.4
/// times the processor of a room for the same work. A node in the field has
/// one store, so what three in a process take is still above what it pays.
static ONE_ROOM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What is forced in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The file row, then the poster's receipts, as the field's stores show.
    RowFirst,
    /// The poster's receipts are held before the row.
    ReceiptsFirst,
    /// The first answer each receiver is sent, whole, never arrives.
    FirstAnswerLost,
}

/// The frames of one run as lines: who asks whom for which part of the file,
/// and what comes back. Pieces are told once a stream, at its start.
fn frame_log(f: &Arc<TwoDevices>, run: String, t0: Instant, lose_first: bool) -> Told {
    let f = Arc::clone(f);
    // (asker, holder, tag) of each want seen, and the part it is for.
    let wants: Mutex<HashMap<(PeerRef, PeerRef, u32), String>> = Mutex::new(HashMap::new());
    // The first want of each asker, whose answer is lost: of whom, its tag, and
    // whether something of it was lost. Asked for again under the same tag, the
    // next answer arrives.
    let lost: Mutex<HashMap<PeerRef, (PeerRef, u32, bool)>> = Mutex::new(HashMap::new());
    let again: Mutex<std::collections::HashSet<PeerRef>> = Mutex::default();
    Arc::new(move |from, to, frame| {
        let name = |p: &PeerRef| {
            let at = f.peers().iter().position(|q| q == p);
            at.map_or("unknown", |n| NAMES[n])
        };
        let mut wants = wants.lock().unwrap();
        let mut lost = lost.lock().unwrap();
        let mut arrives = true;
        let mut again = again.lock().unwrap();
        if let (true, BlobFrame::Want { wants: w, .. }) = (lose_first, frame) {
            let (holder, t, some) = lost
                .entry(from.clone())
                .or_insert_with(|| (to.clone(), w[0].tag, false));
            if *some && *holder == *to && w.iter().any(|e| e.tag == *t) {
                again.insert(from.clone());
            }
        }
        if let (Some((holder, t, some)), false) = (lost.get_mut(to), again.contains(to)) {
            arrives = holder != from
                || match frame {
                    BlobFrame::Piece { tag, .. } => tag != t,
                    BlobFrame::Miss { tags, .. } => !tags.contains(t),
                    _ => true,
                };
            *some |= !arrives;
        }
        let line = match frame {
            BlobFrame::Want { wants: w, .. } => {
                let mut parts = Vec::new();
                for e in w {
                    let part = format!("{} at {}", f.part(&e.blob_id), e.offset);
                    wants.insert((from.clone(), to.clone(), e.tag), f.part(&e.blob_id));
                    parts.push(part);
                }
                format!("asks for {parts:?}")
            }
            BlobFrame::Miss { tags, .. } => {
                let of = |t: &u32| wants.get(&(to.clone(), from.clone(), *t)).cloned();
                format!("has not {:?}", tags.iter().map(of).collect::<Vec<_>>())
            }
            BlobFrame::Cancel { tags } => {
                let of = |t: &u32| wants.get(&(from.clone(), to.clone(), *t)).cloned();
                format!("cancels {:?}", tags.iter().map(of).collect::<Vec<_>>())
            }
            BlobFrame::Piece { tag, offset: 0, .. } => {
                let of = wants.get(&(to.clone(), from.clone(), *tag));
                format!("sends {of:?}")
            }
            _ => return arrives,
        };
        println!(
            "{run}: {} ms: {} -> {}: {line}{}",
            now_ms(t0),
            name(from),
            name(to),
            if arrives { "" } else { " (lost)" }
        );
        arrives
    })
}

/// The host of device `at`: signs the receipts edge asks it for, as Server
/// does, and they cross to the two others. The run ends it.
fn host_signs(
    f: &Arc<TwoDevices>,
    nodes: &[Node; 3],
    at: usize,
    run: String,
    t0: Instant,
) -> tokio::task::JoinHandle<()> {
    let mut events = nodes[at].blobs.events().expect("the host's events");
    let wires = [0, 1, 2].map(|n| nodes[n].wire.clone());
    let (f, blobs) = (Arc::clone(f), nodes[at].blobs.clone());
    tokio::spawn(async move {
        while let Some(BlobEvent::ReceiptToSign { sha, state, .. }) = events.recv().await {
            let what = format!("{} signs {state:?} for {}", NAMES[at], f.part(&sha));
            let st = match f.signs(at, &sha.0).await {
                Ok(st) if state == ReceiptState::Here => st,
                other => {
                    println!("{run}: {} ms: {what}: {:?}", now_ms(t0), other.err());
                    continue;
                }
            };
            let out = blobs.put_receipt(Arc::from(&st[..])).await;
            println!("{run}: {} ms: {what}: {out:?}", now_ms(t0));
            wires[at].store_changed();
            for n in (0..3).filter(|n| *n != at) {
                f.receipt_reaches(n, &st).await;
                wires[n].store_changed();
            }
        }
    })
}

/// One run of a file nobody opens, its ties drawn from `seed`: the three
/// nodes are linked to each other, the file row reaches the other two, the
/// poster's receipts follow it, and each receiver's host signs when edge asks
/// it to. No host asks for a file. Returns how long each of the two took to
/// hold the whole file (`None`: not by the limit), with its counts.
#[allow(clippy::too_many_lines)] // one run, read top to bottom
async fn unopened(
    len: usize,
    kept: Kept,
    poster: Poster,
    order: Order,
    seed: u64,
    times: Option<&Arc<store_time_tests::Times>>,
) -> Vec<(&'static str, Option<u64>, String)> {
    let f = Arc::new(Box::pin(TwoDevices::new(0x70, len, kept, poster)).await);
    let peers = f.peers();
    let from = poster.at();
    let to = [(from + 1) % 3, (from + 2) % 3];
    let run = format!("{kept:?} {poster:?} {order:?} seed {seed}");
    let nodes = [0u8, 1, 2].map(|n| {
        let at = usize::from(n);
        let real: Arc<dyn StorePort> = f.store(at).clone();
        let s: Arc<dyn StorePort> = match times {
            Some(times) => Arc::new(store_time_tests::Timed::new(real, Arc::clone(times))),
            None => real,
        };
        let cfg = BlobWireConfig {
            owed_scan_every_ms: 2_000,
            seed: seed * 3 + u64::from(n),
            ..BlobWireConfig::default()
        };
        let dummy = Arc::new(MemStore::new(IdRule::Sha256));
        rename(node_over(n + 1, cfg, s, dummy), &peers[at])
    });
    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let told = frame_log(&f, run.clone(), t0, order == Order::FirstAnswerLost);
    for (x, y, handles) in [
        (to[0], from, (10, 20)),
        (to[1], from, (11, 21)),
        (to[0], to[1], (12, 22)),
    ] {
        // Nodes of this build: each reads streams and says so.
        connect_streams_told(&nodes[x], &nodes[y], handles, &stop, told.clone());
    }
    let hosts = to.map(|at| host_signs(&f, &nodes, at, run.clone(), t0));
    // Past the scan the links started: the file row's own scan is at once.
    pass(2_500).await;
    let whole = |held: &[bool]| match kept {
        Kept::OneBlob => held.iter().all(|h| *h),
        // The manifest is held when the chunks' places are known.
        Kept::Chunks => held[1..].iter().all(|h| *h),
    };
    let t1 = now_ms(t0);
    let steps = match order {
        Order::RowFirst | Order::FirstAnswerLost => ["the file row", "the receipts"],
        Order::ReceiptsFirst => ["the receipts", "the file row"],
    };
    for what in steps {
        for at in to {
            if what == "the file row" {
                f.row_reaches(at).await;
                nodes[at].wire.store_changed();
            } else {
                for st in &f.receipts {
                    f.receipt_reaches(at, st).await;
                    nodes[at].wire.store_changed();
                }
            }
            println!("{run}: {} ms: {what} at {}", now_ms(t0), NAMES[at]);
        }
        pass(200).await;
    }
    let mut took: [Option<u64>; 3] = [None; 3];
    took[from] = Some(0);
    let mut said: [String; 3] = Default::default();
    while took.contains(&None) && now_ms(t0) - t1 < UNOPENED_MS {
        pass(200).await;
        for at in to {
            let held = f.store(at).has_blobs(&f.row, &f.blobs).await.unwrap();
            if whole(&held) && took[at].is_none() {
                took[at] = Some(now_ms(t0).saturating_sub(t1));
            }
            // Told when it changes: what is held. One cheap read, and nothing
            // else while the file is awaited (see below).
            let now = format!("holds {held:?}");
            if said[at] != now {
                println!("{run}: {} ms: {} {now}", now_ms(t0), NAMES[at]);
                said[at] = now;
            }
        }
    }
    // Who is listed and whom the gate would let a node ask, once, for a node
    // that never had the file. Not while it is awaited: for a chunked file
    // that is fourteen asks of the receive gate a node, the very asks the pull
    // itself makes, and four runs at once made them every second, which took
    // from the pull the time this test gives it.
    for at in to {
        // Not in a counted run: these asks are not the pull's.
        if took[at].is_none() && times.is_none() {
            println!(
                "{run}: {} ms: {} never whole; file_holders: {}; gate: {}",
                now_ms(t0),
                NAMES[at],
                f.answer(at).await,
                f.gates(at).await
            );
        }
    }
    // The room has a second file, which no node holds. The store lists the
    // holders of a one-blob file by its receipts, and its list is believed:
    // no node searched its links for either file. (The manifest of a chunked
    // file is found by that search, so those runs are not counted.)
    if kept == Kept::OneBlob {
        for (n, name) in nodes.iter().zip(NAMES) {
            let (searched, unanswered) = (n.count(CANDIDATE_SCAN), n.count(STORE_WAIT));
            assert!(
                searched <= unanswered,
                "{run}: {name} searched for a holder {searched} times; \
                 its store left {unanswered} questions unanswered"
            );
        }
    }
    stop.store(true, Ordering::Relaxed);
    let out = to
        .map(|at| (NAMES[at], took[at], format!("{:?}", tally(&nodes[at]))))
        .into();
    // The room ends in order, as a node that is stopped does: the hosts
    // first, which are still on the last receipts, then each wire with its
    // store jobs. Left to the end of the runtime, whatever of them still
    // asked the store was cut off there, and the store said so with a panic
    // in the log of a test that passed.
    for host in hosts {
        host.abort();
        let _ = host.await;
    }
    for node in nodes {
        node.stop().await;
    }
    out
}

/// Four runs, their ties drawn from four seeds: the file reaches both others.
/// One after the other, and no other test's room beside them ([`ONE_ROOM`]): a
/// run is three nodes on real stores, and a debug build computes for most of
/// its time. Side by side they took it from each other (CIRISEdge#1254).
async fn reaches_both(len: usize, kept: Kept, poster: Poster, order: Order) {
    let times = store_time_tests::asked().then(Arc::<store_time_tests::Times>::default);
    let mut missing = Vec::new();
    for seed in 1..=4 {
        let run = {
            // Held until the room is gone: its stores and its nodes.
            let _alone = ONE_ROOM.lock().await;
            Box::pin(unopened(len, kept, poster, order, seed, times.as_ref())).await
        };
        for (who, took, counts) in run {
            println!("{kept:?} {poster:?} {order:?} seed {seed}: {who}: {took:?} ms; {counts}");
            if took.is_none() {
                missing.push((seed, who));
            }
        }
    }
    if let Some(times) = &times {
        times.print(&format!("{kept:?} {poster:?} {order:?}"));
    }
    assert!(missing.is_empty(), "never whole at: {missing:?}");
}

/// 3 MB, a manifest and its chunks. A writer with one device, a reader with two;
/// the row before the receipts.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_both_devices_of_a_reader() {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::OtherMember,
        Order::RowFirst,
    )
    .await;
}

/// 3 MB, a manifest and its chunks. A writer with one device, a reader with two;
/// the receipts before the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_both_devices_of_a_reader_after_its_receipts() {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::OtherMember,
        Order::ReceiptsFirst,
    )
    .await;
}

/// 3 MB, a manifest and its chunks. A writer with one device, a reader with two;
/// and the first answer lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_both_devices_of_a_reader_when_the_first_answer_is_lost() {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::OtherMember,
        Order::FirstAnswerLost,
    )
    .await;
}

/// 3 MB, a manifest and its chunks. A writer with two devices, a reader with one;
/// the row before the receipts.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_the_writers_second_device_and_the_reader() {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::FirstDevice,
        Order::RowFirst,
    )
    .await;
}

/// 3 MB, a manifest and its chunks. A writer with two devices, a reader with one;
/// the receipts before the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_the_writers_second_device_and_the_reader_after_its_receipts() {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::FirstDevice,
        Order::ReceiptsFirst,
    )
    .await;
}

/// 3 MB, a manifest and its chunks. A writer with two devices, a reader with one;
/// and the first answer lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_chunked_file_reaches_the_writers_second_device_and_the_reader_when_the_first_answer_is_lost(
) {
    reaches_both(
        3_000_000,
        Kept::Chunks,
        Poster::FirstDevice,
        Order::FirstAnswerLost,
    )
    .await;
}

/// 200 KB, one blob. A writer with one device, a reader with two;
/// the row before the receipts.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_both_devices_of_a_reader() {
    reaches_both(200_033, Kept::OneBlob, Poster::OtherMember, Order::RowFirst).await;
}

/// 200 KB, one blob. A writer with one device, a reader with two;
/// the receipts before the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_both_devices_of_a_reader_after_its_receipts() {
    reaches_both(
        200_033,
        Kept::OneBlob,
        Poster::OtherMember,
        Order::ReceiptsFirst,
    )
    .await;
}

/// 200 KB, one blob. A writer with one device, a reader with two;
/// and the first answer lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_both_devices_of_a_reader_when_the_first_answer_is_lost() {
    reaches_both(
        200_033,
        Kept::OneBlob,
        Poster::OtherMember,
        Order::FirstAnswerLost,
    )
    .await;
}

/// 200 KB, one blob. A writer with two devices, a reader with one;
/// the row before the receipts.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_the_writers_second_device_and_the_reader() {
    reaches_both(200_033, Kept::OneBlob, Poster::FirstDevice, Order::RowFirst).await;
}

/// 200 KB, one blob. A writer with two devices, a reader with one;
/// the receipts before the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_the_writers_second_device_and_the_reader_after_its_receipts() {
    reaches_both(
        200_033,
        Kept::OneBlob,
        Poster::FirstDevice,
        Order::ReceiptsFirst,
    )
    .await;
}

/// 200 KB, one blob. A writer with two devices, a reader with one;
/// and the first answer lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_blob_file_reaches_the_writers_second_device_and_the_reader_when_the_first_answer_is_lost(
) {
    reaches_both(
        200_033,
        Kept::OneBlob,
        Poster::FirstDevice,
        Order::FirstAnswerLost,
    )
    .await;
}
