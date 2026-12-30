//! The check at the end of leviculum's `streams-in-edge.md`, on two whole
//! nodes over the real link layer (Reticulum on TCP loopback): time each
//! picture from its capture until its stream ended whole at the viewer, and
//! look at the longest of a span, alone, beside a file on the same link and
//! beside one on another link, each with a rate and without.
//!
//! `MemNet` cannot answer this: rank changes nothing in it and it knows no
//! rate. Loopback has no narrow place of its own, so "with a rate" is the
//! rate the sender was told its uplink takes ([`WireConfig::uplink_bps`]):
//! what waits then waits at the sender, where ranks decide.
//!
//! One short run is a test. The run of a minute for each case is a
//! measurement: `cargo test ... node_measure_each_picture -- --ignored
//! --nocapture`.
//!
//! [`WireConfig::uplink_bps`]: crate::mesh::node::WireConfig::uplink_bps

use super::*;
use crate::call::keeper::mem::{pair as kept_pair, MemKept};
use crate::call::keeper::{Keeper, QUEUE_ITEMS};
use crate::call::replay::{read_kept, Reader};
use crate::mesh::link::LinkLayer;
use crate::mesh::rns::{RnsConfig, RnsIdentity, RnsLink};
use crate::mesh::wire::blob::{BlobWireConfig, PullEnd, STREAM_OPENED, STREAM_PIECE_OUT};
use crate::mesh::wire::call::pictures::{
    PictureSpan, TOKEN_IN_LOST, TOKEN_IN_WHOLE, TOKEN_OUT_GIVEN_UP, TOKEN_OUT_OPENED,
    TOKEN_OUT_WHOLE,
};
use crate::store_port::Holders;

/// Two people in a call over real leviculum: bob listens, alice dialled.
struct Real {
    clock: Arc<TokioClock>,
    people: Vec<Person>,
    meshes: Vec<MeshHandle>,
    /// Where alice's keeper puts her kept streams, when she has one.
    kept: Option<Arc<MemKept>>,
    _hub: GroupHub,
    _layers: Vec<Arc<RnsLink>>,
    _dirs: Vec<tempfile::TempDir>,
}

fn rns_config(dir: &std::path::Path) -> RnsConfig {
    RnsConfig::new(
        RnsIdentity::File {
            path: dir.join("identity"),
        },
        "ciris",
        &["edge", "measure"],
    )
}

/// `own_spec` for a node on the real layer: its route names the layer's own
/// destination and keys, which a dial checks. The `MemLink` in it is not
/// used.
fn real_spec(name: &'static str, layer: &RnsLink, n: u8) -> Spec {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    store.audience_when(Arc::new(|b: &[u8]| {
        b.starts_with(b"route:")
            .then(|| Audience::Keys(BTreeSet::new()))
    }));
    let seed = sha(format!("seed-{name}").as_bytes());
    let stat = SoftStatic::from_seed(&seed);
    let dest = layer.own_destination();
    let keys = layer.own_keys();
    let me = PeerRef::new(&ckt_urn(&sha(format!("id:{name}").as_bytes())));
    let statements = [format!("key:{name}"), format!("route:{name}")]
        .iter()
        .map(|s| {
            let (statement_id, row_id) = store.ids_for(s.as_bytes()).unwrap();
            Statement {
                statement_id,
                row_id,
                bytes: Arc::from(s.as_bytes()),
            }
        })
        .collect();
    let route = NodeRoute {
        reticulum_x25519_pubkey: keys.reticulum_x25519,
        reticulum_ed25519_pubkey: keys.reticulum_ed25519,
        destination_hash: dest,
        app_name: "ciris".to_owned(),
        aspects: vec!["edge".to_owned(), "measure".to_owned()],
        transit_xwing_pubkey: Box::new(stat.public()),
        row_id: RowId(sha(format!("route-row-{name}").as_bytes())),
        statements,
    };
    store.set_node_route(me.clone(), route.clone());
    Spec {
        name,
        me,
        kid: sha(format!("id:{name}").as_bytes()),
        dest,
        seed,
        store,
        layer: crate::mesh::link::mem::MemNet::new(1).node_with_keys([n; 16], keys),
        route,
    }
}

/// Alice and bob in a call, each reaching the other. `uplink` is what alice
/// was told her uplink takes. With `shaped` both offer shaping, as shipped
/// nodes do: the identity link is shaped, the two agree to carry bulk rows
/// on the media link, and a file's pieces then go on that link, the one the
/// call's pictures are on. Without it a file goes on the identity link.
async fn real_call(uplink: Option<u64>, shaped: bool, keep: bool) -> Real {
    let lo = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let (bob_layer, port, bob_dir) = loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir = tempfile::tempdir().unwrap();
        let mut c = rns_config(dir.path());
        c.listen = vec![lo(port)];
        if let Ok(l) = RnsLink::new(c).await {
            break (l, port, dir);
        }
    };
    let alice_dir = tempfile::tempdir().unwrap();
    let mut c = rns_config(alice_dir.path());
    c.bootstrap = vec![lo(port)];
    let alice_layer = RnsLink::new(c).await.unwrap();
    let layers = vec![Arc::new(alice_layer), Arc::new(bob_layer)];

    let names = ["alice", "bob"];
    let people: Vec<Person> = names
        .iter()
        .zip(&layers)
        .enumerate()
        .map(|(i, (name, layer))| Person {
            s: real_spec(name, layer, 0xA0 + u8::try_from(i).unwrap()),
            table: Arc::new(Table {
                verdicts: StdMutex::new(HashMap::new()),
                no_read: AtomicBool::new(false),
            }),
        })
        .collect();
    learn(&people[0].s, &people[1].s);
    learn(&people[1].s, &people[0].s);
    for p in &people {
        for q in &people {
            if p.s.me != q.s.me {
                p.s.store
                    .set_may_show(q.s.me.clone(), crate::store_port::MayShow::Yes);
            }
            p.table.set(
                &q.s.me,
                MemberVerdict::Member {
                    key: composite(q.s.name)
                        .public_key()
                        .as_bytes()
                        .as_slice()
                        .to_vec(),
                    roster_version: 1,
                },
            );
        }
    }
    let devices: Vec<&str> = people.iter().map(|p| &*p.s.me.0).collect();
    let hub = GroupHub::founded_with(&devices);
    let clock = Arc::new(TokioClock::new(1_700_000_000_000));
    let mut meshes = Vec::new();
    let mut kept = None;
    for (i, p) in people.iter().enumerate() {
        let layer: Arc<dyn LinkLayer> = layers[i].clone();
        let dial = if i == 0 {
            vec![people[1].s.dest]
        } else {
            vec![]
        };
        let mut cfg = super::super::config_scaled(&p.s, layer, dial, 1);
        // The real layer learns a path from an announce.
        cfg.dialer.announce_every_ms = 500;
        cfg.own_kid = crate::store_port::peer_thumbprint(&p.s.me).unwrap();
        cfg.wire.bulk_repl = true;
        cfg.wire.row_facts = true;
        cfg.wire.blob = Some(BlobWireConfig::default());
        if i == 0 {
            cfg.wire.uplink_bps = uplink;
        }
        if shaped {
            cfg.shaping = super::super::shaping_on();
        }
        // Alice's keeper, over a store in memory.
        let keeper = (keep && i == 0).then(|| {
            let (store, head_signer) = kept_pair();
            let (keeper, _) = Keeper::start(store.clone(), head_signer, QUEUE_ITEMS);
            kept = Some(store);
            Arc::new(keeper) as Arc<dyn crate::call::keeper::Keep>
        });
        cfg.wire.call = Some(CallWireConfig {
            me: p.s.me.clone(),
            members: p.table.clone(),
            signer: Arc::new(composite(p.s.name)),
            clock: clock.clone(),
            seed: Some(u64::try_from(i).unwrap() + 1),
            groups: Some(hub.node(&p.s.me.0)),
            keeper,
        });
        meshes.push(Mesh::start(cfg).await.unwrap());
    }
    until("attributed over the real layer", 60, || async {
        meshes[0].knows_peer(&people[1].s.me) && meshes[1].knows_peer(&people[0].s.me)
    })
    .await;
    if shaped {
        until("the two carry bulk rows on the media link", 60, || async {
            meshes[0].sh.bulk.is_up(&people[1].s.me) && meshes[1].sh.bulk.is_up(&people[0].s.me)
        })
        .await;
    }
    for (i, m) in meshes.iter().enumerate() {
        let joined = m.call().unwrap().join(join_spec(&people, i, &[0, 1]));
        assert_eq!(joined.await.unwrap(), JoinOutcome::Started);
    }
    for (i, m) in meshes.iter().enumerate() {
        let other = &people[1 - i].s.me;
        until("the call reaches the other", 60, || async {
            m.call()
                .unwrap()
                .call_reach()
                .await
                .is_ok_and(|r| r.contains(other))
        })
        .await;
    }
    Real {
        clock,
        people,
        meshes,
        kept,
        _hub: hub,
        _layers: layers,
        _dirs: vec![alice_dir, bob_dir],
    }
}

/// What one run read.
#[derive(Debug)]
struct Read {
    /// The pictures of the span, at the viewer.
    span: PictureSpan,
    /// Pictures alice showed in the span.
    shown: u32,
    /// Streams alice gave up, of all she opened.
    given_up: u64,
    /// Sound frames said and heard in the span, and the longest bob waited
    /// from one to the next (ms).
    said: u32,
    heard: u32,
    sound_gap_ms: u64,
    /// Sound that went ahead at the link.
    sound_first: u64,
    /// A file's pieces go on the media link, where the pictures are.
    same_link: bool,
    /// Files that arrived whole in the span, their bytes, and the pieces
    /// alice put on streams.
    files: u32,
    file_bytes: u64,
    file_pieces: u64,
    file_streams: u64,
    /// Pictures alice showed since she published, the warm-up too.
    shown_in_all: u32,
    /// What alice kept of her pictures, read back from her store.
    kept: Option<KeptBack>,
}

/// A kept stream of pictures, read back.
#[derive(Debug)]
struct KeptBack {
    /// Units read.
    units: u64,
    /// Whole pictures read back, each of the length and with the bytes it
    /// was shown with.
    pictures: u64,
    /// Heads compared with the stored units.
    heads: u64,
    /// The stream is sealed at this size.
    sealed: Option<u64>,
    /// What the keeper told alice of her streams that is not "kept".
    stopped: u64,
}

/// The bytes of file `n`: every chunk differs from every other file's.
fn file_bytes(n: u32, len: u32) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i.wrapping_mul(7) + i / 251 + n.wrapping_mul(13)) % 251).unwrap())
        .collect()
}

/// Bob pulls file after file from alice until `stop` is set. The files that
/// arrived whole, and their bytes.
async fn files_until(r: &Real, stop: &AtomicBool, len: u32) -> (u32, u64) {
    let (alice, bob) = (&r.people[0].s, &r.people[1].s);
    let (mut files, mut bytes_moved) = (0u32, 0u64);
    let mut n = 0u32;
    while !stop.load(Ordering::Relaxed) {
        n += 1;
        let bytes = file_bytes(n, len);
        r.meshes[0]
            .blobs()
            .expect("the blob plane is on")
            .publish(b"measure".to_vec(), bytes.len() as u64, &bytes[..])
            .await
            .expect("it publishes");
        let chunks: Vec<Arc<[u8]>> = bytes.chunks(256 * 1024).map(Arc::from).collect();
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id[4] = 0xF1;
        let row = RowId(id);
        alice
            .store
            .set_blob_row(row, &chunks, Audience::Everyone, false);
        bob.store
            .set_blob_row(row, &chunks, Audience::Everyone, false);
        bob.store
            .set_holders(row, Holders::Peers(vec![alice.me.clone()]));
        r.meshes[1].store_changed();
        let pull = r.meshes[1]
            .blobs()
            .unwrap()
            .pull(row, None)
            .await
            .expect("the pull starts");
        let done = pull.done();
        tokio::pin!(done);
        let end = loop {
            tokio::select! {
                end = &mut done => break Some(end),
                () = tokio::time::sleep(Duration::from_millis(100)) => {
                    if stop.load(Ordering::Relaxed) {
                        break None;
                    }
                }
            }
        };
        match end {
            Some(PullEnd::Complete { .. }) => {
                files += 1;
                bytes_moved += bytes.len() as u64;
            }
            Some(other) => panic!("a file's pull ended {other:?}"),
            None => {}
        }
    }
    (files, bytes_moved)
}

/// Alice shows a picture of `picture` bytes every 40 ms and says a sound
/// frame every 20 ms for `secs`; bob looks at her. The sound and the
/// pictures are read off at bob.
async fn show_and_say(
    r: &Real,
    sound: StreamId,
    video: StreamId,
    picture: u32,
    secs: u64,
    stop: &AtomicBool,
) -> (u32, u32, u32, u64) {
    let (alice, bob) = (r.meshes[0].call().unwrap(), r.meshes[1].call().unwrap());
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut shown, mut said, mut heard_n) = (0u32, 0u32, 0u32);
    let (mut last, mut gap) = (Instant::now(), 0u64);
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut n = 0u32;
    while Instant::now() < end {
        tick.tick().await;
        n += 1;
        let frame = |codec, bytes| MediaFrame {
            codec,
            layer: Layer::BASE,
            bytes,
            capture_ms: r.clock.now_ms(),
        };
        if alice
            .push_media(
                sound,
                frame(CodecClass::Opaque, format!("s-{n:0>60}").into_bytes()),
            )
            .is_ok()
        {
            said += 1;
        }
        if n.is_multiple_of(2) {
            let bytes = (0..picture).map(|b| ((b + n) % 251) as u8).collect();
            if alice
                .push_media(video, frame(CodecClass::TemporalLayered, bytes))
                .is_ok()
            {
                shown += 1;
            }
        }
        // What bob was handed since the last tick.
        while let Ok(Some(f)) =
            tokio::time::timeout(Duration::from_millis(1), bob.next_call_frame()).await
        {
            if f.stream == sound {
                heard_n += 1;
                let now = Instant::now();
                gap = gap.max(u64::try_from((now - last).as_millis()).unwrap_or(u64::MAX));
                last = now;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    (shown, said, heard_n, gap)
}

/// One run: a call of `secs`, with pictures of `picture` bytes, alice told
/// `uplink`, and files of `file` bytes moving beside it when it is `Some`.
async fn run(
    uplink: Option<u64>,
    file: Option<u32>,
    shaped: bool,
    picture: u32,
    secs: u64,
    keep: bool,
) -> Read {
    let r = Arc::new(real_call(uplink, shaped, keep).await);
    let (alice, bob) = (r.meshes[0].call().unwrap(), r.meshes[1].call().unwrap());
    let (sound_codecs, video_codecs) = (
        CodecMap::new([CodecToken::Opus]).unwrap(),
        CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap(),
    );
    let (sound, video) = if keep {
        (
            alice
                .publish_track_kept(sound_codecs, Framing::None, StreamKind::Media)
                .await
                .unwrap(),
            alice
                .publish_track_kept(video_codecs, Framing::Fragments, StreamKind::Media)
                .await
                .unwrap(),
        )
    } else {
        (
            alice
                .publish_track(sound_codecs, Framing::None, StreamKind::Media)
                .await
                .unwrap(),
            alice
                .publish_track(video_codecs, Framing::Fragments, StreamKind::Media)
                .await
                .unwrap(),
        )
    };
    // Until pictures cross as streams: both ends have said what they read.
    let warm = AtomicBool::new(false);
    let mut shown_in_all = 0;
    for _ in 0..30 {
        shown_in_all += show_and_say(&r, sound, video, picture, 1, &warm).await.0;
        if bob.count(TOKEN_IN_WHOLE) >= 5 {
            break;
        }
    }
    assert!(
        bob.count(TOKEN_IN_WHOLE) >= 5,
        "pictures cross as streams over the real layer\nalice {:?}\nbob {:?}",
        r.meshes[0].metrics_totals(),
        r.meshes[1].metrics_totals()
    );
    let _ = bob.look_at_track(video, true);

    let pieces = |m: &MeshHandle, token: &str| m.metrics_totals().get(token).copied().unwrap_or(0);
    let (pieces_before, streams_before) = (
        pieces(&r.meshes[0], STREAM_PIECE_OUT),
        pieces(&r.meshes[0], STREAM_OPENED),
    );
    let (given_before, first_before) = (
        alice.count(TOKEN_OUT_GIVEN_UP),
        alice.count("call_sound_first"),
    );
    let from = r.clock.now_ms();
    let stop = Arc::new(AtomicBool::new(false));
    // On a task of its own: publishing a file hashes it, and that is not to
    // hold up the clock the sound is said and heard by.
    let moving = file.map(|len| {
        let (r, stop) = (Arc::clone(&r), Arc::clone(&stop));
        tokio::spawn(async move { files_until(&r, &stop, len).await })
    });
    let (shown, said, heard, sound_gap_ms) =
        show_and_say(&r, sound, video, picture, secs, &stop).await;
    let (files, file_bytes) = match moving {
        Some(task) => task.await.expect("the file task ends"),
        None => (0, 0),
    };
    // The last pictures are on their way still.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let now = r.clock.now_ms();
    let kept = match &r.kept {
        Some(store) => Some(kept_back(&r, store, sound, video, picture).await),
        None => None,
    };
    let read = Read {
        span: bob.picture_times().over(now, now - from),
        shown,
        given_up: alice.count(TOKEN_OUT_GIVEN_UP) - given_before,
        said,
        heard,
        sound_gap_ms,
        sound_first: alice.count("call_sound_first") - first_before,
        same_link: r.meshes[0].sh.bulk.is_up(&r.people[1].s.me),
        files,
        file_bytes,
        file_pieces: pieces(&r.meshes[0], STREAM_PIECE_OUT) - pieces_before,
        file_streams: pieces(&r.meshes[0], STREAM_OPENED) - streams_before,
        shown_in_all: shown_in_all + shown,
        kept,
    };
    assert!(alice.count(TOKEN_OUT_OPENED) >= alice.count(TOKEN_OUT_WHOLE));
    assert_eq!(
        bob.count(TOKEN_IN_LOST),
        u64::try_from(bob.picture_times().over(now, u64::MAX).lost).unwrap()
    );
    let Ok(r) = Arc::try_unwrap(r) else {
        panic!("the file task has ended and holds nothing");
    };
    for m in r.meshes {
        m.shutdown(Duration::from_secs(2)).await;
    }
    read
}

/// End alice's kept streams and read her pictures back from her store: each
/// whole, of the length and with the bytes it was shown with.
async fn kept_back(
    r: &Real,
    store: &Arc<MemKept>,
    sound: StreamId,
    video: StreamId,
    picture: u32,
) -> KeptBack {
    let alice = r.meshes[0].call().unwrap();
    alice.unpublish_track(video).unwrap();
    alice.unpublish_track(sound).unwrap();
    until("alice's keeper sealed her pictures", 30, || async {
        store
            .stream(&video)
            .is_some_and(|s| s.heads.iter().any(|h| h.0.sealed))
    })
    .await;
    let me = &r.people[0].s;
    let reader = Reader::new(
        join_spec(&r.people, 0, &[0, 1]).room,
        video,
        me.me.clone(),
        composite(me.name).public_key(),
    );
    let mut pictures = 0;
    let want = usize::try_from(picture).unwrap();
    let sum = read_kept(&**store, reader, |f| {
        // Picture `n` is the bytes `(b + n) % 251`.
        let first = u32::from(f.bytes.first().copied().unwrap_or(0));
        let whole = f.bytes.len() == want
            && f.bytes
                .iter()
                .zip(0u32..)
                .all(|(got, b)| u32::from(*got) == (b + first) % 251);
        assert!(whole, "a picture read back is the picture shown");
        pictures += 1;
    })
    .await
    .expect("alice's kept pictures read back");
    assert!(sum.refused.is_empty(), "{:?}", sum.refused);
    KeptBack {
        units: sum.units,
        pictures,
        heads: sum.heads,
        sealed: sum.sealed,
        stopped: alice.count("call_keeping_fell_behind")
            + alice.count("call_keeping_store_failed")
            + alice.count("call_keeping_out_of_step"),
    }
}

fn line(what: &str, r: &Read) -> String {
    let kept = r.kept.as_ref().map_or_else(String::new, |k| {
        format!(
            " | kept {} pictures of {} shown in {} units, {} heads, sealed {}",
            k.pictures,
            r.shown_in_all,
            k.units,
            k.heads,
            k.sealed.is_some()
        )
    });
    let told = format!(
        "{what:<40} pictures {:>4} whole of {:>4} shown, {:>3} lost, {:>3} given up | \
         longest {:>5} ms, half within {:>4} ms | sound {:>4} of {:>4}, longest wait {:>4} ms, \
         {:>4} ahead | files {:>3}, {:>6} kB, {:>5} pieces on {:>3} streams",
        r.span.whole,
        r.shown,
        r.span.lost,
        r.given_up,
        r.span.longest_ms,
        r.span.middle_ms,
        r.heard,
        r.said,
        r.sound_gap_ms,
        r.sound_first,
        r.files,
        r.file_bytes / 1_000,
        r.file_pieces,
        r.file_streams,
    );
    told + &kept
}

/// Would catch a call whose pictures do not cross the real link layer as
/// sealed streams, and a file beside it that stops them or is stopped by
/// them. Five seconds of pictures and sound from alice to bob over
/// Reticulum on loopback while bob pulls files from her: the pictures arrive
/// whole, each within a second, the sound is heard, and a file arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_pictures_cross_the_real_layer_whole_beside_a_file() {
    let r = run(None, Some(1_000_000), false, 20_000, 5, false).await;
    let told = line("5 s beside files, no rate", &r);
    assert!(!r.same_link, "{told}");
    assert!(r.span.whole >= 60, "{told}");
    assert_eq!(r.span.lost, 0, "{told}");
    assert!(r.span.longest_ms < 1_000, "{told}");
    assert!(r.heard >= 125, "{told}");
    assert!(r.files >= 1 && r.file_pieces > 0, "{told}");
}

/// Would catch keeping that gets in the call's way over the real link layer,
/// and a kept stream of pictures that does not read back. Five seconds of
/// pictures and sound from alice to bob over Reticulum on loopback, alice
/// keeping both: the pictures arrive whole, each within a second, as they do
/// unkept; the keeper never fell behind; and every picture alice showed
/// reads back from her store, whole and with its bytes, under a sealing head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_pictures_kept_cross_the_real_layer_whole_and_read_back() {
    let r = run(None, None, false, 20_000, 5, true).await;
    let told = line("5 s alone, no rate, kept", &r);
    assert!(r.span.whole >= 60, "{told}");
    assert_eq!(r.span.lost, 0, "{told}");
    assert!(r.span.longest_ms < 1_000, "{told}");
    assert!(r.heard >= 125, "{told}");
    let kept = r.kept.as_ref().expect("alice kept");
    assert_eq!(kept.stopped, 0, "{told}");
    assert_eq!(kept.pictures, u64::from(r.shown_in_all), "{told}");
    assert!(kept.units >= kept.pictures * 3, "{told}");
    assert!(kept.sealed == Some(kept.units), "{told}");
}

/// The check for keeping: the same call for a minute (`MEASURE_SECS` to
/// change it) kept and not, alone and beside a file, one line each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, five minutes long: run it by name"]
async fn node_measure_each_picture_until_it_is_whole_kept_and_not() {
    let secs = std::env::var("MEASURE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let file = Some(4_000_000);
    let cases: [(&str, Option<u32>, bool); 4] = [
        ("alone, no rate", None, false),
        ("alone, no rate, kept", None, true),
        ("file on another link, no rate", file, false),
        ("file on another link, no rate, kept", file, true),
    ];
    let mut told = Vec::new();
    for (what, file, keep) in cases {
        let r = run(None, file, false, 20_000, secs, keep).await;
        if let Some(k) = &r.kept {
            assert_eq!(k.stopped, 0, "{what}: the keeper kept up");
        }
        told.push(line(what, &r));
        println!("{}", told.last().unwrap());
    }
    println!("\n{secs} s each:\n{}", told.join("\n"));
}

/// The check: each case for a minute (`MEASURE_SECS` to change it), and what
/// the viewer saw, one line each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, ten minutes long: run it by name"]
async fn node_measure_each_picture_until_it_is_whole_alone_and_beside_a_file() {
    let secs = std::env::var("MEASURE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    // Pictures of 20 kB, 25 a second: 4 Mbit/s. The rate leaves as much
    // again, for the file.
    let rate = 8_000_000;
    let file = Some(4_000_000);
    // "Shaped": both offer shaping, as shipped nodes do. The identity link
    // then carries cells at its own pace, which a rate has to carry too, so
    // the file on the same link is held against a call alone on shaped nodes.
    let cases: [(&str, Option<u64>, Option<u32>, bool); 8] = [
        ("alone, no rate", None, None, false),
        ("file on another link, no rate", None, file, false),
        ("shaped: alone, no rate", None, None, true),
        ("shaped: file on the same link, no rate", None, file, true),
        ("alone, 8 Mbit/s", Some(rate), None, false),
        ("file on another link, 8 Mbit/s", Some(rate), file, false),
        ("shaped: alone, 8 Mbit/s", Some(rate), None, true),
        (
            "shaped: file on the same link, 8 Mbit/s",
            Some(rate),
            file,
            true,
        ),
    ];
    let mut told = Vec::new();
    for (what, uplink, file, shaped) in cases {
        let r = run(uplink, file, shaped, 20_000, secs, false).await;
        assert_eq!(r.same_link, shaped, "{what}: where the file's pieces go");
        told.push(line(what, &r));
        println!("{}", told.last().unwrap());
    }
    println!("\n{secs} s each:\n{}", told.join("\n"));
}
