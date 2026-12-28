//! Node-level witnesses for a call's pictures as streams of the link: two or
//! three real nodes over `MemNet`, whose streams are reliable and in order as
//! the real layer's. Rank changes nothing in that network; what the nodes ask
//! of it is read at the network.

use super::*;
use crate::call::picture::{RANK_BASE, RANK_LOOKED_AT};
use crate::mesh::node::streams::Streams;
use crate::mesh::wire::call::pictures::{
    TOKEN_IN_LOST, TOKEN_IN_WHOLE, TOKEN_OUT_GIVEN_UP, TOKEN_OUT_OPENED, TOKEN_OUT_WHOLE,
};

/// `i` publishes a track that carries pictures.
async fn publish_pictures(c: &Cast, i: usize) -> StreamId {
    c.meshes[i]
        .call()
        .unwrap()
        .publish_track(
            CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap(),
            Framing::Fragments,
            StreamKind::Media,
        )
        .await
        .unwrap()
}

/// One picture of `len` bytes from `i`, told apart by `n`.
fn show(c: &Cast, i: usize, stream: StreamId, n: u32, len: u32) -> Vec<u8> {
    let bytes: Vec<u8> = (0..len).map(|b| ((b + n) % 251) as u8).collect();
    c.meshes[i]
        .call()
        .unwrap()
        .push_media(
            stream,
            MediaFrame {
                codec: CodecClass::TemporalLayered,
                layer: Layer::BASE,
                bytes: bytes.clone(),
                capture_ms: c.clock.now_ms(),
            },
        )
        .unwrap();
    bytes
}

/// A call between the first `n` of alice, bob and carol, all linked; the
/// nodes in `no_streams` are nodes that read no streams.
async fn call_of(n: usize, no_streams: &[usize]) -> Cast {
    let names = &["alice", "bob", "carol"][..n];
    let prefer: Vec<Option<usize>> = (0..n).map(|i| (i > 0).then_some(0)).collect();
    let all: Vec<usize> = (0..n).collect();
    let off: Vec<&'static str> = no_streams.iter().map(|&i| names[i]).collect();
    let c = cast_tuned(
        names,
        &prefer,
        &[],
        &all,
        &vec![true; n],
        false,
        &[],
        &[],
        None,
        false,
        |_, people, cfg| {
            let me = &cfg.wire.call.as_ref().unwrap().me;
            let name = people.iter().find(|p| &p.s.me == me).unwrap().s.name;
            if off.contains(&name) {
                cfg.wire.streams = Streams::Off;
            }
        },
    )
    .await;
    let pairs: Vec<(usize, usize)> = (1..n).map(|i| (0, i)).collect();
    attributed(&c, &pairs).await;
    for i in 0..n {
        let joined = c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &all));
        assert_eq!(joined.await.unwrap(), JoinOutcome::Started);
    }
    for &(a, b) in &pairs {
        reaches(&c, a, b).await;
        reaches(&c, b, a).await;
    }
    c
}

/// Show a picture of 20 kB from `from` every 40 ms until `to` was handed
/// `want` of them, or `secs` pass. What was sent and what was handed over.
async fn show_until(
    c: &Cast,
    from: usize,
    stream: StreamId,
    to: usize,
    want: usize,
    secs: u64,
) -> (Vec<Vec<u8>>, Vec<ReceivedFrame>) {
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    let mut n = 0u32;
    while got.len() < want && Instant::now() < end {
        sent.push(show(c, from, stream, n, 20_000));
        n += 1;
        let heard = heard(c, to, Duration::from_millis(40)).await;
        got.extend(heard.into_iter().filter(|f| f.stream == stream));
    }
    (sent, got)
}

/// Would catch a node that says it reads pictures as streams and does not,
/// a picture that is not whole when its stream ends, and a picture's time
/// that is not kept. Alice shows bob pictures of 20 kB, three chunks each.
/// They cross as streams of the media link: alice opens one for each and
/// ends each whole, bob reads each to its end, is handed every picture as it
/// was sent, and holds for each the time from its capture until it was whole.
/// Sound beside them is heard and opens no stream.
#[tokio::test(start_paused = true)]
async fn node_pictures_cross_as_streams_whole_and_the_time_of_each_is_kept() {
    let c = call_of(2, &[]).await;
    let (alice, bob) = (c.meshes[0].call().unwrap(), c.meshes[1].call().unwrap());
    let sound = publish(&c, 0).await;
    let video = publish_pictures(&c, 0).await;
    // Before any picture: the two ends have said what they read.
    let said = talk_until(&c, 0, sound, 1, 3, 60, |f| f.stream == sound).await;
    assert!(said.len() >= 3, "bob hears alice");
    let before = c.net.streams_opened(c.people[0].s.dest);

    let (sent, got) = show_until(&c, 0, video, 1, 30, 60).await;
    assert!(got.len() >= 30, "bob was handed {} pictures", got.len());
    for f in &got {
        assert!(
            sent.contains(&f.bytes),
            "a picture bob shows is one alice sent"
        );
    }
    let whole_out = alice.count(TOKEN_OUT_WHOLE);
    assert!(whole_out >= 30, "alice ended {whole_out} streams whole");
    assert!(alice.count(TOKEN_OUT_OPENED) >= whole_out);
    assert_eq!(alice.count(TOKEN_OUT_GIVEN_UP), 0);
    assert!(
        alice.count("call_picture_chunk_out") >= 90,
        "three chunks each"
    );
    assert_eq!(alice.count("call_picture_chunk_not_taken"), 0);
    let opened = c.net.streams_opened(c.people[0].s.dest) - before;
    assert!(opened >= 30, "one stream for each picture: {opened}");
    assert!(bob.count(TOKEN_IN_WHOLE) >= 30);
    assert_eq!(bob.count(TOKEN_IN_LOST), 0);
    assert_eq!(bob.count("call_picture_not_read"), 0);

    let span = bob.picture_times().over(c.clock.now_ms(), 60_000);
    assert!(span.whole >= 30 && span.lost == 0, "{span:?}");
    // The network takes a few ms at most; a second would be a picture that
    // waited for something.
    assert!(
        span.longest_ms < 1_000 && span.middle_ms <= span.longest_ms,
        "{span:?}"
    );

    // Sound goes on beside the pictures and opens no stream.
    let at = c.net.streams_opened(c.people[0].s.dest);
    let more = talk_until(&c, 0, sound, 1, 5, 60, |f| f.stream == sound).await;
    assert!(more.len() >= 5);
    assert_eq!(c.net.streams_opened(c.people[0].s.dest), at);
    stop(c).await;
}

/// Would catch a picture opened as a stream to a node that reads none: a node
/// of 47.10.0 takes the stream and reads nothing, and the viewer sees no
/// picture and no error. Bob reads no streams. Alice's pictures reach him
/// whole, as datagrams, and alice opens no stream at all.
#[tokio::test(start_paused = true)]
async fn node_a_peer_that_reads_no_streams_gets_its_pictures_as_datagrams() {
    let c = call_of(2, &[1]).await;
    let alice = c.meshes[0].call().unwrap();
    let video = publish_pictures(&c, 0).await;
    let (sent, got) = show_until(&c, 0, video, 1, 30, 90).await;
    assert!(got.len() >= 30, "bob was handed {} pictures", got.len());
    for f in &got {
        assert!(sent.contains(&f.bytes));
    }
    assert_eq!(c.net.streams_opened(c.people[0].s.dest), 0);
    assert_eq!(alice.count(TOKEN_OUT_OPENED), 0);
    assert_eq!(alice.count("call_picture_chunk_out"), 0);
    // And the other way: bob opens none toward alice, who does read them.
    let back = publish_pictures(&c, 1).await;
    let (_, got) = show_until(&c, 1, back, 0, 10, 90).await;
    assert!(got.len() >= 10, "alice was handed {}", got.len());
    assert_eq!(c.net.streams_opened(c.people[1].s.dest), 0);
    stop(c).await;
}

/// Would catch a look that stays in the app: the host says whom the viewer
/// looks at, and the node the pictures come from must open their streams at
/// the first rank from then on. Bob looks at nobody: alice's pictures go out
/// at the rank of a base layer. Bob looks at alice: they go out at the first
/// rank. He looks away: they go back.
#[tokio::test(start_paused = true)]
async fn node_the_viewers_look_changes_the_rank_the_source_asks_of_the_link() {
    let c = call_of(2, &[]).await;
    let bob = c.meshes[1].call().unwrap();
    let video = publish_pictures(&c, 0).await;
    let a = c.people[0].s.dest;
    let newest = |n: usize| {
        let r = c.net.stream_ranks(a);
        r[r.len().saturating_sub(n)..].to_vec()
    };
    let (_, got) = show_until(&c, 0, video, 1, 10, 60).await;
    assert!(got.len() >= 10);
    assert_eq!(newest(5), vec![RANK_BASE; 5], "nobody looks");

    bob.look_at_track(video, true).unwrap();
    until("alice ranks them first", 30, || async {
        show(&c, 0, video, 1_000, 20_000);
        tokio::time::sleep(Duration::from_millis(40)).await;
        newest(5) == vec![RANK_LOOKED_AT; 5]
    })
    .await;

    bob.look_at_track(video, false).unwrap();
    until("alice ranks them as the others again", 30, || async {
        show(&c, 0, video, 2_000, 20_000);
        tokio::time::sleep(Duration::from_millis(40)).await;
        newest(5) == vec![RANK_BASE; 5]
    })
    .await;
    stop(c).await;
}

/// Would catch a tree that carries streams over one link only: carol is
/// linked to bob alone, so alice's pictures reach her through him, who passes
/// each chunk on as it is checked. Bob opens streams of his own toward carol,
/// and carol is handed the pictures whole.
#[tokio::test(start_paused = true)]
async fn node_the_one_between_passes_pictures_on_as_streams_of_its_own() {
    let c = cast(
        &["alice", "bob", "carol"],
        &[Some(1), None, Some(1)],
        &[(0, 2)],
        &[0, 1, 2],
        &[true, true, true],
    )
    .await;
    attributed(&c, &[(0, 1), (1, 2)]).await;
    for i in 0..3 {
        let joined = c.meshes[i]
            .call()
            .unwrap()
            .join(join_spec(&c.people, i, &[0, 1, 2]));
        assert_eq!(joined.await.unwrap(), JoinOutcome::Started);
    }
    reaches(&c, 0, 1).await;
    reaches(&c, 2, 1).await;
    let video = publish_pictures(&c, 0).await;
    let (sent, got) = show_until(&c, 0, video, 2, 20, 120).await;
    assert!(got.len() >= 20, "carol was handed {} pictures", got.len());
    for f in &got {
        assert!(sent.contains(&f.bytes));
    }
    let bob = c.meshes[1].call().unwrap();
    assert!(
        bob.count(TOKEN_OUT_WHOLE) >= 20,
        "bob passed them on as streams"
    );
    assert!(c.net.streams_opened(c.people[1].s.dest) >= 20);
    assert!(c.meshes[2].call().unwrap().count(TOKEN_IN_WHOLE) >= 20);
    stop(c).await;
}

/// A stream opened on alice's media link to bob around the call, as a member
/// with a changed program would: `meta` as its name, `unit` as its one chunk.
/// What the writer is told when bob ends it.
async fn forged(c: &Cast, meta: &[u8], unit: &[u8]) -> crate::mesh::streams::StreamSendError {
    let link = {
        let table = c.meshes[0].sh.media.lock().unwrap();
        table.link_to(&c.people[1].s.dest).expect("a media link")
    };
    let port = c.meshes[0].sh.call_stream_port(link).expect("its port");
    port.set_peer_reads();
    let mut out = port
        .open(meta, crate::mesh::link::StreamOptions::default())
        .await
        .unwrap();
    for _ in 0..2_000 {
        match out.write(unit, false).await {
            Ok(()) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(e) => return e,
        }
    }
    panic!("bob never ended the stream");
}

fn given_up(code: u32) -> crate::mesh::streams::StreamSendError {
    crate::mesh::streams::StreamSendError::Carrier(crate::mesh::link::StreamError::GivenUp(code))
}

/// Would catch a reader that trusts a stream's name: a member's node could
/// open a stream named as one picture and fill it with chunks of another, or
/// name no picture at all, or send pictures to a node that is in no call. Each
/// is refused by its name, the writer is told, the link lives and the call's
/// own pictures go on crossing it.
#[tokio::test(start_paused = true)]
async fn node_a_picture_stream_that_is_not_what_it_says_is_refused_and_the_link_lives() {
    use crate::call::picture::{
        chunk_for_tests, PictureKey, PICTURE_META, REFUSED_NO_CALL, REFUSED_OTHER,
    };
    use crate::mesh::wire::call::pictures::{TOKEN_IN_NO_CALL, TOKEN_IN_OTHER};
    let c = call_of(2, &[]).await;
    let bob = c.meshes[1].call().unwrap();
    let video = publish_pictures(&c, 0).await;
    let (_, got) = show_until(&c, 0, video, 1, 5, 60).await;
    assert!(got.len() >= 5);

    // Named as one picture, filled with a chunk of another.
    let named = chunk_for_tests([7; 32], Layer::BASE, 50, 0);
    let other = chunk_for_tests([7; 32], Layer::BASE, 51, 1);
    let meta = PictureKey::of_unit(&named).unwrap().meta();
    assert_eq!(forged(&c, &meta, &other).await, given_up(REFUSED_OTHER));
    assert_eq!(bob.count(TOKEN_IN_OTHER), 1);

    // Named as a picture's stream, and no picture's name follows.
    let mut short = PICTURE_META.to_vec();
    short.extend_from_slice(&[0; 9]);
    assert_eq!(forged(&c, &short, &named).await, given_up(REFUSED_OTHER));
    assert_eq!(bob.count(TOKEN_IN_OTHER), 2);

    // The link lives and the call's pictures cross it.
    let lost = bob.count(TOKEN_IN_LOST);
    let (_, got) = show_until(&c, 0, video, 1, 5, 60).await;
    assert!(got.len() >= 5, "pictures cross after the refusals");
    assert_eq!(bob.count(TOKEN_IN_LOST), lost);
    assert_eq!(c.meshes[0].media_links(), 1);

    // Bob leaves the call; the media link is held a while longer.
    bob.end_call().unwrap();
    until("bob is in no call", 30, || async {
        bob.call_reach().await.is_err()
    })
    .await;
    assert_eq!(c.meshes[0].media_links(), 1, "the link is still held");
    assert_eq!(forged(&c, &meta, &named).await, given_up(REFUSED_NO_CALL));
    assert_eq!(bob.count(TOKEN_IN_NO_CALL), 1);
    stop(c).await;
}

/// Would catch sound sent ahead at the link while pictures are still
/// datagrams on it: the far end takes datagrams by the numbers the link gave
/// them, and a picture's datagram that many sounds have passed arrives too
/// far behind and is refused. Between two nodes that read pictures as streams
/// the sound is handed to the link as sound, once the two have said so.
/// Toward a node that reads no streams nothing is, in either direction, and
/// the sound is heard all the same.
#[tokio::test(start_paused = true)]
async fn node_sound_goes_ahead_at_the_link_only_where_pictures_go_as_streams() {
    let c = call_of(2, &[]).await;
    let alice = c.meshes[0].call().unwrap();
    let sound = publish(&c, 0).await;
    let got = talk_until(&c, 0, sound, 1, 40, 60, |f| f.stream == sound).await;
    assert!(got.len() >= 40, "bob hears alice");
    let stats = c.net.datagram_stats(c.people[0].s.dest);
    assert!(stats.sound >= 30, "handed over as sound: {stats:?}");
    assert_eq!(alice.count("call_sound_first"), stats.sound);
    // Pictures beside it change nothing: they are not datagrams here.
    let video = publish_pictures(&c, 0).await;
    let (_, shown) = show_until(&c, 0, video, 1, 10, 60).await;
    assert!(shown.len() >= 10);
    let after = c.net.datagram_stats(c.people[0].s.dest);
    let more = talk_until(&c, 0, sound, 1, 10, 60, |f| f.stream == sound).await;
    assert!(more.len() >= 10);
    let last = c.net.datagram_stats(c.people[0].s.dest);
    assert_eq!(
        last.sent - after.sent,
        last.sound - after.sound,
        "every datagram alice sends now is sound"
    );
    stop(c).await;

    let c = call_of(2, &[1]).await;
    let (sa, sb) = (publish(&c, 0).await, publish(&c, 1).await);
    let got = talk_until(&c, 0, sa, 1, 20, 60, |f| f.stream == sa).await;
    assert!(got.len() >= 20, "bob hears alice");
    let got = talk_until(&c, 1, sb, 0, 20, 60, |f| f.stream == sb).await;
    assert!(got.len() >= 20, "alice hears bob");
    for i in 0..2 {
        assert_eq!(c.net.datagram_stats(c.people[i].s.dest).sound, 0);
        assert_eq!(c.meshes[i].call().unwrap().count("call_sound_first"), 0);
    }
    stop(c).await;
}
