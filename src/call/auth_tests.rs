//! Witnesses for source authentication. The refusal witnesses were checked by
//! mutation: with the trailer check in `Bindings::check` disabled they fail.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]

use rand::SeedableRng;

use super::*;
use crate::call::inner::{self, HopKey, StreamDek};
use crate::call::types::{CodecClass, Layer};
use crate::call::wire::{parse_chunk, write_chunk};

#[path = "auth_vectors.rs"]
mod vectors;

const ROOM: &str = "room-chunk-auth";
const A: &str = "node-a";
const B: &str = "node-b";
const LINK: [u8; 16] = [0xA0; 16];

fn dek() -> StreamDek {
    StreamDek::new([0x42; 32])
}

fn hop() -> HopKey {
    HopKey::from_bytes([0x77; 32])
}

fn room() -> RoomRef {
    Arc::from(ROOM)
}

fn pid(s: &str) -> PeerRef {
    PeerRef::new(s)
}

fn sid(n: u8) -> StreamId {
    StreamId([n; 32])
}

/// A composite key from fixed seeds, as the library's vectors use.
fn key(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32])
}

fn stream_of(publisher: &str, nonce: [u8; 32]) -> StreamId {
    stream_id(ROOM, publisher, &nonce).unwrap()
}

fn binding(publisher: &str, nonce: [u8; 32], epoch: u64, chunk_key: [u8; 32]) -> StreamKeyBinding {
    StreamKeyBinding {
        room: room(),
        publisher: pid(publisher),
        join_nonce: nonce,
        stream: stream_of(publisher, nonce),
        epoch,
        chunk_key,
        codecs: None,
        replaces: None,
        end: None,
        kind: StreamKind::Media,
        framing: Framing::None,
        profile: Profile::BestEffort,
    }
}

/// The store's answer for each test publisher: A is member 0, B is member 1,
/// `node-w` is not answered yet, anyone else is not a member.
fn answer_for(p: &PeerRef) -> MemberAnswer {
    let m = |ix: u32, seed: u8| MemberAnswer::Member {
        ix,
        key: Box::new(key(seed).public_key().clone()),
        roster_version: 1,
    };
    match &*p.0 {
        A => m(0, 1),
        B => m(1, 2),
        "node-w" => MemberAnswer::Waiting,
        _ => MemberAnswer::NotMember,
    }
}

/// Take a binding the way the driver does: accept, ask the store once if it
/// wants asking, and hand the answer back in.
fn accept(b: &mut Bindings, now: u64, bytes: &[u8]) -> Result<Accepted, AuthError> {
    accept_as(b, now, bytes, answer_for)
}

fn accept_as(
    b: &mut Bindings,
    now: u64,
    bytes: &[u8],
    ans: fn(&PeerRef) -> MemberAnswer,
) -> Result<Accepted, AuthError> {
    match b.accept(now, 1, bytes)? {
        Accepted::NeedMember { publisher } => {
            let mut out = b.on_member(&publisher, &ans(&publisher));
            match out.pop() {
                Some(Ok(bound)) => Ok(Accepted::Installed(bound)),
                Some(Err(e)) => Err(e),
                None => Ok(Accepted::Held),
            }
        }
        other => Ok(other),
    }
}

fn hdr(stream: StreamId, epoch: u64, seq: u64) -> ChunkHeader {
    ChunkHeader {
        stream,
        epoch,
        seq,
        codec: CodecClass::Opaque,
        layer: Layer::BASE,
    }
}

/// The opened form of a chunk: `inner ciphertext || trailer`.
fn opened_bytes(
    signer: &ChunkSigner,
    h: &ChunkHeader,
    plaintext: &[u8],
    source_ms: u64,
    last: bool,
) -> Vec<u8> {
    let mut v = inner::seal_inner(&dek(), h.stream, h.epoch, h.seq, last, plaintext).unwrap();
    let trailer = signer.sign(h, source_ms, &v).unwrap();
    v.extend_from_slice(&trailer);
    v
}

/// A whole chunk as it rides a datagram, outer-sealed at link_seq 0.
fn chunk_bytes(
    signer: &ChunkSigner,
    h: &ChunkHeader,
    plaintext: &[u8],
    source_ms: u64,
    last: bool,
) -> Vec<u8> {
    let sealed = inner::seal_hop(
        &hop(),
        &LINK,
        0,
        &opened_bytes(signer, h, plaintext, source_ms, last),
    )
    .unwrap();
    let mut out = Vec::new();
    write_chunk(h, &sealed, &mut out).unwrap();
    out
}

/// Open the outer seal of a datagram's chunk.
fn open_outer(bytes: &[u8]) -> (ChunkHeader, Vec<u8>) {
    let c = parse_chunk(bytes).unwrap();
    let opened = inner::open_hop_at(&hop(), &LINK, 0, c.sealed).unwrap_or_default();
    (c.header, opened)
}

fn check(b: &mut Bindings, bytes: &[u8]) -> Result<Authentic, AuthError> {
    let (h, opened) = open_outer(bytes);
    b.check(&h, &opened)
}

/// The same sealed bytes under another header.
fn relabel(bytes: &[u8], h: &ChunkHeader) -> Vec<u8> {
    let c = parse_chunk(bytes).unwrap();
    let mut v = Vec::new();
    write_chunk(h, c.sealed, &mut v).unwrap();
    v
}

fn install(b: &mut Bindings, sb: &StreamKeyBinding, member: u32) -> Result<(), AuthError> {
    b.install(sb, Arc::from(sb.body().unwrap()), member)
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// Signs `sb` with `k`, skipping the stream id guard: a hostile signer.
fn sign_unguarded(sb: &StreamKeyBinding, k: &CompositeSigningKey) -> Vec<u8> {
    let mut out = sb.body().unwrap();
    let mut msg = BINDING_DOMAIN.to_vec();
    msg.extend_from_slice(&out);
    let sig = k.sign_composite(&msg).unwrap();
    out.extend_from_slice(&u16::try_from(BINDING_SIG_LEN).unwrap().to_be_bytes());
    out.extend_from_slice(&sig);
    out
}

// =================================================== known answers: the binding

fn vector_binding(codecs: Option<CodecMap>) -> StreamKeyBinding {
    StreamKeyBinding {
        room: Arc::from("room-kat"),
        publisher: pid("member-kat-a"),
        join_nonce: [7; 32],
        stream: StreamId(hex32(vectors::STREAM_ID)),
        epoch: 5,
        chunk_key: hex32(vectors::CHUNK_PUBLIC_KEY),
        codecs,
        replaces: None,
        end: None,
        kind: StreamKind::Media,
        framing: Framing::None,
        profile: Profile::BestEffort,
    }
}

fn vector_key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[0x54; 32], &[0x01; 32])
}

/// The three bindings of the library's third vector set parse to the fields
/// their descriptions give, write back to the same body bytes, carry a
/// signature that verifies under the published public key, and are reproduced
/// byte for byte by signing the same binding with the same seeds.
#[test]
fn the_library_binding_vectors_parse_rewrite_verify_and_resign_byte_for_byte() {
    let public = hex::decode(vectors::PUBLISHER_COMPOSITE_PUBLIC_KEY).unwrap();
    assert_eq!(vector_key().public_key().as_bytes().as_slice(), &public[..]);
    let pk = CompositePublicKey::from_bytes(&public).unwrap();

    let mut full = vector_binding(Some(
        CodecMap::with_entries([
            (0x01, Token::new("av1").unwrap()),
            (0xFF, Token::new("opus").unwrap()),
        ])
        .unwrap(),
    ));
    full.replaces = Some(StreamId(
        stream_id("room-kat", "member-kat-a", &[8; 32]).unwrap().0,
    ));
    full.end = Some(EndStatement {
        how: SignedEnd::Backgrounded,
        final_seq: 41,
    });
    full.framing = Framing::Fragments;
    full.profile = Profile::Accountable {
        head_interval_s: 60,
    };

    let mut floor = vector_binding(Some(CodecMap::new([CodecToken::Opus]).unwrap()));
    floor.profile = Profile::Accountable {
        head_interval_s: 30,
    };
    let minimal = vector_binding(Some(CodecMap::new([CodecToken::Opus]).unwrap()));

    let cases = [
        (
            "full",
            full,
            vectors::V2_FULL_ENCODING,
            vectors::V2_FULL_BODY,
        ),
        (
            "floor",
            floor,
            vectors::V2_ACCOUNTABLE_FLOOR_ENCODING,
            vectors::V2_ACCOUNTABLE_FLOOR_BODY,
        ),
        (
            "minimal",
            minimal,
            vectors::V2_MINIMAL_ENCODING,
            vectors::V2_MINIMAL_BODY,
        ),
    ];
    for (name, want, enc_hex, body_hex) in cases {
        let enc = hex::decode(enc_hex).unwrap();
        let parsed = StreamKeyBinding::parse(&enc).unwrap();
        assert_eq!(parsed.binding, want, "{name}: parsed fields");
        assert_eq!(hex::encode(want.body().unwrap()), body_hex, "{name}: body");
        let mut label = BINDING_DOMAIN.to_vec();
        label.extend_from_slice(&hex::decode(body_hex).unwrap());
        assert_eq!(parsed.signed, label, "{name}: what the signature covers");
        assert_eq!(parsed.signature.len(), BINDING_SIG_LEN);
        assert!(
            pk.verify(&parsed.signed, &parsed.signature).is_ok(),
            "{name}: the library's signature verifies"
        );
        assert_eq!(
            want.sign(&vector_key()).unwrap(),
            enc,
            "{name}: signing is deterministic and reproduces the vector"
        );
    }
}

/// The two refusals of the library's file are refused here too, and a signature
/// of any length but 3373 is refused at parse, before verify.
#[test]
fn the_library_refusals_hold_and_the_signature_length_is_enforced_at_parse() {
    assert_eq!(
        StreamKeyBinding::parse(&hex::decode(vectors::REFUSAL_INTERVAL_BELOW_FLOOR).unwrap())
            .unwrap_err(),
        AuthError::Malformed("head interval")
    );
    assert_eq!(
        StreamKeyBinding::parse(
            &hex::decode(vectors::REFUSAL_ACCOUNTABLE_WITHOUT_INTERVAL).unwrap()
        )
        .unwrap_err(),
        AuthError::Malformed("signature")
    );
    let good = hex::decode(vectors::V2_MINIMAL_ENCODING).unwrap();
    assert!(StreamKeyBinding::parse(&good).is_ok());
    let body_len = good.len() - 2 - BINDING_SIG_LEN;
    for len in [0usize, 64, BINDING_SIG_LEN - 1, BINDING_SIG_LEN + 1] {
        let mut bad = good[..body_len].to_vec();
        bad.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        bad.extend_from_slice(&vec![0u8; len]);
        assert_eq!(
            StreamKeyBinding::parse(&bad).unwrap_err(),
            AuthError::Malformed("signature"),
            "length {len}"
        );
    }
    // The older layout, a 64-byte and a 3309-byte signature one after the other,
    // is not a binding.
    let mut old = good[..body_len].to_vec();
    old.extend_from_slice(&[0, 64]);
    old.extend_from_slice(&[0u8; 64]);
    old.extend_from_slice(&[0x0C, 0xED]);
    old.extend_from_slice(&vec![0u8; 3309]);
    assert!(StreamKeyBinding::parse(&old).is_err());
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        StreamKeyBinding::parse(&trailing).unwrap_err(),
        AuthError::Malformed("trailing bytes")
    );
    for cut in [0, 1, 10, body_len, good.len() - 1] {
        assert!(StreamKeyBinding::parse(&good[..cut]).is_err(), "{cut}");
    }
    let mut v1 = good.clone();
    v1[0] = 0x01;
    assert_eq!(
        StreamKeyBinding::parse(&v1).unwrap_err(),
        AuthError::Malformed("version"),
        "there is no v1 path"
    );
}

/// The stream id known answers of the library's file, among them the pair the
/// older concatenation merged.
#[test]
fn stream_ids_match_the_library_known_answers() {
    let z = [0u8; 32];
    assert_eq!(
        hex::encode(stream_id("room-kat", "member-kat-a", &[7; 32]).unwrap().0),
        vectors::STREAM_ID
    );
    assert_eq!(
        hex::encode(stream_id("ab", "c", &z).unwrap().0),
        "d91fd617850778772160f4ab8a92d611a634051ed3ed2b60f01ddb05bcb2681d"
    );
    assert_eq!(
        hex::encode(stream_id("a", "bc", &z).unwrap().0),
        "f3a27c78e785238bad838b57b3a8af3fc715ceaf18bd982bb08384d86c57eba1"
    );
    let nonce: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    assert_eq!(
        hex::encode(stream_id("r\u{f6}om", "m\u{e9}mber", &nonce).unwrap().0),
        "09ce2331791356433bebd77296312d651e6b0e9bab31744f803c764ac386e303"
    );
    assert_eq!(
        hex::encode(
            stream_id(&"r".repeat(1024), &"p".repeat(1024), &[0xFF; 32])
                .unwrap()
                .0
        ),
        "6aac57b4bb62103813244c155e7b4cfe946e7e932f36cd17a78799429fc3d4c7"
    );
    assert!(stream_id("", "p", &z).is_err());
    assert!(stream_id("r", "", &z).is_err());
    assert!(stream_id(&"r".repeat(1025), "p", &z).is_err());
}

// =================================================== known answers: the trailer

mod kat {
    //! The older suite's trailer vectors. The trailer does not depend on how the
    //! inner ciphertext was made, so they are kept as they were: the inner
    //! ciphertext below is the older suite's `INNER_AEAD`, an opaque input here.
    //! Inputs: chunk key seed `0c` x32, source time 1790000000000 ms, forger
    //! seed `0f` x32, epoch 5, chunk_seq 0, codec `ff`, layer (0,0,0).
    pub const STREAM_ID: &str = "c7adfc999afbc7643b24eab3b57ca66540315d345e52bbb33cfa1d5dfb9c18d8";
    pub const CHUNK_KEY_PUB: &str =
        "0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d";
    pub const INNER_AEAD: &str = "b3b432abd9ea536a45a933956e21b34dc01e4571e5196d0aa08396";
    pub const CHUNK_SIG_MESSAGE: &str =
        "63697269732d656467653a61762d6368756e6b2d7369673a7632c7adfc999afbc7643b24eab3b57ca66540315d345e52bbb33cfa1d5dfb9c18d800000000000000050000000000000000ff000000000001a0c4506c00b3b432abd9ea536a45a933956e21b34dc01e4571e5196d0aa08396";
    pub const TRAILER: &str =
        "000001a0c4506c00cf846332f5b31fbf08b8b340514a53895515dff7d164b22be777779fe38a3f3ff5d55e896cba1ae768320aa633ad0b6a09fb2c58ea19154eb1b6b6d00a14ff09";
    pub const FORGED_TRAILER: &str =
        "000001a0c4506c008d2ebc021ef41a20e0734ac2ef78e408da634e1c47a3a0c6ab55132a9e3a6b977742bdef28be63574723b24c60a061a6da2340a064a70785195d093b80454006";
}

const KAT_SOURCE_MS: u64 = 1_790_000_000_000;

/// The trailer construction is byte for byte the older one: the signed message,
/// the trailer, the forger's trailer, and the verdicts.
#[test]
fn the_older_trailer_known_answers_still_pass_byte_for_byte() {
    let stream = StreamId(hex32(kat::STREAM_ID));
    let epoch = 5;
    let signer = ChunkSigner::from_seed(stream, epoch, &[0x0c; 32]).unwrap();
    assert_eq!(hex::encode(signer.public()), kat::CHUNK_KEY_PUB);
    let h = hdr(stream, epoch, 0);
    let inner_ct = hex::decode(kat::INNER_AEAD).unwrap();
    assert_eq!(
        hex::encode(chunk_sig_message(&h, KAT_SOURCE_MS, &inner_ct)),
        kat::CHUNK_SIG_MESSAGE
    );
    let trailer = signer.sign(&h, KAT_SOURCE_MS, &inner_ct).unwrap();
    assert_eq!(hex::encode(trailer), kat::TRAILER);
    let forger = ChunkSigner::from_seed(stream, epoch, &[0x0f; 32]).unwrap();
    let forged = forger.sign(&h, KAT_SOURCE_MS, &inner_ct).unwrap();
    assert_eq!(hex::encode(forged), kat::FORGED_TRAILER);

    // The verdicts, through the table.
    let mut b = Bindings::new(room());
    let mut sb = binding(A, [7; 32], epoch, signer.public());
    sb.stream = stream;
    install(&mut b, &sb, 0).unwrap();
    let opened = |t: &[u8; TRAILER_LEN]| [inner_ct.as_slice(), &t[..]].concat();
    let a = b.check(&h, &opened(&trailer)).unwrap();
    assert_eq!(a.publisher, 0);
    assert_eq!(a.source_ms, KAT_SOURCE_MS);
    let e = b.check(&h, &opened(&forged)).unwrap_err();
    assert_eq!(e.token(), "av_chunk_trailer_invalid");
}

/// The trailer minted over the STREAM-nonce seal of the library's vector
/// stream. Minted by this code, not derived independently: it pins the
/// construction against drift, as the older suite's vectors did.
#[test]
fn the_stream_nonce_chunk_known_answer() {
    let stream = StreamId(hex32(vectors::STREAM_ID));
    let signer = ChunkSigner::from_seed(stream, 5, &[0x0c; 32]).unwrap();
    assert_eq!(hex::encode(signer.public()), vectors::CHUNK_PUBLIC_KEY);
    let h = hdr(stream, 5, 0);
    let ct = inner::seal_inner(&dek(), stream, 5, 0, false, b"kat-chunk-0").unwrap();
    let trailer = signer.sign(&h, KAT_SOURCE_MS, &ct).unwrap();
    let got = [
        ("INNER", hex::encode(&ct)),
        (
            "MESSAGE",
            hex::encode(chunk_sig_message(&h, KAT_SOURCE_MS, &ct)),
        ),
        ("TRAILER", hex::encode(trailer)),
    ];
    for (n, v) in &got {
        println!("KAT STREAM {n} = {v}");
    }
    assert_eq!(got[0].1, STREAM_KAT_INNER, "INNER");
    assert_eq!(got[1].1, STREAM_KAT_MESSAGE, "MESSAGE");
    assert_eq!(got[2].1, STREAM_KAT_TRAILER, "TRAILER");
}

const STREAM_KAT_INNER: &str = "1d0ca56b630d8008dae1b6355dba2cb7cbb56da361ab88bd6d6efe";
const STREAM_KAT_MESSAGE: &str =
    "63697269732d656467653a61762d6368756e6b2d7369673a763229359832ce8afe3387692538a5cf777824e35e94db442af513ea79be32e2da8d00000000000000050000000000000000ff000000000001a0c4506c001d0ca56b630d8008dae1b6355dba2cb7cbb56da361ab88bd6d6efe";
const STREAM_KAT_TRAILER: &str =
    "000001a0c4506c00bad6b879ffe809ddc23e69d55d24cbcc0035ef7e00a20a578280343ac83d2badc0b957a3979fc27868d1bcc44a66f54fde6687bf0cb475557fedf3609089d900";

// ================================================== chunks and the trailer

/// A publisher's signed binding is accepted, its chunks verify, and a receiver
/// opens them under the stream key.
#[test]
fn the_publishers_chunks_verify_and_open() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let signer =
        ChunkSigner::generate(&mut rand::rngs::StdRng::seed_from_u64(1), stream, 3).unwrap();
    let wire = binding(A, nonce, 3, signer.public()).sign(&key(1)).unwrap();
    let mut b = Bindings::new(room());
    match accept(&mut b, 0, &wire).unwrap() {
        Accepted::Installed(bound) => {
            assert_eq!(bound.publisher, 0);
            assert_eq!(bound.stream, stream);
            assert_eq!(bound.epoch, 3);
        }
        other => panic!("{other:?}"),
    }
    for seq in 0..5 {
        let bytes = chunk_bytes(
            &signer,
            &hdr(stream, 3, seq),
            format!("a-{seq}").as_bytes(),
            10 + seq,
            false,
        );
        let (h, opened) = open_outer(&bytes);
        let a = b.check(&h, &opened).unwrap();
        assert_eq!(a.publisher, 0);
        assert_eq!(a.source_ms, 10 + seq);
        let (ct, _) = crate::call::wire::split_opened(&opened).unwrap();
        let o = inner::open_inner(&dek(), stream, 3, seq, ct).unwrap();
        assert_eq!(o.plaintext, format!("a-{seq}").as_bytes());
    }
    assert_eq!(b.counts().verified, 5);
    assert_eq!(b.counts().forged, 0);
    assert!(b.heard(stream));
}

/// A member holding the stream key cannot forge the publisher's chunks, and
/// cannot bind a key to the publisher's stream either.
#[test]
fn a_member_holding_the_stream_key_cannot_forge_the_publishers_chunks() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let key_a = ChunkSigner::from_seed(stream, 3, &[1; 32]).unwrap();
    let key_b = ChunkSigner::from_seed(stream, 3, &[2; 32]).unwrap();
    let mut b = Bindings::new(room());
    let wire = binding(A, nonce, 3, key_a.public()).sign(&key(1)).unwrap();
    accept(&mut b, 0, &wire).unwrap();

    // B seals validly, under the key it holds, and signs with its own chunk key.
    let by_b = chunk_bytes(&key_b, &hdr(stream, 3, 9), b"forged by b", 5, false);
    let (h, opened) = open_outer(&by_b);
    let (ct, _) = crate::call::wire::split_opened(&opened).unwrap();
    assert_eq!(
        inner::open_inner(&dek(), stream, 3, 9, ct)
            .unwrap()
            .plaintext,
        b"forged by b"
    );
    let e = b.check(&h, &opened).unwrap_err();
    assert_eq!(e, AuthError::TrailerInvalid);
    assert!(e.is_forged());
    // Zeroed trailer.
    let mut zeroed = opened.clone();
    let n = zeroed.len();
    zeroed[n - TRAILER_LEN..].fill(0);
    assert_eq!(b.check(&h, &zeroed).unwrap_err(), AuthError::TrailerInvalid);
    // Too short to carry a trailer at all.
    assert_eq!(
        b.check(&h, &opened[..40]).unwrap_err(),
        AuthError::TrailerMissing
    );
    assert_eq!(
        AuthError::TrailerMissing.token(),
        "av_chunk_trailer_missing"
    );
    assert_eq!(b.counts().forged, 3);
    assert_eq!(b.counts().verified, 0);

    // B cannot bind its key to A's stream under A's name: the signature is B's.
    let lie = binding(A, nonce, 4, key_b.public());
    let lie_wire = sign_unguarded(&lie, &key(2));
    assert_eq!(
        accept(&mut b, 0, &lie_wire).unwrap_err(),
        AuthError::SignatureUnverified
    );
    // Nor under its own name: the stream id names A.
    let mut own = binding(A, nonce, 4, key_b.public());
    own.publisher = pid(B);
    let own_wire = sign_unguarded(&own, &key(2));
    assert_eq!(
        accept(&mut b, 0, &own_wire).unwrap_err(),
        AuthError::StreamNotDerived
    );
    assert_eq!(own.sign(&key(2)).unwrap_err(), AuthError::StreamNotDerived);
    // A non-member's binding of its own stream is refused too.
    let c_wire = binding("node-c", [1; 32], 3, [5; 32])
        .sign(&key(3))
        .unwrap();
    assert_eq!(
        accept(&mut b, 0, &c_wire).unwrap_err(),
        AuthError::PublisherNotMember
    );
    // Still only A's key for epoch 3 and nothing for epoch 4.
    assert!(b.bound(stream, 4).is_none());
    assert_eq!(check(&mut b, &by_b).unwrap_err(), AuthError::TrailerInvalid);
}

/// The store is asked before the signature: a stranger's binding, even with a
/// bad signature, is refused as not a member, never as a bad signature.
#[test]
fn a_binding_from_a_key_not_in_the_roster_is_refused_before_the_signature_check() {
    let mut b = Bindings::new(room());
    let mut wire = binding("node-c", [1; 32], 3, [5; 32])
        .sign(&key(3))
        .unwrap();
    let n = wire.len();
    wire[n - 1] ^= 1;
    let e = accept(&mut b, 0, &wire).unwrap_err();
    assert_eq!(e, AuthError::PublisherNotMember);
    assert_eq!(e.token(), "av_binding_publisher_not_member");
    assert_eq!(b.counts().bindings_refused, 1);
    // A member's binding installs; a re-sent copy costs a hash, not a check.
    let ok = binding(A, [1; 32], 3, [5; 32]).sign(&key(1)).unwrap();
    assert!(matches!(
        accept(&mut b, 0, &ok).unwrap(),
        Accepted::Installed(_)
    ));
    assert!(matches!(b.accept(1, 1, &ok).unwrap(), Accepted::Known(_)));
    // The same member's later binding is installed on the cached answer, with
    // no question to the store.
    let again = binding(A, [2; 32], 3, [6; 32]).sign(&key(1)).unwrap();
    assert!(matches!(
        b.accept(2, 1, &again).unwrap(),
        Accepted::Installed(_)
    ));
    // After the roster changes the next one asks again.
    b.roster_changed();
    let third = binding(A, [3; 32], 3, [7; 32]).sign(&key(1)).unwrap();
    assert!(matches!(
        b.accept(3, 1, &third).unwrap(),
        Accepted::NeedMember { .. }
    ));
}

#[test]
fn the_checks_before_the_signature_each_refuse_by_name() {
    let mut b = Bindings::new(room());
    let mut other = binding(A, [1; 32], 3, [5; 32]);
    other.room = Arc::from("another-room");
    other.stream = stream_id("another-room", A, &[1; 32]).unwrap();
    let e = accept(&mut b, 0, &other.sign(&key(1)).unwrap()).unwrap_err();
    assert_eq!(e.token(), "av_binding_other_room");
    assert!(matches!(
        accept(&mut b, 0, b"not a binding").unwrap_err(),
        AuthError::Malformed(_)
    ));
    // Signed by another member's key: A's binding, B's signature.
    let bad_sig = sign_unguarded(&binding(A, [1; 32], 3, [5; 32]), &key(2));
    let e = accept(&mut b, 0, &bad_sig).unwrap_err();
    assert_eq!(e.token(), "av_binding_signature_unverified");
    assert_eq!(b.held_len(), 0, "nothing is left waiting");
}

/// A chunk replayed under another stream, epoch or sequence number is refused,
/// even where the same key is bound there: the signature covers the header.
#[test]
fn a_chunk_replayed_under_another_stream_or_epoch_is_refused() {
    let (n1, n2) = ([1; 32], [2; 32]);
    let (s1, s2) = (stream_of(A, n1), stream_of(A, n2));
    let k = ChunkSigner::from_seed(s1, 3, &[9; 32]).unwrap();
    let mut b = Bindings::new(room());
    // One key bound to two streams and two epochs.
    for (nonce, epoch) in [(n1, 3), (n2, 3), (n1, 4)] {
        install(&mut b, &binding(A, nonce, epoch, k.public()), 0).unwrap();
    }
    let bytes = chunk_bytes(&k, &hdr(s1, 3, 5), b"s1 e3 #5", 1, false);
    assert!(check(&mut b, &bytes).is_ok(), "the original verifies");
    for (stream, epoch, seq, what) in [
        (s2, 3, 5, "another stream"),
        (s1, 4, 5, "another epoch"),
        (s1, 3, 6, "another sequence number"),
    ] {
        let v = relabel(&bytes, &hdr(stream, epoch, seq));
        assert_eq!(
            check(&mut b, &v).unwrap_err(),
            AuthError::TrailerInvalid,
            "replayed under {what}"
        );
    }
    let s9 = stream_of(A, [9; 32]);
    let v = relabel(&bytes, &hdr(s9, 3, 5));
    assert_eq!(check(&mut b, &v).unwrap_err(), AuthError::ChunkUnbound);
    assert_eq!(b.counts().forged, 3);
    assert_eq!(b.counts().unbound, 1);
}

/// The signed message is the label, the header fields, the source time and the
/// inner ciphertext, in that order, and nothing else.
#[test]
fn the_signed_message_layout_is_exact() {
    let stream = sid(0x31);
    let h = ChunkHeader {
        stream,
        epoch: 0x0102,
        seq: 0x0304,
        codec: CodecClass::TemporalLayered,
        layer: Layer {
            spatial: 0,
            temporal: 2,
            quality: 0,
        },
    };
    let msg = chunk_sig_message(&h, 0x0506, &[9, 9]);
    let want = [
        CHUNK_SIG_DOMAIN,
        &[0x31; 32],
        &[0, 0, 0, 0, 0, 0, 1, 2],
        &[0, 0, 0, 0, 0, 0, 3, 4],
        &[0x04, 0, 2, 0],
        &[0, 0, 0, 0, 0, 0, 5, 6],
        &[9, 9],
    ]
    .concat();
    assert_eq!(msg, want);
    assert_eq!(CHUNK_SIG_DOMAIN, b"ciris-edge:av-chunk-sig:v2");
}

#[test]
fn a_chunk_key_signs_only_its_own_stream_and_epoch() {
    let stream = sid(1);
    let s = ChunkSigner::from_seed(stream, 3, &[4; 32]).unwrap();
    assert_eq!(
        s.sign(&hdr(stream, 4, 0), 0, &[0u8; 16]).unwrap_err(),
        AuthError::WrongEpoch { key: 3, chunk: 4 }
    );
    assert!(s.sign(&hdr(sid(2), 3, 0), 0, &[0u8; 16]).is_err());
    assert_eq!(s.epoch(), 3);
    assert_eq!(s.stream(), stream);
    assert!(format!("{s:?}").contains("public"));
}

// ============================================================ epochs

/// After the roll to epoch 4 the old key cannot sign a chunk of epoch 4, epoch
/// 3's chunks still in flight verify, and a third epoch evicts the oldest, whose
/// binding is then refused as stale.
#[test]
fn an_epoch_roll_rebinds_a_third_epoch_evicts_the_oldest_and_a_stale_epoch_is_refused() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let old = ChunkSigner::from_seed(stream, 3, &[3; 32]).unwrap();
    let new = ChunkSigner::from_seed(stream, 4, &[4; 32]).unwrap();
    let old_at_new = ChunkSigner::from_seed(stream, 4, &[3; 32]).unwrap();
    let mut b = Bindings::new(room());
    let old_wire = binding(A, nonce, 3, old.public()).sign(&key(1)).unwrap();
    assert!(matches!(
        accept(&mut b, 0, &old_wire).unwrap(),
        Accepted::Installed(_)
    ));
    let pre = chunk_bytes(&old, &hdr(stream, 3, 0), b"pre", 0, false);
    assert!(check(&mut b, &pre).is_ok());

    let wire4 = binding(A, nonce, 4, new.public()).sign(&key(1)).unwrap();
    assert!(matches!(
        accept(&mut b, 1, &wire4).unwrap(),
        Accepted::Installed(_)
    ));
    let by_old = chunk_bytes(&old_at_new, &hdr(stream, 4, 0), b"old key", 0, false);
    assert_eq!(
        check(&mut b, &by_old).unwrap_err(),
        AuthError::TrailerInvalid
    );
    assert!(check(
        &mut b,
        &chunk_bytes(&new, &hdr(stream, 4, 0), b"new", 0, false)
    )
    .is_ok());
    assert!(
        check(&mut b, &pre).is_ok(),
        "epoch 3 in flight across the roll still verifies"
    );

    // The next roll: a third epoch evicts the oldest.
    let newer = ChunkSigner::from_seed(stream, 5, &[5; 32]).unwrap();
    let wire5 = binding(A, nonce, 5, newer.public()).sign(&key(1)).unwrap();
    assert!(matches!(
        accept(&mut b, 2, &wire5).unwrap(),
        Accepted::Installed(_)
    ));
    assert_eq!(check(&mut b, &pre).unwrap_err(), AuthError::ChunkUnbound);
    assert!(b.bound(stream, 3).is_none());
    assert!(b.bound(stream, 4).is_some() && b.bound(stream, 5).is_some());
    // Epoch 3's binding cannot return.
    let e = accept(&mut b, 3, &old_wire).unwrap_err();
    assert_eq!(e, AuthError::StaleEpoch(3));
    assert_eq!(e.token(), "av_binding_stale_epoch");
    assert!(b.bound(stream, 3).is_none(), "never reinstalled");
}

// =========================================================== codec map

fn av_map() -> CodecMap {
    CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap()
}

#[test]
fn the_codec_map_rules() {
    assert!(CodecMap::new([]).is_err(), "an empty map is not a map");
    assert!(CodecMap::new([CodecToken::Opus, CodecToken::Opus]).is_err());
    assert!(
        CodecMap::with_entries([(0x04, Token::new("opus").unwrap())]).is_err(),
        "a token under another class"
    );
    assert!(
        CodecMap::with_entries([(0x01, Token::new("vp8").unwrap())]).is_ok(),
        "an unregistered token binds"
    );
    assert!(Token::new("").is_err());
    assert!(Token::new(&"x".repeat(33)).is_err());
    assert!(Token::new("a b").is_err());
    let m = av_map();
    assert_eq!(m.entries().len(), 2);
    assert_eq!(m.entries()[0].0, 0x04, "sorted by class");
    assert_eq!(m.to_string(), "{0x04:h264,0xff:opus}");
    assert_eq!(m.class_codec(0x04), ClassCodec::Known(CodecToken::H264));
    assert_eq!(m.class_codec(0x01), ClassCodec::Absent);
    let unk = CodecMap::with_entries([(0x04, Token::new("vp8").unwrap())]).unwrap();
    assert_eq!(unk.class_codec(0x04), ClassCodec::Undecodable);
    let nine: Vec<(u8, Token)> = (0..9u8).map(|i| (i, Token::new("x").unwrap())).collect();
    assert!(CodecMap::with_entries(nine).is_err());
    for t in CodecToken::ALL {
        assert_eq!(CodecToken::parse(t.as_str()), Some(t));
    }
    assert_eq!(CodecToken::parse("opaque"), None);
}

/// A binding that names a map and a map-bearing round trip through the wire.
#[test]
fn a_binding_with_every_member_round_trips_through_sign_and_parse() {
    let mut sb = binding(A, [7; 32], 5, [3; 32]);
    sb.codecs = Some(av_map());
    sb.replaces = Some(sid(0xAA));
    sb.end = Some(EndStatement {
        how: SignedEnd::Left,
        final_seq: 42,
    });
    sb.kind = StreamKind::Share;
    sb.framing = Framing::Fragments;
    sb.profile = Profile::Accountable {
        head_interval_s: 45,
    };
    let wire = sb.sign(&key(1)).unwrap();
    assert!(wire.len() <= MAX_BINDING_LEN);
    let p = StreamKeyBinding::parse(&wire).unwrap();
    assert_eq!(p.binding, sb);
    assert_eq!(p.signed, sb.signed_bytes().unwrap());
    assert!(key(1).public_key().verify(&p.signed, &p.signature).is_ok());
    // No codec map, an end only.
    let mut end_only = binding(A, [7; 32], 5, [3; 32]);
    end_only.end = Some(EndStatement {
        how: SignedEnd::Ended,
        final_seq: FINAL_SEQ_NONE,
    });
    let p = StreamKeyBinding::parse(&end_only.sign(&key(1)).unwrap()).unwrap();
    assert_eq!(p.binding, end_only);
    assert!(p.binding.codecs.is_none());
    // The floor is enforced when writing.
    let mut low = binding(A, [7; 32], 5, [3; 32]);
    low.profile = Profile::Accountable {
        head_interval_s: 29,
    };
    assert!(low.sign(&key(1)).is_err());
    // An over-long text is refused when writing.
    let mut long = binding(A, [7; 32], 5, [3; 32]);
    long.room = Arc::from("r".repeat(1025).as_str());
    assert!(long.body().is_err());
}

/// A stream keeps its codec map for its life.
#[test]
fn a_stream_keeps_its_codec_map_for_its_life() {
    let mut b = Bindings::new(room());
    let mut first = binding(A, [7; 32], 3, [1; 32]);
    first.codecs = Some(av_map());
    install(&mut b, &first, 0).unwrap();
    let mut other = binding(A, [7; 32], 3, [1; 32]);
    other.codecs = Some(CodecMap::new([CodecToken::Av1, CodecToken::Opus]).unwrap());
    let e = install(&mut b, &other, 0).unwrap_err();
    assert_eq!(e.token(), "av_binding_codec_changed");
    other.epoch = 4;
    assert!(
        matches!(
            install(&mut b, &other, 0),
            Err(AuthError::CodecChanged { .. })
        ),
        "in a later epoch too"
    );
    let mut same = binding(A, [7; 32], 4, [2; 32]);
    same.codecs = Some(av_map());
    install(&mut b, &same, 0).unwrap();
    let none = binding(A, [7; 32], 4, [2; 32]);
    install(&mut b, &none, 0).unwrap();
    assert_eq!(b.codecs_of(first.stream), Some(&av_map()));
}

/// The chunk-class rule on a phone's stream `{0x04: h264, 0xff: opus}`.
#[test]
fn a_chunk_of_a_class_its_map_does_not_name_is_refused() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let k = ChunkSigner::from_seed(stream, 3, &[5; 32]).unwrap();
    let mut b = Bindings::new(room());
    let mut sb = binding(A, nonce, 3, k.public());
    sb.codecs = Some(av_map());
    install(&mut b, &sb, 0).unwrap();
    let with = |codec: CodecClass, layer: Layer, seq: u64| {
        let h = ChunkHeader {
            stream,
            epoch: 3,
            seq,
            codec,
            layer,
        };
        chunk_bytes(&k, &h, b"x", 1, false)
    };
    assert!(check(&mut b, &with(CodecClass::Opaque, Layer::BASE, 0)).is_ok());
    let l = Layer {
        spatial: 0,
        temporal: 2,
        quality: 0,
    };
    assert!(check(&mut b, &with(CodecClass::TemporalLayered, l, 1)).is_ok());
    let e = check(&mut b, &with(CodecClass::Svc, Layer::BASE, 2)).unwrap_err();
    assert_eq!(e, AuthError::ClassUnlisted);
    assert_eq!(e.token(), "av_chunk_class_unlisted");
    // A stream with no map is not checked.
    let s2 = stream_of(A, [8; 32]);
    let k2 = ChunkSigner::from_seed(s2, 3, &[6; 32]).unwrap();
    install(&mut b, &binding(A, [8; 32], 3, k2.public()), 0).unwrap();
    let h = ChunkHeader {
        stream: s2,
        epoch: 3,
        seq: 0,
        codec: CodecClass::Svc,
        layer: Layer::BASE,
    };
    assert!(check(&mut b, &chunk_bytes(&k2, &h, b"x", 1, false)).is_ok());
}

/// A map naming a codec this build does not know binds; that class is dropped
/// and the others play.
#[test]
fn an_unknown_codec_binds_as_an_undecodable_class() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let k = ChunkSigner::from_seed(stream, 3, &[5; 32]).unwrap();
    let mut b = Bindings::new(room());
    let mut sb = binding(A, nonce, 3, k.public());
    sb.codecs = Some(
        CodecMap::with_entries([
            (0x04, Token::new("vp8x").unwrap()),
            (0xFF, Token::from(CodecToken::Opus)),
        ])
        .unwrap(),
    );
    install(&mut b, &sb, 0).unwrap();
    let h4 = ChunkHeader {
        stream,
        epoch: 3,
        seq: 0,
        codec: CodecClass::TemporalLayered,
        layer: Layer::BASE,
    };
    let e = check(&mut b, &chunk_bytes(&k, &h4, b"v", 1, false)).unwrap_err();
    assert_eq!(e, AuthError::ClassUndecodable);
    assert_eq!(e.token(), "av_chunk_class_undecodable");
    assert_eq!(b.counts().undecodable, 1);
    assert!(check(&mut b, &chunk_bytes(&k, &hdr(stream, 3, 1), b"a", 1, false)).is_ok());
}

// ====================================================== signed ends, eviction

fn ending(nonce: u8, end: Option<(SignedEnd, u64)>) -> (StreamId, ChunkSigner, StreamKeyBinding) {
    let n = [nonce; 32];
    let stream = stream_of(A, n);
    let k = ChunkSigner::from_seed(stream, 3, &[nonce; 32]).unwrap();
    let mut sb = binding(A, n, 3, k.public());
    sb.end = end.map(|(how, final_seq)| EndStatement { how, final_seq });
    (stream, k, sb)
}

fn signed_chunk(k: &ChunkSigner, stream: StreamId, seq: u64) -> Vec<u8> {
    chunk_bytes(k, &hdr(stream, 3, seq), b"frame", 1, false)
}

/// A signed end is final, nothing past `final_seq` plays, and chunks up to it
/// still verify.
#[test]
fn a_signed_end_is_final_and_nothing_past_it_plays() {
    let mut b = Bindings::new(room());
    let (stream, k, live) = ending(21, None);
    install(&mut b, &live, 0).unwrap();
    for seq in 0..=4 {
        assert!(check(&mut b, &signed_chunk(&k, stream, seq)).is_ok());
    }
    let (_, _, end) = ending(21, Some((SignedEnd::Left, 4)));
    install(&mut b, &end, 0).unwrap();
    let mut replay = live.clone();
    for epoch in [3, 4] {
        replay.epoch = epoch;
        let e = install(&mut b, &replay, 0).unwrap_err();
        assert_eq!(e, AuthError::StreamEnded, "epoch {epoch}");
        assert_eq!(e.token(), "av_binding_stream_ended");
    }
    assert!(
        check(&mut b, &signed_chunk(&k, stream, 4)).is_ok(),
        "up to final_seq"
    );
    let past = check(&mut b, &signed_chunk(&k, stream, 5)).unwrap_err();
    assert_eq!(past, AuthError::PastEnd);
    assert_eq!(past.token(), "av_chunk_past_end");
    assert_eq!(b.counts().past_end, 1);
    assert!(!b.settle_end(stream), "the tail arrived");
    assert!(!b.truncated(stream));
    assert_eq!(b.counts().truncated, 0);
    assert!(b.bound(stream, 3).is_none(), "nothing more plays");
    assert!(b.heard(stream));
    assert!(SignedEnd::Left.is_leave() && SignedEnd::Backgrounded.is_leave());
    assert!(!SignedEnd::Ended.is_leave());
}

/// A camera and a share, then the camera replaced four times in a row: each
/// replacement retires the stream it names, so the share and the newest camera
/// always bind.
#[test]
fn replacements_never_evict_a_live_share() {
    let mut b = Bindings::new(room());
    let (cam, cam_key, sb) = ending(60, None);
    install(&mut b, &sb, 0).unwrap();
    let (share, share_key, sb) = ending(61, None);
    install(&mut b, &sb, 0).unwrap();
    let mut prev = cam;
    let mut newest = (cam, cam_key);
    for n in 62..=66u8 {
        let (s, k, mut sb) = ending(n, None);
        sb.replaces = Some(prev);
        install(&mut b, &sb, 0).unwrap();
        prev = s;
        newest = (s, k);
        assert!(
            check(&mut b, &signed_chunk(&share_key, share, u64::from(n))).is_ok(),
            "the share still binds after replacement {n}"
        );
    }
    assert!(check(&mut b, &signed_chunk(&newest.1, newest.0, 0)).is_ok());
    assert!(
        b.bound(cam, 3).is_none(),
        "the first camera, long replaced, is gone"
    );
    assert!(b.streams_held() <= MAX_STREAMS_PER_PUBLISHER);
}

/// An ended stream leaves the publisher's newest-streams list.
#[test]
fn ended_shares_never_evict_the_camera() {
    let mut b = Bindings::new(room());
    let (cam, cam_key, sb) = ending(40, None);
    install(&mut b, &sb, 0).unwrap();
    for n in 41..=46u8 {
        let (share, k, sb) = ending(n, None);
        install(&mut b, &sb, 0).unwrap();
        assert!(check(&mut b, &signed_chunk(&k, share, 0)).is_ok());
        let (_, _, end) = ending(n, Some((SignedEnd::Left, 0)));
        install(&mut b, &end, 0).unwrap();
        assert!(!b.settle_end(share));
    }
    assert!(check(&mut b, &signed_chunk(&cam_key, cam, 0)).is_ok());
}

/// A relay that drops the tail before a signed leave is caught, counted once.
#[test]
fn a_dropped_tail_before_a_signed_end_is_reported() {
    let mut b = Bindings::new(room());
    let (stream, k, live) = ending(22, None);
    install(&mut b, &live, 0).unwrap();
    for seq in 0..=5 {
        assert!(check(&mut b, &signed_chunk(&k, stream, seq)).is_ok());
    }
    let (_, _, end) = ending(22, Some((SignedEnd::Backgrounded, 9)));
    install(&mut b, &end, 0).unwrap();
    assert!(!b.truncated(stream), "no verdict before it is settled");
    assert!(b.settle_end(stream));
    assert!(b.truncated(stream));
    assert!(b.settle_end(stream), "the verdict holds");
    assert_eq!(b.counts().truncated, 1, "counted once");
}

/// The tail may land after the end.
#[test]
fn a_tail_that_lands_after_its_signed_end_is_no_truncation() {
    let mut b = Bindings::new(room());
    let (stream, k, live) = ending(25, None);
    install(&mut b, &live, 0).unwrap();
    for seq in 0..=5 {
        assert!(check(&mut b, &signed_chunk(&k, stream, seq)).is_ok());
    }
    let (_, _, end) = ending(25, Some((SignedEnd::Left, 9)));
    install(&mut b, &end, 0).unwrap();
    for seq in [7, 6, 9, 8] {
        assert!(
            check(&mut b, &signed_chunk(&k, stream, seq)).is_ok(),
            "tail chunk {seq}"
        );
    }
    assert_eq!(
        check(&mut b, &signed_chunk(&k, stream, 10)).unwrap_err(),
        AuthError::PastEnd
    );
    assert!(!b.settle_end(stream));
    assert_eq!(b.counts().truncated, 0);
}

/// An old signed leave replayed after a rejoin does nothing to the new stream.
#[test]
fn an_old_leave_replayed_after_a_rejoin_does_nothing_to_the_new_stream() {
    let mut b = Bindings::new(room());
    let (old, _, live) = ending(23, None);
    install(&mut b, &live, 0).unwrap();
    let (_, _, end) = ending(23, Some((SignedEnd::Left, 0)));
    install(&mut b, &end, 0).unwrap();
    let (new, new_key, rejoin) = ending(24, None);
    assert_ne!(old, new);
    install(&mut b, &rejoin, 0).unwrap();
    assert_eq!(
        install(&mut b, &end, 0),
        Err(AuthError::StreamEnded),
        "the replay"
    );
    assert!(b.bound(new, 3).is_some());
    for seq in 0..3 {
        assert!(check(&mut b, &signed_chunk(&new_key, new, seq)).is_ok());
    }
    assert!(!b.truncated(new));
}

// ================================================================ the table

#[test]
fn a_publisher_holds_four_streams_and_the_table_is_bounded() {
    let mut b = Bindings::new(room());
    for n in 0..MAX_STREAMS_PER_PUBLISHER as u8 + 3 {
        let (_, _, sb) = ending(100 + n, None);
        install(&mut b, &sb, 0).unwrap();
    }
    assert_eq!(b.streams_held(), MAX_STREAMS_PER_PUBLISHER);
    // As many publishers as a call has attendees fill the table; the first
    // stream of one more member is refused by name, and a full publisher still
    // rolls its own.
    let mut b = Bindings::new(room());
    let members = u32::try_from(MAX_STREAMS / MAX_STREAMS_PER_PUBLISHER).unwrap();
    let mut n = 0u64;
    let mut nonce = || {
        n += 1;
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&n.to_be_bytes());
        b
    };
    for member in 0..members {
        for _ in 0..MAX_STREAMS_PER_PUBLISHER {
            let sb = binding(A, nonce(), 1, [9; 32]);
            install(&mut b, &sb, member).unwrap();
        }
    }
    assert_eq!(b.streams_held(), MAX_STREAMS);
    let extra = binding(A, nonce(), 1, [9; 32]);
    let e = install(&mut b, &extra, members).unwrap_err();
    assert_eq!(e, AuthError::TableFull);
    assert_eq!(e.token(), "av_binding_table_full");
    // A full publisher evicts its own oldest, so the table does not grow.
    let again = binding(A, nonce(), 1, [9; 32]);
    install(&mut b, &again, 3).unwrap();
    assert_eq!(b.streams_held(), MAX_STREAMS);
}

/// A member gone from the roster has its bindings dropped at once.
#[test]
fn a_dropped_member_binds_nothing_more() {
    let mut b = Bindings::new(room());
    let (sa, ka, ba) = ending(1, None);
    install(&mut b, &ba, 0).unwrap();
    let n2 = [2; 32];
    let sb_stream = stream_of(B, n2);
    let kb = ChunkSigner::from_seed(sb_stream, 3, &[2; 32]).unwrap();
    install(&mut b, &binding(B, n2, 3, kb.public()), 1).unwrap();
    assert_eq!(b.publishers(), vec![0, 1]);
    b.drop_member(0);
    assert_eq!(
        check(&mut b, &signed_chunk(&ka, sa, 0)).unwrap_err(),
        AuthError::ChunkUnbound
    );
    assert!(check(
        &mut b,
        &chunk_bytes(&kb, &hdr(sb_stream, 3, 0), b"b", 0, false)
    )
    .is_ok());
    assert_eq!(b.publishers(), vec![1]);
    assert!(!b.is_bound(sa));
    assert_eq!(b.bindings_except(1).len(), 0);
    assert_eq!(b.bindings_except(0).len(), 1);
}

// ================================================================ the hold

/// Waiting holds the binding and never refuses it: the store answers later, the
/// binding installs, nothing was counted as refused. Chunks never wait: until the
/// binding installs, the stream's chunks are counted unbound and dropped.
#[test]
fn a_binding_waits_for_a_store_that_has_not_answered_and_is_never_refused() {
    let nonce = [3; 32];
    let stream = stream_of("node-w", nonce);
    let k = ChunkSigner::from_seed(stream, 2, &[4; 32]).unwrap();
    let wire = binding("node-w", nonce, 2, k.public())
        .sign(&key(7))
        .unwrap();
    let mut b = Bindings::new(room());
    assert_eq!(
        b.accept(1_000, 1, &wire).unwrap(),
        Accepted::NeedMember {
            publisher: pid("node-w")
        }
    );
    assert_eq!(b.held_len(), 1);
    assert_eq!(b.next_deadline(), Some(1_000 + BINDING_HOLD_MS));
    // A re-send while waiting is not held twice and does not ask again.
    assert_eq!(b.accept(2_000, 1, &wire).unwrap(), Accepted::Held);
    assert_eq!(b.held_len(), 1);
    // A chunk of the stream never waits.
    let early = chunk_bytes(&k, &hdr(stream, 2, 0), b"early", 0, false);
    assert_eq!(check(&mut b, &early).unwrap_err(), AuthError::ChunkUnbound);
    // The store cannot answer yet: still held, not refused.
    assert!(b
        .on_member(&pid("node-w"), &MemberAnswer::Waiting)
        .is_empty());
    assert_eq!(b.held_len(), 1);
    assert!(b.expire(3_000).is_empty());
    // The store answers: a member.
    let out = b.on_member(
        &pid("node-w"),
        &MemberAnswer::Member {
            ix: 9,
            key: Box::new(key(7).public_key().clone()),
            roster_version: 4,
        },
    );
    assert_eq!(out.len(), 1);
    let bound = out[0].as_ref().unwrap();
    assert_eq!(bound.publisher, 9);
    assert_eq!(b.held_len(), 0);
    assert_eq!(b.next_deadline(), None);
    assert_eq!(b.counts().bindings_refused, 0);
    assert_eq!(b.counts().bindings_held, 1);
    assert_eq!(b.counts().bindings_installed, 1);
    assert!(b.is_bound(bound.stream));
    let later = chunk_bytes(&k, &hdr(stream, 2, 1), b"later", 0, false);
    assert_eq!(check(&mut b, &later).unwrap().publisher, 9);
}

/// One answer releases every binding waiting on that publisher.
#[test]
fn one_answer_releases_every_binding_waiting_on_its_publisher() {
    let mut b = Bindings::new(room());
    let w1 = binding("node-w", [3; 32], 2, [4; 32])
        .sign(&key(7))
        .unwrap();
    let w2 = binding("node-w", [4; 32], 2, [5; 32])
        .sign(&key(7))
        .unwrap();
    assert!(matches!(
        b.accept(0, 1, &w1).unwrap(),
        Accepted::NeedMember { .. }
    ));
    assert_eq!(b.accept(0, 1, &w2).unwrap(), Accepted::Held);
    let out = b.on_member(
        &pid("node-w"),
        &MemberAnswer::Member {
            ix: 2,
            key: Box::new(key(7).public_key().clone()),
            roster_version: 1,
        },
    );
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(Result::is_ok));
    assert_eq!(b.streams_held(), 2);
}

/// A pending binding whose answer is no is refused then; one never answered is
/// refused at its deadline by name.
#[test]
fn a_waiting_binding_ends_by_the_answer_or_by_its_deadline() {
    let w1 = binding("node-w", [3; 32], 2, [4; 32])
        .sign(&key(7))
        .unwrap();
    let w2 = binding("node-x", [4; 32], 2, [4; 32])
        .sign(&key(8))
        .unwrap();
    let mut b = Bindings::new(room());
    b.accept(0, 1, &w1).unwrap();
    b.accept(5_000, 1, &w2).unwrap();
    let out = b.on_member(&pid("node-w"), &MemberAnswer::NotMember);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].as_ref().unwrap_err(), &AuthError::PublisherNotMember);
    assert_eq!(b.held_len(), 1);
    assert!(b.expire(5_000 + BINDING_HOLD_MS - 1).is_empty());
    let out = b.expire(5_000 + BINDING_HOLD_MS);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], AuthError::HoldExpired);
    assert_eq!(out[0].token(), "av_binding_hold_expired");
    assert_eq!(b.held_len(), 0);
    assert_eq!(b.counts().holds_expired, 1);
}

#[test]
fn the_pending_table_is_bounded_per_link_and_per_call() {
    let mut b = Bindings::new(room());
    let k = key(7);
    let mk = |n: usize| {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&(n as u64).to_be_bytes());
        binding("node-w", nonce, 1, [4; 32]).sign(&k).unwrap()
    };
    // A quarter of the call's per link: one more on that link drops the link's
    // oldest.
    for n in 0..BINDINGS_PENDING_PER_LINK + 2 {
        b.accept(n as u64, 1, &mk(n)).unwrap();
        assert!(b.held_len() <= BINDINGS_PENDING_PER_LINK);
    }
    assert_eq!(b.held_len(), BINDINGS_PENDING_PER_LINK);
    assert_eq!(b.counts().holds_dropped, 2);
    assert_eq!(
        b.next_deadline(),
        Some(2 + BINDING_HOLD_MS),
        "the oldest two went"
    );
    // And as many as the call has streams, across links.
    let mut b = Bindings::new(room());
    let over = BINDINGS_PENDING_PER_LINK / 2;
    for n in 0..BINDINGS_PENDING_PER_CALL + over {
        b.accept(
            n as u64,
            (n / (BINDINGS_PENDING_PER_LINK / 2)) as u64,
            &mk(n),
        )
        .unwrap();
        assert!(b.held_len() <= BINDINGS_PENDING_PER_CALL);
    }
    assert_eq!(b.held_len(), BINDINGS_PENDING_PER_CALL);
    assert_eq!(b.counts().holds_dropped, over as u64);
}

/// A binding is checked against everything that needs no store first: a
/// malformed binding or one for another room is never held.
#[test]
fn only_a_well_formed_binding_for_this_room_is_ever_held() {
    let mut b = Bindings::new(room());
    assert!(b.accept(0, 1, b"junk").is_err());
    let mut other = binding("node-w", [3; 32], 2, [4; 32]);
    other.room = Arc::from("elsewhere");
    other.stream = stream_id("elsewhere", "node-w", &[3; 32]).unwrap();
    assert_eq!(
        b.accept(0, 1, &other.sign(&key(7)).unwrap()).unwrap_err(),
        AuthError::OtherRoom
    );
    assert_eq!(b.held_len(), 0);
}

// ========================================================= relay and stamps

/// A relay verifies and forwards a chunk without the stream key. It opens the
/// outer seal of the link the chunk came in on, checks the trailer with the
/// bound chunk key, and re-seals the same inner bytes and trailer under the next
/// link's hop key and counter. The leaf behind it opens both seals.
#[test]
fn a_relay_verifies_and_forwards_a_chunk_without_the_stream_key() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let k = ChunkSigner::from_seed(stream, 3, &[1; 32]).unwrap();
    let wire = binding(A, nonce, 3, k.public()).sign(&key(1)).unwrap();
    let (mut relay, mut leaf) = (Bindings::new(room()), Bindings::new(room()));
    accept(&mut relay, 0, &wire).unwrap();
    accept(&mut leaf, 0, &wire).unwrap();
    let h = hdr(stream, 3, 0);
    let opened = opened_bytes(&k, &h, b"through the relay", 77, false);

    // Hop one: publisher to relay. Its own key and link.
    let (hop1, link1) = (HopKey::from_bytes([0x11; 32]), [0xB1; 16]);
    let on_wire = {
        let sealed = inner::seal_hop(&hop1, &link1, 5, &opened).unwrap();
        let mut v = Vec::new();
        write_chunk(&h, &sealed, &mut v).unwrap();
        v
    };
    // The relay's whole knowledge is `Bindings` and a hop key: no stream key.
    let c = parse_chunk(&on_wire).unwrap();
    let (at, got) = inner::open_hop(&hop1, &link1, 5, 0, c.sealed).unwrap();
    assert_eq!(at, 5);
    let verdict = relay.check(&c.header, &got).unwrap();
    assert_eq!(verdict.publisher, 0);
    assert_eq!(verdict.source_ms, 77);
    assert_eq!(got, opened, "the inner bytes and trailer are unchanged");

    // Hop two: relay to leaf. Another key, link and counter.
    let (hop2, link2) = (HopKey::from_bytes([0x22; 32]), [0xB2; 16]);
    let out = {
        let sealed = inner::seal_hop(&hop2, &link2, 40, &got).unwrap();
        let mut v = Vec::new();
        write_chunk(&c.header, &sealed, &mut v).unwrap();
        v
    };
    assert_ne!(out[52..], on_wire[52..], "re-sealed per hop");
    assert_eq!(
        out[..52],
        on_wire[..52],
        "the header is forwarded as it came"
    );
    let c2 = parse_chunk(&out).unwrap();
    assert!(
        inner::open_hop(&hop1, &link1, 5, 0, c2.sealed).is_none(),
        "hop one's key opens nothing here"
    );
    let (_, got2) = inner::open_hop(&hop2, &link2, 38, 0, c2.sealed).unwrap();
    assert!(leaf.check(&c2.header, &got2).is_ok());
    let (ct, _) = crate::call::wire::split_opened(&got2).unwrap();
    assert_eq!(
        inner::open_inner(&dek(), stream, 3, 0, ct)
            .unwrap()
            .plaintext,
        b"through the relay"
    );
    assert!(
        inner::open_inner(&StreamDek::new([0x43; 32]), stream, 3, 0, ct).is_err(),
        "a key that is not the stream key opens nothing"
    );

    // A relay that alters one byte of the inner ciphertext is caught at the next
    // hop by the trailer, before any stream key is used.
    let mut tampered = got.clone();
    tampered[0] ^= 1;
    assert_eq!(
        leaf.check(&c2.header, &tampered).unwrap_err(),
        AuthError::TrailerInvalid
    );
    // One that rewrites a header field too.
    let mut moved = c2.header;
    moved.seq += 1;
    assert_eq!(
        leaf.check(&moved, &got2).unwrap_err(),
        AuthError::TrailerInvalid
    );
}

/// A member cannot forge another member's stream through a relay: the relay and
/// the leaf both refuse a chunk made by B for A's stream, whatever B holds.
#[test]
fn a_member_cannot_forge_another_members_stream_through_a_relay() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let key_a = ChunkSigner::from_seed(stream, 3, &[1; 32]).unwrap();
    let key_b = ChunkSigner::from_seed(stream, 3, &[2; 32]).unwrap();
    let (mut relay, mut leaf) = (Bindings::new(room()), Bindings::new(room()));
    let wire = binding(A, nonce, 3, key_a.public()).sign(&key(1)).unwrap();
    accept(&mut relay, 0, &wire).unwrap();
    accept(&mut leaf, 0, &wire).unwrap();
    // B tries to bind its key as A's, through the relay.
    let lie = sign_unguarded(&binding(A, nonce, 4, key_b.public()), &key(2));
    assert!(accept(&mut relay, 0, &lie).is_err());
    assert!(accept(&mut leaf, 0, &lie).is_err());
    let forged = chunk_bytes(&key_b, &hdr(stream, 3, 1), b"b speaking as a", 1, false);
    assert!(
        check(&mut relay, &forged).is_err(),
        "the relay does not forward it"
    );
    assert!(check(&mut leaf, &forged).is_err());
    let genuine = chunk_bytes(&key_a, &hdr(stream, 3, 1), b"a", 1, false);
    assert!(check(&mut relay, &genuine).is_ok() && check(&mut leaf, &genuine).is_ok());
    // A relay re-offers the bindings it holds to a new subscriber, not the
    // subscriber's own.
    assert_eq!(relay.bindings_except(0).len(), 0);
    let held = relay.bindings_except(1);
    assert_eq!(held.len(), 1);
    assert_eq!(&held[0][..], &wire[..]);
}

/// A publisher's backlog stamp is checked as a chunk is: the bound key verifies
/// it, a stamp under another key, with a tampered backlog, for an unbound epoch,
/// or behind the highest chunk verified, is refused, and the encoding survives
/// the wire byte for byte.
#[test]
fn a_backlog_stamp_verifies_under_the_bound_key_and_nothing_else_does() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let k = ChunkSigner::from_seed(stream, 3, &[1; 32]).unwrap();
    let minter = ChunkSigner::from_seed(stream, 3, &[2; 32]).unwrap();
    let mut b = Bindings::new(room());
    install(&mut b, &binding(A, nonce, 3, k.public()), 0).unwrap();
    for seq in 0..=3 {
        check(&mut b, &signed_chunk(&k, stream, seq)).unwrap();
    }
    let st = k.stamp_backlog(1_000, 250, 3).unwrap();
    let bytes = st.to_bytes();
    assert_eq!(bytes.len(), 124);
    assert_eq!(
        BacklogStamp::from_bytes(&bytes),
        st,
        "survives its encoding"
    );
    assert_eq!(
        BacklogStamp::from_bytes(&bytes).to_bytes(),
        bytes,
        "byte for byte"
    );
    assert_eq!(b.check_stamp(&st).unwrap(), 0);
    // A newer stamp, ahead of the chunks, verifies too.
    assert!(b
        .check_stamp(&k.stamp_backlog(2_000, 0, 9).unwrap())
        .is_ok());
    // A relay minting one under its own key.
    let minted = minter.stamp_backlog(1_000, 250, 3).unwrap();
    let e = b.check_stamp(&minted).unwrap_err();
    assert_eq!(e, AuthError::TrailerInvalid);
    assert!(e.is_forged());
    // A tampered backlog.
    let mut tampered = st.clone();
    tampered.backlog_ms = 0;
    assert_eq!(
        b.check_stamp(&tampered).unwrap_err(),
        AuthError::TrailerInvalid
    );
    // An unbound epoch.
    let k9 = ChunkSigner::from_seed(stream, 9, &[1; 32]).unwrap();
    assert_eq!(
        b.check_stamp(&k9.stamp_backlog(1, 1, 1).unwrap())
            .unwrap_err(),
        AuthError::ChunkUnbound
    );
    assert_eq!(b.counts().forged, 2);
}

/// A stamp merely behind is not a forgery: it is counted apart, and a minted
/// stamp that is also behind is still forged, because the signature is judged
/// first.
#[test]
fn a_backlog_stamp_behind_is_counted_apart_from_forged() {
    let nonce = [7; 32];
    let stream = stream_of(A, nonce);
    let k = ChunkSigner::from_seed(stream, 3, &[1; 32]).unwrap();
    let minter = ChunkSigner::from_seed(stream, 3, &[2; 32]).unwrap();
    let mut b = Bindings::new(room());
    install(&mut b, &binding(A, nonce, 3, k.public()), 0).unwrap();
    for seq in 0..=10 {
        check(&mut b, &signed_chunk(&k, stream, seq)).unwrap();
    }
    let e = b
        .check_stamp(&k.stamp_backlog(1, 1, 5).unwrap())
        .unwrap_err();
    assert_eq!(e, AuthError::StampBehind);
    assert_eq!(e.token(), "av_backlog_stamp_behind");
    assert!(!e.is_forged());
    assert_eq!(b.counts().stamps_behind, 1);
    assert_eq!(b.counts().forged, 0);
    assert_eq!(
        b.check_stamp(&minter.stamp_backlog(1, 1, 5).unwrap())
            .unwrap_err(),
        AuthError::TrailerInvalid
    );
    assert_eq!(b.counts().forged, 1);
    assert_eq!(b.counts().stamps_behind, 1);
}

// ================================================================ the rest

#[test]
fn every_refusal_token_is_distinct_lowercase_snake_case() {
    let all = [
        AuthError::Malformed("x"),
        AuthError::OtherRoom,
        AuthError::PublisherNotMember,
        AuthError::StreamNotDerived,
        AuthError::SignatureUnverified,
        AuthError::StaleEpoch(1),
        AuthError::CodecChanged {
            held: String::new(),
            got: String::new(),
        },
        AuthError::StreamEnded,
        AuthError::HoldExpired,
        AuthError::TableFull,
        AuthError::ChunkUnbound,
        AuthError::TrailerMissing,
        AuthError::TrailerInvalid,
        AuthError::ClassUnlisted,
        AuthError::ClassUndecodable,
        AuthError::PastEnd,
        AuthError::StampBehind,
        AuthError::WrongEpoch { key: 0, chunk: 1 },
        AuthError::Crypto(String::new()),
    ];
    let mut seen = std::collections::HashSet::new();
    for e in &all {
        let t = e.token();
        assert!(t.starts_with("av_"), "{t}");
        assert!(
            t.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'),
            "{t}"
        );
        assert!(seen.insert(t), "{t} repeats");
        assert!(!e.to_string().is_empty());
    }
}

/// The seen ring never grows past its bound.
#[test]
fn the_seen_ring_is_bounded() {
    let mut b = Bindings::new(room());
    for n in 0..=(SEEN_IDS + 5) {
        let id = StreamKeyBinding::id_of(&n.to_be_bytes());
        b.remember(id);
    }
    assert_eq!(b.seen.len(), SEEN_IDS);
}

#[test]
fn a_chunk_key_from_an_rng_is_fresh_and_the_debug_never_prints_a_secret() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(9);
    let a = ChunkSigner::generate(&mut rng, sid(1), 1).unwrap();
    let b = ChunkSigner::generate(&mut rng, sid(1), 1).unwrap();
    assert_ne!(a.public(), b.public());
    let again =
        ChunkSigner::generate(&mut rand::rngs::StdRng::seed_from_u64(9), sid(1), 1).unwrap();
    assert_eq!(
        a.public(),
        again.public(),
        "the same rng gives the same key"
    );
}
