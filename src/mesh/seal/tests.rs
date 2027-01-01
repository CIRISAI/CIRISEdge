//! Tests of the per-frame seal. Run with `-- mesh::seal`.

use std::collections::HashSet;
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{CryptoRng, RngCore, SeedableRng};
use serde_json::Value;

use super::*;
use crate::mesh::handshake::{
    InitiatorHandshake, InitiatorStep, PromotionStep, ResponderHandshake, ResponderStep,
    SoftStatic, StaticDecap,
};

const IID: &str = "seal-test-initiator";
const RID: &str = "seal-test-responder";

/// Both ends of one link, with the promotion's keys held back.
struct World {
    i: LinkSeal,
    r: LinkSeal,
    ik1: SessionKeys,
    rk1: SessionKeys,
}

fn world() -> World {
    let link = LinkId([3; 16]);
    let resp: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&[1; 32]));
    let init = Arc::new(SoftStatic::from_seed(&[2; 32]));
    let init_pub = init.public();
    let mut rng = StdRng::seed_from_u64(11);
    let (mut ih, parts) =
        InitiatorHandshake::start(link, IID, RID, &resp.public(), Some(init), 402, &mut rng)
            .unwrap();
    let ResponderStep::Answer {
        parts_to_send,
        keys: rk0,
        state: mut rh,
        ..
    } = ResponderHandshake::accept(link, RID, &resp, |_, _| None, &parts, 402, &mut rng).unwrap()
    else {
        panic!("answer expected");
    };
    let mut ik0 = None;
    let mut ctkc = vec![];
    for p in &parts_to_send {
        if let InitiatorStep::Keyed {
            keys,
            confirm_frame_plaintext,
            ..
        } = ih.on_parts(p).unwrap()
        {
            ik0 = Some(keys);
            ctkc = confirm_frame_plaintext;
        }
    }
    rh.confirm(&ctkc).unwrap();
    let msg3 = rh.promote(&init_pub, &mut rng).unwrap();
    let rk1 = rh.keys().clone();
    let mut ik1 = None;
    let mut ctkc2 = vec![];
    for p in &msg3 {
        if let PromotionStep::Rekeyed {
            keys,
            confirm_frame_plaintext,
            ..
        } = ih.on_promotion(p).unwrap()
        {
            ik1 = Some(keys);
            ctkc2 = confirm_frame_plaintext;
        }
    }
    rh.confirm_promotion(&ctkc2).unwrap();
    World {
        i: LinkSeal::new(&ik0.unwrap(), Role::Initiator, link),
        r: LinkSeal::new(&rk0, Role::Responder, link),
        ik1: ik1.unwrap(),
        rk1,
    }
}

/// Catches a layout or direction error on any lane.
#[test]
fn a_frame_round_trips_both_directions_on_every_lane() {
    let mut w = world();
    for lane in Lane::ALL {
        for pt in [&b""[..], b"x", b"hello over the link"] {
            let f = w.i.seal(lane, pt).unwrap();
            assert_eq!(w.r.open(lane, &f).unwrap(), pt);
            let f = w.r.seal(lane, pt).unwrap();
            assert_eq!(w.i.open(lane, &f).unwrap(), pt);
        }
    }
}

/// Catches a lane that is not bound into the frame.
#[test]
fn a_frame_sealed_on_one_lane_does_not_open_on_another() {
    let mut w = world();
    let f = w.i.seal(Lane::Channel, b"data").unwrap();
    for other in [
        Lane::Resource,
        Lane::Request,
        Lane::Response,
        Lane::Datagram,
    ] {
        assert_eq!(w.r.open(other, &f).unwrap_err(), SealError::OpenFailed);
    }
}

/// Catches one key serving both directions.
#[test]
fn a_frame_does_not_open_under_the_senders_own_direction() {
    let mut w = world();
    let f = w.i.seal(Lane::Channel, b"data").unwrap();
    assert_eq!(
        w.i.open(Lane::Channel, &f).unwrap_err(),
        SealError::OpenFailed
    );
}

/// Catches any byte of the frame, header or body, that is not authenticated.
#[test]
fn a_flipped_bit_anywhere_in_a_frame_is_refused() {
    let mut w = world();
    let f = w.i.seal(Lane::Request, b"twenty bytes of data").unwrap();
    for byte in 0..f.len() {
        for bit in 0..8 {
            let mut g = f.clone();
            g[byte] ^= 1 << bit;
            assert!(
                w.r.open(Lane::Request, &g).is_err(),
                "byte {byte} bit {bit} was accepted"
            );
        }
    }
    assert_eq!(
        w.r.open(Lane::Request, &f).unwrap(),
        b"twenty bytes of data"
    );
}

/// Catches a bad tag that reads differently by cause, and a crash on short or
/// huge input.
#[test]
fn a_bad_tag_has_one_error_whatever_the_cause() {
    let mut w = world();
    let f = w.i.seal(Lane::Channel, b"payload").unwrap();
    let mut body = f.clone();
    body[12] ^= 1;
    let mut tag = f.clone();
    let n = tag.len();
    tag[n - 1] ^= 1;
    let mut counter = f.clone();
    counter[9] ^= 1;
    let mut a = [
        w.r.open(Lane::Channel, &body),
        w.r.open(Lane::Channel, &tag),
        w.r.open(Lane::Channel, &counter),
        w.r.open(Lane::Datagram, &f),
    ]
    .map(|r| r.unwrap_err().token());
    a.sort_unstable();
    assert!(a.iter().all(|t| *t == "seal_open_failed"), "{a:?}");
    assert_eq!(
        w.r.open(Lane::Channel, &[]).unwrap_err(),
        SealError::Truncated
    );
    let huge = vec![2u8; DEFAULT_MAX_FRAME + 1];
    assert_eq!(
        w.r.open(Lane::Channel, &huge).unwrap_err(),
        SealError::FrameTooLarge
    );
}

/// Catches a repeat that is delivered twice, an out-of-order frame inside the
/// window that is refused, and a frame older than the window that is accepted.
#[test]
fn a_repeat_is_refused_and_an_out_of_order_frame_in_the_window_opens_once() {
    let mut w = world();
    let frames: Vec<Vec<u8>> = (0..200u8)
        .map(|n| w.i.seal(Lane::Channel, &[n]).unwrap())
        .collect();
    assert_eq!(w.r.open(Lane::Channel, &frames[5]).unwrap(), [5]);
    assert_eq!(w.r.open(Lane::Channel, &frames[3]).unwrap(), [3]);
    assert_eq!(w.r.open(Lane::Channel, &frames[9]).unwrap(), [9]);
    assert_eq!(
        w.r.open(Lane::Channel, &frames[3]).unwrap_err(),
        SealError::Replayed
    );
    assert_eq!(
        w.r.open(Lane::Channel, &frames[9]).unwrap_err(),
        SealError::Replayed
    );
    assert_eq!(w.r.open(Lane::Channel, &frames[0]).unwrap(), [0]);
    assert!(!SealError::Replayed.closes_link());
    assert_eq!(w.r.open(Lane::Channel, &frames[199]).unwrap(), [199]);
    // Older than the 128-frame window: dropped, though the tag verifies.
    assert_eq!(
        w.r.open(Lane::Channel, &frames[10]).unwrap_err(),
        SealError::Replayed
    );
    assert_eq!(w.r.replay_count(), 3);
}

/// Catches the phase rules: the first frame after a re-key opens, old-phase
/// frames in flight still open, and they do not after `retire_previous`.
#[test]
fn rekey_opens_the_new_phase_keeps_the_old_until_retired_and_sends_new() {
    let mut w = world();
    let old_a = w.i.seal(Lane::Channel, b"old a").unwrap();
    let old_b = w.i.seal(Lane::Channel, b"old b").unwrap();
    let old_c = w.i.seal(Lane::Datagram, b"old c").unwrap();
    // Responder promotes: seal the promotion under old keys, then rekey.
    let before = w.r.seal(Lane::Channel, b"msg3").unwrap();
    w.r.rekey(&w.rk1.clone(), 1).unwrap();
    assert_eq!(w.i.open(Lane::Channel, &before).unwrap(), b"msg3");
    w.i.rekey(&w.ik1.clone(), 1).unwrap();
    assert_eq!((w.i.phase(), w.r.phase()), (1, 1));

    let first = w.i.seal(Lane::Channel, b"CTKC'").unwrap();
    assert_eq!(first[1], 1, "sends under the newest phase");
    assert_eq!(w.r.open(Lane::Channel, &first).unwrap(), b"CTKC'");
    // Phase 1 seen on Channel retires phase 0 there only.
    assert_eq!(
        w.r.open(Lane::Channel, &old_a).unwrap_err(),
        SealError::StalePhase
    );
    assert!(!SealError::StalePhase.closes_link());
    assert_eq!(w.r.open(Lane::Datagram, &old_c).unwrap(), b"old c");
    w.r.retire_previous();
    assert_eq!(
        w.r.open(Lane::Channel, &old_b).unwrap_err(),
        SealError::StalePhase
    );
    assert_eq!(w.r.stale_phase_count(), 2);
    // Both directions work in phase 1.
    let back = w.r.seal(Lane::Channel, b"back").unwrap();
    assert_eq!(w.i.open(Lane::Channel, &back).unwrap(), b"back");
    // Counters continued across the phase change.
    assert_eq!(u64::from_be_bytes(first[2..10].try_into().unwrap()), 2);
}

/// Catches an unknown phase accepted, phase 1 accepted before a re-key, and a
/// second or wrong-numbered re-key.
#[test]
fn unknown_phases_and_bad_rekeys_are_refused_by_name() {
    let mut w = world();
    let f = w.i.seal(Lane::Channel, b"data").unwrap();
    let mut p2 = f.clone();
    p2[1] = 2;
    assert_eq!(
        w.r.open(Lane::Channel, &p2).unwrap_err(),
        SealError::UnknownPhase
    );
    let mut p1 = f.clone();
    p1[1] = 1;
    assert_eq!(
        w.r.open(Lane::Channel, &p1).unwrap_err(),
        SealError::PhaseBeforePromotion
    );
    let mut v1 = f.clone();
    v1[0] = 1;
    assert_eq!(
        w.r.open(Lane::Channel, &v1).unwrap_err(),
        SealError::V1Refused
    );
    assert_eq!(
        w.r.rekey(&w.rk1.clone(), 0).unwrap_err(),
        SealError::BadPhase
    );
    assert_eq!(
        w.r.rekey(&w.rk1.clone(), 2).unwrap_err(),
        SealError::BadPhase
    );
    w.r.rekey(&w.rk1.clone(), 1).unwrap();
    assert_eq!(
        w.r.rekey(&w.rk1.clone(), 1).unwrap_err(),
        SealError::AlreadyPromoted
    );
}

/// Catches a counter that repeats. The counters of 10,000 seals across lanes
/// are collected into a set.
#[test]
fn counters_never_repeat_across_ten_thousand_seals() {
    let mut w = world();
    let mut seen = HashSet::new();
    let mut last = [None::<u64>; 5];
    for n in 0..10_000usize {
        let lane = Lane::ALL[n % 5];
        let f = w.i.seal(lane, b"x").unwrap();
        let c = u64::from_be_bytes(f[2..10].try_into().unwrap());
        assert!(seen.insert((lane.as_u8(), c)), "counter repeated");
        let slot = &mut last[lane_index(lane)];
        assert!(slot.is_none_or(|p| c > p), "counter not increasing");
        *slot = Some(c);
    }
    assert_eq!(seen.len(), 10_000);
}

/// Catches a counter that wraps instead of refusing.
#[test]
fn a_spent_counter_is_refused_before_it_could_wrap() {
    let mut w = world();
    w.i.next[lane_index(Lane::Channel)] = Some(u64::MAX - 1);
    assert!(w.i.seal(Lane::Channel, b"last").is_ok());
    let e = w.i.seal(Lane::Channel, b"one too many").unwrap_err();
    assert_eq!(e.token(), "seal_counter_exhausted");
    assert_eq!(w.i.seal(Lane::Channel, b"again").unwrap_err(), e);
    // Other lanes are unaffected.
    assert!(w.i.seal(Lane::Datagram, b"fine").is_ok());
}

/// Catches an oversize plaintext being sealed.
#[test]
fn an_oversize_plaintext_is_refused_and_leaves_the_link_open() {
    let mut w = world();
    let mut s = LinkSeal::new(&w.ik1, Role::Initiator, LinkId([3; 16])).with_max_frame(100);
    let e = s.seal(Lane::Channel, &[0; 100]).unwrap_err();
    assert_eq!(e, SealError::PlaintextTooLarge);
    assert!(!e.closes_link());
    assert!(w.i.seal(Lane::Channel, &[0; 100]).is_ok());
}

/// Catches a token without the prefix, or a duplicated token.
#[test]
fn every_seal_error_token_is_prefixed_and_distinct() {
    use SealError::*;
    let all = [
        Truncated,
        V1Refused,
        VersionUnsupported,
        UnknownPhase,
        PhaseBeforePromotion,
        OpenFailed,
        AlreadyPromoted,
        BadPhase,
        Replayed,
        StalePhase,
        CounterExhausted,
        FrameTooLarge,
        PlaintextTooLarge,
    ];
    let set: HashSet<_> = all.iter().map(SealError::token).collect();
    assert_eq!(set.len(), all.len());
    assert!(set.iter().all(|t| t.starts_with("seal_")));
    // The register's names, exactly (#1056): the five registered, then the rest.
    let want: HashSet<&str> = [
        "seal_v1_refused",
        "seal_unknown_phase",
        "seal_phase_before_promotion",
        "seal_open_failed",
        "seal_stale_phase",
        "seal_truncated",
        "seal_version_unsupported",
        "seal_replayed",
        "seal_already_promoted",
        "seal_bad_phase",
        "seal_counter_exhausted",
        "seal_frame_too_large",
        "seal_plaintext_too_large",
    ]
    .into_iter()
    .collect();
    assert_eq!(set, want);
}

/// R1/R2 support: `seal_with` consumes the counter only when the send
/// succeeds, so a refused send leaves nothing skipped. Catches a counter that
/// moves on a frame that never left.
#[test]
fn seal_with_consumes_the_counter_only_when_the_send_succeeds() {
    let mut w = world();
    let counter = |f: &[u8]| u64::from_be_bytes(f[2..10].try_into().unwrap());
    let first =
        w.i.seal_with(Lane::Datagram, b"a", |f| Ok::<_, ()>(counter(f)))
            .unwrap();
    assert_eq!(first, 0);
    let refused =
        w.i.seal_with(Lane::Datagram, b"b", |_| Err::<u64, _>("busy"));
    assert_eq!(refused, Err(SealWithError::Send("busy")));
    let next =
        w.i.seal_with(Lane::Datagram, b"c", |f| Ok::<_, ()>(counter(f)))
            .unwrap();
    assert_eq!(next, 1, "the refused frame took no counter");
    // The other lanes are untouched.
    let ch = w.i.seal(Lane::Channel, b"x").unwrap();
    assert_eq!(counter(&ch), 0);
}

fn counting(start: u8) -> [u8; 32] {
    std::array::from_fn(|i| start.wrapping_add(u8::try_from(i).unwrap()))
}

/// The ruled known answer of the per-hop media key: for a direction key of
/// bytes 0x00..0x1f and a link id of bytes 0xa0..0xaf, HKDF-SHA256 with the
/// link id as salt and `CIRIS-E1-HOP-SEAL-V1` as info gives the pinned bytes.
/// Catches a wrong salt, info, or length, or the wrong direction's key.
#[test]
fn the_hop_key_matches_the_ruled_known_answer() {
    let link = LinkId(std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap()));
    let s = LinkSeal::from_direction_keys_for_test(counting(0), counting(0x80), link);
    let hk = s.hop_keys();
    assert_eq!(
        hex::encode(hk.seal.as_bytes()),
        "eaa390793574ae9352a4c4df85c50bccea8e3e70a2987ff5f4cb42e916e0f473"
    );
    assert_ne!(hk.seal, hk.open, "the two directions differ");
    assert_eq!((hk.phase, hk.open_previous), (0, None));
    assert_eq!(format!("{:?}", hk.seal), "HopKey(..)");
}

/// The hop key is not the link seal key, and the two ends agree: A's seal key
/// is B's open key and the reverse, in both phases; a re-key moves the seal
/// direction on and keeps the old open key as `open_previous` until retired.
#[test]
fn hop_keys_differ_from_the_link_key_match_across_the_link_and_follow_a_rekey() {
    let mut w = world();
    let (hi, hr) = (w.i.hop_keys(), w.r.hop_keys());
    assert_eq!(hi.seal, hr.open);
    assert_eq!(hi.open, hr.seal);
    assert_ne!(hi.seal, hi.open);
    assert_eq!(hi.phase, 0);
    let link_key = ciris_crypto::transit::link_seal_key(&w.i.send0, &w.i.link_id);
    assert_ne!(hi.seal.as_bytes(), &*link_key, "not the link seal key");
    // Re-key both ends.
    w.i.rekey(&w.ik1.clone(), 1).unwrap();
    w.r.rekey(&w.rk1.clone(), 1).unwrap();
    let (ni, nr) = (w.i.hop_keys(), w.r.hop_keys());
    assert_eq!(ni.phase, 1);
    assert_ne!(ni.seal, hi.seal, "the seal direction changed");
    assert_ne!(ni.open, hi.open);
    assert_eq!(ni.seal, nr.open);
    assert_eq!(ni.open, nr.seal);
    assert_eq!(ni.open_previous, Some(hi.open.clone()), "the old open key");
    assert_eq!(nr.open_previous, Some(hr.open.clone()));
    w.i.retire_previous();
    assert_eq!(w.i.hop_keys().open_previous, None, "retired");
    assert_eq!(
        w.i.hop_keys().seal,
        ni.seal,
        "retiring changes no current key"
    );
}

// ---- known answers --------------------------------------------------------

const SEAL_KAT: &str = include_str!("transit_seal_frame_v2_v1.json");
const CTKX_KAT: &str = include_str!("../handshake/transit_ctkx_v2_v1.json");

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

struct Replay {
    bytes: Vec<u8>,
    at: usize,
}

impl RngCore for Replay {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.at + dest.len();
        dest.copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Replay {}

/// The vector chain's keys through the real handshake driver: phase-0 and
/// phase-1 keys for both ends.
fn kat_keys() -> ([SessionKeys; 2], [SessionKeys; 2], LinkId) {
    let doc: Value = serde_json::from_str(CTKX_KAT).unwrap();
    let case = &doc["handshakes"][2];
    assert_eq!(case["name"], "first_contact_unbound_static");
    let prom = &doc["promotions"][0];
    let i = &case["inputs"];
    let link = LinkId(hx(&i["link_id"]).try_into().unwrap());
    let sr: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(
        &hx(&i["responder_static_seed"]).try_into().unwrap(),
    ));
    let si = Arc::new(SoftStatic::from_seed(
        &hx(&i["initiator_static_seed"]).try_into().unwrap(),
    ));
    let si_pub = si.public();
    let mut ri = Replay {
        bytes: [
            hx(&i["initiator_ephemeral_seed"]),
            hx(&i["ct1_encaps_rand"]),
        ]
        .concat(),
        at: 0,
    };
    let iid = i["initiator_key_id"].as_str().unwrap();
    let rid = i["responder_key_id"].as_str().unwrap();
    let (mut ih, parts) =
        InitiatorHandshake::start(link, iid, rid, &sr.public(), Some(si), 400, &mut ri).unwrap();
    let mut rr = Replay {
        bytes: [hx(&i["ct2_encaps_rand"]), hx(&i["ct3_encaps_rand"])].concat(),
        at: 0,
    };
    let ResponderStep::Answer {
        parts_to_send,
        keys: rk0,
        state: mut rh,
        ..
    } = ResponderHandshake::accept(link, rid, &sr, |_, _| None, &parts, 400, &mut rr).unwrap()
    else {
        panic!("answer");
    };
    let (mut ik0, mut ctkc) = (None, vec![]);
    for p in &parts_to_send {
        if let InitiatorStep::Keyed {
            keys,
            confirm_frame_plaintext,
            ..
        } = ih.on_parts(p).unwrap()
        {
            ik0 = Some(keys);
            ctkc = confirm_frame_plaintext;
        }
    }
    rh.confirm(&ctkc).unwrap();
    let mut rp = Replay {
        bytes: hx(&prom["inputs"]["ct3_prime_encaps_rand"]),
        at: 0,
    };
    let msg3 = rh.promote(&si_pub, &mut rp).unwrap();
    let rk1 = rh.keys().clone();
    let mut ik1 = None;
    for p in &msg3 {
        if let PromotionStep::Rekeyed { keys, .. } = ih.on_promotion(p).unwrap() {
            ik1 = Some(keys);
        }
    }
    ([rk0, rk1], [ik0.unwrap(), ik1.unwrap()], link)
}

/// Verify's seal-frame known answers (25 scripted receiver sequences, frame
/// bytes recorded) are driven through `LinkSeal`: every plaintext, every
/// refusal by name, and both drop counters. Catches any drift from the
/// upstream layout or its replay and phase rules.
#[test]
fn the_upstream_seal_known_answers_are_reproduced_through_the_wrapper() {
    let (resp, init, link) = kat_keys();
    let doc: Value = serde_json::from_str(SEAL_KAT).unwrap();
    let seqs = doc["sequences"].as_array().unwrap();
    assert_eq!(seqs.len(), 25);
    for seq in seqs {
        let name = seq["name"].as_str().unwrap();
        let (role, keys) = match seq["receiver"].as_str().unwrap() {
            "responder" => (Role::Responder, &resp),
            _ => (Role::Initiator, &init),
        };
        let mut seal = LinkSeal::new(&keys[0], role, link);
        for (n, step) in seq["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} step {n}");
            let expect = step["expect"].as_str().unwrap();
            match step["op"].as_str().unwrap() {
                "open" => {
                    let lane = match step["lane"].as_str().unwrap() {
                        "channel" => Lane::Channel,
                        "resource" => Lane::Resource,
                        "request" => Lane::Request,
                        "response" => Lane::Response,
                        _ => Lane::Datagram,
                    };
                    let got = seal.open(lane, &hx(&step["frame"]));
                    match expect {
                        "plaintext" => assert_eq!(got.unwrap(), hx(&step["plaintext"]), "{at}"),
                        "dropped_stale" => {
                            assert_eq!(got.unwrap_err(), SealError::StalePhase, "{at}");
                        }
                        "dropped_replay" => {
                            assert_eq!(got.unwrap_err(), SealError::Replayed, "{at}");
                        }
                        "close" => {
                            // The vector's error name is the register's name.
                            let want = step["error"].as_str().unwrap();
                            assert_eq!(got.unwrap_err().token(), want, "{at}");
                        }
                        other => panic!("{at}: {other}"),
                    }
                }
                "promote" => {
                    let r = seal.rekey(&keys[1], 1);
                    if expect == "close" {
                        let want = step["error"].as_str().unwrap();
                        assert_eq!(r.unwrap_err().token(), want, "{at}");
                    } else {
                        r.unwrap();
                    }
                }
                "retire_phase0" => seal.retire_previous(),
                other => panic!("{at}: op {other}"),
            }
        }
        assert_eq!(
            seal.stale_phase_count(),
            seq["seal_stale_phase"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            seal.replay_count(),
            seq["seal_dropped_replay"].as_u64().unwrap(),
            "{name}"
        );
    }
}

/// The key a node gives its carrier for a link's packets is CIRISVerify's
/// `link_carrier_key` (`CIRIS-E1-LINK-CARRIER-V1`), byte for byte: the four
/// known answers of its `transit_link_stream_v2.json` (`carrier_keys`,
/// `carrier_keys_other`). Would catch another label, the direction keys in the
/// other order, or a key that does not depend on the link.
#[test]
fn the_carrier_key_has_verifys_known_answers() {
    let h = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let h32 = |s: &str| <[u8; 32]>::try_from(h(s)).unwrap();
    let link = |s: &str| LinkId(<[u8; 16]>::try_from(h(s)).unwrap());
    let (a0, b0) = (
        "d27ed907a4bd51e67821f9d81b8dc7db036b702644a5ab1f20cead2abff81eb9",
        "23c1200674c4828ad2305a2b319b636ce11397e52c6500a4bdf2634c1ab2d2dc",
    );
    let (a1, b1) = (
        "6fe70821493c33016f9eb2a0e73a8c8af37e4673c87cd3814de175a077fdff9d",
        "1ec4dbe4b02d89d7c48aef7ec3b119bacc16f331bb41127db48e75475c655976",
    );
    let (l, other) = (
        "f1d3fa65a36e9ffb723ffe91efb52478",
        "f0d2fb64a26f9efa733eff90eeb42579",
    );
    for (what, i2r, r2i, id, key) in [
        (
            "phase 0",
            a0,
            b0,
            l,
            "8e4a84b4715b13492c817e365018f978b66079fea43fd3ba015922fa4411a440",
        ),
        (
            "phase 1",
            a1,
            b1,
            l,
            "dd1df31ca8ff2b41a15b3d91a44acfd3bd388bd59b2a1210f8c29bc8ca3cfe23",
        ),
        (
            "the direction keys in the other order",
            b0,
            a0,
            l,
            "3c0165042ab435a242f3d56f91af3ea0aab25f341361efa0f79a7ee9a5a34709",
        ),
        (
            "another link id",
            a0,
            b0,
            other,
            "c3c7003741def48b8d322408a441698dc20ce42274aa952c2305fdb8d80963ca",
        ),
    ] {
        let seal = LinkSeal::from_direction_keys_for_test(h32(i2r), h32(r2i), link(id));
        assert_eq!(*seal.stream_carrier_key(), h32(key), "{what}");
    }
}
