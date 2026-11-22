//! Range fingerprints, step A: the construction's known answers, the wire,
//! and the receiver's state machine (design §9 witnesses owned by step A).

use super::*;

fn x(i: u32) -> [u8; 32] {
    Sha256::digest(format!("ciris-rf-vector-{i}").as_bytes()).into()
}

fn kat_salt() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    s
}

/// The sender's side, as the reference: filter FIRST, then salt and sum
/// (R1). Every receiver answer below is checked against this.
fn sender_fp(
    plane: &str,
    prefix: &str,
    salt: &[u8; 32],
    set: &[[u8; 32]],
    exclude: &HashSet<[u8; 32]>,
    pk: &[String],
) -> (u64, String) {
    let mut acc = Acc::default();
    for h in set {
        if in_prefix(h, prefix)
            && !exclude.contains(h)
            && !pk
                .iter()
                .any(|p| p.len() > prefix.len() && p.starts_with(prefix) && in_prefix(h, p))
        {
            acc.add(&elem(salt, h));
        }
    }
    (acc.count(), hex::encode(node_fp(plane, prefix, &acc)))
}

fn fp_of(plane: &str, prefix: &str, salt: &[u8; 32], set: &[[u8; 32]]) -> String {
    sender_fp(plane, prefix, salt, set, &HashSet::new(), &[]).1
}

// ─── Witness 18: the FSD §3.4.2 known-answer vectors, byte for byte ─────

#[test]
fn known_answer_vectors_reproduce_fsd_3_4_2() {
    let s = kat_salt();
    let xs: Vec<[u8; 32]> = (0..4).map(x).collect();
    assert_eq!(
        hex::encode(xs[0]),
        "eb508c89d15536335c7c2009f9166e6577f2f4155bdbe8bb6dad116ff3946d29"
    );
    assert_eq!(
        hex::encode(xs[3]),
        "d5d55d7ae7725dd2775b8c038b8697f4adc99bef7f1b060dc9d2a62ee59246ee"
    );
    let mut e0 = Acc::default();
    e0.add(&elem(&s, &xs[0]));
    assert_eq!(
        hex::encode(e0.sum_le()),
        "3ce04fd7d2d80d6f15a18e1345cc6688ab54f0ea3a201bca8c5d78673d0d4d51"
    );
    assert_eq!(
        fp_of("key", "", &s, &[]),
        "424536b38733e31120b522bb3d906fef",
        "V1"
    );
    assert_eq!(
        fp_of("key", "", &s, &xs),
        "6b0ceedb4be4d229f583ab2129e78b17",
        "V2"
    );
    let mut v2 = Acc::default();
    xs.iter().for_each(|h| v2.add(&elem(&s, h)));
    assert_eq!(
        hex::encode(v2.sum_le()),
        "126990de50d21e21f249526b14de9adfb5233783ad5a369ec08beb8cf1403e07",
        "V2 wraps"
    );
    assert_eq!(
        fp_of("key", "e", &s, &xs),
        "f42b8c0a2585fe2c1abfe267731bb4e4",
        "V3"
    );
    assert_eq!(
        fp_of("identity_occurrence", "", &s, &xs),
        "4219528fc526b10ff80c4c3419bd9baf",
        "V4"
    );
    let mut s2 = [0u8; 32];
    for (i, b) in s2.iter_mut().enumerate() {
        *b = u8::try_from(i + 32).unwrap();
    }
    assert_eq!(
        fp_of("key", "", &s2, &xs),
        "b4f22081a2fd177ea367cd2d1f43fec2",
        "V5"
    );
    assert_eq!(
        fp_of("key", "", &s, &xs[..3]),
        "5ab8ad56d241203063179fdf44176e59",
        "V6"
    );
    assert_eq!(
        fp_of("key", "eb5", &s, &xs),
        "54b68f91e5e75e11a19a0b51808ea1c4",
        "V7"
    );
    assert_eq!(
        fp_of("key", "0", &s, &xs),
        "b54121e4e71812a2a2640c382ab3eddd",
        "V8"
    );
    assert_eq!(
        fp_of("key", "eb508c89", &s, &xs),
        "e732ee33209b5da52ff7f3b57d5f1e5a",
        "V9"
    );
    assert_eq!(hex::encode(salt_tag(&s)), "5b816966", "T1");
}

#[test]
fn tag_lengths_are_the_fsds() {
    assert_eq!(ELEM_TAG.len(), 16);
    assert_eq!(NODE_TAG.len(), 16);
    assert_eq!(SALT_TAG_TAG.len(), 15);
}

#[test]
fn add_then_sub_is_identity_and_wraps() {
    let s = kat_salt();
    let mut a = Acc::default();
    for i in 0..50 {
        a.add(&elem(&s, &x(i)));
    }
    let before = a;
    let e = elem(&s, &x(999));
    a.add(&e);
    a.sub(&e);
    assert_eq!(a, before);
    let mut z = Acc::default();
    z.sub(&e);
    z.add(&e);
    assert_eq!(z, Acc::default());
}

#[test]
fn prefix_bounds_cover_exactly_the_prefix() {
    for p in ["", "0", "e", "f", "eb", "ff", "3f2", "fff", "eb508c89"] {
        let (lo, hi) = prefix_bounds(p);
        for i in 0..2000 {
            let h = x(i);
            let inside = h >= lo && hi.is_none_or(|hi| h < hi);
            assert_eq!(
                inside,
                in_prefix(&h, p),
                "prefix {p} hash {}",
                hex::encode(h)
            );
        }
    }
    assert_eq!(prefix_bounds("ff").1, None);
}

// ─── The wire (witness 4, the lenient member, the compact decode) ───────

#[test]
fn rf_summary_round_trips_and_marker_is_small() {
    let m = RfSummary::marker("AAAAAAAAAAA", true);
    let j = serde_json::to_string(&m).unwrap();
    assert_eq!(j, r#"{"v":1,"ep":"AAAAAAAAAAA","e":1}"#);
    let back: RfSummary = serde_json::from_str(&j).unwrap();
    assert_eq!(back, m);
    assert!(!back.is_fingerprinted());
}

#[test]
fn compact_hashes_and_bodies_round_trip() {
    let hs: Vec<[u8; 32]> = (0..5).map(x).collect();
    let enc = encode_compact_hashes(&hs);
    assert_eq!(enc.len(), (5usize * 32 * 4).div_ceil(3));
    assert_eq!(decode_compact_hashes(&enc), hs);
    let before = RF_COMPACT_DECODE_FAILED.load(Ordering::Relaxed);
    assert!(decode_compact_hashes("not base64!!").is_empty());
    // 31 bytes: not a whole number of hashes.
    assert!(decode_compact_hashes(&b64().encode([7u8; 31])).is_empty());
    assert!(RF_COMPACT_DECODE_FAILED.load(Ordering::Relaxed) >= before + 2);
    let body = br#"{"attestation":{"attestation_id":"a"}}"#;
    assert_eq!(
        decode_compact_body(&encode_compact_body(body)).unwrap(),
        body.to_vec()
    );
}

#[test]
fn process_epoch_is_stable_within_a_process() {
    assert_eq!(process_epoch(), process_epoch());
    assert_eq!(b64().decode(process_epoch()).unwrap().len(), 8);
}

// ─── The receiver ───────────────────────────────────────────────────────

const PEER: &str = "peer-a";

struct Sender {
    salt: [u8; 32],
    ep: String,
    sid: u32,
    plane: EnvelopeKind,
}

impl Sender {
    fn new(seed: u8, plane: EnvelopeKind) -> Self {
        Self {
            salt: [seed; 32],
            ep: format!("ep{seed}"),
            sid: 7,
            plane,
        }
    }

    /// An RF Summary over `set` with `nodes` (prefixes), listing `head` as
    /// head rows and `listed` ranges completely.
    fn summary(
        &mut self,
        set: &[[u8; 32]],
        nodes: &[&str],
        head: &[[u8; 32]],
        lc: &[&str],
    ) -> (RfSummary, Vec<EnvelopeRef>) {
        self.sid = self.sid.wrapping_add(1);
        let exclude: HashSet<[u8; 32]> = head.iter().copied().collect();
        let plane = self.plane.as_wire_str();
        let n = nodes
            .iter()
            .map(|p| {
                let (c, f) = sender_fp(plane, p, &self.salt, set, &exclude, &[]);
                ((*p).to_owned(), c, f)
            })
            .collect();
        let mut refs: Vec<EnvelopeRef> = head
            .iter()
            .map(|h| EnvelopeRef {
                envelope_hash: *h,
                seq: 0,
            })
            .collect();
        for p in lc {
            refs.extend(set.iter().filter(|h| in_prefix(h, p)).map(|h| EnvelopeRef {
                envelope_hash: *h,
                seq: 0,
            }));
        }
        let rf = RfSummary {
            v: RF_VERSION,
            a: Some(ALG_SALTED_SUM),
            ep: Some(self.ep.clone()),
            salt: Some(encode_salt(&self.salt)),
            sid: Some(self.sid),
            n,
            lc: lc.iter().map(|p| (*p).to_owned()).collect(),
            ..RfSummary::default()
        };
        (rf, refs)
    }
}

/// B's view: which listed hashes it holds (`held`), refuses for now
/// (`suppressed`), or wants.
struct Bview {
    held: HashSet<[u8; 32]>,
    suppressed: HashSet<[u8; 32]>,
}

impl Bview {
    fn wants(&self, refs: &[EnvelopeRef]) -> (HashSet<[u8; 32]>, HashSet<[u8; 32]>) {
        let raw: HashSet<[u8; 32]> = refs
            .iter()
            .map(|r| r.envelope_hash)
            .filter(|h| !self.held.contains(h))
            .collect();
        let fin: HashSet<[u8; 32]> = raw
            .iter()
            .filter(|h| !self.suppressed.contains(*h))
            .copied()
            .collect();
        (raw, fin)
    }
}

fn answer(
    rx: &mut RfReceiver,
    s: &Sender,
    rf: &RfSummary,
    refs: &[EnvelopeRef],
    b: &Bview,
    now: Instant,
) -> RxAnswer {
    let (raw, fin) = b.wants(refs);
    rx.answer(&RxInput {
        peer: PEER,
        kind: s.plane,
        rf,
        refs,
        raw_want: &raw,
        final_want: &fin,
        still_settled: &|h| b.suppressed.contains(h),
        page: 1024,
        now,
    })
}

fn ids(n: u32) -> Vec<[u8; 32]> {
    (0..n).map(x).collect()
}

/// Witness 19 (asymmetric sets, finding 1): A offers 50, B holds those 50 and
/// 30,000 more. After A lists the plane completely once, the root matches and
/// stays matched; B's mirror is never larger than what A listed.
#[test]
fn asymmetric_sets_converge_and_the_mirror_holds_only_what_a_listed_19() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(1, EnvelopeKind::Key);
    let offer = ids(50);
    let mut held: HashSet<[u8; 32]> = (0..30_050).map(x).collect();
    held.extend(offer.iter().copied());
    let b = Bview {
        held,
        suppressed: HashSet::new(),
    };
    let now = Instant::now();
    // Round 1: an empty mirror; the root differs.
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, now);
    assert_eq!(ans.diff.m, Vec::<String>::new());
    assert!(
        ans.diff.l == vec![String::new()],
        "50 ≤ a page, B holds none of it in M: list"
    );
    // Round 2: A lists the root completely.
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, now);
    assert_eq!(
        ans.diff.m,
        vec![String::new()],
        "the listed range matches its own fingerprint once settled"
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).ids, 50);
    // 50 idle rounds: root only, always matched, zero refs.
    for _ in 0..50 {
        let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
        assert!(refs.is_empty());
        let ans = answer(&mut rx, &a, &rf, &refs, &b, now);
        assert_eq!(ans.diff.m, vec![String::new()]);
    }
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).ids, 50);
}

/// The reverse case: A offers 30,000, B holds 50 of them. The root differs and
/// is split (larger than a page), never listed (R14).
#[test]
fn a_range_larger_than_a_page_is_split_never_listed_25() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(2, EnvelopeKind::Key);
    let offer = ids(3_000);
    let b = Bview {
        held: offer.iter().take(50).copied().collect(),
        suppressed: HashSet::new(),
    };
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    assert_eq!(ans.diff.s, vec![String::new()]);
    assert!(ans.diff.l.is_empty());
}

/// Finding 11 / N3: a head row B lacks does not make the root differ; a
/// listed range is NOT subtracted (it is compared, and stays open if B lacks
/// part of it).
#[test]
fn head_rows_are_subtracted_and_listed_ranges_are_not_n3() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(3, EnvelopeKind::Key);
    let offer = ids(40);
    let b = Bview {
        held: offer.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let now = Instant::now();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    assert_eq!(
        answer(&mut rx, &a, &rf, &refs, &b, now).diff.m,
        vec![String::new()]
    );
    // A new row arrives at A; B does not hold it yet. It rides as a head row.
    let new = x(10_000);
    let mut offer2 = offer.clone();
    offer2.push(new);
    let (rf, refs) = a.summary(&offer2, &[""], &[new], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, now);
    assert_eq!(
        ans.diff.m,
        vec![String::new()],
        "the head row is compared by the Diff, not the root"
    );
    // A listed range B lacks part of does not match in the Summary that lists it.
    let mut rx2 = RfReceiver::new();
    let mut a2 = Sender::new(4, EnvelopeKind::Key);
    let b2 = Bview {
        held: offer.iter().take(30).copied().collect(),
        suppressed: HashSet::new(),
    };
    let (rf, refs) = a2.summary(&offer, &[""], &[], &[""]);
    let ans = answer(&mut rx2, &a2, &rf, &refs, &b2, now);
    assert!(
        ans.diff.m.is_empty(),
        "a listed range with a lost Deliver must stay open"
    );
}

/// R21 / N6 / witness 33: fake listed ids never enter the mirror; a wanted id
/// enters when admitted from that peer.
#[test]
fn fake_ids_never_occupy_the_mirror_and_admission_settles_33() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(5, EnvelopeKind::Key);
    let fakes: Vec<[u8; 32]> = (0..5_000).map(|i| x(1_000_000 + i)).collect();
    let b = Bview {
        held: HashSet::new(),
        suppressed: HashSet::new(),
    };
    let (rf, refs) = a.summary(&fakes, &[""], &fakes, &[]);
    let _ = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    let st = rx.mirror_stats(PEER, EnvelopeKind::Key);
    assert_eq!(st.ids, 0);
    assert!(st.pending <= RF_PENDING_CAP);
    assert_eq!(
        rx.mirror_total(),
        st.pending,
        "pending ids count against the node cap; fake ids never reach the mirror"
    );
    // One of them is admitted from A: it enters.
    rx.note_settled(PEER, EnvelopeKind::Key, &fakes[0]);
    assert!(rx.mirror_contains(PEER, EnvelopeKind::Key, &fakes[0]));
    // Admitted from someone else: nothing.
    rx.note_settled("peer-c", EnvelopeKind::Key, &fakes[1]);
    assert!(!rx.mirror_contains(PEER, EnvelopeKind::Key, &fakes[1]));
}

/// `lc` replaces the range, and an older `lc` cannot undo a newer one.
#[test]
fn lc_replaces_and_reordered_lc_is_ignored() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(6, EnvelopeKind::Key);
    let offer = ids(20);
    let b = Bview {
        held: (0..20).map(x).collect(),
        suppressed: HashSet::new(),
    };
    let now = Instant::now();
    let (old_rf, old_refs) = a.summary(&offer, &[""], &[], &[""]);
    // A stops offering 5 rows; its newer listing arrives first.
    let smaller: Vec<[u8; 32]> = offer[5..].to_vec();
    let (new_rf, new_refs) = a.summary(&smaller, &[""], &[], &[""]);
    assert_eq!(
        answer(&mut rx, &a, &new_rf, &new_refs, &b, now).diff.m,
        vec![String::new()]
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).ids, 15);
    // The older listing arrives late: its `lc` is not applied, and its ids
    // teach nothing.
    let ans = answer(&mut rx, &a, &old_rf, &old_refs, &b, now);
    assert!(
        ans.diff.m.is_empty(),
        "the old fingerprint is of the old set"
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).ids, 15);
    let (rf, refs) = a.summary(&smaller, &[""], &[], &[]);
    assert_eq!(
        answer(&mut rx, &a, &rf, &refs, &b, now).diff.m,
        vec![String::new()]
    );
}

/// R16 / witness 27, 30: a new salt under the same `ep` is refused within 10
/// min (`u:salt`), accepted after; a new `ep` (a restarted sender) is accepted
/// at once; the bucket bounds rebuilds (`u:busy`).
#[test]
fn salt_changes_follow_the_rules_27_30() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(7, EnvelopeKind::Key);
    let offer = ids(10);
    let b = Bview {
        held: offer.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let t0 = Instant::now();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    assert!(answer(&mut rx, &a, &rf, &refs, &b, t0).diff.u.is_none());
    // Same ep, new salt, 1 minute later: refused.
    a.salt = [8; 32];
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(1));
    assert_eq!(ans.diff.u.as_deref(), Some("salt"));
    assert!(ans.diff.m.is_empty() && ans.diff.s.is_empty() && ans.diff.l.is_empty());
    // 11 minutes later: accepted, and the mirror re-salted matches.
    let ans = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(11));
    assert!(ans.diff.u.is_none());
    assert!(ans.salt_changed);
    assert_eq!(ans.diff.m, vec![String::new()]);
    // The sender restarts unseen: new ep and salt, 1 minute later, accepted
    // (CC: a missed restart degrades nothing).
    a.salt = [9; 32];
    a.ep = "restarted".into();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(12));
    assert!(ans.diff.u.is_none(), "{:?}", ans.diff.u);
    assert_eq!(ans.diff.m, vec![String::new()]);
    // Churn: every Summary a new ep and salt. The bucket (3, plus 1 per 20
    // min; 3 already spent) runs dry.
    let mut busy = 0;
    for i in 0..10u8 {
        a.salt = [100 + i; 32];
        a.ep = format!("churn{i}");
        let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
        let ans = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(13));
        if ans.diff.u.as_deref() == Some("busy") {
            busy += 1;
            assert!(ans.rebuild_refused);
        }
    }
    assert!(busy >= 9, "at most the refilled token is spent: {busy}");
}

/// N7 / witness 17: a salted Summary that arrived over a non-confidential
/// transport is refused and its salt never used.
#[test]
fn a_salt_over_a_non_confidential_transport_is_never_used_17() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(10, EnvelopeKind::Key);
    let offer = ids(10);
    let b = Bview {
        held: offer.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let (mut rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    rf.transport_refused = true;
    let ans = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    assert_eq!(ans.diff.u.as_deref(), Some("transport"));
    assert_eq!(
        rx.mirror_stats(PEER, EnvelopeKind::Key).ids,
        0,
        "nothing learned"
    );
}

/// N5 / witness 27: an honest 16-split Summary is never `u:cap`; more than
/// the caps is.
#[test]
fn the_node_cap_counts_split_children_only_against_the_split_cap_n5() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(11, EnvelopeKind::Key);
    let offer = ids(5_000);
    let b = Bview {
        held: offer.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let (mut rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let plane = a.plane.as_wire_str();
    rf.c = (0..16u32)
        .map(|i| {
            let parent = format!("{i:x}");
            let mut counts = Vec::new();
            let mut fps = String::new();
            for d in 0..16u32 {
                let p = format!("{parent}{d:x}");
                let (c, f) = sender_fp(plane, &p, &a.salt, &offer, &HashSet::new(), &[]);
                counts.push(c);
                fps.push_str(&f);
            }
            (parent, counts, fps)
        })
        .collect();
    let ans = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    assert!(ans.diff.u.is_none(), "{:?}", ans.diff.u);
    assert_eq!(
        ans.diff.m.len() + ans.diff.s.len() + ans.diff.l.len(),
        1 + 256
    );
    rf.c.push(rf.c[0].clone());
    let ans = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    assert_eq!(ans.diff.u.as_deref(), Some("cap"));
}

/// The answers echo `sid` and `st`, the salt tag (R10, R17).
#[test]
fn answers_echo_sid_and_salt_tag_17() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(12, EnvelopeKind::Key);
    let offer = ids(5);
    let b = Bview {
        held: offer.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, Instant::now());
    assert_eq!(ans.diff.sid, rf.sid);
    assert_eq!(
        ans.diff.st.as_deref(),
        Some(hex::encode(salt_tag(&a.salt)).as_str())
    );
}

/// A refusal in backoff enters as provisional and leaves at its time, so the
/// range is re-offered after the window (design §3.2).
#[test]
fn a_provisional_entry_leaves_and_its_range_reopens() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(13, EnvelopeKind::Key);
    let offer = ids(8);
    let refused = offer[0];
    let b = Bview {
        held: offer[1..].iter().copied().collect(),
        suppressed: std::iter::once(refused).collect(),
    };
    let t0 = Instant::now();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    assert_eq!(
        answer(&mut rx, &a, &rf, &refs, &b, t0).diff.m,
        vec![String::new()]
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).provisional, 1);
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(
        &mut rx,
        &a,
        &rf,
        &refs,
        &b,
        t0 + RF_PROVISIONAL_TTL + Duration::from_secs(1),
    );
    assert!(
        ans.diff.m.is_empty(),
        "the refused row's window ended: the root differs again"
    );
}

/// R24 / witness 34: the restart seed is holdings-only, public planes only,
/// and only under the half rule.
#[test]
fn the_restart_seed_is_holdings_only_and_public_planes_only_34() {
    let mut rx = RfReceiver::new();
    let holdings = ids(1_000);
    assert_eq!(
        rx.seed_from_holdings(PEER, EnvelopeKind::IdentityOccurrence, &holdings, 5_000),
        0
    );
    assert_eq!(
        rx.seed_from_holdings(PEER, EnvelopeKind::Key, &holdings, 100),
        0,
        "half rule"
    );
    assert_eq!(
        rx.seed_from_holdings(PEER, EnvelopeKind::Key, &holdings, 600),
        1_000
    );
    assert_eq!(
        rx.seed_from_holdings(PEER, EnvelopeKind::Key, &holdings, 600),
        0,
        "only into an empty mirror"
    );
    // A seeded receiver matches an offer equal to its holdings at once.
    let mut a = Sender::new(14, EnvelopeKind::Key);
    let b = Bview {
        held: holdings.iter().copied().collect(),
        suppressed: HashSet::new(),
    };
    let (rf, refs) = a.summary(&holdings, &[""], &[], &[]);
    assert_eq!(
        answer(&mut rx, &a, &rf, &refs, &b, Instant::now()).diff.m,
        vec![String::new()]
    );
}

/// Parked ranges (`pk`) are left out of every ancestor's sum on both sides.
#[test]
fn parked_ranges_are_left_out_of_ancestors_n2() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(15, EnvelopeKind::Key);
    let offer = ids(64);
    let parked = hex::encode(offer[0])[..3].to_owned();
    let b = Bview {
        held: offer
            .iter()
            .filter(|h| !in_prefix(h, &parked))
            .copied()
            .collect(),
        suppressed: HashSet::new(),
    };
    let now = Instant::now();
    // List everything once so the mirror is complete for what B holds.
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    let _ = answer(&mut rx, &a, &rf, &refs, &b, now);
    // Now A parks the range B cannot settle and sends the root without it.
    let pk = vec![parked.clone()];
    let (c, f) = sender_fp(
        a.plane.as_wire_str(),
        "",
        &a.salt,
        &offer,
        &HashSet::new(),
        &pk,
    );
    a.sid += 1;
    let rf = RfSummary {
        v: 1,
        a: Some(1),
        ep: Some(a.ep.clone()),
        salt: Some(encode_salt(&a.salt)),
        sid: Some(a.sid),
        n: vec![(String::new(), c, f)],
        pk,
        ..RfSummary::default()
    };
    assert_eq!(
        answer(&mut rx, &a, &rf, &[], &b, now).diff.m,
        vec![String::new()]
    );
}

/// R1 receiver side, R7: the receiver's fingerprint equals the filter-first
/// reference over `settled ∩ M − H` at every node of a random descent.
#[test]
fn receiver_sums_equal_the_filter_first_reference_15() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(16, EnvelopeKind::Key);
    let offer = ids(2_000);
    let held: HashSet<[u8; 32]> = offer
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 7 != 0)
        .map(|(_, h)| *h)
        .collect();
    let b = Bview {
        held: held.clone(),
        suppressed: HashSet::new(),
    };
    let now = Instant::now();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    let _ = answer(&mut rx, &a, &rf, &refs, &b, now);
    // B's set is now exactly offer ∩ held. Nodes at every depth.
    let b_set: Vec<[u8; 32]> = offer
        .iter()
        .filter(|h| held.contains(*h))
        .copied()
        .collect();
    for p in ["", "0", "a", "3f", "c7", "e21", "ffff"] {
        let (rf, refs) = a.summary(&b_set, &[p], &[], &[]);
        let ans = answer(&mut rx, &a, &rf, &refs, &b, now);
        assert_eq!(ans.diff.m, vec![p.to_owned()], "prefix {p}");
    }
}

/// **A refusal whose backoff ends mid-TTL is wanted at the next compare**
/// (the exact `still_settled` re-check). The provisional member leaves the
/// mirror the moment its refusal is no longer in backoff, not when the TTL
/// runs out, so `T_B ⊆ settled_B` holds at every compare and the range
/// differs at once.
///
/// Mutation that turns it red: drop the `still_settled` term from the
/// provisional sweep (the TTL alone would keep the row matched for 5 min).
#[test]
fn a_refusal_whose_backoff_ends_mid_ttl_is_wanted_at_the_next_compare() {
    let mut rx = RfReceiver::new();
    let mut a = Sender::new(17, EnvelopeKind::Key);
    let offer = ids(8);
    let refused = offer[0];
    let mut b = Bview {
        held: offer[1..].iter().copied().collect(),
        suppressed: std::iter::once(refused).collect(),
    };
    let t0 = Instant::now();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    assert_eq!(
        answer(&mut rx, &a, &rf, &refs, &b, t0).diff.m,
        vec![String::new()]
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).provisional, 1);
    // The backoff ends one minute in, well inside the 5-minute TTL.
    b.suppressed.clear();
    let (rf, refs) = a.summary(&offer, &[""], &[], &[]);
    let ans = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(1));
    assert!(
        ans.diff.m.is_empty(),
        "the root differs at the next compare: {:?}",
        ans.diff
    );
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).provisional, 0);
    assert!(!rx.mirror_contains(PEER, EnvelopeKind::Key, &refused));
    // Listed again, it is wanted: a pending id, not a mirror member.
    let (rf, refs) = a.summary(&offer, &[""], &[], &[""]);
    let _ = answer(&mut rx, &a, &rf, &refs, &b, t0 + Duration::from_mins(1));
    assert!(!rx.mirror_contains(PEER, EnvelopeKind::Key, &refused));
    assert_eq!(rx.mirror_stats(PEER, EnvelopeKind::Key).pending, 1);
}
