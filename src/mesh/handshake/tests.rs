//! Tests of the version-2 link handshake driver.
//!
//! Each test is named as a sentence and says in its doc line what it would
//! catch. They are run with `cargo test --lib -- mesh::handshake`.

use std::sync::Arc;

use ciris_crypto::transit::{encode_parts, Reassembler};
use rand::rngs::StdRng;
use rand::{CryptoRng, RngCore, SeedableRng};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;

const IID: &str = "node-initiator-key";
const RID: &str = "node-responder-key";

fn soft(label: &str) -> Arc<SoftStatic> {
    let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
    Arc::new(SoftStatic::from_seed(&seed))
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

/// Everything one scripted handshake needs.
#[derive(Clone)]
struct Params {
    link_i: LinkId,
    link_r: LinkId,
    /// The responder public key the initiator encapsulates to.
    resp_pub_for_initiator: [u8; STATIC_PUBLIC_LEN],
    resp: Arc<dyn StaticDecap>,
    init_static: Option<Arc<SoftStatic>>,
    /// Whether the responder holds the initiator's binding.
    holds: bool,
    part_size: usize,
    seed: u64,
}

impl Params {
    fn new(init_static: Option<Arc<SoftStatic>>, holds: bool, part_size: usize) -> Self {
        let resp = soft("responder-static");
        Self {
            link_i: LinkId([7; 16]),
            link_r: LinkId([7; 16]),
            resp_pub_for_initiator: resp.public(),
            resp,
            init_static,
            holds,
            part_size,
            seed: 1,
        }
    }

    fn init_pub(&self) -> Option<[u8; STATIC_PUBLIC_LEN]> {
        self.init_static.as_ref().map(|s| s.public())
    }
}

/// Where in a handshake a bit is flipped.
#[derive(Clone, Copy)]
struct Tamper {
    stage: u8,
    part: usize,
    byte: usize,
    bit: u8,
}

impl Tamper {
    fn apply(self, stage: u8, parts: &mut [Vec<u8>]) {
        if self.stage == stage {
            if let Some(p) = parts.get_mut(self.part) {
                if let Some(b) = p.get_mut(self.byte) {
                    *b ^= 1 << self.bit;
                }
            }
        }
    }
}

#[derive(Debug)]
enum Stop {
    Refused(HandshakeError),
    Stalled,
}

impl From<HandshakeError> for Stop {
    fn from(e: HandshakeError) -> Self {
        Self::Refused(e)
    }
}

struct Done {
    init: InitiatorHandshake,
    resp: ResponderHandshake,
    ikeys: SessionKeys,
    rkeys: SessionKeys,
    imode: Mode,
    rmode: Mode,
    ctkc: Vec<u8>,
    attr: Attribution,
    msg1_parts: Vec<Vec<u8>>,
    msg2_parts: Vec<Vec<u8>>,
}

/// Run a handshake up to the responder's verified confirmation.
fn drive(p: &Params, tamper: Option<Tamper>) -> Result<Done, Stop> {
    let mut ri = rng(p.seed);
    let mut rr = rng(p.seed + 1000);
    let own: Option<Arc<dyn StaticDecap>> =
        p.init_static.clone().map(|s| s as Arc<dyn StaticDecap>);
    let (mut init, mut msg1_parts) = InitiatorHandshake::start(
        p.link_i,
        IID,
        RID,
        &p.resp_pub_for_initiator,
        own,
        p.part_size,
        &mut ri,
    )?;
    if let Some(t) = tamper {
        t.apply(1, &mut msg1_parts);
    }
    let n = msg1_parts.len();
    let mut answer = None;
    for i in 1..=n {
        let held = if p.holds { p.init_pub() } else { None };
        let step = ResponderHandshake::accept(
            p.link_r,
            RID,
            &p.resp,
            move |kid, _commitment| {
                assert_eq!(kid, IID);
                held
            },
            &msg1_parts[..i],
            p.part_size,
            &mut rr,
        )?;
        match step {
            // A flipped length can leave the message short for good: a stall.
            ResponderStep::NeedMore => {}
            ResponderStep::Answer {
                parts_to_send,
                keys,
                mode,
                state,
            } => {
                assert_eq!(i, n, "the answer came before the last part");
                answer = Some((parts_to_send, keys, mode, *state));
                break;
            }
        }
    }
    let Some((mut msg2_parts, rkeys, rmode, mut resp)) = answer else {
        return Err(Stop::Stalled);
    };
    let sent_msg2 = msg2_parts.clone();
    if let Some(t) = tamper {
        t.apply(2, &mut msg2_parts);
    }
    let mut keyed = None;
    for part in &msg2_parts {
        if let InitiatorStep::Keyed {
            keys,
            mode,
            confirm_frame_plaintext,
        } = init.on_parts(part)?
        {
            keyed = Some((keys, mode, confirm_frame_plaintext));
            break;
        }
    }
    let Some((ikeys, imode, ctkc)) = keyed else {
        return Err(Stop::Stalled);
    };
    let attr = resp.confirm(&ctkc)?;
    Ok(Done {
        init,
        resp,
        ikeys,
        rkeys,
        imode,
        rmode,
        ctkc,
        attr,
        msg1_parts,
        msg2_parts: sent_msg2,
    })
}

struct Promoted {
    ikeys: SessionKeys,
    attr: Attribution,
    phase: u8,
}

/// Promote a confirmed first-contact link and confirm the new phase.
fn promote(p: &Params, d: &mut Done, tamper: Option<Tamper>) -> Result<Promoted, Stop> {
    let init_pub = p.init_pub().expect("promotion needs an initiator static");
    let mut rp = rng(p.seed + 2000);
    let mut parts = d.resp.promote(&init_pub, &mut rp)?;
    if let Some(t) = tamper {
        t.apply(3, &mut parts);
    }
    let mut rekeyed = None;
    for part in &parts {
        if let PromotionStep::Rekeyed {
            keys,
            phase,
            confirm_frame_plaintext,
        } = d.init.on_promotion(part)?
        {
            rekeyed = Some((keys, phase, confirm_frame_plaintext));
            break;
        }
    }
    let Some((ikeys, phase, ctkc)) = rekeyed else {
        return Err(Stop::Stalled);
    };
    let attr = d.resp.confirm_promotion(&ctkc)?;
    Ok(Promoted { ikeys, attr, phase })
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut r = Reassembler::new();
    let mut out = None;
    for p in parts {
        out = r.push(p).expect("parts reassemble");
    }
    out.expect("message completes")
}

fn keys_match(i: &SessionKeys, r: &SessionKeys) {
    assert_eq!(i.seal_key(Role::Initiator), r.open_key(Role::Responder));
    assert_eq!(i.open_key(Role::Initiator), r.seal_key(Role::Responder));
    assert_ne!(i.k_i2r(), i.k_r2i(), "the two directions differ");
}

/// Catches keys that disagree between the ends, a responder that attributes
/// before the confirmation, and a mutual link that attributes the wrong id.
#[test]
fn a_mutual_handshake_keys_both_ends_alike_and_attributes_only_after_confirm() {
    let p = Params::new(Some(soft("initiator-static")), true, 402);
    let mut ri = rng(1);
    let mut rr = rng(1001);
    let own: Arc<dyn StaticDecap> = p.init_static.clone().unwrap();
    let (_init, parts) = InitiatorHandshake::start(
        p.link_i,
        IID,
        RID,
        &p.resp_pub_for_initiator,
        Some(own),
        402,
        &mut ri,
    )
    .unwrap();
    let held = p.init_pub();
    let ResponderStep::Answer { state, mode, .. } = ResponderHandshake::accept(
        p.link_r,
        RID,
        &p.resp,
        move |_, _| held,
        &parts,
        402,
        &mut rr,
    )
    .unwrap() else {
        panic!("a whole first message must be answered");
    };
    assert_eq!(mode, Mode::Mutual);
    assert!(
        !state.state.is_attributed(),
        "sending the answer attributes nothing (rule 1)"
    );

    let d = drive(&p, None).expect("mutual handshake finishes");
    assert_eq!(d.imode, Mode::Mutual);
    assert_eq!(d.rmode, Mode::Mutual);
    keys_match(&d.ikeys, &d.rkeys);
    assert_eq!(d.attr, Attribution::Initiator(IID.to_owned()));
    assert_eq!(d.init.key_phase(), Some(0));
    assert_eq!(d.resp.key_phase(), 0);
    assert!(d.ctkc.starts_with(b"CTKC"));
}

/// Catches a first-contact link that is attributed before promotion, a
/// promotion that does not re-key both ends alike, and a promoted link that
/// does not attribute the initiator.
#[test]
fn first_contact_is_possession_only_until_promotion_rekeys_both_ends_alike() {
    let p = Params::new(Some(soft("initiator-static")), false, 402);
    let mut d = drive(&p, None).expect("first contact finishes");
    assert_eq!(d.imode, Mode::FirstContact);
    assert_eq!(d.rmode, Mode::FirstContact);
    keys_match(&d.ikeys, &d.rkeys);
    assert_eq!(d.attr, Attribution::PossessionOnly);
    assert!(!d.resp.state.is_attributed());

    let old = d.ikeys.clone();
    let pr = promote(&p, &mut d, None).expect("promotion finishes");
    assert_eq!(pr.attr, Attribution::Initiator(IID.to_owned()));
    assert_eq!(pr.phase, 1);
    keys_match(&pr.ikeys, d.resp.keys());
    assert_ne!(pr.ikeys.k_i2r(), old.k_i2r(), "the keys changed");
    assert_ne!(pr.ikeys.k_r2i(), old.k_r2i(), "the keys changed");
    assert_eq!(d.resp.key_phase(), 1);
    assert_eq!(d.resp.mode(), Mode::Mutual);
    assert!(d.resp.previous_keys().is_some());
    assert!(d.init.previous_keys().is_some());
    d.resp.retire_previous_keys();
    d.init.retire_previous_keys();
    assert!(d.resp.previous_keys().is_none());
    assert!(d.init.previous_keys().is_none());
}

/// Catches a promotion that is accepted for an initiator with no static key.
#[test]
fn an_initiator_with_no_static_key_cannot_be_promoted() {
    let p = Params::new(None, false, 402);
    let mut d = drive(&p, None).expect("first contact finishes");
    assert_eq!(d.attr, Attribution::PossessionOnly);
    let other = soft("some-other-static").public();
    let mut r = rng(5);
    let e = d.resp.promote(&other, &mut r).unwrap_err();
    assert_eq!(e.token(), "link_hs_not_promotable");
}

/// Catches a promotion to a static key that is not the one the first message
/// committed to.
#[test]
fn a_promotion_to_another_static_key_is_refused_and_the_link_stays_at_first_contact() {
    let p = Params::new(Some(soft("initiator-static")), false, 402);
    let mut d = drive(&p, None).unwrap();
    let other = soft("impostor-static").public();
    let mut r = rng(5);
    let e = d.resp.promote(&other, &mut r).unwrap_err();
    assert_eq!(e.token(), "link_hs_promotion_commitment_mismatch");
    assert_eq!(d.resp.mode(), Mode::FirstContact);
    assert_eq!(d.resp.key_phase(), 0);
}

/// Catches a replayed first message that can be confirmed, which would let a
/// replayer be attributed without the ephemeral key.
#[test]
fn a_replayed_first_message_is_answered_but_never_confirmed() {
    let p = Params::new(Some(soft("initiator-static")), true, 402);
    let d = drive(&p, None).unwrap();
    let genuine_ctkc = d.ctkc.clone();
    // The replayer feeds the same parts to a fresh responder, as a stranger.
    let mut rr = rng(777);
    let held = p.init_pub();
    let ResponderStep::Answer {
        mut state, keys, ..
    } = ResponderHandshake::accept(
        p.link_r,
        RID,
        &p.resp,
        move |_, _| held,
        &d.msg1_parts,
        402,
        &mut rr,
    )
    .unwrap()
    else {
        panic!("a replay is answered like any other first message");
    };
    assert_ne!(
        keys.k_i2r(),
        d.rkeys.k_i2r(),
        "the replay gets fresh keys, which the replayer cannot derive"
    );
    // A random payload with and without the tag, and the stale genuine one.
    let mut random = [0u8; 36];
    rng(9).fill_bytes(&mut random);
    let e = state.confirm(&random).unwrap_err();
    assert_eq!(e.token(), "link_hs_not_ctkc");
    assert_eq!(
        state.confirm(&genuine_ctkc).unwrap_err(),
        HandshakeError::Closed
    );

    let mut state2 = match ResponderHandshake::accept(
        p.link_r,
        RID,
        &p.resp,
        move |_, _| held,
        &d.msg1_parts,
        402,
        &mut rng(778),
    )
    .unwrap()
    {
        ResponderStep::Answer { state, .. } => state,
        ResponderStep::NeedMore => panic!("whole message"),
    };
    let e = state2.confirm(&genuine_ctkc).unwrap_err();
    assert_eq!(
        e.token(),
        "link_hs_ctkc_mismatch",
        "a stale confirmation from the first run is refused"
    );
    assert!(!state2.state.is_attributed());
    // Rule 2: after a refusal the handshake refuses everything.
    assert_eq!(
        state2.confirm(&genuine_ctkc).unwrap_err().token(),
        "link_hs_closed"
    );
}

/// Catches a confirmation from another handshake being accepted.
#[test]
fn a_confirmation_from_another_handshake_is_refused() {
    let a = Params::new(Some(soft("initiator-static")), true, 402);
    let mut b = a.clone();
    b.seed = 50;
    let da = drive(&a, None).unwrap();
    let db = drive(&b, None).unwrap();
    assert_ne!(da.ctkc, db.ctkc);
    // `da.resp` is already confirmed, so take a fresh answer for the same message.
    let held = a.init_pub();
    let step = ResponderHandshake::accept(
        a.link_r,
        RID,
        &a.resp,
        move |_, _| held,
        &da.msg1_parts,
        402,
        &mut rng(900),
    )
    .unwrap();
    let ResponderStep::Answer {
        state: mut resp_a, ..
    } = step
    else {
        panic!("whole message");
    };
    let e = resp_a.confirm(&db.ctkc).unwrap_err();
    assert_eq!(e.token(), "link_hs_ctkc_mismatch");
}

fn sample_positions(len: usize) -> Vec<usize> {
    let mut v = vec![0, 4, 5, 6, 9, len / 3, (2 * len) / 3, len.saturating_sub(1)];
    v.retain(|&x| x < len);
    v.sort_unstable();
    v.dedup();
    v
}

/// Run every sampled bit flip of one stage and assert none completes.
fn flip_stage(p: &Params, stage: u8) {
    let mut baseline = drive(p, None).expect("baseline");
    let parts = match stage {
        1 => baseline.msg1_parts.clone(),
        2 => baseline.msg2_parts.clone(),
        _ => {
            let init_pub = p.init_pub().unwrap();
            baseline
                .resp
                .promote(&init_pub, &mut rng(p.seed + 2000))
                .unwrap()
        }
    };
    let mut tried = 0;
    for (pi, part) in parts.iter().enumerate() {
        for byte in sample_positions(part.len()) {
            let bit = u8::try_from((byte * 3 + pi) % 8).unwrap();
            let t = Tamper {
                stage,
                part: pi,
                byte,
                bit,
            };
            let outcome: Result<(), Stop> = if stage < 3 {
                drive(p, Some(t)).map(|_| ())
            } else {
                drive(p, None).and_then(|mut d| promote(p, &mut d, Some(t)).map(|_| ()))
            };
            assert!(
                outcome.is_err(),
                "stage {stage} part {pi} byte {byte} bit {bit}: a flipped bit was accepted"
            );
            tried += 1;
        }
    }
    assert!(tried >= 8, "the loop sampled too few positions");
}

/// Catches any flipped bit in the first message, in a mutual run, that is
/// accepted and goes on to be confirmed.
#[test]
fn a_flipped_bit_in_the_first_message_is_never_accepted_mutual() {
    flip_stage(&Params::new(Some(soft("initiator-static")), true, 402), 1);
}

/// As above for a first-contact run.
#[test]
fn a_flipped_bit_in_the_first_message_is_never_accepted_first_contact() {
    flip_stage(&Params::new(Some(soft("initiator-static")), false, 402), 1);
}

/// Catches any flipped bit in the answer, in a mutual run, that the initiator
/// accepts.
#[test]
fn a_flipped_bit_in_the_answer_is_never_accepted_mutual() {
    flip_stage(&Params::new(Some(soft("initiator-static")), true, 402), 2);
}

/// As above for a first-contact run.
#[test]
fn a_flipped_bit_in_the_answer_is_never_accepted_first_contact() {
    flip_stage(&Params::new(Some(soft("initiator-static")), false, 402), 2);
}

/// Catches any flipped bit in the promotion message that ends with the
/// responder attributing the initiator.
#[test]
fn a_flipped_bit_in_the_promotion_message_is_never_accepted() {
    flip_stage(&Params::new(Some(soft("initiator-static")), false, 402), 3);
}

/// Catches an unflipped baseline that is refused, which would make the
/// flip tests pass for the wrong reason.
#[test]
fn the_untampered_runs_the_flip_tests_start_from_do_complete() {
    for holds in [true, false] {
        let p = Params::new(Some(soft("initiator-static")), holds, 402);
        let mut d = drive(&p, None).expect("baseline");
        if !holds {
            let pr = promote(&p, &mut d, None).expect("baseline promotion");
            assert_eq!(pr.attr, Attribution::Initiator(IID.to_owned()));
        }
    }
}

/// Catches a responder that opens a first message addressed to a static key
/// it does not hold. The initiator encapsulates to key A, the responder holds
/// key B: the sealed identity cannot open and no keys exist.
#[test]
fn the_wrong_responder_static_key_fails_by_name_with_no_keys() {
    let mut p = Params::new(Some(soft("initiator-static")), true, 402);
    p.resp_pub_for_initiator = soft("some-other-responder").public();
    match drive(&p, None) {
        Err(Stop::Refused(e)) => assert_eq!(e.token(), "link_hs_identity_open_failed"),
        Err(Stop::Stalled) => panic!("stalled instead of refused"),
        Ok(_) => panic!("keys were derived for the wrong static key"),
    }
}

/// Catches a first message from one link being accepted on another.
#[test]
fn a_mismatched_link_id_between_the_ends_fails() {
    let mut p = Params::new(Some(soft("initiator-static")), true, 402);
    p.link_r = LinkId([8; 16]);
    match drive(&p, None) {
        Err(Stop::Refused(e)) => assert_eq!(e.token(), "link_hs_identity_open_failed"),
        Err(Stop::Stalled) => panic!("stalled instead of refused"),
        Ok(_) => panic!("a first message from another link was accepted"),
    }
}

/// Catches reassembly that depends on the part size.
#[test]
fn parts_of_every_size_reassemble_and_finish_the_handshake() {
    for size in [64usize, 200, 402, 1_000_000] {
        for holds in [true, false] {
            let p = Params::new(Some(soft("initiator-static")), holds, size);
            let d = drive(&p, None).unwrap_or_else(|e| panic!("part size {size}: {e:?}"));
            keys_match(&d.ikeys, &d.rkeys);
            if size == 1_000_000 {
                assert_eq!(d.msg1_parts.len(), 1, "one big part");
                assert_eq!(d.msg2_parts.len(), 1, "one big part");
            } else {
                assert!(d.msg1_parts.len() > 1);
                for part in d.msg1_parts.iter().chain(&d.msg2_parts) {
                    assert!(part.len() <= size, "a part exceeds the size");
                }
            }
        }
    }
}

fn first_message(part_size: usize) -> (Params, Vec<Vec<u8>>) {
    let p = Params::new(Some(soft("initiator-static")), true, part_size);
    let own: Arc<dyn StaticDecap> = p.init_static.clone().unwrap();
    let (_i, parts) = InitiatorHandshake::start(
        p.link_i,
        IID,
        RID,
        &p.resp_pub_for_initiator,
        Some(own),
        part_size,
        &mut rng(3),
    )
    .unwrap();
    (p, parts)
}

fn accept_parts(p: &Params, parts: &[Vec<u8>]) -> Result<ResponderStep, HandshakeError> {
    let held = p.init_pub();
    ResponderHandshake::accept(
        p.link_r,
        RID,
        &p.resp,
        move |_, _| held,
        parts,
        p.part_size,
        &mut rng(4),
    )
}

/// Catches an out-of-order or repeated part being taken as good. The upstream
/// framing has no sequence numbers: a repeated start, a continuation before
/// the start and a part after completion are refused by name, a repeated
/// continuation overruns the declared length, and a swap of two same-size
/// continuations completes the message with wrong bytes that the next
/// cryptographic check refuses.
#[test]
fn repeated_and_out_of_order_parts_are_refused_as_the_upstream_defines() {
    let (p, parts) = first_message(200);
    assert!(parts.len() > 4);
    let err = |r: Result<ResponderStep, HandshakeError>| r.unwrap_err().token();

    let mut dup_start = vec![parts[0].clone(), parts[0].clone()];
    dup_start.extend(parts[1..].iter().cloned());
    assert_eq!(
        err(accept_parts(&p, &dup_start)),
        "link_hs_framing_out_of_order"
    );

    let cont_first: Vec<Vec<u8>> = parts[1..].to_vec();
    assert_eq!(
        err(accept_parts(&p, &cont_first)),
        "link_hs_framing_out_of_order"
    );

    let mut dup_cont = parts.clone();
    dup_cont.insert(2, parts[1].clone());
    assert_eq!(err(accept_parts(&p, &dup_cont)), "link_hs_trailing_bytes");

    let mut after_done = parts.clone();
    after_done.push(parts[1].clone());
    assert_eq!(
        err(accept_parts(&p, &after_done)),
        "link_hs_framing_out_of_order"
    );

    // Parts 1 and 2 are both full-size continuations: swapped, the total is
    // right and the content is not.
    assert_eq!(parts[1].len(), parts[2].len());
    let mut swapped = parts.clone();
    swapped.swap(1, 2);
    let e = accept_parts(&p, &swapped).unwrap_err();
    assert!(
        matches!(e, HandshakeError::Transit(_)),
        "a swap is refused by the cryptographic check, got {e:?}"
    );

    // A prefix is just incomplete.
    assert!(matches!(
        accept_parts(&p, &parts[..parts.len() - 1]).unwrap(),
        ResponderStep::NeedMore
    ));
    assert!(matches!(
        accept_parts(&p, &[]).unwrap(),
        ResponderStep::NeedMore
    ));
}

/// Catches an initiator that keeps going after a refusal, and one that takes
/// a repeated start part in the answer.
#[test]
fn the_initiator_closes_on_a_bad_answer_part_and_stays_closed() {
    let p = Params::new(Some(soft("initiator-static")), true, 200);
    let d = drive(&p, None).unwrap();
    let own: Arc<dyn StaticDecap> = p.init_static.clone().unwrap();
    let (mut init, _) = InitiatorHandshake::start(
        p.link_i,
        IID,
        RID,
        &p.resp_pub_for_initiator,
        Some(own),
        200,
        &mut rng(1),
    )
    .unwrap();
    assert!(matches!(
        init.on_parts(&d.msg2_parts[0]).unwrap(),
        InitiatorStep::NeedMore
    ));
    let e = init.on_parts(&d.msg2_parts[0]).unwrap_err();
    assert_eq!(e.token(), "link_hs_framing_out_of_order");
    assert_eq!(
        init.on_parts(&d.msg2_parts[1]).unwrap_err().token(),
        "link_hs_closed"
    );
    assert!(init.keys().is_none());
}

/// Catches a promotion call before the link is keyed.
#[test]
fn a_promotion_before_the_link_is_keyed_is_out_of_order() {
    let p = Params::new(Some(soft("initiator-static")), false, 402);
    let own: Arc<dyn StaticDecap> = p.init_static.clone().unwrap();
    let (mut init, parts) = InitiatorHandshake::start(
        p.link_i,
        IID,
        RID,
        &p.resp_pub_for_initiator,
        Some(own),
        402,
        &mut rng(1),
    )
    .unwrap();
    assert!(!parts.is_empty());
    let e = init.on_promotion(&parts[0]).unwrap_err();
    assert_eq!(e.token(), "link_hs_out_of_order");
}

/// Catches an invalid static public key being used.
#[test]
fn an_invalid_static_public_key_is_refused_by_name() {
    let p = Params::new(None, false, 402);
    let bad = [0xffu8; STATIC_PUBLIC_LEN];
    let e = InitiatorHandshake::start(p.link_i, IID, RID, &bad, None, 402, &mut rng(1))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(e.token(), "link_hs_static_key_invalid");
}

/// Catches a token that is not lowercase snake case with the prefix.
#[test]
fn every_error_token_is_prefixed_lowercase_snake_case() {
    use ciris_crypto::transit::TransitError as T;
    let mut all = vec![
        HandshakeError::StaticKeyInvalid,
        HandshakeError::StaticDecapFailed,
        HandshakeError::RngFailed,
        HandshakeError::Closed,
        HandshakeError::OutOfOrder,
    ];
    for t in [
        T::Truncated,
        T::TrailingBytes,
        T::BadLength,
        T::KeyIdInvalid,
        T::ResponderKeyIdMismatch,
        T::SuiteUnknown,
        T::SuiteV1Refused,
        T::MessageType,
        T::PublicKeyInvalid,
        T::IdentityOpenFailed,
        T::IdentityBlockMalformed,
        T::FlagsUnknown,
        T::ModeMismatch,
        T::DecapsulationFailed,
        T::ConfirmMismatch,
        T::NotCtkc,
        T::CtkcMismatch,
        T::PromotionCommitmentMismatch,
        T::NotPromotable,
        T::OutOfOrder,
        T::RngUnavailable,
        T::FramingV1Refused,
        T::FramingVersionUnsupported,
        T::FramingMalformed,
        T::FramingPartKind,
        T::FramingTooLarge,
        T::FramingOutOfOrder,
    ] {
        all.push(HandshakeError::Transit(t));
    }
    let mut seen = std::collections::HashSet::new();
    for e in all {
        let tok = e.token();
        assert!(tok.starts_with("link_hs_"), "{tok}");
        assert!(
            tok.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{tok}"
        );
        assert!(seen.insert(tok), "duplicate token {tok}");
    }
}

// ---- known answers --------------------------------------------------------

const VECTORS: &str = include_str!("transit_ctkx_v2_v1.json");

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

/// An RNG that replays fixed bytes, so the vectors' inputs reach the driver.
struct Replay {
    bytes: Vec<u8>,
    at: usize,
}

impl Replay {
    fn new(chunks: &[Vec<u8>]) -> Self {
        Self {
            bytes: chunks.concat(),
            at: 0,
        }
    }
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
        assert!(
            end <= self.bytes.len(),
            "the driver drew more than scripted"
        );
        dest.copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Replay {}

/// Verify ships known answers for the handshake in its repository (not in the
/// published crate surface): this test drives the driver with those inputs and
/// checks every message, key and confirmation byte for byte, and the
/// promotion. It catches any drift between this driver and the upstream or the
/// independent generator the vectors came from.
#[test]
#[allow(clippy::too_many_lines)]
fn the_upstream_known_answers_are_reproduced_through_the_driver() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    let hs = doc["handshakes"].as_array().unwrap();
    assert_eq!(hs.len(), 3);
    for case in hs {
        let name = case["name"].as_str().unwrap();
        let i = &case["inputs"];
        let link = LinkId(hx(&i["link_id"]).try_into().unwrap());
        let iid = i["initiator_key_id"].as_str().unwrap();
        let rid = i["responder_key_id"].as_str().unwrap();
        let sr = SoftStatic::from_seed(&hx(&i["responder_static_seed"]).try_into().unwrap());
        assert_eq!(
            sr.public().to_vec(),
            hx(&case["responder_static_pk"]),
            "{name}"
        );
        let si: Option<Arc<SoftStatic>> = (!i["initiator_static_seed"].is_null()).then(|| {
            Arc::new(SoftStatic::from_seed(
                &hx(&i["initiator_static_seed"]).try_into().unwrap(),
            ))
        });
        let holds = i["responder_holds_initiator_binding"].as_bool().unwrap();

        // Initiator: E_i's seed then ct1's randomness.
        let mut ri = Replay::new(&[
            hx(&i["initiator_ephemeral_seed"]),
            hx(&i["ct1_encaps_rand"]),
        ]);
        let own: Option<Arc<dyn StaticDecap>> = si.clone().map(|s| s as Arc<dyn StaticDecap>);
        let (mut init, parts1) =
            InitiatorHandshake::start(link, iid, rid, &sr.public(), own, 400, &mut ri).unwrap();
        assert_eq!(join(&parts1), hx(&case["msg1"]), "{name}: msg1");

        // Responder: ct2's then ct3's randomness.
        let mut rr = Replay::new(&[hx(&i["ct2_encaps_rand"]), hx(&i["ct3_encaps_rand"])]);
        let held = if holds {
            si.as_ref().map(|s| s.public())
        } else {
            None
        };
        let resp_static: Arc<dyn StaticDecap> = Arc::new(sr);
        let ResponderStep::Answer {
            parts_to_send,
            keys: rkeys,
            mode,
            state: mut resp,
        } = ResponderHandshake::accept(
            link,
            rid,
            &resp_static,
            move |_, _| held,
            &parts1,
            400,
            &mut rr,
        )
        .unwrap()
        else {
            panic!("{name}: whole message");
        };
        assert_eq!(join(&parts_to_send), hx(&case["msg2"]), "{name}: msg2");
        assert_eq!(
            mode == Mode::Mutual,
            case["mode"].as_str().unwrap() == "mutual",
            "{name}: mode"
        );
        assert_eq!(rkeys.k_i2r().to_vec(), hx(&case["k_i2r"]), "{name}: k_i2r");
        assert_eq!(rkeys.k_r2i().to_vec(), hx(&case["k_r2i"]), "{name}: k_r2i");

        let mut keyed = None;
        for part in &parts_to_send {
            if let InitiatorStep::Keyed {
                keys,
                confirm_frame_plaintext,
                ..
            } = init.on_parts(part).unwrap()
            {
                keyed = Some((keys, confirm_frame_plaintext));
            }
        }
        let (ikeys, ctkc) = keyed.expect("initiator keyed");
        assert_eq!(ikeys.k_i2r().to_vec(), hx(&case["k_i2r"]), "{name}");
        assert_eq!(ctkc, hx(&case["ctkc"]), "{name}: CTKC");
        let attr = resp.confirm(&ctkc).unwrap();
        match case["confirm_outcome"].as_str().unwrap() {
            "attributed" => assert_eq!(attr, Attribution::Initiator(iid.to_owned())),
            "first_contact_confirmed" => assert_eq!(attr, Attribution::PossessionOnly),
            other => panic!("unknown outcome {other}"),
        }

        if name == "first_contact_unbound_static" {
            let prom = &doc["promotions"][0];
            assert_eq!(prom["base"].as_str().unwrap(), name);
            let mut rp = Replay::new(&[hx(&prom["inputs"]["ct3_prime_encaps_rand"])]);
            let si_pub = si.as_ref().unwrap().public();
            let msg3_parts = resp.promote(&si_pub, &mut rp).unwrap();
            assert_eq!(join(&msg3_parts), hx(&prom["msg3"]), "msg3");
            assert_eq!(resp.keys().k_i2r().to_vec(), hx(&prom["k_i2r"]));
            assert_eq!(resp.keys().k_r2i().to_vec(), hx(&prom["k_r2i"]));
            let mut done = None;
            for part in &msg3_parts {
                if let PromotionStep::Rekeyed {
                    keys,
                    phase,
                    confirm_frame_plaintext,
                } = init.on_promotion(part).unwrap()
                {
                    done = Some((keys, phase, confirm_frame_plaintext));
                }
            }
            let (nk, phase, ctkc2) = done.expect("rekeyed");
            assert_eq!(phase, 1);
            assert_eq!(nk.k_i2r().to_vec(), hx(&prom["k_i2r"]));
            assert_eq!(ctkc2, hx(&prom["ctkc_prime"]), "CTKC'");
            assert_eq!(
                resp.confirm_promotion(&ctkc2).unwrap(),
                Attribution::Initiator(iid.to_owned())
            );
        }
    }

    // The framing cases: the driver's parts at a 400-byte limit.
    for f in doc["framing"].as_array().unwrap() {
        let base = doc["handshakes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["name"] == f["base"])
            .unwrap();
        let msg = hx(&base[f["message"].as_str().unwrap()]);
        let want: Vec<Vec<u8>> = f["parts"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(
            encode_parts(
                &msg,
                usize::try_from(f["max_part_len"].as_u64().unwrap()).unwrap()
            )
            .unwrap(),
            want,
            "{}",
            f["name"]
        );
    }
}

/// Catches a transcript accessor that differs between the ends, that changes
/// between runs only by chance, or that reads before the link is keyed.
#[test]
fn both_ends_report_the_same_transcript_and_another_run_reports_another() {
    let a = drive(&Params::new(Some(soft("init")), true, 400), None).expect("run a");
    let ti = a.init.transcript().expect("keyed initiator");
    let tr = a.resp.transcript().expect("responder");
    assert_eq!(ti, tr, "both ends hold the same transcript");
    let mut p = Params::new(Some(soft("init")), true, 400);
    p.seed = 2;
    let b = drive(&p, None).expect("run b");
    assert_ne!(
        b.init.transcript().expect("t"),
        ti,
        "another link, another transcript"
    );
    assert_eq!(b.init.transcript(), b.resp.transcript());
    // First contact (possession only) reports it too.
    let fc = drive(&Params::new(Some(soft("init")), false, 400), None).expect("first contact");
    assert_eq!(fc.init.transcript(), fc.resp.transcript());
    assert!(fc.init.transcript().is_some());
}
