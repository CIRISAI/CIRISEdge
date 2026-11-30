//! Witnesses of the tier's wiring. Run with `-- onion`.
//!
//! These run at the core level: nine relay cores and a sender core, each an
//! [`OnionWire`], with every hop carried through two real shaper cores
//! ([`Shaper`], one per end of a shaped link) so the frame crosses as cells.
//! The in-memory mesh (`MeshNode` over the in-memory link layer) is not used:
//! connecting the tier to it needs the `node.rs` and `wire/shaper.rs` edits in
//! `AGY_ONION_HOOKUP_NOTES.md`, which this branch may not make.

use std::collections::HashMap;

use zeroize::Zeroizing;

use super::*;
use crate::mesh::keys::StaticKeySource;
use crate::mesh::shape::shaper::{Agreement, Shaper, ShaperAction, ShaperConfig, ShaperEvent};
use crate::mesh::shape::{BudgetClass, SHAPED_CELL_BYTES};
use crate::onion::carriage::{CELLS_PER_FRAME, ONION_LANE};
use crate::onion::packet::BODY_CAPACITY;

/// A time in period 496,000.
const NOW: u64 = 496_000 * 3_600_000 + 1_000;
/// Past every mixing delay (a relay clamps to 60 s).
const LATER: u64 = 61_000;

fn dest(i: usize) -> [u8; 16] {
    [u8::try_from(i + 1).unwrap(); 16]
}

fn name(i: usize) -> PeerRef {
    PeerRef::new(&format!("relay{i}"))
}

fn transit(i: usize) -> [u8; 1216] {
    let n = u8::try_from(100 + i).unwrap();
    StaticKeySource::Seed(Zeroizing::new([n; 32]))
        .resolve()
        .unwrap()
        .public()
}

fn hop(i: usize) -> OwnHopKey {
    let n = u8::try_from(i + 1).unwrap();
    OwnHopKey::resolve(StaticKeySource::Seed(Zeroizing::new([n; 32])), &transit(i)).unwrap()
}

fn fact(i: usize, seat: bool) -> OnionRelayFacts {
    OnionRelayFacts {
        node: name(i),
        destination_hash: dest(i),
        seat,
        relay_standing: false,
        row_live: true,
        announced: true,
        owner_bound: true,
        owner: PeerRef::new(&format!("owner{i}")),
        owner_aged: true,
        opted_out: false,
        onion_hop_xwing_pubkey: Some(Box::new(hop(i).route_row_bytes())),
        transit_xwing_pubkey: Some(Box::new(transit(i))),
    }
}

/// Three seats and six others: at c = 2 the deal is three per layer.
fn nine_facts() -> Vec<OnionRelayFacts> {
    (0..9).map(|i| fact(i, i < 3)).collect()
}

struct Net {
    relays: HashMap<[u8; 16], OnionWire>,
    sender: OnionWire,
}

fn net(facts: &[OnionRelayFacts]) -> Net {
    let relays = facts
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let cfg = OnionConfig {
                seat: f.seat,
                ..OnionConfig::default()
            };
            (
                f.destination_hash,
                OnionWire::new(name(i), cfg, Some(hop(i))),
            )
        })
        .collect();
    let mut sender = OnionWire::new(PeerRef::new("sender"), OnionConfig::default(), None);
    sender.on(OnionIn::Relays {
        facts: facts.to_vec(),
        now_ms: NOW,
    });
    for f in facts {
        sender.on(OnionIn::Evidence {
            relay: f.node.clone(),
            kind: LivenessEvidence::ShapedLinkUp,
            now_ms: NOW,
        });
    }
    Net { relays, sender }
}

fn up_sender(n: &mut Net) {
    let tier = n.sender.tier_input(NOW);
    assert_eq!(tier.relays_per_layer, [3, 3, 3]);
    assert_eq!(
        n.sender.enable_anonymous_mode(&tier),
        Ok(tokens::ANONYMOUS_ENABLED)
    );
}

fn sends(out: &[OnionOut]) -> Vec<([u8; 16], Vec<u8>, bool)> {
    out.iter()
        .filter_map(|o| match o {
            OnionOut::SendShaped {
                next_dest,
                frame,
                own,
            } => Some((*next_dest, frame.clone(), *own)),
            _ => None,
        })
        .collect()
}

fn wake_of(acts: &[ShaperAction]) -> Option<u64> {
    acts.iter().find_map(|a| match a {
        ShaperAction::WakeAt { now_ms } => Some(*now_ms),
        _ => None,
    })
}

/// Carry one message across a shaped link: two shaper cores at the seat
/// class, cells from one fed to the other. Returns what the far end
/// delivered and how many real cells carried it.
fn carry_shaped(message: &[u8]) -> (Vec<u8>, usize) {
    let agreement = Agreement::for_class(BudgetClass::Seat, SHAPED_CELL_BYTES);
    let mut near = Shaper::new(ShaperConfig {
        agreement,
        seed: [1; 32],
    });
    let mut far = Shaper::new(ShaperConfig {
        agreement,
        seed: [2; 32],
    });
    let t0 = 1_000;
    let mut wake = wake_of(&near.on(ShaperEvent::Start { now_ms: t0 })).unwrap_or(t0);
    far.on(ShaperEvent::Start { now_ms: t0 });
    let queued = near.on(ShaperEvent::Enqueue {
        lane: ONION_LANE,
        message: message.to_vec(),
    });
    assert!(
        !queued
            .iter()
            .any(|a| matches!(a, ShaperAction::Refuse { .. })),
        "{queued:?}"
    );
    let mut real = 0usize;
    for _ in 0..10_000 {
        let acts = near.on(ShaperEvent::Tick { now_ms: wake });
        for a in &acts {
            if let ShaperAction::EmitCell {
                plaintext, real: r, ..
            } = a
            {
                assert_eq!(plaintext.len(), usize::from(SHAPED_CELL_BYTES));
                real += usize::from(*r);
                for b in far.on(ShaperEvent::Cell {
                    plaintext,
                    now_ms: wake,
                }) {
                    match b {
                        ShaperAction::Deliver { message } => return (message, real),
                        ShaperAction::Close { token } => panic!("close {token}"),
                        _ => {}
                    }
                }
            }
        }
        wake = wake_of(&acts).unwrap_or(wake + 1).max(wake + 1);
    }
    panic!("the shaped link never delivered the frame");
}

/// What one relay core was handed and what it did.
struct Seen {
    at: [u8; 16],
    handed: Vec<u8>,
    sent_to: Vec<[u8; 16]>,
    exit: Option<Vec<u8>>,
}

/// Run a submitted packet across the relays: every hop through a shaped
/// link, each relay's held packet released by a tick past its delay.
fn run(n: &mut Net, first: ([u8; 16], Vec<u8>)) -> Vec<Seen> {
    let mut seen = Vec::new();
    let (mut at, mut frame) = first;
    for step in 0..6u64 {
        let (delivered, real) = carry_shaped(&frame);
        assert_eq!(delivered, frame, "the shaped link delivers the frame whole");
        assert_eq!(real, CELLS_PER_FRAME, "one frame is eleven real cells");
        let relay = n.relays.get_mut(&at).expect("a dealt relay");
        let now = NOW + step * LATER;
        let mut out = relay.on(OnionIn::Frame {
            from: LinkHandle(step),
            shaped: true,
            frame: &delivered,
            now_ms: now,
        });
        out.extend(relay.on(OnionIn::Tick {
            now_ms: now + LATER,
        }));
        let exit = out.iter().find_map(|o| match o {
            OnionOut::Exit { payload } => Some(payload.clone()),
            _ => None,
        });
        let next = sends(&out);
        seen.push(Seen {
            at,
            handed: delivered,
            sent_to: next.iter().map(|s| s.0).collect(),
            exit: exit.clone(),
        });
        if exit.is_some() {
            return seen;
        }
        assert_eq!(next.len(), 1, "{:?}", tally(&out));
        assert!(!next[0].2, "a forward is not the relay's own packet");
        at = next[0].0;
        frame.clone_from(&next[0].1);
    }
    panic!("no exit after six hops");
}

fn submit_row(n: &mut Net, payload: &[u8]) -> Vec<OnionOut> {
    n.sender.on(OnionIn::Submit {
        payload,
        carry: Carry::Row { len: payload.len() },
        now_ms: NOW,
    })
}

/// Item 5: a payload crosses three relays, each hop inside shaped cells,
/// and arrives at the exit whole.
#[test]
fn a_payload_crosses_three_relays_in_shaped_cells_and_arrives() {
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    let payload = b"a private room's row, through the tier".to_vec();
    let out = submit_row(&mut n, &payload);
    let first = sends(&out);
    assert_eq!(first.len(), 1, "{:?}", tally(&out));
    assert!(first[0].2, "the sender's own packet");
    assert_eq!(tally(&out).get(tokens::PUBLISHED), Some(&1));
    let seen = run(&mut n, (first[0].0, first[0].1.clone()));
    assert_eq!(seen.len(), 3, "three hops");
    assert_eq!(seen[2].exit.as_deref(), Some(&payload[..]));
}

/// Item 5: each relay learns only its predecessor and its successor. A
/// relay core is handed the frame and the link it came on (its
/// predecessor), and names exactly one next destination (its successor);
/// the bytes it is handed name no hop, not the sender and not the payload.
#[test]
fn each_relay_learns_only_its_predecessor_and_successor() {
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    let payload = b"payload that no relay before the exit may read".to_vec();
    let first = sends(&submit_row(&mut n, &payload));
    let seen = run(&mut n, (first[0].0, first[0].1.clone()));
    assert_eq!(seen.len(), 3);
    for (i, s) in seen.iter().enumerate() {
        if i < 2 {
            assert_eq!(
                s.sent_to,
                vec![seen[i + 1].at],
                "hop {i} names its successor alone"
            );
        } else {
            assert!(s.sent_to.is_empty(), "the exit forwards nothing");
        }
        let has = |needle: &[u8]| s.handed.windows(needle.len()).any(|w| w == needle);
        for j in 0..9 {
            assert!(!has(&dest(j)), "hop {i} was handed a destination in clear");
        }
        assert!(!has(b"sender"), "hop {i} was handed the sender's name");
        assert!(!has(&payload), "hop {i} was handed the payload in clear");
    }
    // Three distinct relays, one per layer.
    assert_ne!(seen[0].at, seen[1].at);
    assert_ne!(seen[1].at, seen[2].at);
}

/// Item 5: a replayed packet is refused by name and nothing is forwarded.
#[test]
fn a_replayed_packet_is_refused() {
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    let first = sends(&submit_row(&mut n, b"once"));
    let (at, frame) = (first[0].0, first[0].1.clone());
    let relay = n.relays.get_mut(&at).unwrap();
    let a = relay.on(OnionIn::Frame {
        from: LinkHandle(1),
        shaped: true,
        frame: &frame,
        now_ms: NOW,
    });
    // Accepted: held out its delay, or (a zero delay) forwarded at once.
    assert_eq!(tally(&a).get(tokens::REPLAY), None, "{:?}", tally(&a));
    assert_eq!(relay.held() + sends(&a).len(), 1);
    let b = relay.on(OnionIn::Frame {
        from: LinkHandle(2),
        shaped: true,
        frame: &frame,
        now_ms: NOW + 5,
    });
    assert_eq!(
        b,
        vec![OnionOut::Count {
            token: tokens::REPLAY
        }]
    );
    let t = relay.on(OnionIn::Tick {
        now_ms: NOW + LATER,
    });
    assert_eq!(
        sends(&a).len() + sends(&t).len(),
        1,
        "only the first copy goes on"
    );
}

/// Item 5: a packet on an unshaped link is refused before anything else and
/// nothing is held or sent.
#[test]
fn a_packet_on_an_unshaped_link_is_refused() {
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    let first = sends(&submit_row(&mut n, b"x"));
    let relay = n.relays.get_mut(&first[0].0).unwrap();
    let frames: [&[u8]; 3] = [&first[0].1, b"CONP-not-a-packet", b""];
    for frame in frames {
        let out = relay.on(OnionIn::Frame {
            from: LinkHandle(1),
            shaped: false,
            frame,
            now_ms: NOW,
        });
        assert_eq!(
            out,
            vec![OnionOut::Count {
                token: tokens::UNSHAPED_LINK
            }]
        );
    }
    assert_eq!(relay.held(), 0);
    // The same packet on a shaped link is taken: the refusal was the link's.
    let out = relay.on(OnionIn::Frame {
        from: LinkHandle(1),
        shaped: true,
        frame: &first[0].1,
        now_ms: NOW,
    });
    assert_eq!(tally(&out).get(tokens::UNSHAPED_LINK), None);
    assert_eq!(relay.held() + sends(&out).len(), 1);
}

/// Item 5: with two relays in a layer the tier reports unavailable by its
/// floor, with the counts, and a sender already in anonymous mode sends
/// nothing.
#[test]
fn with_two_relays_in_a_layer_the_tier_is_unavailable_and_nothing_is_sent() {
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    // Three seats and two others: the deal is [2, 2, 1].
    let thin: Vec<_> = (0..5).map(|i| fact(i, i < 3)).collect();
    n.sender.on(OnionIn::Relays {
        facts: thin.clone(),
        now_ms: NOW,
    });
    let tier = n.sender.tier_input(NOW);
    assert_eq!(tier.relays_per_layer, [2, 2, 1]);
    assert_eq!(tier.unavailable(), Some(tokens::UNAVAILABLE_FLOOR));
    let out = submit_row(&mut n, b"must not leave");
    assert!(sends(&out).is_empty());
    assert_eq!(tally(&out).get(tokens::UNAVAILABLE_FLOOR), Some(&1));
    // A node not yet anonymous is refused the mode, by the floor.
    let mut fresh = OnionWire::new(PeerRef::new("fresh"), OnionConfig::default(), None);
    fresh.on(OnionIn::Relays {
        facts: thin,
        now_ms: NOW,
    });
    let tier = fresh.tier_input(NOW);
    let e = fresh.enable_anonymous_mode(&tier).unwrap_err();
    assert_eq!(e.token, tokens::UNAVAILABLE_FLOOR);
    assert_eq!(e.relays_per_layer, [2, 2, 1]);
    assert!(!fresh.is_anonymous());
}

/// Item 5: a relay that opted out is never dealt, in any period, and a
/// relay core whose owner opted out refuses an onion frame by name.
#[test]
fn a_relay_that_opted_out_is_never_dealt() {
    let mut facts: Vec<_> = (0..12).map(|i| fact(i, i < 3)).collect();
    facts[5].opted_out = true;
    // A seat that carries the marker is out of conformance and not dealt.
    facts[1].opted_out = true;
    let mut w = OnionWire::new(PeerRef::new("observer"), OnionConfig::default(), None);
    let out = w.on(OnionIn::Relays { facts, now_ms: NOW });
    assert_eq!(tally(&out).get(tokens::SEAT_OPTED_OUT), Some(&1));
    for h in 0..200u64 {
        let now = NOW + h * 3_600_000;
        w.on(OnionIn::Tick { now_ms: now });
        let deal = w.deal.as_ref().unwrap();
        assert_eq!(deal.period, period_of_ms(now));
        assert_eq!(deal.layer_of(&name(5)), None, "period {}", deal.period);
        assert_eq!(deal.layer_of(&name(1)), None);
        assert!(!deal.capped.contains(&name(5)));
    }
    // The relay's own side: opted out, it carries nobody.
    let mut n = net(&nine_facts());
    up_sender(&mut n);
    let first = sends(&submit_row(&mut n, b"x"));
    let mut out_relay = OnionWire::new(
        name(0),
        OnionConfig {
            relay: RelaySetting::OptedOut,
            ..OnionConfig::default()
        },
        Some(hop(0)),
    );
    let out = out_relay.on(OnionIn::Frame {
        from: LinkHandle(1),
        shaped: true,
        frame: &first[0].1,
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::RELAY_OPTED_OUT
        }]
    );
}

/// The refusing enable call: below the floor.
#[test]
fn enable_anonymous_is_refused_below_the_floor_and_changes_nothing() {
    let mut w = OnionWire::new(PeerRef::new("me"), OnionConfig::default(), Some(hop(0)));
    let before = format!("{w:?}");
    let e = w
        .enable_anonymous_mode(&TierInput {
            relays_per_layer: [3, 2, 3],
            liveness_holds: true,
        })
        .unwrap_err();
    assert_eq!(e.token, "onion_tier_unavailable_floor");
    assert_eq!(
        e.served,
        "The mesh is not large enough for anonymous mode yet"
    );
    assert_eq!(e.relays_per_layer, [3, 2, 3]);
    assert!(!w.is_anonymous());
    assert_eq!(format!("{w:?}"), before, "no state changed");
    assert_eq!(w.may_carry_media(), Ok(()));
    let out = w.on(OnionIn::Submit {
        payload: b"x",
        carry: Carry::Row { len: 1 },
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::NOT_OPTED_IN
        }]
    );
    // The node's own answer with one seat and nothing else is the floor too.
    w.on(OnionIn::Relays {
        facts: vec![fact(0, true)],
        now_ms: NOW,
    });
    let tier = w.tier_input(NOW);
    assert_eq!(tier.relays_per_layer, [1, 0, 0]);
    assert_eq!(
        w.enable_anonymous_mode(&tier).unwrap_err().token,
        tokens::UNAVAILABLE_FLOOR
    );
    assert!(!w.is_anonymous());
}

/// The refusing enable call: the floor holds, liveness does not.
#[test]
fn enable_anonymous_is_refused_when_the_floor_holds_but_liveness_does_not() {
    let mut w = OnionWire::new(PeerRef::new("me"), OnionConfig::default(), None);
    let before = format!("{w:?}");
    let e = w
        .enable_anonymous_mode(&TierInput {
            relays_per_layer: [3, 4, 3],
            liveness_holds: false,
        })
        .unwrap_err();
    assert_eq!(e.token, "onion_tier_unavailable_liveness");
    assert_eq!(e.served, tokens::UNAVAILABLE_SERVED);
    assert_eq!(e.relays_per_layer, [3, 4, 3]);
    assert!(!w.is_anonymous());
    assert_eq!(format!("{w:?}"), before, "no state changed");
    // The node's own answer: nine dealt, none heard from.
    w.on(OnionIn::Relays {
        facts: nine_facts(),
        now_ms: NOW,
    });
    let tier = w.tier_input(NOW);
    assert_eq!(tier.relays_per_layer, [3, 3, 3]);
    assert!(!tier.liveness_holds);
    assert_eq!(
        w.enable_anonymous_mode(&tier).unwrap_err().token,
        tokens::UNAVAILABLE_LIVENESS
    );
    assert!(!w.is_anonymous());
}

/// The enable call when the tier is up: the mode is on, and from then the
/// node holds no call, stream or direct link, and carries rows only.
#[test]
fn enable_anonymous_succeeds_when_the_tier_is_up() {
    let mut w = OnionWire::new(PeerRef::new("me"), OnionConfig::default(), None);
    assert_eq!(
        w.enable_anonymous_mode(&TierInput {
            relays_per_layer: [3, 3, 3],
            liveness_holds: true,
        }),
        Ok(tokens::ANONYMOUS_ENABLED)
    );
    assert!(w.is_anonymous());
    assert_eq!(w.may_carry_media(), Err(tokens::ANONYMOUS_NO_MEDIA));
    assert_eq!(w.may_upgrade_direct(), Err(tokens::ANONYMOUS_NO_DIRECT));
    for (carry, token) in [
        (Carry::Call, tokens::ANONYMOUS_NO_MEDIA),
        (Carry::Stream, tokens::ANONYMOUS_NO_MEDIA),
        (
            Carry::File {
                len: 10,
                whole_len: 64 * 1024 + 1,
            },
            tokens::FILE_TOO_LARGE,
        ),
    ] {
        let out = w.on(OnionIn::Submit {
            payload: b"x",
            carry,
            now_ms: NOW,
        });
        assert_eq!(out, vec![OnionOut::Count { token }]);
    }
    let big = vec![0u8; BODY_CAPACITY + 1];
    let out = w.on(OnionIn::Submit {
        payload: &big,
        carry: Carry::Row { len: 1 },
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::BODY_TOO_LARGE
        }]
    );
    // No relay set yet: a wait, not a refusal of the mode.
    let out = w.on(OnionIn::Submit {
        payload: b"x",
        carry: Carry::Row { len: 1 },
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::RELAY_SET_WAITING
        }]
    );
}

/// The relay setting: default on for an owned node, a phone only on Wi-Fi
/// while charging, a seat always, nobody without a valid hop key.
#[test]
fn a_node_relays_when_it_holds_a_hop_key_and_has_not_opted_out() {
    let base = OnionConfig::default();
    assert_eq!(relay_decision(&base, true), Ok(()));
    assert_eq!(relay_decision(&base, false), Err(tokens::NO_VALID_HOP_KEY));
    let phone = |wifi, charging| OnionConfig {
        device: DeviceRelay::Phone { wifi, charging },
        ..base
    };
    assert_eq!(relay_decision(&phone(true, true), true), Ok(()));
    assert_eq!(
        relay_decision(&phone(false, true), true),
        Err(tokens::RELAY_DEVICE_POLICY)
    );
    assert_eq!(
        relay_decision(&phone(true, false), true),
        Err(tokens::RELAY_DEVICE_POLICY)
    );
    let on = OnionConfig {
        relay: RelaySetting::On,
        ..phone(false, false)
    };
    assert_eq!(relay_decision(&on, true), Ok(()));
    let out = OnionConfig {
        relay: RelaySetting::OptedOut,
        ..base
    };
    assert_eq!(relay_decision(&out, true), Err(tokens::RELAY_OPTED_OUT));
    let seat = OnionConfig { seat: true, ..out };
    assert_eq!(
        relay_decision(&seat, true),
        Ok(()),
        "a seat may not opt out"
    );
    // A node with no hop key refuses a frame on a shaped link by name.
    let mut none = OnionWire::new(PeerRef::new("me"), base, None);
    let out = none.on(OnionIn::Frame {
        from: LinkHandle(1),
        shaped: true,
        frame: &[0u8; 15_300],
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::NO_VALID_HOP_KEY
        }]
    );
    assert_eq!(none.hop_key_bytes(), None);
    let some = OnionWire::new(PeerRef::new("me"), base, Some(hop(0)));
    assert_eq!(some.hop_key_bytes(), Some(hop(0).route_row_bytes()));
}

/// A relay whose route row carries a hop key equal to its transit key (or
/// none) is not valid and is not dealt; a seat without one is named.
#[test]
fn a_relay_without_a_valid_hop_key_is_not_dealt() {
    let mut facts = nine_facts();
    facts[4].onion_hop_xwing_pubkey = facts[4].transit_xwing_pubkey.clone();
    facts[2].onion_hop_xwing_pubkey = None;
    let mut w = OnionWire::new(PeerRef::new("observer"), OnionConfig::default(), None);
    let out = w.on(OnionIn::Relays { facts, now_ms: NOW });
    assert_eq!(tally(&out).get(tokens::SEAT_WITHOUT_HOP_KEY), Some(&1));
    let deal = w.deal.as_ref().unwrap();
    assert_eq!(deal.layer_of(&name(4)), None);
    assert_eq!(deal.layer_of(&name(2)), None);
}

struct NoDoors;

#[async_trait::async_trait]
impl StorePort for NoDoors {}

/// A store without the two doors is a wait, never a refusal.
#[tokio::test]
async fn a_store_without_the_onion_doors_is_a_wait() {
    let ev = fetch_relays(&NoDoors, NOW).await;
    assert!(matches!(ev, OnionIn::RelaysWaiting));
    let mut w = OnionWire::new(PeerRef::new("me"), OnionConfig::default(), None);
    assert_eq!(
        w.on(ev),
        vec![OnionOut::Count {
            token: tokens::RELAY_SET_WAITING
        }]
    );
    assert_eq!(exit(&NoDoors, b"row").await, tokens::EXIT_PENDING_PERSIST);
}

/// CC 5.4.6's owner filters, as the store answers them: a relay whose owner
/// is not old enough is not dealt; an answer naming two dealable relays of
/// one owner is refused whole and the last set stays; two relays of one owner
/// of which only one could be dealt are fine.
#[test]
fn the_owner_filters_hold_at_most_one_relay_per_owner_and_only_aged_owners() {
    let mut w = OnionWire::new(PeerRef::new("observer"), OnionConfig::default(), None);
    let mut facts: Vec<_> = (0..12).map(|i| fact(i, i < 3)).collect();
    facts[7].owner_aged = false;
    assert!(tally(&w.on(OnionIn::Relays {
        facts: facts.clone(),
        now_ms: NOW,
    }))
    .is_empty());
    let first = w.deal.clone().unwrap();
    assert_eq!(
        first.layer_of(&name(7)),
        None,
        "a young owner's relay is not dealt"
    );
    assert!(!first.capped.contains(&name(7)));
    // Relay 8 now shares relay 4's owner: refused whole, the last set stays.
    let mut repeated = facts.clone();
    repeated[8].owner = repeated[4].owner.clone();
    let out = w.on(OnionIn::Relays {
        facts: repeated.clone(),
        now_ms: NOW,
    });
    assert_eq!(
        out,
        vec![OnionOut::Count {
            token: tokens::RELAY_SET_OWNER_REPEATED
        }]
    );
    assert_eq!(w.deal.as_ref(), Some(&first));
    // The same owner on a relay that could not be dealt anyway is no repeat.
    repeated[8].opted_out = true;
    let out = w.on(OnionIn::Relays {
        facts: repeated,
        now_ms: NOW,
    });
    assert_eq!(tally(&out).get(tokens::RELAY_SET_OWNER_REPEATED), None);
    let deal = w.deal.as_ref().unwrap();
    assert!(deal.layer_of(&name(4)).is_some() || deal.capped.contains(&name(4)));
    assert_eq!(deal.layer_of(&name(8)), None);
}
