//! CC 5.4.6 items 2 and 4 — **the sender's route** (FSD/ONION_ROUTING.md §7):
//! one relay per layer, chosen uniformly among the layer's ANSWERING members
//! of this period's deal (never the sender itself), and the publication
//! packet built over them with an exponential mixing delay per hop.
//!
//! The deal says who; this node's liveness says whether now. A route is never
//! built over a layer with fewer than three answering relays: that is the
//! tier being unavailable, by name, not a thin route.
//!
//! Two packets: a publication over the sender's three hops, the last storing
//! ([`build_publication`]), and a targeted delivery, the sender's three hops
//! built onto the receiver's published three-slot route
//! ([`build_delivery`], CC 5.4.6 item 6). Randomness is the OS generator's in
//! a release build; the entropy argument is only ever something else in test
//! and harness builds.

use super::layers::{LayerDeal, LAYERS};
use super::liveness::MIN_ANSWERING;
use super::packet::{
    self, Entropy, HopKey, HopSpec, OnionError, RouteBlob, RoutingBlock, FLAG_FINAL,
};
use super::tokens;
use crate::store_port::PeerRef;

/// One hop of a chosen route, resolved for building.
#[derive(Debug, Clone)]
pub struct RouteHop {
    /// The relay.
    pub key_id: PeerRef,
    /// Its identity destination hash (where the previous hop sends).
    pub dest: [u8; 16],
    /// Its hop key, from its route row (an input; never read here).
    pub key: HopKey,
}

/// A uniform index below `n` (rejection sampling over u32).
fn uniform(n: usize, rng: &mut dyn Entropy) -> Result<usize, OnionError> {
    let n32 = u32::try_from(n).map_err(|_| OnionError::Malformed("layer too large"))?;
    if n32 == 0 {
        return Err(OnionError::Malformed("empty layer"));
    }
    let zone = u32::MAX - (u32::MAX % n32);
    loop {
        let mut b = [0u8; 4];
        rng.fill(&mut b)?;
        let v = u32::from_be_bytes(b);
        if v < zone {
            return Ok((v % n32) as usize);
        }
    }
}

/// Choose the three relays: one per layer, uniformly among that layer's
/// members for which `answering` holds, never `own_key_id`.
///
/// **The seat is a relay of last resort** (ruling of 2026-11-30 §2: "the seat
/// is guard of last resort, directory and mailbox only"): in each layer a
/// serve seat (`seat`) is chosen only when no answering non-seat member is
/// left. The seat still counts toward the floor and liveness, which are the
/// deal's (`formal/onion_layers`); only the choice among the answering
/// members leans away from it. This is edge's reading of the ruling's
/// sentence for the middle and exit layers too, where the text names no role.
///
/// # Errors
/// [`tokens::UNAVAILABLE_FLOOR`] when the deal is thin;
/// [`tokens::UNAVAILABLE_LIVENESS`] when a layer has fewer than three
/// answering candidates; an entropy failure as [`tokens::ROUTE_FAILED`].
pub fn pick_route(
    deal: &LayerDeal,
    own_key_id: &PeerRef,
    answering: &dyn Fn(&PeerRef) -> bool,
    seat: &dyn Fn(&PeerRef) -> bool,
    rng: &mut dyn Entropy,
) -> Result<[PeerRef; LAYERS], &'static str> {
    if !deal.available {
        return Err(tokens::UNAVAILABLE_FLOOR);
    }
    let mut out: [Option<PeerRef>; LAYERS] = Default::default();
    for (l, members) in deal.layers.iter().enumerate() {
        let candidates: Vec<&PeerRef> = members
            .iter()
            .filter(|k| *k != own_key_id && answering(k))
            .collect();
        if candidates.len() < MIN_ANSWERING {
            return Err(tokens::UNAVAILABLE_LIVENESS);
        }
        let others: Vec<&PeerRef> = candidates.iter().copied().filter(|k| !seat(k)).collect();
        let candidates = if others.is_empty() {
            candidates
        } else {
            others
        };
        let i = uniform(candidates.len(), rng).map_err(|_| tokens::ROUTE_FAILED)?;
        out[l] = Some(candidates[i].clone());
    }
    let [Some(a), Some(b), Some(c)] = out else {
        return Err(tokens::ROUTE_FAILED);
    };
    Ok([a, b, c])
}

/// An exponential mixing delay with mean `mean_ms`, clamped to what a
/// routing block carries and a relay honours.
///
/// # Errors
/// An entropy failure.
pub fn mix_delay_ms(mean_ms: u32, rng: &mut dyn Entropy) -> Result<u16, OnionError> {
    let mut b = [0u8; 8];
    rng.fill(&mut b)?;
    // U in (0, 1]: the top 53 bits, never zero.
    #[allow(clippy::cast_precision_loss)]
    let u = ((u64::from_be_bytes(b) >> 11) + 1) as f64 / (1u64 << 53) as f64;
    let d = -f64::from(mean_ms) * u.ln();
    let cap = super::relay::MAX_HOLD_DELAY
        .as_millis()
        .min(u128::from(u16::MAX));
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let ms = d.min(cap as f64).max(0.0) as u16;
    Ok(ms)
}

/// The publication packet over `route` (CC 5.4.6 item 2): each hop names the
/// next hop's destination; the last stores. `period` is the rendezvous period.
///
/// # Errors
/// [`packet::build_packet`]'s.
pub fn build_publication(
    route: &[RouteHop; LAYERS],
    payload: &[u8],
    period: u64,
    mix_mean_delay_ms: u32,
    rng: &mut dyn Entropy,
) -> Result<Vec<u8>, OnionError> {
    #[allow(clippy::cast_possible_truncation)] // the period's low 32 bits, by design
    let period32 = period as u32;
    let mut hops = Vec::with_capacity(LAYERS);
    for (i, hop) in route.iter().enumerate() {
        let last = i + 1 == LAYERS;
        hops.push(HopSpec {
            key: hop.key.clone(),
            block: RoutingBlock {
                next_dest: if last { [0; 16] } else { route[i + 1].dest },
                flags: if last { FLAG_FINAL } else { 0 },
                delay_ms: if last {
                    0
                } else {
                    mix_delay_ms(mix_mean_delay_ms, rng)?
                },
                period: period32,
            },
        });
    }
    packet::build_packet_from(&hops, payload, rng)
}

/// A targeted delivery (CC 5.4.6 item 6): the sender's three hops built onto
/// the receiver's published route blob (`blob`, three slots, whose first hop
/// is at `blob_first_dest`). No sender hop is final: the last names the
/// blob's first hop, and the receiver's own hops carry it to its seat.
///
/// # Errors
/// [`packet::build_packet_onto_blob`]'s.
pub fn build_delivery(
    route: &[RouteHop; LAYERS],
    blob: &RouteBlob,
    blob_first_dest: [u8; 16],
    payload: &[u8],
    period: u64,
    mix_mean_delay_ms: u32,
    rng: &mut dyn Entropy,
) -> Result<Vec<u8>, OnionError> {
    #[allow(clippy::cast_possible_truncation)] // the period's low 32 bits, by design
    let period32 = period as u32;
    let mut hops = Vec::with_capacity(LAYERS);
    for (i, hop) in route.iter().enumerate() {
        hops.push(HopSpec {
            key: hop.key.clone(),
            block: RoutingBlock {
                next_dest: route.get(i + 1).map_or(blob_first_dest, |h| h.dest),
                flags: 0,
                delay_ms: mix_delay_ms(mix_mean_delay_ms, rng)?,
                period: period32,
            },
        });
    }
    packet::build_packet_onto_blob_from(&hops, blob, payload, rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion::layers::{deal_layers, RelayCandidate};
    use crate::onion::packet::{FixedEntropy, HopSecret};
    use crate::onion::relay::{OnionRelay, RelayAction};
    use std::collections::HashMap;

    fn node(id: &str, seat: bool) -> RelayCandidate {
        RelayCandidate {
            key_id: PeerRef::new(id),
            is_seat: seat,
            relay_standing: false,
            row_live: true,
            announced: true,
            hop_key_valid: true,
            opted_out: false,
            owner_bound_under_bundle_root: true,
        }
    }

    #[test]
    fn a_route_takes_one_answering_relay_per_layer_and_never_the_sender() {
        let nine: Vec<_> = (0..9).map(|i| node(&format!("s{i}"), true)).collect();
        let deal = deal_layers(&nine, 3, 2);
        let mut rng = FixedEntropy::new(b"route", 4096);
        let all = |_: &PeerRef| true;
        let no_seat = |_: &PeerRef| false;
        let nobody = PeerRef::new("nobody");
        let r = pick_route(&deal, &nobody, &all, &no_seat, &mut rng).unwrap();
        for (l, k) in r.iter().enumerate() {
            assert_eq!(deal.layer_of(k), Some(l));
        }
        // The sender in a layer of three leaves two: the tier is unavailable
        // to it rather than routed thin.
        let me = deal.layers[0][0].clone();
        assert_eq!(
            pick_route(&deal, &me, &all, &no_seat, &mut rng).unwrap_err(),
            tokens::UNAVAILABLE_LIVENESS
        );
        let silent = |_: &PeerRef| false;
        assert_eq!(
            pick_route(&deal, &nobody, &silent, &no_seat, &mut rng).unwrap_err(),
            tokens::UNAVAILABLE_LIVENESS
        );
        let thin = deal_layers(&nine[..2], 3, 2);
        assert_eq!(
            pick_route(&thin, &nobody, &all, &no_seat, &mut rng).unwrap_err(),
            tokens::UNAVAILABLE_FLOOR
        );
    }

    #[test]
    fn mixing_delays_are_exponential_around_the_mean_and_clamped() {
        let mut rng = FixedEntropy::new(b"delay", 8 * 4000);
        let ds: Vec<u16> = (0..4000)
            .map(|_| mix_delay_ms(2000, &mut rng).unwrap())
            .collect();
        let mean = ds.iter().map(|&d| f64::from(d)).sum::<f64>() / 4000.0;
        assert!((1800.0..2200.0).contains(&mean), "mean {mean}");
        assert!(ds.iter().all(|&d| u128::from(d) <= 60_000));
    }

    /// **The 3-hop loopback round trip, forced available.** Nine seat relays
    /// (a deal that passes the floor), every one answering; a sender picks a
    /// route over the deal, builds the publication, and the packet crosses
    /// three in-process relays, each on a link marked shaped; the exit stores
    /// the payload. The same packet offered on an unshaped link is refused at
    /// the first hop.
    #[test]
    fn a_publication_crosses_three_relays_end_to_end_when_forced_available() {
        let ids: Vec<PeerRef> = (0..9).map(|i| PeerRef::new(&format!("relay{i}"))).collect();
        let cands: Vec<_> = ids.iter().map(|k| node(&k.0, true)).collect();
        let period = 496_000u64;
        let deal = deal_layers(&cands, period, 2);
        assert!(deal.available);
        let mut secrets: HashMap<PeerRef, HopSecret> = HashMap::new();
        let mut dest_of: HashMap<PeerRef, [u8; 16]> = HashMap::new();
        for (i, k) in ids.iter().enumerate() {
            let n = u8::try_from(i + 1).unwrap();
            secrets.insert(k.clone(), HopSecret::from_xwing_seed(&[n; 32]).unwrap());
            dest_of.insert(k.clone(), [n; 16]);
        }
        let mut rng = FixedEntropy::new(b"loopback", 64 * 1024);
        let publisher = PeerRef::new("publisher");
        let pick = pick_route(
            &deal,
            &publisher,
            &|_: &PeerRef| true,
            &|_: &PeerRef| true,
            &mut rng,
        )
        .unwrap();
        let route: [RouteHop; 3] = std::array::from_fn(|l| RouteHop {
            key_id: pick[l].clone(),
            dest: dest_of[&pick[l]],
            key: secrets[&pick[l]].public().clone(),
        });
        let payload = b"an anonymous federation-scope row".to_vec();
        let pkt = build_publication(&route, &payload, period, 2000, &mut rng).unwrap();

        let relays: HashMap<[u8; 16], OnionRelay> = ids
            .iter()
            .map(|k| {
                let n = dest_of[k][0];
                (
                    dest_of[k],
                    OnionRelay::new(HopSecret::from_xwing_seed(&[n; 32]).unwrap(), None),
                )
            })
            .collect();
        assert_eq!(
            relays[&route[0].dest]
                .accept(&pkt, false, period)
                .unwrap_err(),
            tokens::UNSHAPED_LINK
        );
        let mut at = route[0].dest;
        let mut cur = pkt;
        let mut hops = 0;
        let stored = loop {
            hops += 1;
            match relays[&at]
                .accept(&cur, true, period)
                .expect("accepted on a shaped link")
            {
                RelayAction::Forward {
                    next_dest, packet, ..
                } => {
                    at = next_dest;
                    cur = packet;
                }
                RelayAction::Store { payload } => break payload,
                RelayAction::Mailbox { .. } => panic!("not a delivery"),
            }
        };
        assert_eq!(hops, 3);
        assert_eq!(at, route[2].dest);
        assert_eq!(stored, payload);
    }

    /// CC 5.4.6 item 6 through the sender: the sender's three hops onto a
    /// receiver's three-slot blob; six peels, the sixth at the seat with the
    /// mailbox flag, and only the receiver reads the body.
    #[test]
    fn a_delivery_builds_the_senders_three_hops_onto_the_receivers_route() {
        use crate::onion::packet::{build_route_blob, open_fetched_body, peel, FLAG_MAILBOX};
        let s: Vec<_> = (1..=3u8)
            .map(|n| HopSecret::from_xwing_seed(&[n; 32]).unwrap())
            .collect();
        let p: Vec<_> = (4..=6u8)
            .map(|n| HopSecret::from_xwing_seed(&[n; 32]).unwrap())
            .collect();
        let blk = |next: [u8; 16], flags| RoutingBlock {
            next_dest: next,
            flags,
            delay_ms: 0,
            period: 9,
        };
        let (blob, private) = build_route_blob(&[
            HopSpec {
                key: p[0].public().clone(),
                block: blk([5; 16], 0),
            },
            HopSpec {
                key: p[1].public().clone(),
                block: blk([6; 16], 0),
            },
            HopSpec {
                key: p[2].public().clone(),
                block: blk([0; 16], FLAG_MAILBOX),
            },
        ])
        .unwrap();
        let route: [RouteHop; 3] = std::array::from_fn(|i| RouteHop {
            key_id: PeerRef::new(&format!("s{i}")),
            dest: [u8::try_from(i + 1).unwrap(); 16],
            key: s[i].public().clone(),
        });
        let mut rng = FixedEntropy::new(b"delivery", 16 * 1024);
        let mut pkt =
            build_delivery(&route, &blob, [4; 16], b"to the seat", 9, 500, &mut rng).unwrap();
        let mut dests = Vec::new();
        let mut last = None;
        for hop in s.iter().chain(p.iter()) {
            let out = peel(hop, &pkt).unwrap();
            dests.push(out.block.next_dest);
            pkt.clone_from(&out.packet);
            last = Some(out);
        }
        assert_eq!(dests[..4], [[2; 16], [3; 16], [4; 16], [5; 16]]);
        let last = last.unwrap();
        assert!(last.block.flags & FLAG_MAILBOX != 0);
        assert_eq!(
            open_fetched_body(last.body(), &private).unwrap(),
            b"to the seat"
        );
    }

    /// The seat is a relay of last resort: with three seats and six others
    /// dealt, every layer holds a seat, and a route over answering members
    /// never takes it; with only seats answering in a layer it does.
    #[test]
    fn a_seat_is_chosen_only_when_no_answering_non_seat_is_left() {
        let mut v: Vec<_> = (0..3).map(|i| node(&format!("seat{i}"), true)).collect();
        v.extend((0..6).map(|i| node(&format!("n{i}"), false)));
        let deal = deal_layers(&v, 4, 2);
        assert!(deal.available);
        let is_seat = |k: &PeerRef| k.0.starts_with("seat");
        let all = |_: &PeerRef| true;
        let me = PeerRef::new("publisher");
        let mut rng = FixedEntropy::new(b"last resort", 64 * 1024);
        for _ in 0..200 {
            let r = pick_route(&deal, &me, &all, &is_seat, &mut rng).unwrap();
            assert!(r.iter().all(|k| !is_seat(k)), "{r:?}");
        }
        let all_seats: Vec<_> = (0..9).map(|i| node(&format!("seat{i}"), true)).collect();
        let deal = deal_layers(&all_seats, 4, 2);
        let r = pick_route(&deal, &me, &all, &is_seat, &mut rng).unwrap();
        assert!(r.iter().all(is_seat));
    }
}
