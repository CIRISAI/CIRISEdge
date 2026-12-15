//! Anonymous mode availability and `CONP` carriage refusal checks.
//!
//! Pure, clock-free decisions for two 47.0 ruling requirements:
//!
//! 1. **Anonymous mode listed, not enabled** (CC 5.4.6): the onion tier never
//!    runs thin. Fewer than three relays dealt to any of the three layers for
//!    the current period makes the tier unavailable with
//!    [`TOKEN_UNAVAILABLE_FLOOR`]; if the floor is met but liveness is not,
//!    with [`TOKEN_UNAVAILABLE_LIVENESS`]. The client shows the reason and the
//!    three layer counts.
//! 2. **`CONP` carriage refusal** (CC 5.4.6): frame-level recognition of the
//!    four-byte `CONP` magic only (the onion packet itself is not implemented
//!    here). A `CONP` frame is refused with a fixed counter token when it
//!    arrives on an unshaped link, at a node that is not relaying, or at a
//!    node with no valid hop key.

/// Fewest relays dealt to each of the three layers for the tier to be
/// available in a period.
pub const MIN_RELAYS_PER_LAYER: usize = 3;

/// Fixed token when any of the three layers has fewer than
/// [`MIN_RELAYS_PER_LAYER`] relays dealt for the current period.
pub const TOKEN_UNAVAILABLE_FLOOR: &str = "onion_tier_unavailable_floor";
/// Fixed token when every layer meets the relay floor, but liveness is not met.
pub const TOKEN_UNAVAILABLE_LIVENESS: &str = "onion_tier_unavailable_liveness";

/// The exact string a client serves when anonymous mode is selected (or
/// listed) while the tier is unavailable, in both the floor and the liveness
/// case. No trailing full stop. The per-layer counts are shown beside it.
pub const ANONYMOUS_UNAVAILABLE_TEXT: &str = "The mesh is not large enough for anonymous mode yet";

/// Four-byte wire magic of an onion-tier packet carriage (`"CONP" || packet`).
pub const CONP_MAGIC: [u8; 4] = *b"CONP";

/// Fixed refusal and counter token: a `CONP` frame arrived on an unshaped link.
pub const TOKEN_CONP_UNSHAPED_LINK: &str = "onion_unshaped_link";
/// Fixed refusal and counter token: a `CONP` frame arrived while the node is
/// not relaying because the onion tier is dormant here.
pub const TOKEN_CONP_RELAY_DORMANT: &str = "onion_relay_dormant";
/// Fixed refusal and counter token: a `CONP` frame arrived while device policy
/// rules out relaying (for example, a phone not on Wi-Fi while charging).
pub const TOKEN_CONP_RELAY_DEVICE_POLICY: &str = "onion_relay_device_policy";
/// Fixed refusal and counter token: a `CONP` frame arrived at a non-seat node
/// whose host opted out of relaying.
pub const TOKEN_CONP_RELAY_OPTED_OUT: &str = "onion_relay_opted_out";
/// Fixed refusal and counter token: a `CONP` frame arrived at a node with no
/// valid hop key (`onion_hop_xwing_pubkey`).
pub const TOKEN_CONP_NO_VALID_HOP_KEY: &str = "onion_no_valid_hop_key";

/// Whether the onion tier is available for the current period, and if not,
/// the fixed reason token and per-layer relay counts a client must show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionTierStatus {
    /// Every layer has at least [`MIN_RELAYS_PER_LAYER`] relays dealt for the
    /// current period and liveness is met.
    Available,
    /// The tier is unavailable for the current period; the client lists
    /// anonymous mode as unavailable with `token` and `counts`.
    Unavailable {
        /// Fixed token: [`TOKEN_UNAVAILABLE_FLOOR`] or
        /// [`TOKEN_UNAVAILABLE_LIVENESS`].
        token: &'static str,
        /// Relays dealt to each of the three layers for the current period.
        counts: [usize; 3],
    },
}

/// Decide whether anonymous mode (the onion tier) is available for the current
/// period given the relays dealt to each of the three layers and whether
/// liveness is met.
///
/// The relay floor is checked before liveness (ruling section 2:
/// `onion_tier_unavailable_floor`, then `onion_tier_unavailable_liveness`).
#[must_use]
pub const fn onion_tier_status(counts: [usize; 3], liveness_met: bool) -> OnionTierStatus {
    if counts[0] < MIN_RELAYS_PER_LAYER
        || counts[1] < MIN_RELAYS_PER_LAYER
        || counts[2] < MIN_RELAYS_PER_LAYER
    {
        return OnionTierStatus::Unavailable {
            token: TOKEN_UNAVAILABLE_FLOOR,
            counts,
        };
    }
    if !liveness_met {
        return OnionTierStatus::Unavailable {
            token: TOKEN_UNAVAILABLE_LIVENESS,
            counts,
        };
    }
    OnionTierStatus::Available
}

impl OnionTierStatus {
    /// The string to serve and the counts to show when selecting anonymous
    /// mode: `None` when the tier is available. Selecting below the floor is
    /// REFUSED: no anonymous identity is created and nothing falls back to an
    /// ordinary identity.
    #[must_use]
    pub const fn refusal(&self) -> Option<(&'static str, &'static str, [usize; 3])> {
        match self {
            OnionTierStatus::Available => None,
            OnionTierStatus::Unavailable { token, counts } => {
                Some((ANONYMOUS_UNAVAILABLE_TEXT, token, *counts))
            }
        }
    }
}

/// Whether this node is relaying onion packets right now, and why not when it
/// is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayState {
    /// Relaying is active for the current period.
    Active,
    /// The onion tier is not active on this node.
    Dormant,
    /// Device policy rules out relaying (for example, a phone off Wi-Fi or not
    /// charging).
    DevicePolicy,
    /// The host opted out of relaying (honoured for non-seat nodes only).
    OptedOut,
}

/// Link and node facts checked when a `CONP` frame arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConpContext {
    /// True when the frame arrived inside a shaped link's cell.
    pub shaped_link: bool,
    /// Whether this node is relaying right now.
    pub relay: RelayState,
    /// True when this node holds a valid hop key (`onion_hop_xwing_pubkey`).
    pub has_valid_hop_key: bool,
}

/// Outcome of the `CONP` frame gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConpVerdict {
    /// The bytes do not start with [`CONP_MAGIC`]; route as another frame.
    NotConp,
    /// All preconditions hold (shaped link, active relay, valid hop key).
    Admitted,
    /// A `CONP` frame was refused; count `token` and do not process it.
    Refused {
        /// Fixed refusal and telemetry counter token.
        token: &'static str,
    },
}

/// True when `bytes` begins with the four-byte `CONP` magic.
#[must_use]
pub fn is_conp_frame(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(&CONP_MAGIC[..])
}

/// Recognize the `CONP` carriage by magic and enforce the ruling's three
/// refusal cases in order:
///
/// 1. Arrived on an unshaped link -> [`TOKEN_CONP_UNSHAPED_LINK`].
/// 2. Node is not relaying -> [`TOKEN_CONP_RELAY_DORMANT`],
///    [`TOKEN_CONP_RELAY_DEVICE_POLICY`], or [`TOKEN_CONP_RELAY_OPTED_OUT`].
/// 3. Node has no valid hop key -> [`TOKEN_CONP_NO_VALID_HOP_KEY`].
///
/// Does not parse or open the onion packet itself.
#[must_use]
#[cfg(test)]
pub fn check_conp_frame(bytes: &[u8], ctx: ConpContext) -> ConpVerdict {
    if !is_conp_frame(bytes) {
        return ConpVerdict::NotConp;
    }
    if !ctx.shaped_link {
        return ConpVerdict::Refused {
            token: TOKEN_CONP_UNSHAPED_LINK,
        };
    }
    match ctx.relay {
        RelayState::Active => {}
        RelayState::Dormant => {
            return ConpVerdict::Refused {
                token: TOKEN_CONP_RELAY_DORMANT,
            };
        }
        RelayState::DevicePolicy => {
            return ConpVerdict::Refused {
                token: TOKEN_CONP_RELAY_DEVICE_POLICY,
            };
        }
        RelayState::OptedOut => {
            return ConpVerdict::Refused {
                token: TOKEN_CONP_RELAY_OPTED_OUT,
            };
        }
    }
    if !ctx.has_valid_hop_key {
        return ConpVerdict::Refused {
            token: TOKEN_CONP_NO_VALID_HOP_KEY,
        };
    }
    ConpVerdict::Admitted
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Catches anonymous mode reporting available when the relay floor is not
    /// met, or dropping the counts a client must display.
    #[test]
    fn anonymous_mode_is_available_only_when_all_three_layers_meet_floor_and_liveness() {
        assert_eq!(
            onion_tier_status([3, 3, 3], true),
            OnionTierStatus::Available
        );
        assert_eq!(
            onion_tier_status([10, 7, 4], true),
            OnionTierStatus::Available
        );
    }

    /// Catches a missing floor check on any individual layer or wrong priority
    /// between floor and liveness.
    #[test]
    fn fewer_than_three_relays_in_any_layer_is_unavailable_floor_before_liveness() {
        for counts in [
            [2, 3, 3],
            [3, 2, 3],
            [3, 3, 2],
            [0, 3, 3],
            [3, 0, 3],
            [3, 3, 0],
            [2, 2, 2],
        ] {
            for liveness_met in [true, false] {
                assert_eq!(
                    onion_tier_status(counts, liveness_met),
                    OnionTierStatus::Unavailable {
                        token: TOKEN_UNAVAILABLE_FLOOR,
                        counts,
                    },
                    "counts={counts:?} liveness={liveness_met}"
                );
            }
        }
    }

    /// Catches a one-canonical-seat deployment running thin instead of listing
    /// anonymous mode unavailable by floor with its exact counts.
    #[test]
    fn one_seat_only_is_unavailable_by_floor_with_counts() {
        // One seat is guard of last resort, directory and mailbox only (no
        // layer relays dealt: [0, 0, 0]); even if counted in one layer ([1, 0, 0]
        // or [1, 1, 1]) every layer is under the floor of three.
        for counts in [[0, 0, 0], [1, 0, 0], [1, 1, 1]] {
            assert_eq!(
                onion_tier_status(counts, true),
                OnionTierStatus::Unavailable {
                    token: TOKEN_UNAVAILABLE_FLOOR,
                    counts,
                }
            );
            assert_eq!(
                onion_tier_status(counts, false),
                OnionTierStatus::Unavailable {
                    token: TOKEN_UNAVAILABLE_FLOOR,
                    counts,
                }
            );
        }
    }

    /// Catches liveness failure not reporting `onion_tier_unavailable_liveness`
    /// once the relay floor is met.
    #[test]
    fn floor_met_without_liveness_is_unavailable_liveness_with_counts() {
        for counts in [[3, 3, 3], [5, 4, 6]] {
            assert_eq!(
                onion_tier_status(counts, false),
                OnionTierStatus::Unavailable {
                    token: TOKEN_UNAVAILABLE_LIVENESS,
                    counts,
                }
            );
        }
    }

    /// Catches the served string drifting from the ruling, or a refusal that
    /// drops the counts or the token.
    #[test]
    fn unavailable_serves_the_exact_string_with_token_and_counts() {
        assert_eq!(
            ANONYMOUS_UNAVAILABLE_TEXT,
            "The mesh is not large enough for anonymous mode yet"
        );
        assert!(!ANONYMOUS_UNAVAILABLE_TEXT.ends_with('.'));
        assert_eq!(onion_tier_status([3, 3, 3], true).refusal(), None);
        assert_eq!(
            onion_tier_status([1, 0, 2], true).refusal(),
            Some((
                ANONYMOUS_UNAVAILABLE_TEXT,
                TOKEN_UNAVAILABLE_FLOOR,
                [1, 0, 2]
            ))
        );
        assert_eq!(
            onion_tier_status([3, 4, 5], false).refusal(),
            Some((
                ANONYMOUS_UNAVAILABLE_TEXT,
                TOKEN_UNAVAILABLE_LIVENESS,
                [3, 4, 5]
            ))
        );
    }

    /// Catches non-CONP bytes or short buffers being misclassified as CONP.
    #[test]
    fn non_conp_frames_and_short_buffers_pass_through() {
        let ctx = ConpContext {
            shaped_link: false,
            relay: RelayState::Dormant,
            has_valid_hop_key: false,
        };
        for frame in [
            &b""[..],
            &b"CON"[..],
            &b"CROW\x01"[..],
            &b"CSHO\x01"[..],
            &b"conp\x01"[..],
        ] {
            assert!(!is_conp_frame(frame));
            assert_eq!(check_conp_frame(frame, ctx), ConpVerdict::NotConp);
        }
        assert!(is_conp_frame(b"CONP"));
        assert!(is_conp_frame(b"CONP\x01\x02"));
    }

    /// Catches a `CONP` frame not being refused by fixed token in each of the
    /// three ruled cases, or checked in the wrong order.
    #[test]
    fn conp_is_refused_on_unshaped_link_not_relaying_or_no_valid_hop_key() {
        let frame = b"CONP\x01opaque-packet-bytes";

        // 1. Unshaped link takes priority even when relay is dormant and hop
        //    key is missing.
        assert_eq!(
            check_conp_frame(
                frame,
                ConpContext {
                    shaped_link: false,
                    relay: RelayState::Dormant,
                    has_valid_hop_key: false,
                }
            ),
            ConpVerdict::Refused {
                token: TOKEN_CONP_UNSHAPED_LINK
            }
        );
        assert_eq!(
            check_conp_frame(
                frame,
                ConpContext {
                    shaped_link: false,
                    relay: RelayState::Active,
                    has_valid_hop_key: true,
                }
            ),
            ConpVerdict::Refused {
                token: TOKEN_CONP_UNSHAPED_LINK
            }
        );

        // 2. Shaped link, but node is not relaying (each reason has its fixed
        //    token), checked before the hop key.
        for (relay, want) in [
            (RelayState::Dormant, TOKEN_CONP_RELAY_DORMANT),
            (RelayState::DevicePolicy, TOKEN_CONP_RELAY_DEVICE_POLICY),
            (RelayState::OptedOut, TOKEN_CONP_RELAY_OPTED_OUT),
        ] {
            assert_eq!(
                check_conp_frame(
                    frame,
                    ConpContext {
                        shaped_link: true,
                        relay,
                        has_valid_hop_key: false,
                    }
                ),
                ConpVerdict::Refused { token: want }
            );
            assert_eq!(
                check_conp_frame(
                    frame,
                    ConpContext {
                        shaped_link: true,
                        relay,
                        has_valid_hop_key: true,
                    }
                ),
                ConpVerdict::Refused { token: want }
            );
        }

        // 3. Shaped link and relaying active, but no valid hop key.
        assert_eq!(
            check_conp_frame(
                frame,
                ConpContext {
                    shaped_link: true,
                    relay: RelayState::Active,
                    has_valid_hop_key: false,
                }
            ),
            ConpVerdict::Refused {
                token: TOKEN_CONP_NO_VALID_HOP_KEY
            }
        );

        // 4. All three preconditions met -> admitted.
        assert_eq!(
            check_conp_frame(
                frame,
                ConpContext {
                    shaped_link: true,
                    relay: RelayState::Active,
                    has_valid_hop_key: true,
                }
            ),
            ConpVerdict::Admitted
        );
    }
}
