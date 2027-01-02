//! The counter labels the tree books: the old `observability::ALM_*`
//! strings, kept byte for byte so a dashboard keeps its names.

/// ALM C2 — a subscribe admitted / refused at this node.
pub const ALM_ADMIT: &str = "alm_admit";

/// ALM C3 — a frame that read as C3 and did not decode.
pub const ALM_C3_MALFORMED: &str = "alm_c3_malformed";

/// ALM C3 — a control frame received and applied.
pub const ALM_C3_RECEIVED: &str = "alm_c3_received";

/// RM5 (ReceiverMoves) — a direct child left this node's live stream: read
/// as congestion (room = the children left, the probe backoff up one).
pub const ALM_DEPARTURE_CONGESTION: &str = "alm_departure_congestion";

/// 45.3 row DR — this node's uplink read backlogged and it began withholding
/// media but audio until the backlog drains (once per episode).
pub const ALM_DRAIN_ENTERED: &str = "alm_drain_entered";

/// A path's sequence numbers restarted with a newer room epoch.
pub const ALM_EPOCH_RESYNC: &str = "alm_epoch_resync";

/// Failure-driven primary change (ALM C6).
pub const ALM_FAILOVER: &str = "alm_failover";

/// RM2/RM3 (ReceiverMoves) — this node left a publisher whose media reached
/// it late for a member relay, on that relay's admit.
pub const ALM_LATE_MOVE: &str = "alm_late_move";

/// RM6 (ReceiverMoves) — a late episode in which this node did not move:
/// every other source it hears is late too (its own downlink).
pub const ALM_LATE_OWN_DOWNLINK: &str = "alm_late_guarded:own_downlink";

/// RM4 (ReceiverMoves) — a late episode in which this node did not move: it
/// is the lowest-ranked of the publisher's direct children (the one kept).
pub const ALM_LATE_SPARED: &str = "alm_late_spared";

/// A loop reached the ancestry backstop.
pub const ALM_LOOP_DETECTED: &str = "alm_loop_detected";

/// ALM C3 — an `OFFER` claiming depth 0 was dropped: only a stream's
/// publisher holds depth 0, and only its binding names that publisher.
pub const ALM_OFFER_REFUSED: &str = "alm_offer_refused";

/// [`ALM_OFFER_REFUSED`]: the binding names another member. Nothing honest
/// sends this.
pub const ALM_OFFER_REFUSED_NOT_PUBLISHER: &str = "alm_offer_refused:not_publisher";

/// [`ALM_OFFER_REFUSED`]: no binding is held for the stream yet. Normal for
/// the publisher's own first offers at a join: the next one, a second later,
/// is checked again.
pub const ALM_OFFER_REFUSED_UNBOUND: &str = "alm_offer_refused:unbound";

/// A forwarder's advertised capacity passed what it measured.
pub const ALM_OVER_CLAIM: &str = "alm_over_claim";

/// ALM C4 — this node's primary parent for a stream changed.
pub const ALM_PARENT_CHANGE: &str = "alm_parent_change";

/// ALM C2 — a subscribe refused at this node (the token is counted too).
pub const ALM_REFUSE: &str = "alm_refuse";

/// 45.4 — a relay child shed because this node's own uplink is held (the
/// stall verdict rose, and the egress budget it set is still in force). The
/// wire says `relay_shed:over_committed`.
pub const ALM_RELAY_HOLD_SHED: &str = "relay_shed:uplink_held";

/// ALM C2 — a child shed because this node turned relaying off
/// (`Call::set_relay(false)`). The wire says `relay_shed:upstream_lost`.
pub const ALM_RELAY_OFF_SHED: &str = "relay_shed:relay_off";

/// ALM C2 — a subscriber shed by this node.
pub const ALM_SHED: &str = "alm_shed";
/// Count: a member this node sent a stream to gave no sign of life and was
/// given up, its link still up (`TreeIn::Silent`).
pub const ALM_CHILD_SILENT: &str = "alm_child_silent";
/// Count: nobody had room for a speaker's picture, and the sound alone was asked for.
pub const ALM_SOUND_ALONE: &str = "alm_sound_alone";

/// Make-before-break primary change (ALM C4).
pub const ALM_SWITCH: &str = "alm_switch";

/// Count: a neighbour's ask to take a stream was left unanswered (this node does
/// not relay, holds no binding of the stream, publishes it itself, or the ask
/// had passed as many members as a stream may be deep).
pub const ALM_WANT_LEFT: &str = "alm_want_left";
/// Count: this node asked a neighbour to take a stream that it needs and that
/// nobody offers it.
pub const ALM_WANT_SENT: &str = "alm_want_sent";
/// Count: a neighbour's ask to take a stream was taken up, or said again.
pub const ALM_WANT_TAKEN: &str = "alm_want_taken";
/// Count: no neighbour offered a stream this node's viewer shows, and it asked
/// for a link to the stream's publisher.
pub const ALM_LINK_WANTED: &str = "alm_link_wanted";

/// Count: in a call of more than one cell, what the node's budget leaves media
/// became the most this node commits of its uplink. Counted when it begins.
pub const ALM_LINE_BOUND: &str = "alm_line_bound";

/// Count: the far ends said this node's line has no room, and in a call of
/// more than one cell nothing widens its rooms. Counted when it begins.
pub const ALM_NO_ROOM: &str = "alm_no_room";

/// G8 — this node's uplink stalled: its legs' Channels held messages
/// unproved past `UPLINK_STALL_MS` on two legs or more. Counted on the rise.
pub const ALM_UPLINK_STALL: &str = "alm_uplink_stall";

/// Why a primary parent failed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailoverCause {
    /// Its link went down, or it went silent.
    LinkDown,
    /// It was degraded, or left the members or eligibility.
    Health,
    /// Its offered depth passed the bound.
    Depth,
}

impl FailoverCause {
    /// Every value, in order.
    pub const ALL: &'static [Self] = &[Self::LinkDown, Self::Health, Self::Depth];
    /// Every token, in order.
    pub const TOKENS: &'static [&'static str] = &["link_down", "health", "depth"];
    /// How many values.
    pub const COUNT: usize = Self::TOKENS.len();

    /// The stable label token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        Self::TOKENS[self as usize]
    }
}
