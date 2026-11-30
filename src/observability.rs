//! Observability — the counter and gauge bag, its snapshot, and its flat
//! projection.
//!
//! Mission: every link and frame in or out is countable. Federation trust
//! requires that any peer can answer "what did you receive, what did you send,
//! when, from whom" without forensic archaeology.
//! ([`MISSION.md`](../../MISSION.md) §2 `observability/`.)
//!
//! [`EdgeMetrics`] is a snapshot-able counter / gauge bag. Every field is an
//! `Arc`, so a clone shares the counts; a transport and the node count into the
//! same bag. [`EdgeMetrics::snapshot`] projects the live state into an
//! [`EdgeMetricsBundle`], and [`EdgeMetricsBundle::flatten`] into the flat
//! counter / gauge maps a host renders. The struct uses
//! `Arc<parking_lot::RwLock<HashMap<...>>>`; `dashmap` is intentionally NOT
//! pulled (extra license surface, and the contention pattern counter-bumps
//! produce does not justify a sharded map).
//!
//! # Counter labels
//!
//! Stable label cardinality:
//!
//! - `send_failures_total[(TransportId, ErrorClass)]` — typed transport faults
//! - `transport_bytes_in_total[TransportId]` — bytes-counted by the
//!   listener side
//! - `transport_bytes_out_total[TransportId]` — bytes-counted by the
//!   send side
//! - `transport_wire_bytes_{in,out}_total["transport:plane"]` — every byte
//!   an interface carried, by closed transport and plane
//!   ([`crate::wire_bytes`], CIRISEdge#1025)
//!
//! Gauges:
//!
//! - `peer_reachability_ratio[(peer_key_id, medium)]` — rolling
//!   reachability window ratio, mirror of `ReachabilityTracker::snapshot_all`

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;

use crate::transport::TransportId;

/// CIRISEdge#763 — the `blob_serve_refusals` tag for a chunk serve refused
/// `Withdrawn`: every reference to the file was withdrawn (CC 2.3), by edge's
/// revocation register or persist's tombstone fold.
pub const BLOB_SERVE_REFUSED_WITHDRAWN: &str = "withdrawn";

// ─── CIRISEdge#805 — `EdgeMetrics::av_plane` labels ──────────────────

/// A frame an A/V link's Channel accepted.
pub const AV_SENT: &str = "av_sent";
/// CIRISEdge#720 — a frame larger than the link Channel carries, refused by
/// name before it reached leviculum.
pub const AV_SEND_REFUSED_CHUNK_TOO_LARGE: &str = "av_send_refused_chunk_too_large";
/// The link refused under backpressure (`Busy` / `PacingDelay`, #591).
pub const AV_SEND_CONGESTED: &str = "av_send_congested";
/// The link is no longer held — nothing to send on.
pub const AV_SEND_LINK_GONE: &str = "av_send_link_gone";
/// Any other send failure.
pub const AV_SEND_FAILED: &str = "av_send_failed";
/// A link this node dialled to a peer's A/V address, established and
/// identified.
pub const AV_LINK_OPENED: &str = "av_link_opened";
/// A peer-opened A/V link handed to the A/V consumer (its first attributed
/// frame).
pub const AV_LINK_ARRIVED: &str = "av_link_arrived";
/// An inbound A/V frame queued for its consumer.
pub const AV_INBOUND_DELIVERED: &str = "av_inbound_delivered";
/// Dropped: the consumer is a full queue behind (the never-block policy).
pub const AV_INBOUND_DROPPED_QUEUE_FULL: &str = "av_inbound_dropped_queue_full";
/// 45.2.0 — of the A/V frames dropped at the sink, the ALM C3 control frames
/// (an offer, an answer, a subscribe): delivered by the transport and lost
/// before the call saw them.
pub const AV_INBOUND_CONTROL_DROPPED: &str = "av_inbound_control_dropped";
/// 45.2.0 — a received frame dropped because the host is not reading the
/// call's frames (its queue toward the host is full): delivery to the host
/// is lossy, the pumps behind it never wait.
pub const AV_FRAME_DROPPED_HOST_NOT_READING: &str = "av_frame_dropped_host_not_reading";
/// 45.2.0 — a call event dropped because the host is not reading the call's
/// events (its queue toward the host is full); nothing waits on it.
pub const AV_CALL_EVENT_DROPPED_HOST_NOT_READING: &str = "av_call_event_dropped_host_not_reading";
/// Dropped: the link's peer did not pass the #393 attribution gate.
pub const AV_INBOUND_DROPPED_UNATTRIBUTED: &str = "av_inbound_dropped_unattributed";
/// Dropped: a peer-opened A/V link arrived and nobody took the arrivals
/// receiver (or it was dropped) — nobody ever will.
pub const AV_INBOUND_DROPPED_NO_CONSUMER: &str = "av_inbound_dropped_no_consumer";
/// Dropped: a peer-opened A/V link found the arrivals queue full (the consumer
/// is behind taking links). Gap-reported to the link's first delivered frame.
pub const AV_INBOUND_DROPPED_ARRIVALS_FULL: &str = "av_inbound_dropped_arrivals_full";
/// Dropped: the link's consumer dropped its receiver.
pub const AV_INBOUND_DROPPED_CONSUMER_GONE: &str = "av_inbound_dropped_consumer_gone";
/// Dropped: a Resource completed on an A/V link (A/V rides the Channel only).
pub const AV_INBOUND_DROPPED_RESOURCE: &str = "av_inbound_dropped_resource";
/// CIRISEdge#805 item 8, cut 2 — a chunk already delivered from the
/// subscriber's other leg (the make-before-break overlap), dropped by the
/// dedupe above the per-leg opens. Not a loss.
pub const AV_INBOUND_DUPLICATE_LEG: &str = "av_inbound_duplicate_leg";
/// CIRISEdge#867 — an inbound A/V link that never opened a frame in
/// `LINK_ID_MISMATCH_FRAMES` tries was ended as a `link_id` mismatch
/// (leviculum#86) so it is re-dialled.
pub const AV_LINK_ID_MISMATCH: &str = "av_link_id_mismatch";
/// CIRISEdge#805 item 8, cut 2 — a subscriber that dialled this relay was not
/// entitled (not a live member of the dialled stream's group): refused, sent
/// nothing, link closed.
pub const AV_RELAY_DIALLER_REFUSED: &str = "av_relay_dialler_refused";
/// CIRISEdge#805 item 8, cut 2 — a subscriber that dialled this relay was
/// entitled and admitted to its fan-out.
pub const AV_RELAY_DIALLER_ADMITTED: &str = "av_relay_dialler_admitted";
/// CIRISEdge#805 item 5 — a call frame that did not open (outer or inner),
/// dropped; the call carries on.
pub const AV_CALL_FRAME_UNOPENED: &str = "av_call_frame_unopened";
/// CIRISEdge#805 item 5 — a call frame for a `(stream, epoch)` this node holds
/// no key for (an epoch it was never in, or one long gone): dropped.
pub const AV_CALL_FRAME_NO_KEY: &str = "av_call_frame_no_key";
/// CIRISEdge#805 item 5 — a call frame this node relayed to a member.
pub const AV_CALL_RELAYED: &str = "av_call_relayed";
/// CIRISEdge#805 — a call chunk whose source signature did not verify under
/// its stream's bound chunk key (or carried none): not the publisher's,
/// dropped and never relayed.
pub const AV_CALL_FRAME_FORGED: &str = "av_call_frame_forged";
/// CIRISEdge#805 — a call chunk for a `(stream, epoch)` with no verified
/// chunk-key binding: dropped and never relayed.
pub const AV_CALL_FRAME_UNBOUND: &str = "av_call_frame_unbound";
/// CIRISEdge#805 — a stream's chunk-key binding verified (the publisher's
/// hybrid signature) and installed.
pub const AV_CALL_BINDING_INSTALLED: &str = "av_call_binding_installed";
/// CIRISEdge#805 — a chunk-key binding refused (malformed, another room, not
/// the publisher's stream, not a member, or a bad hybrid signature).
pub const AV_CALL_BINDING_REFUSED: &str = "av_call_binding_refused";
/// CIRISEdge#805 item 6 — this attendee's call row was refused; the call
/// stays live.
pub const AV_CALL_RECORD_REFUSED: &str = "av_call_record_refused";

// ─── ALM stage 2 — `EdgeMetrics::av_plane` labels ────────────────────

/// leviculum#94 — a media frame sent with a deadline (a timed Channel frame).
pub const AV_SENT_TIMED: &str = "av_sent_timed";
/// leviculum#94 — a media frame that fills its Channel and so cannot carry
/// the 10-byte timed wrapper: sent untimed.
pub const AV_SENT_UNTIMED_FULL: &str = "av_sent_untimed_full";
/// leviculum#94 — this node's timed media frame passed its deadline
/// unconfirmed (an expired marker went in its place).
pub const AV_FRAME_EXPIRED_SENDER: &str = "av_frame_expired_sender";
/// leviculum#94 — a peer's timed frame arrived as its expired marker.
pub const AV_FRAME_EXPIRED_MARKED: &str = "av_frame_expired_marked";
/// leviculum#94 — a peer's timed frame arrived past its time to live and was
/// dropped, not delivered late.
pub const AV_FRAME_EXPIRED_LATE: &str = "av_frame_expired_late";
/// ALM C5 — a media frame older than its class budget dropped from the
/// inbound queue by age (oldest first) before it was opened.
pub const AV_FRAME_STALE_DROPPED: &str = "av_frame_stale_dropped";

// ─── leviculum#102 — unordered link datagrams, `av_plane` labels ─────

/// leviculum#102 — a media frame sent as an unordered link datagram
/// (`LinkHandle::try_send_unordered`) to a peer whose C3 `CAPS` carried
/// `CAP_LINK_DATAGRAMS`.
pub const AV_SENT_DATAGRAM: &str = "av_sent_datagram";
/// leviculum#102 — a media frame sent on the link's Channel (timed or not)
/// because the peer has not said it takes datagrams: an older edge, a peer
/// whose `CAPS` has not arrived yet, or a link outside a call.
pub const AV_SENT_DATAGRAM_FALLBACK: &str = "av_sent_datagram_fallback";
/// leviculum#102 — datagrams an interface had no room for and shed
/// (`DropReason::DatagramShed`), never retried. Node-wide, folded from
/// leviculum's transport stats.
pub const AV_DATAGRAM_SHED: &str = "av_datagram_shed";
/// leviculum#102 — datagrams this node received but leviculum shed because
/// the host's event sink was down to the room it keeps for the Channel.
pub const AV_DATAGRAM_SHED_SINK: &str = "av_datagram_shed_sink";
/// leviculum#102 — datagrams that arrived 64 or more behind the newest on
/// their link (leviculum's replay window): too late to play, not delivered.
pub const AV_DATAGRAM_LATE: &str = "av_datagram_late";
/// leviculum#102 — datagrams leviculum's replay window had already seen.
pub const AV_DATAGRAM_REPLAYED: &str = "av_datagram_replayed";
/// leviculum#102 — datagrams that did not decrypt for their link.
pub const AV_DATAGRAM_REFUSED: &str = "av_datagram_refused";
/// leviculum#102 — sequence numbers a link's datagrams skipped (lost or shed
/// on the way): reported to the hop counter as frames dropped before the next.
pub const AV_INBOUND_DATAGRAM_GAP: &str = "av_inbound_datagram_gap";
/// leviculum#102 — a datagram overtaken by a newer one on its link: the hop
/// counter is already past it, so it is dropped by name, never opened.
pub const AV_INBOUND_DATAGRAM_REORDERED: &str = "av_inbound_datagram_reordered";
/// leviculum#102 — a datagram on a link that is not an A/V link: edge sends
/// datagrams only on A/V legs, so it is dropped by name.
pub const AV_INBOUND_DATAGRAM_OFF_AV: &str = "av_inbound_datagram_off_av";
/// #591 — a chunk a leg refused under backpressure: dropped for that leg,
/// never queued. `av_send_congested` also counts control-frame retries; this
/// counts media actually lost to it.
pub const AV_CHUNK_DROPPED_CONGESTED: &str = "av_chunk_dropped_congested";
/// ALM C5 — a leg shed to the base layer after sustained congestion.
pub const AV_LEG_SHED_TO_BASE: &str = "av_leg_shed_to_base";
/// ALM C5 — a leg restored from the base layer after clean sends.
pub const AV_LEG_RESTORED: &str = "av_leg_restored";
/// v45 — a leg whose Channel did not prove the signed end delivered before
/// the leave's ceiling ([`crate::transport::av_call::END_FLUSH_CEILING`]): it
/// closed anyway.
pub const AV_CALL_END_FLUSH_UNCONFIRMED: &str = "end_flush_unconfirmed";
/// v45 — a leg whose Channel did not prove the replacement's binding
/// delivered before the switch's ceiling: the switch went anyway.
pub const AV_CALL_REPLACE_SWITCH_UNCONFIRMED: &str = "replace_switch_unconfirmed";
/// v45 — a signed end whose `final_seq` this node never received up to.
pub const AV_CALL_STREAM_TRUNCATED: &str = "av_call_stream_truncated";
/// v45 — a framed stream's chunk shorter than the fragment marker
/// (receiver-only, like every `av_frame_*`: a relay never opens the inner
/// seal).
pub const AV_FRAME_MARKER_SHORT: &str = "av_frame_marker_short";
/// v45 — a fragment marker whose count is 0 or over 256.
pub const AV_FRAME_COUNT_INVALID: &str = "av_frame_count_invalid";
/// v45 — a fragment marker whose index is at or past its count.
pub const AV_FRAME_INDEX_INVALID: &str = "av_frame_index_invalid";
/// v45 — a fragment whose count differs from its frame's.
pub const AV_FRAME_COUNT_MISMATCH: &str = "av_frame_count_mismatch";
/// v45 — a fragment whose codec_id or layer differs from its frame's.
pub const AV_FRAME_LAYER_MISMATCH: &str = "av_frame_layer_mismatch";
/// v45 — a fragment run that would cross the epoch.
pub const AV_FRAME_CROSSES_EPOCH: &str = "av_frame_crosses_epoch";
/// v45 — a fragment whose `frame_seq` differs from its frame's.
pub const AV_FRAME_SEQ_MISMATCH: &str = "av_frame_seq_mismatch";
/// v45 — a frame missing a fragment the reorder window gave up on: dropped
/// whole, once.
pub const AV_FRAME_INCOMPLETE: &str = "av_frame_incomplete";
/// v45 — a frame whose fragments pass 1 MiB: dropped whole.
pub const AV_FRAME_TOO_LARGE: &str = "av_frame_too_large";
/// v45 — a framed stream's chunk whose binding (its framing) never came
/// within the hold: dropped, never parsed as unframed.
pub const AV_FRAME_FRAMING_UNKNOWN: &str = "av_frame_framing_unknown";
/// ALM C3 — a control frame sent / received / refused as malformed.
pub const ALM_C3_SENT: &str = "alm_c3_sent";
/// ALM C3 — a control frame that could not be sent to its member.
pub const ALM_C3_SEND_FAILED: &str = "alm_c3_send_failed";
/// ALM C3 — a must-arrive control frame delivered by a resend after the
/// link refused it.
pub const ALM_C3_RESENT: &str = "alm_c3_resent";
/// ALM C3 — a control frame received and applied.
pub const ALM_C3_RECEIVED: &str = "alm_c3_received";
/// ALM C3 — a frame that read as C3 and did not decode.
pub const ALM_C3_MALFORMED: &str = "alm_c3_malformed";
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
/// [`ALM_OFFER_REFUSED`]: a serve seat offered a stream it does not publish
/// (calls cut: a serve seat never relays call media, audio included).
pub const ALM_OFFER_REFUSED_SERVE_SEAT: &str = "alm_offer_refused:serve_seat";
/// ALM C2 — a subscribe admitted / refused at this node.
pub const ALM_ADMIT: &str = "alm_admit";
/// ALM C2 — a subscribe refused at this node (the token is counted too).
pub const ALM_REFUSE: &str = "alm_refuse";
/// ALM C2 — this serve seat refused a relay subscribe (calls cut: a serve
/// seat never relays call media). The wire says `relay_class_refused`.
pub const ALM_REFUSE_SERVE_SEAT: &str = "relay_serve_seat";
/// ALM C2 — a subscriber shed by this node.
pub const ALM_SHED: &str = "alm_shed";
/// ALM C2 — a child shed because this node turned relaying off
/// (`Call::set_relay(false)`). The wire says `relay_shed:upstream_lost`.
pub const ALM_RELAY_OFF_SHED: &str = "relay_shed:relay_off";
/// 45.4 — a relay child shed because this node's own uplink is held (the
/// stall verdict rose, and the egress budget it set is still in force). The
/// wire says `relay_shed:over_committed`.
pub const ALM_RELAY_HOLD_SHED: &str = "relay_shed:uplink_held";
/// G8 — this node's uplink stalled: its legs' Channels held messages
/// unproved past `UPLINK_STALL_MS` on two legs or more. Counted on the rise.
pub const ALM_UPLINK_STALL: &str = "alm_uplink_stall";
/// 45.3 row DR — this node's uplink read backlogged and it began withholding
/// media but audio until the backlog drains (once per episode).
pub const ALM_DRAIN_ENTERED: &str = "alm_drain_entered";
/// 45.3 — an identity-plane send (a frame) that waited on the node's
/// egress budget as bulk.
pub const AV_BULK_DEFERRED_DRAIN: &str = "av_bulk_deferred_budget";
/// 45.3 (leviculum ciris.5) — a FIRST-class frame (call control, a key,
/// a removal) that went as a Resource: the transport schedules every
/// Resource as bulk, so it waited behind media. Channel-first carries FIRST
/// up to its fragment cap; this counts what fell past it.
pub const EGRESS_FIRST_ON_RESOURCE: &str = "egress_first_on_resource";
/// 45.3 (R29) — a publisher's backlog STAMP refused: under no bound chunk
/// key, a bad signature, or behind the highest chunk verified.
pub const AV_BACKLOG_STAMP_REFUSED: &str = "av_backlog_stamp_refused";
/// 45.4 — a publisher's backlog STAMP that verified but was behind the
/// highest chunk verified of its stream: superseded, not forged, and not
/// counted under [`AV_BACKLOG_STAMP_REFUSED`].
pub const AV_BACKLOG_STAMP_BEHIND: &str = "av_backlog_stamp_behind";
/// 45.3 (R31) — a stale chunk a relay forwarded on to its children as their
/// witness that the publisher's media is late (one a stream per period).
pub const AV_STALE_WITNESS_FORWARDED: &str = "av_stale_witness_forwarded";
/// 45.3 — a media frame (own: every fragment; relayed: one chunk) the egress
/// budget did not admit, so not sent.
pub const AV_FRAME_HELD_BUDGET: &str = "av_frame_held_budget";
/// 45.3 — own video resumed after edge held or dropped frames of it (the
/// egress budget, or row STALE): `CallEvent::KeyframeWanted` fires with it.
pub const AV_VIDEO_KEYFRAME_WANTED: &str = "av_video_keyframe_wanted";
/// 45.3 row STALE — one media chunk (own or relayed, audio included) not
/// handed to a backlogged uplink because it would reach its receivers past
/// their media budget.
pub const AV_CHUNK_DROPPED_STALE_AT_SENDER: &str = "av_chunk_dropped_stale_at_sender";
/// G8 — a periodic offer not sent on a leg whose oldest unproved Channel
/// message has waited past its floor by `UPLINK_BACKLOG_MS`: it would only
/// queue behind the backlog and spend that link's retry budget.
pub const ALM_OFFER_HELD_BACKLOG: &str = "alm_offer_held:backlog";
/// RM5 (ReceiverMoves) — a direct child left this node's live stream: read
/// as congestion (room = the children left, the probe backoff up one).
pub const ALM_DEPARTURE_CONGESTION: &str = "alm_departure_congestion";
/// RM2/RM3 (ReceiverMoves) — this node left a publisher whose media reached
/// it late for a member relay, on that relay's admit.
pub const ALM_LATE_MOVE: &str = "alm_late_move";
/// RM4 (ReceiverMoves) — a late episode in which this node did not move: it
/// is the lowest-ranked of the publisher's direct children (the one kept).
pub const ALM_LATE_SPARED: &str = "alm_late_spared";
/// RM6 (ReceiverMoves) — a late episode in which this node did not move:
/// every other source it hears is late too (its own downlink).
pub const ALM_LATE_OWN_DOWNLINK: &str = "alm_late_guarded:own_downlink";
/// G8 — a chunk a settling leg had parked went out on the flusher's retry.
pub const AV_CHUNK_PARKED_SENT: &str = "av_chunk_parked_sent";
/// G8 — a parked chunk replaced by a newer one (it never left the process).
pub const AV_CHUNK_PARKED_REPLACED: &str = "av_chunk_parked_replaced";
/// G8 C — a call leg waiting out a failed dial's backoff dialled at once
/// because the member's direct path came up.
pub const AV_LEG_REDIAL_ON_DIRECT_PATH: &str = "av_leg_redial_on_direct_path";
/// A verified chunk passed on to leviculum as evidence that its publisher's
/// node is alive (the peer-evidence hold), on one A/V link to that node.
pub const AV_PEER_EVIDENCE_NOTED: &str = "av_peer_evidence_noted";
/// G8 — a periodic stream-key binding re-announce skipped on one leg: the
/// uplink stall verdict held or the leg was backlogged.
pub const AV_BINDING_REANNOUNCE_HELD: &str = "av_binding_reannounce_held";
/// G8 serial redial — a leg redial deferred: this node's uplink stall
/// verdict holds and the member is heard through a relay.
pub const AV_LEG_REDIAL_DEFERRED: &str = "av_leg_redial_deferred";
/// 45.2.0 — a send found this node's own leg to a member gone (the link no
/// longer held): the leg is dropped from the call's legs so it is redialled.
pub const AV_LEG_GONE_ON_SEND: &str = "av_leg_gone_on_send";
/// 45.4 — a leg dial that found the leg already standing after it opened its
/// link (a second dial raced the first): its link closed with no hello, and
/// the member's end of it read "the link named no stream". Each one costs a
/// link setup and a seal handshake.
pub const AV_LEG_RACE_LOSER: &str = "av_leg_race_loser";
/// 45.4 — a member dialled this node while this node's own dial to it was
/// still young (under `RACE_AFTER_IN_FLIGHT`): no second dial was raced.
pub const AV_LEG_RACE_SKIPPED_YOUNG: &str = "av_leg_race_skipped_young_dial";
/// 45.4 — a member's link to this node carried no stream hello within the
/// budget (or its hello was lost before the sink): the link was closed.
pub const AV_CALL_LINK_NAMED_NO_STREAM: &str = "av_call_link_named_no_stream";
/// 45.4 — a Channel A/V frame on a link whose identity is proven but which no
/// binding names yet, held for the link's attribution (bounded in frames,
/// bytes and time, as the identity path holds).
pub const AV_INBOUND_HELD_FOR_ATTRIBUTION: &str = "av_inbound_held_for_attribution";
/// 45.4 — a Channel A/V frame that did not fit the attribution hold: the hold
/// is discarded and the link refused.
pub const AV_INBOUND_HOLD_REFUSED: &str = "av_inbound_hold_refused";
/// 45.4 — a Channel A/V frame held while its link's attribution check runs
/// off the event loop (the link's first check, or a verdict past its serve
/// bound); replayed in order when the check lands.
pub const AV_INBOUND_HELD_VERDICT_PENDING: &str = "av_inbound_held_verdict_pending";
/// 45.4 — an A/V frame dropped while its link's attribution check runs: a
/// datagram (live media is never held), or a Channel frame past the hold's
/// bound. Counted on the link's hop counter.
pub const AV_INBOUND_DROPPED_VERDICT_PENDING: &str = "av_inbound_dropped_verdict_pending";
/// 45.4 — an A/V link's attribution check landed back on the event loop.
pub const AV_VERDICT_CHECKED: &str = "av_verdict_checked";
/// 45.4 — an A/V frame delivered under a verdict older than the refresh
/// point while its refresh ran off the loop (stale-while-revalidate).
pub const AV_VERDICT_SERVED_STALE: &str = "av_verdict_served_stale";
/// 45.4 — an A/V link whose refreshed check refused the peer it had
/// attributed: the link is closed.
pub const AV_ATTRIBUTION_REVOKED: &str = "av_attribution_revoked";
/// 45.2.0 — a call or A/V link refused on a shaped-only node: live A/V rides
/// unshaped links only (Eric 2026-11-06).
pub const SHAPED_ONLY_NO_MEDIA: &str = "shaped_only_no_media";
/// 45.2.0 — a live call ended because this node stopped carrying call media
/// (it turned shaped-only or anonymous), `EndCause::MediaRefused`.
pub const AV_CALL_ENDED_MEDIA_REFUSED: &str = "av_call_ended_media_refused";
/// 45.3 — a call's watch found its room's group behind the store's head
/// (another handle on the same store applied a commit) and reloaded it, so
/// the call rolls to the stored epoch.
pub const AV_CALL_ROOM_FOLLOWED_STORE: &str = "av_call_room_followed_store";
/// 45.3 — a call's roll to its room's new epoch failed (the group, the owner
/// bindings, the stream key or the DEK unreadable); retried every watch tick.
pub const AV_CALL_ROLL_FAILED: &str = "av_call_roll_failed";
/// 45.3 — a cached room-group handle could not follow the store's head when
/// opened (a store fault, a snapshot that will not load): handed out as it
/// was, counted here.
pub const AV_CALL_ROOM_REFRESH_FAILED: &str = "av_call_room_refresh_failed";
/// ALM — a chunk this node forwarded as an admitted media parent.
pub const ALM_FORWARDED: &str = "alm_forwarded";
/// ALM C4 — this node's primary parent for a stream changed.
pub const ALM_PARENT_CHANGE: &str = "alm_parent_change";
/// FSD CIRIS_MESH R2 — an identity link established through a roster relay.
pub const ALM_RELAY_TIER_ROSTER: &str = "alm_relay_tier_roster";
/// FSD CIRIS_MESH R2 — a roster relay's one attempt did not establish.
pub const ALM_RELAY_TIER_ROSTER_FAILED: &str = "alm_relay_tier_roster_failed";
/// FSD CIRIS_MESH R2 — no roster relay established: the default path (last
/// tier) was dialled.
pub const ALM_RELAY_TIER_DEFAULT: &str = "alm_relay_tier_default";
/// `FSD/CIRIS_MESH.md` §7.4 — one `load_ledger` cost entry.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct LoadLedgerEntry {
    /// What it is: a forwarded link id (hex), a stream, or a peer.
    pub subject: String,
    /// Bits/s.
    pub bps: f64,
    /// Packets/s.
    pub pps: f64,
}

/// `FSD/CIRIS_MESH.md` §7.4 — the `load_ledger` metrics family: the top cost
/// entries this node carries, so shedding never sheds blind.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct LoadLedger {
    /// The service tier now (0, 1, 2).
    pub tier: u8,
    /// Total forwarded packets/s.
    pub transit_pps: f64,
    /// Total forwarded bits/s.
    pub transit_bps: f64,
    /// The costliest forwarded links, most packets/s first (top 10).
    pub transit: Vec<LoadLedgerEntry>,
    /// The ladder's token counters (`load_tier:*` and their causes).
    pub counters: std::collections::BTreeMap<String, u64>,
    /// What this node forwards for others.
    pub forward: LoadLedgerForward,
    /// The host's shed levers (`FSD/CIRIS_MESH.md` §7.7).
    pub levers: Vec<crate::load_levers::LeverStatus>,
}

/// The forwarding half of the `load_ledger`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct LoadLedgerForward {
    /// Forwarded links admitted.
    pub admitted: u64,
    /// Link requests refused at a configured bound.
    pub refused_capacity: u64,
    /// Forwarded links now.
    pub live: u64,
}

/// `FSD/CIRIS_MESH.md` §7.7 — a link request refused at the configured link
/// bound. The one refusal of a forwarded link: the service tier makes none.
pub const FORWARD_REFUSED_CAPACITY: &str = "load_refuse:capacity";

// ─── CC 5.3.3.5 E1 — `EdgeMetrics::link_seal` labels ─────────────────
//
// Every RNS link carries the CC 3.3.6.2 hybrid transit KEX as its first frame
// and every edge frame after it under the per-link seal
// (`crate::transport::link_seal`). Each refusal is named; every
// `link_seal_refused_*` label closed the link (or never dialled it), and
// every `link_seal_dropped_*` label dropped one frame and kept the link.

/// This node dialled a link and sent its transit KEX handshake; the link's
/// keys are installed.
pub const LINK_SEAL_INITIATED: &str = "link_seal_initiated";
/// A dialler's handshake was answered; the link's keys are installed.
pub const LINK_SEAL_ACCEPTED: &str = "link_seal_accepted";
/// The responder saw no complete handshake within the budget.
pub const LINK_SEAL_REFUSED_TIMEOUT: &str = "link_seal_refused_timeout";
/// The dialler could not send its handshake.
pub const LINK_SEAL_REFUSED_SEND: &str = "link_seal_refused_send";
/// A frame arrived on a link this node dialled before its own handshake had
/// gone out: the responder spoke first.
pub const LINK_SEAL_REFUSED_FRAME_BEFORE_KEYS: &str = "link_seal_refused_frame_before_keys";
/// A sealed frame failed to open (wrong key, wrong link, tampered or
/// truncated).
pub const LINK_SEAL_REFUSED_OPEN_FAILED: &str = "link_seal_refused_open_failed";
/// A frame other than first contact arrived on a sealed link whose
/// initiator is not attributed (the first-contact carve-out).
pub const LINK_SEAL_REFUSED_FIRST_CONTACT_ONLY: &str = "link_seal_refused_first_contact_only";
/// CLM-first-contact-seal-key-bound — a first-contact request on an
/// unattributed sealed link was signed by (or introduced) a key other than
/// the handshake's initiator key.
pub const LINK_SEAL_REFUSED_FIRST_CONTACT_SIGNER: &str = "link_seal_refused_first_contact_signer";
/// CC 3.2 (f) — a pairing-pinned transit pair was refused before any dial
/// (bound to another node, or the wrong key lengths).
pub const LINK_SEAL_REFUSED_PIN: &str = "link_seal_refused_pin";
/// An opened frame on a peer-dialled link whose identity was not proven yet
/// did not fit the bounded hold (`link_seal::HELD_FRAMES_MAX` /
/// `HELD_BYTES_MAX`): dropped, the link kept; the sender's retry finds the
/// identity proven.
pub const LINK_SEAL_DROPPED_HELD_OVERFLOW: &str = "link_seal_dropped_held_overflow";
/// A frame the first-contact carve-out would refuse, on a peer-dialled link
/// whose identity is proven but whose attribution has not landed yet: held
/// (`link_seal::ATTRIBUTION_HOLD_BUDGET`) and replayed once the link
/// attributes, or the link refused when the budget is spent.
pub const LINK_SEAL_HELD_FOR_ATTRIBUTION: &str = "link_seal_held_for_attribution";
/// This node tried to send on a link with no keys: refused, nothing sent.
pub const LINK_SEAL_REFUSED_UNSEALED_SEND: &str = "link_seal_refused_unsealed_send";
/// A sealed frame whose counter was already seen, or is older than the
/// replay window: dropped, the link kept.
pub const LINK_SEAL_DROPPED_REPLAY: &str = "link_seal_dropped_replay";
/// CC 3.3.6.2 (rc9) — a dial keyed on a pair from a live Rooted binding.
pub const LINK_SEAL_PAIR_ROOTED: &str = "link_seal_pair_rooted";
/// CC 3.3.6.2 (rc9) source (a) — a dial keyed on a pair from the dialled
/// node's own hybrid-signed route row (the node is not Rooted here).
pub const LINK_SEAL_PAIR_SELF_SIGNED_ROW: &str = "link_seal_pair_self_signed_row";
/// CIRISEdge#867 — a dialled link established through an establishment retry
/// under a fresh wire id; edge moved its state and the seal onto that id.
pub const LINK_REKEYED_TO_WIRE_ID: &str = "link_rekeyed_to_wire_id";
/// CC 3.2 (f) — a first contact keyed on the pairing payload's pinned pair.
pub const LINK_SEAL_PAIR_PIN: &str = "link_seal_pair_pin";

/// `transport_inbound_drops` tag: a `CANN` frame on a link with no proven
/// remote identity (a peer-dialled link before its LINKIDENTIFY, or a dialled
/// link whose announce names another destination).
pub const DROP_ANNOUNCE_FRAME_LINK_UNIDENTIFIED: &str = "announce_frame_link_unidentified";
/// `transport_inbound_drops` tag: a `CANN` frame whose transport key is not
/// the link's proven remote identity.
pub const DROP_ANNOUNCE_FRAME_IDENTITY_MISMATCH: &str = "announce_frame_identity_mismatch";
/// `peer_binding` label: a `CANN` frame bound to its link and received as an
/// announce (both directions: the responder's on the dialler, #879).
pub const ANNOUNCE_FRAME_BOUND: &str = "announce_frame_bound";

// ─── CC 5.4.3 — `EdgeMetrics::link_shaping` labels (CLM-link-shaping) ──────
/// A shaping offer went out on a link (this node's class is not `off`).
pub const LINK_SHAPING_OFFERED: &str = "link_shaping_offered";
/// Both offers were non-off: the link is shaped from here, both ways.
pub const LINK_SHAPING_AGREED: &str = "link_shaping_agreed";
/// One side offered `off` (or the peer never answered): the link runs
/// unshaped, by both sides' agreement.
pub const LINK_SHAPING_UNSHAPED: &str = "link_shaping_unshaped";
/// CC 5.4.3 `CLM-shaped-link-one-hop` — a link left unshaped because a
/// forwarder carries it: nothing offered, or an offer answered `off`.
pub const LINK_SHAPING_FORWARDED: &str = "link_shaping_unshaped:forwarded";
/// `CLM-shaping-offered-never-refused` — a node that does not offer shaping
/// gave a shaped link to a peer that asked.
pub const LINK_SHAPING_ASKED: &str = "link_shaping_agreed:asked";
/// `CLM-shaping-offered-never-refused` — such a link closed, idle past its TTL.
pub const LINK_SHAPING_ASKED_IDLE: &str = "link_shaping_asked_idle_closed";
/// `CLM-shaped-link-bound-refuse` — a link left unshaped past the bound, on a
/// node set neither to shaped-only nor to the anonymous tier.
pub const LINK_SHAPING_PAST_BOUND: &str = "link_shaping_unshaped:past_bound";
/// CC 5.4.3 — a row refused under `require_shaped_links`: the peer has no
/// direct path yet. A direct link was proposed before the refusal.
pub const LINK_SHAPING_NO_DIRECT_PATH: &str = "link_shaping_no_direct_path";
/// CC 5.4.3 — a shaped link closed because it left its direct path.
pub const LINK_SHAPING_DIRECT_LOST: &str = "link_shaping_direct_lost";
/// Refused: the peer offers no shaping and this node requires shaped links;
/// the link closed.
pub const LINK_SHAPING_REFUSED_UNSHAPED_PEER: &str = "link_shaping_refused_unshaped_peer";
/// CC 5.4.3 — a shaping peer past this node's shaped-link bound (or this
/// node past the peer's): the row link is refused and closed, never run
/// unshaped; the peer homes elsewhere (CIRISEdge#935) and keeps its unshaped
/// bulk link.
pub const LINK_SHAPING_HOME_ELSEWHERE: &str = "link_shaping_home_elsewhere";
/// One node named in a refusal this node sent (CC 5.4.3 referrals).
pub const LINK_SHAPING_REFERRAL_SENT: &str = "link_shaping_referral_sent";
/// A refusal went out with no node to name: no shaped peer reported room, or
/// none could be referred. The peer uses its fallback order.
pub const LINK_SHAPING_REFERRAL_EMPTY: &str = "link_shaping_referral_empty";
/// A candidate with free slots was not referred: not announced (for an owned
/// node, no live federation-scope owner binding), or with no live route
/// carrying a transit pair.
pub const LINK_SHAPING_REFERRAL_WITHHELD: &str = "link_shaping_referral_withheld";
/// One node a refusal named reached this node.
pub const LINK_SHAPING_REFERRAL_RECEIVED: &str = "link_shaping_referral_received";
/// A referral failed verification, or its frame could not be read.
pub const LINK_SHAPING_REFERRAL_REJECTED: &str = "link_shaping_referral_rejected";
/// A referred node took this node's row link: homed.
pub const LINK_SHAPING_REFERRAL_HOMED: &str = "link_shaping_referral_homed";
/// A referred node could not be dialled, or refused too; the next is tried.
pub const LINK_SHAPING_REFERRAL_FAILED: &str = "link_shaping_referral_failed";
/// No referral took: the peer falls back to its fallback order.
pub const LINK_SHAPING_REFERRAL_EXHAUSTED: &str = "link_shaping_referral_exhausted";
/// Refused: a malformed offer or shaped frame; the link closed.
pub const LINK_SHAPING_REFUSED_MALFORMED: &str = "link_shaping_refused_malformed";
/// Dropped and the link closed: a bare frame on a shaped link, a shaped
/// frame on an unshaped one, or a Resource on a shaped link.
pub const LINK_SHAPING_DROPPED_WRONG_KIND: &str = "link_shaping_dropped_wrong_kind";
/// A real frame emitted on a shaped link.
pub const LINK_SHAPING_FRAMES_REAL: &str = "link_shaping_frames_real";
/// A cover frame emitted on a shaped link.
pub const LINK_SHAPING_FRAMES_COVER: &str = "link_shaping_frames_cover";
/// A cover frame received on a shaped link (dropped, as designed).
pub const LINK_SHAPING_COVER_RECEIVED: &str = "link_shaping_cover_received";
/// A send deferred because the shaped link's queue was full (the caller
/// retries; nothing dropped).
pub const LINK_SHAPING_QUEUE_DEFERRED: &str = "link_shaping_queue_deferred";
/// A shaped frame could not be sent; the link closed.
pub const LINK_SHAPING_SEND_FAILED: &str = "link_shaping_send_failed";
/// CC 5.4.3 rc16 two planes — a frame beyond a shaped link's real-frame
/// budget for one window (bulk: a large blob) was refused from the row
/// plane; bulk rides an unshaped link of its own and makes no shaping claim.
pub const LINK_SHAPING_BULK_REFUSED: &str = "link_shaping_bulk_refused";
/// `link_shaping` key — a shaped frame over the Channel limit, dropped by name:
/// the link is alive (a move made its MDU smaller).
pub const LINK_SHAPING_FRAME_TOO_LARGE: &str = "link_shaping_frame_too_large";
/// `FSD/PRIVACY_MODES.md` §6.12 — a non-obligation peer's new shaped link
/// refused under Admit-close (`FSD/CIRIS_MESH.md` §7.3's token). It also counts
/// under [`LINK_SHAPING_HOME_ELSEWHERE`].
pub const LINK_SHAPING_LOAD_REFUSED: &str = "load_refuse:admit_closed";
/// `FSD/PRIVACY_MODES.md` §6.12 — a shaped link closed at tier 2.
pub const LINK_SHAPING_LOAD_SHED: &str = "load_shed:shaped";
/// A request or response that completed on a link a peer dialled before the
/// event loop had answered its handshake (the two ride different event planes,
/// so a fast dialler's first frame can overtake its last handshake part), or a
/// Resource past the before-keys hold's bound: dropped, the link kept. The
/// budget still closes a link whose handshake never comes.
pub const LINK_SEAL_DROPPED_BEFORE_KEYS: &str = "link_seal_dropped_before_keys";
/// CIRISEdge#947 — a complete handshake over its sender's rate; refused
/// before it is parsed and the link closed.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE: &str = "link_seal_refused_handshake_sender_rate";
/// CIRISEdge#947 — a complete handshake over the node-wide rate for its class;
/// refused before it is parsed and the link closed.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE: &str = "link_seal_refused_handshake_node_rate";
/// CIRISEdge#947 — the decapsulation queue for this handshake's class is full;
/// the new handshake is refused and the link closed.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED: &str = "link_seal_refused_decap_saturated";
/// CIRISEdge#947 — the node held the most links awaiting a handshake it holds,
/// or the most bytes; the oldest such link is refused and closed.
pub const LINK_SEAL_REFUSED_AWAITING_CAP: &str = "link_seal_refused_awaiting_cap";
/// v44 LTS — the oldest keyed link with no standing, closed at
/// [`crate::transport::link_seal::STRANGER_KEYED_LINKS_MAX`].
pub const LINK_SEAL_REFUSED_STRANGER_CAP: &str = "link_seal_refused_stranger_cap";
/// CIRISEdge#947 — more frames arrived on a link during its keying than it may
/// hold; refused and closed rather than lose a frame its sender counted.
pub const LINK_SEAL_REFUSED_KEYING_HOLD: &str = "link_seal_refused_keying_hold";
/// CIRISEdge#947 — a frame waited on its link's keying (replayed in order).
pub const LINK_SEAL_HELD_DURING_KEYING: &str = "link_seal_held_during_keying";
/// CIRISEdge#947 — a decapsulation ran off the event path.
pub const LINK_SEAL_DECAPSULATED: &str = "link_seal_decapsulated";
/// A Resource that completed on a link a peer dialled before the event loop
/// had answered its handshake, HELD sealed and opened once the link is keyed
/// (bounded; past the bound it is `link_seal_dropped_before_keys`).
pub const LINK_SEAL_HELD_BEFORE_KEYS: &str = "link_seal_held_before_keys";
/// CIRISEdge#947 — a send on a pooled link found it gone or refused under it
/// (the peer's close had not landed yet); the link was closed here and the
/// send shipped once on a fresh lane.
pub const LINK_SEAL_POOLED_LINK_GONE_RETRIED: &str = "link_seal_pooled_link_gone_retried";

// ─── CIRISEdge#805 item 8 — `EdgeMetrics::direct_link` labels ─────────

/// A direct-link upgrade proposed on the identity link to a call member.
pub const DIRECT_LINK_PROPOSED: &str = "direct_link_proposed";
/// leviculum refused to start a proposal (cooldown, already upgrading, busy
/// channel, no active link).
pub const DIRECT_LINK_PROPOSE_REFUSED: &str = "direct_link_propose_refused";
/// No proposal: the member is already a one-hop neighbour.
pub const DIRECT_LINK_SKIPPED_NEIGHBOUR: &str = "direct_link_skipped_neighbour";
/// No proposal: the member's last proposal failed and is backing off (or was
/// refused on this link).
pub const DIRECT_LINK_SKIPPED_BACKOFF: &str = "direct_link_skipped_backoff";
/// v44 (leviculum#96) — this node wanted to propose on a link it did not
/// initiate and left the proposal to the initiator (the glare tie-break).
pub const DIRECT_LINK_YIELDED: &str = "direct_link_yielded";
/// No proposal: no identity link to the member could be had.
pub const DIRECT_LINK_SKIPPED_NO_LINK: &str = "direct_link_skipped_no_link";
/// A peer's direct-link request, accepted: it shares a room with this node.
pub const DIRECT_LINK_REQUEST_ACCEPTED: &str = "direct_link_request_accepted";
/// A peer's direct-link request, refused: not a room peer, unattributed, or
/// accepting turned off. Nothing about this node's address was sent.
pub const DIRECT_LINK_REQUEST_REFUSED: &str = "direct_link_request_refused";
/// A peer's direct-link request that came before this node shared a room
/// with it, held for that standing (`direct_path::DIRECT_STANDING_WAIT`)
/// rather than refused at once. It ends `accepted` or `refused` as well.
pub const DIRECT_LINK_REQUEST_HELD: &str = "direct_link_request_held";
/// A link moved onto a punched interface (either side).
pub const DIRECT_LINK_ESTABLISHED: &str = "direct_link_established";
/// The peer refused the upgrade.
pub const DIRECT_LINK_FAILED_REJECTED: &str = "direct_link_failed_rejected";
/// The facilitator did not answer this node's probe.
pub const DIRECT_LINK_FAILED_PROBE: &str = "direct_link_failed_probe";
/// The peer stopped answering partway through.
pub const DIRECT_LINK_FAILED_TIMEOUT: &str = "direct_link_failed_timeout";
/// No punch got through (symmetric NAT, a firewall, no route).
pub const DIRECT_LINK_FAILED_PUNCH: &str = "direct_link_failed_punch";
/// A punched link waited on the relay for a transfer to finish, and its unused
/// interface died first: leviculum says `Timeout`, later than any session
/// could (`direct_path::held_failure`).
pub const DIRECT_LINK_FAILED_HELD: &str = "direct_link_failed_held";
/// `direct_link` key — two proposals crossed and the peer's won (leviculum#96).
pub const DIRECT_LINK_FAILED_GLARE: &str = "direct_link_failed_glare";
/// `direct_link` key — the punched interface went down mid-move (leviculum#98).
pub const DIRECT_LINK_FAILED_INTERFACE_LOST: &str = "direct_link_failed_interface_lost";
/// `direct_link` key — the peer gave up the move and this end followed
/// (leviculum#98).
pub const DIRECT_LINK_FAILED_PEER_FELL_BACK: &str = "direct_link_failed_peer_fell_back";
/// A punched interface went down; its link is back on its relayed path.
pub const DIRECT_LINK_LOST: &str = "direct_link_lost";
/// G8 — a direct path forgotten because its LINK closed (the punched
/// interface went with it): the next dial proposes at once.
pub const DIRECT_LINK_RELEASED_LINK_CLOSED: &str = "direct_link_released_link_closed";
/// G8 C — at a direct path's release, a path request for the peer's
/// announced destination went out (its route rode the punched interface).
pub const DIRECT_LINK_RELEASED_PATH_REQUESTED: &str = "direct_link_released_path_requested";
/// A direct A/V leg's path was judged gone and the leg fell back
/// (`direct_path::direct_leg_stalled`).
pub const DIRECT_LINK_LEG_FELL_BACK: &str = "direct_link_leg_fell_back";

// ─── v44 — `EdgeMetrics::direct_link_upgrade_guarded` labels ──────────
//
// A Resource kept off a link with an upgrade in flight
// (`direct_path::DirectPathTracker::upgrade_in_flight`).

/// The identity pool passed over an upgrading link: the send took another
/// lane or dialled one.
pub const UPGRADE_GUARDED_POOL: &str = "upgrade_guarded_pool";
/// A send already on an upgrading link was refused its Resource: it tries the
/// Channel, then the bounded retry.
pub const UPGRADE_GUARDED_SHIP: &str = "upgrade_guarded_ship";

// ─── v44 LTS — `EdgeMetrics::persisted_standing` labels ─────────────────
//
// The refresh of the bindings a restart judges handshakes by
// (`transport::persisted_standing`). One pass at a time, bounded, paid for by
// what changed; `pass_ms / passes` is what a pass costs.

/// Passes run, whatever they found.
pub const PERSISTED_STANDING_PASSES: &str = "persisted_standing_passes";
/// Wall-clock milliseconds in those passes.
pub const PERSISTED_STANDING_PASS_MS: &str = "persisted_standing_pass_ms";
/// Ticks skipped because a pass was still running.
pub const PERSISTED_STANDING_PASSES_SKIPPED: &str = "persisted_standing_passes_skipped";
/// Passes cut at the bound: a read outlasted it.
pub const PERSISTED_STANDING_PASSES_CUT: &str = "persisted_standing_passes_cut";
/// Passes ended by a read the store did not serve (nobody stands until one is).
pub const PERSISTED_STANDING_READ_FAILURES: &str = "persisted_standing_read_failures";
/// Keys judged because a change named them.
pub const PERSISTED_STANDING_CHANGES_JUDGED: &str = "persisted_standing_changes_judged";
/// Sweeps of the whole list started.
pub const PERSISTED_STANDING_SWEEPS: &str = "persisted_standing_sweeps";
/// Rows a sweep walked.
pub const PERSISTED_STANDING_ROWS_WALKED: &str = "persisted_standing_rows_walked";

// ─── CIRISEdge#926 — `EdgeMetrics::link_stall` labels ─────────────────
//
// The link stall guard (`transport::link_stall`): a Channel send that landed
// nothing because the peer acknowledged nothing, and what the guard did once
// a link's run of them made it dead.

/// One Channel send landed zero fragments: the window never opened.
pub const LINK_STALL_ZERO_LANDED_SEND: &str = "link_stall_zero_landed_send";
/// A link judged dead was closed; the next send dials a fresh one.
pub const LINK_STALL_CLOSED: &str = "link_stall_closed";
/// A link judged dead on a punched interface was moved back onto its relayed
/// path (leviculum#83 `retire_direct_link`) instead of closed.
pub const LINK_STALL_RETIRED_DIRECT: &str = "link_stall_retired_direct";
/// A stalled link was NOT acted on: its peer is demonstrably alive (verified
/// media from it within the last seconds), so its acknowledgements are late
/// behind a queue, not lost.
pub const LINK_STALL_HELD_PEER_ALIVE: &str = "link_stall_held_peer_alive";

// ─── v43 InvalidProof triage — `EdgeMetrics::peer_binding` labels ──────
//
// A peer's binding is the key a dial hands leviculum to check the link
// proof against. A wrong key fails every dial to that peer with
// `InvalidProof`; each way edge now catches, corrects or refuses one is
// named here.

/// An owner's announce for the SAME named destination carried a different
/// transport key, and only the announced key reproduces that destination:
/// the stored key was provably wrong and was replaced (trust kept).
pub const PEER_BINDING_TRANSPORT_KEY_HEALED: &str = "peer_binding_transport_key_healed";
/// A dial found leviculum holding an announce-learned identity for the
/// destination whose Ed25519 is not the binding's: it dialled with
/// leviculum's (the destination hash commits to that identity).
pub const PEER_BINDING_DIAL_KEY_FROM_ANNOUNCE: &str = "peer_binding_dial_key_from_announce";
/// A dial's link closed `InvalidProof` before it established: the key it
/// checked the proof against is not the destination's.
pub const PEER_BINDING_LINK_PROOF_REFUSED: &str = "peer_binding_link_proof_refused";
/// [`crate::transport::reticulum::ReticulumTransport::prime_peer`] installed
/// a binding.
pub const PEER_BINDING_PRIMED: &str = "peer_binding_primed";
/// `prime_peer` refused a transport identity that does not reproduce the
/// named destination it was primed at.
pub const PEER_BINDING_PRIME_REFUSED: &str = "peer_binding_prime_refused";
/// CIRISEdge#888 — a link's proven transport identity is bound to MORE THAN
/// ONE key (an install's pre-split agent key and its node key both hold a
/// route for one destination). Counted once per attribution that had to
/// choose.
pub const PEER_BINDING_ATTRIBUTION_SHARED: &str = "peer_binding_attribution_shared";
/// CIRISEdge#888 — the shared identity was attributed to the key the
/// dialler's transit KEX claims: the claim is corroborated by that key's own
/// binding to this identity, not contradicted.
pub const PEER_BINDING_ATTRIBUTION_BY_CLAIM: &str = "peer_binding_attribution_by_claim";
/// CIRISEdge#888 — the shared identity was attributed to its `node`-typed key
/// (a node key is the transport identity; an actor key never is).
pub const PEER_BINDING_ATTRIBUTION_BY_NODE: &str = "peer_binding_attribution_by_node";

/// Seat load 2026-11-13 (S0) — the classes a peer is counted under in
/// `peer_activity`: the axis of this node's attestation send set that last
/// resolved it (`consent`, `owner_routed`, `self_collective`, `first_contact`,
/// `none`), or `unknown` for a peer no advertise has resolved yet (one that
/// never rounds with this node on the Attestation plane). Class only, never a
/// key: the map from key to class lives in [`EdgeMetrics::set_peer_class`].
pub const PEER_CLASSES: [&str; 6] = [
    "consent",
    "owner_routed",
    "self_collective",
    "first_contact",
    "none",
    "unknown",
];
/// `peer_activity.link_up.<class>`: a link identified to a peer of `class`.
pub const PEER_ACTIVITY_LINK_UP: [&str; 6] = [
    "link_up.consent",
    "link_up.owner_routed",
    "link_up.self_collective",
    "link_up.first_contact",
    "link_up.none",
    "link_up.unknown",
];
/// `peer_activity.link_down.<class>.<cause>` (causes in [`LinkCloseCause::ALL`]
/// order), class-major: a link that was identified, closed.
pub const PEER_ACTIVITY_LINK_DOWN: [&str; 78] = [
    "link_down.consent.idle_expired",
    "link_down.consent.pool_idle_expired",
    "link_down.consent.pool_full",
    "link_down.consent.local_teardown",
    "link_down.consent.normal",
    "link_down.consent.peer_closed",
    "link_down.consent.timeout",
    "link_down.consent.stale",
    "link_down.consent.invalid_proof",
    "link_down.consent.channel_exhausted",
    "link_down.consent.blackholed",
    "link_down.consent.other",
    "link_down.consent.vanished",
    "link_down.owner_routed.idle_expired",
    "link_down.owner_routed.pool_idle_expired",
    "link_down.owner_routed.pool_full",
    "link_down.owner_routed.local_teardown",
    "link_down.owner_routed.normal",
    "link_down.owner_routed.peer_closed",
    "link_down.owner_routed.timeout",
    "link_down.owner_routed.stale",
    "link_down.owner_routed.invalid_proof",
    "link_down.owner_routed.channel_exhausted",
    "link_down.owner_routed.blackholed",
    "link_down.owner_routed.other",
    "link_down.owner_routed.vanished",
    "link_down.self_collective.idle_expired",
    "link_down.self_collective.pool_idle_expired",
    "link_down.self_collective.pool_full",
    "link_down.self_collective.local_teardown",
    "link_down.self_collective.normal",
    "link_down.self_collective.peer_closed",
    "link_down.self_collective.timeout",
    "link_down.self_collective.stale",
    "link_down.self_collective.invalid_proof",
    "link_down.self_collective.channel_exhausted",
    "link_down.self_collective.blackholed",
    "link_down.self_collective.other",
    "link_down.self_collective.vanished",
    "link_down.first_contact.idle_expired",
    "link_down.first_contact.pool_idle_expired",
    "link_down.first_contact.pool_full",
    "link_down.first_contact.local_teardown",
    "link_down.first_contact.normal",
    "link_down.first_contact.peer_closed",
    "link_down.first_contact.timeout",
    "link_down.first_contact.stale",
    "link_down.first_contact.invalid_proof",
    "link_down.first_contact.channel_exhausted",
    "link_down.first_contact.blackholed",
    "link_down.first_contact.other",
    "link_down.first_contact.vanished",
    "link_down.none.idle_expired",
    "link_down.none.pool_idle_expired",
    "link_down.none.pool_full",
    "link_down.none.local_teardown",
    "link_down.none.normal",
    "link_down.none.peer_closed",
    "link_down.none.timeout",
    "link_down.none.stale",
    "link_down.none.invalid_proof",
    "link_down.none.channel_exhausted",
    "link_down.none.blackholed",
    "link_down.none.other",
    "link_down.none.vanished",
    "link_down.unknown.idle_expired",
    "link_down.unknown.pool_idle_expired",
    "link_down.unknown.pool_full",
    "link_down.unknown.local_teardown",
    "link_down.unknown.normal",
    "link_down.unknown.peer_closed",
    "link_down.unknown.timeout",
    "link_down.unknown.stale",
    "link_down.unknown.invalid_proof",
    "link_down.unknown.channel_exhausted",
    "link_down.unknown.blackholed",
    "link_down.unknown.other",
    "link_down.unknown.vanished",
];

/// Index of `class` in [`PEER_CLASSES`]; `unknown` for anything else.
fn peer_class_index(class: &str) -> usize {
    PEER_CLASSES
        .iter()
        .position(|c| *c == class)
        .unwrap_or(PEER_CLASSES.len() - 1)
}

/// Cap on the key → class and link → class maps behind `peer_activity`.
/// Past it the map is cleared and refilled: a lost class reads `unknown`
/// once, never a wrong class.
pub const PEER_CLASS_MAP_CAP: usize = 8192;

/// CIRISEdge#853 — stage: the dialer's link-borne announce (`CANN`, #627)
/// taken in.
pub const LINK_UP_STAGE_ANNOUNCE_INTAKE: &str = "announce_intake";
/// CIRISEdge#853 — stage: the dialer's owner binding (#727) admitted.
pub const LINK_UP_STAGE_OWNER_BINDING: &str = "owner_binding";
/// CIRISEdge#853 — `responder_link_up_total` outcome: the link-up work ended
/// and the link carried its first application frame.
pub const LINK_UP_OK: &str = "ok";
/// CIRISEdge#853 — outcome: no application frame within the establish
/// window ([`RESPONDER_LINK_UP_TIMEOUT`]) of link-up.
pub const LINK_UP_TIMEOUT: &str = "timeout";
/// CIRISEdge#853 — outcome: the link closed before its link-up work ended.
pub const LINK_UP_LINK_GONE: &str = "link_gone";
/// Every `responder_link_up_total` outcome token.
pub const LINK_UP_OUTCOMES: [&str; 3] = [LINK_UP_OK, LINK_UP_TIMEOUT, LINK_UP_LINK_GONE];
/// CIRISEdge#853 — how long a responder's link-up may run before it counts
/// as `timeout`: the dialer's own establish-and-identify window.
pub const RESPONDER_LINK_UP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// CIRISEdge#853 — the most responder link-ups tracked at once; past it a new
/// link-up is not timed (the counter still sees its outcome as nothing), so a
/// link flood cannot grow the tracker.
pub const RESPONDER_LINK_UP_TRACKED_MAX: usize = 4096;
/// CIRISEdge#853 — the upper bounds, in seconds, of
/// [`EdgeMetrics::responder_link_up_seconds`]'s buckets (time from
/// `LinkEstablished` on the responder to the end of each link-up stage).
pub const RESPONDER_LINK_UP_BUCKETS_SECONDS: &[f64] = &[0.01, 0.1, 0.5, 1.0, 5.0, 30.0];

// ─── v44 labels on the existing ledgers ────────────────────────────────────
// A key with a `:` refines the key before it, which still counts the total
// (the `alm_offer_refused` pattern), so a dashboard sums one or the other.

/// The keyer caught a panic in a decapsulation (CIRISEdge#947). One link was
/// refused and the worker lived; nonzero is a bug.
pub const LINK_SEAL_KEYER_PANICKED: &str = "link_seal_keyer_panicked";
/// A queued handshake whose link closed or ran out its budget: skipped
/// unstarted, so it never reaches [`LINK_SEAL_DECAPSULATED`].
pub const LINK_SEAL_KEYING_SKIPPED_STALE: &str = "link_seal_keying_skipped_stale";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for a sender with standing.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STANDING: &str =
    "link_seal_refused_handshake_sender_rate:standing";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for an identified stranger.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STRANGER: &str =
    "link_seal_refused_handshake_sender_rate:stranger";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for a link with no identity.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_UNIDENTIFIED: &str =
    "link_seal_refused_handshake_sender_rate:unidentified";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the standing budget.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STANDING: &str =
    "link_seal_refused_handshake_node_rate:standing";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the strangers' budget.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STRANGER: &str =
    "link_seal_refused_handshake_node_rate:stranger";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the strangers' budget, from a
/// link with no identity.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_UNIDENTIFIED: &str =
    "link_seal_refused_handshake_node_rate:unidentified";
/// [`LINK_SEAL_REFUSED_DECAP_SATURATED`], the standing queue.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED_STANDING: &str =
    "link_seal_refused_decap_saturated:standing";
/// [`LINK_SEAL_REFUSED_DECAP_SATURATED`], the strangers' queue.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED_STRANGER: &str =
    "link_seal_refused_decap_saturated:stranger";

/// [`LINK_SHAPING_HOME_ELSEWHERE`]: THIS node refused a peer. Includes the
/// refusals [`LINK_SHAPING_LOAD_REFUSED`] names.
pub const LINK_SHAPING_HOME_ELSEWHERE_GIVEN: &str = "link_shaping_home_elsewhere:given";
/// [`LINK_SHAPING_HOME_ELSEWHERE`]: a peer refused THIS node. Those two are
/// the two sides of a wire: only `given` says this node is at its bound.
pub const LINK_SHAPING_HOME_ELSEWHERE_RECEIVED: &str = "link_shaping_home_elsewhere:received";
/// [`LINK_SHAPING_OFFERED`] on a link this node dialled.
pub const LINK_SHAPING_OFFERED_DIALLED: &str = "link_shaping_offered:dialled";
/// [`LINK_SHAPING_OFFERED`] answering a peer's offer.
pub const LINK_SHAPING_OFFERED_ANSWERED: &str = "link_shaping_offered:answered";
/// [`LINK_SHAPING_AGREED`] at the `seat` class.
pub const LINK_SHAPING_AGREED_SEAT: &str = "link_shaping_agreed:seat";
/// [`LINK_SHAPING_AGREED`] at the `server` class.
pub const LINK_SHAPING_AGREED_SERVER: &str = "link_shaping_agreed:server";
/// [`LINK_SHAPING_AGREED`] at the `home` class.
pub const LINK_SHAPING_AGREED_HOME: &str = "link_shaping_agreed:home";
/// [`LINK_SHAPING_AGREED`] at the `phone-wifi` class.
pub const LINK_SHAPING_AGREED_PHONE_WIFI: &str = "link_shaping_agreed:phone-wifi";
/// [`LINK_SHAPING_AGREED`] at the `phone-cellular` class.
pub const LINK_SHAPING_AGREED_PHONE_CELLULAR: &str = "link_shaping_agreed:phone-cellular";
/// A seat link closed because its peer left the active roster.
pub const LINK_SHAPING_SEAT_LOST: &str = "link_shaping_seat_lost";
/// The shaped links' rates went past the node cap.
pub const LINK_SHAPING_OVER_CAP: &str = "link_shaping_over_cap";
/// A row was taken back from a shaper: the link closed, or its budget ran out.
pub const LINK_SHAPING_ROW_RETRACTED: &str = "link_shaping_row_retracted";
/// A row did not leave within its budget.
pub const LINK_SHAPING_ROW_LEFT_TIMEOUT: &str = "link_shaping_row_left_timeout";
/// Bodies a shaped link took with it when it closed. Their rows retry.
pub const LINK_SHAPING_BODIES_STRANDED: &str = "link_shaping_bodies_stranded";
/// A policy or device change moved this node's shaping.
pub const LINK_SHAPING_POLICY_MOVED: &str = "link_shaping_policy_moved";

/// Failure-driven primary change (ALM C6).
pub const ALM_FAILOVER: &str = "alm_failover";
/// Make-before-break primary change (ALM C4).
pub const ALM_SWITCH: &str = "alm_switch";
/// A path's sequence numbers restarted with a newer room epoch.
pub const ALM_EPOCH_RESYNC: &str = "alm_epoch_resync";
/// A loop reached the ancestry backstop.
pub const ALM_LOOP_DETECTED: &str = "alm_loop_detected";
/// A forwarder's advertised capacity passed what it measured.
pub const ALM_OVER_CLAIM: &str = "alm_over_claim";

/// A direct link was not proposed: the node's proposing switch is off.
pub const DIRECT_LINK_OFF_PROPOSING_OFF: &str = "direct_link_off:proposing_off";
/// A direct link was not proposed: no facilitator resolved.
pub const DIRECT_LINK_OFF_NO_FACILITATOR: &str = "direct_link_off:no_facilitator";
/// A yielded proposal's wait ran out and this end proposed after all.
pub const DIRECT_LINK_YIELD_EXPIRED: &str = "direct_link_yield_expired";
/// v45.3 — a proposal not made: the peer does not pass the address
/// predicate (no room shared, not a contact).
pub const DIRECT_LINK_SKIPPED_NO_STANDING: &str = "direct_link_skipped_no_standing";
/// v45.3 — a direct link moved back to its relayed path: its peer no longer
/// passes the address predicate.
pub const DIRECT_LINK_RETIRED_NO_STANDING: &str = "direct_link_retired_no_standing";
/// v45.3 — leviculum's pending background re-proposals dropped, on a peer's
/// lost standing.
pub const DIRECT_LINK_RETRIES_DROPPED: &str = "direct_link_retries_dropped";

/// The `link_shaping_agreed` key of `class`.
#[must_use]
pub fn agreed_label(class: crate::telemetry::ShapingClass) -> &'static str {
    use crate::telemetry::ShapingClass as C;
    match class {
        C::Seat => LINK_SHAPING_AGREED_SEAT,
        C::Server => LINK_SHAPING_AGREED_SERVER,
        C::Home => LINK_SHAPING_AGREED_HOME,
        C::PhoneWifi => LINK_SHAPING_AGREED_PHONE_WIFI,
        C::PhoneCellular => LINK_SHAPING_AGREED_PHONE_CELLULAR,
    }
}

/// Every `link_seal` key.
pub const LINK_SEAL_LABELS: &[&str] = &[
    LINK_SEAL_INITIATED,
    LINK_SEAL_ACCEPTED,
    LINK_SEAL_REFUSED_TIMEOUT,
    LINK_SEAL_REFUSED_SEND,
    LINK_SEAL_REFUSED_FRAME_BEFORE_KEYS,
    LINK_SEAL_REFUSED_OPEN_FAILED,
    LINK_SEAL_REFUSED_FIRST_CONTACT_ONLY,
    LINK_SEAL_REFUSED_FIRST_CONTACT_SIGNER,
    LINK_SEAL_REFUSED_PIN,
    LINK_SEAL_DROPPED_HELD_OVERFLOW,
    LINK_SEAL_HELD_FOR_ATTRIBUTION,
    LINK_SEAL_REFUSED_UNSEALED_SEND,
    LINK_SEAL_DROPPED_REPLAY,
    LINK_SEAL_PAIR_ROOTED,
    LINK_SEAL_PAIR_SELF_SIGNED_ROW,
    LINK_REKEYED_TO_WIRE_ID,
    LINK_SEAL_PAIR_PIN,
    LINK_SEAL_DROPPED_BEFORE_KEYS,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE,
    LINK_SEAL_REFUSED_DECAP_SATURATED,
    LINK_SEAL_REFUSED_AWAITING_CAP,
    LINK_SEAL_REFUSED_STRANGER_CAP,
    LINK_SEAL_REFUSED_KEYING_HOLD,
    LINK_SEAL_HELD_DURING_KEYING,
    LINK_SEAL_DECAPSULATED,
    LINK_SEAL_HELD_BEFORE_KEYS,
    LINK_SEAL_POOLED_LINK_GONE_RETRIED,
    LINK_SEAL_KEYER_PANICKED,
    LINK_SEAL_KEYING_SKIPPED_STALE,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STANDING,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STRANGER,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_UNIDENTIFIED,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STANDING,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STRANGER,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_UNIDENTIFIED,
    LINK_SEAL_REFUSED_DECAP_SATURATED_STANDING,
    LINK_SEAL_REFUSED_DECAP_SATURATED_STRANGER,
];
/// Every `link_shaping` key but the raw real-frame count.
pub const LINK_SHAPING_LABELS: &[&str] = &[
    LINK_SHAPING_OFFERED,
    LINK_SHAPING_AGREED,
    LINK_SHAPING_UNSHAPED,
    LINK_SHAPING_FORWARDED,
    LINK_SHAPING_PAST_BOUND,
    LINK_SHAPING_ASKED,
    LINK_SHAPING_ASKED_IDLE,
    LINK_SHAPING_NO_DIRECT_PATH,
    LINK_SHAPING_DIRECT_LOST,
    LINK_SHAPING_REFUSED_UNSHAPED_PEER,
    LINK_SHAPING_HOME_ELSEWHERE,
    LINK_SHAPING_REFERRAL_SENT,
    LINK_SHAPING_REFERRAL_EMPTY,
    LINK_SHAPING_REFERRAL_WITHHELD,
    LINK_SHAPING_REFERRAL_RECEIVED,
    LINK_SHAPING_REFERRAL_REJECTED,
    LINK_SHAPING_REFERRAL_HOMED,
    LINK_SHAPING_REFERRAL_FAILED,
    LINK_SHAPING_REFERRAL_EXHAUSTED,
    LINK_SHAPING_REFUSED_MALFORMED,
    LINK_SHAPING_DROPPED_WRONG_KIND,
    LINK_SHAPING_FRAMES_COVER,
    LINK_SHAPING_COVER_RECEIVED,
    LINK_SHAPING_QUEUE_DEFERRED,
    LINK_SHAPING_SEND_FAILED,
    LINK_SHAPING_BULK_REFUSED,
    LINK_SHAPING_FRAME_TOO_LARGE,
    LINK_SHAPING_LOAD_REFUSED,
    LINK_SHAPING_LOAD_SHED,
    LINK_SHAPING_HOME_ELSEWHERE_GIVEN,
    LINK_SHAPING_HOME_ELSEWHERE_RECEIVED,
    LINK_SHAPING_OFFERED_DIALLED,
    LINK_SHAPING_OFFERED_ANSWERED,
    LINK_SHAPING_AGREED_SEAT,
    LINK_SHAPING_AGREED_SERVER,
    LINK_SHAPING_AGREED_HOME,
    LINK_SHAPING_AGREED_PHONE_WIFI,
    LINK_SHAPING_AGREED_PHONE_CELLULAR,
    LINK_SHAPING_SEAT_LOST,
    LINK_SHAPING_OVER_CAP,
    LINK_SHAPING_ROW_RETRACTED,
    LINK_SHAPING_ROW_LEFT_TIMEOUT,
    LINK_SHAPING_BODIES_STRANDED,
    LINK_SHAPING_POLICY_MOVED,
];
/// Every `direct_link` key.
pub const DIRECT_LINK_LABELS: &[&str] = &[
    DIRECT_LINK_PROPOSED,
    DIRECT_LINK_PROPOSE_REFUSED,
    DIRECT_LINK_SKIPPED_NEIGHBOUR,
    DIRECT_LINK_SKIPPED_BACKOFF,
    DIRECT_LINK_YIELDED,
    DIRECT_LINK_SKIPPED_NO_LINK,
    DIRECT_LINK_REQUEST_ACCEPTED,
    DIRECT_LINK_REQUEST_REFUSED,
    DIRECT_LINK_REQUEST_HELD,
    DIRECT_LINK_ESTABLISHED,
    DIRECT_LINK_FAILED_REJECTED,
    DIRECT_LINK_FAILED_PROBE,
    DIRECT_LINK_FAILED_TIMEOUT,
    DIRECT_LINK_FAILED_PUNCH,
    DIRECT_LINK_FAILED_HELD,
    DIRECT_LINK_FAILED_GLARE,
    DIRECT_LINK_FAILED_INTERFACE_LOST,
    DIRECT_LINK_FAILED_PEER_FELL_BACK,
    DIRECT_LINK_LOST,
    DIRECT_LINK_RELEASED_LINK_CLOSED,
    DIRECT_LINK_RELEASED_PATH_REQUESTED,
    DIRECT_LINK_LEG_FELL_BACK,
    DIRECT_LINK_OFF_PROPOSING_OFF,
    DIRECT_LINK_OFF_NO_FACILITATOR,
    DIRECT_LINK_YIELD_EXPIRED,
    DIRECT_LINK_SKIPPED_NO_STANDING,
    DIRECT_LINK_RETIRED_NO_STANDING,
    DIRECT_LINK_RETRIES_DROPPED,
];
/// Every `av_plane` key.
pub const AV_PLANE_LABELS: &[&str] = &[
    AV_SENT,
    AV_SEND_REFUSED_CHUNK_TOO_LARGE,
    AV_SEND_CONGESTED,
    AV_SEND_LINK_GONE,
    AV_SEND_FAILED,
    AV_LINK_OPENED,
    AV_LINK_ARRIVED,
    AV_INBOUND_DELIVERED,
    AV_INBOUND_DROPPED_QUEUE_FULL,
    AV_INBOUND_CONTROL_DROPPED,
    AV_FRAME_DROPPED_HOST_NOT_READING,
    AV_CALL_EVENT_DROPPED_HOST_NOT_READING,
    AV_INBOUND_DROPPED_UNATTRIBUTED,
    AV_INBOUND_DROPPED_NO_CONSUMER,
    AV_INBOUND_DROPPED_ARRIVALS_FULL,
    AV_INBOUND_DROPPED_CONSUMER_GONE,
    AV_INBOUND_DROPPED_RESOURCE,
    AV_INBOUND_DUPLICATE_LEG,
    AV_LINK_ID_MISMATCH,
    AV_RELAY_DIALLER_REFUSED,
    AV_RELAY_DIALLER_ADMITTED,
    AV_CALL_FRAME_UNOPENED,
    AV_CALL_FRAME_NO_KEY,
    AV_CALL_RELAYED,
    AV_CALL_FRAME_FORGED,
    AV_CALL_FRAME_UNBOUND,
    AV_CALL_BINDING_INSTALLED,
    AV_CALL_BINDING_REFUSED,
    AV_CALL_RECORD_REFUSED,
    AV_SENT_TIMED,
    AV_SENT_UNTIMED_FULL,
    AV_FRAME_EXPIRED_SENDER,
    AV_FRAME_EXPIRED_MARKED,
    AV_FRAME_EXPIRED_LATE,
    AV_FRAME_STALE_DROPPED,
    AV_SENT_DATAGRAM,
    AV_SENT_DATAGRAM_FALLBACK,
    AV_DATAGRAM_SHED,
    AV_DATAGRAM_SHED_SINK,
    AV_DATAGRAM_LATE,
    AV_DATAGRAM_REPLAYED,
    AV_DATAGRAM_REFUSED,
    AV_INBOUND_DATAGRAM_GAP,
    AV_INBOUND_DATAGRAM_REORDERED,
    AV_INBOUND_DATAGRAM_OFF_AV,
    AV_CHUNK_DROPPED_CONGESTED,
    AV_LEG_SHED_TO_BASE,
    AV_LEG_RESTORED,
    AV_CALL_END_FLUSH_UNCONFIRMED,
    AV_CALL_REPLACE_SWITCH_UNCONFIRMED,
    AV_CALL_STREAM_TRUNCATED,
    AV_FRAME_MARKER_SHORT,
    AV_FRAME_COUNT_INVALID,
    AV_FRAME_INDEX_INVALID,
    AV_FRAME_COUNT_MISMATCH,
    AV_FRAME_LAYER_MISMATCH,
    AV_FRAME_CROSSES_EPOCH,
    AV_FRAME_SEQ_MISMATCH,
    AV_FRAME_INCOMPLETE,
    AV_FRAME_TOO_LARGE,
    AV_FRAME_FRAMING_UNKNOWN,
    ALM_C3_SENT,
    ALM_C3_SEND_FAILED,
    ALM_C3_RESENT,
    ALM_C3_RECEIVED,
    ALM_C3_MALFORMED,
    ALM_OFFER_REFUSED,
    ALM_OFFER_REFUSED_NOT_PUBLISHER,
    ALM_OFFER_REFUSED_UNBOUND,
    ALM_OFFER_REFUSED_SERVE_SEAT,
    ALM_ADMIT,
    ALM_REFUSE,
    ALM_REFUSE_SERVE_SEAT,
    ALM_SHED,
    ALM_RELAY_OFF_SHED,
    ALM_RELAY_HOLD_SHED,
    ALM_UPLINK_STALL,
    ALM_DRAIN_ENTERED,
    AV_BULK_DEFERRED_DRAIN,
    EGRESS_FIRST_ON_RESOURCE,
    AV_BACKLOG_STAMP_REFUSED,
    AV_BACKLOG_STAMP_BEHIND,
    AV_STALE_WITNESS_FORWARDED,
    AV_FRAME_HELD_BUDGET,
    AV_VIDEO_KEYFRAME_WANTED,
    AV_CHUNK_DROPPED_STALE_AT_SENDER,
    ALM_OFFER_HELD_BACKLOG,
    ALM_DEPARTURE_CONGESTION,
    ALM_LATE_MOVE,
    ALM_LATE_SPARED,
    ALM_LATE_OWN_DOWNLINK,
    AV_CHUNK_PARKED_SENT,
    AV_CHUNK_PARKED_REPLACED,
    AV_LEG_REDIAL_ON_DIRECT_PATH,
    AV_PEER_EVIDENCE_NOTED,
    AV_BINDING_REANNOUNCE_HELD,
    AV_LEG_REDIAL_DEFERRED,
    AV_LEG_GONE_ON_SEND,
    AV_LEG_RACE_LOSER,
    AV_LEG_RACE_SKIPPED_YOUNG,
    AV_CALL_LINK_NAMED_NO_STREAM,
    AV_INBOUND_HELD_FOR_ATTRIBUTION,
    AV_INBOUND_HOLD_REFUSED,
    AV_INBOUND_HELD_VERDICT_PENDING,
    AV_INBOUND_DROPPED_VERDICT_PENDING,
    AV_VERDICT_CHECKED,
    AV_VERDICT_SERVED_STALE,
    AV_ATTRIBUTION_REVOKED,
    SHAPED_ONLY_NO_MEDIA,
    AV_CALL_ENDED_MEDIA_REFUSED,
    AV_CALL_ROOM_FOLLOWED_STORE,
    AV_CALL_ROLL_FAILED,
    AV_CALL_ROOM_REFRESH_FAILED,
    ALM_FORWARDED,
    ALM_PARENT_CHANGE,
    ALM_RELAY_TIER_ROSTER,
    ALM_RELAY_TIER_ROSTER_FAILED,
    ALM_RELAY_TIER_DEFAULT,
    ALM_FAILOVER,
    ALM_SWITCH,
    ALM_EPOCH_RESYNC,
    ALM_LOOP_DETECTED,
    ALM_OVER_CLAIM,
];
/// Every `link_stall` key.
pub const LINK_STALL_LABELS: &[&str] = &[
    LINK_STALL_ZERO_LANDED_SEND,
    LINK_STALL_CLOSED,
    LINK_STALL_RETIRED_DIRECT,
    LINK_STALL_HELD_PEER_ALIVE,
];
/// Every `direct_link_upgrade_guarded` key.
pub const UPGRADE_GUARDED_LABELS: &[&str] = &[UPGRADE_GUARDED_POOL, UPGRADE_GUARDED_SHIP];
/// Every `peer_binding` key.
pub const PEER_BINDING_LABELS: &[&str] = &[
    PEER_BINDING_TRANSPORT_KEY_HEALED,
    PEER_BINDING_DIAL_KEY_FROM_ANNOUNCE,
    PEER_BINDING_LINK_PROOF_REFUSED,
    PEER_BINDING_PRIMED,
    PEER_BINDING_PRIME_REFUSED,
    PEER_BINDING_ATTRIBUTION_SHARED,
    PEER_BINDING_ATTRIBUTION_BY_CLAIM,
    PEER_BINDING_ATTRIBUTION_BY_NODE,
];

/// A fixed-bucket duration histogram: one counter per bucket plus a `+Inf`
/// bucket, a count and an exact nanosecond sum. No histogram crate — the
/// buckets are fixed at the call site's `const`, so recording is an index
/// search over a handful of bounds and two additions.
///
/// The bounds are passed in rather than stored so `Default` (which
/// [`EdgeMetrics`] derives) is the empty histogram; the counts grow to
/// `bounds.len() + 1` on the first observation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixedHistogram {
    /// NON-cumulative per-bucket counts; the last entry is `+Inf`.
    counts: Vec<u64>,
    /// Exact sum of every observation, in nanoseconds (saturating).
    sum_ns: u64,
}

impl FixedHistogram {
    /// Record one observation of `d` against `bounds` (ascending seconds).
    /// A value lands in the FIRST bucket whose bound is `>=` it (Prometheus
    /// `le` semantics); one above every bound lands in `+Inf`.
    pub fn observe(&mut self, bounds: &[f64], d: std::time::Duration) {
        if self.counts.len() != bounds.len() + 1 {
            self.counts.resize(bounds.len() + 1, 0);
        }
        let secs = d.as_secs_f64();
        let idx = bounds
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(bounds.len());
        self.counts[idx] = self.counts[idx].saturating_add(1);
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.sum_ns = self.sum_ns.saturating_add(ns);
    }

    /// The point-in-time projection, with CUMULATIVE bucket counts as a
    /// Prometheus/OTel exporter emits them.
    #[must_use]
    pub fn snapshot(&self, bounds: &'static [f64]) -> HistogramSnapshot {
        let mut cumulative = Vec::with_capacity(bounds.len() + 1);
        let mut running = 0u64;
        for i in 0..=bounds.len() {
            running = running.saturating_add(self.counts.get(i).copied().unwrap_or(0));
            cumulative.push(running);
        }
        #[allow(clippy::cast_precision_loss)]
        let sum_seconds = self.sum_ns as f64 / 1e9;
        HistogramSnapshot {
            bounds,
            cumulative,
            count: running,
            sum_seconds,
        }
    }
}

/// Snapshot of one [`FixedHistogram`].
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSnapshot {
    /// The finite upper bounds, seconds, ascending.
    pub bounds: &'static [f64],
    /// CUMULATIVE count per bucket: `cumulative[i]` = observations `<=
    /// bounds[i]`; the final entry (index `bounds.len()`) is `+Inf` and
    /// equals [`Self::count`].
    pub cumulative: Vec<u64>,
    /// Number of observations (`_count`).
    pub count: u64,
    /// Sum of every observation in seconds (`_sum`).
    pub sum_seconds: f64,
}

impl HistogramSnapshot {
    /// `(le label, cumulative count)` for every bucket including `+Inf`,
    /// as the bindings and an exporter render them (`"0.1"`, …, `"+Inf"`).
    #[must_use]
    pub fn buckets(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .bounds
            .iter()
            .zip(&self.cumulative)
            .map(|(b, n)| (format!("{b}"), *n))
            .collect();
        out.push(("+Inf".to_string(), self.count));
        out
    }
}

/// The live counter/gauge bag. Every field is an `Arc`, so a clone is
/// cheap and shares the counts; a transport and the node count into the same
/// bag and a host reads one snapshot.
#[derive(Debug, Clone, Default)]
pub struct EdgeMetrics {
    /// Per-(transport, error-class) count of failed sends. The
    /// `String` is the snake-case error class produced by the same
    /// `transport_error_class` mapping the reachability tracker uses
    /// (`unreachable`, `timeout`, `config`, `io`,
    /// `peer_blackholed`).
    pub send_failures_total: Arc<RwLock<HashMap<(TransportId, String), u64>>>,
    /// Per-transport byte count for inbound frames, counted by the listener
    /// side. The wire is [`Self::wire_bytes`].
    pub transport_bytes_in_total: Arc<RwLock<HashMap<TransportId, u64>>>,
    /// Per-transport byte count for outbound frames, counted by the send
    /// side. The wire is [`Self::wire_bytes`].
    pub transport_bytes_out_total: Arc<RwLock<HashMap<TransportId, u64>>>,
    /// CIRISEdge#1025 — every byte that crossed an edge interface, by
    /// `(transport, plane)`: interface truth folded from leviculum's I/O
    /// counters, attributed at the seal
    /// ([`crate::wire_bytes`]). `transport_wire_bytes_{in,out}_total`.
    pub wire_bytes: Arc<crate::wire_bytes::WireBytes>,
    /// CIRISEdge#1025 — links by transport and direction, distinct peers per
    /// hour and day, the top peers by wire bytes, and link lifetimes
    /// ([`crate::link_census`]).
    pub link_census: Arc<crate::link_census::LinkCensus>,
    /// Gauge — per-(peer, medium) reachability ratio. Mirror of the
    /// reachability tracker; consumers can read the mirror without
    /// reaching across to [`crate::ReachabilityTracker`].
    pub peer_reachability_ratio: Arc<RwLock<HashMap<(String, String), f64>>>,
    /// CIRISEdge#728 — inbound frames the Reticulum transport REFUSED at its
    /// receive-side choke point (`drop_inbound`, #425), by the low-cardinality
    /// reason tag. Today's one counted tag is `identity_frame_on_scoped_link`:
    /// a replication / announce / bundle frame that arrived on a link dialled
    /// to a scope-derived address (`FSD/CIRIS_EDGE_TRANSPORT.md` §3.5). A
    /// non-zero count names a peer whose sender still selects links by peer
    /// alone (pre-#728); it is never the generic attribution miss.
    pub transport_inbound_drops: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#683 — the opaque-plane first-contact door, per label
    /// (`FIRST_CONTACT.md` §2.2): `first_contact_admitted`,
    /// `first_contact_known_key`, every `first_contact_*` refusal, and
    /// `first_contact_unsolicited_introductions` on the requester's side. The
    /// refusals are drops; this ledger is how an operator reads them.
    pub first_contact_outcomes: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 4 — the A/V plane on the live node, by label
    /// (`AV_*` constants in this module): frames sent on A/V links and each
    /// way a send was refused (`av_send_refused_chunk_too_large` is the
    /// #720 named refusal), A/V links that arrived, frames delivered to the
    /// transport's A/V sink, and each way an inbound A/V frame was dropped
    /// (`av_inbound_dropped_queue_full` is the never-block overflow policy).
    /// Every `av_inbound_dropped_*` label is a drop.
    pub av_plane: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CC 5.3.3.5 E1 — the per-link transit seal, by label (`LINK_SEAL_*`
    /// constants in this module): links keyed (`link_seal_initiated` /
    /// `link_seal_accepted`), each named refusal, and each dropped frame.
    pub link_seal: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CC 5.4.3 — link shaping, by label (`LINK_SHAPING_*` constants in
    /// this module): offers, agreements, refusals, real and cover frames.
    pub link_shaping: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 8 — direct links (leviculum#70) by label
    /// (`DIRECT_LINK_*` constants in this module): proposals made, skipped
    /// and refused, and each outcome. Every `direct_link_failed_*` label is a
    /// proposal that ended without a direct path, the link untouched.
    pub direct_link: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// The peer bindings a dial checks link proofs against, by label
    /// (`PEER_BINDING_*` constants in this module): wrong keys healed,
    /// corrected at dial, refused at prime, and proofs that failed.
    pub peer_binding: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// v44 LTS — the persisted-standing refresh by label
    /// (`PERSISTED_STANDING_*` constants in this module): passes, their wall
    /// time, ticks skipped, passes cut, sweeps and rows walked.
    pub persisted_standing: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#926 — the link stall guard by label (`LINK_STALL_*`
    /// constants in this module): zero-landing Channel sends, and the dead
    /// links it closed or moved off a punched path.
    pub link_stall: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// v44 — Resources kept off a link with an upgrade in flight, by
    /// `UPGRADE_GUARDED_*` label.
    pub direct_link_upgrade_guarded: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 8 — peers with a direct path now, per reporting
    /// transport (keyed by its metrics source id, like `link_pool_sizes`).
    /// Read as [`Self::direct_links_active`] (the sum).
    pub direct_links_active: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#640 — blob holders dropped from a pull's candidate set, by the
    /// router's refusal BRANCH (`ScopeRouteRefusal::reason_tag`):
    /// `blob_group_not_installed` (the host's lifecycle never installed the
    /// room — the remedy is an install), `blob_holder_not_in_group` (roster
    /// policy), `blob_holder_sealed_out` (a rotation closed before the holder
    /// re-keyed), `blob_no_address_table`, `blob_scope_undeterminable`,
    /// `blob_public_is_not_scoped`. Pre-#640 the first three were one number.
    pub blob_route_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#640 — `BlobChunkFetch`es this node received and did not
    /// serve, by branch: the scope-admission tags (`blob_serve_scope_undeterminable`,
    /// `blob_serve_arrival_scope_insufficient`, `blob_serve_group_mismatch`, …)
    /// and `no_chunk_source_wired`. The serve-side twin of `blob_route_refusals`;
    /// the withhold ledger carries the same events keyed coarser.
    pub blob_serve_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#718 (CC 5.4.6 at `4fd2e9e`, CIRISConstitution#132) — which link
    /// each scoped body rode, chosen ONCE per send from the path table:
    /// `send:derived_address` (a one-hop path — the zero-observer path),
    /// `send:identity_link` (only a forwarder's path — the members' E2E
    /// identity-plane link, the room discriminated inside it),
    /// `send:path_unknown_derived` (no path — never a forwarder on a guess);
    /// and on the serve side `serve:identity_link_admitted` (a discriminator
    /// resolved to THIS node's own address and stamped as the arrival). Both
    /// branches are counted so neither can go silent; the refusals ride
    /// `blob_serve_refusals` (`blob_serve_discriminator_*`).
    pub blob_scoped_carriers: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#646 — where a pull found its holders, by `scope:source`:
    /// `self:author_nodes` / `family:author_nodes` (the row's author's nodes,
    /// no discovery — CC 5.2) vs `community:claim_index` /
    /// `federation:claim_index` (`list_holders`). The one line that proves a
    /// self/family pull never touched the directory.
    pub blob_pull_sources: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#717 — pulls that fetched (or would have fetched) bytes and
    /// refused to STORE them, by reason: `size_mismatch` (a whole blob whose
    /// length is not the one its pointer implies, CC 5.3.2.5) and the DAG
    /// pull's rungs (`FSD/CONTENT_TRANSFER.md` §6.7): `dag_manifest_mismatch`,
    /// `dag_total_size_mismatch`, `dag_over_cap`, `dag_chunk_mismatch`,
    /// `dag_chunk_missing` (`DagPullRefusal::tag`). Nothing is
    /// stored on any; a non-zero count is a file that is not on this device.
    pub blob_pull_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#739 — the chunk-DAG pull's per-phase clock, `(total ns,
    /// samples)` by phase, so a run can say WHERE a pull's time went rather
    /// than only how long it took (`FSD/CONTENT_TRANSFER.md` §6.7.5). On the
    /// PULLING node: `dag_fetch_wait` (dispatch of a chunk request → its
    /// verified bytes in hand: the wire, the holder's serve, and this node's
    /// inbound verify), `dag_adopt` (`adopt_sealed_chunk`), `dag_promote`;
    /// on any node: `inbound_verify_chunk_body` (the hybrid verify + body
    /// parse of a `BlobChunkBody` envelope) and `serve_chunk` (a
    /// `BlobChunkFetch` answered: the store read, the signed response, the
    /// send). A closed key set; each key is a `&'static str` at its one
    /// producer.
    pub blob_dag_phases: Arc<RwLock<HashMap<&'static str, (u64, u64)>>>,
    /// CIRISEdge#739 — the chunk-DAG pull's chunk ledger by outcome:
    /// `adopted` (fetched, verified, `adopt_sealed_chunk` returned),
    /// `skipped_held` (already at its position with the manifest's sha when
    /// the walk started — a resume), `in_flight_peak` (the most requests the
    /// pipeline had outstanding at once, a gauge kept as a high-water mark).
    /// `adopted` summed across a pull and its resumes equals the manifest's
    /// chunk count exactly once — the witness for "each chunk adopted exactly
    /// once".
    pub blob_dag_chunks: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#530 — cumulative count of UNRETAINED peer bindings evicted from
    /// the live announce-intake map under **capacity backpressure** (the
    /// `MAX_PEERS` cap in `transport::reticulum`).
    ///
    /// The house pattern for this table class (leviculum#49) requires that
    /// evictions-under-pressure are **never silent**: a fleet sitting at cap is
    /// otherwise indistinguishable from a fleet with room, and the only prior
    /// signal was a `tracing::debug!` that production does not run at. A
    /// monotonically climbing value means announce intake is saturated and the
    /// node is shedding the least-recently-seen advisory routing hints — benign
    /// in isolation (the mesh re-announces, and an Advisory binding is a routing
    /// hint, never trust), but the field signature of advisory-admit pollution
    /// (an attacker or a QA runner minting keypairs) when it climbs fast.
    ///
    /// Counts ONLY pressure evictions of the unretained (`Advisory`) population.
    /// A `Rooted` binding is pinned and never evicted, so it can never appear
    /// here. Single `Arc<AtomicU64>` (not a per-key bag) — the evicted `key_id`
    /// rides on the matching throttled DEBUG line, and keying by peer would make
    /// cardinality grow with exactly the pollution this counts.
    pub announce_intake_evictions: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#809 — packets the Reticulum transport dropped on arrival,
    /// as leviculum reports them (`NodeEvent::PacketDropped`, v0.29). One
    /// counter for every `DropReason` — duplicates, no path, IFAC, announce
    /// replay / rate limit / over-max-hops — the reason rides the matching
    /// DEBUG line. Nonzero is routine on a busy mesh; a step change is the
    /// signal (a flood, a misconfigured IFAC, a path table gone cold).
    pub transport_packets_dropped: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#809 / leviculum#49 — identity-cap evictions in leviculum's
    /// known-destinations store, polled from
    /// `ReticulumNode::known_destination_evictions()` whenever the transport
    /// readback runs. A rising value means the node runs at its cap and the
    /// UNRETAINED, least-recently-used destinations are the ones going; a
    /// retained (load-bearing) destination is never evicted, so it never
    /// counts here. Zero on a node with room.
    ///
    /// One entry PER TRANSPORT INSTANCE (keyed by the transport's
    /// process-unique metrics source id), summed on read: an Edge may hold
    /// several Reticulum transports, each with its own node and its own
    /// cumulative count, and a single stored value would let the last
    /// refresh overwrite the others and move the total backward (Codex,
    /// #810).
    pub known_destination_evictions: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#541/#805 — Reticulum transports whose federation signer is
    /// NOT the identity they advertise: 1 per such transport (keyed by its
    /// metrics source id, as `known_destination_evictions` is), summed on
    /// read. Such a node publishes its signed route and transit KEX pair
    /// under the signer's id while peers know it by the advertised one, so
    /// peers cannot root it or key an A/V hop to it. Zero on a correctly
    /// wired host; the fix is the host's (pass the advertised id's signer).
    pub transport_signer_id_mismatch: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#819 — the Reticulum dial pools' size, ONE entry PER
    /// TRANSPORT INSTANCE (keyed by its metrics source id, as
    /// `known_destination_evictions` is): `(total pooled links, the most
    /// pooled for any one destination)`, set by that transport's pool reaper
    /// each pass. Read as [`Self::link_pool_links`] (the sum) and
    /// [`Self::link_pool_max_per_destination`] (the max), so one transport's
    /// pass never overwrites another's (Codex, #821). A gauge: steady under
    /// load and back toward zero when quiet; a climb that never comes back
    /// down is the #819 link leak.
    pub link_pool_sizes: Arc<RwLock<HashMap<u64, (u64, u64)>>>,
    /// CIRISEdge#819 — pooled links closed because they sat idle past the
    /// pool's idle bound.
    pub link_pool_closed_idle_expired: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#819 — pooled links closed because their destination's pool
    /// already held its cap of idle lanes.
    pub link_pool_closed_pool_full: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#819 — pooled links dropped from a pool because the link
    /// itself closed (the peer, leviculum's reap, or another teardown).
    pub link_pool_closed_link_closed: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#853 — established Reticulum links by direction, ONE entry PER
    /// TRANSPORT INSTANCE (keyed by its metrics source id, as
    /// `link_pool_sizes` is): `(inbound, outbound)` — links a peer opened to
    /// this node, and links this node dialled. Set on every link establish and
    /// close. Read as [`Self::inbound_links`] / [`Self::outbound_links`]. An
    /// `inbound` that climbs while the pools stay small is the #853 leak: the
    /// node is the responder for peers that never let their links go.
    pub link_directions: Arc<RwLock<HashMap<u64, (u64, u64)>>>,
    /// CIRISEdge#853 — INBOUND links that left this node, one counter per
    /// [`LinkCloseCause`] (indexed by [`LinkCloseCause::index`]). Every way a
    /// link leaves lands in exactly one cause, including `vanished`: a link
    /// the node no longer holds whose close edge never heard.
    pub inbound_link_closed: Arc<[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT]>,
    /// CIRISEdge#853 — the same for OUTBOUND links (this node dialled them).
    pub outbound_link_closed: Arc<[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT]>,
    /// CIRISEdge#627 — links that came up IDENTIFIED before their announcer had
    /// a binding. Under announce-on-link + inline Stage 1 this is 0 in steady
    /// state; nonzero means the ordering the design guarantees broke.
    pub link_before_binding: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#627 — first-seen announces whose Stage 2 (rooting walk) was
    /// dropped at a full priority lane. Must read 0 in every harness run.
    pub announce_queue_drop_first_seen: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#722 — reverse-path frames that SKIPPED Channel-first because
    /// they cut to more than `CHANNEL_FIRST_MAX_FRAGMENTS` and went straight to
    /// the Resource path. A routing decision, so it is counted (and logged) —
    /// before #722 it was a silent `filter`, indistinguishable in the log from a
    /// Channel send that never happened.
    pub channel_first_skipped_over_cap: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#627 — Stage-1 latency of the most recent first-seen bind
    /// (announce receipt → binding installed + links bound), milliseconds.
    /// A gauge of the last value, not a histogram: the question it answers is
    /// "is Stage 1 still directory-free?" — it should sit at 0–2 ms.
    pub announce_to_binding_ms_last: Arc<std::sync::atomic::AtomicU64>,
    /// Seat load 2026-11-13 (S0) — per-peer-class activity counters
    /// (`peer_activity.<label>`): initiator round outcomes, link up and down,
    /// and the replication frame level each peer speaks.
    pub peer_activity: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// Seat load 2026-11-13 (S0) — the class each peer key was last resolved
    /// under (bounded; see [`PEER_CLASS_MAP_CAP`]). Never exported.
    pub peer_classes: Arc<RwLock<HashMap<String, &'static str>>>,
    /// Seat load 2026-11-13 (S0) — the class each identified link was booked
    /// under, so its close counts under the same class. Never exported.
    pub link_classes: Arc<RwLock<HashMap<[u8; 16], &'static str>>>,
    /// CIRISEdge#853 — responder link-up latency by stage (one of the
    /// `LINK_UP_STAGE_*` tokens): from `LinkEstablished` on a link a peer
    /// dialled to the end of that stage's intake. Buckets:
    /// [`RESPONDER_LINK_UP_BUCKETS_SECONDS`].
    pub responder_link_up_seconds: Arc<RwLock<HashMap<&'static str, FixedHistogram>>>,
    /// CIRISEdge#853 — responder link-ups by outcome ([`LINK_UP_OUTCOMES`]).
    pub responder_link_up_total: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#853 — link-ups in progress: link id → when it established.
    /// Bounded by [`RESPONDER_LINK_UP_TRACKED_MAX`].
    pub responder_link_up_pending: Arc<RwLock<HashMap<[u8; 16], std::time::Instant>>>,
    /// CIRISEdge#853 — links whose `LinkEstablished` this node never processed
    /// (dropped at a full control plane) and whose bookkeeping was rebuilt from
    /// a later per-link event. Non-zero means establish events are being lost.
    pub recovered_links_total: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#853 — ships refused because their lane was already claimed by
    /// another transfer. Unreachable by construction; non-zero is a regression.
    pub unclaimed_ship_refused_total: Arc<std::sync::atomic::AtomicU64>,
    /// v44 — the operator's telemetry ([`crate::telemetry`]).
    pub telemetry: Arc<crate::telemetry::EdgeTelemetry>,
}

/// A `&'static str`-keyed counter map, cloned out with owned keys for the
/// snapshot (the lock is held only for the copy).
fn owned_keys<V: Copy>(map: &RwLock<HashMap<&'static str, V>>) -> HashMap<String, V> {
    map.read()
        .iter()
        .map(|(k, v)| ((*k).to_string(), *v))
        .collect()
}

/// [`owned_keys`] with every label of a closed family present, so a series
/// that is absent is one this build does not have and 0 is one that did not
/// happen.
fn registered(map: &RwLock<HashMap<&'static str, u64>>, labels: &[&str]) -> HashMap<String, u64> {
    let mut out = owned_keys(map);
    for l in labels {
        out.entry((*l).to_string()).or_insert(0);
    }
    out
}

impl EdgeMetrics {
    /// Construct an empty metric bag.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// CIRISEdge#809 — are `self` and `other` handles to the SAME bag
    /// (clones share every `Arc`), as opposed to two bags with equal
    /// counts? Used to detect a transport counting into a bag the Edge
    /// does not read.
    #[must_use]
    pub fn is_same_bag(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.send_failures_total, &other.send_failures_total)
    }

    /// Increment the `send_failures_total` counter for the
    /// (transport, error-class) pair.
    pub fn inc_send_failure(&self, transport: TransportId, error_class: &str) {
        let mut guard = self.send_failures_total.write();
        *guard
            .entry((transport, error_class.to_string()))
            .or_insert(0) += 1;
    }

    /// Add `bytes` to the inbound byte counter for `transport`.
    pub fn add_bytes_in(&self, transport: TransportId, bytes: u64) {
        let mut guard = self.transport_bytes_in_total.write();
        *guard.entry(transport).or_insert(0) += bytes;
    }

    /// Add `bytes` to the outbound byte counter for `transport`.
    pub fn add_bytes_out(&self, transport: TransportId, bytes: u64) {
        let mut guard = self.transport_bytes_out_total.write();
        *guard.entry(transport).or_insert(0) += bytes;
    }

    /// CIRISEdge#640 — count one unserved `BlobChunkFetch` by its branch tag.
    pub fn inc_blob_serve_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_serve_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#646 — count one pull's holder source by its `scope:source` tag.
    pub fn inc_blob_pull_source(&self, tag: &'static str) {
        *self.blob_pull_sources.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#717 — count one pull that refused to store, by reason tag.
    pub fn inc_blob_pull_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_pull_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#739 — add one sample to a chunk-DAG phase clock.
    pub fn add_blob_dag_phase(&self, phase: &'static str, elapsed: std::time::Duration) {
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let mut phases = self.blob_dag_phases.write();
        let slot = phases.entry(phase).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(ns);
        slot.1 = slot.1.saturating_add(1);
    }

    /// CIRISEdge#739 — count chunks in the DAG pull's ledger by outcome.
    pub fn add_blob_dag_chunks(&self, outcome: &'static str, n: u64) {
        let mut chunks = self.blob_dag_chunks.write();
        let slot = chunks.entry(outcome).or_insert(0);
        *slot = slot.saturating_add(n);
    }

    /// CIRISEdge#739 — raise a high-water mark in the DAG pull's ledger.
    pub fn max_blob_dag_chunks(&self, gauge: &'static str, value: u64) {
        let mut chunks = self.blob_dag_chunks.write();
        let slot = chunks.entry(gauge).or_insert(0);
        *slot = (*slot).max(value);
    }

    /// CIRISEdge#640 — count one blob-route refusal by its branch tag.
    pub fn inc_blob_route_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_route_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#718 — count one scoped-carrier choice (or identity-link
    /// admission) by its tag.
    pub fn inc_blob_scoped_carrier(&self, tag: &'static str) {
        *self.blob_scoped_carriers.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#728 — count one transport receive-side refusal by its
    /// `drop_inbound` reason tag.
    pub fn inc_transport_inbound_drop(&self, reason_tag: &'static str) {
        *self
            .transport_inbound_drops
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#728 — the transport receive-side refusals by reason tag
    /// (tests + the operator readback).
    #[must_use]
    pub fn transport_inbound_drops(&self) -> HashMap<String, u64> {
        self.transport_inbound_drops
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 — count one A/V-plane event by its `AV_*` label.
    pub fn inc_av_plane(&self, label: &'static str) {
        *self.av_plane.write().entry(label).or_insert(0) += 1;
    }

    /// leviculum#102 — add `n` A/V-plane events under one `AV_*` label (a
    /// delta folded from leviculum's own counters). Adding 0 is a no-op.
    pub fn add_av_plane(&self, label: &'static str, n: u64) {
        if n > 0 {
            let mut plane = self.av_plane.write();
            let v = plane.entry(label).or_insert(0);
            *v = v.saturating_add(n);
        }
    }

    /// CIRISEdge#805 — the A/V-plane ledger by label (tests + the operator
    /// readback).
    #[must_use]
    pub fn av_plane(&self) -> HashMap<String, u64> {
        self.av_plane
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CC 5.3.3.5 E1 — count one per-link seal event by its `LINK_SEAL_*`
    /// label.
    pub fn inc_link_seal(&self, label: &'static str) {
        *self.link_seal.write().entry(label).or_insert(0) += 1;
    }

    /// Add `n` to a `LINK_SHAPING_*` key.
    pub fn add_link_shaping(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.link_shaping.write().entry(label).or_insert(0) += n;
        }
    }

    /// Count one link-shaping event by its `LINK_SHAPING_*` label.
    pub fn inc_link_shaping(&self, label: &'static str) {
        *self.link_shaping.write().entry(label).or_insert(0) += 1;
    }

    /// The link-shaping ledger by label (tests + the operator readback).
    #[must_use]
    pub fn link_shaping(&self) -> HashMap<String, u64> {
        self.link_shaping
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CC 5.3.3.5 E1 — the per-link seal ledger by label (tests + the
    /// operator readback).
    #[must_use]
    pub fn link_seal(&self) -> HashMap<String, u64> {
        self.link_seal
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 item 8 — count one direct-link event by its
    /// `DIRECT_LINK_*` label.
    pub fn inc_direct_link(&self, label: &'static str) {
        *self.direct_link.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#805 item 8 — the direct-link ledger by label.
    #[must_use]
    pub fn direct_link(&self) -> HashMap<String, u64> {
        self.direct_link
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// v44 — count one Resource kept off an upgrading link by its
    /// `UPGRADE_GUARDED_*` label.
    pub fn inc_direct_link_upgrade_guarded(&self, label: &'static str) {
        *self
            .direct_link_upgrade_guarded
            .write()
            .entry(label)
            .or_insert(0) += 1;
    }

    /// v44 — the upgrade guard's ledger by label.
    #[must_use]
    pub fn direct_link_upgrade_guarded(&self) -> HashMap<String, u64> {
        self.direct_link_upgrade_guarded
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#926 — count one link-stall event by its `LINK_STALL_*` label.
    pub fn inc_link_stall(&self, label: &'static str) {
        *self.link_stall.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#926 — the link-stall ledger by label.
    #[must_use]
    pub fn link_stall(&self) -> HashMap<String, u64> {
        self.link_stall
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// Count one peer-binding event by its `PEER_BINDING_*` label.
    pub fn inc_peer_binding(&self, label: &'static str) {
        *self.peer_binding.write().entry(label).or_insert(0) += 1;
    }

    /// The peer-binding ledger by label (tests + the operator readback).
    #[must_use]
    pub fn peer_binding(&self) -> HashMap<String, u64> {
        self.peer_binding
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// v44 LTS — add `n` to a `PERSISTED_STANDING_*` label.
    pub fn add_persisted_standing(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.persisted_standing.write().entry(label).or_insert(0) += n;
        }
    }

    /// The persisted-standing ledger by label.
    #[must_use]
    pub fn persisted_standing(&self) -> HashMap<String, u64> {
        self.persisted_standing
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 item 8 — `source`'s count of peers with a direct path.
    pub fn set_direct_links_active(&self, source: u64, active: u64) {
        self.direct_links_active.write().insert(source, active);
    }

    /// CIRISEdge#805 item 8 — peers with a direct path, over every transport
    /// that has reported.
    #[must_use]
    pub fn direct_links_active(&self) -> u64 {
        self.direct_links_active
            .read()
            .values()
            .fold(0u64, |acc, n| acc.saturating_add(*n))
    }

    /// CIRISEdge#683 — count one first-contact door outcome by its label.
    pub fn inc_first_contact(&self, label: &'static str) {
        *self
            .first_contact_outcomes
            .write()
            .entry(label)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#530 — increment the announce-intake pressure-eviction counter.
    /// Called once per evicted UNRETAINED binding at the `MAX_PEERS` cap, so the
    /// previously `debug!`-only eviction is countable in production.
    pub fn inc_announce_intake_eviction(&self) {
        self.announce_intake_evictions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#530 — read the announce-intake pressure-eviction counter
    /// (tests + the metrics snapshot projection).
    #[must_use]
    pub fn announce_intake_evictions(&self) -> u64 {
        self.announce_intake_evictions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#809 — one packet dropped by the transport on arrival
    /// (`NodeEvent::PacketDropped`). The reason is on the DEBUG line, not
    /// the counter.
    pub fn inc_transport_packet_dropped(&self) {
        self.transport_packets_dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#809 — read the transport packet-drop counter.
    #[must_use]
    pub fn transport_packets_dropped(&self) -> u64 {
        self.transport_packets_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#809 — record one transport's cumulative known-destination
    /// eviction count. A `store` into that transport's own entry, not an
    /// increment: leviculum owns each node's counter and edge mirrors it
    /// on each readback, so two readbacks of one count never double it and
    /// one transport's refresh never overwrites another's.
    pub fn set_known_destination_evictions(&self, source: u64, evictions: u64) {
        self.known_destination_evictions
            .write()
            .insert(source, evictions);
    }

    /// CIRISEdge#541/#805 — record whether transport `source`'s signer is
    /// not the identity it advertises (1) or is (0).
    pub fn set_transport_signer_id_mismatch(&self, source: u64, mismatched: bool) {
        self.transport_signer_id_mismatch
            .write()
            .insert(source, u64::from(mismatched));
    }

    /// CIRISEdge#541/#805 — transports whose signer is not the identity they
    /// advertise. Zero on a correctly wired host.
    #[must_use]
    pub fn transport_signer_id_mismatch(&self) -> u64 {
        self.transport_signer_id_mismatch
            .read()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(*v))
    }

    /// CIRISEdge#809 — known-destination evictions across every transport
    /// that has reported: the sum of each one's last mirrored cumulative
    /// count. Monotonic as long as each source's count is.
    #[must_use]
    pub fn known_destination_evictions(&self) -> u64 {
        self.known_destination_evictions
            .read()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(*v))
    }

    /// CIRISEdge#819 — set one transport's dial-pool gauges: its total
    /// pooled links and its largest pool for one destination. `source` is the
    /// transport's process-unique metrics source id.
    pub fn set_link_pool_size(&self, source: u64, total: u64, max_per_destination: u64) {
        self.link_pool_sizes
            .write()
            .insert(source, (total, max_per_destination));
    }

    /// CIRISEdge#819 — pooled links across every transport that has reported.
    #[must_use]
    pub fn link_pool_links(&self) -> u64 {
        self.link_pool_sizes
            .read()
            .values()
            .fold(0u64, |acc, (total, _)| acc.saturating_add(*total))
    }

    /// CIRISEdge#819 — the largest pool for one destination, across every
    /// transport that has reported.
    #[must_use]
    pub fn link_pool_max_per_destination(&self) -> u64 {
        self.link_pool_sizes
            .read()
            .values()
            .map(|(_, max)| *max)
            .max()
            .unwrap_or(0)
    }

    /// CIRISEdge#819 — count `n` pooled links closed for `reason`.
    pub fn add_link_pool_closed(&self, reason: LinkPoolCloseReason, n: u64) {
        let counter = match reason {
            LinkPoolCloseReason::IdleExpired => &self.link_pool_closed_idle_expired,
            LinkPoolCloseReason::PoolFull => &self.link_pool_closed_pool_full,
            LinkPoolCloseReason::LinkClosed => &self.link_pool_closed_link_closed,
        };
        counter.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#819 — pooled links closed, by reason token, every reason
    /// present (a zero is an answer).
    #[must_use]
    pub fn link_pool_closed_by_reason(&self) -> HashMap<String, u64> {
        [
            (
                LinkPoolCloseReason::IdleExpired,
                &self.link_pool_closed_idle_expired,
            ),
            (
                LinkPoolCloseReason::PoolFull,
                &self.link_pool_closed_pool_full,
            ),
            (
                LinkPoolCloseReason::LinkClosed,
                &self.link_pool_closed_link_closed,
            ),
        ]
        .into_iter()
        .map(|(r, c)| {
            (
                r.as_str().to_owned(),
                c.load(std::sync::atomic::Ordering::Relaxed),
            )
        })
        .collect()
    }

    /// CIRISEdge#853 — set one transport's link-direction gauges. `source` is
    /// the transport's process-unique metrics source id.
    pub fn set_link_directions(&self, source: u64, inbound: u64, outbound: u64) {
        self.link_directions
            .write()
            .insert(source, (inbound, outbound));
    }

    /// CIRISEdge#853 — established links a peer opened to this node, across
    /// every transport that has reported.
    #[must_use]
    pub fn inbound_links(&self) -> u64 {
        self.link_directions
            .read()
            .values()
            .fold(0u64, |acc, (inbound, _)| acc.saturating_add(*inbound))
    }

    /// CIRISEdge#853 — established links this node dialled, across every
    /// transport that has reported.
    #[must_use]
    pub fn outbound_links(&self) -> u64 {
        self.link_directions
            .read()
            .values()
            .fold(0u64, |acc, (_, outbound)| acc.saturating_add(*outbound))
    }

    /// CIRISEdge#853 — count `n` links closed for `cause`, on the inbound
    /// (`inbound = true`) or outbound side.
    pub fn add_link_closed(&self, inbound: bool, cause: LinkCloseCause, n: u64) {
        let counters = if inbound {
            &self.inbound_link_closed
        } else {
            &self.outbound_link_closed
        };
        counters[cause.index()].fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — inbound links closed, by cause token, every cause
    /// present (a zero is an answer).
    #[must_use]
    pub fn inbound_link_closed_by_reason(&self) -> HashMap<String, u64> {
        link_closed_by_cause(&self.inbound_link_closed)
    }

    /// CIRISEdge#853 — outbound links closed, by cause token, every cause
    /// present.
    #[must_use]
    pub fn outbound_link_closed_by_reason(&self) -> HashMap<String, u64> {
        link_closed_by_cause(&self.outbound_link_closed)
    }

    /// CIRISEdge#627 — a link came up identified before its announcer was bound.
    pub fn inc_link_before_binding(&self) {
        self.link_before_binding
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read `link_before_binding`.
    #[must_use]
    pub fn link_before_binding(&self) -> u64 {
        self.link_before_binding
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#627 — a first-seen announce's Stage 2 was dropped at capacity.
    pub fn inc_announce_queue_drop_first_seen(&self) {
        self.announce_queue_drop_first_seen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read `announce_queue_drop_first_seen`.
    #[must_use]
    pub fn announce_queue_drop_first_seen(&self) -> u64 {
        self.announce_queue_drop_first_seen
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#722 — a reverse-path frame skipped Channel-first (over the
    /// fragment cap) and went to the Resource path.
    pub fn inc_channel_first_skipped_over_cap(&self) {
        self.channel_first_skipped_over_cap
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#722 — read `channel_first_skipped_over_cap`.
    #[must_use]
    pub fn channel_first_skipped_over_cap(&self) -> u64 {
        self.channel_first_skipped_over_cap
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#627 — record the latest Stage-1 announce→binding latency.
    pub fn record_announce_to_binding_ms(&self, ms: u64) {
        self.announce_to_binding_ms_last
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read the latest Stage-1 latency.
    #[must_use]
    pub fn announce_to_binding_ms_last(&self) -> u64 {
        self.announce_to_binding_ms_last
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Update the per-peer reachability ratio gauge. Replaces (does
    /// not accumulate) — the underlying tracker computes the rolling
    /// ratio and the gauge mirrors it.
    pub fn set_peer_reachability(&self, peer_key_id: &str, medium: &str, ratio: f64) {
        let mut guard = self.peer_reachability_ratio.write();
        guard.insert((peer_key_id.to_string(), medium.to_string()), ratio);
    }

    /// CIRISEdge#853 — one link's bookkeeping rebuilt after a lost
    /// `LinkEstablished`.
    pub fn inc_recovered_links(&self) {
        self.recovered_links_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — a ship refused on a lane another transfer holds.
    pub fn inc_unclaimed_ship_refused(&self) {
        self.unclaimed_ship_refused_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — read `unclaimed_ship_refused_total`.
    #[must_use]
    pub fn unclaimed_ship_refused_total(&self) -> u64 {
        self.unclaimed_ship_refused_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#853 — read `recovered_links_total`.
    #[must_use]
    pub fn recovered_links_total(&self) -> u64 {
        self.recovered_links_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Seat load 2026-11-13 (S0) — record the class `peer` resolved under.
    pub fn set_peer_class(&self, peer: &str, class: &'static str) {
        let mut map = self.peer_classes.write();
        if map.len() >= PEER_CLASS_MAP_CAP && !map.contains_key(peer) {
            map.clear();
        }
        map.insert(peer.to_owned(), PEER_CLASSES[peer_class_index(class)]);
    }

    /// Seat load 2026-11-13 (S0) — the class `peer` was last resolved under,
    /// `unknown` when none.
    #[must_use]
    pub fn peer_class(&self, peer: &str) -> &'static str {
        self.peer_classes
            .read()
            .get(peer)
            .copied()
            .unwrap_or("unknown")
    }

    fn inc_peer_activity(&self, label: &'static str) {
        *self.peer_activity.write().entry(label).or_insert(0) += 1;
    }

    /// Seat load 2026-11-13 (S0) — a link identified to `peer`: count it up
    /// under the peer's class and remember the class for its close.
    pub fn note_link_identified(&self, link: [u8; 16], peer: &str) {
        let class = self.peer_class(peer);
        {
            let mut map = self.link_classes.write();
            if map.len() >= PEER_CLASS_MAP_CAP && !map.contains_key(&link) {
                map.clear();
            }
            map.insert(link, class);
        }
        self.inc_peer_activity(PEER_ACTIVITY_LINK_UP[peer_class_index(class)]);
    }

    /// CIRISEdge#1025 — an established link closed under `cause` after
    /// `lifetime`: one `link_duration_seconds` observation, under the
    /// `peer_activity` class it came up under, else `dialled` (this node
    /// opened it, `inbound` false) or `unidentified`. Call before
    /// [`Self::note_link_closed_class`], which forgets the class.
    pub fn note_link_lifetime(
        &self,
        link: [u8; 16],
        inbound: bool,
        cause: LinkCloseCause,
        lifetime: std::time::Duration,
    ) {
        let unclassed = if inbound {
            crate::link_census::LINK_CLASS_UNIDENTIFIED
        } else {
            crate::link_census::LINK_CLASS_DIALLED
        };
        let class = self
            .link_classes
            .read()
            .get(&link)
            .map_or(unclassed, |c| peer_class_index(c));
        self.link_census
            .observe_link_lifetime(class, cause, lifetime);
    }

    /// Seat load 2026-11-13 (S0) — an identified link closed under `cause`:
    /// count it down under the class it came up under. A link never
    /// identified counts nothing here (its close is still in the
    /// direction counters).
    pub fn note_link_closed_class(&self, link: [u8; 16], cause: LinkCloseCause) {
        let Some(class) = self.link_classes.write().remove(&link) else {
            return;
        };
        let c = peer_class_index(class);
        self.inc_peer_activity(PEER_ACTIVITY_LINK_DOWN[c * LinkCloseCause::COUNT + cause.index()]);
    }

    /// Seat load 2026-11-13 (S0) — `peer_activity` by label.
    #[must_use]
    pub fn peer_activity(&self) -> HashMap<String, u64> {
        owned_keys(&self.peer_activity)
    }

    /// CIRISEdge#853 — a link a peer dialled established: start timing its
    /// link-up. Not tracked past [`RESPONDER_LINK_UP_TRACKED_MAX`] (after
    /// shedding entries older than [`RESPONDER_LINK_UP_TIMEOUT`], counted as
    /// `timeout`).
    pub fn responder_link_up_begin(&self, link: [u8; 16]) {
        let mut pending = self.responder_link_up_pending.write();
        if pending.len() >= RESPONDER_LINK_UP_TRACKED_MAX {
            let before = pending.len();
            pending.retain(|_, at| at.elapsed() < RESPONDER_LINK_UP_TIMEOUT);
            let shed = (before - pending.len()) as u64;
            if shed > 0 {
                *self
                    .responder_link_up_total
                    .write()
                    .entry(LINK_UP_TIMEOUT)
                    .or_insert(0) += shed;
            }
            if pending.len() >= RESPONDER_LINK_UP_TRACKED_MAX {
                return;
            }
        }
        pending.insert(link, std::time::Instant::now());
    }

    /// CIRISEdge#853 — a link-up `stage` (a `LINK_UP_STAGE_*` token) finished
    /// on `link`: record the time since its link-up began. A link not being
    /// timed (one this node dialled, or past the tracker's cap) records nothing.
    pub fn responder_link_up_stage(&self, link: [u8; 16], stage: &'static str) {
        let Some(at) = self.responder_link_up_pending.read().get(&link).copied() else {
            return;
        };
        self.responder_link_up_seconds
            .write()
            .entry(stage)
            .or_default()
            .observe(RESPONDER_LINK_UP_BUCKETS_SECONDS, at.elapsed());
    }

    /// CIRISEdge#853 — `link`'s link-up ended with `outcome` (one of
    /// [`LINK_UP_OUTCOMES`]); counted once, and only for a link being timed.
    pub fn responder_link_up_end(&self, link: [u8; 16], outcome: &'static str) {
        if self
            .responder_link_up_pending
            .write()
            .remove(&link)
            .is_none()
        {
            return;
        }
        *self
            .responder_link_up_total
            .write()
            .entry(outcome)
            .or_insert(0) += 1;
    }

    /// 45.4 test seam — whether `link`'s responder link-up is still being
    /// timed (no application frame has ended it yet).
    #[doc(hidden)]
    #[must_use]
    pub fn responder_link_up_pending_for_test(&self, link: [u8; 16]) -> bool {
        self.responder_link_up_pending.read().contains_key(&link)
    }

    /// CIRISEdge#853 — end every link-up older than
    /// [`RESPONDER_LINK_UP_TIMEOUT`] as `timeout`. Run on the reaper's tick.
    ///
    /// CIRISEdge#1019 — returns each expired link with its age, so the caller
    /// can name it: the counter alone could not say WHICH dialers opened a link
    /// and never sent on it.
    pub fn responder_link_up_expire(&self) -> Vec<([u8; 16], std::time::Duration)> {
        let mut pending = self.responder_link_up_pending.write();
        let mut gone = Vec::new();
        pending.retain(|link, at| {
            let age = at.elapsed();
            let keep = age < RESPONDER_LINK_UP_TIMEOUT;
            if !keep {
                gone.push((*link, age));
            }
            keep
        });
        if !gone.is_empty() {
            *self
                .responder_link_up_total
                .write()
                .entry(LINK_UP_TIMEOUT)
                .or_insert(0) += gone.len() as u64;
        }
        gone
    }

    /// CIRISEdge#853 — `responder_link_up_seconds`, by stage.
    #[must_use]
    pub fn responder_link_up_seconds(&self) -> HashMap<String, HistogramSnapshot> {
        self.responder_link_up_seconds
            .read()
            .iter()
            .map(|(stage, h)| {
                (
                    (*stage).to_string(),
                    h.snapshot(RESPONDER_LINK_UP_BUCKETS_SECONDS),
                )
            })
            .collect()
    }

    /// CIRISEdge#853 — `responder_link_up_total`, every outcome present.
    #[must_use]
    pub fn responder_link_up_total(&self) -> HashMap<String, u64> {
        let totals = self.responder_link_up_total.read();
        LINK_UP_OUTCOMES
            .iter()
            .map(|o| ((*o).to_string(), totals.get(o).copied().unwrap_or(0)))
            .collect()
    }

    /// Snapshot all counters + gauges as plain `HashMap`s — the
    /// projection consumers (a host's exporter)
    /// render into their respective wire shapes. Each `HashMap` is a
    /// fresh clone of the live state; the live map is unlocked
    /// immediately after the clone so emitters aren't blocked across
    /// the projection step.
    // A flat field-by-field projection, one line per counter family;
    // straight-line, nothing to factor. `edge_metrics_bundle_fields!` holds
    // it to the bundle (CIRISEdge#848).
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn snapshot(&self) -> EdgeMetricsBundle {
        let t = self.telemetry.snapshot();
        let wire = self.wire_bytes.snapshot();
        // The raw count of real frames is a clock of the node's real traffic;
        // it leaves only through `ShapingWindows`.
        let mut link_shaping = registered(&self.link_shaping, LINK_SHAPING_LABELS);
        link_shaping.remove(LINK_SHAPING_FRAMES_REAL);
        EdgeMetricsBundle {
            send_failures_total: self.send_failures_total.read().clone(),
            transport_bytes_in_total: self.transport_bytes_in_total.read().clone(),
            transport_bytes_out_total: self.transport_bytes_out_total.read().clone(),
            transport_wire_bytes_in_total: wire.family(crate::wire_bytes::WireDir::In),
            transport_wire_bytes_out_total: wire.family(crate::wire_bytes::WireDir::Out),
            links_active: self.link_census.links_active(),
            distinct_peers_1h: self.link_census.distinct_peers_1h(),
            distinct_peers_24h: self.link_census.distinct_peers_24h(),
            top_peers_by_bytes: self.link_census.top_peers_by_bytes(),
            link_duration_seconds: self.link_census.link_duration_seconds(),
            peer_reachability_ratio: self.peer_reachability_ratio.read().clone(),
            blob_serve_refusals: self
                .blob_serve_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_pull_sources: self
                .blob_pull_sources
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_pull_refusals: self
                .blob_pull_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_dag_phases: owned_keys(&self.blob_dag_phases),
            blob_dag_chunks: owned_keys(&self.blob_dag_chunks),
            blob_route_refusals: self
                .blob_route_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_scoped_carriers: self
                .blob_scoped_carriers
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            transport_inbound_drops: self.transport_inbound_drops(),
            av_plane: registered(&self.av_plane, AV_PLANE_LABELS),
            link_seal: registered(&self.link_seal, LINK_SEAL_LABELS),
            link_shaping,
            direct_link: registered(&self.direct_link, DIRECT_LINK_LABELS),
            peer_binding: registered(&self.peer_binding, PEER_BINDING_LABELS),
            persisted_standing: self.persisted_standing(),
            link_stall: registered(&self.link_stall, LINK_STALL_LABELS),
            direct_link_upgrade_guarded: registered(
                &self.direct_link_upgrade_guarded,
                UPGRADE_GUARDED_LABELS,
            ),
            direct_links_active: self.direct_links_active(),
            first_contact_outcomes: self
                .first_contact_outcomes
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            announce_intake_evictions: self.announce_intake_evictions(),
            transport_packets_dropped: self.transport_packets_dropped(),
            known_destination_evictions: self.known_destination_evictions(),
            transport_signer_id_mismatch: self.transport_signer_id_mismatch(),
            link_pool_links: self.link_pool_links(),
            link_pool_max_per_destination: self.link_pool_max_per_destination(),
            link_pool_closed_by_reason: self.link_pool_closed_by_reason(),
            inbound_links: self.inbound_links(),
            outbound_links: self.outbound_links(),
            inbound_link_closed_by_reason: self.inbound_link_closed_by_reason(),
            outbound_link_closed_by_reason: self.outbound_link_closed_by_reason(),
            link_before_binding: self.link_before_binding(),
            announce_queue_drop_first_seen: self.announce_queue_drop_first_seen(),
            channel_first_skipped_over_cap: self.channel_first_skipped_over_cap(),
            announce_to_binding_ms_last: self.announce_to_binding_ms_last(),
            peer_activity: self.peer_activity(),
            responder_link_up_seconds: self.responder_link_up_seconds(),
            responder_link_up_total: self.responder_link_up_total(),
            recovered_links_total: self.recovered_links_total(),
            unclaimed_ship_refused_total: self.unclaimed_ship_refused_total(),
            event_handler_duration_seconds: t.event_handler_duration_seconds,
            seal_keying_duration_seconds: t.seal_keying_duration_seconds,
            shaping_row_wait_seconds: t.shaping_row_wait_seconds,
            alm_failover_gap_seconds: t.alm_failover_gap_seconds,
            call_setup_duration_seconds: t.call_setup_duration_seconds,
            first_contact_duration_seconds: t.first_contact_duration_seconds,
            seal_keyer_queued: t.seal_keyer_queued,
            seal_keyer_workers: t.seal_keyer_workers,
            seal_awaiting_links: t.seal_awaiting_links,
            seal_awaiting_bytes: t.seal_awaiting_bytes,
            seal_held_bytes: t.seal_held_bytes,
            load_tier: t.load_tier,
            load_host_pressure: t.load_host_pressure,
            load_pressure_report_age_seconds: t.load_pressure_report_age_seconds,
            load_tier_changes_total: t.load_tier_changes_total,
            load_lever_level: t.load_lever_level,
            load_lever_lease_seconds: t.load_lever_lease_seconds,
            load_lever_changes_total: t.load_lever_changes_total,
            forward_links_live: t.forward_links_live,
            forward_admitted_total: t.forward_admitted_total,
            forward_refusals_total: t.forward_refusals_total,
            forward_packets_per_second: t.forward_packets_per_second,
            forward_bits_per_second: t.forward_bits_per_second,
            shaping_enabled: t.shaping_enabled,
            av_datagrams_enabled: t.av_datagrams_enabled,
            shaping_links: t.shaping_links,
            shaping_free_slots: t.shaping_free_slots,
            shaping_seat_roster_age_seconds: t.shaping_seat_roster_age_seconds,
            shaping_frames_real_windowed: t.shaping_frames_real_windowed,
            shaping_windows_withheld: t.shaping_windows_withheld,
            leviculum_events_queued: t.leviculum_events_queued,
            leviculum_events_capacity: t.leviculum_events_capacity,
            leviculum_events_dropped: t.leviculum_events_dropped,
            leviculum_shed_packets: t.leviculum_shed_packets,
            direct_link_proposing: t.direct_link_proposing,
            alm_active_calls: t.alm_active_calls,
            alm_c3_peers: t.alm_c3_peers,
            alm_uplink_backlog_ms: t.alm_uplink_backlog_ms,
            alm_media_budget_bps: t.alm_media_budget_bps,
            decision_row_unheard_total: t.decision_row_unheard_total,
            decision_row_subscribers: t.decision_row_subscribers,
            group_backfill_rows_read_total: t.group_backfill_rows_read_total,
            group_backfill_rows_kept_total: t.group_backfill_rows_kept_total,
            group_backfill_completed_total: t.group_backfill_completed_total,
            loop_last_progress_age_seconds: t.loop_last_progress_age_seconds,
            node_alive: t.node_alive,
            call_legs: t.call_legs,
            call_legs_overflow: t.call_legs_overflow,
        }
    }
}

/// CIRISEdge#819 — why a pooled Reticulum link left its pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkPoolCloseReason {
    /// Idle past the pool's idle bound; edge closed it.
    IdleExpired,
    /// Released into a pool already holding its cap of idle lanes; edge
    /// closed it. RETIRED in v40.0.11 (CIRISEdge#853): no release trims a
    /// pool any more, so this always reads 0; the token stays so a dashboard
    /// keyed on it keeps a series.
    PoolFull,
    /// The link closed on its own (the peer, leviculum's reap, or another
    /// teardown) and its pool entry was dropped.
    LinkClosed,
}

impl LinkPoolCloseReason {
    /// The stable token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleExpired => "idle_expired",
            Self::PoolFull => "pool_full",
            Self::LinkClosed => "link_closed",
        }
    }
}

/// CIRISEdge#853 — every way an established Reticulum link leaves a node,
/// counted per direction (`inbound_link_closed_by_reason` /
/// `outbound_link_closed_by_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkCloseCause {
    /// The responder-side inbound reap: idle past the inbound idle bound.
    IdleExpired,
    /// The pool reaper: a pooled lane idle past the pool bound (#819).
    PoolIdleExpired,
    /// The pool reaper: a lane released into a full pool (#819). RETIRED in
    /// v40.0.11 (no release trims a pool); always 0, kept for its series.
    PoolFull,
    /// Any other teardown this node asked for (the host's `link_teardown`, a
    /// scoped-lane eviction).
    LocalTeardown,
    /// leviculum `LinkClosed { Normal }` for a close edge did not ask for.
    Normal,
    /// leviculum `LinkClosed { PeerClosed }`: the far end closed it.
    PeerClosed,
    /// leviculum `LinkClosed { Timeout }`.
    Timeout,
    /// leviculum `LinkClosed { Stale }`: leviculum's own idle reap.
    Stale,
    /// leviculum `LinkClosed { InvalidProof }`.
    InvalidProof,
    /// leviculum `LinkClosed { ChannelExhausted }`.
    ChannelExhausted,
    /// leviculum `LinkClosed { Blackholed }`.
    Blackholed,
    /// A `LinkClosed` reason this edge does not know (leviculum's enum is
    /// non-exhaustive).
    Other,
    /// The node no longer holds the link and edge never heard it close (a
    /// `LinkClosed` lost to a control-plane overflow, or any other silent
    /// departure); found by the reaper's reconciliation pass.
    Vanished,
}

impl LinkCloseCause {
    /// How many causes there are.
    pub const COUNT: usize = 13;

    /// Every cause, in token order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::IdleExpired,
        Self::PoolIdleExpired,
        Self::PoolFull,
        Self::LocalTeardown,
        Self::Normal,
        Self::PeerClosed,
        Self::Timeout,
        Self::Stale,
        Self::InvalidProof,
        Self::ChannelExhausted,
        Self::Blackholed,
        Self::Other,
        Self::Vanished,
    ];

    /// The stable token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleExpired => "idle_expired",
            Self::PoolIdleExpired => "pool_idle_expired",
            Self::PoolFull => "pool_full",
            Self::LocalTeardown => "local_teardown",
            Self::Normal => "normal",
            Self::PeerClosed => "peer_closed",
            Self::Timeout => "timeout",
            Self::Stale => "stale",
            Self::InvalidProof => "invalid_proof",
            Self::ChannelExhausted => "channel_exhausted",
            Self::Blackholed => "blackholed",
            Self::Other => "other",
            Self::Vanished => "vanished",
        }
    }

    /// This cause's counter slot.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
}

fn link_closed_by_cause(
    counters: &[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT],
) -> HashMap<String, u64> {
    LinkCloseCause::ALL
        .iter()
        .map(|c| {
            (
                c.as_str().to_owned(),
                counters[c.index()].load(std::sync::atomic::Ordering::Relaxed),
            )
        })
        .collect()
}

/// Point-in-time projection of [`EdgeMetrics`]. Returned by
/// [`EdgeMetrics::snapshot`]; consumed by a host's projection. Owned `HashMap`s — emitters can keep writing through the
/// underlying `Arc<RwLock<_>>` while a consumer renders the bundle.
///
/// A field added here MUST be added to [`EDGE_METRICS_BUNDLE_FIELDS`]'s
/// macro list too (the build fails otherwise), and the flat projection test
/// then fails until [`EdgeMetricsBundle::flatten`] projects it.
#[derive(Debug, Clone)]
pub struct EdgeMetricsBundle {
    pub send_failures_total: HashMap<(TransportId, String), u64>,
    pub transport_bytes_in_total: HashMap<TransportId, u64>,
    pub transport_bytes_out_total: HashMap<TransportId, u64>,
    /// CIRISEdge#1025 — bytes received on the wire, keyed `transport:plane`
    /// ([`crate::wire_bytes`]). A transport's planes sum to what its
    /// interfaces carried; `other` is the part edge did not attribute.
    pub transport_wire_bytes_in_total: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — bytes sent on the wire, keyed `transport:plane`.
    pub transport_wire_bytes_out_total: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — established Reticulum links now, keyed
    /// `transport:direction` (every [`crate::link_census::LINKS_ACTIVE_KEYS`]
    /// key present). A link on a punched interface is `udp-direct`.
    pub links_active: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — distinct authenticated peers with a link to this node
    /// in the last hour (HyperLogLog, ±1.6 % standard error).
    pub distinct_peers_1h: u64,
    /// CIRISEdge#1025 — the same over the last 24 hours.
    pub distinct_peers_24h: u64,
    /// CIRISEdge#1025 — the heaviest peers by wire bytes since start, at most
    /// [`crate::link_census::TOP_PEERS_EXPORTED`], heaviest first, each keyed
    /// by a per-process salted hash (never a metric label).
    pub top_peers_by_bytes: Vec<crate::link_census::TopPeerBytes>,
    /// CIRISEdge#1025 — established → closed, keyed `class:cause`; a label
    /// set nothing closed under is absent.
    pub link_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub peer_reachability_ratio: HashMap<(String, String), f64>,
    /// CIRISEdge#640 — blob holders dropped from a pull by refusal branch.
    pub blob_route_refusals: HashMap<String, u64>,
    /// CIRISEdge#640 — `BlobChunkFetch`es received and not served, by branch.
    pub blob_serve_refusals: HashMap<String, u64>,
    /// CIRISEdge#718 — which link each scoped body rode (`send:*`) and
    /// identity-link admissions (`serve:identity_link_admitted`).
    pub blob_scoped_carriers: HashMap<String, u64>,
    /// CIRISEdge#646 — where each pull found its holders, `scope:source`.
    pub blob_pull_sources: HashMap<String, u64>,
    /// CIRISEdge#717 — pulls that refused to store, by reason.
    pub blob_pull_refusals: HashMap<String, u64>,
    /// CIRISEdge#739 — chunk-DAG phase clocks, `(total ns, samples)` by phase.
    pub blob_dag_phases: HashMap<String, (u64, u64)>,
    /// CIRISEdge#739 — chunk-DAG chunk ledger by outcome (`adopted`,
    /// `skipped_held`, `in_flight_peak`).
    pub blob_dag_chunks: HashMap<String, u64>,
    /// CIRISEdge#728 — transport receive-side refusals by `drop_inbound`
    /// reason tag (`identity_frame_on_scoped_link`, …).
    pub transport_inbound_drops: HashMap<String, u64>,
    /// CIRISEdge#683 — the opaque-plane first-contact door by label.
    pub first_contact_outcomes: HashMap<String, u64>,
    /// CIRISEdge#805 — the A/V plane on the live node by `AV_*` label.
    pub av_plane: HashMap<String, u64>,
    /// CC 5.3.3.5 E1 — the per-link transit seal by `LINK_SEAL_*` label.
    pub link_seal: HashMap<String, u64>,
    /// CC 5.4.3 — link shaping by `LINK_SHAPING_*` label.
    pub link_shaping: HashMap<String, u64>,
    /// CIRISEdge#805 item 8 — direct links by `DIRECT_LINK_*` label.
    pub direct_link: HashMap<String, u64>,
    /// The peer bindings dials check link proofs against, by
    /// `PEER_BINDING_*` label.
    pub peer_binding: HashMap<String, u64>,
    /// v44 LTS — the persisted-standing refresh by `PERSISTED_STANDING_*` label.
    pub persisted_standing: HashMap<String, u64>,
    /// CIRISEdge#926 — the link stall guard by `LINK_STALL_*` label.
    pub link_stall: HashMap<String, u64>,
    /// v44 — Resources kept off an upgrading link by `UPGRADE_GUARDED_*` label.
    pub direct_link_upgrade_guarded: HashMap<String, u64>,
    /// CIRISEdge#805 item 8 — peers with a direct path now.
    pub direct_links_active: u64,
    /// CIRISEdge#530 — cumulative UNRETAINED peer bindings evicted from the live
    /// announce-intake map under capacity backpressure. Zero on a node with room;
    /// climbing on one at cap. `Rooted` bindings are pinned and never counted.
    pub announce_intake_evictions: u64,
    /// CIRISEdge#809 — packets the Reticulum transport dropped on arrival
    /// (every leviculum `DropReason`). Routine nonzero; watch the slope.
    pub transport_packets_dropped: u64,
    /// CIRISEdge#809 / leviculum#49 — identity-cap evictions in leviculum's
    /// known-destinations store, mirrored at the last transport readback.
    /// Zero with room; climbing = at cap, unretained LRU destinations going.
    pub known_destination_evictions: u64,
    /// CIRISEdge#541/#805 — transports whose federation signer is not the
    /// identity they advertise (peers cannot root them or key an A/V hop to
    /// them). Zero on a correctly wired host.
    pub transport_signer_id_mismatch: u64,
    /// CIRISEdge#819 — pooled Reticulum links (identity + scoped), at the
    /// transport's last pool-reaper pass.
    pub link_pool_links: u64,
    /// CIRISEdge#819 — the largest pool for one destination at that pass.
    pub link_pool_max_per_destination: u64,
    /// CIRISEdge#819 — pooled links closed, by [`LinkPoolCloseReason`] token
    /// (`idle_expired`, `pool_full`, `link_closed`); every token present.
    pub link_pool_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#853 — established links a peer opened to this node.
    pub inbound_links: u64,
    /// CIRISEdge#853 — established links this node dialled.
    pub outbound_links: u64,
    /// CIRISEdge#853 — inbound links closed, by [`LinkCloseCause`] token
    /// (`idle_expired`, `peer_closed`, `timeout`, `stale`, `vanished`, …);
    /// every token present.
    pub inbound_link_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#853 — outbound links closed, by [`LinkCloseCause`] token.
    pub outbound_link_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#627 — links identified before their announcer was bound.
    /// 0 in steady state; nonzero = the announce-before-link ordering broke.
    pub link_before_binding: u64,
    /// CIRISEdge#627 — first-seen announces shed at a full priority lane. 0.
    pub announce_queue_drop_first_seen: u64,
    /// CIRISEdge#722 — reverse-path frames sent Resource-first because they
    /// exceeded `CHANNEL_FIRST_MAX_FRAGMENTS` (every hybrid-signed row does at a
    /// 500-byte MTU: the ML-DSA-65 signature alone outweighs eight fragments).
    pub channel_first_skipped_over_cap: u64,
    /// CIRISEdge#627 — latest Stage-1 announce→binding latency, ms (0–2 expected).
    pub announce_to_binding_ms_last: u64,
    /// Seat load 2026-11-13 (S0) — `peer_activity.<label>`: initiator round
    /// outcomes and link up/down by peer class, and peers' wire levels.
    pub peer_activity: HashMap<String, u64>,
    /// CIRISEdge#853 — responder link-up latency by stage
    /// (`bundle_gate` / `announce_intake` / `owner_binding`).
    pub responder_link_up_seconds: HashMap<String, HistogramSnapshot>,
    /// CIRISEdge#853 — responder link-ups by outcome; every token present.
    pub responder_link_up_total: HashMap<String, u64>,
    /// CIRISEdge#853 — links recovered after a lost `LinkEstablished`.
    pub recovered_links_total: u64,
    /// CIRISEdge#853 — ships refused on a lane another transfer held.
    /// Unreachable by construction; non-zero is a regression.
    pub unclaimed_ship_refused_total: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub event_handler_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keying_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_row_wait_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_failover_gap_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub call_setup_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub first_contact_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keyer_queued: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keyer_workers: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_awaiting_links: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_awaiting_bytes: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_held_bytes: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_tier: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_host_pressure: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_pressure_report_age_seconds: f64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_tier_changes_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_level: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_lease_seconds: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_changes_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_links_live: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_admitted_total: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_refusals_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_packets_per_second: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_bits_per_second: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_enabled: u64,
    /// leviculum#102 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub av_datagrams_enabled: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_links: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_free_slots: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_seat_roster_age_seconds: f64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_frames_real_windowed: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_windows_withheld: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_queued: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_capacity: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_dropped: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_shed_packets: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub direct_link_proposing: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_active_calls: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_c3_peers: u64,
    /// 45.3 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_uplink_backlog_ms: u64,
    /// 45.3 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_media_budget_bps: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub decision_row_unheard_total: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub decision_row_subscribers: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_rows_read_total: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_rows_kept_total: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_completed_total: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub loop_last_progress_age_seconds: HashMap<String, f64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub node_alive: u64,
    /// v45.1.7 — every live call leg's series, at most
    /// [`crate::telemetry::call_legs::CALL_LEG_ROWS_MAX`] rows; see
    /// [`crate::telemetry::call_legs`].
    pub call_legs: Vec<crate::telemetry::call_legs::CallLegSeries>,
    /// v45.1.7 — leg rows left out of this reading past the cap.
    pub call_legs_overflow: u64,
}

/// CIRISEdge P0 telemetry — an [`EdgeMetricsBundle`] flattened to two
/// string-keyed maps, the shape any flat exporter takes. Built by [`EdgeMetricsBundle::flatten`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlatMetrics {
    /// Counters and integer gauges.
    pub counters: HashMap<String, u64>,
    /// Real-valued gauges (ratios, histogram sums in seconds).
    pub gauges: HashMap<String, f64>,
}

impl FlatMetrics {
    /// A labelled `u64` family: `name` = the sum over labels (present even
    /// when the family is empty, so the name is always projected), and
    /// `name.<label>` = each entry.
    fn family<'a, L: std::fmt::Display + 'a>(
        &mut self,
        name: &str,
        entries: impl IntoIterator<Item = (L, &'a u64)>,
    ) {
        let mut total = 0u64;
        for (label, v) in entries {
            total = total.saturating_add(*v);
            self.counters.insert(format!("{name}.{label}"), *v);
        }
        self.counters.insert(name.to_string(), total);
    }

    /// A labelled gauge family: `name` = the largest value, `name.<label>` =
    /// each.
    fn gauge_family(&mut self, name: &str, entries: &HashMap<String, f64>) {
        let mut most = f64::NEG_INFINITY;
        for (label, v) in entries {
            most = most.max(*v);
            self.gauges.insert(format!("{name}.{label}"), *v);
        }
        self.gauges.insert(name.to_string(), most.max(-1.0));
    }

    /// A labelled histogram family: `name` = every observation, and each
    /// label under `name.<label>`.
    fn histogram_family(&mut self, name: &str, entries: &HashMap<String, HistogramSnapshot>) {
        let mut total = 0u64;
        for (label, h) in entries {
            total = total.saturating_add(h.count);
            self.histogram(&format!("{name}.{label}"), h);
        }
        self.counters.insert(name.to_string(), total);
    }

    /// One histogram under `prefix`: `prefix.bucket.<le>` (cumulative),
    /// `prefix.count`, and the gauge `prefix.sum` (seconds).
    fn histogram(&mut self, prefix: &str, h: &HistogramSnapshot) {
        for (le, n) in h.buckets() {
            self.counters.insert(format!("{prefix}.bucket.{le}"), n);
        }
        self.counters.insert(format!("{prefix}.count"), h.count);
        self.gauges.insert(format!("{prefix}.sum"), h.sum_seconds);
    }
}

impl EdgeMetricsBundle {
    /// CIRISEdge P0 telemetry — flatten every field into dotted keys. Each
    /// field `f` of [`EDGE_METRICS_BUNDLE_FIELDS`] appears as the key `f`
    /// (a scalar's value; a labelled family's total; a list's length; a
    /// histogram's observation count) — present even when nothing was
    /// recorded — and labelled detail as `f.<label>`.
    ///
    /// Shapes beyond `f.<label>`:
    /// - `send_failures_total.<transport>:<class>`;
    ///   `peer_reachability_ratio.<peer>:<medium>` is a GAUGE (the ratio),
    ///   and the counter `peer_reachability_ratio` is the entry count.
    /// - `blob_dag_phases.<phase>.total_ns` / `.samples`; the base key is
    ///   the total sample count.
    // Straight-line field→key emission, one block per bundle field; its
    // length grows with the bundle, not with branching.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn flatten(&self) -> FlatMetrics {
        let mut f = FlatMetrics::default();
        f.family(
            "send_failures_total",
            self.send_failures_total
                .iter()
                .map(|((t, c), v)| (format!("{}:{c}", t.0), v)),
        );
        f.family(
            "transport_bytes_in_total",
            self.transport_bytes_in_total.iter().map(|(k, v)| (k.0, v)),
        );
        f.family(
            "transport_bytes_out_total",
            self.transport_bytes_out_total.iter().map(|(k, v)| (k.0, v)),
        );
        f.family(
            "transport_wire_bytes_in_total",
            self.transport_wire_bytes_in_total.iter(),
        );
        f.family(
            "transport_wire_bytes_out_total",
            self.transport_wire_bytes_out_total.iter(),
        );
        // CIRISEdge#1025 — links, peers and link lifetimes.
        f.family("links_active", self.links_active.iter());
        f.counters
            .insert("distinct_peers_1h".to_string(), self.distinct_peers_1h);
        f.counters
            .insert("distinct_peers_24h".to_string(), self.distinct_peers_24h);
        // The top-N list is keyed by a salted peer hash, which no flat series
        // may carry (WORKLOAD_ATTRIBUTION A8): the flat form is the entry
        // count and each RANK's bytes.
        f.counters.insert(
            "top_peers_by_bytes".to_string(),
            self.top_peers_by_bytes.len() as u64,
        );
        for (rank, e) in self.top_peers_by_bytes.iter().enumerate() {
            f.counters
                .insert(format!("top_peers_by_bytes.{rank}.bytes_in"), e.bytes_in);
            f.counters
                .insert(format!("top_peers_by_bytes.{rank}.bytes_out"), e.bytes_out);
            f.counters.insert(
                format!("top_peers_by_bytes.{rank}.error_bytes"),
                e.error_bytes,
            );
        }
        f.histogram_family("link_duration_seconds", &self.link_duration_seconds);
        for ((peer, medium), ratio) in &self.peer_reachability_ratio {
            f.gauges
                .insert(format!("peer_reachability_ratio.{peer}:{medium}"), *ratio);
        }
        f.counters.insert(
            "peer_reachability_ratio".to_string(),
            self.peer_reachability_ratio.len() as u64,
        );
        f.family("blob_route_refusals", &self.blob_route_refusals);
        f.family("blob_serve_refusals", &self.blob_serve_refusals);
        f.family("blob_scoped_carriers", &self.blob_scoped_carriers);
        // CIRISEdge#819 / #820 — the dial pools.
        f.counters
            .insert("link_pool_links".to_string(), self.link_pool_links);
        f.counters.insert(
            "link_pool_max_per_destination".to_string(),
            self.link_pool_max_per_destination,
        );
        f.family(
            "link_pool_closed_by_reason",
            &self.link_pool_closed_by_reason,
        );
        // CIRISEdge#853 — links by direction, and inbound closes by reason.
        f.counters
            .insert("inbound_links".to_string(), self.inbound_links);
        f.counters
            .insert("outbound_links".to_string(), self.outbound_links);
        f.family(
            "inbound_link_closed_by_reason",
            &self.inbound_link_closed_by_reason,
        );
        f.family(
            "outbound_link_closed_by_reason",
            &self.outbound_link_closed_by_reason,
        );
        f.family("blob_pull_sources", &self.blob_pull_sources);
        f.family("blob_pull_refusals", &self.blob_pull_refusals);
        let mut dag_samples = 0u64;
        for (phase, (total_ns, samples)) in &self.blob_dag_phases {
            dag_samples = dag_samples.saturating_add(*samples);
            f.counters
                .insert(format!("blob_dag_phases.{phase}.total_ns"), *total_ns);
            f.counters
                .insert(format!("blob_dag_phases.{phase}.samples"), *samples);
        }
        f.counters
            .insert("blob_dag_phases".to_string(), dag_samples);
        f.family("blob_dag_chunks", &self.blob_dag_chunks);
        f.family("transport_inbound_drops", &self.transport_inbound_drops);
        f.family("first_contact_outcomes", &self.first_contact_outcomes);
        // CIRISEdge#805 — the A/V plane ledger, `av_plane.<label>`.
        f.family("av_plane", &self.av_plane);
        // CC 5.3.3.5 E1 — the per-link seal ledger, `link_seal.<label>`.
        f.family("link_seal", &self.link_seal);
        // CC 5.4.3 — link shaping, `link_shaping.<label>`.
        f.family("link_shaping", &self.link_shaping);
        // CIRISEdge#805 item 8 — direct links, `direct_link.<label>`, and the
        // gauge of peers with a direct path now.
        f.family("direct_link", &self.direct_link);
        // The peer-binding ledger, `peer_binding.<label>`.
        f.family("peer_binding", &self.peer_binding);
        // v44 LTS — the persisted-standing refresh, `persisted_standing.<label>`.
        f.family("persisted_standing", &self.persisted_standing);
        // CIRISEdge#926 — the link stall guard, `link_stall.<label>`.
        f.family("link_stall", &self.link_stall);
        // v44 — the upgrade guard, `direct_link_upgrade_guarded.<label>`.
        f.family(
            "direct_link_upgrade_guarded",
            &self.direct_link_upgrade_guarded,
        );
        #[allow(clippy::cast_precision_loss)] // a peer count
        f.gauges.insert(
            "direct_links_active".to_string(),
            self.direct_links_active as f64,
        );
        for (name, v) in [
            ("announce_intake_evictions", self.announce_intake_evictions),
            // CIRISEdge#809 — the two leviculum pressure signals.
            ("transport_packets_dropped", self.transport_packets_dropped),
            (
                "known_destination_evictions",
                self.known_destination_evictions,
            ),
            (
                "transport_signer_id_mismatch",
                self.transport_signer_id_mismatch,
            ),
            ("link_before_binding", self.link_before_binding),
            (
                "announce_queue_drop_first_seen",
                self.announce_queue_drop_first_seen,
            ),
            (
                "channel_first_skipped_over_cap",
                self.channel_first_skipped_over_cap,
            ),
            (
                "announce_to_binding_ms_last",
                self.announce_to_binding_ms_last,
            ),
        ] {
            f.counters.insert(name.to_string(), v);
        }
        f.family("peer_activity", &self.peer_activity);
        let mut link_ups = 0u64;
        for (stage, h) in &self.responder_link_up_seconds {
            link_ups = link_ups.saturating_add(h.count);
            f.histogram(&format!("responder_link_up_seconds.{stage}"), h);
        }
        f.counters
            .insert("responder_link_up_seconds".to_string(), link_ups);
        f.family("responder_link_up_total", &self.responder_link_up_total);
        f.counters.insert(
            "recovered_links_total".to_string(),
            self.recovered_links_total,
        );
        f.counters.insert(
            "unclaimed_ship_refused_total".to_string(),
            self.unclaimed_ship_refused_total,
        );
        for (name, value) in [
            ("seal_awaiting_links", self.seal_awaiting_links),
            ("seal_awaiting_bytes", self.seal_awaiting_bytes),
            ("seal_held_bytes", self.seal_held_bytes),
            ("load_tier", self.load_tier),
            ("load_host_pressure", self.load_host_pressure),
            ("forward_links_live", self.forward_links_live),
            ("forward_admitted_total", self.forward_admitted_total),
            (
                "forward_packets_per_second",
                self.forward_packets_per_second,
            ),
            ("forward_bits_per_second", self.forward_bits_per_second),
            ("shaping_enabled", self.shaping_enabled),
            ("av_datagrams_enabled", self.av_datagrams_enabled),
            ("shaping_free_slots", self.shaping_free_slots),
            ("leviculum_shed_packets", self.leviculum_shed_packets),
            ("direct_link_proposing", self.direct_link_proposing),
            ("alm_active_calls", self.alm_active_calls),
            ("alm_c3_peers", self.alm_c3_peers),
            ("alm_uplink_backlog_ms", self.alm_uplink_backlog_ms),
            ("alm_media_budget_bps", self.alm_media_budget_bps),
            ("decision_row_subscribers", self.decision_row_subscribers),
            (
                "group_backfill_rows_read_total",
                self.group_backfill_rows_read_total,
            ),
            (
                "group_backfill_rows_kept_total",
                self.group_backfill_rows_kept_total,
            ),
            (
                "group_backfill_completed_total",
                self.group_backfill_completed_total,
            ),
            ("node_alive", self.node_alive),
        ] {
            f.counters.insert(name.to_string(), value);
        }
        f.gauges.insert(
            "load_pressure_report_age_seconds".to_string(),
            self.load_pressure_report_age_seconds,
        );
        f.gauges.insert(
            "shaping_seat_roster_age_seconds".to_string(),
            self.shaping_seat_roster_age_seconds,
        );
        f.gauge_family(
            "loop_last_progress_age_seconds",
            &self.loop_last_progress_age_seconds,
        );
        // v45.1.7 — the per-leg series are structured (they carry several
        // attributes each); the flat form carries how many there are.
        f.counters
            .insert("call_legs".to_string(), self.call_legs.len() as u64);
        #[allow(clippy::cast_precision_loss)]
        f.gauges.insert(
            "call_legs_overflow".to_string(),
            self.call_legs_overflow as f64,
        );
        for (name, family) in [
            (
                "event_handler_duration_seconds",
                &self.event_handler_duration_seconds,
            ),
            (
                "seal_keying_duration_seconds",
                &self.seal_keying_duration_seconds,
            ),
            ("shaping_row_wait_seconds", &self.shaping_row_wait_seconds),
            ("alm_failover_gap_seconds", &self.alm_failover_gap_seconds),
            (
                "call_setup_duration_seconds",
                &self.call_setup_duration_seconds,
            ),
            (
                "first_contact_duration_seconds",
                &self.first_contact_duration_seconds,
            ),
        ] {
            f.histogram_family(name, family);
        }
        for (name, family) in [
            ("seal_keyer_queued", &self.seal_keyer_queued),
            ("seal_keyer_workers", &self.seal_keyer_workers),
            ("load_tier_changes_total", &self.load_tier_changes_total),
            ("load_lever_level", &self.load_lever_level),
            ("load_lever_lease_seconds", &self.load_lever_lease_seconds),
            ("load_lever_changes_total", &self.load_lever_changes_total),
            ("forward_refusals_total", &self.forward_refusals_total),
            ("shaping_links", &self.shaping_links),
            (
                "shaping_frames_real_windowed",
                &self.shaping_frames_real_windowed,
            ),
            ("shaping_windows_withheld", &self.shaping_windows_withheld),
            ("leviculum_events_queued", &self.leviculum_events_queued),
            ("leviculum_events_capacity", &self.leviculum_events_capacity),
            ("leviculum_events_dropped", &self.leviculum_events_dropped),
            (
                "decision_row_unheard_total",
                &self.decision_row_unheard_total,
            ),
        ] {
            f.family(name, family);
        }
        f
    }
}

impl Default for EdgeMetricsBundle {
    fn default() -> Self {
        EdgeMetrics::new().snapshot()
    }
}

/// Declares [`EDGE_METRICS_BUNDLE_FIELDS`] from one list AND destructures
/// [`EdgeMetricsBundle`] exhaustively against the same list, so a field
/// added to the bundle but not to the list is a compile error, never a
/// silent omission from the flat projection.
macro_rules! edge_metrics_bundle_fields {
    ($($field:ident),* $(,)?) => {
        /// Every [`EdgeMetricsBundle`] field name, in declaration order. The
        /// flat projection must carry each one, as the name itself or a
        /// `name.` prefix; the parity test walks this list.
        pub const EDGE_METRICS_BUNDLE_FIELDS: &[&str] = &[$(stringify!($field)),*];

        #[allow(dead_code)]
        fn edge_metrics_bundle_fields_are_exhaustive(bundle: &EdgeMetricsBundle) {
            let EdgeMetricsBundle { $($field: _),* } = bundle;
        }
    };
}

edge_metrics_bundle_fields!(
    send_failures_total,
    transport_bytes_in_total,
    transport_bytes_out_total,
    transport_wire_bytes_in_total,
    transport_wire_bytes_out_total,
    links_active,
    distinct_peers_1h,
    distinct_peers_24h,
    top_peers_by_bytes,
    link_duration_seconds,
    peer_reachability_ratio,
    blob_route_refusals,
    blob_serve_refusals,
    blob_scoped_carriers,
    blob_pull_sources,
    blob_pull_refusals,
    blob_dag_phases,
    blob_dag_chunks,
    transport_inbound_drops,
    first_contact_outcomes,
    av_plane,
    link_seal,
    link_shaping,
    direct_link,
    peer_binding,
    persisted_standing,
    link_stall,
    direct_link_upgrade_guarded,
    direct_links_active,
    announce_intake_evictions,
    transport_packets_dropped,
    known_destination_evictions,
    transport_signer_id_mismatch,
    link_pool_links,
    link_pool_max_per_destination,
    link_pool_closed_by_reason,
    inbound_links,
    outbound_links,
    inbound_link_closed_by_reason,
    outbound_link_closed_by_reason,
    link_before_binding,
    announce_queue_drop_first_seen,
    channel_first_skipped_over_cap,
    announce_to_binding_ms_last,
    peer_activity,
    responder_link_up_seconds,
    responder_link_up_total,
    recovered_links_total,
    unclaimed_ship_refused_total,
    event_handler_duration_seconds,
    seal_keying_duration_seconds,
    shaping_row_wait_seconds,
    alm_failover_gap_seconds,
    call_setup_duration_seconds,
    first_contact_duration_seconds,
    seal_keyer_queued,
    seal_keyer_workers,
    seal_awaiting_links,
    seal_awaiting_bytes,
    seal_held_bytes,
    load_tier,
    load_host_pressure,
    load_pressure_report_age_seconds,
    load_tier_changes_total,
    load_lever_level,
    load_lever_lease_seconds,
    load_lever_changes_total,
    forward_links_live,
    forward_admitted_total,
    forward_refusals_total,
    forward_packets_per_second,
    forward_bits_per_second,
    shaping_enabled,
    av_datagrams_enabled,
    shaping_links,
    shaping_free_slots,
    shaping_seat_roster_age_seconds,
    shaping_frames_real_windowed,
    shaping_windows_withheld,
    leviculum_events_queued,
    leviculum_events_capacity,
    leviculum_events_dropped,
    leviculum_shed_packets,
    direct_link_proposing,
    alm_active_calls,
    alm_c3_peers,
    alm_uplink_backlog_ms,
    alm_media_budget_bps,
    decision_row_unheard_total,
    decision_row_subscribers,
    group_backfill_rows_read_total,
    group_backfill_rows_kept_total,
    group_backfill_completed_total,
    loop_last_progress_age_seconds,
    node_alive,
    call_legs,
    call_legs_overflow,
);

#[cfg(test)]
mod tests {

    /// Seat load 2026-11-13 (S0) — **peer activity is counted by class, never
    /// by key.** A first-contact peer's link up and its
    /// close, and the class map's default for a peer never resolved.
    #[test]
    fn peer_activity_is_counted_by_class_seat_load() {
        let m = EdgeMetrics::new();
        m.set_peer_class("node-fc", "first_contact");
        m.note_link_identified([7; 16], "node-fc");
        m.note_link_closed_class([7; 16], LinkCloseCause::Stale);
        m.note_link_closed_class([8; 16], LinkCloseCause::Stale);
        let a = m.peer_activity();
        assert_eq!(a.get("link_up.first_contact"), Some(&1));
        assert_eq!(a.get("link_down.first_contact.stale"), Some(&1));
        assert_eq!(
            a.values().sum::<u64>(),
            2,
            "an unidentified link counts nothing"
        );
        assert!(
            a.keys().all(|k| !k.contains("node-")),
            "class only, never a key"
        );
        let flat = m.snapshot().flatten();
        assert!(flat.counters.contains_key("peer_activity"));
    }
    use super::*;
    use crate::transport::TransportId;

    #[test]
    fn send_failure_keyed_by_transport_and_error_class() {
        let m = EdgeMetrics::new();
        m.inc_send_failure(TransportId::RETICULUM_RS, "unreachable");
        m.inc_send_failure(TransportId::RETICULUM_RS, "unreachable");
        m.inc_send_failure(TransportId::LEVICULUM, "timeout");
        let snap = m.snapshot();
        assert_eq!(
            snap.send_failures_total[&(TransportId::RETICULUM_RS, "unreachable".to_string())],
            2
        );
        assert_eq!(
            snap.send_failures_total[&(TransportId::LEVICULUM, "timeout".to_string())],
            1
        );
    }

    #[test]
    fn bytes_in_out_counted_per_transport() {
        let m = EdgeMetrics::new();
        m.add_bytes_in(TransportId::RETICULUM_RS, 1024);
        m.add_bytes_in(TransportId::RETICULUM_RS, 2048);
        m.add_bytes_out(TransportId::LEVICULUM, 512);
        let snap = m.snapshot();
        assert_eq!(
            snap.transport_bytes_in_total[&TransportId::RETICULUM_RS],
            3072
        );
        assert_eq!(snap.transport_bytes_out_total[&TransportId::LEVICULUM], 512);
    }

    #[test]
    fn peer_reachability_gauge_replaces_not_accumulates() {
        let m = EdgeMetrics::new();
        m.set_peer_reachability("peer-1", "reticulum-rs", 0.5);
        m.set_peer_reachability("peer-1", "reticulum-rs", 0.9);
        let snap = m.snapshot();
        let v = snap.peer_reachability_ratio[&("peer-1".to_string(), "reticulum-rs".to_string())];
        assert!((v - 0.9).abs() < f64::EPSILON);
    }
}

#[cfg(test)]
mod p0_telemetry_tests {
    //! CIRISEdge P0 telemetry (CIRISServer `FSD/UNIFIED_TELEMETRY.md` §4):
    //! the flat projection's parity.
    use super::{EdgeMetrics, EdgeMetricsBundle, EDGE_METRICS_BUNDLE_FIELDS};

    /// PARITY: every bundle field is a key of the flat
    /// projection, on an EMPTY bundle — a field nothing has recorded into
    /// is still projected, so "absent" can never be confused with "zero".
    /// `EDGE_METRICS_BUNDLE_FIELDS` is tied to the struct at compile time.
    #[test]
    fn flatten_projects_every_bundle_field_even_when_empty() {
        let flat = EdgeMetricsBundle::default().flatten();
        let missing: Vec<&&str> = EDGE_METRICS_BUNDLE_FIELDS
            .iter()
            .filter(|f| !flat.counters.contains_key(**f) && !flat.gauges.contains_key(**f))
            .collect();
        assert!(missing.is_empty(), "flatten() omits: {missing:?}");
    }

    /// The flat projection carries labelled detail and totals.
    #[test]
    fn flatten_carries_labels_totals_and_histograms() {
        let m = EdgeMetrics::new();
        m.inc_link_before_binding();
        m.add_bytes_in(crate::transport::TransportId::LEVICULUM, 7);
        let flat = m.snapshot().flatten();
        assert_eq!(flat.counters["link_before_binding"], 1);
        assert_eq!(flat.counters["transport_bytes_in_total.leviculum"], 7);
    }

    /// CIRISEdge#809 — clones are one bag; two `new()`s are two, even with
    /// equal counts.
    #[test]
    fn is_same_bag_tells_a_clone_from_a_twin() {
        let a = EdgeMetrics::new();
        assert!(a.is_same_bag(&a.clone()));
        assert!(!a.is_same_bag(&EdgeMetrics::new()));
    }
}

#[cfg(test)]
mod link_pool_gauge_tests {
    use super::EdgeMetrics;

    /// CIRISEdge#819 (Codex on #821) — two transports sharing one metrics bag
    /// each keep their own pool sizes: the total is their sum and the
    /// per-destination figure their max, and one transport's pass (here, its
    /// pool emptying) never wipes the other's. With one shared value the last
    /// writer won, so this read 0 / 0 after transport 2's empty pass.
    #[test]
    fn pool_gauges_aggregate_across_transports_819() {
        let m = EdgeMetrics::new();
        m.set_link_pool_size(1, 5, 3);
        m.set_link_pool_size(2, 4, 2);
        assert_eq!(m.link_pool_links(), 9);
        assert_eq!(m.link_pool_max_per_destination(), 3);
        m.set_link_pool_size(2, 0, 0);
        let b = m.snapshot();
        assert_eq!(b.link_pool_links, 5, "transport 1's lanes still count");
        assert_eq!(b.link_pool_max_per_destination, 3);
        m.set_link_pool_size(1, 0, 0);
        assert_eq!(m.snapshot().link_pool_links, 0);
    }
}

#[cfg(test)]
mod responder_telemetry_853_tests {
    //! CIRISEdge#853 — the responder's link-up metrics.
    use super::EdgeMetrics;

    /// A recorded link-up stage lands in a bucket, its outcome token
    /// increments once, and a second end for the same link counts nothing;
    /// an untracked link records nothing.
    #[test]
    fn a_responder_link_up_lands_in_a_bucket_and_counts_its_outcome_853() {
        let m = EdgeMetrics::new();
        let link = [7u8; 16];
        m.responder_link_up_begin(link);
        m.responder_link_up_stage(link, super::LINK_UP_STAGE_ANNOUNCE_INTAKE);
        m.responder_link_up_stage([9u8; 16], super::LINK_UP_STAGE_ANNOUNCE_INTAKE);
        m.responder_link_up_end(link, super::LINK_UP_OK);
        m.responder_link_up_end(link, super::LINK_UP_OK);
        let stages = m.responder_link_up_seconds();
        let h = &stages["announce_intake"];
        assert_eq!(h.count, 1);
        assert_eq!(
            h.cumulative[0], 1,
            "an immediate stage is in the first bucket"
        );
        assert_eq!(stages.len(), 1, "an untracked link records nothing");
        let totals = m.responder_link_up_total();
        assert_eq!(totals["ok"], 1);
        for outcome in super::LINK_UP_OUTCOMES {
            assert!(totals.contains_key(outcome), "{outcome}");
        }
        // CIRISEdge#848 — and the bundle carries them to both bindings.
        let flat = m.snapshot().flatten();
        assert_eq!(flat.counters["responder_link_up_seconds"], 1);
        assert_eq!(
            flat.counters["responder_link_up_seconds.announce_intake.count"],
            1
        );
        assert_eq!(flat.counters["responder_link_up_total.ok"], 1);
    }
}
