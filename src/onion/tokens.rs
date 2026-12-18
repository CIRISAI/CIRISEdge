//! The Anonymous Tier's stable tokens (metric labels, refusals, the host's
//! status reasons). Every token is a fixed string: no name, address, key or
//! packet byte is ever in one. The CC-registered names come first; the rest
//! are edge's own and are listed in `docs/onion_packet_wire.md` §7.

// ─── CC 5.4.6 item 4 (registered, class `report`) ───
/// The deal leaves a layer under three members this period.
pub const UNAVAILABLE_FLOOR: &str = "onion_tier_unavailable_floor";
/// The deal holds, but fewer than three relays per layer answered within the period.
pub const UNAVAILABLE_LIVENESS: &str = "onion_tier_unavailable_liveness";
/// The served string for both refusals above, exactly as the Constitution
/// fixes it (ruling of 2026-11-30 §5; no trailing full stop).
pub const UNAVAILABLE_SERVED: &str = "The mesh is not large enough for anonymous mode yet";

// ─── CC 5.4.6 item 1 / 3.3.6.2 (seat conformance, read off the fold) ───
/// A serve seat carries the opt-out marker.
pub const SEAT_OPTED_OUT: &str = "seat_opted_out";
/// A serve seat carries no valid hop key on its route row.
pub const SEAT_WITHOUT_HOP_KEY: &str = "seat_without_hop_key";

// ─── edge: the tier on this node ───
/// Anonymous mode is not enabled on this node: it does not send through the tier.
pub const NOT_OPTED_IN: &str = "onion_tier_not_opted_in";
/// Anonymous mode was enabled; the tier was up when it was asked.
pub const ANONYMOUS_ENABLED: &str = "onion_anonymous_enabled";
/// A `CONP` frame at a node that is not relaying (its relay setting is off).
pub const RELAY_DORMANT: &str = "onion_relay_dormant";
/// The device policy keeps this node from relaying (a phone not on Wi-Fi and
/// charging, CC 5.4.6 item 1).
pub const RELAY_DEVICE_POLICY: &str = "onion_relay_device_policy";
/// The owner opted this non-seat node out of relaying.
pub const RELAY_OPTED_OUT: &str = "onion_relay_opted_out";
/// No valid hop key: none held, or one equal to another key of the node
/// (CC 3.3.6.2, use-time separation).
pub const NO_VALID_HOP_KEY: &str = "onion_no_valid_hop_key";

// ─── edge: the relay step (acceptance order, `docs/onion_packet_wire.md` §5) ───
/// Step 1: an onion packet on an unshaped link (CC 5.4.6 items 4–5: an
/// unshaped link carries no onion packet). Checked before any cryptography.
pub const UNSHAPED_LINK: &str = "onion_unshaped_link";
/// Steps 2 and 5: wrong length, or a malformed routing block.
pub const PACKET_MALFORMED: &str = "onion_packet_malformed";
/// Step 4: the routing block did not open under this hop's key.
pub const HDR_OPEN_FAILED: &str = "onion_hdr_open_failed";
/// Step 7: the successor's slot does not match the routing block's commitment.
pub const NEXT_SLOT_MISMATCH: &str = "onion_next_slot_mismatch";
/// Step 8: the exit's 16-byte zero check failed (an altered body).
pub const BODY_TAMPERED: &str = "onion_body_tampered";
/// Step 9: the packet's period is neither this period nor the last.
pub const PERIOD_MISMATCH: &str = "onion_period_mismatch";
/// Step 10: this hop's encapsulation was already seen within two periods.
pub const REPLAY: &str = "onion_replay";
/// Step 10: this period's replay set already holds its bound of tags
/// (`relay::REPLAY_BOUND`); a new packet is refused, no held tag is evicted
/// (CC 5.3.3.5 E1 rule 9: a hold refuses on overflow by name, never trims).
pub const REPLAY_SET_FULL: &str = "onion_replay_set_full";
/// Step 11: the relay already holds its bound of packets waiting out their delay.
pub const HOLD_DEFERRED: &str = "onion_hold_deferred";
/// A packet forwarded onto the next hop's shaped link (an outcome, counted).
pub const FORWARDED: &str = "onion_forwarded";
/// A packet this node published onto its first hop's shaped link (counted).
pub const PUBLISHED: &str = "onion_published";
/// No shaped link to the next hop.
pub const NEXT_HOP_UNROUTABLE: &str = "onion_next_hop_unroutable";
/// A final hop's publication waits on the store port's exit verb
/// (`StorePort::onion_exit`, which answers `Unavailable` until the store has
/// a door for it). A wait, not a refusal.
pub const EXIT_PENDING_PERSIST: &str = "onion_exit_pending_persist";
/// A rendezvous-seat (MAILBOX) or fetch packet: the mailbox and fetch framing
/// beyond the flag is not specified, so the body is not kept (counted).
pub const MAILBOX_UNSPECIFIED: &str = "onion_mailbox_unspecified";

// ─── edge: the sender and the carriage ───
/// The sender's link to its first hop is not shaped.
pub const FIRST_HOP_UNSHAPED: &str = "onion_first_hop_unshaped";
/// A route could not be built (a dealt relay's hop key missing or invalid).
pub const ROUTE_FAILED: &str = "onion_route_failed";
/// Build: a route of the wrong length.
pub const ROUTE_LENGTH: &str = "onion_route_length";
/// Build: the payload exceeds the body capacity (`packet::BODY_CAPACITY`).
pub const BODY_TOO_LARGE: &str = "onion_body_too_large";
/// A file over 16 KiB by its whole size: it never rides a shaped link, so it
/// never rides the tier.
pub const FILE_TOO_LARGE: &str = "onion_file_too_large";
/// The relay set is not known yet: the store port's `onion_relays` waits.
/// A wait, not a refusal.
pub const RELAY_SET_WAITING: &str = "onion_relay_set_waiting";
/// The store's relay set is over the tier's bound
/// (`crate::mesh::wire::onion::MAX_RELAY_FACTS`); the last set is kept.
pub const RELAY_SET_TOO_LARGE: &str = "onion_relay_set_too_large";
/// The store's relay set names two relays of one owner that would both be
/// dealt (CC 5.4.6: at most one relay per owner); the answer is refused
/// whole and the last set is kept.
pub const RELAY_SET_OWNER_REPEATED: &str = "onion_relay_set_owner_repeated";
/// The store took a publication from the exit.
pub const EXIT_ADMITTED: &str = "onion_exit_admitted";
/// The store refused a publication from the exit.
pub const EXIT_REFUSED: &str = "onion_exit_refused";
/// The store reported damage while taking a publication from the exit.
pub const EXIT_STORE_CORRUPT: &str = "onion_exit_store_corrupt";

/// Below this many answering relays in some layer the client says the
/// anonymity set is small (CC 5.4.6 items 4 and 8). Not a refusal.
pub const SMALL_SET_PER_LAYER: usize = 10;

// ─── edge: anonymous mode is row-plane only (CC 5.4.3 / 5.4.6) ───
/// A call or a stream on a node in anonymous mode, or offered to the tier:
/// the tier never carries A/V or a call.
pub const ANONYMOUS_NO_MEDIA: &str = "onion_anonymous_no_media";
/// A direct-link upgrade, proposed or accepted, on a node in anonymous mode:
/// an anonymous identity holds only layer and rendezvous links (CC 5.4.6).
pub const ANONYMOUS_NO_DIRECT: &str = "onion_anonymous_no_direct";
/// The liveness ledger is at its bound and holds no expired entry to drop.
pub const LIVENESS_TABLE_FULL: &str = "onion_liveness_table_full";
