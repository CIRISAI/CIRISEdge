# Refusal, drop and count tokens the 47 rebuild can emit

One line each: `token | module | what event it names | answered to the peer or silent | REGISTERED-SPELLING or NEW`.

Gathered read-only from the branches s47/link, joindoor, telemetry, ruled, replicate, admit, adapter, rooms, mail, shape, pairing, budget, callwire, direct, blob and peer with the grep the lead gave. Left out: the old kept modules (`observability.rs`, `telemetry*`, `transport/`), test files, vendored JSON vectors, and strings that are not tokens (a prefix assertion, a field name, the two wire-plane labels in `wire_bytes.rs`).

REGISTERED-SPELLING means the spelling matches a name the specification already lists: the `av_binding_*` and `av_chunk_*` names of CC 5.3.3.5 that the code has (six binding, three chunk), the five `seal_*`, `write_author_has_no_wrap_target`, and every relay or load token with a colon. NEW means it is not in that list. No `code_*` token and no `hard_case:` token exists on any branch. Tokens whose prefix is outside the grep the lead gave (for example `chat_*`, `fedcode_*`) are not gathered.

Notes for the register: (1) a token that is a frame KIND name (`mesh_have`, `blob_want`, `call_offer`, ...) is a count label, not a refusal; (2) the `mesh_peer_*` and `link_hs_*` "silent (the link is closed)" lines mean the link is closed and no frame is sent; (3) answers marked "(a stranger too: #1056 owes silence)" are places where the code still answers a stranger.

## blob::serve

blob_serve_absent | blob::serve | The store answered Yes but holds no bytes now. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_answered_defer | blob::serve | The store answered Defer. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_answered_no | blob::serve | The store answered No. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_answered_waiting | blob::serve | The store answered Waiting. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_bad_range | blob::serve | The stored length is zero, over the blob limit, or the offset is past it. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_length_changed | blob::serve | The bytes read are not the length the store said. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_link_unknown | blob::serve | A want on a link the book was never told is up. | silent | NEW
blob_serve_links_full | blob::serve | A link not tracked because max_links are. | silent | NEW
blob_serve_overflow | blob::serve | A want missed because a table was full. | answered: Miss (no reason) (same bytes as every other miss) | NEW
blob_serve_replaced | blob::serve | A repeat want replaced a live tag. | silent | NEW
blob_serve_sent_unknown | blob::serve | A Sent for a ticket the book does not hold. | silent | NEW
blob_serve_stale | blob::serve | An answer or a read for a want that was cancelled meanwhile. | silent | NEW

## blob::wire

blob_cancel | blob::wire | "Stop sending these." | n/a (a count label for a frame kind, not a refusal) | NEW
blob_miss | blob::wire | "Not available from me now." | n/a (a count label for a frame kind, not a refusal) | NEW
blob_piece | blob::wire | One piece of the blob the live want tag asked for. | n/a (a count label for a frame kind, not a refusal) | NEW
blob_want | blob::wire | "Send me these blobs, which this row names, from these offsets." | n/a (a count label for a frame kind, not a refusal) | NEW

## call::auth

av_backlog_stamp_behind | call::auth | A backlog stamp that verifies but is behind the highest chunk verified. | silent | NEW
av_binding_codec_changed | call::auth | A binding naming another codec map than the stream is bound to. | silent | NEW
av_binding_hold_expired | call::auth | A binding held for the roster was not answered in time. | silent | NEW
av_binding_malformed | call::auth | The bytes are not a binding, or a field is off its rule. | silent | REGISTERED-SPELLING
av_binding_other_room | call::auth | The binding is for another room. | silent | REGISTERED-SPELLING
av_binding_publisher_not_member | call::auth | The publisher is not in the roster. | silent | REGISTERED-SPELLING
av_binding_signature_unverified | call::auth | The publisher's signature did not verify. | silent | REGISTERED-SPELLING
av_binding_stale_epoch | call::auth | Older than the epochs held for the stream. | silent | REGISTERED-SPELLING
av_binding_stream_ended | call::auth | A binding for a stream whose signed end was verified: the end is final. | silent | NEW
av_binding_stream_not_derived | call::auth | The stream id is not the publisher's. | silent | REGISTERED-SPELLING
av_binding_table_full | call::auth | The table of bound streams is full. | silent | NEW
av_chunk_class_undecodable | call::auth | A chunk whose class names a codec this build does not know. | silent | NEW
av_chunk_class_unlisted | call::auth | A chunk whose layer class the stream's codec map does not name. | silent | NEW
av_chunk_key_wrong_epoch | call::auth | A chunk key is used for another stream or epoch than its own. | silent | NEW
av_chunk_past_end | call::auth | A chunk numbered past its stream's signed final_seq. | silent | NEW
av_chunk_trailer_invalid | call::auth | A chunk whose trailer does not verify under the bound key. | silent | REGISTERED-SPELLING
av_chunk_trailer_missing | call::auth | A chunk too short to hold a trailer after its outer seal is opened. | silent | REGISTERED-SPELLING
av_chunk_unbound | call::auth | A chunk for a (stream, epoch) with no verified binding. | silent | REGISTERED-SPELLING
av_crypto_failed | call::auth | A signer or a random source refused. | silent | NEW

## call::fragment

av_frame_count_invalid | call::fragment | frag_count is 0 or over the limit. | silent | NEW
av_frame_count_mismatch | call::fragment | A fragment's frag_count differs from its frame's. | silent | NEW
av_frame_crosses_epoch | call::fragment | A fragment's epoch differs from its frame's. | silent | NEW
av_frame_incomplete | call::fragment | A frame missing a fragment the reorder window gave up on: dropped whole. | silent | NEW
av_frame_index_invalid | call::fragment | frag_index is not under frag_count. | silent | NEW
av_frame_layer_mismatch | call::fragment | A fragment's codec class or layer differs from its frame's. | silent | NEW
av_frame_marker_short | call::fragment | The plaintext is shorter than the marker. | silent | NEW
av_frame_seq_mismatch | call::fragment | A fragment's frame_seq differs from its frame's. | silent | NEW
av_frame_too_large | call::fragment | A frame whose fragments pass the size limit. | silent | NEW

## call::inner

av_hop_open_failed | call::inner | The outer ciphertext did not open at any candidate counter. | silent | NEW
call_epoch_exhausted | call::inner | The key has sealed  chunks. | silent | NEW
call_inner_open_failed | call::inner | The inner ciphertext did not open under the key, stream, epoch and number. | silent | NEW
call_inner_seq_past_counter | call::inner | The chunk number does not fit the 32-bit STREAM counter. | silent | NEW
call_seal_failed | call::inner | The seal itself failed. | silent | NEW

## call::keys

call_key_not_held | call::keys | The publisher's key for the chunk's epoch is not held. | silent | NEW

## call::port

call_link_too_small | call::port | The link's limit is under the base chunk size. | silent | NEW
call_media_closed | call::port | The link is closed. | silent | NEW
call_media_congested | call::port | The link refused the datagram for now. | silent | NEW
call_media_not_ready | call::port | The link is not ready for media yet (attribution or a promotion is in flight). | silent | NEW
call_media_too_large | call::port | The datagram is over the link's limit now. | silent | NEW
call_unit_malformed | call::port | A unit is shorter than a header. | silent | NEW

## call::recv

av_hop_behind | call::recv | A hop frame whose link number is behind the order filter (a late datagram dropped). | silent | NEW
call_chunk_forwarded | call::recv | A verified chunk was forwarded to the stream's children (a count of a normal event). | silent | NEW
call_chunk_no_route | call::recv | A chunk for a stream nobody here asked for. | silent | NEW
call_chunk_stale | call::recv | A chunk older than the stale budget above its age floor, dropped. | silent | NEW
call_chunk_unsolicited | call::recv | A chunk from a peer that is neither the publisher nor the chosen parent. | silent | NEW
call_frames_delivered | call::recv | A whole media frame was delivered to the host (a count of a normal event). | silent | NEW
call_link_unknown | call::recv | A datagram on a link the receive core was not told is up. | silent | NEW
call_publisher_unnamed | call::recv | A verified chunk whose publisher has no named peer here. | silent | NEW
call_reorder_overflow | call::recv | A stream's reorder window is full: the chunk is dropped. | silent | NEW
call_reorder_streams_full | call::recv | The table of reorder windows is full: the chunk is dropped. | silent | NEW

## call::send

call_frame_too_large | call::send | The frame is over what one stream's chunks can carry at the base budget. | silent | NEW
call_header_malformed | call::send | The layer is one the codec class may not carry. | silent | NEW
call_stream_unknown | call::send | No such own stream. | silent | NEW
call_streams_full | call::send | The node already publishes as many streams as it may. | silent | NEW
call_unit_stale | call::send | A unit past its deadline at the sender, dropped before sealing. | silent | NEW

## call::tree::mod

load_refuse:admit_closed | call::tree::mod | This node's service tier closed admission to new relay work (FSD/CIRIS_MESH.md §7.2 Admit-close). | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
load_shed:audio | call::tree::mod | Shed by this node's service tier (FSD/CIRIS_MESH.md §7.2 A-shed). | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
relay_capacity | call::tree::mod | No usable capacity. | answered: a Refuse/Shed control message to the requesting peer | NEW
relay_class_refused:video | call::tree::mod | The flow's class is refused by this forwarder's class policy: a canonical never relays video (FSD/CIRIS_MESH.md §6.4 V1). | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
relay_depth_limit | call::tree::mod | The child would sit past max_depth. | answered: a Refuse/Shed control message to the requesting peer | NEW
relay_loop | call::tree::mod | The requester is in this forwarder's ancestry. | answered: a Refuse/Shed control message to the requesting peer | NEW
relay_nonmember_fanout | call::tree::mod | The requester, or this forwarder itself, is not a room member. | answered: a Refuse/Shed control message to the requesting peer | NEW
relay_shed:over_committed | call::tree::mod | Measured capacity fell below commitments (most recent admittee first). | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
relay_shed:preempted | call::tree::mod | Displaced by a forward-capable subscriber (forwarder preemption). | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
relay_shed:upstream_lost | call::tree::mod | The forwarder lost its upstream. | answered: a Refuse/Shed control message to the requesting peer | REGISTERED-SPELLING
relay_upstream_unhealthy | call::tree::mod | This forwarder has no healthy, delivering upstream. | answered: a Refuse/Shed control message to the requesting peer | NEW

## call::wire

call_admit | call::wire | Kind 0x04. | n/a (a count label for a frame kind, not a refusal) | NEW
call_binding | call::wire | Kind 0x01: a whole hybrid-signed binding. | n/a (a count label for a frame kind, not a refusal) | NEW
call_chunk_too_long | call::wire | The chunk is longer than the base plaintext. | silent | NEW
call_chunk_too_short | call::wire | The chunk is shorter than a header and two tags. | silent | NEW
call_message_empty_field | call::wire | A field that must not be empty is empty. | silent | NEW
call_message_field_invalid | call::wire | A field holds a value off its rule: a reserved bit set, or an unknown role or reason byte. | silent | NEW
call_message_kind_unknown | call::wire | The kind byte is not one this build knows. | silent | NEW
call_message_over_limit | call::wire | A length or count is over its limit. | silent | NEW
call_message_trailing_bytes | call::wire | Bytes remain after the control message. | silent | NEW
call_message_truncated | call::wire | The control message ends before its body does. | silent | NEW
call_message_version_unknown | call::wire | The version byte is not 0x01. | silent | NEW
call_offer | call::wire | Kind 0x07. | n/a (a count label for a frame kind, not a refusal) | NEW
call_refuse | call::wire | Kind 0x05. | n/a (a count label for a frame kind, not a refusal) | NEW
call_shed | call::wire | Kind 0x06. | n/a (a count label for a frame kind, not a refusal) | NEW
call_stamp | call::wire | Kind 0x08: a backlog stamp, forwarded byte for byte. | n/a (a count label for a frame kind, not a refusal) | NEW
call_subscribe | call::wire | Kind 0x02. | n/a (a count label for a frame kind, not a refusal) | NEW
call_unsubscribe | call::wire | Kind 0x03. | n/a (a count label for a frame kind, not a refusal) | NEW

## load_ladder

load_tier:0 | load_ladder | Tier 0: everything. | n/a (a tier label) | REGISTERED-SPELLING
load_tier:1 | load_ladder | Tier 1: audio and files. | n/a (a tier label) | REGISTERED-SPELLING
load_tier:2 | load_ladder | Tier 2: chat and contacts. | n/a (a tier label) | REGISTERED-SPELLING

## mesh::admit

mesh_admit_decap_busy | mesh::admit | too much decapsulation work is already in flight. | silent (the link is closed) | NEW
mesh_admit_key_window | mesh::admit | a proven key is past its handshake budget. | silent (the link is closed) | NEW
mesh_admit_node_window | mesh::admit | the node-wide handshake window is spent. | silent (the link is closed) | NEW
mesh_admit_raw_full | mesh::admit | the raw-link table is full; this is the oldest raw link. | silent (the link is closed) | NEW
mesh_admit_second_handshake | mesh::admit | a second handshake began on one link. | silent (the link is closed) | NEW
mesh_admit_stranger_full | mesh::admit | the unattributed table is full; this is the oldest. | silent (the link is closed) | NEW
mesh_admit_unattributed_ttl | mesh::admit | the link stayed unattributed past its lifetime. | silent (the link is closed) | NEW
mesh_admit_unknown_link | mesh::admit | an event named a link the table does not hold. | silent (the link is closed) | NEW

## mesh::dialer

mesh_dial_duplicate_link | mesh::dialer | Two links to one peer: the loser is closed. | silent | NEW
mesh_dial_evicted | mesh::dialer | A link closed to make room for a wanted one. | silent | NEW
mesh_dial_full | mesh::dialer | An unwanted link closed because the node is full. | silent | NEW
mesh_dial_given_up | mesh::dialer | A destination given up on after repeated failures. | silent | NEW
mesh_dial_seen_evicted | mesh::dialer | A remembered destination dropped to stay inside seen_cap. | silent | NEW
mesh_dial_seen_full | mesh::dialer | An announce not remembered: every entry was busy. | silent | NEW

## mesh::direct

direct_event_unknown_link | mesh::direct | An event for a link the core does not track. | silent | NEW
direct_failed_glare | mesh::direct | Both ends proposed a direct path at once. | silent | NEW
direct_failed_held_too_long | mesh::direct | A held direct-path request outlived its bound. | silent | NEW
direct_failed_interface_lost | mesh::direct | The direct path's interface went away. | silent | NEW
direct_failed_peer_fell_back | mesh::direct | The peer returned to the routed path. | silent | NEW
direct_failed_probe_failed | mesh::direct | The direct path's probe did not complete. | silent | NEW
direct_failed_punch_failed | mesh::direct | The NAT punch did not open a path. | silent | NEW
direct_failed_rejected | mesh::direct | The peer rejected the proposal (its reason is not copied). | silent | NEW
direct_failed_timeout | mesh::direct | The upgrade timed out. | silent | NEW
direct_guard_expired | mesh::direct | The upgrade guard cut off by its bound rather than by an outcome. | silent | NEW
direct_held_full | mesh::direct | A request refused because max_held_requests are held (D18). | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_link_off_no_facilitator | mesh::direct | Proposing is on but there is no facilitator, so nothing is proposed (D14). | silent | NEW
direct_link_retired_no_standing | mesh::direct | A direct link retired because its peer lost standing (D9). | silent | NEW
direct_link_retired_stalled | mesh::direct | A direct link retired because it stopped acking (D11). | silent | NEW
direct_links_full | mesh::direct | A link not tracked because max_links are tracked (D18). | silent | NEW
direct_peer_links_full | mesh::direct | A link not tracked because its peer already has the most links tracked. | silent | NEW
direct_peers_full | mesh::direct | A peer not tracked because every entry was busy (D18). | silent | NEW
direct_proposal_stale | mesh::direct | A proposal or an accept dropped as gone after proposal_stale_ms. | silent | NEW
direct_propose_refused | mesh::direct | The layer refused a proposal. | silent | NEW
direct_request_busy | mesh::direct | A request refused because the peer already has a proposal in flight or a direct path. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_request_no_facilitator | mesh::direct | A request refused because there is no facilitator to answer through. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_request_not_yet | mesh::direct | A held request answered "not yet" at its deadline. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_request_refused_no_standing | mesh::direct | A held request refused at its deadline. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_request_refused_off | mesh::direct | A request refused because accepting is off. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_request_unattributed | mesh::direct | A request on a link that is not attributed. | answered: a direct-path verdict (refuse or not yet) to the asking peer | NEW
direct_retry_dropped_no_standing | mesh::direct | A retry dropped because the peer no longer has standing (D5). | silent | NEW
direct_skipped_no_standing | mesh::direct | A proposal skipped because the peer has no standing (D1). | silent | NEW
direct_stall_not_direct | mesh::direct | A stall on a link that is not direct: the stall guard closes it, not this core. | silent | NEW

## mesh::driver

mesh_driver_store_corrupt | mesh::driver | the store reported corruption and the task ended. | silent | NEW
mesh_driver_store_unavailable | mesh::driver | the store was unavailable and the call was repeated. | silent | NEW

## mesh::frame

mesh_call | mesh::frame | One call message, carried whole and reliable. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_frame_bad_hops | mesh::frame | A sealed envelope has more than MAX_SEALED_HOPS hops. | silent (the link is closed) | NEW
mesh_frame_bad_name | mesh::frame | A refusal name has a byte outside lowercase letters, digits and underscore. | silent (the link is closed) | NEW
mesh_frame_bad_scope | mesh::frame | A sealed envelope's scope byte is not 0 or 1. | silent (the link is closed) | NEW
mesh_frame_bad_status | mesh::frame | The status byte is not 0, 1 or 2. | silent (the link is closed) | NEW
mesh_frame_bad_ttl | mesh::frame | A sealed envelope's lifetime is zero or over MAX_SEALED_TTL_S. | silent (the link is closed) | NEW
mesh_frame_empty_field | mesh::frame | A field that must not be empty is empty. | silent (the link is closed) | NEW
mesh_frame_over_limit | mesh::frame | A count or length is over its limit. | silent (the link is closed) | NEW
mesh_frame_repeated_id | mesh::frame | An id appears twice in one list. | silent (the link is closed) | NEW
mesh_frame_trailing_bytes | mesh::frame | Bytes remain after the frame. | silent (the link is closed) | NEW
mesh_frame_truncated | mesh::frame | The buffer ends before the frame does. | silent (the link is closed) | NEW
mesh_frame_unknown_magic | mesh::frame | The magic is not a mesh magic. | silent (the link is closed) | NEW
mesh_frame_unknown_version | mesh::frame | The version byte is not FRAME_VERSION. | silent (the link is closed) | NEW
mesh_have | mesh::frame | "I hold these and you may have them." | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_hello | mesh::frame | The first frame on a link: the statements the receiver needs so nothing waits. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_miss | mesh::frame | "Not available from me now." | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_request | mesh::frame | A request for a service, proved by the sender's node key. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_response | mesh::frame | The answer to a Request. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_row | mesh::frame | One statement, byte for byte, with the row it belongs to. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_sealed | mesh::frame | A sealed envelope: ciphertext from one party to one recipient key. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_sealed_ack | mesh::frame | The answer to a Sealed. | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_sealed_recipients | mesh::frame | "I answer for these recipient ids." | n/a (a count label for a frame kind, not a refusal) | NEW
mesh_want | mesh::frame | "Send me these." | n/a (a count label for a frame kind, not a refusal) | NEW

## mesh::gauge

mesh_gate_table_full | mesh::gauge | The host's gate table is at its bound: a set was refused (to the host). | answered: an error to the host | NEW
mesh_telemetry_counts_lost | mesh::gauge | ed when even the node's row for a token did not fit. | silent | NEW
mesh_telemetry_events_dropped | mesh::gauge | ed when the feed was full and an event was dropped. | silent | NEW
mesh_telemetry_scope_folded | mesh::gauge | ed when a new link or peer scope did not fit and was recorded under the node instead. | silent | NEW

## mesh::handshake

link_hs_bad_length | mesh::handshake | A handshake field has an impossible length. | silent (the link is closed) | NEW
link_hs_closed | mesh::handshake | An earlier error closed this handshake. | silent (the link is closed) | NEW
link_hs_confirm_mismatch | mesh::handshake | The initiator's confirmation MAC does not verify. | silent (the link is closed) | NEW
link_hs_ctkc_mismatch | mesh::handshake | A CTKC confirmation does not match the transcript. | silent (the link is closed) | NEW
link_hs_decapsulation_failed | mesh::handshake | A decapsulation failed. | silent (the link is closed) | NEW
link_hs_flags_unknown | mesh::handshake | The handshake flags carry an unknown bit. | silent (the link is closed) | NEW
link_hs_framing_malformed | mesh::handshake | A handshake part is malformed. | silent (the link is closed) | NEW
link_hs_framing_out_of_order | mesh::handshake | A handshake part arrived out of order. | silent (the link is closed) | NEW
link_hs_framing_part_kind | mesh::handshake | A handshake part has the wrong kind byte. | silent (the link is closed) | NEW
link_hs_framing_too_large | mesh::handshake | A handshake message is over its size limit. | silent (the link is closed) | NEW
link_hs_framing_v1_refused | mesh::handshake | A version-1 handshake framing, refused. | silent (the link is closed) | NEW
link_hs_framing_version_unsupported | mesh::handshake | A handshake framing version this build does not speak. | silent (the link is closed) | NEW
link_hs_identity_block_malformed | mesh::handshake | The sealed identity block is malformed. | silent (the link is closed) | NEW
link_hs_identity_open_failed | mesh::handshake | The sealed identity block did not open. | silent (the link is closed) | NEW
link_hs_key_id_invalid | mesh::handshake | A key id in the handshake is empty or over the limit. | silent (the link is closed) | NEW
link_hs_message_type | mesh::handshake | A handshake message of the wrong type. | silent (the link is closed) | NEW
link_hs_mode_mismatch | mesh::handshake | The mode (mutual or first contact) does not match the message. | silent (the link is closed) | NEW
link_hs_not_ctkc | mesh::handshake | A frame that should be a CTKC confirmation is not. | silent (the link is closed) | NEW
link_hs_not_promotable | mesh::handshake | A promotion on a link that cannot be promoted. | silent (the link is closed) | NEW
link_hs_out_of_order | mesh::handshake | A call arrived in a state that cannot take it. | silent (the link is closed) | NEW
link_hs_promotion_commitment_mismatch | mesh::handshake | A promotion names a static key other than the committed one. | silent (the link is closed) | NEW
link_hs_public_key_invalid | mesh::handshake | A static public key is not a valid X-Wing key. | silent (the link is closed) | NEW
link_hs_responder_key_id_mismatch | mesh::handshake | The first message names another responder key id. | silent (the link is closed) | NEW
link_hs_rng_failed | mesh::handshake | The RNG refused to produce bytes. | silent (the link is closed) | NEW
link_hs_rng_unavailable | mesh::handshake | The health-latched RNG is unavailable. | silent (the link is closed) | NEW
link_hs_static_decap_failed | mesh::handshake | The node's static key could not decapsulate. | silent (the link is closed) | NEW
link_hs_static_key_invalid | mesh::handshake | The node's static public key is invalid. | silent (the link is closed) | NEW
link_hs_suite_unknown | mesh::handshake | The handshake names a suite this build does not know. | silent (the link is closed) | NEW
link_hs_suite_v1_refused | mesh::handshake | A version-1 suite, refused. | silent (the link is closed) | NEW
link_hs_trailing_bytes | mesh::handshake | Bytes remain after a handshake message. | silent (the link is closed) | NEW
link_hs_transit_other | mesh::handshake | Any other upstream handshake error. | silent (the link is closed) | NEW
link_hs_transit_out_of_order | mesh::handshake | The upstream state machine was called out of order. | silent (the link is closed) | NEW
link_hs_truncated | mesh::handshake | A handshake message is shorter than its header. | silent (the link is closed) | NEW

## mesh::keys

link_keys_io | mesh::keys | A file operation failed. | answered: an error to the host (start refused) | NEW
link_keys_rng_failed | mesh::keys | The OS RNG failed. | answered: an error to the host (start refused) | NEW
link_keys_seed_permissions | mesh::keys | The seed file has group or other permission bits. | answered: an error to the host (start refused) | NEW
link_keys_seed_wrong_length | mesh::keys | The seed file is not exactly 32 bytes. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_destination_hash | mesh::keys | destination_hash. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_onion_hop_xwing | mesh::keys | onion_hop_xwing, including present on one side only. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_reticulum_ed25519 | mesh::keys | reticulum_ed25519. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_reticulum_x25519 | mesh::keys | reticulum_x25519. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_row_id | mesh::keys | The row id, compared before any key. | answered: an error to the host (start refused) | NEW
own_route_pinned_mismatch_transit_xwing | mesh::keys | transit_xwing. | answered: an error to the host (start refused) | NEW

## mesh::link

link_closed | mesh::link | The link is gone. | answered: an error to the local caller (nothing is sent) | NEW
link_datagram_closed | mesh::link | The link is gone. | answered: an error to the local caller (nothing is sent) | NEW
link_datagram_congested | mesh::link | The interface or action queue has no room now. | answered: an error to the local caller (nothing is sent) | NEW
link_datagram_too_large | mesh::link | Over . | answered: an error to the local caller (nothing is sent) | NEW
link_datagram_unsupported | mesh::link | The layer carries no datagrams. | answered: an error to the local caller (nothing is sent) | NEW
link_dial_timeout | mesh::link | The dial did not complete in time. | answered: an error to the local caller (nothing is sent) | NEW
link_layer_failure | mesh::link | The layer failed underneath: the text is for logs, not for matching. | answered: an error to the local caller (nothing is sent) | NEW
link_message_too_large | mesh::link | A message over . | answered: an error to the local caller (nothing is sent) | NEW
link_partitioned | mesh::link | The route to the destination is partitioned. | answered: an error to the local caller (nothing is sent) | NEW
link_send_stalled | mesh::link | The link stopped taking a fragment for too long. | answered: an error to the local caller (nothing is sent) | NEW
link_unreachable | mesh::link | No such destination is known. | answered: an error to the local caller (nothing is sent) | NEW

## mesh::mailbox

mesh_mail_ack_unknown | mesh::mailbox | A SealedAck named an id nobody here is waiting on. | silent | NEW
mesh_mail_delivered | mesh::mailbox | An envelope was handed to the host. | answered: SealedAck Delivered/Held (a count of a normal event) | NEW
mesh_mail_drained | mesh::mailbox | A held envelope was removed because a peer acknowledged it Delivered. | answered: SealedAck Delivered/Held (a count of a normal event) | NEW
mesh_mail_duplicate | mesh::mailbox | An envelope with an id already seen arrived. | answered: SealedAck with the earlier status | NEW
mesh_mail_expired | mesh::mailbox | A held envelope reached its end of life and was dropped. | silent | NEW
mesh_mail_forwarded | mesh::mailbox | An envelope was passed on to a peer that answers for its recipient. | answered: SealedAck Delivered/Held (a count of a normal event) | NEW
mesh_mail_full | mesh::mailbox | An envelope was refused: the mailbox is at its total byte or tracked-recipient bound. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_held | mesh::mailbox | An envelope was put in the mailbox. | answered: SealedAck Delivered/Held (a count of a normal event) | NEW
mesh_mail_hops_exhausted | mesh::mailbox | An envelope was refused: it is at the hop limit and its recipient is not local. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_outstanding_full | mesh::mailbox | A send was refused: too many envelopes are awaiting an ack. | silent | NEW
mesh_mail_rate_limited | mesh::mailbox | An envelope was refused: this link sent too many in one window. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_recipient_full | mesh::mailbox | An envelope was refused: its recipient's mailbox is at its count or byte bound. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_recipient_two_links | mesh::mailbox | Two attributed links both claim the same recipient. | silent | NEW
mesh_mail_recipients_truncated | mesh::mailbox | A list of recipient ids was cut to MAX_RECIPIENTS_PER_FRAME. | silent | NEW
mesh_mail_refused | mesh::mailbox | An envelope was refused: no route and this node does not hold. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_room_body_from_stranger | mesh::mailbox | A RoomBody arrived from a stranger link and was refused. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_room_body_no_route | mesh::mailbox | A RoomBody had no peer to go to, and is never held. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_send_duplicate | mesh::mailbox | A send was ignored: its id is already awaiting an ack. | silent | NEW
mesh_mail_send_invalid | mesh::mailbox | A send was refused: its ttl or bytes are out of range. | silent | NEW
mesh_mail_stranger_hops | mesh::mailbox | A stranger link sent an envelope that had already taken a hop. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_stranger_rate | mesh::mailbox | A stranger's link sent too many envelopes, on its own or with the others. | answered: SealedAck Refused (a stranger too: #1056 owes silence) | NEW
mesh_mail_stranger_recipients | mesh::mailbox | A stranger link sent a SealedRecipients, which is ignored. | silent | NEW
mesh_mail_unattributed_link | mesh::mailbox | A frame arrived on a link that is not attributed. | silent | NEW
mesh_mail_unexpected_frame | mesh::mailbox | A frame kind this core does not handle arrived. | silent | NEW

## mesh::node

mesh_node_answer_too_large | mesh::node | a handler's answer broke a frame limit and was replaced. | silent | NEW
mesh_node_dial_failed | mesh::node | a dial failed. | silent | NEW
mesh_node_events_taken | mesh::node | The link layer's events were already taken. | answered: an error to the local caller | NEW
mesh_node_link_dropped | mesh::node | a link was handed up and dropped because the node is shutting down. | silent | NEW
mesh_node_no_link | mesh::node | No keyed link to the target came up in time. | answered: an error to the local caller | NEW
mesh_node_own_route_missing | mesh::node | No own route is stored under Publish. | answered: an error to the local caller | NEW
mesh_node_repl_backlog | mesh::node | a frame for replication was dropped because its task is behind. | silent | NEW
mesh_node_request_refused | mesh::node | The request could not be built. | answered: an error to the local caller | NEW
mesh_node_response_dropped | mesh::node | a response could not be queued on its link. | silent | NEW
mesh_node_run_links_failed | mesh::node | The per-link task runner ended with an error. | silent | NEW
mesh_node_send_failed | mesh::node | The link refused to carry the request. | answered: an error to the local caller | NEW
mesh_node_shutdown | mesh::node | The node is shutting down. | answered: an error to the local caller | NEW
mesh_node_store | mesh::node | The store failed. | answered: an error to the local caller | NEW
mesh_node_timeout | mesh::node | No response came in time. | answered: an error to the local caller | NEW
own_route_pinned_missing | mesh::node | The own route is pinned but the store holds none (start refused). | silent | NEW

## mesh::pace

pace_blob_full | mesh::pace | The telemetry name of a refused blob offer (the queue is at its bound). | silent | NEW
pace_overflow | mesh::pace | The telemetry name of an overflow drop. | silent | NEW
pace_stale | mesh::pace | The telemetry name of a deadline drop. | silent | NEW

## mesh::peer

mesh_peer_apply_admitted | mesh::peer | The store admitted a row a peer carried. | silent | NEW
mesh_peer_apply_already_held | mesh::peer | The store already held a row a peer carried. | silent | NEW
mesh_peer_apply_held | mesh::peer | The store kept a carried row held (not refused). | silent | NEW
mesh_peer_apply_refused | mesh::peer | The store refused a carried row. | silent | NEW
mesh_peer_backlog | mesh::peer | A link's task is behind: its link is closed. | silent (the link is closed) | NEW
mesh_peer_events_taken | mesh::peer | The link layer's event stream was already taken. | silent | NEW
mesh_peer_handshake_timeout | mesh::peer | A link stayed unkeyed past the handshake timeout. | silent (the link is closed) | NEW
mesh_peer_hello_at_dialled_end | mesh::peer | A plain Hello arrived at the end that was dialled. | silent (the link is closed) | NEW
mesh_peer_hello_unencodable | mesh::peer | This node's own hello set could not be encoded. | silent | NEW
mesh_peer_inbound_backlog | mesh::peer | The inbound frame queue is full: the link is closed. | silent (the link is closed) | NEW
mesh_peer_link_closed | mesh::peer | The link layer closed the link. | silent | NEW
mesh_peer_link_open_malformed | mesh::peer | The link-open frame is not exactly the fixed shape. | silent (the link is closed) | NEW
mesh_peer_link_open_mismatch | mesh::peer | The link-open frame names a dialler other than the link's. | silent (the link is closed) | NEW
mesh_peer_no_destination | mesh::peer | A dialled link whose destination the layer does not know. | silent (the link is closed) | NEW
mesh_peer_no_listener | mesh::peer | A keyed link was ready but nobody was listening for it. | silent | NEW
mesh_peer_no_route_after_hello | mesh::peer | No route for the dialled destination even after the peer's Hello. | silent (the link is closed) | NEW
mesh_peer_not_keyed | mesh::peer | A send on a link that is not keyed yet, or is closed. | silent | NEW
mesh_peer_not_yet_attributed | mesh::peer | A frame refused at the dialling end until the promotion has finished. | silent | NEW
mesh_peer_out_of_order | mesh::peer | A frame arrived in a state that cannot take it. | silent (the link is closed) | NEW
mesh_peer_plain_after_keyed | mesh::peer | A plain (unsealed) frame after the link was keyed. | silent (the link is closed) | NEW
mesh_peer_promoted | mesh::peer | A first-contact link was promoted to mutual. | silent | NEW
mesh_peer_promotion_timeout | mesh::peer | The promotion did not finish in time (dialling end). | silent (the link is closed) | NEW
mesh_peer_route_destination_mismatch | mesh::peer | The route found does not carry the destination dialled. | silent (the link is closed) | NEW
mesh_peer_second_hello | mesh::peer | A second plain Hello on one link. | silent (the link is closed) | NEW
mesh_peer_send_seal_failed | mesh::peer | Sealing an outbound frame failed in a way that closes the link. | silent (the link is closed) | NEW
mesh_peer_store_unavailable | mesh::peer | The store was unavailable for a lookup or a row apply (retried). | silent | NEW
mesh_peer_unattributed_frame | mesh::peer | A frame kind an unattributed link may not send or receive. | silent (the link is closed) | NEW
mesh_peer_unexpected_before_keyed | mesh::peer | A frame other than a plain Hello before the link was keyed. | silent (the link is closed) | NEW
mesh_peer_unexpected_hello | mesh::peer | A sealed Hello where none may be. | silent (the link is closed) | NEW
mesh_peer_unexpected_promotion | mesh::peer | A promotion confirmation that proves possession only. | silent (the link is closed) | NEW

## mesh::replicate

mesh_advertise_rewind | mesh::replicate | the cursor was rewound to re-advertise. | silent | NEW
mesh_advertise_waiting | mesh::replicate | the store said Waiting, so the item entered the retry set. | silent | NEW
mesh_advertise_withheld | mesh::replicate | an advertised-or-not decision was No, so nothing was sent. | silent | NEW
mesh_frame_not_replication | mesh::replicate | a frame that is not part of replication reached the session. | silent | NEW
mesh_have_dropped | mesh::replicate | a Have id was dropped because the backlog bound was hit. | silent | NEW
mesh_miss_received | mesh::replicate | a Miss arrived. | silent | NEW
mesh_row_admitted | mesh::replicate | the store admitted a received row. | silent | NEW
mesh_row_duplicate | mesh::replicate | a Row with the same id and the same bytes as one being applied. | silent | NEW
mesh_row_gave_up | mesh::replicate | the retry cap was reached; the row is given up for this session. | silent | NEW
mesh_row_header_variant | mesh::replicate | a Row with the same id and different bytes; both go to the store. | silent | NEW
mesh_row_held | mesh::replicate | the store kept a received row held. | silent | NEW
mesh_row_refused | mesh::replicate | the store refused a received row for good. | silent | NEW
mesh_row_retry | mesh::replicate | a retryable refusal; the row will be wanted again. | silent | NEW
mesh_row_slow | mesh::replicate | a statement reached max_retries attempts. | silent | NEW
mesh_row_unsolicited | mesh::replicate | a Row arrived that this session had not wanted. | silent | NEW
mesh_row_waiting | mesh::replicate | the store kept nothing and is waiting for something it does not hold. | silent | NEW
mesh_serve_miss | mesh::replicate | ids answered with a Miss frame. | answered: Miss (no reason) | NEW
mesh_serve_overflow | mesh::replicate | a Want id was answered Miss at once because serving was full. | answered: Miss (no reason) | NEW
mesh_serve_too_large | mesh::replicate | a held statement was over the frame limit and was answered Miss. | answered: Miss (no reason) | NEW
mesh_want_timeout_dropped | mesh::replicate | a want timed out twice and was dropped from the session. | silent | NEW
mesh_want_timeout_owed | mesh::replicate | a want timed out twice and is now owed: wanted again with backoff, for as long as the session lives. | silent | NEW
mesh_want_timeout_retry | mesh::replicate | a want timed out and was sent once more. | silent | NEW

## mesh::request

mesh_request_bad_proof | mesh::request | the proof did not verify. | silent | NEW
mesh_request_duplicate_id | mesh::request | a request with this id is already pending. | silent | NEW
mesh_request_key_pending | mesh::request | this verified sender key already has a request pending. | Busy to an attributed peer, silent to a stranger | NEW
mesh_request_not_a_request | mesh::request | the frame was not a Request. | silent | NEW
mesh_request_pending_full | mesh::request | the node already holds the most pending requests it allows. | Busy to an attributed peer, silent to a stranger | NEW
mesh_request_rate_key | mesh::request | the sender's key is over its rate budget. | Busy to an attributed peer, silent to a stranger | NEW
mesh_request_rate_link | mesh::request | the link is over its rate budget. | Busy to an attributed peer, silent to a stranger | NEW

## mesh::seal

seal_already_promoted | mesh::seal | A second re-key: a link is promoted at most once. | silent (the link is closed) | NEW
seal_bad_phase | mesh::seal | A re-key to a phase other than 1. | silent (the link is closed) | NEW
seal_counter_exhausted | mesh::seal | The 64-bit frame counter is exhausted. | silent (the link is closed) | NEW
seal_frame_too_large | mesh::seal | A frame over the seal's size limit. | silent (the link is closed) | NEW
seal_open_failed | mesh::seal | The tag does not verify (one error for every cause). | silent (the link is closed) | REGISTERED-SPELLING
seal_phase_before_promotion | mesh::seal | A phase-1 frame before this end was re-keyed. | silent (the link is closed) | REGISTERED-SPELLING
seal_plaintext_too_large | mesh::seal | A plaintext over the seal's limit refused at send; the link stays open. | silent | NEW
seal_replayed | mesh::seal | The frame opened but repeats a counter in the window or is older; dropped, the link stays. | silent | NEW
seal_stale_phase | mesh::seal | A frame under the previous phase after it was retired; dropped, the link stays. | silent | REGISTERED-SPELLING
seal_truncated | mesh::seal | The frame is shorter than a header and a tag. | silent (the link is closed) | NEW
seal_unknown_phase | mesh::seal | A phase byte of 2 or more. | silent (the link is closed) | REGISTERED-SPELLING
seal_v1_refused | mesh::seal | A version 0x01 frame, refused after the cut. | silent (the link is closed) | REGISTERED-SPELLING
seal_version_unsupported | mesh::seal | A frame version other than 0x02. | silent (the link is closed) | NEW

## mesh::shape::cell

mesh_shape_cell_malformed | mesh::shape::cell | a cell that must close the link. | silent (the link is closed) | NEW
mesh_shape_control_malformed | mesh::shape::cell | a slot report or referral that must close the link. | silent (the link is closed) | NEW
mesh_shape_offer_malformed | mesh::shape::cell | a negotiation message that must close the link. | silent (the link is closed) | NEW

## mesh::shape::shaper

mesh_shape_beyond_reach | mesh::shape::shaper | A message was refused: it needs more cells than a window's real budget. | silent | NEW
mesh_shape_catch_up_capped | mesh::shape::shaper | A late tick emitted MAX_CATCH_UP_CELLS and left the rest for the next. | silent | NEW
mesh_shape_empty_message | mesh::shape::shaper | A message was refused: it is empty. | silent | NEW
mesh_shape_internal | mesh::shape::shaper | The shaper could not build a cell it should always be able to build. | silent | NEW
mesh_shape_lane_full | mesh::shape::shaper | A message was refused for now: its lane is full. | silent | NEW
mesh_shape_schedule_restarted | mesh::shape::shaper | A stall longer than the window restarted the schedule from now. | silent | NEW
mesh_shape_stopped | mesh::shape::shaper | A message was refused: the shaper is stopped. | silent | NEW
mesh_shape_too_large | mesh::shape::shaper | A message was refused: it is over MAX_SHAPED_MESSAGE. | silent | NEW

## rooms::keys

write_author_has_no_wrap_target | rooms::keys | A write with no wrap target. | answered: an error to the host | REGISTERED-SPELLING
