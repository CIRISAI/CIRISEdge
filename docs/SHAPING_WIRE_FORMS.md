# Shaping wire forms

All integers big-endian. Source: `src/mesh/shape/cell.rs` (golden tests in the same file). Control messages (`CSHO`, `CSHR`) are plain sealed Channel messages; `CSHC` and frames ride inside cells.

## Cell (plaintext, sealed whole on Channel)
Exactly `cell_bytes` before the seal, header included; `cell_bytes = min(1400, link part size - 26)`, at least 96, and both ends take the smaller (`book.rs` `cell_for` at 860, `agree`). On the wire it is `cell_bytes + 26`.
- byte 0: type. `0x00` cover, `0x01` data (the discriminator is the FIRST plaintext byte, inside the AEAD).
- byte 1: version `0x01`.
- bytes 2-3: `used`, bytes of segments (0 for cover; nonzero for data; at most cell_bytes-4).
- segments: lane u8 (0 contact, 1 sync), flags u8 (bit0 first, bit1 last; others zero), len u16 (1..), `total` u32 only when first and not last (> first piece, <= 65,600), payload.
- rest: random pad to `cell_bytes` (not checked).
Known answer, 96-byte cell (pad 0xEE): `01010016000300020102010100030000000a0304050102000106eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`
Known answer, cover, 96 bytes: `00010000eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`

## CSHO (20 bytes)
`CSHO`, version 1, kind (0 offer from dialler, 1 answer, 2 refused: from responder), class (0 off, 1 phone-cellular, 2 phone-wifi, 3 home, 4 server, 5 seat), flags (bit0 shaped_only), cell_bytes u16 (96..=1400), bytes_per_s u32 (1..=1,000,000), rho_milli u16 (1..=1000), window_s u32 (1..=86,400). Class off: the four numbers are zero.
Known answer (offer, home, shaped_only, 1400, 2800 B/s, 500, 600 s): `4353484f01000301057800000af001f400000258`

## CSHC (8 bytes)
`CSHC`, version 1, free_slots u8, inbound_dials u16. Sent inside cells on the contact lane.
Known answer (3 slots, 258 dials): `4353484301030102`

## CSHR (at most 96 KiB)
`CSHR`, version 1, count u8 (0..=3); per entry: free_slots u8, inbound_dials u16, n u8 (1..=8), then n times: row_id[32], len u32 (1..=16,384), statement. Entries are dropped whole from the end to fit; never a cut frame.
Known answer (one entry: 2 slots, 772 dials, one row of id 0x09*32, statement 07 08): `435348520101020304010909090909090909090909090909090909090909090909090909090909090909000000020708`

## The bulk statement (CBLK, 5 bytes) and what it unlocks on plane 1
Source: `src/mesh/bulk.rs`. CSHO stays version 1: a 47.0.0 decoder answers any other version, a set reserved flag or a longer message with a malformed refusal and CLOSES the link (`mesh_shape_offer_malformed`), and any unknown message inside a shaped cell closes it too (`mesh_wire_shape_bad_message`), so neither can carry a new statement toward a 47.0.0 peer. The statement travels instead as an ordinary `Request` on the identity link (kind `0x42554c4b`, "BULK"), which every node answers: a node that does not know the kind answers `Refused(no_handler)`, a named decline, and nothing else changes.
- Request payload: `CBLK`, version `0x01`. Known answer: `43424c4b01`.
- Answer: `Ok` with the same five bytes (the node carries replication on plane 1 and will have a session there), or `Refused(no_handler)` (a 47.0.0 node: the pair stays on the identity link as before), or `Refused(bulk_statement_version)` (an unknown statement version).
- Sent once per identity link, after the link is released shaped between two OFFERING nodes (neither end shaped-only). Never to a shaped-only end.
- Only after both ends hold the agreement is a plane-1 link used for replication: plane 1 (the media plane) then carries `Have`, `Want`, `Row`, `Miss` and the blob plane's `Blob` frames as well as `Call` frames (version 1 of the statement covers all five; there is no second request for blobs) (a media link before agreement, and with any node that has not agreed, still carries `Call` frames only and refuses the rest by name, `mesh_peer_media_plane_frame`). No new plane value, frame kind or link-open field.
- A row of a bulk family (`chat:*`, `file:{version}`, `stream:head`, `delivery_ack:{stream_id}`), or any row over 64 KiB by its encoded length (the feed item's `size`), is advertised by the plane-1 session when a plane-1 link carrying replication is up, else by the identity session. A file's ROW is a row (kernel 0.6.7, CC 3.1.3.4): it carries its bytes only up to 16 KiB and none above, so it crosses a shaped link at any file size. The BYTES of a file over 16 KiB (by its declared size, the kernel's `plane_bytes`) never cross a shaped link: toward a peer reached only by one (a shaped-only end, or an offering peer with no plane-1 link) a pull of them ends by name (`mesh_shape_file_too_large`). A row over 64 KiB with no plane-1 link is refused `mesh_plane_refused_no_bulk_link`.
- Blob frames: toward a peer without the agreement they stay refused by name at the shaper (`mesh_wire_shape_never_shaped`) as before; with it, the blob plane prefers the plane-1 link, and a shaped link never takes the peer from it.
- Shaped-only ends (the shaped tier carries ROWS ONLY): no bulk statement is sent to one, none is accepted (a received one is answered `Refused(bulk_refused_shaped_only)`, the link stays), no plane-1 link opens, and no blob frame crosses the shaped link at any size (`Carriage::Never`, refused by name `mesh_wire_shape_never_shaped`, or `mesh_blob_on_shaped_link` where the blob plane already knows the link is shaped). The bytes of a file over 16 KiB (`MAX_SHAPED_FILE_BYTES`) toward or from a shaped-only end are refused `mesh_shape_file_too_large` at the shaped-only node where the size is first known (the pull); the file's row crosses as a row. The 64 KiB row frame limit is a separate bound and is unchanged.
