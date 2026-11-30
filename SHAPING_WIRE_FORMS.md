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
