# Known answers for edge 47's wire forms

Minted by edge's code on Verify's primitives and confirmed by the Constitution on 2026-11-29 and
2026-11-30. Each was recomputed independently (a separate HKDF, SHA-256, AES-GCM and hand-built
deterministic CBOR) before it was sent, except where noted.

| File | Form | Label | Status |
|---|---|---|---|
| `chat_body_and_stream_dek.txt` | The chat content key, the sealed body, the stream key | `CEG-chat-key/1`, `CEG-chat-body/1`, `CEG-stream-dek/1` | Final |
| `hop_key.txt` | The outer hop key and nonce | `CIRIS-E1-HOP-SEAL-V1` | Final |
| `pairing_code_link_id_join_proof.txt` | The pairing code, the link id, the join request's proof preimage | `CEG-pairing-code/1`, `CEG-link-id/1`, `CEG-join-proof/1` | Final. Pairing words are capped at 22; the file's five-word answer was recomputed by the implementer only |
| `device_wrap.txt` | A key grant wrapped to a device, 1,180 bytes | `x25519_mlkem768_aes256_gcm_hkdf_sha256` | Layout final. A pinned capture, not a derived vector: Verify's wrap has no deterministic entry point. Edge's test opens it; a true vector comes with Verify's export |
| `hidden_group_address.txt` | A hidden group's address for one node, derived from a room key | `CEG-scope-dest/1` | Proposed; awaiting the Constitution. The Rust test agrees with an independent Python computation; the lead recomputed the first three values |

A wrap to a room key reproduces Verify's own `room_wrap` vector byte for byte and needs no file
here.
