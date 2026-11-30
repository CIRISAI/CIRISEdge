//! Fixtures the pipeline tests share: a room, publishers with their keys and
//! bindings, and bound tables.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    dead_code
)]

use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;

use super::auth::{
    stream_id, Accepted, Bindings, CodecMap, CodecToken, Framing, MemberAnswer, Profile,
    StreamKeyBinding, StreamKind,
};
use super::keys::{stream_key_name, CallKeys, FixedKeys};
use super::send::OwnStream;
use super::types::{MemberIx, RoomRef, StreamId};
use crate::call::auth::ChunkSigner;
use crate::store_port::PeerRef;

pub const ROOM: &str = "room-call";

pub fn room() -> RoomRef {
    Arc::from(ROOM)
}

/// The publisher's federation key, from its seed.
pub fn composite(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32])
}

/// A publisher: its stream, its binding, and its sending state.
pub struct Publisher {
    pub peer: PeerRef,
    pub ix: MemberIx,
    pub seed: u8,
    pub stream: StreamId,
    pub epoch: u64,
    pub chunk_public: [u8; 32],
    pub binding: Vec<u8>,
    pub own: Option<OwnStream>,
}

/// The seed a test room key has.
pub fn room_key_seed(minter: &str, epoch: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in minter.bytes().enumerate().take(24) {
        s[i] = b;
    }
    s[24..].copy_from_slice(&epoch.to_be_bytes());
    s
}

/// A store holding `(minter, epoch)` room keys.
pub fn keys_for(held: &[(&str, u64)]) -> FixedKeys {
    let mut k = FixedKeys::new();
    for (m, e) in held {
        k = k.with_key(
            stream_key_name(&room(), &PeerRef::new(m), *e),
            room_key_seed(m, *e),
        );
    }
    k
}

/// A publisher `name` at member index `ix` with member seed `seed`, publishing a
/// stream from `nonce` at `epoch`, whose stream key comes from `keys`.
pub fn publisher(
    name: &str,
    ix: u16,
    seed: u8,
    nonce: u8,
    epoch: u64,
    framing: Framing,
    keys: &FixedKeys,
) -> Publisher {
    let peer = PeerRef::new(name);
    let nonce = [nonce; 32];
    let stream = stream_id(ROOM, name, &nonce).unwrap();
    let signer = ChunkSigner::from_seed(stream, epoch, &[seed.wrapping_add(100); 32]).unwrap();
    let chunk_public = signer.public();
    let binding = StreamKeyBinding {
        room: room(),
        publisher: peer.clone(),
        join_nonce: nonce,
        stream,
        epoch,
        chunk_key: chunk_public,
        codecs: Some(CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap()),
        replaces: None,
        end: None,
        kind: StreamKind::Media,
        framing,
        profile: Profile::BestEffort,
    }
    .sign(&composite(seed))
    .unwrap();
    let dek = keys
        .stream_dek(&stream_key_name(&room(), &peer, epoch), &stream)
        .unwrap();
    Publisher {
        peer,
        ix: MemberIx(ix),
        seed,
        stream,
        epoch,
        chunk_public,
        binding,
        own: Some(OwnStream::new(stream, epoch, signer, dek, framing)),
    }
}

/// The store's answer for a member.
pub fn answer(p: &Publisher) -> MemberAnswer {
    MemberAnswer::Member {
        ix: p.ix,
        key: Box::new(composite(p.seed).public_key().clone()),
        roster_version: 1,
    }
}

/// Give `table` the publisher's binding, answering the store's question.
pub fn bind(table: &mut Bindings, p: &Publisher) {
    match table.accept(0, 1, &p.binding).unwrap() {
        Accepted::NeedMember { publisher } => {
            let out = table.on_member(&publisher, &answer(p));
            assert!(out.iter().all(Result::is_ok), "{out:?}");
        }
        Accepted::Installed(_) | Accepted::Known(_) => {}
        Accepted::Held => panic!("held"),
    }
}

use super::inner::HopKey;
use super::port::doubles::Wire;
use super::port::{HopLink, HopSent, LinkId, PaceUnit};
use super::recv::LinkRx;
use super::send::SealedUnit;

/// One direction of a hop: the sender's `HopLink` onto a recording wire, with the
/// link layer's own numbering of what it carries.
pub struct Path {
    pub hop: HopLink,
    pub wire: Wire,
    link_seq: u32,
}

impl Path {
    /// A path whose hop key is `[k; 32]` and link id `[k; 16]`.
    pub fn new(k: u8, mtu: usize) -> Self {
        Self {
            hop: HopLink::new(HopKey::from_bytes([k; 32]), [k; 16], 0),
            wire: Wire::new(mtu),
            link_seq: 0,
        }
    }

    /// The receiving end of this path, for a link whose attributed peer is
    /// `peer`.
    pub fn rx(k: u8, peer: MemberIx) -> LinkRx {
        LinkRx::new(peer, HopKey::from_bytes([k; 32]), [k; 16])
    }

    /// Send a sealed unit down this path now.
    pub fn send(&mut self, now_ms: u64, link: LinkId, unit: &SealedUnit) -> HopSent {
        let pace = PaceUnit {
            class: unit.class,
            link,
            bytes: Arc::clone(&unit.bytes),
            wire_bytes: unit.wire_bytes(),
            deadline_ms: Some(unit.deadline_ms),
            lane: super::port::Lane::Datagram,
        };
        self.send_pace(now_ms, &pace)
    }

    /// Send a pace unit down this path now.
    pub fn send_pace(&mut self, now_ms: u64, pace: &PaceUnit) -> HopSent {
        self.hop.send(now_ms, pace, &self.wire).unwrap()
    }

    /// Everything the path carried, numbered as the link layer numbers it.
    pub fn take(&mut self) -> Vec<(u32, Vec<u8>)> {
        let sent: Vec<Vec<u8>> = self.wire.sent.borrow_mut().drain(..).collect();
        sent.into_iter()
            .map(|d| {
                let n = self.link_seq;
                self.link_seq += 1;
                (n, d)
            })
            .collect()
    }
}
