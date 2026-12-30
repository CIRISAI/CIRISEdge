//! Reading a kept stream back ([`super::kept`], [`super::keeper`]).
//!
//! A kept unit is the unit as it was sent, so it is read with the call's own
//! receiving code and no other. The binding table takes each epoch's binding
//! under the publisher's key ([`Bindings::accept`]) and checks each unit's
//! trailer ([`Bindings::check`]). The inner seal is opened with the epoch's
//! stream key ([`open_chunk`]). A framed stream's chunks go through the
//! call's reassembler ([`Reassemblers`]). What the live path adds for a line
//! that loses and delays (the hop seal, the order window, ages) has nothing
//! to do here: a log is in order and nothing in it is late.
//!
//! # What a reader checks
//!
//! - Each unit stands where its epoch and its number put it: the position of
//!   its epoch's unit 0, plus its number.
//! - Each unit carries the signature of the key its epoch's binding names,
//!   and each binding the publisher's.
//! - Each head in the store is the root over the units the store holds, read
//!   from their bytes: [`read_kept`] builds the log again as it reads and
//!   compares at each head's size.
//!
//! The head rows' own signatures are the store's to check when it takes them.
//!
//! # Who reads
//!
//! The store gives a stream's keys to whom they are wrapped to. At first that
//! is the publisher alone.

use std::collections::BTreeMap;

use ciris_crypto::composite::CompositePublicKey;
use thiserror::Error;

use super::auth::{Accepted, Bindings, Framing, MemberAnswer};
use super::fragment::{FrameRefusal, Reassemblers};
use super::inner::StreamDek;
use super::keeper::{KeptError, KeptHead, KeptRead};
use super::kept::{leaf, Log};
use super::keys::{open_chunk, CallKeys};
use super::types::{CodecClass, ReceivedFrame, RoomRef, StreamId};
use super::wire::{parse_chunk, split_opened};
use crate::store_port::PeerRef;

/// How many units one question to the store asks for.
pub const PAGE_UNITS: usize = 256;

/// What the store holds of one epoch of a kept stream.
#[derive(Clone)]
pub struct KeptEpoch {
    /// The epoch.
    pub epoch: u64,
    /// The position of its unit 0 in the stream's log.
    pub first: u64,
    /// The stream's signed binding in it.
    pub binding: Vec<u8>,
    /// Its key, unwrapped for the reader.
    pub key: StreamDek,
}

/// One keeping of a stream: where it begins, and the subtree roots of the log
/// before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSpan {
    /// The position of its first unit.
    pub from: u64,
    /// The roots of the perfect subtrees over the units before it, largest
    /// first.
    pub peaks: Vec<[u8; 32]>,
}

/// Why a kept stream does not read back.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReadError {
    /// The store did not answer.
    #[error("the store: {0}")]
    Store(String),
    /// A binding the store holds is not the publisher's.
    #[error("the binding of epoch {epoch} is refused: {token}")]
    Binding {
        /// The epoch.
        epoch: u64,
        /// Why.
        token: &'static str,
    },
    /// A unit of an epoch the store holds no binding and key of.
    #[error("the unit at {at} is of epoch {epoch}, which the store holds no key of")]
    NoEpoch {
        /// The unit's position.
        at: u64,
        /// Its epoch.
        epoch: u64,
    },
    /// A unit that does not stand where its epoch and number put it.
    #[error("the unit at {at} belongs at {want}")]
    Position {
        /// Where the store has it.
        at: u64,
        /// Where its epoch and number put it.
        want: u64,
    },
    /// A unit of another stream.
    #[error("the unit at {at} is of another stream")]
    OtherStream {
        /// The unit's position.
        at: u64,
    },
    /// A unit that does not parse, does not carry its epoch's signature, or
    /// does not open.
    #[error("the unit at {at} is refused: {token}")]
    Unit {
        /// The unit's position.
        at: u64,
        /// Why.
        token: &'static str,
    },
    /// A span whose subtree roots do not fit where it begins.
    #[error("the keeping from {from} names roots that are not a log of that size")]
    Span {
        /// Where the span begins.
        from: u64,
    },
    /// A head that is not the root over the stored units.
    #[error("the head at {tree_size} is not over the stored units")]
    Head {
        /// The head's size.
        tree_size: u64,
    },
    /// A head at a size the stored units do not reach.
    #[error("the head at {tree_size} covers units the store does not hold")]
    HeadUncovered {
        /// The head's size.
        tree_size: u64,
    },
}

impl ReadError {
    /// A stable lowercase token for telemetry.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Store(_) => "call_kept_read_store",
            Self::Binding { token, .. } | Self::Unit { token, .. } => token,
            Self::NoEpoch { .. } => "call_kept_read_no_epoch",
            Self::Position { .. } => "call_kept_read_position",
            Self::OtherStream { .. } => "call_kept_read_other_stream",
            Self::Span { .. } => "call_kept_read_span",
            Self::Head { .. } => "call_kept_read_head",
            Self::HeadUncovered { .. } => "call_kept_read_head_uncovered",
        }
    }
}

impl From<KeptError> for ReadError {
    fn from(e: KeptError) -> Self {
        Self::Store(e.to_string())
    }
}

/// The keys of the epochs the store gave.
#[derive(Default)]
struct StoredKeys(BTreeMap<u64, StreamDek>);

impl CallKeys for StoredKeys {
    fn stream_dek(&self, epoch: u64, _stream: &StreamId) -> Option<StreamDek> {
        self.0.get(&epoch).cloned()
    }
}

/// One epoch as the reader holds it.
struct Epoch {
    first: u64,
    binding: Vec<u8>,
    /// Its binding passed, under the publisher's key.
    bound: bool,
}

/// What one unit came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Read {
    /// A whole frame, when this unit completed one: a sound, or a picture.
    pub frame: Option<ReceivedFrame>,
    /// Frames dropped on the way, by name: a picture whose other chunks were
    /// not kept.
    pub refused: Vec<&'static str>,
}

/// The reader of one kept stream.
pub struct Reader {
    stream: StreamId,
    publisher: PeerRef,
    bindings: Bindings,
    keys: StoredKeys,
    epochs: BTreeMap<u64, Epoch>,
    frames: Reassemblers,
}

impl Reader {
    /// A reader of `stream`, which `publisher` published in `room`, signing
    /// its bindings with `key`.
    #[must_use]
    pub fn new(
        room: RoomRef,
        stream: StreamId,
        publisher: PeerRef,
        key: &CompositePublicKey,
    ) -> Self {
        let mut bindings = Bindings::new(room);
        // The one member this table knows: the publisher.
        bindings.on_member(
            &publisher,
            &MemberAnswer::Member {
                ix: 0,
                key: Box::new(key.clone()),
                roster_version: 0,
            },
        );
        Self {
            stream,
            publisher,
            bindings,
            keys: StoredKeys::default(),
            epochs: BTreeMap::new(),
            frames: Reassemblers::new(),
        }
    }

    /// An epoch the store holds. Its binding is judged when its first unit is
    /// read, as the live table judges it before the epoch's first chunk.
    pub fn epoch(&mut self, e: KeptEpoch) {
        self.keys.0.insert(e.epoch, e.key);
        self.epochs.insert(
            e.epoch,
            Epoch {
                first: e.first,
                binding: e.binding,
                bound: false,
            },
        );
    }

    /// Read the unit the store has at position `at`.
    pub fn unit(&mut self, at: u64, unit: &[u8]) -> Result<Read, ReadError> {
        let refuse = |token| ReadError::Unit { at, token };
        let chunk = parse_chunk(unit).map_err(|e| refuse(e.token()))?;
        let h = chunk.header;
        if h.stream != self.stream {
            return Err(ReadError::OtherStream { at });
        }
        let Some(epoch) = self.epochs.get_mut(&h.epoch) else {
            return Err(ReadError::NoEpoch { at, epoch: h.epoch });
        };
        let want = epoch.first.saturating_add(h.seq);
        if want != at {
            return Err(ReadError::Position { at, want });
        }
        if !epoch.bound {
            let refused = |token| ReadError::Binding {
                epoch: h.epoch,
                token,
            };
            match self.bindings.accept(0, 0, &epoch.binding) {
                Ok(Accepted::Installed(b) | Accepted::Known(b))
                    if b.stream == h.stream && b.epoch == h.epoch => {}
                Ok(_) => return Err(refused("call_kept_read_binding_other")),
                Err(e) => return Err(refused(e.token())),
            }
            epoch.bound = true;
        }
        // The trailer: the signature of the key the epoch's binding names.
        let verdict = self
            .bindings
            .check(&h, chunk.sealed)
            .map_err(|e| refuse(e.token()))?;
        let Some((ciphertext, _)) = split_opened(chunk.sealed) else {
            return Err(refuse("av_chunk_too_short"));
        };
        let opened = open_chunk(&self.keys, h.stream, h.epoch, h.seq, ciphertext)
            .map_err(|e| refuse(e.token()))?;
        let framed = verdict.framing == Framing::Fragments && h.codec != CodecClass::Opaque;
        let done = self.frames.push(
            ReceivedFrame {
                publisher: self.publisher.clone(),
                stream: h.stream,
                epoch: h.epoch,
                chunk_seq: h.seq,
                codec: h.codec,
                layer: h.layer,
                source_ms: verdict.source_ms,
                frame_seq: None,
                last: opened.last,
                bytes: opened.plaintext,
            },
            framed,
        );
        Ok(Read {
            frame: done.frame,
            refused: done.refused.into_iter().map(FrameRefusal::token).collect(),
        })
    }
}

/// What reading a kept stream came to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReadSummary {
    /// Units read.
    pub units: u64,
    /// Whole frames given.
    pub frames: u64,
    /// Heads compared with the stored units.
    pub heads: u64,
    /// The stream is sealed: a head says it ended, and where.
    pub sealed: Option<u64>,
    /// Units read that no head covers: those past the last head of their
    /// keeping. Each carries its own signature; no head says they are all
    /// there. A node that stopped in the call leaves such units until it
    /// starts again ([`super::keeper::close_unheaded`]).
    pub past_heads: u64,
    /// Frames dropped on the way, by name.
    pub refused: BTreeMap<&'static str, u64>,
}

/// Read what `store` holds of `stream` from its first kept unit to its last,
/// in the log's order, giving each whole frame to `each`. Every head the
/// store holds is compared with the units as they are read; the first unit or
/// head that does not hold ends the reading with its error.
pub async fn read_kept(
    store: &dyn KeptRead,
    mut reader: Reader,
    mut each: impl FnMut(ReceivedFrame) + Send,
) -> Result<ReadSummary, ReadError> {
    let stream = reader.stream;
    for e in store.epochs(stream).await? {
        reader.epoch(e);
    }
    let spans = store.spans(stream).await?;
    let heads = store.heads(stream).await?;
    let mut checked = vec![false; heads.len()];
    let mut sum = ReadSummary::default();
    for (i, span) in spans.iter().enumerate() {
        let Some(mut log) = Log::resume(span.from, span.peaks.clone()) else {
            return Err(ReadError::Span { from: span.from });
        };
        // Where the next keeping begins: this one's units end before it.
        let limit = spans.get(i + 1).map(|s| s.from);
        compare(&heads, &mut checked, &log)?;
        let mut at = span.from;
        // Units of this keeping since the last head that covers them.
        let mut since_head = 0;
        'span: loop {
            let page = store.units(stream, at, PAGE_UNITS).await?;
            if page.is_empty() {
                break;
            }
            for u in &page {
                // A unit further on belongs to a later keeping: this one
                // ended where the keeper was handed no more.
                if u.at != at || limit.is_some_and(|l| u.at >= l) {
                    break 'span;
                }
                let read = reader.unit(u.at, &u.bytes)?;
                log.push(&leaf(&u.bytes));
                at += 1;
                sum.units += 1;
                for token in read.refused {
                    *sum.refused.entry(token).or_default() += 1;
                }
                if let Some(frame) = read.frame {
                    sum.frames += 1;
                    each(frame);
                }
                since_head += 1;
                if compare(&heads, &mut checked, &log)? {
                    since_head = 0;
                }
            }
        }
        sum.past_heads += since_head;
    }
    if let Some(i) = checked.iter().position(|c| !c) {
        let tree_size = heads.get(i).map_or(0, |h| h.tree_size);
        return Err(ReadError::HeadUncovered { tree_size });
    }
    sum.heads = heads.len() as u64;
    sum.sealed = heads.iter().find(|h| h.sealed).map(|h| h.tree_size);
    Ok(sum)
}

/// Each head at the log's size is the log's root. Whether there is one.
fn compare(heads: &[KeptHead], checked: &mut [bool], log: &Log) -> Result<bool, ReadError> {
    let mut any = false;
    for (head, done) in heads.iter().zip(checked.iter_mut()) {
        if head.tree_size != log.size() {
            continue;
        }
        if log.root() != Some(head.root) {
            return Err(ReadError::Head {
                tree_size: head.tree_size,
            });
        }
        *done = true;
        any = true;
    }
    Ok(any)
}
