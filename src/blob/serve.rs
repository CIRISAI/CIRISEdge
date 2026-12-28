//! The server core: every blob serve on the node.
//!
//! Pure: events in, actions out, no clock, no I/O, every table bounded. A thin
//! driver runs the actions against the store and the pacer and feeds the
//! answers back. The receive path never awaits the store.
//!
//! # Rules
//!
//! - **S1. Ask every time.** Every `(link, tag)` want is asked
//!   `may_serve_blob(peer, row, blob)` before a byte is read, and the answer
//!   covers that one want. Nothing is cached: a withdrawal that lands
//!   mid-chunk takes effect at the next want, the repeat of a live tag
//!   included (`NoChunkServedOutsideItsRowAudience`; the wrong variant
//!   `askonce` asks once per blob and caches).
//! - **S2. Everything but `Yes` is one miss** with one configured retry hint:
//!   `No`, `Waiting`, `Defer`, not found, over the size limit, an offset past
//!   the end, a full queue. A miss carries no reason and no varied hint, so
//!   the wire never says whether the node holds bytes the asker may not have.
//! - **S3. Bounded, never awaited on the receive path.** A want that finds no
//!   slot is missed at once. A blob is read from the store one part at a time
//!   ([`ServeConfig::read_part`]), the next when the last piece of the one
//!   held is offered, so a serve never holds a whole blob. Pieces are cut
//!   lazily from the part held as the pacer's tickets come back. A part the
//!   store no longer has (the blob was cut since the part before), or a blob
//!   whose length changed, ends the serve with the one miss.
//! - **S4. One transfer per tag.** A repeat want of a live `(link, tag)`
//!   replaces it (the asker's resume at an offset after a gap or silence); it
//!   never starts a second transfer. A repeat that finds the tag's ask still
//!   out (nothing answered, nothing read) is that same want: it joins the ask
//!   at its new offset rather than drop it, so a store slower to decide than
//!   the asker's silence rule still serves (CIRISEdge#1125). Once an answer
//!   is taken, a repeat is asked afresh (S1).
//! - **S5. Cancel and link down** drop the serving slot and release its
//!   bytes. Pieces already handed to the pacer go out (at most
//!   `pieces_queued_per_link`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use super::wire::{BlobFrame, BlobWantEntry, MAX_BLOB_LEN};
use super::LinkFacts;
use crate::mesh::frame::RowId;
use crate::mesh::link::LinkHandle;
use crate::store_port::{BlobId, BlobPart, MayServe, PeerRef};

/// A want missed because a table was full.
pub const SERVE_OVERFLOW: &str = "blob_serve_overflow";
/// A want on a link the book was never told is up.
pub const SERVE_LINK_UNKNOWN: &str = "blob_serve_link_unknown";
/// A link not tracked because `max_links` are.
pub const SERVE_LINKS_FULL: &str = "blob_serve_links_full";
/// The store answered `No`.
pub const SERVE_NO: &str = "blob_serve_answered_no";
/// The store answered `Waiting`.
pub const SERVE_WAITING: &str = "blob_serve_answered_waiting";
/// The store answered `Defer`.
pub const SERVE_DEFER: &str = "blob_serve_answered_defer";
/// The store answered `Yes` but holds no bytes now.
pub const SERVE_ABSENT: &str = "blob_serve_absent";
/// The stored length is zero, over the blob limit, or the offset is past it.
pub const SERVE_BAD_RANGE: &str = "blob_serve_bad_range";
/// The bytes read are not the length the store said.
pub const SERVE_LENGTH_CHANGED: &str = "blob_serve_length_changed";
/// An answer or a read for a want that was cancelled meanwhile.
pub const SERVE_STALE: &str = "blob_serve_stale";
/// A `Sent` for a ticket the book does not hold.
pub const SERVE_SENT_UNKNOWN: &str = "blob_serve_sent_unknown";
/// A repeat want replaced a live tag.
pub const SERVE_REPLACED: &str = "blob_serve_replaced";
/// A repeat want of a live tag whose ask was still out joined that ask
/// (CIRISEdge#1125): a holder slow to decide is not restarted by the asker's
/// silence rule.
pub const SERVE_REPEAT_JOINED: &str = "blob_serve_repeat_joined";
/// A serve was dropped because its link closed, one count per serve. Its
/// puller is not answered (the link is gone); it asks again on the link that
/// survives.
pub const SERVE_LINK_CLOSED: &str = "blob_serve_link_closed";

/// The server's limits.
#[derive(Debug, Clone)]
pub struct ServeConfig {
    /// Chunks served at once per link.
    pub per_link_serving: usize,
    /// Chunk bytes held for serving, node-wide.
    pub node_serving_bytes: u64,
    /// The most bytes of one blob read from the store at once, and so the
    /// most one serve holds. The default is the longest blob a store keeps
    /// ([`MAX_BLOB_LEN`]), so any blob is
    /// one read: a store may load the whole blob for each part it is asked
    /// for, and a stored chunk is a little longer than the chunk's own
    /// length. Where a part costs only its own length, a smaller one holds
    /// less.
    pub read_part: u32,
    /// `may_serve_blob` asks out, node-wide.
    pub asks_in_flight: usize,
    /// Wants waiting for an ask slot, node-wide.
    pub queued_wants: usize,
    /// Pieces in the pacer per link.
    pub pieces_queued_per_link: usize,
    /// Pieces in the pacer node-wide.
    pub pieces_queued_node: usize,
    /// The one retry hint every miss carries, in milliseconds.
    pub miss_retry_ms: u32,
    /// Links tracked.
    pub max_links: usize,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            per_link_serving: 4,
            node_serving_bytes: 32 * 1024 * 1024,
            read_part: MAX_BLOB_LEN,
            asks_in_flight: 16,
            queued_wants: 256,
            pieces_queued_per_link: 8,
            pieces_queued_node: 32,
            miss_retry_ms: 2_000,
            max_links: 1_024,
        }
    }
}

/// What the book is told.
#[derive(Debug)]
pub enum ServeIn<'a> {
    /// A `CBWT` arrived on an attributed link.
    Want {
        /// The peer at the other end.
        from: PeerRef,
        /// The link.
        link: LinkHandle,
        /// The row the blobs are named under.
        row: RowId,
        /// The wants.
        wants: &'a [BlobWantEntry],
    },
    /// A `CBCN` arrived.
    Cancel {
        /// The link.
        link: LinkHandle,
        /// The tags to stop.
        tags: &'a [u32],
    },
    /// The store's answer to [`ServeOut::AskMayServe`].
    Answer {
        /// The ask.
        ask: u32,
        /// The answer.
        may: MayServe,
    },
    /// The answer to [`ServeOut::Read`]: the part asked for with the blob's
    /// whole length, or `None` when the blob is not held.
    Read {
        /// The read.
        read: u32,
        /// The part, as stored.
        part: Option<BlobPart>,
    },
    /// The pacer sent (or dropped) a piece offered with this ticket.
    Sent {
        /// The ticket.
        ticket: u64,
    },
    /// A link came up (`Some`, or its facts changed) or went down (`None`).
    Link {
        /// The link.
        link: LinkHandle,
        /// Its facts.
        up: Option<LinkFacts>,
    },
    /// Time passed. The book keeps no timer; this re-pumps pieces.
    Tick,
}

/// What the book asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeOut {
    /// Ask the store `may_serve_blob(peer, row, id)` and feed back an answer.
    AskMayServe {
        /// The ask.
        ask: u32,
        /// The asker.
        peer: PeerRef,
        /// The row naming the blob.
        row: RowId,
        /// The blob.
        id: BlobId,
    },
    /// Read a part of the blob's bytes from the store
    /// (`blob_part(id, from, len)`) and feed it back.
    Read {
        /// The read.
        read: u32,
        /// The blob.
        id: BlobId,
        /// The first byte to read.
        from: u32,
        /// How many bytes, to the blob's end at most.
        len: u32,
    },
    /// Offer a `CBPC` to the pacer as `Class::Blob`; report `Sent` when it goes.
    Offer {
        /// The link.
        link: LinkHandle,
        /// The ticket.
        ticket: u64,
        /// The piece.
        frame: BlobFrame,
    },
    /// Send a `CBMS` as `Class::Control`.
    Send {
        /// The link.
        link: LinkHandle,
        /// The miss.
        frame: BlobFrame,
    },
    /// Count this token.
    Count(&'static str),
}

enum Stage {
    Queued,
    /// An answer or a read is being acted on; nothing is in flight for it.
    Deciding,
    Asking(u32),
    Reading(u32),
    /// The part held, the offset in the blob of its first byte, and the
    /// offset of the next byte to send.
    Active {
        part: Arc<[u8]>,
        at: u32,
        next: u32,
    },
}

struct Serve {
    peer: PeerRef,
    row: RowId,
    id: BlobId,
    /// Where the next read starts: the want's offset, then the end of each
    /// part sent.
    offset: u32,
    /// The blob's stored length, once the store answered.
    total: u32,
    reserved: u64,
    stage: Stage,
}

struct LinkState {
    piece_max: usize,
    serves: BTreeMap<u32, Serve>,
    in_pacer: usize,
    /// The tag last offered a piece, so the next goes to the next tag.
    last_tag: Option<u32>,
}

/// The server core. See the module docs.
pub struct ServeBook {
    cfg: ServeConfig,
    links: HashMap<LinkHandle, LinkState>,
    pending: VecDeque<(LinkHandle, u32)>,
    asks: HashMap<u32, Option<(LinkHandle, u32)>>,
    reads: HashMap<u32, Option<(LinkHandle, u32)>>,
    tickets: HashMap<u64, LinkHandle>,
    reserved: u64,
    node_pieces: usize,
    next_ask: u32,
    next_read: u32,
    next_ticket: u64,
    last_link: Option<u64>,
}

impl ServeBook {
    /// A book with these limits.
    #[must_use]
    pub fn new(cfg: ServeConfig) -> Self {
        Self {
            cfg,
            links: HashMap::new(),
            pending: VecDeque::new(),
            asks: HashMap::new(),
            reads: HashMap::new(),
            tickets: HashMap::new(),
            reserved: 0,
            node_pieces: 0,
            next_ask: 0,
            next_read: 0,
            next_ticket: 0,
            last_link: None,
        }
    }

    /// Chunk bytes held for serving: for each serve the part it holds or has
    /// asked the store for (reserved from the store's answer until the last
    /// piece is offered, the want is cancelled, or the link goes).
    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        self.reserved
    }

    /// Pieces handed to the pacer and not yet reported sent.
    #[must_use]
    pub fn pieces_in_pacer(&self) -> usize {
        self.node_pieces
    }

    /// Pieces in the pacer for `link`.
    #[must_use]
    pub fn link_pieces_in_pacer(&self, link: LinkHandle) -> usize {
        self.links.get(&link).map_or(0, |l| l.in_pacer)
    }

    /// Wants being served or waiting on `link`.
    #[must_use]
    pub fn serving(&self, link: LinkHandle) -> usize {
        self.links.get(&link).map_or(0, |l| l.serves.len())
    }

    /// Wants waiting for an ask slot.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.pending.len()
    }

    /// Feed one input; run the outputs it appends.
    pub fn handle(&mut self, input: ServeIn<'_>, out: &mut Vec<ServeOut>) {
        match input {
            ServeIn::Want {
                from,
                link,
                row,
                wants,
            } => self.want(&from, link, row, wants, out),
            ServeIn::Cancel { link, tags } => {
                for t in tags {
                    self.drop_serve(link, *t);
                }
            }
            ServeIn::Answer { ask, may } => self.answer(ask, &may, out),
            ServeIn::Read { read, part } => self.read(read, part, out),
            ServeIn::Sent { ticket } => match self.tickets.remove(&ticket) {
                Some(link) => {
                    self.node_pieces = self.node_pieces.saturating_sub(1);
                    if let Some(l) = self.links.get_mut(&link) {
                        l.in_pacer = l.in_pacer.saturating_sub(1);
                    }
                }
                None => out.push(ServeOut::Count(SERVE_SENT_UNKNOWN)),
            },
            ServeIn::Link { link, up } => self.link(link, up, out),
            ServeIn::Tick => {}
        }
        self.fill_asks(out);
        self.pump(out);
    }

    fn miss(&self, link: LinkHandle, tags: Vec<u32>, out: &mut Vec<ServeOut>) {
        if tags.is_empty() {
            return;
        }
        out.push(ServeOut::Send {
            link,
            frame: BlobFrame::Miss {
                tags,
                retry_after_ms: self.cfg.miss_retry_ms,
            },
        });
    }

    fn want(
        &mut self,
        from: &PeerRef,
        link: LinkHandle,
        row: RowId,
        wants: &[BlobWantEntry],
        out: &mut Vec<ServeOut>,
    ) {
        if !self.links.contains_key(&link) {
            out.push(ServeOut::Count(SERVE_LINK_UNKNOWN));
            self.miss(link, wants.iter().map(|w| w.tag).collect(), out);
            return;
        }
        let mut missed = Vec::new();
        for w in wants {
            // S4: a repeat of a live tag whose ask is still to be answered is
            // that same want: it keeps the ask, which is answered after the
            // repeat arrived and before any byte is read (S1), and takes the
            // new offset.
            if let Some(s) = self
                .links
                .get_mut(&link)
                .and_then(|l| l.serves.get_mut(&w.tag))
                .filter(|s| {
                    matches!(s.stage, Stage::Queued | Stage::Asking(_))
                        && s.id == w.blob_id
                        && s.row == row
                        && s.peer == *from
                })
            {
                s.offset = w.offset;
                out.push(ServeOut::Count(SERVE_REPEAT_JOINED));
                continue;
            }
            // Any other repeat of a live tag replaces it, and is asked afresh.
            if self
                .links
                .get(&link)
                .is_some_and(|l| l.serves.contains_key(&w.tag))
            {
                self.drop_serve(link, w.tag);
                out.push(ServeOut::Count(SERVE_REPLACED));
            }
            let full = self
                .links
                .get(&link)
                .is_none_or(|l| l.serves.len() >= self.cfg.per_link_serving);
            if full {
                out.push(ServeOut::Count(SERVE_OVERFLOW));
                missed.push(w.tag);
                continue;
            }
            if let Some(l) = self.links.get_mut(&link) {
                l.serves.insert(
                    w.tag,
                    Serve {
                        peer: from.clone(),
                        row,
                        id: w.blob_id,
                        offset: w.offset,
                        total: 0,
                        reserved: 0,
                        stage: Stage::Queued,
                    },
                );
            }
            if self.asks.len() < self.cfg.asks_in_flight {
                self.issue_ask(link, w.tag, out);
            } else if self.pending.len() < self.cfg.queued_wants {
                self.pending.push_back((link, w.tag));
            } else {
                self.drop_serve(link, w.tag);
                out.push(ServeOut::Count(SERVE_OVERFLOW));
                missed.push(w.tag);
            }
        }
        self.miss(link, missed, out);
    }

    fn issue_ask(&mut self, link: LinkHandle, tag: u32, out: &mut Vec<ServeOut>) {
        let ask = self.next_ask;
        self.next_ask = self.next_ask.wrapping_add(1);
        let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.get_mut(&tag))
        else {
            return;
        };
        s.stage = Stage::Asking(ask);
        let (peer, row, id) = (s.peer.clone(), s.row, s.id);
        self.asks.insert(ask, Some((link, tag)));
        out.push(ServeOut::AskMayServe { ask, peer, row, id });
    }

    /// Start queued wants while ask slots are free.
    fn fill_asks(&mut self, out: &mut Vec<ServeOut>) {
        while self.asks.len() < self.cfg.asks_in_flight {
            let Some((link, tag)) = self.pending.pop_front() else {
                break;
            };
            self.issue_ask(link, tag, out);
        }
    }

    /// Drop a serve and release everything it holds.
    fn drop_serve(&mut self, link: LinkHandle, tag: u32) {
        let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.remove(&tag))
        else {
            return;
        };
        self.reserved = self.reserved.saturating_sub(s.reserved);
        match s.stage {
            Stage::Queued => self.pending.retain(|e| *e != (link, tag)),
            Stage::Asking(a) => {
                self.asks.insert(a, None);
            }
            Stage::Reading(r) => {
                self.reads.insert(r, None);
            }
            Stage::Deciding | Stage::Active { .. } => {}
        }
    }

    /// Miss one want and drop it.
    fn miss_one(
        &mut self,
        link: LinkHandle,
        tag: u32,
        token: &'static str,
        out: &mut Vec<ServeOut>,
    ) {
        self.drop_serve(link, tag);
        out.push(ServeOut::Count(token));
        self.miss(link, vec![tag], out);
    }

    fn answer(&mut self, ask: u32, may: &MayServe, out: &mut Vec<ServeOut>) {
        let Some(slot) = self.asks.remove(&ask) else {
            out.push(ServeOut::Count(SERVE_STALE));
            return;
        };
        let Some((link, tag)) = slot else {
            out.push(ServeOut::Count(SERVE_STALE));
            return;
        };
        let live = self
            .links
            .get(&link)
            .and_then(|l| l.serves.get(&tag))
            .is_some_and(|s| matches!(s.stage, Stage::Asking(a) if a == ask));
        if !live {
            out.push(ServeOut::Count(SERVE_STALE));
            return;
        }
        if let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.get_mut(&tag))
        {
            s.stage = Stage::Deciding;
        }
        match may {
            MayServe::No(_) => self.miss_one(link, tag, SERVE_NO, out),
            MayServe::Waiting(_) => self.miss_one(link, tag, SERVE_WAITING, out),
            MayServe::Defer { .. } => self.miss_one(link, tag, SERVE_DEFER, out),
            MayServe::Yes { stored_len } => {
                let offset = self
                    .links
                    .get(&link)
                    .and_then(|l| l.serves.get(&tag))
                    .map_or(0, |s| s.offset);
                let stored_len = *stored_len;
                if stored_len == 0 || stored_len > MAX_BLOB_LEN || offset >= stored_len {
                    self.miss_one(link, tag, SERVE_BAD_RANGE, out);
                    return;
                }
                let len = self.part_len(offset, stored_len);
                if self.reserved + u64::from(len) > self.cfg.node_serving_bytes {
                    self.miss_one(link, tag, SERVE_OVERFLOW, out);
                    return;
                }
                if let Some(s) = self
                    .links
                    .get_mut(&link)
                    .and_then(|l| l.serves.get_mut(&tag))
                {
                    s.total = stored_len;
                }
                self.issue_read(link, tag, out);
            }
        }
    }

    /// The length of the part that starts at `from` in a blob of `total`
    /// bytes: to its end, and at most [`ServeConfig::read_part`] (at least
    /// one byte, so a serve always moves).
    fn part_len(&self, from: u32, total: u32) -> u32 {
        total.saturating_sub(from).min(self.cfg.read_part.max(1))
    }

    /// Ask the store for the part of the serve's blob at its offset, and
    /// hold that part's bytes against the node's limit in place of what the
    /// serve held before.
    fn issue_read(&mut self, link: LinkHandle, tag: u32, out: &mut Vec<ServeOut>) {
        let Some((from, total)) = self
            .links
            .get(&link)
            .and_then(|l| l.serves.get(&tag))
            .map(|s| (s.offset, s.total))
        else {
            return;
        };
        let len = self.part_len(from, total);
        let read = self.next_read;
        self.next_read = self.next_read.wrapping_add(1);
        self.reads.insert(read, Some((link, tag)));
        if let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.get_mut(&tag))
        {
            self.reserved = self.reserved.saturating_sub(s.reserved) + u64::from(len);
            s.reserved = u64::from(len);
            s.stage = Stage::Reading(read);
            out.push(ServeOut::Read {
                read,
                id: s.id,
                from,
                len,
            });
        }
    }

    fn read(&mut self, read: u32, part: Option<BlobPart>, out: &mut Vec<ServeOut>) {
        let Some(Some((link, tag))) = self.reads.remove(&read) else {
            out.push(ServeOut::Count(SERVE_STALE));
            return;
        };
        let asked = self
            .links
            .get(&link)
            .and_then(|l| l.serves.get(&tag))
            .filter(|s| matches!(s.stage, Stage::Reading(r) if r == read))
            .map(|s| (s.reserved, s.total));
        let Some((reserved, total)) = asked else {
            out.push(ServeOut::Count(SERVE_STALE));
            return;
        };
        if let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.get_mut(&tag))
        {
            s.stage = Stage::Deciding;
        }
        // Not held: at the first part, or cut since the part before.
        let Some(part) = part else {
            self.miss_one(link, tag, SERVE_ABSENT, out);
            return;
        };
        // The blob is not the length the store said, or the part is not the
        // one asked for.
        if part.blob_len != u64::from(total) || part.bytes.len() as u64 != reserved {
            self.miss_one(link, tag, SERVE_LENGTH_CHANGED, out);
            return;
        }
        if let Some(s) = self
            .links
            .get_mut(&link)
            .and_then(|l| l.serves.get_mut(&tag))
        {
            let at = s.offset;
            s.stage = Stage::Active {
                part: part.bytes,
                at,
                next: at,
            };
        }
    }

    fn link(&mut self, link: LinkHandle, up: Option<LinkFacts>, out: &mut Vec<ServeOut>) {
        if let Some(f) = up {
            if let Some(l) = self.links.get_mut(&link) {
                l.piece_max = f.piece_max;
            } else if self.links.len() >= self.cfg.max_links {
                out.push(ServeOut::Count(SERVE_LINKS_FULL));
            } else {
                self.links.insert(
                    link,
                    LinkState {
                        piece_max: f.piece_max,
                        serves: BTreeMap::new(),
                        in_pacer: 0,
                        last_tag: None,
                    },
                );
            }
        } else {
            let tags: Vec<u32> = self
                .links
                .get(&link)
                .map(|l| l.serves.keys().copied().collect())
                .unwrap_or_default();
            for t in tags {
                self.drop_serve(link, t);
                out.push(ServeOut::Count(SERVE_LINK_CLOSED));
            }
            if let Some(l) = self.links.remove(&link) {
                self.node_pieces = self.node_pieces.saturating_sub(l.in_pacer);
                self.tickets.retain(|_, h| *h != link);
            }
        }
    }

    /// Cut pieces for active serves while the pacer has room, one link at a
    /// time in turn and one tag at a time in turn.
    fn pump(&mut self, out: &mut Vec<ServeOut>) {
        loop {
            let mut handles: Vec<LinkHandle> = self.links.keys().copied().collect();
            handles.sort_by_key(|h| h.0);
            let start = self
                .last_link
                .map_or(0, |last| handles.partition_point(|h| h.0 <= last));
            let n = handles.len();
            handles.rotate_left(start.min(n));
            let mut progressed = false;
            for h in handles {
                if self.node_pieces >= self.cfg.pieces_queued_node {
                    return;
                }
                if self.offer_one(h, out) {
                    progressed = true;
                    self.last_link = Some(h.0);
                }
            }
            if !progressed {
                return;
            }
        }
    }

    /// Offer the next piece on `link`, if the pacer has room for it and a tag
    /// has bytes to send. True when a piece was offered.
    fn offer_one(&mut self, link: LinkHandle, out: &mut Vec<ServeOut>) -> bool {
        let per_link = self.cfg.pieces_queued_per_link;
        let Some(l) = self.links.get_mut(&link) else {
            return false;
        };
        if l.in_pacer >= per_link {
            return false;
        }
        let after = l.last_tag;
        let active = |s: &Serve| matches!(&s.stage, Stage::Active { .. });
        let tag = l
            .serves
            .iter()
            .filter(|(t, s)| active(s) && after.is_none_or(|a| **t > a))
            .map(|(t, _)| *t)
            .next()
            .or_else(|| {
                l.serves
                    .iter()
                    .filter(|(_, s)| active(s))
                    .map(|(t, _)| *t)
                    .next()
            });
        let Some(tag) = tag else {
            return false;
        };
        l.last_tag = Some(tag);
        let piece_max = l.piece_max;
        let Some(s) = l.serves.get_mut(&tag) else {
            return false;
        };
        let reserved = s.reserved;
        let total = s.total;
        let Stage::Active { part, at, next } = &mut s.stage else {
            return false;
        };
        let from = usize::try_from(next.saturating_sub(*at)).unwrap_or(usize::MAX);
        let take = piece_max.min(part.len().saturating_sub(from));
        let Some(slice) = part.get(from..from + take) else {
            return false;
        };
        let frame = BlobFrame::Piece {
            tag,
            offset: *next,
            total,
            bytes: Arc::from(slice),
        };
        *next += u32::try_from(take).unwrap_or(0);
        let done = *next >= total;
        // The part held is sent and the blob goes on: read the next part.
        let part_sent = !done && from + take >= part.len();
        if part_sent {
            s.offset = *next;
        }
        l.in_pacer += 1;
        self.node_pieces += 1;
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.tickets.insert(ticket, link);
        out.push(ServeOut::Offer {
            link,
            ticket,
            frame,
        });
        if done {
            // The last piece is offered: the bytes are no longer held.
            if let Some(l) = self.links.get_mut(&link) {
                l.serves.remove(&tag);
            }
            self.reserved = self.reserved.saturating_sub(reserved);
        } else if part_sent {
            self.issue_read(link, tag, out);
        }
        true
    }
}

#[cfg(test)]
#[path = "serve/tests.rs"]
mod tests;
