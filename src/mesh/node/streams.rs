//! Streams at the node: which peer reads them, which link may carry one, and
//! who reads the ones that arrive.
//!
//! # The statement
//!
//! A node of 47.10.0 or older accepts every stream and reads none, and the link
//! layer reports no error. So a stream is opened only to a peer that has said
//! it reads them. It says so with a request of kind
//! [`STREAMS_STATEMENT_KIND`] on the identity link, payload
//! [`STREAMS_STATEMENT_V1`]:
//!
//! - the request says the asker reads streams;
//! - the answer `Ok` with the same payload says the answerer does;
//! - a node that does not know the kind answers `Refused("no_handler")`, the
//!   link stays up, and it is sent frames as before;
//! - a node that does not hold the link attributed yet answers
//!   [`STREAMS_REFUSED_NOT_ATTRIBUTED`], and is asked again.
//!
//! The statement has a budget of its own at the request door
//! ([`STREAMS_PER_KEY_PER_WINDOW`](crate::mesh::request::STREAMS_PER_KEY_PER_WINDOW)):
//! a node sends it by itself on every link, so it never spends what the
//! host's requests may, and they never spend it. A second statement from a
//! key while its first is being answered waits and is asked again; that is
//! counted by name and is no refusal of the peer.
//!
//! Both ends ask. What a peer said holds for every link to it that this node
//! holds attributed then, each until it closes, and for a link that comes up
//! while one it was said on still is.
//!
//! `Carries` cannot say it: only the two ends of a call leg exchange it. For
//! a call it gains the same statement in the bytes after its two numbers.
//!
//! # Which link carries a stream
//!
//! `StreamHub::port_of` gives a link's port only when this node holds the link
//! attributed, the link is not shaped (a shaped link carries cells of one
//! size and nothing else), and the link's peer has said it reads streams.
//!
//! # What arrives
//!
//! Each link has one reader task. It reads what a stream is from the
//! stream's own meta, opened by the seal, and from nothing else:
//!
//! - `CBST`: pieces of one file part, for the blob wire;
//! - `CFRS`: the link's bulk frames, one after another
//!   ([`frames`](crate::mesh::streams::frames)). Each goes to the link's task
//!   as a frame of the Channel does, and under the same rules: on a link of
//!   the media plane only what that plane carries;
//! - anything else is refused unread and counted. The link stays up.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, Semaphore};

use super::{
    link_peer, sleep_unless_quiet, thumbprint_of, IncomingRequest, MeshHandle, RequestHandler,
    Shared, NO_HANDLER,
};
use crate::mesh::frame::{Frame, Status};
use crate::mesh::gauge::Scope;
use crate::mesh::link::LinkHandle;
use crate::mesh::peer::Inbound;
use crate::mesh::streams::frames::{
    FrameReader, FRAME_STREAM_META, TOKEN_FRAME_IN, TOKEN_FRAME_LENGTH,
};
use crate::mesh::streams::{LinkStreams, SealedIn, StreamPort, REFUSED_BUSY, REFUSED_NO_READER};
use crate::mesh::wire::blob::parse_piece_stream_meta;
use crate::store_port::PeerRef;

/// Whether a node reads sealed streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Streams {
    /// It reads them, says so to each peer, and sends a file's pieces as a
    /// stream to a peer that says so too. On a link layer that carries no
    /// streams this is [`Streams::Off`].
    #[default]
    Read,
    /// It answers the streams statement as a node of 47.10.0 does, opens
    /// no stream and refuses each one that arrives.
    Off,
}

pub use crate::mesh::streams::STREAMS_STATEMENT_KIND;
/// The statement, version 1: "I read sealed streams on the links between us
/// that I hold attributed and that are not shaped".
pub const STREAMS_STATEMENT_V1: [u8; 5] = *b"CSTR\x01";
/// The refusal of a node that does not hold the asker's link attributed yet.
/// The asker asks again.
pub const STREAMS_REFUSED_NOT_ATTRIBUTED: &str = "streams_refused_not_attributed";
/// The refusal of a statement version this node does not know.
pub const STREAMS_REFUSED_VERSION: &str = "streams_statement_version";

/// Counted when a peer is first known to read streams.
pub const TOKEN_PEER_READS: &str = "mesh_streams_peer_reads";
/// Counted when a peer answered that it knows no such statement: it is sent
/// frames, as before.
pub const TOKEN_PEER_READS_NONE: &str = "mesh_streams_peer_reads_none";
/// Counted for each statement that got no usable answer; it is asked again.
pub const TOKEN_PROBE_FAILED: &str = "mesh_streams_probe_failed";
/// Counted at a node whose peer's streams statement came while its last was
/// being answered: a wait, not a refusal.
pub const TOKEN_STATEMENT_KEY_PENDING: &str = "mesh_streams_statement_key_pending";
/// Counted for a stream whose own meta names nothing this node reads.
pub const TOKEN_UNKNOWN_KIND: &str = "mesh_stream_unknown_kind";
/// Counted for a piece stream that ran past the end of its part.
pub const TOKEN_PIECES_PAST_END: &str = "mesh_stream_pieces_past_end";

/// Most times the statement is sent on one link.
const PROBE_TRIES: u32 = 5;
/// How long the statement waits for its answer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Streams of one link read at once. More wait in the link's queue, which
/// refuses when it is full.
const READERS_PER_LINK: usize = 16;
/// Frames from a link's streams that wait for the link's task. A reader
/// waits for room, so the stream is not read faster than its frames are used.
const FRAMES_IN_QUEUED: usize = 16;
/// Refusal: a stream of frames carried a frame that is not a bulk frame.
pub const TOKEN_FRAME_KIND: &str = "mesh_stream_frame_kind";
/// Counted when a stream of frames ended inside a frame.
pub const TOKEN_FRAME_CUT: &str = "mesh_stream_frame_cut";

#[derive(Default)]
struct Book {
    /// The port of each link this node holds attributed, with its peer.
    ports: HashMap<LinkHandle, (PeerRef, StreamPort)>,
    /// The links on which each peer said it reads streams.
    said: HashMap<PeerRef, HashSet<LinkHandle>>,
}

/// What the node knows about streams.
#[derive(Default)]
pub(super) struct StreamHub {
    book: Mutex<Book>,
}

impl StreamHub {
    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `peer` said, on `link`, that it reads streams. True the first time.
    /// Every port to that peer is told.
    fn note_reads(&self, peer: &PeerRef, link: LinkHandle) -> bool {
        let mut g = self.book();
        let first = !g.said.contains_key(peer);
        g.said.entry(peer.clone()).or_default().insert(link);
        for (p, port) in g.ports.values() {
            if p == peer {
                port.set_peer_reads();
            }
        }
        first
    }

    /// Whether `peer` has said it reads streams, on a link that is still up.
    #[cfg(test)]
    pub(super) fn peer_reads(&self, peer: &PeerRef) -> bool {
        self.book().said.contains_key(peer)
    }

    /// The port of `link`, if this node holds the link attributed and its
    /// peer has said it reads streams. The caller checks that the link is
    /// not shaped.
    fn port_of(&self, link: LinkHandle) -> Option<StreamPort> {
        let g = self.book();
        let (_, port) = g.ports.get(&link)?;
        // Across a promotion no stream is opened: what would have gone on
        // one goes as frames for that moment.
        port.may_open().then(|| port.clone())
    }

    /// The port of `link` for a kind of stream the peer says apart that it
    /// reads (a call's pictures, said in the call's own word): nothing is
    /// said on it yet.
    fn port_apart(&self, link: LinkHandle) -> Option<StreamPort> {
        let g = self.book();
        g.ports.get(&link).map(|(_, port)| port.apart())
    }

    fn link_up(&self, link: LinkHandle, peer: PeerRef, port: StreamPort) {
        let mut g = self.book();
        if g.said.contains_key(&peer) {
            port.set_peer_reads();
        }
        g.ports.insert(link, (peer, port));
    }

    /// `link` closed: its port goes, and what was said on it no longer holds.
    pub(super) fn link_down(&self, link: LinkHandle) {
        let mut g = self.book();
        g.ports.remove(&link);
        g.said.retain(|_, links| {
            links.remove(&link);
            !links.is_empty()
        });
    }
}

impl Shared {
    /// The key the seal of `link` gives the carrier, where a stream may be
    /// opened there now. For a test outside this module.
    #[cfg(all(test, feature = "transport-reticulum"))]
    pub(crate) fn carrier_key_for_test(&self, link: LinkHandle) -> Option<[u8; 32]> {
        self.stream_port(link).map(|p| p.carrier_key_for_test())
    }

    /// The port that opens sealed streams on `link`, when one may be opened
    /// there: see the module's "Which link carries a stream".
    pub(super) fn stream_port(&self, link: LinkHandle) -> Option<StreamPort> {
        let shaped = self
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&link);
        if shaped {
            return None;
        }
        self.streams.port_of(link)
    }

    /// The port a call opens its pictures' streams on, for an attributed
    /// link that is not shaped. The far end of the leg says in its own word
    /// whether it reads them; until then the port opens nothing.
    pub(super) fn call_stream_port(&self, link: LinkHandle) -> Option<StreamPort> {
        let shaped = self
            .shaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&link);
        if shaped {
            return None;
        }
        self.streams.port_apart(link)
    }
}

/// A link's streams at its task: what the link driver handed up, until the
/// link is attributed; after that, the frames its streams give.
pub(super) struct LinkSide {
    waiting: Option<LinkStreams>,
    frames: Option<(PeerRef, mpsc::Receiver<Frame>)>,
}

impl LinkSide {
    pub(super) fn new(streams: Option<LinkStreams>) -> Self {
        Self {
            waiting: streams,
            frames: None,
        }
    }

    /// The link is attributed: its port is kept, what arrives on it is read,
    /// and on the identity link the peer is asked whether it reads streams.
    pub(super) fn attributed(
        &mut self,
        sh: &Arc<Shared>,
        link: LinkHandle,
        peer: &PeerRef,
        identity: bool,
    ) {
        let Some(LinkStreams { port, inbound }) = self.waiting.take() else {
            return;
        };
        if !sh.read_streams {
            // Dropped with its reader: each stream that arrives is refused.
            return;
        }
        sh.streams.link_up(link, peer.clone(), port);
        let (tx, rx) = mpsc::channel(FRAMES_IN_QUEUED);
        self.frames = Some((peer.clone(), rx));
        sh.spawn(read_streams(
            Arc::clone(sh),
            link,
            peer.clone(),
            inbound,
            tx,
        ));
        if identity {
            sh.spawn(probe(Arc::clone(sh), link));
        }
    }

    /// The next frame a stream of this link gave, as the link's attributed
    /// peer's. Waits for ever on a link that has none.
    async fn next_frame(&mut self) -> Inbound {
        loop {
            match self.frames.as_mut() {
                Some((peer, rx)) => match rx.recv().await {
                    Some(frame) => {
                        return Inbound {
                            peer: Some(peer.clone()),
                            frame,
                        }
                    }
                    None => self.frames = None,
                },
                None => std::future::pending::<()>().await,
            }
        }
    }
}

/// The next frame of a link: from its Channel, or from its streams. `None`
/// when the Channel's side ended, which ends the link's task.
pub(super) async fn next_inbound(
    channel: &mut mpsc::Receiver<Inbound>,
    streams: &mut LinkSide,
) -> Option<Inbound> {
    tokio::select! {
        biased;
        inb = channel.recv() => inb,
        inb = streams.next_frame() => Some(inb),
    }
}

/// Answers the streams statement.
pub(super) struct StatementHandler {
    pub(super) sh: std::sync::Weak<Shared>,
}

#[async_trait]
impl RequestHandler for StatementHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Some(sh) = self.sh.upgrade() else {
            return (Status::Refused(NO_HANDLER.to_owned()), Vec::new());
        };
        if req.payload != STREAMS_STATEMENT_V1 {
            return (
                Status::Refused(STREAMS_REFUSED_VERSION.to_owned()),
                Vec::new(),
            );
        }
        // "I read streams" is said only on a link this node holds attributed:
        // a stream on any other link is refused unread.
        let Some(peer) = req.peer.as_ref() else {
            return (
                Status::Refused(STREAMS_REFUSED_NOT_ATTRIBUTED.to_owned()),
                Vec::new(),
            );
        };
        if sh.streams.note_reads(peer, req.link) {
            sh.rec.count(TOKEN_PEER_READS, Scope::Link(req.link));
        }
        (Status::Ok, STREAMS_STATEMENT_V1.to_vec())
    }
}

/// Send the streams statement on `link` and read the answer.
async fn probe(sh: Arc<Shared>, link: LinkHandle) {
    let Some((peer, dest)) = link_peer(&sh, link) else {
        return;
    };
    let Some(kid) = thumbprint_of(&peer) else {
        return;
    };
    let me = MeshHandle {
        sh: Arc::clone(&sh),
        destination: sh.layer.own_destination(),
    };
    let quiet = sh.life.quiet.subscribe();
    for attempt in 0..PROBE_TRIES {
        // Suspended, or the link is gone: nothing is asked.
        if link_peer(&sh, link).is_none() || sh.life.is_quiet() {
            return;
        }
        match me
            .request_on(
                link,
                dest,
                &kid,
                STREAMS_STATEMENT_KIND,
                STREAMS_STATEMENT_V1.to_vec(),
                PROBE_TIMEOUT,
            )
            .await
        {
            Ok((Status::Ok, body)) if body == STREAMS_STATEMENT_V1 => {
                if sh.streams.note_reads(&peer, link) {
                    sh.rec.count(TOKEN_PEER_READS, Scope::Link(link));
                }
                return;
            }
            // An older node. Final for this link's life.
            // TODO(#1295): `no_handler` is also what marks a peer of the 47
            // line, which keeps its direct path without the carrier key for
            // now (`mesh::direct`, "Peers of the 47 line"). Drop that support
            // once every platform has a release with the refactor out.
            Ok((Status::Refused(name), _))
                if name == NO_HANDLER || name == STREAMS_REFUSED_VERSION =>
            {
                sh.rec.count(TOKEN_PEER_READS_NONE, Scope::Link(link));
                return;
            }
            // Its key is not held yet, the far end has not attributed the
            // link yet, a rate limit: asked again with a growing gap.
            _ => sh.rec.count(TOKEN_PROBE_FAILED, Scope::Link(link)),
        }
        sleep_unless_quiet(Duration::from_secs(1 << attempt), &quiet).await;
    }
}

/// Read the streams that arrive on `link`, at most [`READERS_PER_LINK`] at
/// once, until the link closes.
async fn read_streams(
    sh: Arc<Shared>,
    link: LinkHandle,
    peer: PeerRef,
    mut inbound: mpsc::Receiver<SealedIn>,
    frames: mpsc::Sender<Frame>,
) {
    let readers = Arc::new(Semaphore::new(READERS_PER_LINK));
    while let Some(stream) = inbound.recv().await {
        let Ok(permit) = Arc::clone(&readers).acquire_owned().await else {
            return;
        };
        let (sh2, peer2, frames2) = (Arc::clone(&sh), peer.clone(), frames.clone());
        sh.spawn(async move {
            read_stream(&sh2, link, peer2, stream, frames2).await;
            drop(permit);
        });
    }
    sh.streams.link_down(link);
}

/// Read one stream. What it is, is in its own meta.
async fn read_stream(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: PeerRef,
    stream: SealedIn,
    frames: mpsc::Sender<Frame>,
) {
    if let Some((tag, offset, total)) = parse_piece_stream_meta(stream.meta()) {
        read_pieces(sh, link, peer, stream, tag, offset, total).await;
    } else if crate::call::picture::PictureKey::is_ours(stream.meta()) {
        // A picture of a call: the call wire reads it, in a task of its own,
        // or refuses it by name.
        if let Some(call) = sh.call.get() {
            call.on_picture_stream(link, stream);
        } else {
            sh.rec.refused(TOKEN_UNKNOWN_KIND, Scope::Link(link));
            stream.refuse(REFUSED_NO_READER);
        }
    } else if stream.meta() == FRAME_STREAM_META {
        read_frames(sh, link, stream, frames).await;
    } else {
        sh.rec.refused(TOKEN_UNKNOWN_KIND, Scope::Link(link));
        stream.refuse(REFUSED_NO_READER);
    }
}

/// The bulk frames of a link, one after another. Each goes to the link's
/// task when it is whole: a frame is checked by itself, so a stream that is
/// cut short loses nothing that arrived. A stream that carries anything else
/// is refused from there on, and the link stays up.
async fn read_frames(
    sh: &Arc<Shared>,
    link: LinkHandle,
    mut stream: SealedIn,
    to: mpsc::Sender<Frame>,
) {
    let mut reader = FrameReader::default();
    let refusal = loop {
        let unit = match stream.next().await {
            Ok(Some(unit)) => unit,
            Ok(None) => {
                if reader.pending() > 0 {
                    sh.rec.count(TOKEN_FRAME_CUT, Scope::Link(link));
                }
                return;
            }
            Err(e) => {
                sh.rec.count(e.token(), Scope::Link(link));
                return;
            }
        };
        let Ok(whole) = reader.push(&unit.bytes) else {
            break TOKEN_FRAME_LENGTH;
        };
        let mut bad = None;
        for bytes in whole {
            match Frame::decode(&bytes) {
                Ok(f @ (Frame::Row { .. } | Frame::Sealed { .. } | Frame::Object { .. })) => {
                    sh.rec.count(TOKEN_FRAME_IN, Scope::Link(link));
                    if to.send(f).await.is_err() {
                        // The link's task is gone.
                        stream.refuse(REFUSED_NO_READER);
                        return;
                    }
                }
                Ok(_) => bad = Some(TOKEN_FRAME_KIND),
                Err(e) => bad = Some(e.token()),
            }
            if bad.is_some() {
                break;
            }
        }
        if let Some(token) = bad {
            break token;
        }
    };
    sh.rec.refused(refusal, Scope::Link(link));
    stream.refuse(REFUSED_NO_READER);
}

/// The pieces of one file part, from `offset` on. Each goes to the blob
/// wire as it opens: a part is whole by its own digest, so a stream that is
/// cut short loses nothing that arrived.
async fn read_pieces(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: PeerRef,
    mut stream: SealedIn,
    tag: u32,
    offset: u32,
    total: u32,
) {
    let Some(blob) = sh.blob.get() else {
        stream.refuse(REFUSED_NO_READER);
        return;
    };
    // Until this stream is over, its want is not asked again at `peer`.
    let _open = blob.stream_open(&peer, tag);
    let mut at = offset;
    loop {
        match stream.next().await {
            Ok(Some(unit)) => {
                if unit.bytes.is_empty() {
                    continue;
                }
                let end = u32::try_from(unit.bytes.len())
                    .ok()
                    .and_then(|n| at.checked_add(n))
                    .filter(|end| *end <= total);
                let Some(end) = end else {
                    sh.rec.refused(TOKEN_PIECES_PAST_END, Scope::Link(link));
                    stream.refuse(REFUSED_NO_READER);
                    return;
                };
                if !blob
                    .on_stream_piece(link, peer.clone(), tag, at, total, unit.bytes)
                    .await
                {
                    stream.refuse(REFUSED_BUSY);
                    return;
                }
                at = end;
            }
            Ok(None) => return,
            Err(e) => {
                sh.rec.count(e.token(), Scope::Link(link));
                return;
            }
        }
    }
}
