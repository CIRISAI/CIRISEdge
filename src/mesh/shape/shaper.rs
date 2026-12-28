//! The per-link shaper: a pure core that decides when a cell leaves and what
//! it carries.
//!
//! Events go in, actions come out, time is passed in, and every queue is
//! bounded. The core does no I/O. The caller seals each `EmitCell` on the
//! channel lane and sends it, opens each inbound cell and feeds it back, and
//! calls `Tick` at or after each `WakeAt`.
//!
//! What the schedule is. Cells leave at times that are the previous time plus
//! a fresh exponential gap of mean `1 / lambda`, where `lambda` is the agreed
//! bytes per second over the cell size. The gaps come from a seeded generator
//! held in the struct, so a test with a fixed seed is deterministic and a
//! fleet seeded from the operating system does not emit in step. What is
//! queued never moves the next time: padding, the only other thing that draws
//! random bytes, has its own generator (the same key on another stream), so a
//! cell that carries more or less cannot shift the gap sequence.
//!
//! What a cell carries. At each time, if the real-cell budget for the window
//! has room and a message waits, the cell carries real segments; otherwise it
//! is a cover cell. Both are the same length, so only someone who can open the
//! seal can tell them apart.
//!
//! Two lanes. The contact lane goes first, but after `CONTACT_RUN_MAX` cells
//! in a row that carried contact and no sync, a cell goes sync first while
//! sync has anything waiting, so contact can take at most three cells in four.
//! And the sync lane never spends the last of a window's budget: it leaves
//! `Agreement::contact_reserve` cells, so a message that comes after a long
//! sync leaves in the next cells and not when the window has rolled.
//!
//! A row waits once. A row that is still queued when it is asked for again is
//! not queued a second time (`ShaperEvent::EnqueueRow`): while the budget is
//! spent the peer hears nothing, asks again and again, and the copies used to
//! take half of the next window.
//!
//! Back-pressure. A full lane refuses the new message by name and keeps what
//! it holds; the caller waits for room and tries again. A message that is too
//! big for the link, or that needs more cells than a window's budget, is
//! refused for good.
//!
//! Real-idle. `last_real_ms` moves only on a cell that carried real bytes, in
//! either direction. Cover renews nothing.
//!
//! What the wiring needs from this core, in short: seal each `EmitCell` on one
//! lane, open each inbound cell into `Cell`, stop on `Close`, and treat
//! `Refuse` with `mesh_shape_lane_full` as retry after `room` grows. The
//! module's tests are the specification.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::cell::{cell_capacity, Reassembler, Segment, ShapedCell};
use super::{
    BudgetClass, CellLane, CONTACT_RESERVE_CELLS, CONTACT_RESERVE_SHARE, CONTACT_RUN_MAX,
    DEFAULT_RHO_MILLI, MAX_SHAPED_MESSAGE, MIN_CELL_BYTES, SHAPED_CELL_BYTES,
};

/// The smallest a lane queue may be, in bytes.
pub const MIN_LANE_QUEUE_BYTES: usize = 64 * 1024;
/// Most cells one `Tick` emits when it is late. The rest follow on the next
/// tick, which is asked for at once.
pub const MAX_CATCH_UP_CELLS: usize = 256;

/// A message was refused: it is over `MAX_SHAPED_MESSAGE`.
pub const TOKEN_TOO_LARGE: &str = "mesh_shape_too_large";
/// A message was refused: it needs more cells than a window's real budget.
pub const TOKEN_BEYOND_REACH: &str = "mesh_shape_beyond_reach";
/// A message was refused for now: its lane is full. Retryable.
pub const TOKEN_LANE_FULL: &str = "mesh_shape_lane_full";
/// A message was refused: it is empty.
pub const TOKEN_EMPTY: &str = "mesh_shape_empty_message";
/// A message was refused: the shaper is stopped.
pub const TOKEN_STOPPED: &str = "mesh_shape_stopped";
/// A stall longer than the window restarted the schedule from now.
pub const TOKEN_RESTARTED: &str = "mesh_shape_schedule_restarted";
/// A late tick emitted `MAX_CATCH_UP_CELLS` and left the rest for the next.
pub const TOKEN_CATCH_UP_CAPPED: &str = "mesh_shape_catch_up_capped";
/// The shaper could not build a cell it should always be able to build.
pub const TOKEN_INTERNAL: &str = "mesh_shape_internal";
/// Count: a row was asked for again while its first copy still waited in the
/// link's queue; it was not queued twice.
pub const TOKEN_ROW_STILL_QUEUED: &str = "mesh_shape_row_still_queued";

/// What two ends agreed for a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreement {
    /// The class the link runs at.
    pub class: BudgetClass,
    /// The cell size in bytes before the seal.
    pub cell_bytes: u16,
    /// The agreed bytes per second.
    pub bytes_per_s: u32,
    /// The share of cells that may be real, in thousandths.
    pub rho_milli: u16,
    /// The budget window, in milliseconds.
    pub window_ms: u64,
}

impl Agreement {
    /// The agreement a class gives by itself at `cell_bytes`.
    pub fn for_class(class: BudgetClass, cell_bytes: u16) -> Self {
        Self {
            class,
            cell_bytes,
            bytes_per_s: class.default_bytes_per_s(),
            rho_milli: DEFAULT_RHO_MILLI,
            window_ms: u64::from(class.default_window_s()).saturating_mul(1000),
        }
    }

    /// Cells per second.
    #[allow(clippy::cast_precision_loss)]
    pub fn lambda(&self) -> f64 {
        f64::from(self.bytes_per_s) / f64::from(self.cell_bytes.max(1))
    }

    /// Most real cells in one window: `ceil(rho * lambda * W)`, at least 1.
    pub fn reach_cells(&self) -> u32 {
        let num = u128::from(self.rho_milli)
            .saturating_mul(u128::from(self.bytes_per_s))
            .saturating_mul(u128::from(self.window_ms));
        let den = 1000u128
            .saturating_mul(u128::from(self.cell_bytes.max(1)))
            .saturating_mul(1000);
        let cells = num.div_ceil(den.max(1)).max(1);
        u32::try_from(cells).unwrap_or(u32::MAX)
    }

    /// Cells of the budget the sync lane leaves to the contact lane.
    pub fn contact_reserve(&self) -> u32 {
        CONTACT_RESERVE_CELLS.min(self.reach_cells() / CONTACT_RESERVE_SHARE)
    }

    /// The mean gap between cells, in milliseconds, at least 1.
    pub fn mean_gap_ms(&self) -> u64 {
        let bps = u64::from(self.bytes_per_s).max(1);
        (u64::from(self.cell_bytes).saturating_mul(1000) / bps).max(1)
    }

    /// Message bytes one cell carries when it holds one whole message.
    pub fn body_capacity(&self) -> usize {
        cell_capacity(self.cell_bytes).saturating_sub(4)
    }

    /// The most bytes a lane queue holds: `max(reach * body, 64 KiB)`.
    pub fn lane_queue_bytes(&self) -> usize {
        let reach = usize::try_from(self.reach_cells()).unwrap_or(usize::MAX);
        reach
            .saturating_mul(self.body_capacity())
            .max(MIN_LANE_QUEUE_BYTES)
    }

    /// True when the cell size is one the codec allows.
    pub fn is_valid(&self) -> bool {
        (MIN_CELL_BYTES..=SHAPED_CELL_BYTES).contains(&self.cell_bytes)
            && self.bytes_per_s > 0
            && self.rho_milli > 0
            && self.window_ms > 0
    }

    /// How many cells a message of `len` bytes needs alone.
    pub fn cells_for(&self, len: usize) -> usize {
        let cap = cell_capacity(self.cell_bytes);
        if len <= cap.saturating_sub(4) {
            return 1;
        }
        // The first piece carries 8 bytes of header, each later piece 4.
        let first = cap.saturating_sub(8).max(1);
        let rest = len.saturating_sub(first);
        1usize.saturating_add(rest.div_ceil(cap.saturating_sub(4).max(1)))
    }
}

/// What a shaper is built from.
#[derive(Debug, Clone, Copy)]
pub struct ShaperConfig {
    /// The agreement for the link.
    pub agreement: Agreement,
    /// The generator seed: from the operating system in production, fixed in
    /// tests.
    pub seed: [u8; 32],
}

/// An input to the shaper.
pub enum ShaperEvent<'a> {
    /// The link is shaped from now on.
    Start {
        /// The time.
        now_ms: u64,
    },
    /// One encoded mesh frame to send.
    Enqueue {
        /// The lane.
        lane: CellLane,
        /// The message.
        message: Vec<u8>,
    },
    /// One encoded row to send, unless the same row still waits in the lane.
    /// Only a row: a repeated status message may say something again on
    /// purpose, and its order matters.
    EnqueueRow {
        /// The lane.
        lane: CellLane,
        /// The message.
        message: Vec<u8>,
    },
    /// Time passed. Call at or after each `WakeAt`.
    Tick {
        /// The time.
        now_ms: u64,
    },
    /// One opened inbound cell.
    Cell {
        /// The cell's plaintext.
        plaintext: &'a [u8],
        /// The time.
        now_ms: u64,
    },
    /// The link is going away.
    Stop,
}

impl fmt::Debug for ShaperEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShaperEvent::Start { now_ms } => {
                f.debug_struct("Start").field("now_ms", now_ms).finish()
            }
            ShaperEvent::Enqueue { lane, message } => f
                .debug_struct("Enqueue")
                .field("lane", lane)
                .field("len", &message.len())
                .finish(),
            ShaperEvent::EnqueueRow { lane, message } => f
                .debug_struct("EnqueueRow")
                .field("lane", lane)
                .field("len", &message.len())
                .finish(),
            ShaperEvent::Tick { now_ms } => f.debug_struct("Tick").field("now_ms", now_ms).finish(),
            ShaperEvent::Cell { plaintext, now_ms } => f
                .debug_struct("Cell")
                .field("len", &plaintext.len())
                .field("now_ms", now_ms)
                .finish(),
            ShaperEvent::Stop => f.write_str("Stop"),
        }
    }
}

/// An output of the shaper.
#[derive(Clone, PartialEq, Eq)]
pub enum ShaperAction {
    /// Seal this cell on the channel lane and send it.
    EmitCell {
        /// Exactly `cell_bytes` bytes.
        plaintext: Vec<u8>,
        /// True when it carries real bytes. Only the caller's logs may care;
        /// nothing on the wire shows it.
        real: bool,
        /// The schedule time of this cell, in microseconds on the caller's
        /// clock. A late tick emits cells whose time is before `now`.
        due_us: u64,
    },
    /// A whole inbound message, ready for `Frame::decode`.
    Deliver {
        /// The message.
        message: Vec<u8>,
    },
    /// An enqueue was refused.
    Refuse {
        /// Why, by token.
        token: &'static str,
    },
    /// Call `Tick` at or after this time.
    WakeAt {
        /// The time.
        now_ms: u64,
    },
    /// An inbound cell broke a rule: close the link.
    Close {
        /// Why, by token.
        token: &'static str,
    },
    /// Add one to a telemetry counter.
    Count {
        /// The counter.
        token: &'static str,
    },
}

impl fmt::Debug for ShaperAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShaperAction::EmitCell {
                plaintext,
                real,
                due_us,
            } => f
                .debug_struct("EmitCell")
                .field("len", &plaintext.len())
                .field("real", real)
                .field("due_us", due_us)
                .finish(),
            ShaperAction::Deliver { message } => f
                .debug_struct("Deliver")
                .field("len", &message.len())
                .finish(),
            ShaperAction::Refuse { token } => {
                f.debug_struct("Refuse").field("token", token).finish()
            }
            ShaperAction::WakeAt { now_ms } => {
                f.debug_struct("WakeAt").field("now_ms", now_ms).finish()
            }
            ShaperAction::Close { token } => f.debug_struct("Close").field("token", token).finish(),
            ShaperAction::Count { token } => f.debug_struct("Count").field("token", token).finish(),
        }
    }
}

#[derive(Default)]
struct LaneQ {
    msgs: VecDeque<Vec<u8>>,
    /// The hash of every row queued by `EnqueueRow`, front first, beside
    /// `msgs`: `None` for any other message.
    rows: VecDeque<Option<u64>>,
    /// How many queued rows have each hash.
    row_set: HashMap<u64, u32>,
    /// Bytes of the head message already sent.
    offset: usize,
    /// Bytes not yet sent, over all messages.
    bytes: usize,
}

impl LaneQ {
    fn is_empty(&self) -> bool {
        self.msgs.is_empty()
    }

    fn push(&mut self, message: Vec<u8>, row: Option<u64>) {
        self.bytes = self.bytes.saturating_add(message.len());
        self.msgs.push_back(message);
        self.rows.push_back(row);
        if let Some(h) = row {
            let n = self.row_set.entry(h).or_insert(0);
            *n = n.saturating_add(1);
        }
    }

    /// The head message has left whole.
    fn drop_head(&mut self) {
        self.msgs.pop_front();
        self.offset = 0;
        if let Some(Some(h)) = self.rows.pop_front() {
            if let Some(n) = self.row_set.get_mut(&h) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.row_set.remove(&h);
                }
            }
        }
    }

    /// Whether this very row waits here. The hash only finds the candidates;
    /// the bytes decide, so no two rows are ever taken for one.
    fn holds_row(&self, hash: u64, message: &[u8]) -> bool {
        self.row_set.contains_key(&hash)
            && self
                .rows
                .iter()
                .zip(&self.msgs)
                .any(|(h, m)| *h == Some(hash) && m.as_slice() == message)
    }

    /// Take the next segment that fits in `space` bytes (header included).
    fn take(&mut self, lane: CellLane, space: usize) -> Option<Segment> {
        let head = self.msgs.front()?;
        let len = head.len();
        let remaining = len.saturating_sub(self.offset);
        let first = self.offset == 0;
        let seg = if first {
            if remaining.saturating_add(4) <= space {
                Segment::whole(lane, head.clone())
            } else {
                if space < 9 {
                    return None;
                }
                let n = space.saturating_sub(8).min(remaining.saturating_sub(1));
                Segment {
                    lane,
                    first: true,
                    last: false,
                    total: u32::try_from(len).ok(),
                    payload: head.get(..n)?.to_vec(),
                }
            }
        } else {
            if space < 5 {
                return None;
            }
            let n = space.saturating_sub(4).min(remaining);
            let end = self.offset.saturating_add(n);
            Segment {
                lane,
                first: false,
                last: n == remaining,
                total: None,
                payload: head.get(self.offset..end)?.to_vec(),
            }
        };
        let sent = seg.payload.len();
        self.bytes = self.bytes.saturating_sub(sent);
        if seg.last {
            self.drop_head();
        } else {
            self.offset = self.offset.saturating_add(sent);
        }
        Some(seg)
    }
}

/// The per-link shaper. See the module docs.
pub struct Shaper {
    agreement: Agreement,
    timer: ChaCha20Rng,
    pad: ChaCha20Rng,
    lanes: [LaneQ; 2],
    reasm: Reassembler,
    /// Schedule times of real cells in the last window, oldest first.
    real_ring: VecDeque<u64>,
    /// The same for the cells that carried sync.
    sync_ring: VecDeque<u64>,
    contact_run: u8,
    /// The next cell's schedule time, microseconds. `None` before `Start`.
    next_due_us: Option<u64>,
    stopped: bool,
    last_real_ms: u64,
    real_out: u64,
    cover_out: u64,
}

impl fmt::Debug for Shaper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shaper")
            .field("class", &self.agreement.class)
            .field("queued", &self.queued())
            .field("emitted", &self.emitted())
            .finish_non_exhaustive()
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn exp_gap_us(rng: &mut ChaCha20Rng, mean_gap_us: f64) -> u64 {
    // u in (0, 1]: never zero, so the logarithm is finite.
    let u = ((rng.next_u64() >> 11) + 1) as f64 / (1u64 << 53) as f64;
    let gap = -u.ln() * mean_gap_us;
    // At least one microsecond keeps due times strictly increasing.
    (gap as u64).max(1)
}

impl Shaper {
    /// A shaper that has not started.
    pub fn new(cfg: ShaperConfig) -> Self {
        let timer = ChaCha20Rng::from_seed(cfg.seed);
        let mut pad = ChaCha20Rng::from_seed(cfg.seed);
        pad.set_stream(1);
        Self {
            agreement: cfg.agreement,
            timer,
            pad,
            lanes: [LaneQ::default(), LaneQ::default()],
            reasm: Reassembler::new(),
            real_ring: VecDeque::new(),
            sync_ring: VecDeque::new(),
            contact_run: 0,
            next_due_us: None,
            stopped: false,
            last_real_ms: 0,
            real_out: 0,
            cover_out: 0,
        }
    }

    /// Bytes free in a lane, for back-pressure.
    pub fn room(&self, lane: CellLane) -> usize {
        self.agreement
            .lane_queue_bytes()
            .saturating_sub(self.lanes.get(lane.index()).map_or(0, |l| l.bytes))
    }

    /// The last time a real cell crossed the link in either direction.
    pub fn last_real_ms(&self) -> u64 {
        self.last_real_ms
    }

    /// Unsent bytes in the contact and sync lanes.
    pub fn queued(&self) -> (usize, usize) {
        (self.lanes[0].bytes, self.lanes[1].bytes)
    }

    /// Cells emitted so far: real, then cover.
    pub fn emitted(&self) -> (u64, u64) {
        (self.real_out, self.cover_out)
    }

    /// The agreement this shaper runs at.
    pub fn agreement(&self) -> &Agreement {
        &self.agreement
    }

    /// Bytes held in inbound reassembly buffers.
    pub fn reassembly_buffered(&self) -> usize {
        self.reasm.buffered()
    }

    /// Feed one event; get the actions to carry out.
    pub fn on(&mut self, ev: ShaperEvent<'_>) -> Vec<ShaperAction> {
        let mut out = Vec::new();
        if self.stopped {
            if matches!(
                ev,
                ShaperEvent::Enqueue { .. } | ShaperEvent::EnqueueRow { .. }
            ) {
                out.push(ShaperAction::Refuse {
                    token: TOKEN_STOPPED,
                });
            }
            return out;
        }
        match ev {
            ShaperEvent::Start { now_ms } => self.on_start(now_ms, &mut out),
            ShaperEvent::Enqueue { lane, message } => {
                self.on_enqueue(lane, message, false, &mut out);
            }
            ShaperEvent::EnqueueRow { lane, message } => {
                self.on_enqueue(lane, message, true, &mut out);
            }
            ShaperEvent::Tick { now_ms } => self.on_tick(now_ms, &mut out),
            ShaperEvent::Cell { plaintext, now_ms } => self.on_cell(plaintext, now_ms, &mut out),
            ShaperEvent::Stop => {
                self.stopped = true;
                self.lanes = [LaneQ::default(), LaneQ::default()];
                self.reasm = Reassembler::new();
                self.real_ring.clear();
                self.sync_ring.clear();
            }
        }
        out
    }

    fn mean_gap_us(&self) -> f64 {
        1_000_000.0 / self.agreement.lambda().max(f64::MIN_POSITIVE)
    }

    fn wake(&self, out: &mut Vec<ShaperAction>) {
        if let Some(due) = self.next_due_us {
            out.push(ShaperAction::WakeAt {
                now_ms: due.div_ceil(1000),
            });
        }
    }

    fn on_start(&mut self, now_ms: u64, out: &mut Vec<ShaperAction>) {
        if self.next_due_us.is_some() {
            return;
        }
        let at_us = now_ms.saturating_mul(1000);
        let mean = self.mean_gap_us();
        let gap = exp_gap_us(&mut self.timer, mean);
        self.next_due_us = Some(at_us.saturating_add(gap));
        self.last_real_ms = now_ms;
        self.wake(out);
    }

    fn on_enqueue(
        &mut self,
        lane: CellLane,
        message: Vec<u8>,
        is_row: bool,
        out: &mut Vec<ShaperAction>,
    ) {
        // The order is fixed: size, reach, then room.
        if message.is_empty() {
            out.push(ShaperAction::Refuse { token: TOKEN_EMPTY });
            return;
        }
        if message.len() > MAX_SHAPED_MESSAGE {
            out.push(ShaperAction::Refuse {
                token: TOKEN_TOO_LARGE,
            });
            return;
        }
        let reach = usize::try_from(self.agreement.reach_cells()).unwrap_or(usize::MAX);
        if self.agreement.cells_for(message.len()) > reach {
            out.push(ShaperAction::Refuse {
                token: TOKEN_BEYOND_REACH,
            });
            return;
        }
        let row = is_row.then(|| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            message.hash(&mut h);
            h.finish()
        });
        // Before the room: a full lane is where the copies pile up.
        if row.is_some_and(|h| {
            self.lanes
                .get(lane.index())
                .is_some_and(|q| q.holds_row(h, &message))
        }) {
            count(out, TOKEN_ROW_STILL_QUEUED);
            return;
        }
        if message.len() > self.room(lane) {
            out.push(ShaperAction::Refuse {
                token: TOKEN_LANE_FULL,
            });
            return;
        }
        if let Some(q) = self.lanes.get_mut(lane.index()) {
            q.push(message, row);
        }
        // The timer is the timer: nothing is scheduled or moved here.
    }

    fn on_tick(&mut self, now_ms: u64, out: &mut Vec<ShaperAction>) {
        let Some(mut due) = self.next_due_us else {
            return;
        };
        let at_us = now_ms.saturating_mul(1000);
        let window_us = self.agreement.window_ms.saturating_mul(1000);
        let mean = self.mean_gap_us();
        if at_us.saturating_sub(due) > window_us {
            // A stall longer than the window: owed cells are forgotten.
            due = at_us.saturating_add(exp_gap_us(&mut self.timer, mean));
            self.next_due_us = Some(due);
            count(out, TOKEN_RESTARTED);
            self.wake(out);
            return;
        }
        let mut emitted = 0usize;
        while due <= at_us {
            if emitted >= MAX_CATCH_UP_CELLS {
                count(out, TOKEN_CATCH_UP_CAPPED);
                break;
            }
            if !self.emit(due, out) {
                return;
            }
            emitted += 1;
            due = due.saturating_add(exp_gap_us(&mut self.timer, mean));
        }
        self.next_due_us = Some(due);
        self.wake(out);
    }

    /// Build and emit the cell for schedule time `due_us`. False if a cell
    /// could not be built, which closes the link.
    fn emit(&mut self, due_us: u64, out: &mut Vec<ShaperAction>) -> bool {
        let window_us = self.agreement.window_ms.saturating_mul(1000);
        for ring in [&mut self.real_ring, &mut self.sync_ring] {
            while ring
                .front()
                .is_some_and(|t| due_us.saturating_sub(*t) >= window_us)
            {
                ring.pop_front();
            }
        }
        let cells = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
        let reach = cells(self.agreement.reach_cells());
        let budget_left = self.real_ring.len() < reach;
        // The sync lane stops short of the contact lane's reserve.
        let sync_reach = reach.saturating_sub(cells(self.agreement.contact_reserve()));
        let sync_may = self.sync_ring.len() < sync_reach && !self.lanes[1].is_empty();
        let (segments, synced) = if budget_left && (sync_may || !self.lanes[0].is_empty()) {
            self.pack(sync_may)
        } else {
            (Vec::new(), false)
        };
        let real = !segments.is_empty();
        let cell = if real {
            ShapedCell::Data(segments)
        } else {
            ShapedCell::Cover
        };
        let Ok(plaintext) = cell.encode(self.agreement.cell_bytes, &mut self.pad) else {
            out.push(ShaperAction::Close {
                token: TOKEN_INTERNAL,
            });
            return false;
        };
        if real {
            self.real_ring.push_back(due_us);
            if synced {
                self.sync_ring.push_back(due_us);
            }
            self.real_out = self.real_out.saturating_add(1);
            self.last_real_ms = self.last_real_ms.max(due_us / 1000);
        } else {
            self.cover_out = self.cover_out.saturating_add(1);
        }
        out.push(ShaperAction::EmitCell {
            plaintext,
            real,
            due_us,
        });
        true
    }

    /// Fill one cell, contact first unless the run bound says sync is due.
    /// `sync_may`: sync waits and its share of the budget has room. Returns
    /// whether the cell carries sync.
    fn pack(&mut self, sync_may: bool) -> (Vec<Segment>, bool) {
        let contact_turn =
            !self.lanes[0].is_empty() && (self.contact_run < CONTACT_RUN_MAX || !sync_may);
        let order = if contact_turn {
            [CellLane::Contact, CellLane::Sync]
        } else {
            [CellLane::Sync, CellLane::Contact]
        };
        let mut space = cell_capacity(self.agreement.cell_bytes);
        let mut segments = Vec::new();
        let mut carried = [false, false];
        for lane in order {
            if lane == CellLane::Sync && !sync_may {
                continue;
            }
            while let Some(seg) = self
                .lanes
                .get_mut(lane.index())
                .and_then(|q| q.take(lane, space))
            {
                space = space.saturating_sub(seg.wire_len());
                carried[lane.index()] = true;
                segments.push(seg);
            }
        }
        if carried[1] {
            self.contact_run = 0;
        } else if carried[0] {
            self.contact_run = self.contact_run.saturating_add(1);
        }
        (segments, carried[1])
    }

    fn on_cell(&mut self, plaintext: &[u8], now_ms: u64, out: &mut Vec<ShaperAction>) {
        let cell = match ShapedCell::decode(plaintext, self.agreement.cell_bytes) {
            Ok(c) => c,
            Err(e) => {
                out.push(ShaperAction::Close { token: e.token() });
                return;
            }
        };
        let ShapedCell::Data(segments) = cell else {
            return;
        };
        for seg in &segments {
            match self.reasm.push(seg) {
                Ok(Some((_, message))) => out.push(ShaperAction::Deliver { message }),
                Ok(None) => {}
                Err(e) => {
                    out.push(ShaperAction::Close { token: e.token() });
                    return;
                }
            }
        }
        self.last_real_ms = self.last_real_ms.max(now_ms);
    }
}

fn count(out: &mut Vec<ShaperAction>, token: &'static str) {
    out.push(ShaperAction::Count { token });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names
)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [0x42; 32];
    const STEP_BOUND: usize = 2_000_000;

    fn cfg(class: BudgetClass, seed: [u8; 32]) -> ShaperConfig {
        ShaperConfig {
            agreement: Agreement::for_class(class, SHAPED_CELL_BYTES),
            seed,
        }
    }

    fn started(class: BudgetClass, seed: [u8; 32]) -> (Shaper, u64) {
        let mut s = Shaper::new(cfg(class, seed));
        let a = s.on(ShaperEvent::Start { now_ms: 0 });
        let wake = wake_of(&a).unwrap();
        (s, wake)
    }

    fn wake_of(a: &[ShaperAction]) -> Option<u64> {
        a.iter().rev().find_map(|x| match x {
            ShaperAction::WakeAt { now_ms } => Some(*now_ms),
            _ => None,
        })
    }

    fn emits(a: &[ShaperAction]) -> Vec<(u64, bool, usize)> {
        a.iter()
            .filter_map(|x| match x {
                ShaperAction::EmitCell {
                    plaintext,
                    real,
                    due_us,
                } => Some((*due_us, *real, plaintext.len())),
                _ => None,
            })
            .collect()
    }

    fn refusals(a: &[ShaperAction]) -> Vec<&'static str> {
        a.iter()
            .filter_map(|x| match x {
                ShaperAction::Refuse { token } => Some(*token),
                _ => None,
            })
            .collect()
    }

    /// Run the clock to `end_ms`, ticking at each wake, calling `before` at
    /// the start of each step with the tick time. Returns every emission.
    fn run<F: FnMut(&mut Shaper, u64)>(
        s: &mut Shaper,
        mut wake: u64,
        end_ms: u64,
        mut before: F,
    ) -> Vec<(u64, bool, usize)> {
        let mut all = Vec::new();
        for _ in 0..STEP_BOUND {
            if wake > end_ms {
                return all;
            }
            before(s, wake);
            let a = s.on(ShaperEvent::Tick { now_ms: wake });
            all.extend(emits(&a));
            wake = wake_of(&a).expect("a started shaper always asks for a wake");
        }
        panic!("run: step bound exceeded before {end_ms} ms");
    }

    fn msg(n: usize, tag: u8) -> Vec<u8> {
        vec![tag; n]
    }

    // ---- property (a) and test 5

    /// Catches a timer that moves with the queue: for one seed the full
    /// sequence of emission times and lengths is the same whether the queues
    /// are empty, hold one small message, are saturated, or are fed in bursts.
    #[test]
    fn the_emission_schedule_does_not_depend_on_what_is_queued() {
        let class = BudgetClass::Home;
        let end = 120_000;
        let (mut empty, w) = started(class, SEED);
        let base = run(&mut empty, w, end, |_, _| {});
        assert!(base.len() > 100, "{}", base.len());

        let (mut one, w) = started(class, SEED);
        one.on(ShaperEvent::Enqueue {
            lane: CellLane::Contact,
            message: msg(10, 1),
        });
        let one_run = run(&mut one, w, end, |_, _| {});

        let (mut sat, w) = started(class, SEED);
        let sat_run = run(&mut sat, w, end, |s, _| {
            for lane in [CellLane::Contact, CellLane::Sync] {
                while s.room(lane) >= 3_000 {
                    s.on(ShaperEvent::Enqueue {
                        lane,
                        message: msg(3_000, 2),
                    });
                }
            }
        });

        let (mut burst, w) = started(class, SEED);
        let mut n = 0u64;
        let burst_run = run(&mut burst, w, end, |s, now| {
            n += 1;
            if now % 7 < 3 {
                for _ in 0..(n % 5) {
                    s.on(ShaperEvent::Enqueue {
                        lane: if n.is_multiple_of(2) {
                            CellLane::Contact
                        } else {
                            CellLane::Sync
                        },
                        message: msg(usize::try_from(100 + n % 900).unwrap(), 3),
                    });
                }
            }
        });

        let times = |v: &Vec<(u64, bool, usize)>| v.iter().map(|e| (e.0, e.2)).collect::<Vec<_>>();
        let t0 = times(&base);
        assert_eq!(times(&one_run), t0, "one small message moved the schedule");
        assert_eq!(times(&sat_run), t0, "a saturated queue moved the schedule");
        assert_eq!(times(&burst_run), t0, "bursts moved the schedule");
        // And real cells did leave in the busy runs.
        assert!(one_run.iter().any(|e| e.1));
        assert!(sat_run.iter().filter(|e| e.1).count() > 10);
        assert!(burst_run.iter().any(|e| e.1));
        // A different seed is a different schedule.
        let (mut other, w) = started(class, [0x43; 32]);
        let other_run = run(&mut other, w, end, |_, _| {});
        assert_ne!(times(&other_run), t0);
    }

    /// Property (b). Catches any cell whose length depends on what it carries.
    #[test]
    fn every_emitted_cell_is_the_same_size_real_or_cover() {
        for class in [
            BudgetClass::PhoneWifi,
            BudgetClass::Home,
            BudgetClass::Server,
        ] {
            let (mut s, w) = started(class, SEED);
            let mut sizes = 0u64;
            let all = run(&mut s, w, 60_000, |s, now| {
                // Messages of many sizes on some steps, so the run has both
                // real cells and cover.
                if now % 5 < 2 {
                    let n = usize::try_from(1 + (now * 37) % 3_000).unwrap();
                    s.on(ShaperEvent::Enqueue {
                        lane: if now % 2 == 0 {
                            CellLane::Contact
                        } else {
                            CellLane::Sync
                        },
                        message: msg(n, 9),
                    });
                    sizes += 1;
                }
            });
            assert!(sizes > 20);
            assert!(all.iter().any(|e| e.1) && all.iter().any(|e| !e.1));
            let want = usize::from(SHAPED_CELL_BYTES);
            assert!(all.iter().all(|e| e.2 == want), "{class:?}");
        }
    }

    // ---- test 6

    /// Test 6. Catches gaps that are not exponential at the class rate:
    /// Kolmogorov-Smirnov against Exp(lambda) at p above 0.01 (the critical
    /// value is 1.6276 / sqrt(n)).
    #[test]
    fn inter_cell_gaps_fit_the_exponential_by_a_ks_test_for_each_class() {
        for class in [
            BudgetClass::PhoneCellular,
            BudgetClass::PhoneWifi,
            BudgetClass::Home,
            BudgetClass::Server,
            BudgetClass::Seat,
        ] {
            let ag = Agreement::for_class(class, SHAPED_CELL_BYTES);
            let (mut s, mut w) = started(class, [0x11; 32]);
            let mut times: Vec<u64> = Vec::new();
            for _ in 0..STEP_BOUND {
                if times.len() > 10_000 {
                    break;
                }
                let a = s.on(ShaperEvent::Tick { now_ms: w });
                times.extend(emits(&a).iter().map(|e| e.0));
                w = wake_of(&a).unwrap();
            }
            assert!(times.len() > 10_000, "{class:?}: step bound");
            let mut gaps: Vec<f64> = times
                .windows(2)
                .map(|p| (p[1] - p[0]) as f64 / 1_000_000.0)
                .collect();
            let n = gaps.len();
            gaps.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let lambda = ag.lambda();
            let mut d = 0.0f64;
            for (i, g) in gaps.iter().enumerate() {
                let cdf = 1.0 - (-lambda * g).exp();
                let lo = i as f64 / n as f64;
                let hi = (i + 1) as f64 / n as f64;
                d = d.max((cdf - lo).abs()).max((hi - cdf).abs());
            }
            let critical = 1.6276 / (n as f64).sqrt();
            assert!(d < critical, "{class:?}: D {d} over {critical}");
            // The mean is the design's: 1 / lambda.
            let mean = gaps.iter().sum::<f64>() / n as f64;
            assert!((mean * lambda - 1.0).abs() < 0.05, "{class:?}: mean {mean}");
        }
    }

    // ---- test 7

    /// Test 7. Catches a late tick that loses the cells it owes, and a stall
    /// longer than the window that does not restart from now (CIRISEdge#905).
    #[test]
    fn a_late_tick_catches_up_and_a_stall_longer_than_the_window_restarts() {
        let class = BudgetClass::Home;
        let (mut a, w) = started(class, SEED);
        let (mut b, _) = started(class, SEED);
        // `a` ticks on time; `b` ticks once, late.
        let on_time = run(&mut a, w, 30_000, |_, _| {});
        let late = b.on(ShaperEvent::Tick { now_ms: 30_000 });
        let caught = emits(&late);
        assert!(caught.len() > 20);
        // The late tick's cells are the on-time cells at the same schedule
        // times, up to its own time.
        let owed: Vec<u64> = on_time
            .iter()
            .map(|e| e.0)
            .filter(|t| *t <= 30_000_000)
            .collect();
        let got: Vec<u64> = caught.iter().map(|e| e.0).collect();
        assert_eq!(got, owed[..got.len()].to_vec());
        assert!(got.iter().all(|t| *t <= 30_000_000));
        // A stall longer than the window (600 s) restarts from now.
        let (mut c, _) = started(class, SEED);
        let now = 600_000 + 5_000;
        let a = c.on(ShaperEvent::Tick { now_ms: now });
        assert!(emits(&a).is_empty());
        assert!(a.contains(&ShaperAction::Count {
            token: TOKEN_RESTARTED
        }));
        let wake = wake_of(&a).unwrap();
        assert!(wake > now && wake < now + 60_000);
        // And it goes on as normal after.
        let after = run(&mut c, wake, now + 20_000, |_, _| {});
        assert!(!after.is_empty());
        // The catch-up burst is bounded.
        let (mut d, _) = started(BudgetClass::Seat, SEED);
        let a = d.on(ShaperEvent::Tick { now_ms: 500_000 });
        assert_eq!(emits(&a).len(), MAX_CATCH_UP_CELLS);
        assert!(a.contains(&ShaperAction::Count {
            token: TOKEN_CATCH_UP_CAPPED
        }));
        assert!(wake_of(&a).unwrap() <= 500_001);
    }

    // ---- test 8

    /// Test 8. Catches a budget that lets more real cells out in any window
    /// than ceil(rho * lambda * W), and cover that does not fill the rest.
    #[test]
    fn no_window_carries_more_than_the_budget_and_cover_fills_the_rest() {
        let mut ag = Agreement::for_class(BudgetClass::Home, SHAPED_CELL_BYTES);
        ag.window_ms = 20_000; // lambda 2/s, rho 0.5: reach 20
        let reach = u64::from(ag.reach_cells());
        assert_eq!(reach, 20);
        let mut s = Shaper::new(ShaperConfig {
            agreement: ag,
            seed: SEED,
        });
        let w = wake_of(&s.on(ShaperEvent::Start { now_ms: 0 })).unwrap();
        let all = run(&mut s, w, 400_000, |s, _| {
            while s.room(CellLane::Sync) >= 1_000 {
                s.on(ShaperEvent::Enqueue {
                    lane: CellLane::Sync,
                    message: msg(1_000, 5),
                });
            }
        });
        let real: Vec<u64> = all.iter().filter(|e| e.1).map(|e| e.0).collect();
        assert!(real.len() > 300);
        let window_us = 20_000_000u64;
        for (i, t) in real.iter().enumerate() {
            let in_window = real[..=i].iter().filter(|u| t - **u < window_us).count() as u64;
            assert!(
                in_window <= reach,
                "{in_window} real cells in a window at {t}"
            );
        }
        // The window is full of real cells and the rest is cover.
        let cover = all.iter().filter(|e| !e.1).count();
        assert!(cover > all.len() / 2 - 20, "{cover} of {}", all.len());
        assert_eq!(s.emitted().0 + s.emitted().1, all.len() as u64);
    }

    // ---- the contact reserve and rows that wait once (TRANSPORT_TIERS_MODEL T5)

    fn row(n: u32) -> Vec<u8> {
        let mut m = msg(4_900, 1);
        m[..4].copy_from_slice(&n.to_le_bytes());
        m
    }

    /// Keep the sync lane full of distinct rows.
    fn sync_hard(s: &mut Shaper, next: &mut u32) {
        while s.room(CellLane::Sync) >= 5_000 {
            *next += 1;
            s.on(ShaperEvent::EnqueueRow {
                lane: CellLane::Sync,
                message: row(*next),
            });
        }
    }

    /// Catches a long sync that spends a window's whole budget, so a message
    /// that comes after it waits until the window rolls: here nearly five
    /// minutes.
    #[test]
    fn a_message_after_a_long_sync_leaves_in_its_own_cells() {
        for class in [
            BudgetClass::PhoneWifi,
            BudgetClass::Home,
            BudgetClass::Server,
            BudgetClass::Seat,
        ] {
            let (mut s, w) = started(class, SEED);
            let mut n = 0;
            // The sync spends its share at the full rate in half a window.
            let all = run(&mut s, w, 320_000, |s, _| sync_hard(s, &mut n));
            let tail = all.iter().rev().take(10);
            assert!(
                tail.clone().all(|e| !e.1),
                "{class:?}: sync is out of budget"
            );
            let sent = s.on(ShaperEvent::Enqueue {
                lane: CellLane::Contact,
                message: msg(4_900, 7),
            });
            assert!(refusals(&sent).is_empty());
            let mut left_at = None;
            let from = s.next_due_us.unwrap() / 1000;
            run(&mut s, from, from + 60_000, |s, now| {
                sync_hard(s, &mut n);
                if left_at.is_none() && s.queued().0 == 0 {
                    left_at = Some(now - from);
                }
            });
            let ms = left_at.unwrap_or_else(|| panic!("{class:?}: the message is still waiting"));
            assert!(ms <= 20_000, "{class:?}: {ms} ms");
        }
    }

    /// Both lanes full: the window's budget holds, and sync stops short of the
    /// contact lane's reserve in every window.
    #[test]
    fn sync_never_spends_the_contact_lanes_reserve() {
        let mut ag = Agreement::for_class(BudgetClass::Home, SHAPED_CELL_BYTES);
        ag.window_ms = 60_000; // lambda 2/s, rho 0.5: budget 60, reserve 12
        assert_eq!((ag.reach_cells(), ag.contact_reserve()), (60, 12));
        for contact_too in [false, true] {
            let mut s = Shaper::new(ShaperConfig {
                agreement: ag,
                seed: SEED,
            });
            let w = wake_of(&s.on(ShaperEvent::Start { now_ms: 0 })).unwrap();
            let mut n = 0;
            let mut most = (0, 0);
            run(&mut s, w, 900_000, |s, _| {
                sync_hard(s, &mut n);
                while contact_too && s.room(CellLane::Contact) >= 5_000 {
                    s.on(ShaperEvent::Enqueue {
                        lane: CellLane::Contact,
                        message: msg(4_900, 7),
                    });
                }
                most = (most.0.max(s.real_ring.len()), most.1.max(s.sync_ring.len()));
            });
            if contact_too {
                assert_eq!(most.0, 60, "the whole budget is used, never more");
                assert!(most.1 <= 48, "{most:?}");
            } else {
                assert_eq!(most, (48, 48), "sync alone stops at its share");
            }
        }
    }

    /// The reserve per class, as the model's T5 states it.
    #[test]
    fn the_contact_reserve_is_as_modelled_for_each_class() {
        let keep = |c| Agreement::for_class(c, SHAPED_CELL_BYTES).contact_reserve();
        assert_eq!(keep(BudgetClass::Seat), 256);
        assert_eq!(keep(BudgetClass::Server), 256);
        assert_eq!(keep(BudgetClass::Home), 120);
        assert_eq!(keep(BudgetClass::PhoneWifi), 60);
        assert_eq!(keep(BudgetClass::PhoneCellular), 90);
        // An agreement of a few cells still syncs.
        let mut tiny = Agreement::for_class(BudgetClass::PhoneCellular, SHAPED_CELL_BYTES);
        tiny.window_ms = 4_000;
        assert_eq!((tiny.reach_cells(), tiny.contact_reserve()), (1, 0));
    }

    /// Catches the copies of one row that pile up while the link says nothing:
    /// the peer asks again, and half of the next window went to rows it had.
    #[test]
    fn a_row_that_still_waits_is_not_queued_twice() {
        let (mut s, w) = started(BudgetClass::Server, SEED);
        let still = |a: &[ShaperAction]| {
            a.iter()
                .filter(|x| matches!(x, ShaperAction::Count { token } if *token == TOKEN_ROW_STILL_QUEUED))
                .count()
        };
        let ask = |s: &mut Shaper, m: Vec<u8>| {
            s.on(ShaperEvent::EnqueueRow {
                lane: CellLane::Sync,
                message: m,
            })
        };
        assert_eq!(still(&ask(&mut s, row(1))), 0);
        assert_eq!(
            still(&ask(&mut s, row(2))),
            0,
            "another row of the same size"
        );
        assert_eq!(s.queued().1, 9_800);
        for _ in 0..5 {
            assert_eq!(still(&ask(&mut s, row(1))), 1);
            assert_eq!(still(&ask(&mut s, row(2))), 1);
        }
        assert_eq!(s.queued().1, 9_800, "each waits once");
        // Half sent is still on its way.
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        assert!(s.queued().1 < 9_800 && s.queued().1 > 4_900);
        assert_eq!(still(&ask(&mut s, row(1))), 1);
        // Once it has left whole, asking again queues it again.
        let w = wake_of(&a).unwrap();
        run(&mut s, w, w + 60_000, |_, _| {});
        assert_eq!(s.queued().1, 0);
        assert_eq!(still(&ask(&mut s, row(1))), 0);
        assert_eq!(s.queued().1, 4_900);
        // A full lane does not refuse a row it already holds.
        let mut n = 100;
        sync_hard(&mut s, &mut n);
        let a = ask(&mut s, row(1));
        assert!(refusals(&a).is_empty() && still(&a) == 1, "{a:?}");
        // Anything that is not a row may repeat on purpose.
        let before = s.queued().0;
        for _ in 0..2 {
            s.on(ShaperEvent::Enqueue {
                lane: CellLane::Contact,
                message: msg(40, 9),
            });
        }
        assert_eq!(s.queued().0, before + 80);
        // A stopped link refuses a row as it refuses any message.
        s.on(ShaperEvent::Stop);
        assert_eq!(refusals(&ask(&mut s, row(3))), vec![TOKEN_STOPPED]);
    }

    // ---- test 9

    /// Test 9. Catches an enqueue that moves the next wake or emits a cell.
    #[test]
    fn enqueueing_a_message_never_changes_when_the_next_cell_leaves() {
        let (mut s, w) = started(BudgetClass::Home, SEED);
        let before = s.next_due_us;
        for lane in [CellLane::Contact, CellLane::Sync] {
            let a = s.on(ShaperEvent::Enqueue {
                lane,
                message: msg(500, 1),
            });
            assert!(a.is_empty(), "{a:?}");
        }
        assert_eq!(s.next_due_us, before);
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        assert_eq!(emits(&a).len(), 1);
        assert!(emits(&a)[0].1);
    }

    // ---- tests 10, 11

    /// Test 10. Catches a contact message that waits behind a full sync lane
    /// for more than one cell.
    #[test]
    fn a_contact_message_waits_at_most_one_cell_behind_a_full_sync_lane() {
        let (mut s, mut w) = started(BudgetClass::Server, SEED);
        while s.room(CellLane::Sync) >= 5_000 {
            s.on(ShaperEvent::Enqueue {
                lane: CellLane::Sync,
                message: msg(5_000, 1),
            });
        }
        // Let a sync message be half sent.
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        w = wake_of(&a).unwrap();
        s.on(ShaperEvent::Enqueue {
            lane: CellLane::Contact,
            message: msg(40, 7),
        });
        let (c0, _) = s.queued();
        assert_eq!(c0, 40);
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        assert_eq!(s.queued().0, 0, "the contact message left in the next cell");
        assert!(emits(&a).iter().all(|e| e.1));
    }

    /// Test 11. Catches a contact flood that starves the sync lane: at least
    /// one real cell in four carries sync.
    #[test]
    fn a_contact_flood_leaves_the_sync_lane_at_least_one_real_cell_in_four() {
        let (mut s, w) = started(BudgetClass::Server, SEED);
        s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(30_000, 2),
        });
        let mut carried_sync = Vec::new();
        let mut now = w;
        for _ in 0..2_000 {
            // Keep contact full of big messages.
            while s.room(CellLane::Contact) >= 1_300 {
                s.on(ShaperEvent::Enqueue {
                    lane: CellLane::Contact,
                    message: msg(1_300, 1),
                });
            }
            let before = s.queued().1;
            let a = s.on(ShaperEvent::Tick { now_ms: now });
            now = wake_of(&a).unwrap();
            for e in emits(&a) {
                if e.1 {
                    carried_sync.push(s.queued().1 < before);
                }
            }
            if s.queued().1 == 0 {
                break;
            }
        }
        assert!(carried_sync.len() > 20, "{}", carried_sync.len());
        assert_eq!(s.queued().1, 0, "the sync message was starved");
        for win in carried_sync.windows(4) {
            assert!(
                win.iter().any(|c| *c),
                "four real cells without sync: {win:?}"
            );
        }
    }

    // ---- test 12

    /// Test 12. Catches a refusal that is not named, a message that is cut
    /// instead of refused, and a full lane that drops what it holds.
    #[test]
    fn an_oversize_or_unreachable_message_is_refused_by_name_and_a_full_lane_is_retryable() {
        let (mut s, w) = started(BudgetClass::Server, SEED);
        let a = s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(MAX_SHAPED_MESSAGE + 1, 1),
        });
        assert_eq!(refusals(&a), vec![TOKEN_TOO_LARGE]);
        let a = s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: Vec::new(),
        });
        assert_eq!(refusals(&a), vec![TOKEN_EMPTY]);
        // At the maximum, a server's window of 1,500 real cells reaches it.
        let a = s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(MAX_SHAPED_MESSAGE, 1),
        });
        assert!(refusals(&a).is_empty());
        // A message of more cells than one window's budget.
        let mut ag = Agreement::for_class(BudgetClass::PhoneCellular, SHAPED_CELL_BYTES);
        ag.window_ms = 10_000; // reach ceil(0.5 * 0.25 * 10) = 2 cells
        assert_eq!(ag.reach_cells(), 2);
        let mut t = Shaper::new(ShaperConfig {
            agreement: ag,
            seed: SEED,
        });
        t.on(ShaperEvent::Start { now_ms: 0 });
        let a = t.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(3_000, 1),
        });
        assert_eq!(refusals(&a), vec![TOKEN_BEYOND_REACH]);
        let a = t.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(2_000, 1),
        });
        assert!(refusals(&a).is_empty());
        // A full lane refuses the new message and keeps the old ones.
        let mut f = Shaper::new(cfg(BudgetClass::Server, SEED));
        f.on(ShaperEvent::Start { now_ms: 0 });
        let cap = f.agreement().lane_queue_bytes();
        let mut held = 0usize;
        loop {
            let a = f.on(ShaperEvent::Enqueue {
                lane: CellLane::Contact,
                message: msg(1_000, 4),
            });
            if refusals(&a) == vec![TOKEN_LANE_FULL] {
                break;
            }
            held += 1_000;
            assert!(held <= cap, "the lane grew past its bound");
        }
        assert_eq!(f.queued().0, held);
        assert!(f.room(CellLane::Contact) < 1_000);
        // The other lane is untouched.
        assert_eq!(f.room(CellLane::Sync), cap);
        // Sending frees room, and the retry succeeds.
        let mut now = w;
        for _ in 0..10_000 {
            f.on(ShaperEvent::Tick { now_ms: now });
            now += 1_000;
            if f.room(CellLane::Contact) >= 1_000 {
                break;
            }
        }
        assert!(f.room(CellLane::Contact) >= 1_000, "room never opened");
        let a = f.on(ShaperEvent::Enqueue {
            lane: CellLane::Contact,
            message: msg(1_000, 4),
        });
        assert!(refusals(&a).is_empty());
    }

    /// Catches a sizing rule that disagrees with the design: reach per class
    /// and the queue bound.
    #[test]
    fn reach_and_queue_bounds_match_the_design_for_each_class() {
        let reach = |c| Agreement::for_class(c, SHAPED_CELL_BYTES).reach_cells();
        assert_eq!(reach(BudgetClass::Server), 1_500);
        assert_eq!(reach(BudgetClass::Home), 600);
        assert_eq!(reach(BudgetClass::PhoneWifi), 300);
        assert_eq!(reach(BudgetClass::PhoneCellular), 450);
        // 33,000 / 1,400 * 0.5 * 600 = 7,071.4, so the ceiling is 7,072 (the
        // design text rounds it down to 7,071).
        assert_eq!(reach(BudgetClass::Seat), 7_072);
        let ag = Agreement::for_class(BudgetClass::Server, SHAPED_CELL_BYTES);
        assert_eq!(ag.mean_gap_ms(), 200);
        assert_eq!(
            Agreement::for_class(BudgetClass::Seat, SHAPED_CELL_BYTES).mean_gap_ms(),
            42
        );
        assert_eq!(ag.lane_queue_bytes(), 1_500 * 1_392);
        // A tiny agreement still holds 64 KiB.
        let mut tiny = ag;
        tiny.window_ms = 1_000;
        assert_eq!(tiny.lane_queue_bytes(), MIN_LANE_QUEUE_BYTES);
        assert_eq!(ag.cells_for(1), 1);
        assert_eq!(ag.cells_for(1_392), 1);
        assert_eq!(ag.cells_for(1_393), 2);
        assert!(ag.is_valid());
    }

    // ---- test 13

    /// Two shapers wired back to back on a virtual clock.
    fn pair_run(
        a: &mut Shaper,
        b: &mut Shaper,
        wa: u64,
        wb: u64,
        end_ms: u64,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
        let (mut wa, mut wb) = (wa, wb);
        for _ in 0..STEP_BOUND {
            let now = wa.min(wb);
            if now > end_ms {
                return (got_a, got_b);
            }
            if wa <= now {
                let acts = a.on(ShaperEvent::Tick { now_ms: now });
                wa = wake_of(&acts).unwrap();
                for x in &acts {
                    if let ShaperAction::EmitCell { plaintext, .. } = x {
                        for y in b.on(ShaperEvent::Cell {
                            plaintext,
                            now_ms: now,
                        }) {
                            match y {
                                ShaperAction::Deliver { message } => got_b.push(message),
                                ShaperAction::Close { token } => panic!("close {token}"),
                                _ => {}
                            }
                        }
                    }
                }
            }
            if wb <= now {
                let acts = b.on(ShaperEvent::Tick { now_ms: now });
                wb = wake_of(&acts).unwrap();
                for x in &acts {
                    if let ShaperAction::EmitCell { plaintext, .. } = x {
                        for y in a.on(ShaperEvent::Cell {
                            plaintext,
                            now_ms: now,
                        }) {
                            match y {
                                ShaperAction::Deliver { message } => got_a.push(message),
                                ShaperAction::Close { token } => panic!("close {token}"),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        panic!("pair_run: step bound exceeded before {end_ms} ms");
    }

    /// Test 13. Catches reassembly that loses, reorders or merges messages
    /// when two lanes interleave inside the same cells.
    #[test]
    fn two_interleaved_lanes_reassemble_each_message_whole_and_in_order() {
        let (mut a, wa) = started(BudgetClass::Server, [1; 32]);
        let (mut b, wb) = started(BudgetClass::Server, [2; 32]);
        let mut sent_contact = Vec::new();
        let mut sent_sync = Vec::new();
        for i in 0..40u8 {
            let c = (0..(30 + usize::from(i) * 50))
                .map(|j| (j as u8) ^ i)
                .collect::<Vec<_>>();
            let s = (0..(900 + usize::from(i) * 400))
                .map(|j| (j as u8).wrapping_add(i))
                .collect::<Vec<_>>();
            sent_contact.push(c.clone());
            sent_sync.push(s.clone());
            assert!(refusals(&a.on(ShaperEvent::Enqueue {
                lane: CellLane::Contact,
                message: c
            }))
            .is_empty());
            assert!(refusals(&a.on(ShaperEvent::Enqueue {
                lane: CellLane::Sync,
                message: s
            }))
            .is_empty());
        }
        let (_, got) = pair_run(&mut a, &mut b, wa, wb, 600_000);
        assert_eq!(got.len(), 80);
        let (mut gc, mut gs) = (Vec::new(), Vec::new());
        let contact_set: std::collections::HashSet<Vec<u8>> =
            sent_contact.iter().cloned().collect();
        for m in got {
            if contact_set.contains(&m) {
                gc.push(m);
            } else {
                gs.push(m);
            }
        }
        assert_eq!(gc, sent_contact, "contact messages out of order or damaged");
        assert_eq!(gs, sent_sync, "sync messages out of order or damaged");
        assert_eq!(b.reassembly_buffered(), 0);
    }

    /// Catches a message at the maximum size that does not cross whole.
    #[test]
    fn a_maximum_size_message_crosses_whole() {
        let mut ag = Agreement::for_class(BudgetClass::Seat, SHAPED_CELL_BYTES);
        ag.window_ms = 120_000;
        let c = |seed| ShaperConfig {
            agreement: ag,
            seed,
        };
        let mut a = Shaper::new(c([1; 32]));
        let mut b = Shaper::new(c([2; 32]));
        let wa = wake_of(&a.on(ShaperEvent::Start { now_ms: 0 })).unwrap();
        let wb = wake_of(&b.on(ShaperEvent::Start { now_ms: 0 })).unwrap();
        let big: Vec<u8> = (0..MAX_SHAPED_MESSAGE).map(|i| (i % 251) as u8).collect();
        assert!(refusals(&a.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: big.clone()
        }))
        .is_empty());
        let (_, got) = pair_run(&mut a, &mut b, wa, wb, 60_000);
        assert_eq!(got, vec![big]);
    }

    /// Catches an inbound cell that breaks a rule being let through, and a
    /// continuation with nothing open not closing the link.
    #[test]
    fn a_malformed_inbound_cell_closes_the_link_by_name() {
        let (mut s, _) = started(BudgetClass::Home, SEED);
        let bad = vec![0u8; 100];
        let a = s.on(ShaperEvent::Cell {
            plaintext: &bad,
            now_ms: 5,
        });
        assert_eq!(
            a,
            vec![ShaperAction::Close {
                token: "mesh_shape_cell_malformed"
            }]
        );
        // A continuation with nothing open.
        let mut rng = ChaCha20Rng::from_seed([9; 32]);
        let cont = ShapedCell::Data(vec![Segment {
            lane: CellLane::Sync,
            first: false,
            last: true,
            total: None,
            payload: vec![1, 2],
        }])
        .encode(SHAPED_CELL_BYTES, &mut rng)
        .unwrap();
        let a = s.on(ShaperEvent::Cell {
            plaintext: &cont,
            now_ms: 6,
        });
        assert_eq!(
            a,
            vec![ShaperAction::Close {
                token: "mesh_shape_cell_malformed"
            }]
        );
    }

    // ---- test 14

    /// Test 14. Catches cover that renews real-idle, and a real cell, in
    /// either direction, that does not.
    #[test]
    fn cover_renews_no_real_idle_time_and_a_real_cell_either_way_does() {
        let (mut s, w) = started(BudgetClass::Home, SEED);
        assert_eq!(s.last_real_ms(), 0);
        // Cover going out.
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        assert!(emits(&a).iter().all(|e| !e.1));
        assert_eq!(s.last_real_ms(), 0);
        let mut next = wake_of(&a).unwrap();
        // Cover coming in.
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let cover = ShapedCell::Cover
            .encode(SHAPED_CELL_BYTES, &mut rng)
            .unwrap();
        s.on(ShaperEvent::Cell {
            plaintext: &cover,
            now_ms: next,
        });
        assert_eq!(s.last_real_ms(), 0);
        // A real cell coming in.
        let real = ShapedCell::Data(vec![Segment::whole(CellLane::Contact, vec![1])])
            .encode(SHAPED_CELL_BYTES, &mut rng)
            .unwrap();
        let at = next + 1;
        let a = s.on(ShaperEvent::Cell {
            plaintext: &real,
            now_ms: at,
        });
        assert_eq!(a, vec![ShaperAction::Deliver { message: vec![1] }]);
        assert_eq!(s.last_real_ms(), at);
        // A real cell going out, at its schedule time.
        s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(5, 1),
        });
        let mut sent = None;
        for _ in 0..1_000 {
            let a = s.on(ShaperEvent::Tick { now_ms: next });
            next = wake_of(&a).unwrap();
            if let Some(e) = emits(&a).into_iter().find(|e| e.1) {
                sent = Some(e.0);
                break;
            }
        }
        let due_us = sent.expect("the queued message never left");
        assert_eq!(s.last_real_ms(), (due_us / 1000).max(at));
        let after = s.last_real_ms();
        // Cover after that renews nothing.
        for _ in 0..5 {
            let a = s.on(ShaperEvent::Tick { now_ms: next });
            next = wake_of(&a).unwrap();
        }
        assert_eq!(s.last_real_ms(), after);
    }

    // ---- extra

    /// Catches a pad that is drawn from the timer's generator, which would
    /// shift the gaps with what a cell carries; and cover that repeats.
    #[test]
    fn padding_has_its_own_generator_and_cover_never_repeats() {
        let (mut s, w) = started(BudgetClass::Server, SEED);
        let a = s.on(ShaperEvent::Tick { now_ms: w });
        let first = match &a[0] {
            ShaperAction::EmitCell { plaintext, .. } => plaintext.clone(),
            other => panic!("{other:?}"),
        };
        let wake = wake_of(&a).unwrap();
        let a = s.on(ShaperEvent::Tick { now_ms: wake });
        let second = match &a[0] {
            ShaperAction::EmitCell { plaintext, .. } => plaintext.clone(),
            other => panic!("{other:?}"),
        };
        assert_ne!(first[4..], second[4..]);
        assert_eq!(first[..4], second[..4]);
    }

    /// Catches a `Debug` that prints queued or delivered message bytes.
    #[test]
    fn debug_output_never_shows_message_bytes() {
        let (mut s, _) = started(BudgetClass::Home, SEED);
        let ev = ShaperEvent::Enqueue {
            lane: CellLane::Contact,
            message: vec![0xAB; 6],
        };
        let text_ev = format!("{ev:?}");
        let a = s.on(ev);
        let act = ShaperAction::Deliver {
            message: vec![0xCD; 6],
        };
        let text = format!("{text_ev}{a:?}{act:?}{s:?}");
        assert!(!text.contains("171") && !text.contains("205"));
        assert!(text.contains("len: 6"));
    }

    /// Catches a stopped shaper that takes more work or keeps its queues.
    #[test]
    fn a_stopped_shaper_refuses_work_and_holds_nothing() {
        let (mut s, w) = started(BudgetClass::Home, SEED);
        s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(100, 1),
        });
        s.on(ShaperEvent::Stop);
        assert_eq!(s.queued(), (0, 0));
        let a = s.on(ShaperEvent::Enqueue {
            lane: CellLane::Sync,
            message: msg(1, 1),
        });
        assert_eq!(refusals(&a), vec![TOKEN_STOPPED]);
        assert!(s.on(ShaperEvent::Tick { now_ms: w }).is_empty());
    }
}
