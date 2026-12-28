//! Traffic shaping for a link: fixed-size cells at a Poisson schedule.
//!
//! A shaped link carries nothing but cells, in both directions, at one size
//! and at random times that do not depend on what is queued. Real cells and
//! cover cells look the same to anyone who cannot open the seal.
//!
//! * [`cell`] holds the codecs: the negotiation message, the fixed-size cell,
//!   the slot report and the referral.
//! * [`shaper`] holds the per-link core that decides when a cell leaves and
//!   what it carries.
//!
//! Every constant of the design lives in this file, so a ruling on an open
//! question changes one place.

pub mod book;
pub mod cell;
pub mod shaper;

/// The cell size in bytes before the seal, header included. One constant,
/// never negotiated upward; the two ends take the smaller of their values.
pub const SHAPED_CELL_BYTES: u16 = 1_400;
/// The smallest cell a link may agree on.
pub const MIN_CELL_BYTES: u16 = 96;
/// Bytes the seal adds to every cell.
pub const SEAL_OVERHEAD: usize = 26;
/// Bytes of cell header: kind, version and the `used` length.
pub const CELL_HEADER_LEN: usize = 4;
/// Longest message a shaper takes: 64 KiB plus 64 bytes of frame header.
pub const MAX_SHAPED_MESSAGE: usize = 64 * 1024 + 64;
/// Largest file (whole size) a shaped-only node may access over shaped links:
/// 16 KiB (the shaped tier's file bound; the 64 KiB `MAX_SHAPED_MESSAGE` is the
/// ROW frame limit and is a separate bound). Any file larger than this is
/// refused on a shaped-only node and rides an unshaped bulk link on any other
/// node. The kernel's own plane rule still says 64 KiB for files until it
/// ships this change; the check against this constant runs first and wins
/// (`wire::shaper::carriage_of`).
pub const MAX_SHAPED_FILE_BYTES: u64 = 16 * 1024;
/// Most contact-lane cells in a row while the sync lane has something waiting.
pub const CONTACT_RUN_MAX: u8 = 3;
/// Cells of a window's real budget that the sync lane leaves to the contact
/// lane, at most. A long sync used to spend the whole budget at the full cell
/// rate, and a message that came after it waited until the window rolled: up
/// to ten minutes, an hour on `phone-cellular` (`TRANSPORT_TIERS_MODEL.md` T5).
pub const CONTACT_RESERVE_CELLS: u32 = 256;
/// The reserve is at most one cell in this many of the budget, so a slow class
/// still syncs.
pub const CONTACT_RESERVE_SHARE: u32 = 5;

/// Seconds in the 30-day month used to quote monthly cover byte budgets.
pub const MONTH_SECONDS: u64 = 30 * 86_400;
/// Per-cell wire overhead added around each 1,400-byte cell on the wire:
/// 26 B E1 seal (`SEAL_OVERHEAD`) + 107 B transport packet header + 83 B
/// receiver proof (`docs/LINK_SHAPING_COST.md`).
pub const WIRE_OVERHEAD_PER_CELL: u64 = 26 + 107 + 83;
const _: () = assert!(
    SEAL_OVERHEAD == 26,
    "WIRE_OVERHEAD_PER_CELL assumes 26-byte E1 seal"
);

/// Longest window an agreement may name, in seconds. Capped so a peer cannot
/// switch the budget off by naming a huge window.
pub const MAX_WINDOW_S: u32 = 86_400;
/// Largest byte rate an offer may name.
pub const MAX_BYTES_PER_S: u32 = 1_000_000;
/// Largest `rho`, in thousandths.
pub const MAX_RHO_MILLI: u16 = 1_000;
/// The default `rho`, in thousandths.
pub const DEFAULT_RHO_MILLI: u16 = 500;
/// The default budget window, in seconds.
pub const DEFAULT_WINDOW_S: u32 = 600;
/// The budget window of the cellular class, in seconds.
pub const CELLULAR_WINDOW_S: u32 = 3_600;

/// Bytes per second of the `phone-cellular` class.
pub const RATE_PHONE_CELLULAR: u32 = 350;
/// Bytes per second of the `phone-wifi` class.
pub const RATE_PHONE_WIFI: u32 = 1_400;
/// Bytes per second of the `home` class.
pub const RATE_HOME: u32 = 2_800;
/// Bytes per second of the `server` class.
pub const RATE_SERVER: u32 = 7_000;
/// Bytes per second of the `seat` class.
pub const RATE_SEAT: u32 = 33_000;

/// Longest referral message, in bytes.
pub const MAX_REFERRAL_BYTES: usize = 96 * 1024;
/// Most entries in one referral.
pub const MAX_REFERRALS: usize = 3;
/// Most statements in one referral entry.
pub const MAX_ENTRY_ROWS: usize = 8;
/// Longest statement in a referral, in bytes.
pub const MAX_REFERRAL_STATEMENT: usize = 16 * 1024;

/// What a node offers: the class of device it runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetClass {
    /// No shaping. Wire byte 0.
    Off,
    /// A phone on a cellular network. Wire byte 1.
    PhoneCellular,
    /// A phone on Wi-Fi. Wire byte 2.
    PhoneWifi,
    /// A home node. Wire byte 3.
    Home,
    /// A server. Wire byte 4.
    Server,
    /// A serve seat. Wire byte 5.
    Seat,
}

impl BudgetClass {
    /// The byte this class has on the wire.
    pub const fn byte(self) -> u8 {
        match self {
            BudgetClass::Off => 0,
            BudgetClass::PhoneCellular => 1,
            BudgetClass::PhoneWifi => 2,
            BudgetClass::Home => 3,
            BudgetClass::Server => 4,
            BudgetClass::Seat => 5,
        }
    }

    /// The class a wire byte names, or `None`.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(BudgetClass::Off),
            1 => Some(BudgetClass::PhoneCellular),
            2 => Some(BudgetClass::PhoneWifi),
            3 => Some(BudgetClass::Home),
            4 => Some(BudgetClass::Server),
            5 => Some(BudgetClass::Seat),
            _ => None,
        }
    }

    /// The default bytes per second of this class; 0 for `Off`.
    pub const fn default_bytes_per_s(self) -> u32 {
        match self {
            BudgetClass::Off => 0,
            BudgetClass::PhoneCellular => RATE_PHONE_CELLULAR,
            BudgetClass::PhoneWifi => RATE_PHONE_WIFI,
            BudgetClass::Home => RATE_HOME,
            BudgetClass::Server => RATE_SERVER,
            BudgetClass::Seat => RATE_SEAT,
        }
    }

    /// The default window of this class, in seconds.
    pub const fn default_window_s(self) -> u32 {
        match self {
            BudgetClass::PhoneCellular => CELLULAR_WINDOW_S,
            _ => DEFAULT_WINDOW_S,
        }
    }

    /// Stable lowercase name of this class.
    pub const fn as_str(self) -> &'static str {
        match self {
            BudgetClass::Off => "off",
            BudgetClass::PhoneCellular => "phone-cellular",
            BudgetClass::PhoneWifi => "phone-wifi",
            BudgetClass::Home => "home",
            BudgetClass::Server => "server",
            BudgetClass::Seat => "seat",
        }
    }

    /// Whether shaping is offered by default for this class: on for `Server`,
    /// off for every other class.
    pub const fn offers_by_default(self) -> bool {
        matches!(self, BudgetClass::Server)
    }

    /// Mean inter-cell latency for a small row at `SHAPED_CELL_BYTES` (1,400 B),
    /// in milliseconds: `SHAPED_CELL_BYTES * 1000 / default_bytes_per_s`.
    ///
    /// Gives 200 ms (`server`), 500 ms (`home`), 1,000 ms (`phone-wifi`),
    /// 4,000 ms (`phone-cellular`), 42 ms (`seat`), and `None` for `off`.
    pub const fn mean_latency_ms(self) -> Option<u64> {
        let rate = self.default_bytes_per_s() as u64;
        if rate == 0 {
            return None;
        }
        Some((SHAPED_CELL_BYTES as u64 * 1_000) / rate)
    }

    /// Monthly cell-payload byte budget each way for `link_count` links over a
    /// 30-day month (`MONTH_SECONDS = 2_592_000 s`):
    /// `default_bytes_per_s * MONTH_SECONDS * link_count`.
    ///
    /// Because cover cells fill whatever real traffic leaves unused, a shaped
    /// link always sends at its class rate in each direction.
    pub fn monthly_cell_bytes_each_way(self, link_count: u32) -> u64 {
        let total = u128::from(self.default_bytes_per_s())
            .saturating_mul(u128::from(MONTH_SECONDS))
            .saturating_mul(u128::from(link_count));
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    /// Monthly on-the-wire cover byte budget each way for `link_count` links
    /// over a 30-day month (`MONTH_SECONDS = 2_592_000 s`), including per-cell
    /// wire framing (`WIRE_OVERHEAD_PER_CELL = 216 B` on each 1,400 B cell:
    /// 26 B seal + 107 B packet header + 83 B proof):
    ///
    /// `rate * MONTH_SECONDS * link_count * (SHAPED_CELL_BYTES + WIRE_OVERHEAD_PER_CELL) / SHAPED_CELL_BYTES`
    ///
    /// At `link_count = 8`, `PhoneCellular` (350 B/s) is 8,377,344,000 bytes
    /// (about 8.4 GB a month each way).
    pub fn monthly_cover_bytes_each_way(self, link_count: u32) -> u64 {
        let cell = u128::from(SHAPED_CELL_BYTES);
        let wire_cell = cell.saturating_add(u128::from(WIRE_OVERHEAD_PER_CELL));
        let total = u128::from(self.default_bytes_per_s())
            .saturating_mul(u128::from(MONTH_SECONDS))
            .saturating_mul(u128::from(link_count))
            .saturating_mul(wire_cell)
            / cell;
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}

/// One of the two queues on a shaped link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CellLane {
    /// Small messages each of which answers or unblocks someone, and chat.
    /// Wire byte 0.
    Contact,
    /// Everything else. Wire byte 1.
    Sync,
}

impl CellLane {
    /// The byte this lane has on the wire.
    pub const fn byte(self) -> u8 {
        match self {
            CellLane::Contact => 0,
            CellLane::Sync => 1,
        }
    }

    /// The lane a wire byte names, or `None`.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(CellLane::Contact),
            1 => Some(CellLane::Sync),
            _ => None,
        }
    }

    /// 0 for contact, 1 for sync: an index into a two-element array.
    pub const fn index(self) -> usize {
        match self {
            CellLane::Contact => 0,
            CellLane::Sync => 1,
        }
    }
}
