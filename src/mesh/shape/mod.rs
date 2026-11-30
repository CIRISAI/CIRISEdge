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
/// Most contact-lane cells in a row while the sync lane has something waiting.
pub const CONTACT_RUN_MAX: u8 = 3;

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
