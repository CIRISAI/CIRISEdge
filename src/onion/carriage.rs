//! CC 5.4.6 item 5 — **the carriage**: an onion packet rides a link only as
//! the message `"CONP" ‖ packet` inside the cells of a shaped link (ruling of
//! 2026-11-30 §2: "carriage `"CONP" ‖ packet` inside `SHPF`"). An unshaped
//! link carries no onion packet, and the tier carries rows only: never a
//! stream, a call or A/V, and never a file over 16 KiB.
//!
//! **The byte budget, exactly.** One frame is [`ONION_FRAME_LEN`] = 15,300
//! bytes (4 of magic, 15,296 of packet). A shaped cell is
//! [`SHAPED_CELL_BYTES`] = 1,400 bytes before the seal, of which 1,396 carry
//! segments. A message longer than one cell is split: its first segment has
//! an 8-byte header (1,388 payload bytes), every later one a 4-byte header
//! (1,392). So one frame is 1,388 + 10 × 1,392 = 15,308 ≥ 15,300 of payload
//! room: **[`CELLS_PER_FRAME`] = 11 real cells**, and on the wire with the
//! 26-byte seal **[`WIRE_BYTES_PER_FRAME`] = 15,686 bytes**, the same at every
//! hop. The frame is under the shaper's message bound
//! ([`MAX_SHAPED_MESSAGE`], 64 KiB + 64), so it is one shaped message.
//!
//! **What a packet holds.** One body carries at most
//! [`super::packet::BODY_CAPACITY`] = 8,174 payload bytes. A row up to that
//! size rides in one packet. Splitting a larger payload over several packets
//! is not specified in binary anywhere, so this module refuses it
//! ([`tokens::BODY_TOO_LARGE`]) rather than inventing a form; a file over
//! 16 KiB by its whole size is refused by its own name
//! ([`tokens::FILE_TOO_LARGE`]) whatever else holds.
//!
//! **The lane.** Edge's choice, not the specification's: an onion frame rides
//! the shaped link's sync lane ([`ONION_LANE`]). It is eleven cells, not a
//! small answer, and the contact lane's first claim is kept for the frames
//! that unblock someone.

use super::packet::BODY_CAPACITY;
use super::relay::ONION_FRAME_LEN;
use super::tokens;
use crate::mesh::shape::cell::cell_capacity;
use crate::mesh::shape::{CellLane, MAX_SHAPED_MESSAGE, SEAL_OVERHEAD, SHAPED_CELL_BYTES};

/// The shaped lane an onion frame rides.
pub const ONION_LANE: CellLane = CellLane::Sync;

/// The largest file, by its whole size, a shaped link (and so the tier)
/// carries: 16 KiB, the shaped link's own bound
/// ([`crate::mesh::shape::MAX_SHAPED_FILE_BYTES`]).
pub const MAX_SHAPED_FILE: usize = 16 * 1024;

/// Segment payload of the first cell of a message that needs more than one.
const FIRST_PIECE: usize = cell_capacity(SHAPED_CELL_BYTES) - 8;
/// Segment payload of each later cell.
const LATER_PIECE: usize = cell_capacity(SHAPED_CELL_BYTES) - 4;

/// Real cells one onion frame takes at the 1,400-byte cell: 11.
pub const CELLS_PER_FRAME: usize = 1 + (ONION_FRAME_LEN - FIRST_PIECE).div_ceil(LATER_PIECE);
/// Sealed bytes one onion frame takes on the wire: 11 × (1,400 + 26) = 15,686.
pub const WIRE_BYTES_PER_FRAME: usize =
    CELLS_PER_FRAME * (SHAPED_CELL_BYTES as usize + SEAL_OVERHEAD);

const _: () = assert!(FIRST_PIECE == 1_388 && LATER_PIECE == 1_392);
const _: () = assert!(CELLS_PER_FRAME == 11);
const _: () = assert!(WIRE_BYTES_PER_FRAME == 15_686);
const _: () = assert!(ONION_FRAME_LEN <= MAX_SHAPED_MESSAGE);

/// What is offered to the tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carry {
    /// A row (a federation-scope publication or a private room's row) of
    /// this many bytes.
    Row {
        /// The row's bytes.
        len: usize,
    },
    /// A file's piece of `len` bytes, the file being `whole_len` bytes.
    File {
        /// The bytes offered now.
        len: usize,
        /// The file's whole size.
        whole_len: usize,
    },
    /// A stream: audio, video or any live media.
    Stream,
    /// A call.
    Call,
}

/// Whether the tier may carry `what`.
///
/// # Errors
/// [`tokens::ANONYMOUS_NO_MEDIA`] for a stream or a call;
/// [`tokens::FILE_TOO_LARGE`] for a file over 16 KiB by its whole size;
/// [`tokens::BODY_TOO_LARGE`] for anything over one body.
pub const fn may_carry(what: Carry) -> Result<(), &'static str> {
    match what {
        Carry::Stream | Carry::Call => Err(tokens::ANONYMOUS_NO_MEDIA),
        Carry::File { whole_len, .. } if whole_len > MAX_SHAPED_FILE => Err(tokens::FILE_TOO_LARGE),
        Carry::Row { len } | Carry::File { len, .. } if len > BODY_CAPACITY => {
            Err(tokens::BODY_TOO_LARGE)
        }
        Carry::Row { .. } | Carry::File { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::shape::shaper::Agreement;
    use crate::mesh::shape::BudgetClass;

    /// The budget is the shaper's own arithmetic: its `cells_for` agrees at
    /// every class, and the frame fits one window's real budget at the
    /// slowest class.
    #[test]
    fn an_onion_frame_is_eleven_cells_at_every_class() {
        for class in [
            BudgetClass::PhoneCellular,
            BudgetClass::PhoneWifi,
            BudgetClass::Home,
            BudgetClass::Server,
            BudgetClass::Seat,
        ] {
            let a = Agreement::for_class(class, SHAPED_CELL_BYTES);
            assert_eq!(a.cells_for(ONION_FRAME_LEN), CELLS_PER_FRAME, "{class:?}");
            assert!(
                usize::try_from(a.reach_cells()).unwrap() >= CELLS_PER_FRAME,
                "{class:?}: a window's real budget holds one frame"
            );
        }
    }

    #[test]
    fn the_tier_carries_rows_and_small_files_and_never_media() {
        assert_eq!(may_carry(Carry::Row { len: BODY_CAPACITY }), Ok(()));
        assert_eq!(
            may_carry(Carry::Row {
                len: BODY_CAPACITY + 1
            }),
            Err(tokens::BODY_TOO_LARGE)
        );
        assert_eq!(
            may_carry(Carry::File {
                len: 100,
                whole_len: MAX_SHAPED_FILE
            }),
            Ok(())
        );
        assert_eq!(
            may_carry(Carry::File {
                len: 100,
                whole_len: MAX_SHAPED_FILE + 1
            }),
            Err(tokens::FILE_TOO_LARGE)
        );
        assert_eq!(
            may_carry(Carry::File {
                len: BODY_CAPACITY + 1,
                whole_len: 9_000
            }),
            Err(tokens::BODY_TOO_LARGE)
        );
        assert_eq!(may_carry(Carry::Stream), Err(tokens::ANONYMOUS_NO_MEDIA));
        assert_eq!(may_carry(Carry::Call), Err(tokens::ANONYMOUS_NO_MEDIA));
    }
}
