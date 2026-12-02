//! Which link a row rides: the kernel's rule, behind edge's own types.
//!
//! The rule (CC 5.4.3) is the kernel's `planes::plane`, reached through
//! persist's re-export, so edge holds no kernel dependency of its own and the
//! mesh code names no persist type. Edge supplies the inputs only: the row's
//! family (the store's answer, never read off the row), its whole size, and
//! what was agreed on the link. A refusal is the kernel's, named.

use ciris_persist::present::k5::planes as kp;

/// The largest row, by its whole size in bytes, that edge's shaped link
/// carries: edge's transport limit, supplied to the kernel per link.
pub const SHAPED_FRAME_LIMIT: u64 = 65_600;

/// The largest file, by its whole size, that crosses a shaped link (the
/// kernel's constant).
pub const SHAPED_FILE_MAX: u64 = kp::SHAPED_FILE_MAX_BYTES;

/// A row over this many bytes, by its encoded length, rides the bulk plane to
/// an offering peer (the kernel's constant).
pub const LARGE_ROW_BYTES: u64 = kp::LARGE_ROW_BYTES;

/// Whether `family` is a file family (`file:{version}`): the kernel's word.
#[must_use]
pub fn is_file_family(family: &str) -> bool {
    kp::file_family(family)
}

/// What was agreed on a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkShaping {
    /// No shaping was agreed: one link, everything rides it unshaped.
    None,
    /// Both ends offer shaping and neither asks for it.
    Offering,
    /// Either end is shaped-only; `frame_limit` is the largest row the shaped
    /// link carries.
    ShapedOnly {
        /// The largest row, in bytes.
        frame_limit: u64,
    },
}

impl LinkShaping {
    /// The shaped-only link at edge's transport limit.
    #[must_use]
    pub const fn shaped_only() -> Self {
        Self::ShapedOnly {
            frame_limit: SHAPED_FRAME_LIMIT,
        }
    }
}

/// The link a row rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowPlane {
    /// The shaped link.
    Row,
    /// The unshaped link beside a shaped one.
    Bulk,
    /// The only link (no shaping agreed).
    Single,
}

/// A row the link cannot carry, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneRefusal {
    /// The bytes of a file over 16 KiB by its declared whole size, fetched on
    /// a shaped-only link (the file's row is not refused).
    TooLarge,
    /// Another row over the link's frame limit, on a shaped-only link.
    ShapedFrameLimit,
}

/// The refusal token of a file too large for a shaped link.
pub const TOKEN_REFUSED_TOO_LARGE: &str = "mesh_plane_refused_too_large";
/// The refusal token of a row over a shaped link's frame limit.
pub const TOKEN_REFUSED_FRAME_LIMIT: &str = "mesh_plane_refused_frame_limit";
/// The refusal token of a row the kernel puts on the bulk plane that is too
/// large for the shaped link, toward a peer with no bulk link.
pub const TOKEN_REFUSED_NO_BULK: &str = "mesh_plane_refused_no_bulk_link";

impl PlaneRefusal {
    /// The stable token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::TooLarge => TOKEN_REFUSED_TOO_LARGE,
            Self::ShapedFrameLimit => TOKEN_REFUSED_FRAME_LIMIT,
        }
    }
}

/// The plane a row of `family` and `whole_size` rides on a link of `link`
/// shaping, or the refusal. The kernel decides.
///
/// # Errors
/// [`PlaneRefusal`] as the kernel names it.
pub fn row_plane(
    family: &str,
    whole_size: u64,
    link: LinkShaping,
) -> Result<RowPlane, PlaneRefusal> {
    let shaping = match link {
        LinkShaping::None => kp::LinkShaping::None,
        LinkShaping::Offering => kp::LinkShaping::Offering,
        LinkShaping::ShapedOnly { frame_limit } => kp::LinkShaping::ShapedOnly { frame_limit },
    };
    match kp::plane(family, whole_size, shaping) {
        Ok(kp::Plane::Row) => Ok(RowPlane::Row),
        Ok(kp::Plane::Bulk) => Ok(RowPlane::Bulk),
        Ok(kp::Plane::Single) => Ok(RowPlane::Single),
        Err(kp::Refusal::TooLarge) => Err(PlaneRefusal::TooLarge),
        Err(kp::Refusal::ShapedFrameLimit) => Err(PlaneRefusal::ShapedFrameLimit),
    }
}

/// The link the FETCH of a file's (or a stream's) bytes rides, `size` being
/// the file's DECLARED whole size, never an encoded length. On a shaped-only
/// link more than 16 KiB is refused ([`PlaneRefusal::TooLarge`]); an offering
/// pair's fetch rides the bulk link; with no shaping, the one link. The kernel
/// decides.
///
/// # Errors
/// [`PlaneRefusal::TooLarge`].
pub fn bytes_plane(size: u64, link: LinkShaping) -> Result<RowPlane, PlaneRefusal> {
    let shaping = match link {
        LinkShaping::None => kp::LinkShaping::None,
        LinkShaping::Offering => kp::LinkShaping::Offering,
        LinkShaping::ShapedOnly { frame_limit } => kp::LinkShaping::ShapedOnly { frame_limit },
    };
    match kp::plane_bytes(size, shaping) {
        Ok(kp::Plane::Row) => Ok(RowPlane::Row),
        Ok(kp::Plane::Bulk) => Ok(RowPlane::Bulk),
        Ok(kp::Plane::Single) => Ok(RowPlane::Single),
        Err(_) => Err(PlaneRefusal::TooLarge),
    }
}

/// Whether the bytes of a file of declared size `size` may not be fetched over
/// a shaped link (the kernel's `plane_bytes` on a shaped-only link).
#[must_use]
pub fn bytes_refused_on_shaped(size: u64) -> bool {
    bytes_plane(size, LinkShaping::shaped_only()).is_err()
}
