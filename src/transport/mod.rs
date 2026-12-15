//! Transport abstraction.
//!
//! Mission: carry signed bytes between sovereign peers across the
//! network media that exist in the world. M-1 says "diverse sentient
//! beings may pursue their own flourishing" — diverse includes
//! off-grid, low-bandwidth, unreliable-uplink, adversary-controlled.
//!
//! Reticulum (Leviculum) is the carrier; the link layer is
//! [`crate::mesh`]. This module holds the pieces under it: link-frame
//! fragmenting, and suspend and resume.
//!
//! See [`MISSION.md`](../../MISSION.md) §2 (`transport/`).

pub mod frame_fragment;
pub mod lifecycle;
pub use lifecycle::SuspendReport;
