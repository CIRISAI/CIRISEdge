//! §3.5 per-community archive policy (CIRISEdge#175, v6.0.0).
//!
//! CEWP `SCOPE_PRIVACY.md` §3.5 — MLS epoch advance bounds the
//! lifetime of `K_record_id` / `K_symbol`. Each community configures
//! one of:
//!
//! - [`ArchiveMode::RotateForward`] (default, 30-day window): honest
//!   holders delete past-epoch keys after the window. Forward-secrecy
//!   is **honest-holder discipline, not cryptographic** — a holder
//!   under coercion or running modified software can retain keys
//!   (FSD §7.8 — warm-state seizure / dishonest holder).
//! - [`ArchiveMode::Retain`]: holders retain past-epoch keys
//!   indefinitely for archive readability; an adversary compromising
//!   a member at epoch N+k recovers everything back to their join
//!   epoch.
//!
//! Stored alongside the MLS group state in the room state store under the
//! [`ARCHIVE_MODE_NAMESPACE`] namespace. It is local state at rest: it never
//! leaves the node, and its form is a compact binary one ([`ArchiveMode::to_bytes`]),
//! not JSON.

/// FSD §3.5 default rotate-forward window (days).
pub const DEFAULT_ROTATE_FORWARD_WINDOW_DAYS: u32 = 30;

/// Reserved KV namespace under which the per-community archive_mode
/// value is stored in the room state store.
pub const ARCHIVE_MODE_NAMESPACE: &str = "archive_mode";

/// FSD §3.5 per-community archive policy.
///
/// **Honest-holder discipline.** [`ArchiveMode::RotateForward`] is
/// the default and provides forward-secrecy *only against an honest
/// holder under uncoerced operation*. A holder under coercion, a
/// holder running modified software, or a warm-state seizure of the
/// holder's RAM (FSD §7.8) all defeat forward-secrecy structurally;
/// the policy is not cryptographic. Communities that need
/// archive-readable history opt to [`ArchiveMode::Retain`] knowing
/// that an adversary compromising any member at epoch N+k recovers
/// everything back to that member's join epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveMode {
    /// Honest holders delete past-epoch `K_record_id` / `K_symbol`
    /// keys after `window_days`. The default; the FSD §3.5 policy.
    RotateForward {
        /// Retention window (days) after which past-epoch keys are
        /// deleted. Default [`DEFAULT_ROTATE_FORWARD_WINDOW_DAYS`].
        window_days: u32,
    },
    /// Holders retain past-epoch keys indefinitely for archive
    /// readability. Trades forward-secrecy for archive-readable
    /// history.
    Retain,
}

impl ArchiveMode {
    /// The FSD §3.5 default: `RotateForward { window_days = 30 }`.
    #[must_use]
    pub const fn default_rotate_forward() -> Self {
        Self::RotateForward {
            window_days: DEFAULT_ROTATE_FORWARD_WINDOW_DAYS,
        }
    }

    /// Stable string-token for telemetry / structured logging.
    #[must_use]
    pub const fn kind_token(&self) -> &'static str {
        match self {
            Self::RotateForward { .. } => "rotate_forward",
            Self::Retain => "retain",
        }
    }

    /// `true` iff this mode provides honest-holder forward-secrecy
    /// (rotate-forward only).
    #[must_use]
    pub const fn is_forward_secret(&self) -> bool {
        matches!(self, Self::RotateForward { .. })
    }
}

impl Default for ArchiveMode {
    fn default() -> Self {
        Self::default_rotate_forward()
    }
}

/// Errors from the archive_mode persistence surface.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveModeError {
    /// The `window_days` value is out of acceptable bounds. FSD §3.5
    /// has no explicit ceiling, but values >= 10 years (3650 days)
    /// are rejected as almost certainly operator error — a community
    /// asking for 10-year forward-secret rotation effectively wants
    /// `Retain` and should opt in explicitly.
    #[error("rotate_forward window_days {0} out of bounds (1..=3650)")]
    WindowDaysOutOfBounds(u32),
    /// Codec error decoding a stored archive_mode value.
    #[error("archive_mode decode error: {0}")]
    Decode(String),
}

/// Tag byte of [`ArchiveMode::Retain`] in its stored form.
const TAG_RETAIN: u8 = 0;
/// Tag byte of [`ArchiveMode::RotateForward`] in its stored form.
const TAG_ROTATE_FORWARD: u8 = 1;

impl ArchiveMode {
    /// The stored form: `0x00` for `Retain`, or `0x01 || u32_be(window_days)`
    /// for `RotateForward`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Retain => vec![TAG_RETAIN],
            Self::RotateForward { window_days } => {
                let mut out = vec![TAG_ROTATE_FORWARD];
                out.extend_from_slice(&window_days.to_be_bytes());
                out
            }
        }
    }

    /// Read the stored form back, validating it.
    ///
    /// # Errors
    /// [`ArchiveModeError::Decode`] on an unknown tag or a wrong length;
    /// [`ArchiveModeError::WindowDaysOutOfBounds`] on an out-of-range window.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArchiveModeError> {
        let mode = match bytes {
            [TAG_RETAIN] => Self::Retain,
            [TAG_ROTATE_FORWARD, a, b, c, d] => Self::RotateForward {
                window_days: u32::from_be_bytes([*a, *b, *c, *d]),
            },
            _ => {
                return Err(ArchiveModeError::Decode(format!(
                    "{} bytes, tag {:?}",
                    bytes.len(),
                    bytes.first()
                )))
            }
        };
        mode.validate()?;
        Ok(mode)
    }

    /// Validate the mode for storage. `RotateForward { window_days = 0 }`
    /// or `window_days > 3650` (10y) is rejected — see [`ArchiveModeError`].
    pub fn validate(&self) -> Result<(), ArchiveModeError> {
        match self {
            Self::RotateForward { window_days } => {
                if *window_days == 0 || *window_days > 3650 {
                    return Err(ArchiveModeError::WindowDaysOutOfBounds(*window_days));
                }
                Ok(())
            }
            Self::Retain => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_rotate_forward_30_days() {
        assert_eq!(
            ArchiveMode::default(),
            ArchiveMode::RotateForward { window_days: 30 }
        );
    }

    #[test]
    fn kind_token_stable() {
        assert_eq!(ArchiveMode::default().kind_token(), "rotate_forward");
        assert_eq!(ArchiveMode::Retain.kind_token(), "retain");
    }

    #[test]
    fn forward_secret_only_rotate_forward() {
        assert!(ArchiveMode::default().is_forward_secret());
        assert!(!ArchiveMode::Retain.is_forward_secret());
    }

    #[test]
    fn validate_accepts_sane_windows() {
        assert!(ArchiveMode::RotateForward { window_days: 1 }
            .validate()
            .is_ok());
        assert!(ArchiveMode::RotateForward { window_days: 30 }
            .validate()
            .is_ok());
        assert!(ArchiveMode::RotateForward { window_days: 3650 }
            .validate()
            .is_ok());
        assert!(ArchiveMode::Retain.validate().is_ok());
    }

    #[test]
    fn validate_rejects_out_of_bounds_window() {
        assert!(matches!(
            ArchiveMode::RotateForward { window_days: 0 }.validate(),
            Err(ArchiveModeError::WindowDaysOutOfBounds(0))
        ));
        assert!(matches!(
            ArchiveMode::RotateForward { window_days: 3651 }.validate(),
            Err(ArchiveModeError::WindowDaysOutOfBounds(3651))
        ));
    }

    /// Ported from the old `serde_roundtrip` (JSON); the stored form is binary now.
    #[test]
    fn stored_form_roundtrip() {
        let m = ArchiveMode::RotateForward { window_days: 30 };
        assert_eq!(ArchiveMode::from_bytes(&m.to_bytes()).unwrap(), m);
        let r = ArchiveMode::Retain;
        assert_eq!(ArchiveMode::from_bytes(&r.to_bytes()).unwrap(), r);
    }

    #[test]
    fn stored_form_refuses_garbage() {
        assert!(matches!(
            ArchiveMode::from_bytes(&[]),
            Err(ArchiveModeError::Decode(_))
        ));
        assert!(matches!(
            ArchiveMode::from_bytes(&[9]),
            Err(ArchiveModeError::Decode(_))
        ));
        assert!(matches!(
            ArchiveMode::from_bytes(&[1, 0, 0]),
            Err(ArchiveModeError::Decode(_))
        ));
        assert!(matches!(
            ArchiveMode::from_bytes(&[0, 0]),
            Err(ArchiveModeError::Decode(_))
        ));
        assert!(matches!(
            ArchiveMode::from_bytes(&[1, 0, 0, 0, 0]),
            Err(ArchiveModeError::WindowDaysOutOfBounds(0))
        ));
    }

    #[test]
    fn namespace_pinned() {
        assert_eq!(ARCHIVE_MODE_NAMESPACE, "archive_mode");
    }
}
