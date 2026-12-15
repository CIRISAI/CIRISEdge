//! Crate version exposure: [`VERSION`], the `CARGO_PKG_VERSION` literal, so a
//! host can report what the loaded build actually is.

/// Crate version literal — `env!("CARGO_PKG_VERSION")` evaluated at
/// compile time. Public so downstream Rust callers can compare without
/// re-parsing the Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    /// `VERSION` matches the Cargo metadata under test build.
    #[test]
    fn version_constant_matches_cargo_pkg_version() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }

    /// The version literal is non-empty (defence against a future
    /// build script that accidentally strips it).
    #[test]
    fn version_is_non_empty() {
        assert!(!VERSION.is_empty());
        // semver-shaped — at least one dot. (Not a full semver parse;
        // pre-release suffixes like `1.5.1-rc1` are fine.)
        assert!(
            VERSION.contains('.'),
            "VERSION `{VERSION}` is not semver-shaped"
        );
    }
}
