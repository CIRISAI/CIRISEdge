//! The clean mesh: hop-local binary frames two nodes exchange on a sealed link.
//!
//! The link already authenticates and encrypts every frame, so a frame here
//! carries no signature of its own. A statement is a signed row held as
//! opaque bytes; nothing in this module looks inside one.

pub mod accord;
pub mod driver;
pub mod frame;
pub mod handshake;
pub mod keys;
pub mod replicate;
pub mod request;
pub mod seal;
