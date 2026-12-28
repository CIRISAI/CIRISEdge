//! The plain value types the tree is written against.
//!
//! They are `call::types`: this module only re-exports them, so the call has one
//! definition of each. `MemberIx` is a `u32`; `StreamId` is 32 bytes; `Layer`
//! and `LayerPolicy` are the three layer axes and the three per-axis maxima.

pub use crate::call::types::{stream_label, Layer, LayerPolicy, MemberIx, StreamId, CODEC_OPAQUE};
