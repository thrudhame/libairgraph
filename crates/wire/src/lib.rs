//! Draft-10 M1 representation. Working bytes are not a wire freeze.

pub mod codec;
pub mod mover_frame;
pub mod recognition;
pub mod schema;
pub mod v0;

pub use codec::{Value, WireError, decode_padded_one, decode_strict, encode_canonical};
pub use mover_frame::decode_frame;
pub use schema::{decode_verb, derive_box_geometry, encode_placement};
