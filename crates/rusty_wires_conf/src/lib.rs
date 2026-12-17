//! WireGuard's two texts: the configuration file people write, and the control protocol its tools
//! speak to a running tunnel. Both are read into, and written from, the engine's own
//! [`Update`] and [`PeerStatus`].

#![deny(missing_docs)]

pub mod control;
pub mod file;
pub mod key;

pub use rusty_wires_engine::{PeerStatus, PeerUpdate, Prefix, Update};
