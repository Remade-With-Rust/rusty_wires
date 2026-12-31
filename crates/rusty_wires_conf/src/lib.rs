//! WireGuard's two texts: the configuration file people write, and the control protocol its tools
//! speak to a running tunnel. Both are read into, and written from, the engine's own
//! [`Update`] and [`PeerStatus`].
//!
//! ```
//! use rusty_wires_conf::file::File;
//!
//! let file = File::parse("
//!     [Interface]
//!     ListenPort = 51820
//!     Address = 10.0.0.1/24
//!
//!     [Peer]
//!     PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
//!     AllowedIPs = 10.0.0.2/32
//!     Endpoint = 192.0.2.2:51820
//! ").unwrap();
//! assert_eq!(file.quick.addresses, ["10.0.0.1/24"]);
//!
//! // what to tell a running tunnel, so that it is this and nothing else
//! let update = file.update(true).unwrap();
//! assert_eq!(update.peers[0].allowed_ips[0].to_string(), "10.0.0.2/32");
//!
//! // a mistake has its line, and never the value of a key
//! assert_eq!(File::parse("[Interface]\nMTU = much").unwrap_err().line, 2);
//! ```

#![deny(missing_docs)]

pub mod control;
pub mod file;
pub mod key;

pub use rusty_wires_engine::{PeerStatus, PeerUpdate, Prefix, Update};
