//! The Linux side of a tunnel: its network interface, the marked UDP sockets its datagrams travel
//! on, and waiting for either. There is `unsafe` in it, for the system calls the
//! standard library does not offer; each is behind a safe function that owns what it touches.
//!
//! A system call costs a small tunnel more than sealing a packet does, so each carries as many
//! packets as the kernel will put in it: [`offload`] on the interface, and the same for UDP.

#![deny(missing_docs, unsafe_op_in_unsafe_fn)]

pub mod offload;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
pub use linux::{LONGEST, MOST, Received, Sockets, Tun, interface_exists, told_to_end, wait};
