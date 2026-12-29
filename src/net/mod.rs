//! Peer-to-peer networking.
//!
//! * [`kem`]: FrodoKEM-976-SHAKE key encapsulation.
//! * [`handshake`]: mutually authenticated key exchange with SLH-DSA
//!   node identities.
//! * [`transport`]: ChaCha20-Poly1305 framed records.
//! * [`message`]: the wire protocol.
//! * [`node`]: peer management, header-first sync and relay.
//! * [`mining`]: when the node's own miner waits, and what it has done.
//! * [`seeds`]: identity-pinned default bootstrap peers.

pub mod addrman;
pub(crate) mod download;
pub mod handshake;
pub(crate) mod inbound;
pub mod kem;
pub mod message;
pub mod mining;
pub mod node;
pub mod seeds;
pub mod transport;
