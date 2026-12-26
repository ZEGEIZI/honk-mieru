//! Mieru v3 wire protocol implementation mirroring `enfein/mieru/v3/pkg/protocol`.

pub mod low_entropy;
pub mod metadata;
pub mod mux;
pub mod padding;
pub mod scheduler;
pub mod segment;
pub mod session;
pub mod underlay_packet;
pub mod underlay_stream;

/// Transport layer used by a Mieru underlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportKind {
    Stream,
    Packet,
}

/// Default L2 MTU for Mieru UDP transport (`pkg/common/mtu.go`).
pub const DEFAULT_MTU: usize = 1400;
pub const MIN_MTU: usize = 1280;
pub const MAX_MTU: usize = 1500;
