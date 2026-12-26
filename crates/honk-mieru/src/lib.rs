//! Pure-Rust Mieru v3 client protocol crate aligned with `enfein/mieru` `v3.41.0`.

#![forbid(unsafe_code)]

pub const UPSTREAM_PROTOCOL_VERSION: &str = "3.41.0";

pub mod cipher;
pub mod client;
pub mod congestion;
pub mod connector;
pub mod error;
pub mod mathext;
pub mod protocol;
pub mod rng;
pub mod socks5;
pub mod traffic_pattern;

pub use client::{
    Client, ClientConfig, ClientStream, HandshakeMode, MultiplexingLevel, PortBinding,
    TunneledClientStream, dial_over_stream,
};
pub use connector::{
    BoxedStream, ConnectedPacketSocket, PacketSocket, TaskSpawner, TokioConnector,
    TokioTaskSpawner, UnderlayConnector, UnderlayStream,
};
pub use error::{MieruError, Result};
pub use protocol::session::SessionStream;
pub use protocol::{DEFAULT_MTU, MAX_MTU, MIN_MTU, TransportKind};
pub use socks5::{
    SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, TargetAddr, encode_udp_associate_frame,
    try_decode_udp_associate_frame,
};
pub use traffic_pattern::{
    LowEntropyMaskRotation, LowEntropyMode, LowEntropyPattern, NoncePattern, NonceType,
    PaddingPattern, TcpFragment, TcpFragmentTarget, TrafficPattern, TrafficPatternConfig,
};
