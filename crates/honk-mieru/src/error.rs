use std::io;

use thiserror::Error;

/// Typed Mieru client errors, keeping carrier/protocol faults separate from
/// remote SOCKS5 target refusals so callers (such as Score v2) can attribute
/// failures accurately.
#[derive(Debug, Error)]
pub enum MieruError {
    #[error("invalid mieru configuration: {0}")]
    InvalidConfig(String),

    #[error("underlay connect failed: {0}")]
    Connect(#[source] io::Error),

    #[error("underlay I/O error: {0}")]
    Io(#[source] io::Error),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("mieru underlay closed")]
    UnderlayClosed,

    #[error("mieru session closed")]
    SessionClosed,

    #[error("operation timed out")]
    Timeout,

    #[error("client is closed")]
    ClientClosed,

    /// The remote `mita` server accepted the session and explicitly rejected
    /// the requested destination with a non-zero SOCKS5 reply code.
    #[error("remote socks5 target refused with reply code {0:#04x}")]
    Socks5Reply(u8),
}

impl MieruError {
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Io(e) | Self::Connect(e) => e,
            Self::Timeout => io::Error::new(io::ErrorKind::TimedOut, self),
            Self::UnderlayClosed | Self::SessionClosed | Self::ClientClosed => {
                io::Error::new(io::ErrorKind::BrokenPipe, self)
            }
            Self::Socks5Reply(code) => {
                let kind = match code {
                    0x03 => io::ErrorKind::NetworkUnreachable,
                    0x04 => io::ErrorKind::HostUnreachable,
                    0x05 => io::ErrorKind::ConnectionRefused,
                    0x02 => io::ErrorKind::PermissionDenied,
                    0x06 => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, Self::Socks5Reply(code))
            }
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

pub type Result<T> = std::result::Result<T, MieruError>;
