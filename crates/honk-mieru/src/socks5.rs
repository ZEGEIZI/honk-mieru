//! SOCKS5 handshake (`CONNECT` & `UDP ASSOCIATE`), 0-RTT `EarlyStream`, and
//! `PacketOverStream` (`0x00 || len || data || 0xff`) framing mirroring
//! `enfein/mieru/v3/apis/{model,internal,common}`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{MieruError, Result};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

pub const SOCKS5_REPLY_SUCCESS: u8 = 0x00;

/// Target destination encoded in SOCKS5 requests and UDP datagram headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_target(addr: SocketAddr, domain: Option<&str>) -> Self {
        match domain.filter(|d| !d.is_empty() && d.len() <= 255) {
            Some(d) => Self::Domain(d.to_owned(), addr.port()),
            None => Self::Socket(addr),
        }
    }

    pub fn encode_socks5_addr(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Socket(SocketAddr::V4(v4)) => {
                out.push(SOCKS5_ATYP_IPV4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                    out.push(SOCKS5_ATYP_IPV4);
                    out.extend_from_slice(&mapped.octets());
                } else {
                    out.push(SOCKS5_ATYP_IPV6);
                    out.extend_from_slice(&v6.ip().octets());
                }
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                if host.is_empty() || host.len() > 255 {
                    return Err(MieruError::InvalidConfig(format!(
                        "invalid domain length {}",
                        host.len()
                    )));
                }
                out.push(SOCKS5_ATYP_DOMAIN);
                out.push(host.len() as u8);
                out.extend_from_slice(host.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode_socks5_addr(slice: &[u8]) -> Result<(Self, usize)> {
        let (&atyp, rest) = slice
            .split_first()
            .ok_or_else(|| MieruError::Protocol("truncated socks5 address".into()))?;
        match atyp {
            SOCKS5_ATYP_IPV4 => {
                if rest.len() < 6 {
                    return Err(MieruError::Protocol("truncated socks5 ipv4".into()));
                }
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            SOCKS5_ATYP_IPV6 => {
                if rest.len() < 18 {
                    return Err(MieruError::Protocol("truncated socks5 ipv6".into()));
                }
                let octets: [u8; 16] = rest[..16].try_into().expect("checked");
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                let addr = match ip.to_ipv4_mapped() {
                    Some(v4) => SocketAddr::new(IpAddr::V4(v4), port),
                    None => SocketAddr::new(IpAddr::V6(ip), port),
                };
                Ok((Self::Socket(addr), 19))
            }
            SOCKS5_ATYP_DOMAIN => {
                if rest.is_empty() {
                    return Err(MieruError::Protocol("truncated socks5 domain len".into()));
                }
                let len = rest[0] as usize;
                if rest.len() < 1 + len + 2 {
                    return Err(MieruError::Protocol("truncated socks5 domain".into()));
                }
                let domain = std::str::from_utf8(&rest[1..1 + len])
                    .map_err(|_| MieruError::Protocol("non-UTF8 socks5 domain".into()))?
                    .to_owned();
                let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
                Ok((Self::Domain(domain, port), 1 + 1 + len + 2))
            }
            other => Err(MieruError::Protocol(format!(
                "unrecognized socks5 address type {other:#04x}"
            ))),
        }
    }
}

pub fn encode_socks5_request(cmd: u8, target: &TargetAddr) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[SOCKS5_VERSION, cmd, 0x00]);
    target.encode_socks5_addr(&mut out)?;
    Ok(out)
}

/// Read and validate a SOCKS5 reply (`VER REP RSV ATYP BND.ADDR BND.PORT`).
pub async fn read_socks5_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<TargetAddr> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await.map_err(MieruError::Io)?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(MieruError::Protocol(format!(
            "invalid socks5 response version {}",
            hdr[0]
        )));
    }
    let reply = hdr[1];
    let atyp = hdr[3];
    let addr = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut body = [0u8; 6];
            reader.read_exact(&mut body).await.map_err(MieruError::Io)?;
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut body = [0u8; 18];
            reader.read_exact(&mut body).await.map_err(MieruError::Io)?;
            let octets: [u8; 16] = body[..16].try_into().expect("fixed");
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([body[16], body[17]]);
            TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            reader
                .read_exact(&mut len_buf)
                .await
                .map_err(MieruError::Io)?;
            let len = len_buf[0] as usize;
            let mut body = vec![0u8; len + 2];
            reader.read_exact(&mut body).await.map_err(MieruError::Io)?;
            let domain = String::from_utf8(body[..len].to_vec())
                .map_err(|_| MieruError::Protocol("non-UTF8 socks5 bind domain".into()))?;
            let port = u16::from_be_bytes([body[len], body[len + 1]]);
            TargetAddr::Domain(domain, port)
        }
        other => {
            return Err(MieruError::Protocol(format!(
                "unrecognized socks5 response atyp {other:#04x}"
            )));
        }
    };
    if reply != SOCKS5_REPLY_SUCCESS {
        return Err(MieruError::Socks5Reply(reply));
    }
    Ok(addr)
}

/// Complete a standard 1-RTT Mieru SOCKS5 handshake on `stream`.
pub async fn post_dial_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cmd: u8,
    target: &TargetAddr,
) -> Result<TargetAddr> {
    let req = encode_socks5_request(cmd, target)?;
    stream.write_all(&req).await.map_err(MieruError::Io)?;
    stream.flush().await.map_err(MieruError::Io)?;
    read_socks5_response(stream).await
}

/// Encode a single SOCKS5 UDP datagram wrapped in Mieru's `PacketOverStream`
/// framing: `0x00 || u16_be(inner_len) || (0x00 0x00 0x00 ATYP ADDR PORT DATA) || 0xff`.
pub fn encode_udp_associate_frame(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let mut inner = Vec::with_capacity(3 + 260 + payload.len());
    inner.extend_from_slice(&[0x00, 0x00, 0x00]);
    target.encode_socks5_addr(&mut inner)?;
    inner.extend_from_slice(payload);
    if inner.len() > u16::MAX as usize {
        return Err(MieruError::Protocol(format!(
            "UDP packet length {} exceeds 65535",
            inner.len()
        )));
    }
    let mut framed = Vec::with_capacity(4 + inner.len());
    framed.push(0x00);
    framed.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    framed.extend_from_slice(&inner);
    framed.push(0xff);
    Ok(framed)
}

/// Decode one complete `PacketOverStream` UDP associate frame from a byte buffer.
/// Returns `Ok(None)` if more bytes are needed, or `Ok(Some((peer, payload, wire_consumed)))`.
pub fn try_decode_udp_associate_frame(buf: &[u8]) -> Result<Option<(TargetAddr, Vec<u8>, usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != 0x00 {
        return Err(MieruError::Protocol(format!(
            "invalid PacketOverStream prefix {:#04x}",
            buf[0]
        )));
    }
    if buf.len() < 3 {
        return Ok(None);
    }
    let inner_len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
    let total_len = 3 + inner_len + 1;
    if buf.len() < total_len {
        return Ok(None);
    }
    if buf[3 + inner_len] != 0xff {
        return Err(MieruError::Protocol(format!(
            "invalid PacketOverStream suffix {:#04x}",
            buf[3 + inner_len]
        )));
    }
    let inner = &buf[3..3 + inner_len];
    if inner.len() < 7 {
        return Err(MieruError::Protocol(format!(
            "UDP associate packet too short ({} bytes)",
            inner.len()
        )));
    }
    if inner[0] != 0x00 || inner[1] != 0x00 {
        return Err(MieruError::Protocol("invalid socks5 UDP RSV bytes".into()));
    }
    if inner[2] != 0x00 {
        return Err(MieruError::Protocol(
            "socks5 UDP fragmentation is unsupported".into(),
        ));
    }
    let (peer, addr_len) = TargetAddr::decode_socks5_addr(&inner[3..])?;
    let payload = inner[3 + addr_len..].to_vec();
    Ok(Some((peer, payload, total_len)))
}

/// 0-RTT stream wrapper (`HANDSHAKE_NO_WAIT`): coalesces the SOCKS5 request
/// with the first application write, and verifies/strips the SOCKS5 response
/// header before delivering application read bytes.
pub struct EarlyStream<S> {
    inner: S,
    pending_req: Option<Vec<u8>>,
    request_flushed: bool,
    opening_reader: Option<Waker>,
    opening_writer: Option<Waker>,
    resp_state: RespReadState,
}

enum RespReadState {
    Header { buf: [u8; 4], pos: usize },
    DomainLen { reply: u8 },
    Body { reply: u8, buf: Vec<u8>, pos: usize },
    Done,
}

impl<S> EarlyStream<S> {
    pub fn new(inner: S, encoded_socks5_req: Vec<u8>) -> Self {
        Self {
            inner,
            pending_req: Some(encoded_socks5_req),
            request_flushed: false,
            opening_reader: None,
            opening_writer: None,
            resp_state: RespReadState::Header {
                buf: [0; 4],
                pos: 0,
            },
        }
    }

    pub fn request_sent(&self) -> bool {
        self.request_flushed
    }

    pub fn response_confirmed(&self) -> bool {
        matches!(self.resp_state, RespReadState::Done)
    }
}

struct WakeBoth(Waker, Waker);

impl Wake for WakeBoth {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EarlyStream<S> {
    // Either half of a split stream may drive the initial write and flush.
    // A carrier may keep only its last writer waker. Register both tasks when
    // they contend so cancelling the latest poll cannot strand the other half.
    fn poll_open(&mut self, cx: &mut Context<'_>, write: Option<&[u8]>) -> Poll<io::Result<usize>> {
        if self.request_flushed {
            return Poll::Ready(Ok(0));
        }
        let waiting = if write.is_some() {
            &self.opening_reader
        } else {
            &self.opening_writer
        };
        let buf = write.unwrap_or_default();
        let result = match waiting {
            Some(other) if !other.will_wake(cx.waker()) => {
                let both = Waker::from(Arc::new(WakeBoth(cx.waker().clone(), other.clone())));
                self.poll_request(&mut Context::from_waker(&both), buf)
            }
            _ => self.poll_request(cx, buf),
        };
        let (caller, other) = if write.is_some() {
            (&mut self.opening_writer, &mut self.opening_reader)
        } else {
            (&mut self.opening_reader, &mut self.opening_writer)
        };
        if result.is_pending() {
            *caller = Some(cx.waker().clone());
        } else {
            *caller = None;
            if let Some(waker) = other.take() {
                waker.wake();
            }
        }
        result
    }

    fn poll_request(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        while let Some(req) = &mut self.pending_req {
            let header = req.len();
            let room = crate::protocol::segment::MAX_PDU.saturating_sub(header);
            req.extend_from_slice(&buf[..buf.len().min(room)]);
            let result = Pin::new(&mut self.inner).poll_write(cx, req);
            // A Pending write may be cancelled or retried with a different buffer.
            req.truncate(header);
            let written = std::task::ready!(result)?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if written < header {
                req.drain(..written);
                continue;
            }
            self.pending_req = None;
            if written > header {
                return Poll::Ready(Ok(written - header));
            }
        }
        std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.request_flushed = true;
        Poll::Ready(Ok(0))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EarlyStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = std::task::ready!(self.poll_open(cx, Some(buf)))?;
        if written != 0 || buf.is_empty() {
            return Poll::Ready(Ok(written));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.request_flushed {
            return Pin::new(&mut self.inner).poll_flush(cx);
        }
        self.poll_open(cx, Some(&[])).map_ok(|_| ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_open(cx, Some(&[])))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EarlyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_open(cx, None))?;

        loop {
            match &mut this.resp_state {
                RespReadState::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                RespReadState::Header { buf: hdr, pos } => {
                    while *pos < 4 {
                        let mut rb = ReadBuf::new(&mut hdr[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading 0-RTT socks5 response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if hdr[0] != SOCKS5_VERSION {
                        return Poll::Ready(Err(MieruError::Protocol(format!(
                            "invalid socks5 response version {}",
                            hdr[0]
                        ))
                        .into_io_error()));
                    }
                    let reply = hdr[1];
                    match hdr[3] {
                        SOCKS5_ATYP_IPV4 => {
                            this.resp_state = RespReadState::Body {
                                reply,
                                buf: vec![0; 6],
                                pos: 0,
                            };
                        }
                        SOCKS5_ATYP_IPV6 => {
                            this.resp_state = RespReadState::Body {
                                reply,
                                buf: vec![0; 18],
                                pos: 0,
                            };
                        }
                        SOCKS5_ATYP_DOMAIN => {
                            this.resp_state = RespReadState::DomainLen { reply };
                        }
                        other => {
                            return Poll::Ready(Err(MieruError::Protocol(format!(
                                "unrecognized socks5 response atyp {other:#04x}"
                            ))
                            .into_io_error()));
                        }
                    }
                }
                RespReadState::DomainLen { reply } => {
                    let reply = *reply;
                    let mut len_b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut len_b);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if rb.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading socks5 domain length",
                                )));
                            }
                            this.resp_state = RespReadState::Body {
                                reply,
                                buf: vec![0; len_b[0] as usize + 2],
                                pos: 0,
                            };
                        }
                    }
                }
                RespReadState::Body {
                    reply,
                    buf: body,
                    pos,
                } => {
                    while *pos < body.len() {
                        let mut rb = ReadBuf::new(&mut body[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading socks5 response address",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if *reply != SOCKS5_REPLY_SUCCESS {
                        return Poll::Ready(Err(MieruError::Socks5Reply(*reply).into_io_error()));
                    }
                    this.resp_state = RespReadState::Done;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_associate_frame_roundtrip_all_address_types_and_empty() {
        for (target, payload) in [
            (
                TargetAddr::Socket("1.2.3.4:53".parse().unwrap()),
                b"dns-query".as_slice(),
            ),
            (
                TargetAddr::Socket("[2001:db8::1]:443".parse().unwrap()),
                b"".as_slice(),
            ),
            (
                TargetAddr::Domain("example.com".into(), 8080),
                b"hello udp".as_slice(),
            ),
        ] {
            let wire = encode_udp_associate_frame(&target, payload).unwrap();
            let (decoded_peer, decoded_payload, consumed) =
                try_decode_udp_associate_frame(&wire).unwrap().unwrap();
            assert_eq!(consumed, wire.len());
            assert_eq!(decoded_peer, target);
            assert_eq!(decoded_payload, payload);
        }
    }

    #[tokio::test]
    async fn split_handshake_wakes_both_halves_under_backpressure() {
        let (io, mut peer) = tokio::io::duplex(1);
        let (mut reader, mut writer) = tokio::io::split(EarlyStream::new(io, b"HEAD".to_vec()));
        let exchange = async {
            let read = tokio::spawn(async move { reader.read_u8().await.unwrap() });
            tokio::task::yield_now().await;
            let write = tokio::spawn(async move { writer.write_all(b"x").await.unwrap() });
            tokio::task::yield_now().await;
            let mut received = [0; 5];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"HEADx");
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, 42])
                .await
                .unwrap();
            assert_eq!(read.await.unwrap(), 42);
            write.await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), exchange)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cancelled_writer_cannot_strand_the_opening_reader() {
        let (io, mut peer) = tokio::io::duplex(1);
        let (mut reader, mut writer) = tokio::io::split(EarlyStream::new(io, b"HEAD".to_vec()));
        let exchange = async {
            let (started, ready) = tokio::sync::oneshot::channel();
            let read = tokio::spawn(async move {
                std::future::poll_fn(|cx| {
                    let mut byte = [0; 1];
                    assert!(
                        Pin::new(&mut reader)
                            .poll_read(cx, &mut ReadBuf::new(&mut byte))
                            .is_pending()
                    );
                    Poll::Ready(())
                })
                .await;
                started.send(()).unwrap();
                reader.read_u8().await.unwrap()
            });
            ready.await.unwrap();
            let write = tokio::spawn(async move {
                std::future::poll_fn(|cx| {
                    assert!(Pin::new(&mut writer).poll_write(cx, b"x").is_pending());
                    Poll::Ready(())
                })
                .await;
            });
            write.await.unwrap();
            let mut received = [0; 4];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"HEAD");
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, 42])
                .await
                .unwrap();
            assert_eq!(read.await.unwrap(), 42);
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), exchange)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cancelled_first_write_cannot_send_stale_application_bytes() {
        let (io, mut peer) = tokio::io::duplex(4);
        let mut stream = EarlyStream::new(io, b"HEAD".to_vec());
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut Context::from_waker(std::task::Waker::noop()), b"old")
                .is_pending()
        );
        let mut header = [0; 4];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"HEAD");
        assert_eq!(stream.write(b"x").await.unwrap(), 1);
        assert_eq!(peer.read_u8().await.unwrap(), b'x');
    }

    #[tokio::test]
    async fn first_write_reports_only_accepted_application_bytes() {
        let (io, mut peer) = tokio::io::duplex(6);
        let mut stream = EarlyStream::new(io, b"HEAD".to_vec());
        let written = Pin::new(&mut stream)
            .poll_write(&mut Context::from_waker(std::task::Waker::noop()), b"data");
        assert!(matches!(written, Poll::Ready(Ok(2))));
        assert!(!stream.request_sent());
        stream.flush().await.unwrap();
        assert!(stream.request_sent());
        let mut received = [0; 6];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"HEADda");
        stream.write_all(b"ta").await.unwrap();
        peer.read_exact(&mut received[..2]).await.unwrap();
        assert_eq!(&received[..2], b"ta");
    }

    #[tokio::test]
    async fn refused_target_never_confirms_or_delivers_application_bytes() {
        let (io, mut peer) = tokio::io::duplex(64);
        let mut stream = EarlyStream::new(io, b"HEAD".to_vec());
        peer.write_all(&[5, 5, 0, 1, 127, 0, 0, 1, 0, 80, 42])
            .await
            .unwrap();
        for _ in 0..2 {
            let error = stream.read_u8().await.unwrap_err();
            assert!(matches!(
                error.get_ref().and_then(|e| e.downcast_ref::<MieruError>()),
                Some(MieruError::Socks5Reply(5))
            ));
            assert!(!stream.response_confirmed());
        }
    }

    #[tokio::test]
    async fn early_stream_coalesces_request_and_strips_response() {
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let target = TargetAddr::Socket("93.184.216.34:80".parse().unwrap());
        let req = encode_socks5_request(SOCKS5_CMD_CONNECT, &target).unwrap();
        let req_len = req.len();
        let mut early = EarlyStream::new(client_io, req.clone());

        let server = tokio::spawn(async move {
            let mut got = vec![0u8; req_len + 4];
            server_io.read_exact(&mut got).await.unwrap();
            assert_eq!(&got[..req_len], &req[..]);
            assert_eq!(&got[req_len..], b"PING");
            // Reply with SOCKS5 success + "PONG"
            server_io
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, b'P', b'O', b'N', b'G'])
                .await
                .unwrap();
            server_io.flush().await.unwrap();
        });

        early.write_all(b"PING").await.unwrap();
        early.flush().await.unwrap();
        let mut resp = [0u8; 4];
        early.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"PONG");
        assert!(early.response_confirmed());
        server.await.unwrap();
    }
}
