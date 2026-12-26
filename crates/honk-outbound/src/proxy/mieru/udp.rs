//! Framed Full-Cone UDP ASSOCIATE transport over a Mieru session stream.
//!
//! Wire framing matches `enfein/mieru/v3/apis/common/{packet_over_stream,udp_associate_wrapper}.go`:
//! ```text
//! 0x00 | u16_be(inner_len) | 0x00 0x00 0x00 | ATYP | ADDR | PORT | PAYLOAD | 0xff
//! ```
//! One stream carries every destination of a client source (`MultiTargetTransport`)
//! and returns the server-reported real peer on receive. Partial writes cancelled
//! mid-frame poison the stream via [`FramePoison`] so subsequent sends fail with
//! `FrameInterrupted` rather than corrupting the byte stream.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};

use super::stream::classify_stream_io_error;
use crate::proxy::addr::{self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, ReplyPorts, SocksAddr};
use crate::proxy::{
    AsyncReadWrite, FramePoison, MultiTargetTransport, PacketRejection, PacketSend, PacketSlots,
    PacketTransport, RecvUdpFuture, SendUdpFuture,
};

const PACKET_PREFIX: u8 = 0x00;
const PACKET_SUFFIX: u8 = 0xff;
// Maximum SOCKS5 UDP inner length representable in PacketOverStream's u16 length.
const MAX_INNER_LEN: usize = u16::MAX as usize;
// Worst-case numeric header is 3 (RSV/FRAG) + 1 (ATYP) + 16 (IPv6) + 2 (PORT) = 22 bytes.
const MAX_SAFE_PAYLOAD_LEN: u16 = (MAX_INNER_LEN - 22) as u16;
const MAX_READ_BUFFER_BYTES: usize = 128 * 1024;

struct MieruUdpWriter {
    stream: WriteHalf<Box<dyn AsyncReadWrite>>,
    scratch: Vec<u8>,
}

struct MieruUdpReader {
    stream: ReadHalf<Box<dyn AsyncReadWrite>>,
    buffered: BytesMut,
}

impl MieruUdpReader {
    fn new(stream: ReadHalf<Box<dyn AsyncReadWrite>>) -> Self {
        Self {
            stream,
            buffered: BytesMut::with_capacity(32 << 10),
        }
    }

    fn backlog(&self) -> bool {
        !self.buffered.is_empty()
    }

    async fn recv_batch(
        &mut self,
        slots: &mut PacketSlots<'_>,
        relay_addr: SocketAddr,
        domain: addr::ReplyDomain<'_>,
    ) -> io::Result<(usize, Option<(usize, SocketAddr)>)> {
        if slots.len() == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut filled = 0;
        let mut first = None;

        loop {
            match decode_next_frame(&self.buffered, relay_addr, domain) {
                Ok(Some(DecodedFrame::Deliver {
                    payload_range,
                    frame_end,
                    peer,
                })) => {
                    let payload_len = payload_range.len();
                    let dst = match slots {
                        PacketSlots::One(buf) => &mut **buf,
                        PacketSlots::Batch(batch) => &mut batch[filled].wire[..],
                    };
                    if payload_len > dst.len() {
                        if filled != 0 {
                            break;
                        }
                        self.buffered.advance(frame_end);
                        crate::proxy::uot::release_drained_jumbo(&mut self.buffered);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Mieru UDP frame exceeds receive buffer",
                        ));
                    }
                    dst[..payload_len].copy_from_slice(&self.buffered[payload_range]);
                    if let PacketSlots::Batch(batch) = slots {
                        batch[filled].packet = Ok(Some((0..payload_len, peer)));
                    }
                    first.get_or_insert((payload_len, peer));
                    filled += 1;
                    self.buffered.advance(frame_end);
                    crate::proxy::uot::release_drained_jumbo(&mut self.buffered);
                    if filled == slots.len() {
                        break;
                    }
                }
                Ok(Some(DecodedFrame::DropUnprojectable { frame_end })) => {
                    // Consume the whole frame so an unprojectable domain reply never
                    // triggers local DNS or stalls subsequent frames.
                    self.buffered.advance(frame_end);
                    crate::proxy::uot::release_drained_jumbo(&mut self.buffered);
                }
                Ok(None) if filled != 0 => break,
                Ok(None) => {
                    if self.buffered.len() >= MAX_READ_BUFFER_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Mieru UDP receive buffer exceeded",
                        ));
                    }
                    let n = self
                        .stream
                        .read_buf(&mut self.buffered)
                        .await
                        .map_err(classify_stream_io_error)?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Mieru UDP associate stream closed",
                        ));
                    }
                }
                Err(_) if filled != 0 => break,
                Err(error) => return Err(error),
            }
        }

        Ok((filled, first))
    }
}

enum DecodedFrame {
    Deliver {
        payload_range: std::ops::Range<usize>,
        frame_end: usize,
        peer: SocketAddr,
    },
    DropUnprojectable {
        frame_end: usize,
    },
}

fn decode_next_frame(
    wire: &[u8],
    relay_addr: SocketAddr,
    domain: addr::ReplyDomain<'_>,
) -> io::Result<Option<DecodedFrame>> {
    if wire.is_empty() {
        return Ok(None);
    }
    if wire[0] != PACKET_PREFIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid Mieru UDP frame prefix {:#04x}", wire[0]),
        ));
    }
    if wire.len() < 3 {
        return Ok(None);
    }
    let inner_len = u16::from_be_bytes([wire[1], wire[2]]) as usize;
    let frame_end = 3 + inner_len + 1;
    if wire.len() < frame_end {
        return Ok(None);
    }
    if wire[3 + inner_len] != PACKET_SUFFIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid Mieru UDP frame suffix {:#04x}",
                wire[3 + inner_len]
            ),
        ));
    }
    let inner = &wire[3..3 + inner_len];
    if inner.len() < 4 || inner[0] != 0 || inner[1] != 0 || inner[2] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Mieru SOCKS5 UDP header",
        ));
    }
    let atyp = inner[3];
    let (peer, header_len) = match atyp {
        ATYP_IPV4 => {
            if inner.len() < 3 + 1 + 4 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated Mieru IPv4 UDP address",
                ));
            }
            let ip = Ipv4Addr::new(inner[4], inner[5], inner[6], inner[7]);
            let port = u16::from_be_bytes([inner[8], inner[9]]);
            (Some(SocketAddr::new(ip.into(), port)), 3 + 1 + 4 + 2)
        }
        ATYP_IPV6 => {
            if inner.len() < 3 + 1 + 16 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated Mieru IPv6 UDP address",
                ));
            }
            let octets: [u8; 16] = inner[4..20].try_into().unwrap();
            let ip = Ipv6Addr::from(octets).to_canonical();
            let port = u16::from_be_bytes([inner[20], inner[21]]);
            (Some(SocketAddr::new(ip, port)), 3 + 1 + 16 + 2)
        }
        ATYP_DOMAIN => {
            if inner.len() < 3 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated Mieru domain UDP address",
                ));
            }
            let dlen = inner[4] as usize;
            let total = 3 + 1 + 1 + dlen + 2;
            if dlen == 0 || inner.len() < total {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Mieru domain UDP address",
                ));
            }
            let name_bytes = &inner[5..5 + dlen];
            let port = u16::from_be_bytes([inner[5 + dlen], inner[6 + dlen]]);
            (domain.peer(relay_addr, name_bytes, port), total)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                addr::UnknownReplyAddressType(other),
            ));
        }
    };

    match peer {
        Some(peer) => Ok(Some(DecodedFrame::Deliver {
            payload_range: (3 + header_len)..(3 + inner_len),
            frame_end,
            peer,
        })),
        None => Ok(Some(DecodedFrame::DropUnprojectable { frame_end })),
    }
}

/// Framed Full-Cone UDP transport over one Mieru UDP ASSOCIATE session stream.
pub(crate) struct MieruUdpTransport {
    writer: tokio::sync::Mutex<MieruUdpWriter>,
    poison: FramePoison,
    reader: tokio::sync::Mutex<MieruUdpReader>,
    buffered_backlog: AtomicBool,
    relay_addr: SocketAddr,
    domain: Option<Box<str>>,
    reply_ports: ReplyPorts,
    // Drop order: writer/reader close the stream before releasing the owner guard.
    _owner: Option<Box<dyn Send + Sync>>,
}

impl fmt::Debug for MieruUdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruUdpTransport")
            .field("relay_addr", &self.relay_addr)
            .field("torn", &self.poison.is_set())
            .finish()
    }
}

impl MieruUdpTransport {
    pub(super) fn new(
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        owner: Option<Box<dyn Send + Sync>>,
    ) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            writer: tokio::sync::Mutex::new(MieruUdpWriter {
                stream: wr,
                scratch: Vec::new(),
            }),
            poison: FramePoison::default(),
            reader: tokio::sync::Mutex::new(MieruUdpReader::new(rd)),
            buffered_backlog: AtomicBool::new(false),
            relay_addr: target,
            domain: domain.map(Box::from),
            reply_ports: ReplyPorts::default(),
            _owner: owner,
        }
    }

    async fn send_frame(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> io::Result<()> {
        let addr = SocksAddr::new(target, domain)?;
        let inner_len = 3 + addr.encoded_len() + data.len();
        if inner_len > MAX_INNER_LEN {
            return Err(PacketRejection::InvalidSize.into());
        }
        let Ok(mut writer) = self.writer.try_lock() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Mieru UDP writer is busy",
            ));
        };

        let MieruUdpWriter { stream, scratch } = &mut *writer;
        let mut jumbo = Vec::new();
        let frame = crate::proxy::packet::frame_storage(scratch, &mut jumbo, 4 + inner_len);
        frame.push(PACKET_PREFIX);
        frame.extend_from_slice(&(inner_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00, 0x00]);
        addr.encode(frame);
        frame.extend_from_slice(data);
        frame.push(PACKET_SUFFIX);

        self.poison
            .write_frame(stream, frame, admitted, Some(false), current)
            .await
            .map_err(classify_stream_io_error)
    }
}

impl PacketTransport for MieruUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        Some(self)
    }

    fn frame_stream_torn(&self) -> bool {
        self.poison.is_set()
    }

    fn max_payload_size(&self) -> u16 {
        MAX_SAFE_PAYLOAD_LEN
    }

    fn size_rejection_is_packet_local(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(true) {
            return SendUdpFuture::Rejected(reason);
        }
        let (target, domain) = send.target(self.relay_addr, self.domain.as_deref());
        let domain = addr::dialed_name(self.domain.as_deref(), domain);
        SendUdpFuture::stateful(self.send_frame(
            target,
            domain,
            send.data,
            send.admitted,
            send.current,
        ))
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let mut rd = self.reader.lock().await;
            let result = rd
                .recv_batch(
                    &mut slots,
                    self.relay_addr,
                    self.reply_ports.bind(self.domain.as_deref()),
                )
                .await;
            self.buffered_backlog.store(rd.backlog(), Ordering::Release);
            result
        })
    }

    fn receive_backlog(&self) -> bool {
        self.buffered_backlog.load(Ordering::Acquire)
    }
}

impl MultiTargetTransport for MieruUdpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }
}
