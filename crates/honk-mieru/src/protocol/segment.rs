//! Segment and ordered segment queue mirroring `enfein/mieru/v3/pkg/protocol/segment.go`.

use std::collections::BTreeMap;
use std::time::Duration;

use super::TransportKind;
use super::low_entropy::{LOW_ENTROPY_CHUNK_LEN, build_low_entropy_params};
use super::metadata::{Metadata, ProtocolType};
use super::underlay_packet::PACKET_OVERHEAD;
use crate::error::{MieruError, Result};
use crate::traffic_pattern::LowEntropyMode;

/// Maximum application write chunk without splitting into multiple PDU calls.
pub const MAX_PDU: usize = 32 * 1024;

/// Maximum retransmissions of one UDP data/open segment before session failure.
pub const TX_COUNT_LIMIT: u8 = 20;

/// Compute the maximum plaintext fragment size for a given MTU, transport, and low-entropy mode.
pub fn max_fragment_size(
    mtu: usize,
    transport: TransportKind,
    mode: LowEntropyMode,
) -> Result<usize> {
    let base = match transport {
        TransportKind::Stream => MAX_PDU,
        TransportKind::Packet => mtu.saturating_sub(PACKET_OVERHEAD),
    };
    if mode == LowEntropyMode::Off {
        return Ok(base);
    }
    let params = build_low_entropy_params(mode)?;
    match transport {
        TransportKind::Stream => {
            let max_chunks = (u16::MAX as usize) / LOW_ENTROPY_CHUNK_LEN;
            Ok(base.min(max_chunks * params.source_bytes_per_chunk))
        }
        TransportKind::Packet => {
            let mtu_chunks = base / LOW_ENTROPY_CHUNK_LEN;
            if mtu_chunks == 0 {
                return Err(MieruError::Protocol(format!(
                    "MTU {mtu} has no capacity for a low-entropy chunk"
                )));
            }
            Ok(mtu_chunks * params.source_bytes_per_chunk)
        }
    }
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub metadata: Metadata,
    pub payload: Vec<u8>,
    pub transport: TransportKind,
    pub ack_count: u8,
    pub tx_count: u8,
    pub tx_time_us: i64,
    pub tx_timeout: Duration,
}

impl Segment {
    pub fn protocol(&self) -> ProtocolType {
        self.metadata.protocol()
    }

    pub fn seq(&self) -> u32 {
        self.metadata.seq()
    }

    pub fn session_id(&self) -> u32 {
        self.metadata.session_id()
    }
}

/// Bounded sequence-ordered segment map mirroring Go's `segmentTree`.
#[derive(Debug)]
pub struct SegmentQueue {
    map: BTreeMap<u32, Segment>,
    cap: usize,
}

impl SegmentQueue {
    pub fn new(cap: usize) -> Self {
        assert!(cap > 0);
        Self {
            map: BTreeMap::new(),
            cap,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.cap.saturating_sub(self.map.len())
    }

    pub fn insert(&mut self, seg: Segment) -> bool {
        let seq = seg.seq();
        if !self.map.contains_key(&seq) && self.map.len() >= self.cap {
            return false;
        }
        self.map.insert(seq, seg);
        true
    }

    pub fn min_seq(&self) -> Option<u32> {
        self.map.keys().next().copied()
    }

    pub fn max_seq(&self) -> Option<u32> {
        self.map.keys().next_back().copied()
    }

    pub fn peek_min(&self) -> Option<&Segment> {
        self.map.values().next()
    }

    pub fn pop_min(&mut self) -> Option<Segment> {
        self.map.pop_first().map(|(_, v)| v)
    }

    pub fn pop_min_if(&mut self, pred: impl FnOnce(&Segment) -> bool) -> Option<Segment> {
        let first = self.map.values().next()?;
        if pred(first) {
            self.map.pop_first().map(|(_, v)| v)
        } else {
            None
        }
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&u32, &mut Segment)> {
        self.map.iter_mut()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_entropy_mode32_stream_fragment_cap() {
        assert_eq!(
            max_fragment_size(1400, TransportKind::Stream, LowEntropyMode::Mode32).unwrap(),
            32_764
        );
        assert_eq!(
            max_fragment_size(1400, TransportKind::Stream, LowEntropyMode::Off).unwrap(),
            32_768
        );
    }
}
