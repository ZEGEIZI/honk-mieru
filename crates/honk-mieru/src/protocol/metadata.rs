//! 32-byte Mieru v3 segment metadata wire codec mirroring
//! `enfein/mieru/v3/pkg/protocol/metadata.go`.

use std::time::{SystemTime, UNIX_EPOCH};

use super::low_entropy::{
    LOW_ENTROPY_CHUNK_LEN, low_entropy_encoded_payload_len, validate_low_entropy_codec_params,
};
use super::segment::MAX_PDU;
use crate::error::{MieruError, Result};
use crate::mathext::within_range_u32;
use crate::traffic_pattern::{LowEntropyMaskRotation, LowEntropyMode};

pub const METADATA_LENGTH: usize = 32;
pub const MAX_SESSION_OPEN_PAYLOAD: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtocolType {
    CloseConnRequest = 0,
    CloseConnResponse = 1,
    OpenSessionRequest = 2,
    OpenSessionResponse = 3,
    CloseSessionRequest = 4,
    CloseSessionResponse = 5,
    DataClientToServer = 6,
    DataServerToClient = 7,
    AckClientToServer = 8,
    AckServerToClient = 9,
    DataClientToServerLowEntropy = 10,
    DataServerToClientLowEntropy = 11,
}

impl ProtocolType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CloseConnRequest),
            1 => Some(Self::CloseConnResponse),
            2 => Some(Self::OpenSessionRequest),
            3 => Some(Self::OpenSessionResponse),
            4 => Some(Self::CloseSessionRequest),
            5 => Some(Self::CloseSessionResponse),
            6 => Some(Self::DataClientToServer),
            7 => Some(Self::DataServerToClient),
            8 => Some(Self::AckClientToServer),
            9 => Some(Self::AckServerToClient),
            10 => Some(Self::DataClientToServerLowEntropy),
            11 => Some(Self::DataServerToClientLowEntropy),
            _ => None,
        }
    }

    pub const fn is_session(self) -> bool {
        matches!(
            self,
            Self::OpenSessionRequest
                | Self::OpenSessionResponse
                | Self::CloseSessionRequest
                | Self::CloseSessionResponse
        )
    }

    pub const fn is_low_entropy(self) -> bool {
        matches!(
            self,
            Self::DataClientToServerLowEntropy | Self::DataServerToClientLowEntropy
        )
    }

    pub const fn is_data(self) -> bool {
        matches!(self, Self::DataClientToServer | Self::DataServerToClient) || self.is_low_entropy()
    }

    pub const fn is_ack(self) -> bool {
        matches!(self, Self::AckClientToServer | Self::AckServerToClient)
    }

    pub const fn is_data_ack(self) -> bool {
        self.is_data() || self.is_ack()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Ok = 0,
    QuotaExhausted = 1,
}

impl StatusCode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::QuotaExhausted,
            _ => Self::Ok,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMetadata {
    pub protocol: ProtocolType,
    pub timestamp_min: u32,
    pub session_id: u32,
    pub seq: u32,
    pub status_code: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
}

impl SessionMetadata {
    pub fn marshal(&mut self) -> [u8; METADATA_LENGTH] {
        self.timestamp_min = current_timestamp_minutes();
        self.marshal_with_timestamp(self.timestamp_min)
    }

    pub fn marshal_with_timestamp(&self, timestamp_min: u32) -> [u8; METADATA_LENGTH] {
        let mut b = [0u8; METADATA_LENGTH];
        b[0] = self.protocol as u8;
        b[2..6].copy_from_slice(&timestamp_min.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14] = self.status_code;
        b[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
        b[17] = self.suffix_len;
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self> {
        Self::unmarshal_at(b, current_timestamp_minutes())
    }

    pub fn unmarshal_at(b: &[u8], now_min: u32) -> Result<Self> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol(format!(
                "metadata length {} != {METADATA_LENGTH}",
                b.len()
            )));
        }
        let protocol = ProtocolType::from_u8(b[0])
            .filter(|p| p.is_session())
            .ok_or_else(|| MieruError::Protocol(format!("invalid session protocol {}", b[0])))?;
        let timestamp_min = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        if !within_range_u32(now_min, timestamp_min, 1) {
            return Err(MieruError::Protocol(format!(
                "invalid session timestamp {}",
                timestamp_min as u64 * 60
            )));
        }
        let payload_len = u16::from_be_bytes([b[15], b[16]]);
        if payload_len as usize > MAX_SESSION_OPEN_PAYLOAD {
            return Err(MieruError::Protocol(format!(
                "session payload length {payload_len} exceeds {MAX_SESSION_OPEN_PAYLOAD}"
            )));
        }
        Ok(Self {
            protocol,
            timestamp_min,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            status_code: b[14],
            payload_len,
            suffix_len: b[17],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataAckMetadata {
    pub protocol: ProtocolType,
    pub low_entropy_mode: u8,
    pub timestamp_min: u32,
    pub session_id: u32,
    pub seq: u32,
    pub unack_seq: u32,
    pub window_size: u16,
    pub fragment: u8,
    pub prefix_len: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
    pub low_entropy_mask: u32,
    pub extracted_payload_len: u16,
    pub low_entropy_mask_rotation: u8,
}

impl DataAckMetadata {
    pub fn marshal(&mut self) -> [u8; METADATA_LENGTH] {
        self.timestamp_min = current_timestamp_minutes();
        self.marshal_with_timestamp(self.timestamp_min)
    }

    pub fn marshal_with_timestamp(&self, timestamp_min: u32) -> [u8; METADATA_LENGTH] {
        let mut b = [0u8; METADATA_LENGTH];
        b[0] = self.protocol as u8;
        if self.protocol.is_low_entropy() {
            b[1] = self.low_entropy_mode;
        }
        b[2..6].copy_from_slice(&timestamp_min.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14..18].copy_from_slice(&self.unack_seq.to_be_bytes());
        b[18..20].copy_from_slice(&self.window_size.to_be_bytes());
        b[20] = self.fragment;
        b[21] = self.prefix_len;
        b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        b[24] = self.suffix_len;
        if self.protocol.is_low_entropy() {
            b[25..29].copy_from_slice(&self.low_entropy_mask.to_be_bytes());
            b[29..31].copy_from_slice(&self.extracted_payload_len.to_be_bytes());
            b[31] = self.low_entropy_mask_rotation;
        }
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self> {
        Self::unmarshal_at(b, current_timestamp_minutes())
    }

    pub fn unmarshal_at(b: &[u8], now_min: u32) -> Result<Self> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol(format!(
                "metadata length {} != {METADATA_LENGTH}",
                b.len()
            )));
        }
        let protocol = ProtocolType::from_u8(b[0])
            .filter(|p| p.is_data_ack())
            .ok_or_else(|| MieruError::Protocol(format!("invalid data/ack protocol {}", b[0])))?;
        let timestamp_min = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        if !within_range_u32(now_min, timestamp_min, 1) {
            return Err(MieruError::Protocol(format!(
                "invalid data/ack timestamp {}",
                timestamp_min as u64 * 60
            )));
        }
        let mut das = Self {
            protocol,
            low_entropy_mode: 0,
            timestamp_min,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            unack_seq: u32::from_be_bytes([b[14], b[15], b[16], b[17]]),
            window_size: u16::from_be_bytes([b[18], b[19]]),
            fragment: b[20],
            prefix_len: b[21],
            payload_len: u16::from_be_bytes([b[22], b[23]]),
            suffix_len: b[24],
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_mask_rotation: 0,
        };
        if protocol.is_low_entropy() {
            das.low_entropy_mode = b[1];
            das.low_entropy_mask = u32::from_be_bytes([b[25], b[26], b[27], b[28]]);
            das.extracted_payload_len = u16::from_be_bytes([b[29], b[30]]);
            das.low_entropy_mask_rotation = b[31];
            validate_low_entropy_metadata(&das)?;
        }
        Ok(das)
    }
}

pub fn validate_low_entropy_metadata(das: &DataAckMetadata) -> Result<()> {
    if !das.protocol.is_low_entropy() {
        return Err(MieruError::Protocol(format!(
            "protocol {:?} is not low entropy",
            das.protocol
        )));
    }
    if das.extracted_payload_len as usize > MAX_PDU {
        return Err(MieruError::Protocol(format!(
            "invalid extracted payload length {}",
            das.extracted_payload_len
        )));
    }
    if !(das.payload_len as usize).is_multiple_of(LOW_ENTROPY_CHUNK_LEN) {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy payload length {}",
            das.payload_len
        )));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode).ok_or_else(|| {
        MieruError::Protocol(format!("invalid low entropy mode {}", das.low_entropy_mode))
    })?;
    let rotation =
        LowEntropyMaskRotation::from_u8(das.low_entropy_mask_rotation).ok_or_else(|| {
            MieruError::Protocol(format!(
                "invalid low entropy mask rotation {}",
                das.low_entropy_mask_rotation
            ))
        })?;
    validate_low_entropy_codec_params(mode, das.low_entropy_mask, rotation)?;

    if das.extracted_payload_len == 0 {
        if das.payload_len != 0 {
            return Err(MieruError::Protocol(format!(
                "low entropy payload length {} != 0",
                das.payload_len
            )));
        }
        return Ok(());
    }
    let expected = low_entropy_encoded_payload_len(das.extracted_payload_len as usize, mode)?;
    if das.payload_len != expected {
        return Err(MieruError::Protocol(format!(
            "low entropy payload length {} != expected {}",
            das.payload_len, expected
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metadata {
    Session(SessionMetadata),
    DataAck(DataAckMetadata),
}

impl Metadata {
    pub fn protocol(&self) -> ProtocolType {
        match self {
            Self::Session(s) => s.protocol,
            Self::DataAck(d) => d.protocol,
        }
    }

    pub fn session_id(&self) -> u32 {
        match self {
            Self::Session(s) => s.session_id,
            Self::DataAck(d) => d.session_id,
        }
    }

    pub fn seq(&self) -> u32 {
        match self {
            Self::Session(s) => s.seq,
            Self::DataAck(d) => d.seq,
        }
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self> {
        if b.len() != METADATA_LENGTH {
            return Err(MieruError::Protocol(format!(
                "metadata length {} != {METADATA_LENGTH}",
                b.len()
            )));
        }
        let p = ProtocolType::from_u8(b[0])
            .ok_or_else(|| MieruError::Protocol(format!("unknown protocol type {}", b[0])))?;
        if p.is_session() {
            Ok(Self::Session(SessionMetadata::unmarshal(b)?))
        } else if p.is_data_ack() {
            Ok(Self::DataAck(DataAckMetadata::unmarshal(b)?))
        } else {
            Err(MieruError::Protocol(format!(
                "unsupported metadata protocol {:?}",
                p
            )))
        }
    }
}

pub fn current_timestamp_minutes() -> u32 {
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 60) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_metadata_wire_roundtrip() {
        let ss = SessionMetadata {
            protocol: ProtocolType::OpenSessionRequest,
            timestamp_min: 0,
            session_id: 0x0102_0304,
            seq: 0,
            status_code: 0,
            payload_len: 128,
            suffix_len: 33,
        };
        let wire = ss.marshal_with_timestamp(1000);
        let parsed = SessionMetadata::unmarshal_at(&wire, 1001).unwrap();
        assert_eq!(parsed.session_id, 0x0102_0304);
        assert_eq!(parsed.payload_len, 128);
        assert_eq!(parsed.suffix_len, 33);
        assert!(SessionMetadata::unmarshal_at(&wire, 1005).is_err());
    }

    #[test]
    fn data_ack_low_entropy_metadata_wire_roundtrip() {
        let das = DataAckMetadata {
            protocol: ProtocolType::DataClientToServerLowEntropy,
            low_entropy_mode: LowEntropyMode::Mode32 as u8,
            timestamp_min: 0,
            session_id: 77,
            seq: 9,
            unack_seq: 4,
            window_size: 4096,
            fragment: 0,
            prefix_len: 12,
            payload_len: 16,
            suffix_len: 5,
            low_entropy_mask: 0x0f0f_0f0f,
            extracted_payload_len: 7,
            low_entropy_mask_rotation: 16,
        };
        let wire = das.marshal_with_timestamp(2000);
        let parsed = DataAckMetadata::unmarshal_at(&wire, 2000).unwrap();
        assert_eq!(parsed.low_entropy_mode, LowEntropyMode::Mode32 as u8);
        assert_eq!(parsed.low_entropy_mask, 0x0f0f_0f0f);
        assert_eq!(parsed.extracted_payload_len, 7);
        assert_eq!(parsed.low_entropy_mask_rotation, 16);
    }
}
