//! Low-entropy payload codec mirroring `enfein/mieru/v3/pkg/protocol/low_entropy.go`.

use std::sync::OnceLock;

use super::metadata::{DataAckMetadata, validate_low_entropy_metadata};
use crate::cipher::DEFAULT_OVERHEAD;
use crate::error::{MieruError, Result};
use crate::mathext::{pdep, pext, repeat_u32};
use crate::rng::{fixed_int_vh, u32_with_bits};
use crate::traffic_pattern::{LowEntropyMaskRotation, LowEntropyMode, TrafficPattern};

pub const LOW_ENTROPY_CHUNK_LEN: usize = 8;

#[derive(Debug, Clone, Copy)]
pub struct LowEntropyModeParams {
    pub source_bytes_per_chunk: usize,
    pub half_mask_ones: usize,
}

fn host_padding_bit() -> u8 {
    static BIT: OnceLock<u8> = OnceLock::new();
    *BIT.get_or_init(|| fixed_int_vh(2) as u8)
}

pub fn extract_low_entropy_config(
    pattern: Option<&TrafficPattern>,
) -> Option<(LowEntropyMode, LowEntropyMaskRotation)> {
    let le = pattern?.low_entropy.as_ref()?;
    let mode = le.mode.unwrap_or(LowEntropyMode::Off);
    if mode == LowEntropyMode::Off {
        return None;
    }
    let rotation = le
        .mask_rotation
        .unwrap_or(LowEntropyMaskRotation::NO_ROTATION);
    Some((mode, rotation))
}

pub fn build_low_entropy_params(mode: LowEntropyMode) -> Result<LowEntropyModeParams> {
    match mode {
        LowEntropyMode::Mode32 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 4,
            half_mask_ones: 16,
        }),
        LowEntropyMode::Mode40 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 5,
            half_mask_ones: 20,
        }),
        LowEntropyMode::Mode48 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 6,
            half_mask_ones: 24,
        }),
        LowEntropyMode::Mode56 => Ok(LowEntropyModeParams {
            source_bytes_per_chunk: 7,
            half_mask_ones: 28,
        }),
        LowEntropyMode::Off => Err(MieruError::Protocol("invalid low entropy mode 0".into())),
    }
}

pub fn low_entropy_encoded_payload_len(
    extracted_payload_len: usize,
    mode: LowEntropyMode,
) -> Result<u16> {
    let params = build_low_entropy_params(mode)?;
    if extracted_payload_len == 0 {
        return Err(MieruError::Protocol(
            "invalid extracted payload length 0".into(),
        ));
    }
    let chunks = extracted_payload_len.div_ceil(params.source_bytes_per_chunk);
    if chunks > (u16::MAX as usize) / LOW_ENTROPY_CHUNK_LEN {
        return Err(MieruError::Protocol(format!(
            "encoded payload length for {extracted_payload_len} bytes exceeds u16::MAX"
        )));
    }
    Ok((chunks * LOW_ENTROPY_CHUNK_LEN) as u16)
}

pub fn validate_low_entropy_codec_params(
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: LowEntropyMaskRotation,
) -> Result<LowEntropyModeParams> {
    let params = build_low_entropy_params(mode)?;
    if half_mask.count_ones() as usize != params.half_mask_ones {
        return Err(MieruError::Protocol(format!(
            "low entropy mask has {} one-bits, want {}",
            half_mask.count_ones(),
            params.half_mask_ones
        )));
    }
    if LowEntropyMaskRotation::from_u8(rotation.0).is_none() {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy mask rotation {}",
            rotation.0
        )));
    }
    Ok(params)
}

fn rotate_mask(initial_mask: u64, rotation: LowEntropyMaskRotation, chunk_index: usize) -> u64 {
    if rotation.0 == 0 || chunk_index == 0 {
        return initial_mask;
    }
    if rotation.0 <= 15 {
        let shift = ((chunk_index % 64) * (rotation.0 as usize)) as u32;
        initial_mask.rotate_right(shift)
    } else {
        let shift = ((chunk_index % 64) * ((rotation.0 / 16) as usize)) as u32;
        initial_mask.rotate_left(shift)
    }
}

fn low_bits(n: usize) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

pub fn new_low_entropy_half_mask(mode: LowEntropyMode) -> Result<u32> {
    let params = build_low_entropy_params(mode)?;
    Ok(u32_with_bits(params.half_mask_ones))
}

pub fn encode_low_entropy_payload_with_bit(
    src: &[u8],
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: LowEntropyMaskRotation,
    padding_bit: u8,
) -> Result<Vec<u8>> {
    let params = validate_low_entropy_codec_params(mode, half_mask, rotation)?;
    if padding_bit > 1 {
        return Err(MieruError::Protocol(format!(
            "invalid low entropy padding bit {padding_bit}"
        )));
    }
    let encoded_len = low_entropy_encoded_payload_len(src.len(), mode)? as usize;
    let mut encoded = vec![0u8; encoded_len];
    let initial_mask = repeat_u32(half_mask);

    for (chunk_index, chunk_src) in src.chunks(params.source_bytes_per_chunk).enumerate() {
        let source_len = chunk_src.len();
        let mut scratch = [0u8; LOW_ENTROPY_CHUNK_LEN];
        scratch[LOW_ENTROPY_CHUNK_LEN - source_len..].copy_from_slice(chunk_src);
        let source = u64::from_be_bytes(scratch);
        let chunk_mask = rotate_mask(initial_mask, rotation, chunk_index);
        let data_mask = pdep(low_bits(source_len * 8), chunk_mask);
        let mut chunk = pdep(source, chunk_mask);
        if padding_bit == 1 {
            chunk |= !data_mask;
        }
        let off = chunk_index * LOW_ENTROPY_CHUNK_LEN;
        encoded[off..off + LOW_ENTROPY_CHUNK_LEN].copy_from_slice(&chunk.to_be_bytes());
    }
    Ok(encoded)
}

pub fn decode_low_entropy_payload(
    encoded: &[u8],
    extracted_payload_len: usize,
    mode: LowEntropyMode,
    half_mask: u32,
    rotation: LowEntropyMaskRotation,
) -> Result<Vec<u8>> {
    let params = validate_low_entropy_codec_params(mode, half_mask, rotation)?;
    let expected_len = low_entropy_encoded_payload_len(extracted_payload_len, mode)? as usize;
    if encoded.len() != expected_len {
        return Err(MieruError::Protocol(format!(
            "encoded payload length {} != expected {expected_len}",
            encoded.len()
        )));
    }

    let mut decoded = vec![0u8; extracted_payload_len];
    let initial_mask = repeat_u32(half_mask);
    let mut padding_bit = 0u8;

    for (chunk_index, dst_chunk) in decoded
        .chunks_mut(params.source_bytes_per_chunk)
        .enumerate()
    {
        let source_len = dst_chunk.len();
        let off = chunk_index * LOW_ENTROPY_CHUNK_LEN;
        let chunk = u64::from_be_bytes(
            encoded[off..off + LOW_ENTROPY_CHUNK_LEN]
                .try_into()
                .expect("chunk length verified"),
        );
        let chunk_mask = rotate_mask(initial_mask, rotation, chunk_index);
        let data_mask = pdep(low_bits(source_len * 8), chunk_mask);
        let padding_mask = !data_mask;
        let padding = chunk & padding_mask;
        if chunk_index == 0 {
            if padding == 0 {
                padding_bit = 0;
            } else if padding == padding_mask {
                padding_bit = 1;
            } else {
                return Err(MieruError::Protocol(
                    "low entropy chunk 0 has mixed padding bits".into(),
                ));
            }
        } else if (padding_bit == 0 && padding != 0)
            || (padding_bit == 1 && padding != padding_mask)
        {
            return Err(MieruError::Protocol(format!(
                "low entropy chunk {chunk_index} has non-uniform padding bits"
            )));
        }

        let source = pext(chunk, chunk_mask);
        let scratch = source.to_be_bytes();
        dst_chunk.copy_from_slice(&scratch[LOW_ENTROPY_CHUNK_LEN - source_len..]);
    }
    Ok(decoded)
}

/// Prepare metadata with a fresh random half-mask before transmitting a low-entropy segment.
pub fn prepare_low_entropy_for_send(
    das: &mut DataAckMetadata,
    plaintext_payload_len: usize,
) -> Result<()> {
    if !das.protocol.is_low_entropy() {
        return Err(MieruError::Protocol("segment is not low entropy".into()));
    }
    if plaintext_payload_len != das.extracted_payload_len as usize {
        return Err(MieruError::Protocol(format!(
            "plaintext len {plaintext_payload_len} != extracted_payload_len {}",
            das.extracted_payload_len
        )));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode).ok_or_else(|| {
        MieruError::Protocol(format!("invalid low entropy mode {}", das.low_entropy_mode))
    })?;
    let expected = low_entropy_encoded_payload_len(plaintext_payload_len, mode)?;
    if das.payload_len != expected {
        return Err(MieruError::Protocol(format!(
            "low entropy payload len {} != expected {expected}",
            das.payload_len
        )));
    }
    das.low_entropy_mask = new_low_entropy_half_mask(mode)?;
    validate_low_entropy_metadata(das)
}

/// Encode ciphertext body with low-entropy padding while preserving the trailing 16-byte tag.
pub fn encode_low_entropy_encrypted_payload(
    encrypted_payload: &[u8],
    das: &DataAckMetadata,
) -> Result<Vec<u8>> {
    let extracted_len = das.extracted_payload_len as usize;
    if encrypted_payload.len() != extracted_len + DEFAULT_OVERHEAD {
        return Err(MieruError::Protocol(
            "encrypted payload length mismatch".into(),
        ));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
    let rotation = LowEntropyMaskRotation::from_u8(das.low_entropy_mask_rotation)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy rotation".into()))?;
    let encoded_body = encode_low_entropy_payload_with_bit(
        &encrypted_payload[..extracted_len],
        mode,
        das.low_entropy_mask,
        rotation,
        host_padding_bit(),
    )?;
    let mut wire = Vec::with_capacity(encoded_body.len() + DEFAULT_OVERHEAD);
    wire.extend_from_slice(&encoded_body);
    wire.extend_from_slice(&encrypted_payload[extracted_len..]);
    Ok(wire)
}

/// Decode low-entropy wire payload and reattach the unchanged trailing 16-byte AEAD tag.
pub fn decode_low_entropy_encrypted_payload(
    wire_payload: &[u8],
    das: &DataAckMetadata,
) -> Result<Vec<u8>> {
    validate_low_entropy_metadata(das)?;
    let encoded_len = das.payload_len as usize;
    if wire_payload.len() != encoded_len + DEFAULT_OVERHEAD {
        return Err(MieruError::Protocol(
            "low entropy wire payload length mismatch".into(),
        ));
    }
    let mode = LowEntropyMode::from_u8(das.low_entropy_mode)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy mode".into()))?;
    let rotation = LowEntropyMaskRotation::from_u8(das.low_entropy_mask_rotation)
        .ok_or_else(|| MieruError::Protocol("invalid low entropy rotation".into()))?;
    let decoded_body = decode_low_entropy_payload(
        &wire_payload[..encoded_len],
        das.extracted_payload_len as usize,
        mode,
        das.low_entropy_mask,
        rotation,
    )?;
    let mut reconstructed = Vec::with_capacity(decoded_body.len() + DEFAULT_OVERHEAD);
    reconstructed.extend_from_slice(&decoded_body);
    reconstructed.extend_from_slice(&wire_payload[encoded_len..]);
    Ok(reconstructed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_protocol_spec_mode32_vector() {
        let src = [0x12u8, 0x34, 0x56, 0x78];
        let enc0 = encode_low_entropy_payload_with_bit(
            &src,
            LowEntropyMode::Mode32,
            0x0f0f_0f0f,
            LowEntropyMaskRotation::NO_ROTATION,
            0,
        )
        .unwrap();
        assert_eq!(enc0, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

        let enc1 = encode_low_entropy_payload_with_bit(
            &src,
            LowEntropyMode::Mode32,
            0x0f0f_0f0f,
            LowEntropyMaskRotation::NO_ROTATION,
            1,
        )
        .unwrap();
        assert_eq!(enc1, [0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8]);

        for enc in [enc0, enc1] {
            let dec = decode_low_entropy_payload(
                &enc,
                src.len(),
                LowEntropyMode::Mode32,
                0x0f0f_0f0f,
                LowEntropyMaskRotation::NO_ROTATION,
            )
            .unwrap();
            assert_eq!(dec, src);
        }
    }

    #[test]
    fn roundtrips_all_modes_rotations_and_partial_tail_and_rejects_mixed_padding() {
        let sample: Vec<u8> = (0u8..73).collect();
        for mode in [
            LowEntropyMode::Mode32,
            LowEntropyMode::Mode40,
            LowEntropyMode::Mode48,
            LowEntropyMode::Mode56,
        ] {
            let mask = new_low_entropy_half_mask(mode).unwrap();
            for rot_raw in [0u8, 1, 7, 15, 16, 64, 240] {
                let rot = LowEntropyMaskRotation::from_u8(rot_raw).unwrap();
                for bit in [0u8, 1] {
                    let encoded =
                        encode_low_entropy_payload_with_bit(&sample, mode, mask, rot, bit).unwrap();
                    let decoded =
                        decode_low_entropy_payload(&encoded, sample.len(), mode, mask, rot)
                            .unwrap();
                    assert_eq!(decoded, sample);
                }
            }
        }

        // Flip a padding bit in chunk 1: decoder must reject non-uniform padding.
        let mut encoded = encode_low_entropy_payload_with_bit(
            &[1, 2, 3, 4, 5, 6, 7, 8],
            LowEntropyMode::Mode32,
            0x0f0f_0f0f,
            LowEntropyMaskRotation::NO_ROTATION,
            0,
        )
        .unwrap();
        encoded[8] ^= 0xf0;
        assert!(
            decode_low_entropy_payload(
                &encoded,
                8,
                LowEntropyMode::Mode32,
                0x0f0f_0f0f,
                LowEntropyMaskRotation::NO_ROTATION,
            )
            .is_err()
        );
    }
}
