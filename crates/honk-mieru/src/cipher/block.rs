use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngExt;
use sha2::{Digest, Sha256};

use super::keygen::{
    DEFAULT_KEY_LEN, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, MAX_USER_NAME_LEN,
    NONCE_PREFIX_LEN_FOR_USER_HINT, NONCE_SUFFIX_LEN_FOR_USER_HINT,
};
use crate::error::{MieruError, Result};
use crate::rng::{to_common64_set, to_printable_char};
use crate::traffic_pattern::{NoncePattern, NonceType};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockContext {
    pub user_name: String,
}

/// XChaCha20-Poly1305 cipher implementing Mieru v3 stateful (TCP implicit-nonce)
/// and stateless (UDP per-packet nonce) semantics.
#[derive(Clone)]
pub struct BlockCipher {
    key: [u8; DEFAULT_KEY_LEN],
    aead: XChaCha20Poly1305,
    enable_implicit_nonce: bool,
    implicit_nonce: Option<[u8; DEFAULT_NONCE_SIZE]>,
    ctx: BlockContext,
    nonce_pattern: Option<NoncePattern>,
    nonce_pattern_applied: bool,
}

impl std::fmt::Debug for BlockCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCipher")
            .field("enable_implicit_nonce", &self.enable_implicit_nonce)
            .field("has_implicit_nonce", &self.implicit_nonce.is_some())
            .field("user_name", &self.ctx.user_name)
            .finish()
    }
}

impl BlockCipher {
    pub fn new(key: [u8; DEFAULT_KEY_LEN]) -> Self {
        let aead = XChaCha20Poly1305::new((&key).into());
        Self {
            key,
            aead,
            enable_implicit_nonce: false,
            implicit_nonce: None,
            ctx: BlockContext::default(),
            nonce_pattern: None,
            nonce_pattern_applied: false,
        }
    }

    pub const fn nonce_size(&self) -> usize {
        DEFAULT_NONCE_SIZE
    }

    pub const fn overhead(&self) -> usize {
        DEFAULT_OVERHEAD
    }

    pub fn set_implicit_nonce_mode(&mut self, enable: bool) {
        self.enable_implicit_nonce = enable;
        if !enable {
            self.implicit_nonce = None;
        }
    }

    pub fn is_stateless(&self) -> bool {
        !self.enable_implicit_nonce
    }

    pub fn block_context(&self) -> &BlockContext {
        &self.ctx
    }

    pub fn set_block_context(&mut self, ctx: BlockContext) {
        self.ctx = ctx;
    }

    pub fn set_nonce_pattern(&mut self, pattern: Option<NoncePattern>) {
        self.nonce_pattern = pattern;
        self.nonce_pattern_applied = false;
    }

    /// Clone without implicit nonce state, preserving key, mode, context, and pattern.
    pub fn clone_fresh(&self) -> Self {
        let mut cloned = Self::new(self.key);
        cloned.enable_implicit_nonce = self.enable_implicit_nonce;
        cloned.ctx = self.ctx.clone();
        cloned.nonce_pattern = self.nonce_pattern.clone();
        cloned
    }

    /// Encrypt `plaintext`, appending `[nonce (if needed) || ciphertext || tag]` to `dst`.
    pub fn encrypt_into(&mut self, dst: &mut Vec<u8>, plaintext: &[u8]) -> Result<()> {
        let (nonce, need_send_nonce) = if self.enable_implicit_nonce {
            match self.implicit_nonce {
                None => {
                    let mut n = self.new_nonce()?;
                    self.apply_user_hint(&mut n)?;
                    self.implicit_nonce = Some(n);
                    (n, true)
                }
                Some(_) => {
                    self.increase_nonce();
                    (self.implicit_nonce.expect("implicit nonce set"), false)
                }
            }
        } else {
            let mut n = self.new_nonce()?;
            self.apply_user_hint(&mut n)?;
            (n, true)
        };

        let sealed = self
            .aead
            .encrypt(&XNonce::from(nonce), plaintext)
            .map_err(|e| MieruError::Crypto(format!("AEAD encrypt failed: {e}")))?;
        if need_send_nonce {
            dst.extend_from_slice(&nonce);
        }
        dst.extend_from_slice(&sealed);
        Ok(())
    }

    /// Encrypt `plaintext` with an explicit 24-byte `nonce` (stateless UDP payload path).
    pub fn encrypt_with_nonce_into(
        &self,
        dst: &mut Vec<u8>,
        nonce: &[u8; DEFAULT_NONCE_SIZE],
        plaintext: &[u8],
    ) -> Result<()> {
        if self.enable_implicit_nonce {
            return Err(MieruError::Crypto(
                "encrypt_with_nonce is unsupported in implicit nonce mode".into(),
            ));
        }
        let sealed = self
            .aead
            .encrypt(&XNonce::from(*nonce), plaintext)
            .map_err(|e| MieruError::Crypto(format!("AEAD encrypt failed: {e}")))?;
        dst.extend_from_slice(&sealed);
        Ok(())
    }

    /// Decrypt `ciphertext` (which starts with the 24-byte nonce when stateless or on
    /// the first stateful read). Reverts the implicit nonce increment on authentication failure.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut set_initial = false;
        let mut incremented = false;
        let (nonce, body) = if self.enable_implicit_nonce {
            if self.implicit_nonce.is_none() {
                if ciphertext.len() < DEFAULT_NONCE_SIZE {
                    return Err(MieruError::Crypto(
                        "ciphertext shorter than nonce size".into(),
                    ));
                }
                let mut n = [0u8; DEFAULT_NONCE_SIZE];
                n.copy_from_slice(&ciphertext[..DEFAULT_NONCE_SIZE]);
                set_initial = true;
                (n, &ciphertext[DEFAULT_NONCE_SIZE..])
            } else {
                self.increase_nonce();
                incremented = true;
                (self.implicit_nonce.expect("implicit nonce set"), ciphertext)
            }
        } else {
            if ciphertext.len() < DEFAULT_NONCE_SIZE {
                return Err(MieruError::Crypto(
                    "ciphertext shorter than nonce size".into(),
                ));
            }
            let mut n = [0u8; DEFAULT_NONCE_SIZE];
            n.copy_from_slice(&ciphertext[..DEFAULT_NONCE_SIZE]);
            (n, &ciphertext[DEFAULT_NONCE_SIZE..])
        };

        match self.aead.decrypt(&XNonce::from(nonce), body) {
            Ok(plaintext) => {
                if set_initial {
                    self.implicit_nonce = Some(nonce);
                }
                Ok(plaintext)
            }
            Err(e) => {
                if incremented {
                    self.decrease_nonce();
                }
                Err(MieruError::Crypto(format!("AEAD decrypt failed: {e}")))
            }
        }
    }

    /// Decrypt `ciphertext` using an explicit 24-byte `nonce` (stateless UDP payload path).
    pub fn decrypt_with_nonce(
        &self,
        ciphertext: &[u8],
        nonce: &[u8; DEFAULT_NONCE_SIZE],
    ) -> Result<Vec<u8>> {
        if self.enable_implicit_nonce {
            return Err(MieruError::Crypto(
                "decrypt_with_nonce is unsupported in implicit nonce mode".into(),
            ));
        }
        self.aead
            .decrypt(&XNonce::from(*nonce), ciphertext)
            .map_err(|e| MieruError::Crypto(format!("AEAD decrypt failed: {e}")))
    }

    fn new_nonce(&mut self) -> Result<[u8; DEFAULT_NONCE_SIZE]> {
        let mut nonce = [0u8; DEFAULT_NONCE_SIZE];
        rand::rng().fill(&mut nonce);

        let Some(pattern) = &self.nonce_pattern else {
            return Ok(nonce);
        };
        if !self.enable_implicit_nonce
            && self.nonce_pattern_applied
            && !pattern.apply_to_all_udp_packet.unwrap_or(false)
        {
            return Ok(nonce);
        }

        match pattern.nonce_type.unwrap_or(NonceType::Random) {
            NonceType::Random => {}
            NonceType::Printable => {
                let len = Self::nonce_rewrite_len(pattern);
                to_printable_char(&mut nonce, 0, len);
            }
            NonceType::PrintableSubset => {
                let len = Self::nonce_rewrite_len(pattern);
                to_common64_set(&mut nonce, 0, len);
            }
            NonceType::Fixed => {
                if !pattern.custom_hex_strings.is_empty() {
                    let idx = rand::rng().random_range(0..pattern.custom_hex_strings.len());
                    if let Ok(prefix) = decode_hex(&pattern.custom_hex_strings[idx]) {
                        let copy_len = prefix.len().min(DEFAULT_NONCE_SIZE);
                        nonce[..copy_len].copy_from_slice(&prefix[..copy_len]);
                    }
                }
            }
        }
        self.nonce_pattern_applied = true;
        Ok(nonce)
    }

    fn nonce_rewrite_len(pattern: &NoncePattern) -> usize {
        let max_len = (pattern.max_len.unwrap_or(0).max(0) as usize).min(DEFAULT_NONCE_SIZE);
        let min_len = (pattern.min_len.unwrap_or(0).max(0) as usize).min(max_len);
        if min_len == max_len {
            return min_len;
        }
        rand::rng().random_range(min_len..=max_len)
    }

    fn increase_nonce(&mut self) {
        let nonce = self
            .implicit_nonce
            .as_mut()
            .expect("implicit nonce must be initialized");
        for byte in nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    fn decrease_nonce(&mut self) {
        let nonce = self
            .implicit_nonce
            .as_mut()
            .expect("implicit nonce must be initialized");
        for byte in nonce.iter_mut().rev() {
            *byte = byte.wrapping_sub(1);
            if *byte != 0xff {
                break;
            }
        }
    }

    fn apply_user_hint(&self, nonce: &mut [u8; DEFAULT_NONCE_SIZE]) -> Result<()> {
        if self.ctx.user_name.is_empty() {
            return Ok(());
        }
        let user = self.ctx.user_name.as_bytes();
        if user.len() > MAX_USER_NAME_LEN {
            return Err(MieruError::Crypto(format!(
                "user name length {} exceeds maximum {}",
                user.len(),
                MAX_USER_NAME_LEN
            )));
        }
        let mut hasher = Sha256::new();
        hasher.update(user);
        hasher.update(&nonce[..NONCE_PREFIX_LEN_FOR_USER_HINT]);
        let digest = hasher.finalize();
        nonce[DEFAULT_NONCE_SIZE - NONCE_SUFFIX_LEN_FOR_USER_HINT..]
            .copy_from_slice(&digest[..NONCE_SUFFIX_LEN_FOR_USER_HINT]);
        Ok(())
    }
}

pub(crate) fn decode_hex(s: &str) -> std::result::Result<Vec<u8>, &'static str> {
    if !s.len().is_multiple_of(2) {
        return Err("hex string must have even length");
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b).ok_or("invalid hex character")?;
        let lo = hex_nibble(lo_b).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::check_user_from_hint;

    #[test]
    fn stateful_encrypt_decrypt_and_user_hint() {
        let key = [0x42u8; 32];
        let mut enc = BlockCipher::new(key);
        enc.set_implicit_nonce_mode(true);
        enc.set_block_context(BlockContext {
            user_name: "alice".into(),
        });

        let mut dec = BlockCipher::new(key);
        dec.set_implicit_nonce_mode(true);

        let mut first = Vec::new();
        enc.encrypt_into(&mut first, b"hello").unwrap();
        assert_eq!(first.len(), DEFAULT_NONCE_SIZE + 5 + DEFAULT_OVERHEAD);
        assert!(check_user_from_hint(b"alice", &first[..DEFAULT_NONCE_SIZE]));
        assert!(!check_user_from_hint(b"bob", &first[..DEFAULT_NONCE_SIZE]));
        assert_eq!(dec.decrypt(&first).unwrap(), b"hello");

        let mut second = Vec::new();
        enc.encrypt_into(&mut second, b"world!").unwrap();
        assert_eq!(second.len(), 6 + DEFAULT_OVERHEAD);

        // Corrupt copy must not advance decryptor's implicit nonce.
        let mut corrupt = second.clone();
        corrupt[0] ^= 0xff;
        assert!(dec.decrypt(&corrupt).is_err());

        assert_eq!(dec.decrypt(&second).unwrap(), b"world!");
    }

    #[test]
    fn stateless_encrypt_and_explicit_nonce_roundtrip() {
        let key = [0x11u8; 32];
        let mut enc = BlockCipher::new(key);
        enc.set_block_context(BlockContext {
            user_name: "bob".into(),
        });
        let mut dec = BlockCipher::new(key);

        let mut meta_ct = Vec::new();
        enc.encrypt_into(&mut meta_ct, &[0xaa; 32]).unwrap();
        let nonce: [u8; DEFAULT_NONCE_SIZE] = meta_ct[..DEFAULT_NONCE_SIZE].try_into().unwrap();
        assert!(check_user_from_hint(b"bob", &nonce));

        let mut payload_ct = Vec::new();
        enc.encrypt_with_nonce_into(&mut payload_ct, &nonce, b"payload")
            .unwrap();

        assert_eq!(dec.decrypt(&meta_ct).unwrap(), vec![0xaa; 32]);
        assert_eq!(
            dec.decrypt_with_nonce(&payload_ct, &nonce).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn nonce_pattern_fixed_prefix_and_user_hint_coexist() {
        let key = [0x99u8; 32];
        let mut enc = BlockCipher::new(key);
        enc.set_block_context(BlockContext {
            user_name: "carol".into(),
        });
        enc.set_nonce_pattern(Some(NoncePattern {
            nonce_type: Some(NonceType::Fixed),
            apply_to_all_udp_packet: Some(true),
            min_len: None,
            max_len: None,
            custom_hex_strings: vec!["deadbeef0102".into()],
        }));
        let mut out = Vec::new();
        enc.encrypt_into(&mut out, b"data").unwrap();
        assert_eq!(&out[..6], &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        assert!(check_user_from_hint(b"carol", &out[..DEFAULT_NONCE_SIZE]));
    }
}
