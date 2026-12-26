//! Mieru v3 cryptography: key derivation, epoch caching, and XChaCha20-Poly1305
//! stateful/stateless block ciphers mirroring `enfein/mieru/v3/pkg/cipher`.

mod block;
mod keygen;

pub(crate) use block::decode_hex;
pub use block::{BlockCipher, BlockContext};
pub use keygen::{
    DEFAULT_KEY_LEN, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, KEY_ITER, KEY_REFRESH_INTERVAL,
    MAX_USER_NAME_LEN, NONCE_PREFIX_LEN_FOR_USER_HINT, NONCE_SUFFIX_LEN_FOR_USER_HINT,
    block_cipher_from_password, block_cipher_list_from_password, check_user_from_hint,
    hash_password, pbkdf2_hmac_sha256, salt_from_unix_nanos,
};
