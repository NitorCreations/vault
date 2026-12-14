//! AES-GCM encryption of secret values with a plaintext data key.
//!
//! Implements the encryption half of the shared vault storage format without any AWS calls:
//! the value is encrypted with AES-256-GCM under a 96-bit random nonce,
//! and the `.meta` JSON object holding the algorithm name and the base64 nonce
//! is used as the additional authenticated data.
//! [`Vault`](crate::Vault) gets the data key from KMS and stores the results in S3.
//!
//! Keeping this free of I/O lets the property tests and fuzz targets check the format directly.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use base64::Engine;
use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::errors::VaultError;
use crate::value::Value;

/// Algorithm name written to the `alg` field of the metadata.
pub const AES_GCM_ALGORITHM: &str = "AESGCM";

/// Length of the AES-GCM nonce in bytes.
pub const NONCE_LENGTH: usize = 12;

/// Length of the AES-256 data key in bytes.
pub const DATA_KEY_LENGTH: usize = 32;

/// AES-GCM ciphertext and the metadata it was authenticated with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedValue {
    /// Ciphertext with the 16-byte authentication tag appended, stored as `<name>.aesgcm.encrypted`.
    pub ciphertext: Vec<u8>,
    /// Metadata JSON, stored as `<name>.meta` and used as the additional authenticated data.
    pub meta: String,
}

/// Metadata stored next to each secret.
#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    /// Encryption algorithm name, always [`AES_GCM_ALGORITHM`] for values this crate writes.
    alg: String,
    /// Standard base64 encoding of the AES-GCM nonce.
    nonce: String,
}

impl Meta {
    /// Metadata for an AES-GCM encryption with the given nonce.
    fn aesgcm(nonce: &[u8]) -> Self {
        Self {
            alg: AES_GCM_ALGORITHM.to_owned(),
            nonce: base64::engine::general_purpose::STANDARD.encode(nonce),
        }
    }
}

/// Encrypt `plaintext` with the given plaintext data key and nonce.
///
/// The nonce must never be reused with the same data key.
/// Use [`random_nonce`] unless a fixed nonce is needed for a known-answer test.
///
/// # Errors
///
/// Returns an error if the data key is not [`DATA_KEY_LENGTH`] bytes long.
pub fn encrypt(
    data_key: &[u8],
    nonce: [u8; NONCE_LENGTH],
    plaintext: &[u8],
) -> Result<EncryptedValue, VaultError> {
    let cipher: AesGcm<Aes256, U12> = AesGcm::new_from_slice(data_key)?;
    let meta = serde_json::to_string(&Meta::aesgcm(&nonce))?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::<U12>::from(nonce),
            Payload {
                msg: plaintext,
                aad: meta.as_bytes(),
            },
        )
        .map_err(|_| VaultError::CiphertextEncryptionError)?;

    Ok(EncryptedValue { ciphertext, meta })
}

/// Decrypt a stored value with its plaintext data key and the raw bytes of its metadata object.
///
/// Valid UTF-8 is returned as [`Value::Utf8`] and anything else as [`Value::Binary`].
///
/// # Errors
///
/// Returns an error if the metadata is not valid JSON with a base64 nonce of [`NONCE_LENGTH`] bytes,
/// if the data key is not [`DATA_KEY_LENGTH`] bytes long,
/// or if authentication fails because the key, ciphertext, or metadata does not match.
pub fn decrypt(data_key: &[u8], ciphertext: &[u8], meta: &[u8]) -> Result<Value, VaultError> {
    let parsed_meta: Meta = serde_json::from_slice(meta)?;
    let nonce_bytes = base64::engine::general_purpose::STANDARD.decode(parsed_meta.nonce)?;
    let nonce = Nonce::<U12>::try_from(nonce_bytes.as_slice()).map_err(|_| {
        VaultError::InvalidMetaNonceLengthError {
            length: nonce_bytes.len(),
        }
    })?;
    let cipher: AesGcm<Aes256, U12> = AesGcm::new_from_slice(data_key)?;
    let decrypted_bytes = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: meta,
            },
        )
        .map_err(|_| VaultError::NonceDecryptError)?;

    Ok(match String::from_utf8(decrypted_bytes) {
        Ok(valid_string) => Value::Utf8(valid_string),
        Err(from_utf8_error) => Value::Binary(from_utf8_error.into_bytes()),
    })
}

/// Generate a random nonce for [`encrypt`].
#[must_use]
pub fn random_nonce() -> [u8; NONCE_LENGTH] {
    let mut nonce = [0; NONCE_LENGTH];
    rand::rng().fill(&mut nonce);
    nonce
}

#[cfg(test)]
mod test_known_answers {
    use std::fmt::Write;

    use super::*;

    const DATA_KEY: [u8; DATA_KEY_LENGTH] = [7; DATA_KEY_LENGTH];
    const NONCE: [u8; NONCE_LENGTH] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    /// Ciphertext of "secret" under `DATA_KEY` and `NONCE` with the metadata as additional data,
    /// computed independently with the Python `cryptography` package that the other clients interoperate with.
    const KNOWN_CIPHERTEXT_HEX: &str = "c8198bec0f9e1da8f336f89acca48ade1e437a9298bf";

    #[test]
    fn meta_matches_shared_format() {
        let encrypted = encrypt(&DATA_KEY, NONCE, b"secret").unwrap();
        assert_eq!(
            encrypted.meta,
            r#"{"alg":"AESGCM","nonce":"AQIDBAUGBwgJCgsM"}"#
        );
    }

    #[test]
    fn ciphertext_matches_known_answer() {
        let encrypted = encrypt(&DATA_KEY, NONCE, b"secret").unwrap();
        assert_eq!(hex(&encrypted.ciphertext), KNOWN_CIPHERTEXT_HEX);
    }

    #[test]
    fn decrypts_known_answer() {
        let encrypted = encrypt(&DATA_KEY, NONCE, b"secret").unwrap();
        let value = decrypt(&DATA_KEY, &encrypted.ciphertext, encrypted.meta.as_bytes()).unwrap();
        assert!(matches!(value, Value::Utf8(text) if text == "secret"));
    }

    #[test]
    fn decrypts_meta_with_extra_whitespace() {
        let meta = r#"{"alg": "AESGCM", "nonce": "AQIDBAUGBwgJCgsM"}"#;
        let cipher: AesGcm<Aes256, U12> = AesGcm::new_from_slice(&DATA_KEY).unwrap();
        let ciphertext = cipher
            .encrypt(
                &Nonce::<U12>::from(NONCE),
                Payload {
                    msg: b"secret".as_slice(),
                    aad: meta.as_bytes(),
                },
            )
            .unwrap();
        let value = decrypt(&DATA_KEY, &ciphertext, meta.as_bytes()).unwrap();
        assert_eq!(value.as_bytes(), b"secret");
    }

    #[test]
    fn returns_binary_for_non_utf8_plaintext() {
        let plaintext = [0xff, 0xfe, 0x00, 0x80];
        let encrypted = encrypt(&DATA_KEY, NONCE, &plaintext).unwrap();
        let value = decrypt(&DATA_KEY, &encrypted.ciphertext, encrypted.meta.as_bytes()).unwrap();
        assert!(matches!(value, Value::Binary(bytes) if bytes == plaintext));
    }

    #[test]
    fn rejects_short_nonce_without_panicking() {
        let meta = br#"{"alg":"AESGCM","nonce":"AQID"}"#;
        let result = decrypt(&DATA_KEY, &[0; 32], meta);
        assert!(matches!(
            result,
            Err(VaultError::InvalidMetaNonceLengthError { length: 3 })
        ));
    }

    #[test]
    fn rejects_wrong_data_key_length() {
        assert!(encrypt(&[0; 16], NONCE, b"secret").is_err());
    }

    #[test]
    fn describes_wrong_data_key_length() {
        let error = encrypt(&[0; 16], NONCE, b"secret").unwrap_err();
        assert!(matches!(error, VaultError::InvalidNonceLengthError(_)));
        let message = error.to_string();
        assert!(message.contains("data key"), "{message}");
        assert!(message.contains("32 bytes"), "{message}");
    }

    #[test]
    fn describes_authentication_failure() {
        let encrypted = encrypt(&DATA_KEY, NONCE, b"secret").unwrap();
        let wrong_key = [8; DATA_KEY_LENGTH];
        let error =
            decrypt(&wrong_key, &encrypted.ciphertext, encrypted.meta.as_bytes()).unwrap_err();
        assert!(matches!(error, VaultError::NonceDecryptError));
        let message = error.to_string();
        assert!(message.contains("does not match"), "{message}");
        assert!(message.contains("ciphertext"), "{message}");
    }

    #[test]
    fn random_nonces_differ() {
        assert_ne!(random_nonce(), random_nonce());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }
}
