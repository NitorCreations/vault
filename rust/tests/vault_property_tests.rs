//! Property tests for the vault storage format and value handling.
//!
//! These check that AES-GCM encryption round trips any value,
//! that changing the key, ciphertext, or metadata always fails authentication instead of returning data,
//! that decryption never panics on arbitrary stored objects,
//! and the base64, object name, and prefix helpers.
//! Set `PROPTEST_CASES` to run more cases than the default.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "test lengths are small and overflow would fail the test anyway"
)]

use base64::Engine;
use nitor_vault::crypto::{self, DATA_KEY_LENGTH, NONCE_LENGTH};
use nitor_vault::{Value, normalize_prefix, secret_name_from_object_key};
use proptest::prelude::*;

/// Any AES-256 data key.
fn data_key() -> impl Strategy<Value = [u8; DATA_KEY_LENGTH]> {
    prop::array::uniform32(any::<u8>())
}

/// Any AES-GCM nonce.
fn nonce() -> impl Strategy<Value = [u8; NONCE_LENGTH]> {
    prop::array::uniform12(any::<u8>())
}

/// Plaintext that is valid UTF-8 or arbitrary bytes, including empty values.
fn plaintext() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        any::<String>().prop_map(String::into_bytes),
        prop::collection::vec(any::<u8>(), 0..512),
    ]
}

/// Secret names built from the characters seen in real key names.
fn secret_name() -> impl Strategy<Value = String> {
    "[A-Za-z0-9/_.\\-]{1,64}"
}

proptest! {
    #[test]
    fn encrypt_then_decrypt_returns_plaintext(
        key in data_key(),
        nonce in nonce(),
        plaintext in plaintext(),
    ) {
        let encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        prop_assert_eq!(encrypted.ciphertext.len(), plaintext.len() + 16);

        let value = crypto::decrypt(&key, &encrypted.ciphertext, encrypted.meta.as_bytes()).unwrap();
        prop_assert_eq!(value.as_bytes(), plaintext.as_slice());
        prop_assert_eq!(matches!(value, Value::Utf8(_)), std::str::from_utf8(&plaintext).is_ok());
    }

    #[test]
    fn meta_records_algorithm_and_nonce(key in data_key(), nonce in nonce(), plaintext in plaintext()) {
        let encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&encrypted.meta).unwrap();
        prop_assert_eq!(meta["alg"].as_str(), Some(crypto::AES_GCM_ALGORITHM));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(meta["nonce"].as_str().unwrap())
            .unwrap();
        prop_assert_eq!(decoded.as_slice(), nonce.as_slice());
    }

    #[test]
    fn wrong_key_fails(
        key in data_key(),
        other_key in data_key(),
        nonce in nonce(),
        plaintext in plaintext(),
    ) {
        prop_assume!(key != other_key);
        let encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        prop_assert!(crypto::decrypt(&other_key, &encrypted.ciphertext, encrypted.meta.as_bytes()).is_err());
    }

    #[test]
    fn modified_ciphertext_fails(
        key in data_key(),
        nonce in nonce(),
        plaintext in plaintext(),
        position in any::<prop::sample::Index>(),
        flip in 1..=u8::MAX,
    ) {
        let mut encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        let index = position.index(encrypted.ciphertext.len());
        encrypted.ciphertext[index] ^= flip;
        prop_assert!(crypto::decrypt(&key, &encrypted.ciphertext, encrypted.meta.as_bytes()).is_err());
    }

    #[test]
    fn truncated_ciphertext_fails(
        key in data_key(),
        nonce in nonce(),
        plaintext in plaintext(),
        position in any::<prop::sample::Index>(),
    ) {
        let encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        let length = position.index(encrypted.ciphertext.len());
        prop_assert!(crypto::decrypt(&key, &encrypted.ciphertext[..length], encrypted.meta.as_bytes()).is_err());
    }

    #[test]
    fn modified_meta_fails(
        key in data_key(),
        nonce in nonce(),
        plaintext in plaintext(),
        position in any::<prop::sample::Index>(),
        flip in 1..=u8::MAX,
    ) {
        let encrypted = crypto::encrypt(&key, nonce, &plaintext).unwrap();
        let mut meta = encrypted.meta.into_bytes();
        let index = position.index(meta.len());
        meta[index] ^= flip;
        prop_assert!(crypto::decrypt(&key, &encrypted.ciphertext, &meta).is_err());
    }

    #[test]
    fn decrypt_never_panics(
        key in prop::collection::vec(any::<u8>(), 0..48),
        ciphertext in prop::collection::vec(any::<u8>(), 0..64),
        nonce in prop::collection::vec(any::<u8>(), 0..24),
        algorithm in "[A-Z]{0,8}",
    ) {
        let meta = serde_json::json!({
            "alg": algorithm,
            "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
        })
        .to_string();
        let _ = crypto::decrypt(&key, &ciphertext, meta.as_bytes());
    }

    #[test]
    fn decrypt_never_panics_on_raw_meta(
        key in prop::collection::vec(any::<u8>(), 0..48),
        ciphertext in prop::collection::vec(any::<u8>(), 0..64),
        meta in prop::collection::vec(any::<u8>(), 0..96),
    ) {
        let _ = crypto::decrypt(&key, &ciphertext, &meta);
    }

    #[test]
    fn value_keeps_bytes(bytes in plaintext()) {
        let owned = Value::new(bytes.clone());
        let borrowed = Value::from(&bytes);
        prop_assert_eq!(owned.as_bytes(), bytes.as_slice());
        prop_assert_eq!(borrowed.as_bytes(), bytes.as_slice());
        prop_assert_eq!(matches!(owned, Value::Utf8(_)), std::str::from_utf8(&bytes).is_ok());
        prop_assert_eq!(owned.to_bytes(), bytes);
    }

    #[test]
    fn binary_base64_round_trips(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        prop_assume!(std::str::from_utf8(&bytes).is_err());
        let encoded = Value::Binary(bytes.clone()).encode_base64();
        prop_assert!(matches!(encoded, Value::Utf8(_)));
        let decoded = encoded.decode_base64();
        prop_assert!(matches!(&decoded, Value::Binary(decoded_bytes) if *decoded_bytes == bytes));
    }

    #[test]
    fn utf8_is_never_base64_encoded(text in any::<String>()) {
        let encoded = Value::Utf8(text.clone()).encode_base64();
        prop_assert!(matches!(encoded, Value::Utf8(encoded_text) if encoded_text == text));
    }

    #[test]
    fn display_shows_text_or_base64(bytes in plaintext()) {
        let value = Value::new(bytes.clone());
        let expected = std::str::from_utf8(&bytes).map_or_else(
            |_| base64::engine::general_purpose::STANDARD.encode(&bytes),
            ToOwned::to_owned,
        );
        prop_assert_eq!(value.to_string(), expected);
    }

    #[test]
    fn ciphertext_object_names_map_back_to_secret(name in secret_name()) {
        let object_key = format!("{name}.aesgcm.encrypted");
        prop_assert_eq!(secret_name_from_object_key(&object_key), Some(name.as_str()));
        let data_key_object = format!("{name}.key");
        let meta_object = format!("{name}.meta");
        prop_assert!(secret_name_from_object_key(&data_key_object).is_none());
        prop_assert!(secret_name_from_object_key(&meta_object).is_none());
    }

    #[test]
    fn normalized_prefix_ends_with_one_separator(prefix in "[A-Za-z0-9/_\\-]{0,32}") {
        let normalized = normalize_prefix(prefix.clone());
        prop_assert!(normalized.is_empty() || normalized.ends_with('/'));
        prop_assert!(normalized.starts_with(&prefix));
        prop_assert!(normalized.len() <= prefix.len() + 1);
        prop_assert_eq!(normalize_prefix(normalized.clone()), normalized);
    }
}
