//! Fuzz decryption of stored objects that were not written by a vault client.
//!
//! Ensures `crypto::decrypt` never panics on any data key, ciphertext, or metadata,
//! both for raw metadata bytes and for well formed metadata JSON with an arbitrary nonce and algorithm,
//! and that anything it does decrypt re-encrypts to the same ciphertext under the same key and nonce.

#![no_main]

use arbitrary::Arbitrary;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use nitor_vault::crypto;

/// Stored objects of one secret as read from S3, with either raw or generated metadata.
#[derive(Arbitrary, Debug)]
struct StoredObjects {
    data_key: Vec<u8>,
    ciphertext: Vec<u8>,
    meta: MetaInput,
}

/// Metadata object contents.
#[derive(Arbitrary, Debug)]
enum MetaInput {
    Raw(Vec<u8>),
    Json { algorithm: String, nonce: Vec<u8> },
}

fuzz_target!(|input: StoredObjects| {
    let meta = match input.meta {
        MetaInput::Raw(bytes) => bytes,
        MetaInput::Json { algorithm, nonce } => serde_json::json!({
            "alg": algorithm,
            "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
        })
        .to_string()
        .into_bytes(),
    };

    let Ok(value) = crypto::decrypt(&input.data_key, &input.ciphertext, &meta) else {
        return;
    };

    // Decryption succeeded, so the metadata holds a valid 12-byte nonce and the key is 32 bytes.
    let parsed: serde_json::Value =
        serde_json::from_slice(&meta).expect("decrypted metadata is JSON");
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            parsed["nonce"]
                .as_str()
                .expect("decrypted metadata has a nonce"),
        )
        .expect("decrypted metadata nonce is base64");
    let nonce: [u8; crypto::NONCE_LENGTH] =
        nonce_bytes.try_into().expect("decrypted nonce is 12 bytes");
    let encrypted =
        crypto::encrypt(&input.data_key, nonce, value.as_bytes()).expect("decrypted key encrypts");
    if encrypted.meta.as_bytes() == meta.as_slice() {
        assert_eq!(
            encrypted.ciphertext, input.ciphertext,
            "re-encryption differs"
        );
    }
});
