//! Fuzz decryption of stored objects that were not written by a vault client.
//!
//! Ensures `crypto::decrypt` never panics on any data key, ciphertext, metadata, or expected secret name,
//! both for raw metadata bytes and for well formed metadata JSON
//! with an arbitrary algorithm, nonce, and optional name.
//! Anything it does decrypt has the vault algorithm and either no name or the expected name,
//! and re-encrypts to the same ciphertext under the same key, nonce, and name.

#![no_main]

use arbitrary::Arbitrary;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use nitor_vault::crypto;

/// Stored objects of one secret as read from S3, with either raw or generated metadata,
/// and the secret name they are read under.
#[derive(Arbitrary, Debug)]
struct StoredObjects {
    data_key: Vec<u8>,
    ciphertext: Vec<u8>,
    meta: MetaInput,
    expected_name: String,
}

/// Metadata object contents.
#[derive(Arbitrary, Debug)]
enum MetaInput {
    Raw(Vec<u8>),
    Json {
        algorithm: String,
        nonce: Vec<u8>,
        name: Option<String>,
    },
}

fuzz_target!(|input: StoredObjects| {
    let meta = match input.meta {
        MetaInput::Raw(bytes) => bytes,
        MetaInput::Json {
            algorithm,
            nonce,
            name,
        } => {
            let mut meta = serde_json::json!({
                "alg": algorithm,
                "nonce": base64::engine::general_purpose::STANDARD.encode(nonce),
            });
            if let Some(name) = name {
                meta["name"] = serde_json::Value::String(name);
            }
            meta.to_string().into_bytes()
        }
    };

    let Ok(value) = crypto::decrypt(
        &input.data_key,
        &input.ciphertext,
        &meta,
        &input.expected_name,
    ) else {
        return;
    };

    // Decryption succeeded, so the metadata has the vault algorithm, a valid 12-byte nonce,
    // and no name or the expected one, and the key is 32 bytes.
    let parsed: serde_json::Value =
        serde_json::from_slice(&meta).expect("decrypted metadata is JSON");
    assert_eq!(
        parsed["alg"].as_str(),
        Some(crypto::AES_GCM_ALGORITHM),
        "decrypted metadata has another algorithm"
    );
    // A null name parses as a missing one.
    let recorded_name = parsed["name"].as_str();
    assert!(
        recorded_name.is_none() || recorded_name == Some(input.expected_name.as_str()),
        "decrypted metadata records another name"
    );
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            parsed["nonce"]
                .as_str()
                .expect("decrypted metadata has a nonce"),
        )
        .expect("decrypted metadata nonce is base64");
    let nonce: [u8; crypto::NONCE_LENGTH] =
        nonce_bytes.try_into().expect("decrypted nonce is 12 bytes");
    let encrypted = crypto::encrypt(
        &input.data_key,
        nonce,
        &input.expected_name,
        value.as_bytes(),
    )
    .expect("decrypted key encrypts");
    if encrypted.meta.as_bytes() == meta.as_slice() {
        assert_eq!(
            encrypted.ciphertext, input.ciphertext,
            "re-encryption differs"
        );
    }
});
