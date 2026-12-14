//! Fuzz AES-GCM encryption round trips and tamper detection.
//!
//! Ensures every value encrypted by `crypto::encrypt` decrypts back to the same bytes,
//! and that changing any byte of the ciphertext or the metadata makes decryption fail.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nitor_vault::Value;
use nitor_vault::crypto::{self, DATA_KEY_LENGTH, NONCE_LENGTH};

/// One encryption and the byte to change afterwards.
#[derive(Arbitrary, Debug)]
struct Encryption {
    data_key: [u8; DATA_KEY_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    plaintext: Vec<u8>,
    tamper_position: usize,
    tamper_mask: u8,
    tamper_meta: bool,
}

fuzz_target!(|input: Encryption| {
    let encrypted = crypto::encrypt(&input.data_key, input.nonce, &input.plaintext)
        .expect("encryption succeeds");
    let value = crypto::decrypt(
        &input.data_key,
        &encrypted.ciphertext,
        encrypted.meta.as_bytes(),
    )
    .expect("own ciphertext decrypts");
    assert_eq!(value.as_bytes(), input.plaintext.as_slice());
    assert_eq!(
        matches!(value, Value::Utf8(_)),
        std::str::from_utf8(&input.plaintext).is_ok()
    );

    if input.tamper_mask == 0 {
        return;
    }
    let mut ciphertext = encrypted.ciphertext;
    let mut meta = encrypted.meta.into_bytes();
    let target = if input.tamper_meta {
        &mut meta
    } else {
        &mut ciphertext
    };
    let index = input.tamper_position % target.len();
    if let Some(byte) = target.get_mut(index) {
        *byte ^= input.tamper_mask;
    }
    assert!(
        crypto::decrypt(&input.data_key, &ciphertext, &meta).is_err(),
        "tampered data decrypted"
    );
});
