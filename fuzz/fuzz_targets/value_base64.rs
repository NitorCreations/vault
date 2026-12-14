//! Fuzz the base64 handling of `Value`.
//!
//! Ensures decoding arbitrary text as possibly base64 never panics,
//! returns the decoded bytes for valid base64 and keeps any other text unchanged,
//! that binary values round trip through base64 encoding,
//! and that constructing a value from bytes never changes them.

#![no_main]

use base64::Engine;
use libfuzzer_sys::fuzz_target;
use nitor_vault::Value;

fuzz_target!(|data: &[u8]| {
    let value = Value::new(data.to_vec());
    assert_eq!(value.as_bytes(), data);
    assert_eq!(Value::from(data).as_bytes(), data);

    let text = String::from_utf8_lossy(data).into_owned();
    let decoded = Value::from_possibly_base64_encoded(text.clone());
    match base64::engine::general_purpose::STANDARD.decode(&text) {
        Ok(bytes) => assert_eq!(decoded.as_bytes(), bytes.as_slice()),
        Err(_) => assert!(matches!(&decoded, Value::Utf8(unchanged) if *unchanged == text)),
    }

    if std::str::from_utf8(data).is_err() {
        let round_trip = Value::Binary(data.to_vec()).encode_base64().decode_base64();
        assert!(matches!(&round_trip, Value::Binary(bytes) if bytes == data));
    }
});
