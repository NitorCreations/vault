//! Value enum for handling vault secret data.
//!
//! Defines a value type that can contain either UTF-8 text or any binary data stored as raw bytes.
//! This is used since the secret data stored and retrieved by the vault can be anything,
//! but handling everything internally as raw bytes is less convenient.
//!

use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufWriter, Read, Write, stdin};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::errors::VaultError;

/// Unix file mode for output files, so only the owner can read or write the secret.
#[cfg(unix)]
const OUTPUT_FILE_MODE: u32 = 0o600;

/// Value enum for handling vault secret data as either UTF-8 or binary.
///
/// Vault supports storing arbitrary data that might not be valid UTF-8.
///
/// The buffer is wiped when the value is dropped, and the constructors and conversions
/// move buffers instead of copying them where possible.
/// This is best effort.
/// Copies made inside the AWS SDK, serde, the standard library when a buffer grows,
/// and command-line arguments are not wiped,
/// and neither are copies the caller makes with `Clone`, `as_bytes`, or `Display`.
///
/// `Debug` prints only the variant and the length, so debug output never shows the secret.
#[derive(Clone)]
pub enum Value {
    /// Valid UTF-8 string data
    Utf8(String),
    /// Any binary data that is not a valid UTF-8 string
    Binary(Vec<u8>),
}

impl Value {
    /// Create a `Value` from owned raw bytes.
    ///
    /// This will check if the given bytes are valid UTF-8,
    /// and return the corresponding enum value.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        String::from_utf8(bytes).map_or_else(|error| Self::Binary(error.into_bytes()), Self::Utf8)
    }

    /// Create a `Value` from raw bytes slice.
    ///
    /// This will check if the given bytes are valid UTF-8,
    /// and return the corresponding enum value.
    #[must_use]
    pub fn from(bytes: &[u8]) -> Self {
        std::str::from_utf8(bytes).map_or_else(
            |_| Self::Binary(Vec::from(bytes)),
            |valid_utf8| Self::Utf8(valid_utf8.to_string()),
        )
    }

    /// Create a `Value` from a string,
    /// and try to decode the value as base64 binary data.
    ///
    /// If the decoded result is valid UTF-8, return `Value::Utf8`.
    /// Otherwise, return `Value::Binary`.
    /// The encoded string is wiped when it decodes.
    #[must_use]
    pub fn from_possibly_base64_encoded(mut value: String) -> Self {
        match base64::engine::general_purpose::STANDARD.decode(&value) {
            Ok(decoded_bytes) => {
                value.zeroize();
                Self::new(decoded_bytes)
            }
            Err(_) => Self::Utf8(value),
        }
    }

    /// Read data from given filepath.
    ///
    /// Supports both UTF-8 and non-UTF-8 contents.
    pub fn from_path(path: String) -> Result<Self, VaultError> {
        if let Ok(content) = std::fs::read_to_string(&path) {
            Ok(Self::Utf8(content))
        } else {
            let binary_data =
                std::fs::read(&path).map_err(|e| VaultError::FileReadError(path, e))?;

            Ok(Self::Binary(binary_data))
        }
    }

    /// Read data from stdin.
    ///
    /// Supports both UTF-8 and non-UTF-8 input.
    pub fn from_stdin() -> Result<Self, VaultError> {
        let stdin = stdin();
        let mut stdin_lock = stdin.lock();

        // Read raw bytes from stdin into a buffer that is wiped unless it is moved into the value
        let mut bytes = Zeroizing::new(Vec::new());
        stdin_lock.read_to_end(&mut bytes)?;
        drop(stdin_lock);

        // Try to convert the raw bytes to a UTF-8 string
        let trimmed = std::str::from_utf8(&bytes)
            .ok()
            .map(|valid_utf8| valid_utf8.trim().to_string());
        Ok(trimmed.map_or_else(|| Self::Binary(std::mem::take(&mut *bytes)), Self::Utf8))
    }

    /// Returns the data as a byte slice `&[u8]`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Utf8(string) => string.as_bytes(),
            Self::Binary(bytes) => bytes,
        }
    }

    /// Returns the data as owned bytes, consuming the Value.
    ///
    /// The buffer is moved out without a copy, so the caller is responsible for wiping it.
    #[must_use]
    pub fn to_bytes(mut self) -> Vec<u8> {
        match &mut self {
            Self::Utf8(string) => std::mem::take(string).into_bytes(),
            Self::Binary(bytes) => std::mem::take(bytes),
        }
    }

    /// Outputs the data directly to stdout.
    ///
    /// String data is printed.
    /// Binary data is outputted raw.
    pub fn output_to_stdout(&self) -> std::io::Result<()> {
        match self {
            Self::Utf8(string) => {
                print!("{string}");
                std::io::stdout().flush()?;
                Ok(())
            }
            Self::Binary(bytes) => {
                let stdout = std::io::stdout();
                let mut handle = stdout.lock();
                handle.write_all(bytes)?;
                handle.flush()
            }
        }
    }

    /// Outputs the data to the specified file path, replacing any existing content.
    ///
    /// On Unix, the file is readable and writable only by the owner (mode `0o600`).
    /// A new file is created with that mode,
    /// and an existing file gets that mode before any data is written to it.
    /// Other platforms use the default permissions.
    ///
    /// # Errors
    /// Returns an error if the file cannot be opened, its permissions cannot be set, or writing fails.
    pub fn output_to_file(&self, path: &Path) -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(OUTPUT_FILE_MODE);
        let file = options.open(path)?;
        #[cfg(unix)]
        file.set_permissions(std::fs::Permissions::from_mode(OUTPUT_FILE_MODE))?;
        let mut writer = BufWriter::new(file);
        writer.write_all(self.as_bytes())?;
        writer.flush()
    }

    /// Try to decode UTF-8 string from base64.
    #[must_use]
    pub fn decode_base64(mut self) -> Self {
        if let Self::Utf8(string) = &mut self {
            return Self::from_possibly_base64_encoded(std::mem::take(string));
        }
        self
    }

    /// Encode binary data to base64.
    ///
    /// Valid UTF-8 won't be encoded.
    #[must_use]
    pub fn encode_base64(self) -> Self {
        if let Self::Binary(bytes) = &self {
            Self::Utf8(base64::engine::general_purpose::STANDARD.encode(bytes))
        } else {
            self
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Utf8(text) => write!(f, "{text}"),
            Self::Binary(bytes) => {
                write!(
                    f,
                    "{}",
                    base64::engine::general_purpose::STANDARD.encode(bytes)
                )
            }
        }
    }
}

impl fmt::Debug for Value {
    /// Print the variant and the data length without the data itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::Utf8(_) => "Utf8",
            Self::Binary(_) => "Binary",
        };
        f.debug_struct(variant)
            .field("len", &self.as_bytes().len())
            .finish()
    }
}

impl Zeroize for Value {
    /// Overwrite the buffer with zeros and clear it.
    fn zeroize(&mut self) {
        match self {
            Self::Utf8(string) => string.zeroize(),
            Self::Binary(bytes) => bytes.zeroize(),
        }
    }
}

impl Drop for Value {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Value {}

#[cfg(test)]
mod tests {
    use super::Value;
    use base64::Engine;

    #[test]
    fn new_valid_utf8() {
        let input = b"Hello, world!".to_vec();
        let value = Value::new(input);
        match &value {
            Value::Utf8(string) => assert_eq!(string, "Hello, world!"),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn new_invalid_utf8() {
        // Invalid UTF-8 byte sequence
        let input = vec![0xff, 0xfe, 0xfd];
        let value = Value::new(input.clone());
        match &value {
            Value::Utf8(_) => panic!("Expected Binary, got Utf8"),
            Value::Binary(bytes) => assert_eq!(*bytes, input),
        }
    }

    #[test]
    fn from_valid_utf8() {
        let input = b"Valid UTF-8";
        let value = Value::from(input);
        match &value {
            Value::Utf8(string) => assert_eq!(string, "Valid UTF-8"),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn from_invalid_utf8() {
        let input = &[0xff, 0xfe, 0xfd];
        let value = Value::from(input);
        match &value {
            Value::Utf8(_) => panic!("Expected Binary, got Utf8"),
            Value::Binary(bytes) => assert_eq!(*bytes, input.to_vec()),
        }
    }

    #[test]
    fn from_possibly_base64_encoded_valid_utf8() {
        // Base64-encoded valid UTF-8 string
        let base64_encoded = base64::engine::general_purpose::STANDARD.encode("Hello, world!");
        let value = Value::from_possibly_base64_encoded(base64_encoded);
        match &value {
            Value::Utf8(string) => assert_eq!(string, "Hello, world!"),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn from_possibly_base64_encoded_binary() {
        // Base64-encoded binary data
        let binary_data = vec![0xff, 0xfe, 0xfd];
        let base64_encoded = base64::engine::general_purpose::STANDARD.encode(&binary_data);
        let value = Value::from_possibly_base64_encoded(base64_encoded);
        match &value {
            Value::Utf8(_) => panic!("Expected Binary, got Utf8"),
            Value::Binary(bytes) => assert_eq!(*bytes, binary_data),
        }
    }

    #[test]
    fn from_possibly_base64_encoded_invalid_base64() {
        // Non-base64-encoded string
        let invalid_base64 = "NotBase64Data".to_string();
        let value = Value::from_possibly_base64_encoded(invalid_base64.clone());
        match &value {
            Value::Utf8(string) => assert_eq!(*string, invalid_base64),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn decode_base64_valid_utf8() {
        // Base64-encoded valid UTF-8 string
        let base64_encoded = base64::engine::general_purpose::STANDARD.encode("Hello, world!");
        let value = Value::Utf8(base64_encoded);

        let decoded_value = value.decode_base64();
        match &decoded_value {
            Value::Utf8(string) => assert_eq!(string, "Hello, world!"),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn decode_base64_binary_data() {
        // Base64-encoded binary data
        let binary_data = vec![0xde, 0xad, 0xbe, 0xef];
        let base64_encoded = base64::engine::general_purpose::STANDARD.encode(&binary_data);
        let value = Value::Utf8(base64_encoded);

        let decoded_value = value.decode_base64();
        match &decoded_value {
            Value::Binary(bytes) => assert_eq!(*bytes, binary_data),
            Value::Utf8(_) => panic!("Expected Binary, got Utf8"),
        }
    }

    #[test]
    fn decode_base64_invalid_base64() {
        // Non-base64-encoded string
        let invalid_base64 = "InvalidBase64Data".to_string();
        let value = Value::Utf8(invalid_base64.clone());

        let decoded_value = value.decode_base64();
        match &decoded_value {
            Value::Utf8(string) => assert_eq!(*string, invalid_base64),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn decode_base64_binary_value() {
        // Binary data should not be decoded
        let binary_data = vec![0xde, 0xad, 0xbe, 0xef];
        let value = Value::Binary(binary_data.clone());

        let decoded_value = value.decode_base64();
        match &decoded_value {
            Value::Binary(bytes) => assert_eq!(*bytes, binary_data),
            Value::Utf8(_) => panic!("Expected Binary, got Utf8"),
        }
    }

    #[test]
    fn encode_base64_binary_data() {
        // Binary data to Base64
        let binary_data = vec![0xde, 0xad, 0xbe, 0xef];
        let value = Value::Binary(binary_data.clone());

        let encoded_value = value.encode_base64();
        match &encoded_value {
            Value::Utf8(encoded_string) => {
                let expected_base64 =
                    base64::engine::general_purpose::STANDARD.encode(&binary_data);
                assert_eq!(*encoded_string, expected_base64);
            }
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }

    #[test]
    fn encode_base64_utf8_value() {
        // UTF-8 data should not be encoded
        let utf8_string = "Hello, world!".to_string();
        let value = Value::Utf8(utf8_string.clone());

        let encoded_value = value.encode_base64();
        match &encoded_value {
            Value::Utf8(string) => assert_eq!(*string, utf8_string),
            Value::Binary(_) => panic!("Expected Utf8, got Binary"),
        }
    }
}

#[cfg(test)]
mod test_output {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::path::Path;

    use super::Value;

    #[cfg(unix)]
    const OWNER_ONLY_MODE: u32 = 0o600;
    #[cfg(unix)]
    const WORLD_READABLE_MODE: u32 = 0o644;

    #[test]
    fn writes_value_bytes_to_file() {
        let path = std::env::temp_dir().join(format!("nitor-vault-output-{}", std::process::id()));
        let bytes = vec![0xff, 0x00, b'a'];
        Value::Binary(bytes.clone()).output_to_file(&path).unwrap();
        let written = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(written, bytes);
    }

    #[cfg(unix)]
    #[test]
    fn new_file_is_readable_only_by_owner() {
        let path =
            std::env::temp_dir().join(format!("nitor-vault-output-{}-new", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Value::Utf8("secret".to_string())
            .output_to_file(&path)
            .unwrap();
        let mode = file_mode(&path);
        let written = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(mode, OWNER_ONLY_MODE, "mode was {mode:o}");
        assert_eq!(written, b"secret");
    }

    #[cfg(unix)]
    #[test]
    fn existing_file_is_made_readable_only_by_owner() {
        let path = std::env::temp_dir().join(format!(
            "nitor-vault-output-{}-existing",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"previous longer content").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(WORLD_READABLE_MODE))
            .unwrap();
        assert_eq!(file_mode(&path), WORLD_READABLE_MODE);
        Value::Utf8("secret".to_string())
            .output_to_file(&path)
            .unwrap();
        let mode = file_mode(&path);
        let written = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(mode, OWNER_ONLY_MODE, "mode was {mode:o}");
        assert_eq!(written, b"secret");
    }

    #[cfg(unix)]
    fn file_mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
}

#[cfg(test)]
mod test_zeroize {
    use zeroize::Zeroize;

    use super::Value;

    #[test]
    fn zeroize_clears_utf8_value() {
        let mut value = Value::Utf8("secret text".to_string());
        value.zeroize();
        assert_eq!(value.as_bytes(), b"");
    }

    #[test]
    fn zeroize_clears_binary_value() {
        let mut value = Value::Binary(vec![0xff, 0x00, 0xde, 0xad]);
        value.zeroize();
        assert_eq!(value.as_bytes(), b"");
    }

    #[test]
    fn to_bytes_returns_utf8_content() {
        assert_eq!(Value::Utf8("secret".to_string()).to_bytes(), b"secret");
    }

    #[test]
    fn to_bytes_returns_binary_content() {
        let bytes = vec![0xff, 0x00, b'a'];
        assert_eq!(Value::Binary(bytes.clone()).to_bytes(), bytes);
    }
}

#[cfg(test)]
mod test_debug {
    use super::Value;

    #[test]
    fn debug_shows_utf8_variant_and_length_only() {
        let value = Value::Utf8("s3cr3t-value".to_string());
        let debug = format!("{value:?}");
        assert!(!debug.contains("s3cr3t-value"));
        assert_eq!(debug, "Utf8 { len: 12 }");
    }

    #[test]
    fn debug_shows_binary_variant_and_length_only() {
        let value = Value::Binary(vec![0xff, 0xfe, 0xfd]);
        let debug = format!("{value:?}");
        assert!(!debug.contains("255"));
        assert_eq!(debug, "Binary { len: 3 }");
    }

    #[test]
    fn alternate_debug_hides_the_value() {
        let value = Value::Utf8("s3cr3t-value".to_string());
        let debug = format!("{value:#?}");
        assert!(!debug.contains("s3cr3t-value"));
        assert!(debug.contains("len: 12"));
    }
}
