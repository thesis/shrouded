//! Optional serde support for shrouded types.
//!
//! This module provides `Deserialize` implementations for shrouded types.
//! Note that `Serialize` is intentionally NOT implemented to prevent
//! accidental serialization of secrets.
//!
//! # What stays unprotected
//!
//! The input is not wiped, and neither is any buffer the format keeps, such as
//! the one `serde_json` unescapes strings into. An error from the format itself
//! can quote the input: `toml` prints the whole line. Do not log such errors.
//!
//! These use the default [`Policy`](crate::Policy). To choose another,
//! deserialize the value some other way and use
//! [`ShroudBuilder`](crate::ShroudBuilder).
//!
//! # Features
//!
//! Enable the `serde` feature to use these implementations:
//!
//! ```toml
//! [dependencies]
//! shrouded = { version = "0.2", features = ["serde"] }
//! ```
//!
//! # Example
//!
//! ```ignore
//! use shrouded::ShroudedString;
//! use serde::Deserialize;
//!
//! #[derive(Deserialize)]
//! struct Config {
//!     #[serde(deserialize_with = "shrouded::serde::deserialize_string")]
//!     api_key: ShroudedString,
//! }
//! ```

use crate::alloc::zeroize_slice;
use crate::error::ShroudError;
use crate::types::{ShroudedBytes, ShroudedString};
use serde::de::{self, Deserialize, Deserializer, Visitor};
use zeroize::Zeroize;

fn failed<E: de::Error>(kind: &str, e: ShroudError) -> E {
    E::custom(format!("failed to create {kind}: {e}"))
}

/// Replaces an error that quotes the value, as serde's own do for a secret of
/// the wrong type, such as a PIN with no quotes around it.
fn without_value<E: de::Error>(e: E) -> E {
    let mut message = e.to_string();
    let quotes_value = ["invalid type", "invalid value"]
        .iter()
        .any(|start| message.contains(start));
    message.zeroize();
    if quotes_value {
        E::custom("invalid type for a secret, expected a string")
    } else {
        e
    }
}

/// Deserializes a `ShroudedString` from a string value.
///
/// Use with `#[serde(deserialize_with = "shrouded::serde::deserialize_string")]`
pub fn deserialize_string<'de, D>(deserializer: D) -> Result<ShroudedString, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringVisitor;

    impl<'de> Visitor<'de> for StringVisitor {
        type Value = ShroudedString;

        fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
            formatter.write_str("a string")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            ShroudedString::from_str(v).map_err(|e| failed("ShroudedString", e))
        }

        // The default would free the string without wiping it.
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            ShroudedString::new(v).map_err(|e| failed("ShroudedString", e))
        }
    }

    deserializer
        .deserialize_str(StringVisitor)
        .map_err(without_value)
}

/// Deserializes a `ShroudedBytes` from a string (for JSON compatibility).
///
/// Use with `#[serde(deserialize_with = "shrouded::serde::deserialize_bytes")]`
pub fn deserialize_bytes<'de, D>(deserializer: D) -> Result<ShroudedBytes, D::Error>
where
    D: Deserializer<'de>,
{
    struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = ShroudedBytes;

        fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
            formatter.write_str("a string or byte sequence")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_bytes(v.as_bytes())
        }

        // The defaults for these two would free the data without wiping it.
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_byte_buf(v.into_bytes())
        }

        fn visit_byte_buf<E>(self, mut v: Vec<u8>) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let result = self.visit_bytes(&v);
            zeroize_slice(&mut v);
            result
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            ShroudedBytes::new_with(v.len(), |data| data.copy_from_slice(v))
                .map_err(|e| failed("ShroudedBytes", e))
        }
    }

    // Use deserialize_str for JSON compatibility (JSON doesn't have native bytes)
    deserializer
        .deserialize_str(BytesVisitor)
        .map_err(without_value)
}

impl<'de> Deserialize<'de> for ShroudedString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_string(deserializer)
    }
}

impl<'de> Deserialize<'de> for ShroudedBytes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_bytes(deserializer)
    }
}

// Note: Serialize is intentionally NOT implemented to prevent accidental
// serialization of secrets. If you need to serialize, explicitly call
// .expose() and serialize the result.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::Expose;

    #[test]
    fn test_deserialize_string() {
        let json = r#""secret_password""#;
        let secret: ShroudedString = serde_json::from_str(json).unwrap();
        assert_eq!(secret.expose(), "secret_password");
    }

    #[test]
    fn test_deserialize_bytes_from_string() {
        // In JSON, bytes are typically represented as strings
        let json = r#""binary_data""#;
        let secret: ShroudedBytes = serde_json::from_str(json).unwrap();
        assert_eq!(secret.expose(), b"binary_data");
    }

    #[derive(serde::Deserialize)]
    struct TestConfig {
        #[serde(deserialize_with = "deserialize_string")]
        api_key: ShroudedString,
    }

    #[test]
    fn test_deserialize_in_struct() {
        let json = r#"{"api_key": "sk_test_123"}"#;
        let config: TestConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.api_key.expose(), "sk_test_123");
    }

    #[test]
    fn test_errors_do_not_quote_the_secret() {
        for json in ["90210", "-90210", "90210.5", "[90210]", "{\"k\": 90210}"] {
            let errors = [
                serde_json::from_str::<ShroudedString>(json)
                    .unwrap_err()
                    .to_string(),
                serde_json::from_str::<ShroudedBytes>(json)
                    .unwrap_err()
                    .to_string(),
            ];
            for error in errors {
                assert!(!error.contains("90210"), "{error}");
                assert!(error.contains("expected a string"), "{error}");
            }
        }
    }

    #[test]
    fn test_other_errors_are_kept() {
        let error = serde_json::from_str::<ShroudedString>("\"abc").unwrap_err();
        assert!(error.is_eof());
    }

    #[test]
    fn test_owned_values() {
        use de::value::{Error, StringDeserializer};
        use de::IntoDeserializer;
        let owned = || -> StringDeserializer<Error> { "hunter2".to_string().into_deserializer() };
        assert_eq!(deserialize_string(owned()).unwrap().expose(), "hunter2");
        assert_eq!(deserialize_bytes(owned()).unwrap().expose(), b"hunter2");
    }
}
