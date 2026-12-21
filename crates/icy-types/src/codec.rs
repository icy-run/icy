//! Strict serde codecs and JSON Schema helpers for fixed-width byte arrays and exact decimals.

use schemars::{Schema, SchemaGenerator, json_schema};

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let expected = N * 2;
    if s.len() != expected {
        return Err(format!(
            "expected {expected} lowercase hex characters, got {}",
            s.len()
        ));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_hex_nibble(bytes[i * 2])
            .ok_or_else(|| format!("invalid lowercase hex character at index {}", i * 2))?;
        let lo = decode_lower_hex_nibble(bytes[i * 2 + 1])
            .ok_or_else(|| format!("invalid lowercase hex character at index {}", i * 2 + 1))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Strict lowercase 64-character hex codec for `[u8; 32]` (SHA-256 digests, Ed25519 keys, nonces).
pub mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::encode_lower_hex(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        super::decode_lower_hex::<32>(&s).map_err(de::Error::custom)
    }
}

/// Strict lowercase 128-character hex codec for `[u8; 64]` (Ed25519 signatures).
pub mod hex64 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::encode_lower_hex(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        super::decode_lower_hex::<64>(&s).map_err(de::Error::custom)
    }
}

/// JSON Schema for a 64-character lowercase hex string (`[u8; 32]`).
pub fn hex32_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "pattern": "^[0-9a-f]{64}$",
        "minLength": 64,
        "maxLength": 64
    })
}

/// JSON Schema for a 128-character lowercase hex string (`[u8; 64]`).
pub fn hex64_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "pattern": "^[0-9a-f]{128}$",
        "minLength": 128,
        "maxLength": 128
    })
}

/// Strict lowercase 64-character hex codec for `Option<[u8; 32]>`.
pub mod hex32_opt {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(value: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&super::encode_lower_hex(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|s| super::decode_lower_hex::<32>(&s).map_err(de::Error::custom))
            .transpose()
    }
}

/// JSON Schema for an optional 64-character lowercase hex string (`Option<[u8; 32]>`).
pub fn hex32_opt_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": ["string", "null"],
        "pattern": "^[0-9a-f]{64}$",
        "minLength": 64,
        "maxLength": 64
    })
}

/// JSON Schema for an exact base-10 decimal serialized strictly as a string.
pub fn decimal_str_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "pattern": "^-?\\d+(\\.\\d+)?$"
    })
}
