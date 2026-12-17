//! Random secrets, hashing and constant-time comparison.

use sha2::{Digest, Sha256};

/// 32 bytes from the OS random number generator.
pub fn random_bytes() -> [u8; 32] {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).expect("the OS random number generator failed");
    buf
}

/// A new agent key: `icy_` followed by 256 random bits in hex. Shown to the owner once.
pub fn new_agent_key() -> String {
    format!("icy_{}", hex(&random_bytes()))
}

/// A new random identifier (128 bits, hex).
pub fn new_id() -> String {
    hex(&random_bytes()[..16])
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0xf) as usize] as char);
    }
    out
}

/// Compare two byte strings without leaking where they first differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_keys_are_long_and_unique() {
        let a = new_agent_key();
        let b = new_agent_key();
        assert_eq!(a.len(), 4 + 64);
        assert!(a.starts_with("icy_"));
        assert_ne!(a, b);
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn hex_and_hash() {
        assert_eq!(hex(&[0x00, 0xff, 0x1a]), "00ff1a");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
