//! What a machine signs (#160): shared by the server, which verifies, and by
//! the collector, which signs (`collector/` includes this file by `#[path]`:
//! it depends on nothing else of the server).
//!
//! A machine holds an Ed25519 key it generated. It proves it holds that key
//! when it enrolls, and signs each inventory it delivers with: the
//! identifier the server gave it, the time, a counter that only grows and
//! the hash of the body. A delivery is therefore bound to one machine of one
//! server, cannot be changed on the way and cannot be sent twice.

use base64::Engine;
use sha2::{Digest, Sha256};

/// Headers of a signed delivery
pub const HEADER_MACHINE: &str = "vulnizard-machine";
pub const HEADER_TIMESTAMP: &str = "vulnizard-timestamp";
pub const HEADER_COUNTER: &str = "vulnizard-counter";
pub const HEADER_SIGNATURE: &str = "vulnizard-signature";

/// Seconds the clock of a machine may differ from the one of the server
pub const CLOCK_SKEW_SECONDS: i64 = 300;

/// Length of a raw Ed25519 public key
pub const PUBLIC_KEY_BYTES: usize = 32;

/// What is signed to enroll: the key signs its own enrollment under this name
pub fn enroll_message(name: &str, public_key: &str, timestamp: i64) -> Vec<u8> {
    format!("vulnizard-enroll-v1\n{name}\n{public_key}\n{timestamp}").into_bytes()
}

/// What is signed to deliver an inventory
pub fn delivery_message(machine: &str, timestamp: i64, counter: u64, body: &[u8]) -> Vec<u8> {
    format!("vulnizard-inventory-v1\n{machine}\n{timestamp}\n{counter}\n{}", hex::encode(Sha256::digest(body))).into_bytes()
}

/// Fingerprint of a public key, as people compare it: `SHA256:` and the
/// hash in base64, the form SSH uses
pub fn fingerprint(public_key: &[u8]) -> String {
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(public_key)))
}

/// A machine name: what a host name may be, in lower case
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
}

pub fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text.trim()).ok()
}

/// True when `signature` is the one of `message` by the holder of `public_key`
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    public_key.len() == PUBLIC_KEY_BYTES
        && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key).verify(message, signature).is_ok()
}
