//! WASM bindings for third-party importer crypto.
//!
//! Currently exposes Keeper's `crypto` module so the TypeScript Keeper access layer can call the
//! Rust implementation. The functions are byte-oriented: keys and packets cross the boundary as
//! `Uint8Array` (`Vec<u8>`), EC keys as bytes (private = PKCS#8 DER, public = SEC1 uncompressed),
//! and the record-key type as its numeric protobuf discriminant.

use bitwarden_importers::{
    KeeperCryptoError,
    keeper::crypto::{self, EcKeyPair, KeeperKey, RecordKeyType},
};
use wasm_bindgen::prelude::*;

fn keeper_key(bytes: &[u8]) -> Result<KeeperKey, KeeperCryptoError> {
    KeeperKey::from_slice(bytes)
}

/// Generate `length` cryptographically secure random bytes.
#[wasm_bindgen]
pub fn keeper_get_random_bytes(length: usize) -> Vec<u8> {
    crypto::get_random_bytes(length)
}

/// Generate a new random 32-byte AES-256 key.
#[wasm_bindgen]
pub fn keeper_generate_encryption_key() -> Vec<u8> {
    crypto::generate_encryption_key().as_bytes().to_vec()
}

/// Decrypt a Keeper "aes-v1" packet (AES-256-CBC, PKCS#7, IV prepended, unauthenticated).
#[wasm_bindgen]
pub fn keeper_decrypt_aes_v1(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::decrypt_aes_v1(&data, &keeper_key(&key)?)
}

/// Encrypt a Keeper "aes-v2" packet (AES-256-GCM, random 12-byte nonce prepended, tag appended).
///
/// The nonce is always generated internally — AES-GCM nonce reuse under the same key is
/// catastrophic, so callers cannot supply one.
#[wasm_bindgen]
pub fn keeper_encrypt_aes_v2(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::encrypt_aes_v2(&data, &keeper_key(&key)?)
}

/// Decrypt a Keeper "aes-v2" packet (AES-256-GCM).
#[wasm_bindgen]
pub fn keeper_decrypt_aes_v2(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::decrypt_aes_v2(&data, &keeper_key(&key)?)
}

/// Encrypt with an RSA public key (PKCS#1 v1.5). `public_key` is PKCS#1 or SPKI DER.
#[wasm_bindgen]
pub fn keeper_encrypt_rsa(
    data: Vec<u8>,
    public_key: Vec<u8>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::encrypt_rsa(&data, &public_key)
}

/// Decrypt with an RSA private key (PKCS#1 v1.5). `private_key` is PKCS#1 or PKCS#8 DER.
#[wasm_bindgen]
pub fn keeper_decrypt_rsa(
    data: Vec<u8>,
    private_key: Vec<u8>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::decrypt_rsa(&data, &private_key)
}

/// Generate a new P-256 ECDH key pair (PKCS#8 DER private, SEC1 uncompressed public).
#[wasm_bindgen]
pub fn keeper_generate_ec_key() -> Result<EcKeyPair, KeeperCryptoError> {
    crypto::generate_ec_key()
}

/// Derive the SEC1 uncompressed public key (65 bytes) from a PKCS#8 DER P-256 private key.
#[wasm_bindgen]
pub fn keeper_ec_public_key_from_private(
    private_key: Vec<u8>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    let secret = crypto::load_ec_private_key(&private_key)?;
    Ok(crypto::unload_ec_public_key(&secret.public_key()))
}

/// Encrypt to a P-256 public key (SEC1 uncompressed) using Keeper's ECC scheme.
#[wasm_bindgen]
pub fn keeper_encrypt_ec(data: Vec<u8>, public_key: Vec<u8>) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::encrypt_ec(&data, &public_key)
}

/// Decrypt a Keeper ECC packet with a P-256 private key (PKCS#8 DER).
#[wasm_bindgen]
pub fn keeper_decrypt_ec(
    data: Vec<u8>,
    private_key: Vec<u8>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::decrypt_ec(&data, &private_key)
}

/// Derive a Keeper master key with PBKDF2-HMAC-SHA256.
#[wasm_bindgen]
pub fn keeper_derive_key_v1(password: String, salt: Vec<u8>, iterations: u32) -> Vec<u8> {
    crypto::derive_key_v1(&password, &salt, iterations)
        .as_bytes()
        .to_vec()
}

/// Derive a Keeper login key-hash (PBKDF2 then SHA-256).
#[wasm_bindgen]
pub fn keeper_derive_v1_key_hash(password: String, salt: Vec<u8>, iterations: u32) -> Vec<u8> {
    crypto::derive_v1_key_hash(&password, &salt, iterations)
}

/// Derive the data key from Keeper's `encryptionParams` blob.
#[wasm_bindgen]
pub fn keeper_decrypt_encryption_params(
    password: String,
    encryption_params: Vec<u8>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::decrypt_encryption_params(&password, &encryption_params)
        .map(|key| key.as_bytes().to_vec())
}

/// Decrypt a wrapped Keeper key, dispatching on its `RecordKeyType` numeric discriminant.
#[wasm_bindgen]
pub fn keeper_decrypt_keeper_key(
    encrypted_key: Vec<u8>,
    key_type: i32,
    data_key: Vec<u8>,
    rsa_private_key: Option<Vec<u8>>,
    ec_private_key: Option<Vec<u8>>,
) -> Result<Vec<u8>, KeeperCryptoError> {
    let key_type = RecordKeyType::try_from(key_type)?;
    crypto::decrypt_keeper_key(
        &encrypted_key,
        key_type,
        &keeper_key(&data_key)?,
        rsa_private_key.as_deref(),
        ec_private_key.as_deref(),
    )
    .map(|key| key.as_bytes().to_vec())
}

/// Encode bytes as unpadded URL-safe base64.
#[wasm_bindgen]
pub fn keeper_base64url_encode(data: Vec<u8>) -> String {
    crypto::base64url_encode(&data)
}

/// Decode URL-safe base64 (with or without padding) to bytes.
#[wasm_bindgen]
pub fn keeper_base64url_decode(text: String) -> Result<Vec<u8>, KeeperCryptoError> {
    crypto::base64url_decode(&text)
}
