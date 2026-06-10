//! Keeper cryptographic primitives.
//!
//! A faithful Rust port of
//! `clients/libs/importer/src/importers/keeper/access/services/crypto.ts`. These functions
//! implement **Keeper's** wire formats, which are deliberately non-standard or legacy:
//!
//! - **aes-v1**: AES-256-CBC with **no authentication (no MAC)**, PKCS#7 padding, IV prepended.
//! - **aes-v2**: AES-256-GCM, 12-byte nonce prepended, 16-byte tag appended.
//! - **RSA**: PKCS#1 v1.5 padding (legacy; Bitwarden itself uses OAEP).
//! - **ECC**: ECDH on P-256, the raw shared secret hashed with SHA-256, then AES-GCM (aes-v2).
//! - **encryptionParams**: a custom blob carrying PBKDF2 parameters and an AES-CBC-no-padding
//!   wrapped data key.
//!
//! These constructions must stay byte-for-byte compatible with Keeper so existing Keeper vaults
//! remain importable — do not "modernize" them. They are also why this lives here rather than in
//! `bitwarden-crypto`: it is competitor-format hazmat, not a Bitwarden primitive. Where Keeper
//! happens to use a standard, well-behaved construction we reuse `bitwarden-crypto`
//! ([`bitwarden_crypto::pbkdf2`], [`bitwarden_crypto::generate_random_bytes`]) and
//! `bitwarden-encoding` ([`B64Url`]) rather than reimplementing it.
//!
//! ## Type mapping note
//!
//! The TypeScript source uses `Opaque<Uint8Array>` tags (`KeeperKey`, `KeeperNonce`, `KeeperSalt`,
//! `RsaPrivateKey`, `RsaPublicKey`) to stop callers mixing up byte buffers. Here only the
//! security-sensitive symmetric key is given a dedicated newtype ([`KeeperKey`], which also
//! zeroizes on drop). Nonces, salts, and DER-encoded asymmetric keys are passed as plain byte
//! slices with descriptive parameter names. EC keys cross function boundaries as bytes (private =
//! PKCS#8 DER, public = SEC1 uncompressed) rather than as the opaque `CryptoKey` handles the
//! browser API used.

use aes::cipher::{
    BlockModeDecrypt, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use bitwarden_crypto::generate_random_bytes;
use bitwarden_encoding::B64Url;
use p256::{
    PublicKey, SecretKey,
    elliptic_curve::{Generate, sec1::ToSec1Point},
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rand::Rng;
use rsa::{
    Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    pkcs8::DecodePublicKey,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::KeeperCryptoError;

/// AES-GCM nonce size in bytes (Keeper "aes-v2").
const AES_GCM_NONCE_SIZE: usize = 12;
/// AES-GCM authentication tag size in bytes.
const AES_GCM_TAG_SIZE: usize = 16;
/// AES block / CBC IV size in bytes.
const AES_BLOCK_SIZE: usize = 16;
/// Symmetric key size in bytes (AES-256).
const KEEPER_KEY_SIZE: usize = 32;
/// SEC1 uncompressed P-256 public key length (`0x04` prefix + X + Y).
const EC_PUBLIC_KEY_SIZE: usize = 65;

/// Raw AES-256 symmetric key material (32 bytes).
///
/// Keeper uses the same key bytes for AES-CBC ("aes-v1") and AES-GCM ("aes-v2"), so one type covers
/// both. The key is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeeperKey([u8; KEEPER_KEY_SIZE]);

impl KeeperKey {
    /// Build a [`KeeperKey`] from raw bytes, which must be exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeeperCryptoError> {
        let key: [u8; KEEPER_KEY_SIZE] = bytes
            .try_into()
            .map_err(|_| KeeperCryptoError::InvalidKey)?;
        Ok(Self(key))
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; KEEPER_KEY_SIZE]> for KeeperKey {
    fn from(bytes: [u8; KEEPER_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

/// A freshly generated P-256 key pair, in the byte encodings Keeper expects.
///
/// `private_key` is PKCS#8 DER; `public_key` is the SEC1 uncompressed point (65 bytes).
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(rename_all = "camelCase"),
    tsify(into_wasm_abi, from_wasm_abi)
)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EcKeyPair {
    /// PKCS#8 DER encoded private key.
    pub private_key: Vec<u8>,
    /// SEC1 uncompressed (65-byte) public key.
    pub public_key: Vec<u8>,
}

/// Keeper key-wrapping algorithm discriminant, mirroring `Records.RecordKeyType` in Keeper's
/// protobuf schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKeyType {
    /// `NO_KEY = 0` — no key present.
    NoKey,
    /// `ENCRYPTED_BY_DATA_KEY = 1` — wrapped with AES-CBC (aes-v1) under the data key.
    EncryptedByDataKey,
    /// `ENCRYPTED_BY_PUBLIC_KEY = 2` — wrapped with RSA PKCS#1 v1.5.
    EncryptedByPublicKey,
    /// `ENCRYPTED_BY_DATA_KEY_GCM = 3` — wrapped with AES-GCM (aes-v2) under the data key.
    EncryptedByDataKeyGcm,
    /// `ENCRYPTED_BY_PUBLIC_KEY_ECC = 4` — wrapped with the ECC (ECDH + AES-GCM) scheme.
    EncryptedByPublicKeyEcc,
    /// `ENCRYPTED_BY_ROOT_KEY_CBC = 5` — not supported by this importer.
    EncryptedByRootKeyCbc,
    /// `ENCRYPTED_BY_ROOT_KEY_GCM = 6` — not supported by this importer.
    EncryptedByRootKeyGcm,
}

impl TryFrom<i32> for RecordKeyType {
    type Error = KeeperCryptoError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::NoKey),
            1 => Ok(Self::EncryptedByDataKey),
            2 => Ok(Self::EncryptedByPublicKey),
            3 => Ok(Self::EncryptedByDataKeyGcm),
            4 => Ok(Self::EncryptedByPublicKeyEcc),
            5 => Ok(Self::EncryptedByRootKeyCbc),
            6 => Ok(Self::EncryptedByRootKeyGcm),
            _ => Err(KeeperCryptoError::UnsupportedKeyType),
        }
    }
}

/// Generate `length` cryptographically secure random bytes.
pub fn get_random_bytes(length: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; length];
    rand::rng().fill_bytes(&mut buffer);
    buffer
}

/// Generate a new random 32-byte AES-256 key.
pub fn generate_encryption_key() -> KeeperKey {
    let bytes: zeroize::Zeroizing<[u8; KEEPER_KEY_SIZE]> = generate_random_bytes();
    KeeperKey(*bytes)
}

/// Decrypt a Keeper "aes-v1" packet: AES-256-CBC with PKCS#7 padding and **no** authentication.
///
/// The 16-byte IV is prepended to the ciphertext.
pub fn decrypt_aes_v1(data: &[u8], key: &KeeperKey) -> Result<Vec<u8>, KeeperCryptoError> {
    if data.len() < AES_BLOCK_SIZE {
        return Err(KeeperCryptoError::Decryption);
    }
    let (iv, ciphertext) = data.split_at(AES_BLOCK_SIZE);

    let mut buffer = ciphertext.to_vec();
    let decrypted = cbc::Decryptor::<aes::Aes256>::new_from_slices(key.as_bytes(), iv)
        .map_err(|_| KeeperCryptoError::InvalidKey)?
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|_| KeeperCryptoError::Decryption)?;

    let len = decrypted.len();
    buffer.truncate(len);
    Ok(buffer)
}

/// Encrypt a Keeper "aes-v2" packet: AES-256-GCM with a **freshly generated random** 12-byte nonce
/// prepended and the 16-byte tag appended (`Nonce | Ciphertext | Tag`).
///
/// The nonce is always generated internally. AES-GCM nonce reuse under the same key is a
/// catastrophic failure, so the public API deliberately does not let callers supply one.
pub fn encrypt_aes_v2(data: &[u8], key: &KeeperKey) -> Result<Vec<u8>, KeeperCryptoError> {
    encrypt_aes_v2_with_nonce(data, key, &get_random_bytes(AES_GCM_NONCE_SIZE))
}

/// Internal AES-256-GCM encryption with an explicit nonce.
///
/// Kept private: a caller-controlled nonce is dangerous (reuse under the same key breaks AES-GCM
/// catastrophically). Used only for the random-nonce public wrapper and for deterministic tests.
fn encrypt_aes_v2_with_nonce(
    data: &[u8],
    key: &KeeperKey,
    nonce: &[u8],
) -> Result<Vec<u8>, KeeperCryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| KeeperCryptoError::InvalidKey)?;
    let nonce_array = aes_gcm::aead::Nonce::<Aes256Gcm>::try_from(nonce)
        .map_err(|_| KeeperCryptoError::InvalidNonce)?;

    let ciphertext = cipher
        .encrypt(&nonce_array, data)
        .map_err(|_| KeeperCryptoError::Encryption)?;

    let mut out = nonce.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a Keeper "aes-v2" packet (`Nonce | Ciphertext | Tag`, AES-256-GCM).
pub fn decrypt_aes_v2(data: &[u8], key: &KeeperKey) -> Result<Vec<u8>, KeeperCryptoError> {
    if data.len() < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE {
        return Err(KeeperCryptoError::Decryption);
    }
    let (nonce, ciphertext) = data.split_at(AES_GCM_NONCE_SIZE);

    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| KeeperCryptoError::InvalidKey)?;
    let nonce_array = aes_gcm::aead::Nonce::<Aes256Gcm>::try_from(nonce)
        .map_err(|_| KeeperCryptoError::InvalidNonce)?;

    cipher
        .decrypt(&nonce_array, ciphertext)
        .map_err(|_| KeeperCryptoError::Decryption)
}

/// Encrypt `data` with an RSA public key using PKCS#1 v1.5 padding (required by Keeper).
///
/// `public_key_der` is accepted as PKCS#1 DER or SPKI DER.
pub fn encrypt_rsa(data: &[u8], public_key_der: &[u8]) -> Result<Vec<u8>, KeeperCryptoError> {
    let public_key = parse_rsa_public_key(public_key_der)?;
    let mut rng = rand::rng();
    public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, data)
        .map_err(|_| KeeperCryptoError::Encryption)
}

/// Decrypt `data` with an RSA private key using PKCS#1 v1.5 padding.
///
/// `private_key_der` is accepted as PKCS#1 DER or PKCS#8 DER.
pub fn decrypt_rsa(data: &[u8], private_key_der: &[u8]) -> Result<Vec<u8>, KeeperCryptoError> {
    let private_key = parse_rsa_private_key(private_key_der)?;
    private_key
        .decrypt(Pkcs1v15Encrypt, data)
        .map_err(|_| KeeperCryptoError::Decryption)
}

fn parse_rsa_public_key(der: &[u8]) -> Result<RsaPublicKey, KeeperCryptoError> {
    RsaPublicKey::from_pkcs1_der(der)
        .or_else(|_| RsaPublicKey::from_public_key_der(der))
        .map_err(|_| KeeperCryptoError::InvalidKey)
}

fn parse_rsa_private_key(der: &[u8]) -> Result<RsaPrivateKey, KeeperCryptoError> {
    RsaPrivateKey::from_pkcs1_der(der)
        .or_else(|_| RsaPrivateKey::from_pkcs8_der(der))
        .map_err(|_| KeeperCryptoError::InvalidKey)
}

/// Generate a new P-256 ECDH key pair (PKCS#8 DER private, SEC1 uncompressed public).
pub fn generate_ec_key() -> Result<EcKeyPair, KeeperCryptoError> {
    let secret = SecretKey::generate_from_rng(&mut rand::rng());
    let private_key = secret
        .to_pkcs8_der()
        .map_err(|_| KeeperCryptoError::InvalidKey)?
        .as_bytes()
        .to_vec();
    let public_key = unload_ec_public_key(&secret.public_key());
    Ok(EcKeyPair {
        private_key,
        public_key,
    })
}

/// Export a P-256 public key as SEC1 uncompressed bytes (`0x04` prefix + X + Y, 65 bytes).
pub fn unload_ec_public_key(public_key: &PublicKey) -> Vec<u8> {
    public_key
        .as_affine()
        .to_sec1_point(false)
        .to_bytes()
        .to_vec()
}

/// Load a P-256 public key from SEC1 uncompressed bytes.
pub fn load_ec_public_key(public_key_bytes: &[u8]) -> Result<PublicKey, KeeperCryptoError> {
    // SEC1 uncompressed P-256 is exactly 65 bytes (`0x04` prefix + 32-byte X + 32-byte Y).
    if public_key_bytes.len() != EC_PUBLIC_KEY_SIZE || public_key_bytes[0] != 0x04 {
        return Err(KeeperCryptoError::InvalidPublicKey);
    }
    PublicKey::from_sec1_bytes(public_key_bytes).map_err(|_| KeeperCryptoError::InvalidPublicKey)
}

/// Load a P-256 private key from PKCS#8 DER bytes.
pub fn load_ec_private_key(private_key_bytes: &[u8]) -> Result<SecretKey, KeeperCryptoError> {
    SecretKey::from_pkcs8_der(private_key_bytes).map_err(|_| KeeperCryptoError::InvalidKey)
}

/// Derive the AES content-encryption-key from an ECDH exchange: the raw shared secret (the X
/// coordinate) hashed with SHA-256, exactly as Keeper does.
fn derive_ecdh_key(public_key: &PublicKey, private_key: &SecretKey) -> KeeperKey {
    let shared_secret = private_key.diffie_hellman(public_key);
    let mut hasher = Sha256::new();
    hasher.update(shared_secret.raw_secret_bytes());
    let hash = hasher.finalize();

    let mut key = [0u8; KEEPER_KEY_SIZE];
    key.copy_from_slice(&hash);
    KeeperKey(key)
}

/// Encrypt `data` to a P-256 public key using Keeper's ECC scheme: derive a content-encryption-key
/// from an ephemeral ECDH exchange, AES-GCM (aes-v2) encrypt under it, and prepend the ephemeral
/// public key (`EphemeralPublicKey | aes-v2 packet`).
pub fn encrypt_ec(data: &[u8], public_key_bytes: &[u8]) -> Result<Vec<u8>, KeeperCryptoError> {
    let public_key = load_ec_public_key(public_key_bytes)?;
    let ephemeral = SecretKey::generate_from_rng(&mut rand::rng());

    let encryption_key = derive_ecdh_key(&public_key, &ephemeral);
    let encrypted = encrypt_aes_v2(data, &encryption_key)?;

    let mut out = unload_ec_public_key(&ephemeral.public_key());
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Decrypt a Keeper ECC packet (`EphemeralPublicKey | aes-v2 packet`) with a P-256 private key.
pub fn decrypt_ec(data: &[u8], private_key_bytes: &[u8]) -> Result<Vec<u8>, KeeperCryptoError> {
    // Ephemeral public key (65) + aes-v2 packet (nonce 12 + at least a 16-byte tag).
    if data.len() < EC_PUBLIC_KEY_SIZE + AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE {
        return Err(KeeperCryptoError::Decryption);
    }
    let (ephemeral_public_bytes, encrypted) = data.split_at(EC_PUBLIC_KEY_SIZE);

    let ephemeral_public = load_ec_public_key(ephemeral_public_bytes)?;
    let private_key = load_ec_private_key(private_key_bytes)?;

    let encryption_key = derive_ecdh_key(&ephemeral_public, &private_key);
    decrypt_aes_v2(encrypted, &encryption_key)
}

/// Derive a Keeper master key with PBKDF2-HMAC-SHA256 (reusing [`bitwarden_crypto::pbkdf2`]).
pub fn derive_key_v1(password: &str, salt: &[u8], iterations: u32) -> KeeperKey {
    KeeperKey(bitwarden_crypto::pbkdf2(
        password.as_bytes(),
        salt,
        iterations,
    ))
}

/// Derive a Keeper login key-hash: PBKDF2 ([`derive_key_v1`]) followed by SHA-256.
pub fn derive_v1_key_hash(password: &str, salt: &[u8], iterations: u32) -> Vec<u8> {
    let key = derive_key_v1(password, salt, iterations);
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.finalize().to_vec()
}

/// Derive the data key from Keeper's `encryptionParams` blob.
///
/// Layout: `Corrupted[1] | Iterations[3] | Salt[16] | IV[16] | Data[64]`. The 64-byte data decrypts
/// (AES-256-CBC, no padding) to two identical 32-byte halves; their equality is the integrity
/// check, and the first half is the data key.
pub fn decrypt_encryption_params(
    password: &str,
    encryption_params: &[u8],
) -> Result<KeeperKey, KeeperCryptoError> {
    if encryption_params.first() != Some(&1) {
        return Err(KeeperCryptoError::CorruptedEncryptionParams);
    }
    if encryption_params.len() != 1 + 3 + 16 + 16 + 64 {
        return Err(KeeperCryptoError::CorruptedEncryptionParams);
    }

    let iterations = (u32::from(encryption_params[1]) << 16)
        | (u32::from(encryption_params[2]) << 8)
        | u32::from(encryption_params[3]);
    let salt = &encryption_params[4..20];
    let key = derive_key_v1(password, salt, iterations);

    let iv = &encryption_params[20..36];
    let encrypted_data = &encryption_params[36..];
    let decrypted = decrypt_aes_no_padding(encrypted_data, &key, iv)?;

    let (first, second) = decrypted.split_at(KEEPER_KEY_SIZE);
    if first.ct_eq(second).unwrap_u8() != 1 {
        return Err(KeeperCryptoError::CorruptedEncryptionParams);
    }

    KeeperKey::from_slice(first)
}

/// AES-256-CBC decryption with **no** padding. The ciphertext length must be a multiple of the
/// block size. (RustCrypto supports `NoPadding` natively, so the Web Crypto padding-block trick
/// from the TypeScript source is unnecessary here.)
fn decrypt_aes_no_padding(
    data: &[u8],
    key: &KeeperKey,
    iv: &[u8],
) -> Result<Vec<u8>, KeeperCryptoError> {
    let mut buffer = data.to_vec();
    let decrypted = cbc::Decryptor::<aes::Aes256>::new_from_slices(key.as_bytes(), iv)
        .map_err(|_| KeeperCryptoError::InvalidKey)?
        .decrypt_padded::<NoPadding>(&mut buffer)
        .map_err(|_| KeeperCryptoError::Decryption)?;

    let len = decrypted.len();
    buffer.truncate(len);
    Ok(buffer)
}

/// Decrypt a wrapped Keeper key, dispatching on its [`RecordKeyType`].
///
/// `rsa_private_key` (PKCS#1 or PKCS#8 DER) is required for [`RecordKeyType::EncryptedByPublicKey`]
/// and `ec_private_key` (PKCS#8 DER) for [`RecordKeyType::EncryptedByPublicKeyEcc`]. Root-key and
/// `NoKey` variants are unsupported.
pub fn decrypt_keeper_key(
    encrypted_key: &[u8],
    key_type: RecordKeyType,
    data_key: &KeeperKey,
    rsa_private_key: Option<&[u8]>,
    ec_private_key: Option<&[u8]>,
) -> Result<KeeperKey, KeeperCryptoError> {
    // The unwrapped key lands in a heap `Vec` before being copied into the (zeroizing) `KeeperKey`.
    // Wrap it in `Zeroizing` so that intermediate buffer is wiped on drop rather than left in
    // memory.
    let unwrapped: Zeroizing<Vec<u8>> = match key_type {
        RecordKeyType::EncryptedByDataKey => {
            Zeroizing::new(decrypt_aes_v1(encrypted_key, data_key)?)
        }
        RecordKeyType::EncryptedByPublicKey => {
            let private_key = rsa_private_key.ok_or(KeeperCryptoError::MissingPrivateKey)?;
            Zeroizing::new(decrypt_rsa(encrypted_key, private_key)?)
        }
        RecordKeyType::EncryptedByDataKeyGcm => {
            Zeroizing::new(decrypt_aes_v2(encrypted_key, data_key)?)
        }
        RecordKeyType::EncryptedByPublicKeyEcc => {
            let private_key = ec_private_key.ok_or(KeeperCryptoError::MissingPrivateKey)?;
            Zeroizing::new(decrypt_ec(encrypted_key, private_key)?)
        }
        RecordKeyType::NoKey
        | RecordKeyType::EncryptedByRootKeyCbc
        | RecordKeyType::EncryptedByRootKeyGcm => {
            return Err(KeeperCryptoError::UnsupportedKeyType);
        }
    };
    KeeperKey::from_slice(&unwrapped)
}

/// Encode bytes as unpadded URL-safe base64.
pub fn base64url_encode(data: &[u8]) -> String {
    String::from(&B64Url::from(data))
}

/// Decode URL-safe base64 (with or without padding) to bytes.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, KeeperCryptoError> {
    B64Url::try_from(text)
        .map(B64Url::into_bytes)
        .map_err(|_| KeeperCryptoError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use aes::cipher::BlockModeEncrypt;
    use rsa::{RsaPrivateKey, RsaPublicKey, pkcs1::EncodeRsaPublicKey, pkcs8::EncodePrivateKey};

    use super::*;

    fn test_key() -> KeeperKey {
        KeeperKey::from_slice(&[0x11; KEEPER_KEY_SIZE]).unwrap()
    }

    /// AES-256-CBC encrypt with PKCS#7 padding, used to produce aes-v1 test fixtures.
    fn cbc_encrypt_pkcs7(plaintext: &[u8], key: &KeeperKey, iv: &[u8]) -> Vec<u8> {
        let mut buffer = vec![0u8; plaintext.len() + AES_BLOCK_SIZE];
        let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(key.as_bytes(), iv)
            .unwrap()
            .encrypt_padded_b2b::<Pkcs7>(plaintext, &mut buffer)
            .unwrap();
        ciphertext.to_vec()
    }

    /// AES-256-CBC encrypt with no padding, used to produce encryptionParams test fixtures.
    fn cbc_encrypt_no_padding(plaintext: &[u8], key: &KeeperKey, iv: &[u8]) -> Vec<u8> {
        let mut buffer = vec![0u8; plaintext.len()];
        let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(key.as_bytes(), iv)
            .unwrap()
            .encrypt_padded_b2b::<NoPadding>(plaintext, &mut buffer)
            .unwrap();
        ciphertext.to_vec()
    }

    #[test]
    fn aes_v1_decrypt_round_trip() {
        let key = test_key();
        let iv = [0x22u8; AES_BLOCK_SIZE];
        let plaintext = b"keeper aes-v1 secret value";

        let mut packet = iv.to_vec();
        packet.extend_from_slice(&cbc_encrypt_pkcs7(plaintext, &key, &iv));

        assert_eq!(decrypt_aes_v1(&packet, &key).unwrap(), plaintext);
    }

    #[test]
    fn aes_v2_round_trip_and_framing() {
        let key = test_key();
        let plaintext = b"keeper aes-v2 secret value";

        let packet = encrypt_aes_v2(plaintext, &key).unwrap();
        // Nonce (12) is prepended and a 16-byte tag appended.
        assert_eq!(
            packet.len(),
            AES_GCM_NONCE_SIZE + plaintext.len() + AES_GCM_TAG_SIZE
        );
        assert_eq!(decrypt_aes_v2(&packet, &key).unwrap(), plaintext);
    }

    #[test]
    fn aes_v2_with_explicit_nonce_is_prepended() {
        let key = test_key();
        let nonce = [0x07u8; AES_GCM_NONCE_SIZE];
        let packet = encrypt_aes_v2_with_nonce(b"data", &key, &nonce).unwrap();
        assert_eq!(&packet[..AES_GCM_NONCE_SIZE], &nonce);
        assert_eq!(decrypt_aes_v2(&packet, &key).unwrap(), b"data");
    }

    #[test]
    fn aes_v2_wrong_key_fails() {
        let packet = encrypt_aes_v2(b"data", &test_key()).unwrap();
        let other = KeeperKey::from_slice(&[0x99; KEEPER_KEY_SIZE]).unwrap();
        assert_eq!(
            decrypt_aes_v2(&packet, &other),
            Err(KeeperCryptoError::Decryption)
        );
    }

    #[test]
    fn rsa_pkcs1v15_round_trip() {
        let mut rng = rand::rng();
        let private = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let public = RsaPublicKey::from(&private);

        // Public key as PKCS#1 DER, private key as PKCS#8 DER — exercises both decoders.
        let public_der = public.to_pkcs1_der().unwrap().as_bytes().to_vec();
        let private_der = private.to_pkcs8_der().unwrap().as_bytes().to_vec();

        let plaintext = b"a record key wrapped with RSA";
        let encrypted = encrypt_rsa(plaintext, &public_der).unwrap();
        assert_eq!(decrypt_rsa(&encrypted, &private_der).unwrap(), plaintext);
    }

    #[test]
    fn ec_round_trip_and_public_key_handling() {
        let key_pair = generate_ec_key().unwrap();
        assert_eq!(key_pair.public_key.len(), EC_PUBLIC_KEY_SIZE);
        assert_eq!(key_pair.public_key[0], 0x04);

        // unload(load(x)) == x
        let loaded = load_ec_public_key(&key_pair.public_key).unwrap();
        assert_eq!(unload_ec_public_key(&loaded), key_pair.public_key);

        let plaintext = b"a record key wrapped with ECC";
        let encrypted = encrypt_ec(plaintext, &key_pair.public_key).unwrap();
        assert_eq!(
            decrypt_ec(&encrypted, &key_pair.private_key).unwrap(),
            plaintext
        );
    }

    #[test]
    fn ec_invalid_public_key_is_rejected() {
        // Wrong leading byte (compressed-point prefix).
        assert_eq!(
            load_ec_public_key(&[0x02; EC_PUBLIC_KEY_SIZE]).err(),
            Some(KeeperCryptoError::InvalidPublicKey)
        );
        // Too short.
        assert_eq!(
            load_ec_public_key(&[0x04; 10]).err(),
            Some(KeeperCryptoError::InvalidPublicKey)
        );
        // Too long (uses the exact-length `!=` guard, not the prefix or `from_sec1_bytes`).
        assert_eq!(
            load_ec_public_key(&[0x04; EC_PUBLIC_KEY_SIZE + 1]).err(),
            Some(KeeperCryptoError::InvalidPublicKey)
        );
    }

    #[test]
    fn pbkdf2_known_answer() {
        // RFC-style PBKDF2-HMAC-SHA256 test vector: P="password", S="salt", c=1, dkLen=32.
        let expected: [u8; 32] = [
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ];
        let key = derive_key_v1("password", b"salt", 1);
        assert_eq!(key.as_bytes(), expected);
    }

    #[test]
    fn v1_key_hash_is_sha256_of_derived_key() {
        let key = derive_key_v1("password", b"salt", 1000);
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        assert_eq!(
            derive_v1_key_hash("password", b"salt", 1000),
            hasher.finalize().to_vec()
        );
    }

    fn build_encryption_params(
        password: &str,
        data_key: &KeeperKey,
        iterations: u32,
        salt: &[u8; 16],
        iv: &[u8; 16],
    ) -> Vec<u8> {
        let derived = derive_key_v1(password, salt, iterations);
        // Two identical 32-byte halves are the integrity check.
        let mut data = data_key.as_bytes().to_vec();
        data.extend_from_slice(data_key.as_bytes());
        let encrypted = cbc_encrypt_no_padding(&data, &derived, iv);

        let mut params = vec![1u8];
        params.extend_from_slice(&[
            (iterations >> 16) as u8,
            (iterations >> 8) as u8,
            iterations as u8,
        ]);
        params.extend_from_slice(salt);
        params.extend_from_slice(iv);
        params.extend_from_slice(&encrypted);
        params
    }

    #[test]
    fn encryption_params_round_trip() {
        let data_key = KeeperKey::from_slice(&[0x5a; KEEPER_KEY_SIZE]).unwrap();
        let params = build_encryption_params("hunter2", &data_key, 1000, &[0x33; 16], &[0x44; 16]);

        let recovered = decrypt_encryption_params("hunter2", &params).unwrap();
        assert_eq!(recovered.as_bytes(), data_key.as_bytes());
    }

    #[test]
    fn encryption_params_rejects_malformed() {
        let data_key = KeeperKey::from_slice(&[0x5a; KEEPER_KEY_SIZE]).unwrap();
        let mut params = build_encryption_params("pw", &data_key, 100, &[0x1; 16], &[0x2; 16]);

        // Wrong version byte.
        let mut bad_version = params.clone();
        bad_version[0] = 2;
        assert_eq!(
            decrypt_encryption_params("pw", &bad_version).err(),
            Some(KeeperCryptoError::CorruptedEncryptionParams)
        );

        // Wrong length.
        assert_eq!(
            decrypt_encryption_params("pw", &params[..params.len() - 1]).err(),
            Some(KeeperCryptoError::CorruptedEncryptionParams)
        );

        // Wrong password -> halves won't match.
        assert_eq!(
            decrypt_encryption_params("wrong", &params).err(),
            Some(KeeperCryptoError::CorruptedEncryptionParams)
        );

        // Corrupt a byte of the wrapped data so the two halves differ.
        let last = params.len() - 1;
        params[last] ^= 0xff;
        assert_eq!(
            decrypt_encryption_params("pw", &params).err(),
            Some(KeeperCryptoError::CorruptedEncryptionParams)
        );
    }

    #[test]
    fn record_key_type_mapping() {
        assert_eq!(
            RecordKeyType::try_from(1).unwrap(),
            RecordKeyType::EncryptedByDataKey
        );
        assert_eq!(
            RecordKeyType::try_from(4).unwrap(),
            RecordKeyType::EncryptedByPublicKeyEcc
        );
        assert_eq!(
            RecordKeyType::try_from(6).unwrap(),
            RecordKeyType::EncryptedByRootKeyGcm
        );
        assert_eq!(
            RecordKeyType::try_from(99).err(),
            Some(KeeperCryptoError::UnsupportedKeyType)
        );
    }

    #[test]
    fn decrypt_keeper_key_by_data_key_cbc() {
        let data_key = test_key();
        let record_key = [0x77u8; KEEPER_KEY_SIZE];
        let iv = [0x12u8; AES_BLOCK_SIZE];
        let mut wrapped = iv.to_vec();
        wrapped.extend_from_slice(&cbc_encrypt_pkcs7(&record_key, &data_key, &iv));

        let result = decrypt_keeper_key(
            &wrapped,
            RecordKeyType::EncryptedByDataKey,
            &data_key,
            None,
            None,
        )
        .unwrap();
        assert_eq!(result.as_bytes(), record_key);
    }

    #[test]
    fn decrypt_keeper_key_by_data_key_gcm() {
        let data_key = test_key();
        let record_key = [0x88u8; KEEPER_KEY_SIZE];
        let wrapped = encrypt_aes_v2(&record_key, &data_key).unwrap();

        let result = decrypt_keeper_key(
            &wrapped,
            RecordKeyType::EncryptedByDataKeyGcm,
            &data_key,
            None,
            None,
        )
        .unwrap();
        assert_eq!(result.as_bytes(), record_key);
    }

    #[test]
    fn decrypt_keeper_key_by_ecc() {
        let key_pair = generate_ec_key().unwrap();
        let data_key = test_key();
        let record_key = [0x66u8; KEEPER_KEY_SIZE];
        let wrapped = encrypt_ec(&record_key, &key_pair.public_key).unwrap();

        let result = decrypt_keeper_key(
            &wrapped,
            RecordKeyType::EncryptedByPublicKeyEcc,
            &data_key,
            None,
            Some(&key_pair.private_key),
        )
        .unwrap();
        assert_eq!(result.as_bytes(), record_key);
    }

    #[test]
    fn decrypt_keeper_key_errors() {
        let data_key = test_key();
        // Missing RSA private key.
        assert_eq!(
            decrypt_keeper_key(
                &[0; 256],
                RecordKeyType::EncryptedByPublicKey,
                &data_key,
                None,
                None
            )
            .err(),
            Some(KeeperCryptoError::MissingPrivateKey)
        );
        // Missing EC private key.
        assert_eq!(
            decrypt_keeper_key(
                &[0; 97],
                RecordKeyType::EncryptedByPublicKeyEcc,
                &data_key,
                None,
                None
            )
            .err(),
            Some(KeeperCryptoError::MissingPrivateKey)
        );
        // Unsupported variants.
        for key_type in [
            RecordKeyType::NoKey,
            RecordKeyType::EncryptedByRootKeyCbc,
            RecordKeyType::EncryptedByRootKeyGcm,
        ] {
            assert_eq!(
                decrypt_keeper_key(&[0; 32], key_type, &data_key, None, None).err(),
                Some(KeeperCryptoError::UnsupportedKeyType)
            );
        }
    }

    #[test]
    fn base64url_round_trip() {
        let data = b"Keeper \x00\xff binary";
        let encoded = base64url_encode(data);
        // URL-safe, unpadded.
        assert!(!encoded.contains('+') && !encoded.contains('/') && !encoded.contains('='));
        assert_eq!(base64url_decode(&encoded).unwrap(), data);
    }

    #[test]
    fn base64url_decode_rejects_invalid() {
        assert_eq!(
            base64url_decode("not valid !@#$").err(),
            Some(KeeperCryptoError::InvalidEncoding)
        );
    }
}
