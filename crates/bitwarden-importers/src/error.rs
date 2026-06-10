use bitwarden_error::bitwarden_error;
use thiserror::Error;

/// Errors that can occur while performing Keeper crypto operations.
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Error, Debug, PartialEq)]
pub enum KeeperCryptoError {
    #[error("Decryption failed")]
    Decryption,
    #[error("Encryption failed")]
    Encryption,
    #[error("Corrupted encryption parameters")]
    CorruptedEncryptionParams,
    #[error("Invalid EC public key data")]
    InvalidPublicKey,
    #[error("Invalid key")]
    InvalidKey,
    #[error("Required private key was not provided")]
    MissingPrivateKey,
    #[error("Unsupported key type")]
    UnsupportedKeyType,
    #[error("Invalid nonce")]
    InvalidNonce,
    #[error("Invalid base64url encoding")]
    InvalidEncoding,
}
