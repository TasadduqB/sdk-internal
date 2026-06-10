#![doc = include_str!("../README.md")]

mod error;
pub use error::KeeperCryptoError;

#[allow(missing_docs)]
pub mod keeper;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();
