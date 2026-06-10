//! Keeper direct importer support.
//!
//! Currently hosts the cryptographic primitives required to decrypt a Keeper vault. The rest of the
//! access layer (login flow, sync-down parsing, record mapping) is expected to follow under this
//! module.

pub mod crypto;
