# Bitwarden Importers

Contains the implementation of third-party vault importers for the Bitwarden Password Manager.

The first provider is Keeper, whose "direct" importer logs into Keeper's API and decrypts the user's
vault on-device. This crate currently hosts the Keeper cryptographic primitives
(`keeper::crypto`) ported from the TypeScript clients implementation.
