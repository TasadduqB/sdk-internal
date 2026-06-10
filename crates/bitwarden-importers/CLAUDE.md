# bitwarden-importers

Third-party vault importers. Keeper is the first provider.

## Critical rules

- **`keeper::crypto` mirrors Keeper's wire formats, not Bitwarden's.** It intentionally implements
  non-standard / legacy constructions (unauthenticated AES-CBC "aes-v1", AES-GCM with a prepended
  nonce "aes-v2", RSA PKCS#1 v1.5, an ECDH-P256→AES-GCM hybrid, and a custom `encryptionParams`
  blob). Do **not** "modernize" these — they must stay byte-for-byte compatible with Keeper so
  existing Keeper vaults remain importable.
- These are **hazmat** operations that deliberately do **not** belong in `bitwarden-crypto`. Keep
  them contained here. Reuse `bitwarden-crypto` only for the pieces that map cleanly and safely
  (PBKDF2-SHA256 via `bitwarden_crypto::pbkdf2`, RNG via `generate_random_bytes`), and
  `bitwarden-encoding` for base64url.
- This crate is a faithful port of
  `clients/libs/importer/src/importers/keeper/access/services/crypto.ts`. When changing behavior,
  check parity against that source.

## Layout

- `src/keeper/crypto.rs` — the ported crypto module (+ `RecordKeyType`, opaque key newtypes, tests).
- Room exists for the rest of the Keeper access layer (`keeper/access/`) and other providers later.
