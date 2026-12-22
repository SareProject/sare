# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),  
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- Default new signing keys to `ED25519_FNDSA512` (category 1, draft `fn-dsa` 0.4.0). The 897-byte PQ public key and 666-byte signature require updated readers. Encryption defaults to `X25519_MLKEM768`.
- Add compact v3 public-key and certificate envelopes using BSON binary fields. Certificates include the signer bundle once and authenticate a domain-separated version/payload/fingerprint transcript. Retain legacy key and certificate readers without weakening signature identity checks.
- Store validation certificates separately as `validations/VALID_<subject-fingerprint>.asc`. Add explicit `masterkey generate --validation-issuer <id>` and `recipient add --validation-cert <path>`; ordinary generation no longer selects an older key. Key list/info loads separate certificates, and recipient trust uses local public keys without unlocking private keys.
- Add opt-in `ED25519_FALCON512` using exact-pinned pure-Rust `fn-dsa` 0.3.0 in original round-3 Falcon mode (not prospective FN-DSA). Use a separate deterministic key-derivation domain, 666-byte padded PQ signatures, fallible OS-seeded signing randomness and a production signature self-check. Falcon-512 targets category 1 and no independent audit of this Rust implementation has been verified.
- Add X25519 + ML-KEM-768 (FIPS 203) using RustCrypto `ml-kem` with secret-key zeroization enabled, distinct algorithm metadata and domain-separated deterministic key derivation.
- Add Ed25519 + ML-DSA-65 using RustCrypto `ml-dsa` 0.1.2 with zeroization enabled, a distinct 32-byte seed-derivation domain, and hedged signing with context `SARE/ML-DSA-65/v1`. Preserve SARE's external SHA3-256 prehash; this is not HashML-DSA. The upstream implementation has not been independently audited.

### Changed
- Write attached and detached signatures as compact v3 `SARESIGN` files. Legacy signatures remain readable. Encrypted files remain v2.
- Public-key exports no longer bundle validation certificates. Export them explicitly with `Certificate::export`; existing key fingerprints and master-key storage remain unchanged. See `docs/compact-format-v3.md` for wire details and compatibility.
- Default newly generated keys to `X25519_MLKEM768`. Keep `X25519_KYBER768` selectable for legacy use and preserve existing Kyber key derivation, fingerprints and decryption. Existing keys are not converted; older clients need an upgrade to read ML-KEM keys and files.
- Keep `ED25519_MLDSA65` selectable. Retain `ED25519_DILITHIUM3` for legacy keys, signing and verification without changing their derivation or identities. Existing restrictions on unbound legacy signatures remain in place.
- **Breaking API change:** PQ signing methods, attached/detached signing, and certificate creation/revocation now return `Result` so signing failures propagate through encryption and CLI operations rather than panicking.

### Security
- Bind signature fingerprints to the full-chain public key and the keys that verify both signatures. Reject legacy signatures without this binding and unsigned asymmetric files.
- Consume core encryptors on use to prevent accidental AEAD nonce reuse, validate encryption nonce lengths, and check parallel frame-counter increments.
- Stage decrypted plaintext in a private temporary file until the complete stream and sender signature are authenticated.
- Reject malformed signature and public-key inputs without panicking, check inner header lengths without overflow, and enforce the header size and exact framing in direct decoding too.
- Bound combined scrypt memory and work costs before deriving keys from untrusted parameters.
- Reject encrypted master-key imports without a passphrase, invalid seed lengths, and unsupported master-key encryption algorithms.
- Publish CLI encryption, decryption, and detached-signature outputs without overwriting existing paths. Failed operations no longer delete unrelated output files.
- Create private Unix directories with `0700` permissions and sensitive files with `0600`, including temporary files. Tighten existing SARE directories and reject symlink directories.

---

## [0.2.1] - 2026-11-10 - Improved encryption and decryption speed for large files

### Added
- 

### Changed
- The encryption and decryption engines process the STREAM frames of a 2 MiB batch in place and spread the batch over worker threads, every frame carries its own counter in the nonce so the frames are independent. The frame buffers are reused across the stream, a large file no longer allocates a buffer per frame.
- The input and output of the encryption and decryption engines is buffered, a 2048 byte frame no longer costs one read and one write syscall.

### Fixed
- The CLI exited with status 0 when a command failed, a failed command now exits with a non zero status.

### Security
- 

---

## [0.1.0] - 2025-09-11 - Initial Release
### Added
- Core post-quantum hybrid encryption and signing algorithms.
- `sare-core` library handling encryption/decryption engines, KDFs, hybrid KEM/Sign, seed management, and formatting.
- `sare-lib` library providing user-friendly high-level API.
- CLI tool `sare-cli` built on top of `sare-lib`.
- Security policy, contribution guidelines, and manifesto.
- File encryption/decryption with symmetric and asymmetric support.
- Master key management, recipient management, revocation, and digital signatures.

---

## [0.1.1] - 2025-09-11 - Kyber Fix

### Security
- Replaced `pqc_kyber` with `safe_pqc_kyber` because of known security issues

---

## [0.2.0] - 2026-11-07 - Cryptographic Fixes and Dependency Updates

### Added
- Regression test suite covering symmetric and asymmetric roundtrips, STREAM chunk boundaries, and every tampering path (wrong passphrase, modified header, modified payload, forged validation certificates).

### Changed
- Updated every dependency to its latest version: `secrecy` 0.10, `rand` 0.10, `aead` 0.6, `chacha20poly1305` 0.11, `sha2` 0.11, `sha3` 0.12 (SHAKE256 now comes from the new `shake` crate), `bson` 3, `pem` 4, `crystals-dilithium` 2, `aes-kw` 0.3, `hkdf` 0.13, `scrypt` 0.12, `ed25519-compact` 2.6 and the `sare-cli` dependencies (`argh`, `chrono`, `colored`, `dirs`, `duration-str`, `indicatif`, `log`, `rpassword`, `serde`, `serde_json`).
- The STREAM-BE32 construction is implemented in `sare-core` because the `aead` crate removed its `stream` module in 0.6; it is byte-for-byte compatible with the files written by previous versions.
- Removed the unused `generic-array` dependency.
- Workspace crates are patched to the local paths so `sare-lib` and `sare-cli` always build against the `sare-core` of this repository.

### Fixed
- Hybrid KEM: the sender decapsulated the recipient's Kyber cipher text with the sender's own secret key, so no recipient could ever decrypt a file. The sender now uses the shared secret returned by `encapsulate()` and only the recipient decapsulates.
- Asymmetric encryption silently encrypted nothing: the checksum pass consumed the whole input and the payload was always empty. The plaintext is now seeked back and encrypted for real.
- Symmetric decryption panicked for any plaintext of 2048 bytes or more because a full STREAM frame is 2048 + 16 bytes. The framing now reads complete frames and only a short frame falls into the last chunk.
- Every AEAD failure (wrong passphrase, tampered data) unwrapped into a panic. All unwraps on the decrypt paths are typed errors now.
- `export_encryption_public` exported the signing public key instead of the encryption public key.

### Security
- The CLI reported a tampered signature as VALID by comparing the header fingerprint with itself. Decryption now verifies the signature against the unsigned header and the checksum of the decrypted plaintext.
- Validation certificates were self-signed, so any attacker key shipped with `Verified: Yes`. They are now issued by a separate issuer master key and verified against the trusted keys of the local wallet.
- Headers are validated before parsing: bounded lengths, checked slice indexes and a 4MiB header cap instead of panics.
- scrypt parameters read from a file are capped (log_n <= 20, r <= 1024, p <= 16) so a crafted file can not amplify the KDF cost without bound.
- The confirmation code comes from `OsRng` with rejection sampling instead of a timestamp seeded LCG.
