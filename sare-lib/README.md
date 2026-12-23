# SARE Lib

**I’m not a cryptographer. SARE is my personal, experimental project. It hasn’t had an independent security audit. Don’t use it for production security.**

`sare-lib` provides a Rust API for file encryption, decryption, signing, signature verification, key management, and certificates. It uses [`sare-core`](../sare-core/README.md) for low-level cryptographic operations.

## Installation

### Using SARE Lib in a Rust Project

Add it to your dependencies in `Cargo.toml`:

```toml
[dependencies]
sare-lib = "0.1"
```

### Using Cargo

Install via Cargo:

```bash
cargo add sare-lib
```

---

## Example Usage

### Security and compatibility

- Encrypted files use v2. New signatures and certificates use compact v3. Signatures include the full-chain public key so verification can bind the signing keys to the displayed fingerprint. Version 1 signatures and certificates without this binding are rejected, as are unsigned asymmetric files. Version 1 passphrase-encrypted files remain readable within the KDF resource limits.
- A valid signature identifies a key, not a trusted person. Compare its fingerprint with one obtained through a trusted channel, or use `Signing::verify_with_public_keys` with a known issuer's signing keys.
- High-level decryption stages plaintext in a private temporary file and writes to the supplied output only after complete authentication. Use a trusted local temporary directory with sufficient space; temporary plaintext is not encrypted or securely erased. An output I/O failure can still leave a partial copy. The low-level `sare-core` decryptor instead releases authenticated frames as it processes them.
- A core encryptor is single-use: encryption consumes it to prevent accidental key/nonce reuse.
- The CLI refuses existing output paths, including symlinks, and publishes output only after success. Private directories use `0700` and sensitive files use `0600` on Unix.

### Encrypting and Decrypting Files

#### Symmetric Encryption

```rust
use sare_lib::{encryption::Encryptor, keys::{EncryptionAlgorithm, RECOMMENDED_PKDF_PARAMS}};
use secrecy::SecretVec;
use std::fs::File;

let input_file = File::open("message.txt")?;
let mut output_file = File::create("message.enc")?;
let passphrase = SecretVec::new(b"supersecret".to_vec());

// Generate key derivation function (KDF) using recommended parameters
let pkdf = Encryptor::get_pkdf(&passphrase, RECOMMENDED_PKDF_PARAMS, 1);

// Encrypt the file symmetrically using XChaCha20-Poly1305 AEAD
Encryptor::encrypt_with_passphrase(&mut input_file, &mut output_file, pkdf, EncryptionAlgorithm::XCHACHA20POLY1305)?;
```

#### Symmetric Decryption

```rust
use sare_lib::encryption::Decryptor;
use secrecy::SecretVec;
use std::fs::File;

let mut input_file = File::open("message.enc")?;
let mut output_file = File::create("message_decrypted.txt")?;
let passphrase = SecretVec::new(b"supersecret".to_vec());

Decryptor::decrypt_with_passphrase(passphrase, &mut input_file, &mut output_file)?;
```

---

#### Asymmetric Encryption

```rust
use sare_lib::{encryption::Encryptor, keys::{MasterKey, SharedPublicKey, EncryptionAlgorithm}};
use std::fs::File;

let input_file = File::open("document.txt")?;
let mut output_file = File::create("document.enc")?;

// Load master key and recipient public key
let master_key = MasterKey::load("MASTER_KEY.pem")?;
let recipient_key = SharedPublicKey::from_pem(std::fs::read_to_string("recipient.pem")?)?;

let encryptor = Encryptor::new(master_key);
encryptor.encrypt_with_recipient(&mut input_file, &mut output_file, &recipient_key, EncryptionAlgorithm::XCHACHA20POLY1305)?;
```

#### Asymmetric Decryption

```rust
use sare_lib::encryption::Decryptor;
use std::fs::File;

// Load your master key
let master_key = MasterKey::load("MASTER_KEY.pem")?;
let decryptor = Decryptor::new(master_key);

let mut input_file = File::open("document.enc")?;
let mut output_file = File::create("document_decrypted.txt")?;

// Decrypt the file
let signature = decryptor.decrypt_with_recipient(&mut input_file, &mut output_file)?;

if let Some(sig) = signature {
    println!("Signature attached: {:?}", sig.fullchain_fingerprint);
}
```

---

### Signing and Verifying

New keys default to **Ed25519 + FN-DSA-512** (`ED25519_FNDSA512`). The
`FNDSA512` identifier denotes the draft `fn-dsa` 0.4.0 format, which may be
incompatible with final FIPS 206. It targets category 1 and uses an 897-byte
public key and 666-byte signature. Key derivation uses
`SARE/FN-DSA-512/draft-0.4/keygen/v1`; signing uses raw mode over SARE's
SHA3-256 digest with context `SARE/FN-DSA-512/draft-0.4/v1`.

Select `ED25519_MLDSA65` for category 3. Parse algorithm names with
`"ED25519_MLDSA65".parse::<HybridSignAlgorithm>()?`. Unknown names return an error.

For Ed25519 + SLH-DSA-SHA2-128f (FIPS 205), select `ED25519_SLHDSASHA2128F`.
The SLH-DSA public key is 32 bytes and its signature is 17,088 bytes. SARE uses
pure SLH-DSA over its digest with context `SARE/SLH-DSA-SHA2-128f/v1`.

ML-DSA uses hedged signing with context `SARE/ML-DSA-65/v1`.
SARE hashes the message plus full-chain fingerprint with SHA3-256
before signing. This is pure ML-DSA over that digest, **not HashML-DSA**.
RustCrypto `ml-dsa` 0.1.2 explicitly reports no independent audit; zeroization is
enabled, but neither this integration nor SARE is audited or FIPS-certified.

Signing is fallible: `PQSignature::sign`/`hash_and_sign`,
`Signing::sign_attached`/`sign_detached`, and `Certificate::new`/`new_revocation`
now return `Result`. Propagate their errors with `?`.

#### Optional Falcon-512

Select `"ED25519_FALCON512".parse::<HybridSignAlgorithm>()?` to use
Ed25519 + original round-3 Falcon-512. Falcon-512
targets NIST category **1**, versus ML-DSA-65's category **3**; its smaller
signatures are a security-parameter tradeoff, not a security upgrade.

This integration uses Thomas Pornin's pure-Rust `fn-dsa` **exactly 0.3.0** in
original-Falcon mode: 897-byte public keys, 1281-byte encoded private keys, and
fixed **666-byte padded signatures** (before Ed25519 and SARE metadata). It does
**not** implement the prospective FN-DSA format or claim FIPS 206 compliance.
Version 0.4 removed original-Falcon support; do not upgrade this dependency
without an explicit compatibility review. Key generation is deterministic from
a separately derived child seed with context `SARE/Falcon512/keygen/v1`.
Master-key exports continue to store the master seed, not the expanded keys.

SARE's SHA3-256 prehash and full-chain fingerprint binding remain in place.
Original Falcon does not bind a native context string. Every signature uses a
fresh fallibly acquired 64-byte OS seed for a zeroizing SHAKE256 RNG adapter;
the secret sampling stream is not derived from the public nonce. Generated
signatures are verified against the public key before being returned. A failed
self-check or entropy acquisition returns a signing error. This catches some
faults but is not full fault-attack protection.

Upstream clears its signing/keygen contexts on drop, and SARE clears its own
seed and RNG buffers where supported; this is not a guarantee that every
compiler-generated temporary is erased. The implementation uses native
floating-point arithmetic on supported architectures and emulation elsewhere;
side-channel properties depend on the CPU and compiler. No independent audit
of this Rust implementation has been verified. Keep keys and signing operations
away from hostile timing/physical-observation environments. Older SARE clients
without this algorithm cannot verify these signatures or read these keys.

#### Detached Signature

```rust
use sare_lib::signing::Signing;
use std::fs;

let master_key = MasterKey::load("MASTER_KEY.pem")?;
let signer = Signing::new(master_key);

let message = fs::read("report.txt")?;
let signature = signer.sign_detached(&message)?;
fs::write("report.sig", signature.encode_with_magic_byte())?;
```

#### Verifying a Detached Signature

```rust
use sare_lib::signing::Signing;
use sare_lib::format::signature::SignatureHeaderFormat;
use std::fs;

let signed_file = fs::read("report.sig")?;
let original_file = fs::read("report.txt")?;

let signature_header = SignatureHeaderFormat::decode_with_magic_byte(&signed_file)?;
let is_valid = Signing::verify_detached(&signature_header, &original_file)?;

println!("Signature valid: {}", is_valid);
```

---

### Master Key Management

Public-key exports use compact v3 binary BSON fields and contain no validation
certificate. `SharedPublicKey::export` likewise exports only its public key;
export any `validation_certificate` explicitly using `Certificate::export`.
Use `SharedPublicKey::attach_validation_certificate` to check the subject and
signature of a separately imported endorsement. Issuer trust and expiration
must still be checked with `verify_with_issuer`. Existing fingerprints and
legacy imports are preserved for supported algorithms. New certificates use a compact, deduplicated v3
envelope. Attached and detached signatures use compact v3 `SARESIGN` files.
Use `try_encode_with_magic_byte()` to write them and `decode_with_magic_byte()`
to read both compact and legacy files. Encrypted files remain v2.
See the [wire format and migration notes](../docs/compact-format-v3.md).

#### Generate a Master Key

```rust
use sare_lib::keys::{MasterKey, HybridKEMAlgorithm, HybridSignAlgorithm};

let master_key = MasterKey::generate(
    HybridKEMAlgorithm::default(),
    HybridSignAlgorithm::default()
);

// Export the master key (optionally encrypted with a passphrase)
master_key.export(Some("supersecret".as_bytes().to_vec().into()), &mut std::fs::File::create("MASTER_KEY.pem")?)?;

// Export public key
master_key.export_public(&mut std::fs::File::create("PUB_KEY.pem")?)?;
```

#### Inspect a Master Key

```rust
let master_key = MasterKey::load("MASTER_KEY.pem")?;
println!("Master Key Fingerprint: {:?}", master_key.get_fullchain_public_fingerprint());
println!("Mnemonic Seed: {}", master_key.to_mnemonic().expose_secret());
```

#### Revoke a Master Key

```rust
use sare_lib::{certificate::Certificate, format::certificate::Issuer, format::certificate::RevocationReason};

let master_key = MasterKey::load("MASTER_KEY.pem")?;
let issuer = Issuer::new("Your Name", "your@email.com");

let revocation_cert = Certificate::new_revocation(master_key, 1682611200, issuer, RevocationReason::NoReasonSpecified)?;
revocation_cert.export(std::fs::File::create("REVOC_KEY.asc")?)?;
```

---

### Recipient Management

```rust
use sare_lib::keys::SharedPublicKey;

// Add a recipient
let recipient_key = SharedPublicKey::from_pem(std::fs::read_to_string("recipient.pem")?)?;
recipient_key.export(std::fs::File::create("RECIPIENT.pem")?)?;

// Load and list recipients
let recipient_key = SharedPublicKey::from_pem(std::fs::read_to_string("RECIPIENT.pem")?)?;
println!("Recipient fingerprint: {:?}", recipient_key.fullchain_public_key.calculate_fingerprint());
```

See the [SARE documentation](https://sareproject.github.io/docs) for file formats and usage.

## Security Notice

Report vulnerabilities privately through the [security policy](https://github.com/SareProject/sare/security/policy).

## Support

[Donation page](https://sareproject.github.io/docs/support)

## License

SARE Lib is released under a combination of the [MIT License](../LICENSE-MIT) and the [Apache License](../LICENSE-APACHE).
