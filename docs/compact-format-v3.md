# Compact public keys, signatures and certificates (v3)

Encrypted files, master-key files and their version numbers
are unchanged. Key fingerprints are computed from the same algorithm names and
raw public-key bytes as before, never from serialized BSON or PEM.

## Public keys

PEM tags are unchanged. The full-chain PEM body contains BSON of this form:

```text
{
  format_version: 3,
  signing: {
    classical_algorithm: "Ed25519",
    classical_key: Binary(32 bytes),
    pq_algorithm: "Falcon512",
    pq_key: Binary(897 bytes)
  },
  encryption: {
    classical_algorithm: "X25519",
    classical_key: Binary(32 bytes),
    pq_algorithm: "MLKEM768",
    pq_key: Binary(1184 bytes)
  }
}
```

Signing-only and encryption-only public-key exports use the corresponding
section and `format_version: 3`. `Binary` denotes BSON generic binary, not a
string or BSON integer array. The Falcon/ML-KEM full-chain example is **2,391
bytes of BSON / 3,372 bytes of PEM**, independent of random key contents.

Public-key readers accept old unversioned array-based BSON and v3. Explicit
unknown/malformed versions are rejected, not retried as legacy data. V3 wire
types are separate from the legacy in-memory key types: embedding those keys
in encrypted-file headers does not change their v2 representation.
Older clients cannot decode the new public-key layout.

## Attached and detached signatures

The file starts with `SARESIGN` followed by `3` as a little-endian `u32`.
The remaining bytes are one BSON document:

```text
{
  signer_public_key: <full-chain v3 public key>,
  signatures: {
    classical: Binary(signature),
    pq: Binary(signature)
  },
  message: Binary(message)  // attached only, including empty messages
}
```

The reader derives the signing keys, algorithms and fingerprint from the
signer's full chain. Both signatures still cover the same message and
fingerprint as v2. Verification needs no external key file.

Measured detached file sizes with X25519 + ML-KEM-768:

| Signing algorithms | v2 bytes | v3 bytes |
|---|---:|---:|
| Ed25519 + FN-DSA-512 | 34,480 | 3,198 |
| Ed25519 + ML-DSA-65 | 81,468 | 6,895 |
| Ed25519 + stateless SHRINCS | 70,076 | 7,459 |

Readers select the layout by header version. Versions 1 and 2 use the
legacy decoder; unbound signatures still fail verification. Older clients
need an upgrade to read v3 signatures.

## Certificates

New validation and revocation PEM bodies contain BSON, not a `SARESIGN` header:

```text
{
  format_version: 3,
  payload: Binary(original encoded certificate payload),
  signer_public_key: { /* full-chain v3 public key, exactly once */ },
  signatures: {
    classical: Binary(signature),
    pq: Binary(signature)
  }
}
```

The payload is BSON containing `issuer: { name, email }`, `expires_at` (an
optional Unix timestamp), and a `type`:

* `Validation`: `subject_fingerprint: Binary(32 bytes)`.
* `Revocation`: `revoked_fingerprint: Binary(32 bytes)`, `revoked_at` (Unix
  timestamp), and `reason` (`Compromised` or `NoReasonSpecified`).

The two signatures authenticate the following exact byte sequence:

```text
ASCII("SARE/certificate/v3") || 0x00
|| u32_le(3)
|| signer_fullchain_fingerprint[32]
|| u64_le(payload_byte_length)
|| original_payload_bytes
```

Each hybrid component uses SARE's existing `hash_and_sign` operation (SHA3-256
external prehash, plus the selected algorithm's existing context/mode). The
signer fingerprint is recomputed from the single supplied full-chain key.
Verification authenticates the original payload bytes, not a reserialization.
Mutable decoded certificate metadata is also checked against the signed
payload before applying issuer trust or expiry decisions. A subject mismatch
must be rejected when attaching a validation certificate to a public key.

Algorithms and signing keys are obtained from the signer bundle; no separate
copies or claimed signer fingerprint are stored on the wire. An endorsement
does not establish trust in its issuer: the CLI only labels it verified when
it checks out against a known local wallet public key and is not expired.
Self-signed validation remains prohibited by the validation constructor; this
migration does not introduce self-signed identity certificates.

Legacy `SARESIGN` v1/v2 certificate envelopes and bundled public-key/certificate
PEMs remain readable. V2 certificates with the full-chain binding still verify.
Unbound v1 signatures are still rejected for verification. Exporting an imported
legacy certificate preserves its signed payload and envelope; it does not
silently re-sign it or convert its signatures to the v3 scheme.

## CLI storage and usage

Public exports contain only the public key, even if an in-memory
`SharedPublicKey` also holds a certificate. Certificates must be exported
explicitly with `Certificate::export`.

Ordinary generation does not select or unlock an older key:

```sh
sare-cli masterkey generate --hybrid-sign-algorithm ED25519_FALCON512
```

It still creates the encrypted master key, public key, and self-signed
revocation certificate. Owner name/email are collected for the revocation
certificate; a bare public key contains no owner identity or expiry.

To explicitly endorse the new key:

```sh
sare-cli masterkey generate --validation-issuer EXISTING_MASTER_KEY_ID
```

This separately asks for issuer identity and **certificate** lifetime. Files:

```text
~/.sare/public_keys/PUB_<subject-fingerprint>.pem
~/.sare/validations/VALID_<subject-fingerprint>.asc
```

Only one validation certificate is stored per subject at this path. Existing
different certificate contents are not overwritten during recipient import.
Local key list/info loads the sidecar, with legacy bundled-certificate fallback.
The compatibility flag `--no-validation-cert` remains accepted, but conflicts
with `--validation-issuer`.

Share both files when you want the recipient to receive the endorsement:

```sh
sare-cli recipient add PUB_<fingerprint>.pem \
  --validation-cert VALID_<fingerprint>.asc
```

Recipient import checks the supplied certificate's signature and subject
before storing it separately. Trust checks use local **public** keys; no issuer
private-key or passphrase selection is needed. Unknown issuers can have valid
signatures but are not labeled trusted. Existing files are not automatically
rewritten or migrated. Certificate expiry is not a new cryptographic key-expiry
mechanism, and this migration does not change file-encryption expiry policy.
