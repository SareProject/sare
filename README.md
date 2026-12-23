# SARE (Safe At Rest Encryption)

**I’m not a cryptographer. SARE is my personal, experimental project. It hasn’t had an independent security audit. Don’t use it for production security.**

SARE is a Rust library and command-line tool for encrypting and signing files. You can encrypt a file with a passphrase or a recipient’s public key. Public-key encryption and signing combine classical and post-quantum algorithms.

SARE is in beta and is not FIPS-certified.

## Get started

From a checkout of this repository:

```sh
cargo build --locked --release -p sare-cli
./target/release/sare-cli --help
```

- [`sare-cli`](sare-cli/README.md): Encrypt, decrypt, sign, and verify files. Manage master keys, recipients, and revocations.
- [`sare-lib`](sare-lib/README.md): Use SARE from a Rust program.
- [`sare-core`](sare-core/README.md): The low-level cryptographic library used by `sare-lib`.

The [SARE documentation](https://sareproject.github.io/docs) covers installation, usage, and file formats.

## Algorithms and older keys

New master keys use X25519 + ML-KEM-768 (FIPS 203) for encryption. See the [signing options](sare-lib/README.md#signing-and-verifying) for algorithm and format compatibility.

- **ML-DSA-65:** Use `--hybrid-sign-algorithm ED25519_MLDSA65` for Ed25519 + ML-DSA-65 (FIPS 204).
- **SLH-DSA-SHA2-128f:** Use `--hybrid-sign-algorithm ED25519_SLHDSASHA2128F` for Ed25519 + SLH-DSA. NIST standardized SLH-DSA, based on SPHINCS+, in [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205).
- **Falcon-512:** Use `--hybrid-sign-algorithm ED25519_FALCON512` for original Falcon-512. The Falcon part is 666 bytes in its padded encoding.
  This uses original Falcon-512, which targets category 1. ML-DSA-65 targets category 3. See the [Falcon notes](sare-lib/README.md#optional-falcon-512) for the differences from FN-DSA.
- **Public keys, signatures and certificates:** New exports use compact v3. SARE still reads older exports for supported algorithms and preserves existing fingerprints. Older clients need an upgrade to read v3.
  Validation certificates are separate; pass `--validation-issuer <master-key-id>` to `masterkey generate` if you want another key to endorse the new one.
  See the [v3 format and migration notes](docs/compact-format-v3.md).

### Removed algorithms

I started SARE in 2023, before NIST published the final ML-KEM and ML-DSA standards. Kyber768 and Dilithium3 became legacy options. The Rust packages I used for them were no longer maintained, so I removed both implementations and their dependencies. I also replaced experimental SHRINCS with SLH-DSA-SHA2-128f.

**Before upgrading**, use a version that supports your old keys to decrypt affected files and verify any signatures you need. This version cannot use keys, signatures, or certificates that depend on the removed algorithms. Generate new keys, share their new fingerprints, and re-encrypt the files. Reusing a seed does not convert an old key.

## Contribute

If you find a bug, have a feature in mind, or want to help with the code or docs, see [CONTRIBUTING.md](CONTRIBUTING.md). For a security issue, please report it privately using the [security policy](SECURITY.md).

[Releases](https://github.com/SareProject/sare/releases) · [Changelog](CHANGELOG.md)

## Support

[Donation page](https://sareproject.github.io/docs/support)

## License

Code is dual-licensed under [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE). Documentation is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
