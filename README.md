# SARE (Safe At Rest Encryption)

Someone who gets a copy of your encrypted files doesn't have to be able to read them today. They can keep the copy and try again in ten years. Think about what you've shared in the last ten years and what you'd still want kept private.

That's why I started SARE. It's a Rust library and a command-line tool for encrypting and signing files. You can encrypt a file with a passphrase or for someone whose public key you have. SARE uses classical and post-quantum algorithms together, and it can change those algorithms as standards change.

**SARE is in beta and has not had an independent security audit. Don't use it for highly sensitive data until it has been reviewed.** SARE uses existing libraries for its cryptographic primitives. Some of the algorithms are standardized, but that doesn't mean the libraries or the way SARE puts them together have been audited. SARE is not FIPS-certified.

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

New master keys use X25519 + ML-KEM-768 (FIPS 203) for encryption and Ed25519 + ML-DSA-65 (FIPS 204) for signing.

- **Kyber768 and Dilithium3:** Existing keys still work. When generating keys for older setups, use `--hybrid-kem-algorithm X25519_KYBER768` or `--hybrid-sign-algorithm ED25519_DILITHIUM3`.
  Switching from Kyber to ML-KEM changes the public key even if you use the same seed. Older clients need an upgrade to read ML-KEM keys and files or verify ML-DSA signatures.
  SARE still rejects legacy signatures that don't bind the signer's full public key bundle.
- **[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md) (experimental):** Use `--hybrid-sign-algorithm ED25519_SHRINCS` for Ed25519 + stateless SHRINCS.
  The raw hybrid signing public key is 80 bytes and each raw signature is 5,841 bytes.
- **Falcon-512:** Use `--hybrid-sign-algorithm ED25519_FALCON512` if you need smaller signatures. The Falcon part is 666 bytes in its padded encoding.
  This uses original Falcon-512, which targets category 1. The default ML-DSA-65 targets category 3. See the [Falcon notes](sare-lib/README.md#optional-falcon-512) for the differences from FN-DSA.
- **Public keys and certificates:** New exports use the compact v3 format. SARE can still read older exports, and existing fingerprints stay the same.
  Older clients cannot read v3 public keys. Validation certificates are separate; pass `--validation-issuer <master-key-id>` to `masterkey generate` if you want another key to endorse the new one.
  See the [v3 format and migration notes](docs/compact-format-v3.md).

## Contribute

If you find a bug, have a feature in mind, or want to help with the code or docs, see [CONTRIBUTING.md](CONTRIBUTING.md). For a security issue, please report it privately using the [security policy](SECURITY.md).

[Releases](https://github.com/SareProject/sare/releases) · [Changelog](CHANGELOG.md)

## Support

Privacy is a human right. You shouldn't have to explain why you don't want someone reading your files. I work on SARE because I want people to have tools they can use and inspect for themselves. If you'd like to support that work, see the [donation page](https://sareproject.github.io/docs/support).

## License

Code is dual-licensed under [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE). Documentation is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
