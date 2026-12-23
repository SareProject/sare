# SARE Core

**I’m not a cryptographer. SARE is my personal, experimental project. It hasn’t had an independent security audit. Don’t use it for production security.**

`sare-core` implements the low-level operations and file formats used by [`sare-lib`](../sare-lib/README.md). For file encryption, signing, and key management in a Rust application, start with `sare-lib`.

## What the crate provides

- File encryption and decryption
- Hybrid key encapsulation and signatures
- Seed generation, subkey derivation, and password-based key derivation
- File and key encoding and decoding

## Decryption behavior

The low-level decryptor returns each frame after authenticating it. A later frame can still fail authentication. If you need to wait until the entire file has been authenticated before writing output, use the high-level decryptor in `sare-lib`.

## Security Notice

Report vulnerabilities privately through the [security policy](https://github.com/SareProject/sare/security/policy).

## Support

[Donation page](https://sareproject.github.io/docs/support)

## License

SARE Core is released under a combination of the [MIT License](../LICENSE-MIT) and the [Apache License](../LICENSE-APACHE).
