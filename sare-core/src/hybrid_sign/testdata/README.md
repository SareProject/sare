# Original Falcon-512 verification fixture

**I’m not a cryptographer. SARE is my personal, experimental project. It hasn’t had an independent security audit. Don’t use it for production security.**

The base64 public key and padded signature are the first `KAT_ORIG_512` triplet
from [`fn-dsa-vrfy` 0.3.0](https://github.com/pornin/rust-fn-dsa/blob/v0.3.0/fn-dsa-vrfy/src/lib.rs),
distributed under the Unlicense. The message is hex
`dbd71151d7a9b83b0b6e2556ac824225`.

This is an upstream original-Falcon verification vector, not a SARE prehashed
signature, a self-generated roundtrip, or a final FN-DSA/FIPS 206 test vector.
