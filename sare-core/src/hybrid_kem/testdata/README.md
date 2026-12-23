# ML-KEM-768 known-answer fixture

**I’m not a cryptographer. SARE is my personal, experimental project. It hasn’t had an independent security audit. Don’t use it for production security.**

`wycheproof-mlkem768-tc1.b64` is the base64-encoded ciphertext from test case 1
of [C2SP/Wycheproof's ML-KEM-768 vectors](https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/mlkem_768_test.json)
(source: CCTV/strcmp, version 0.1). The corresponding seed, shared secret and
SHA-256 digest of the public key are recorded in `mlkem_wycheproof_known_answer`.
Wycheproof is distributed under the Apache License 2.0.
