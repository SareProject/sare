pub mod error;
mod falcon;

use crate::hybrid_sign::error::*;
use crate::seed::Seed;
use crystals_dilithium as dilithium;
use ed25519_compact as ed25519;
use ml_dsa::{KeyInit, Keypair, MlDsa65};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use serde::{Deserialize, Serialize};
use sha2::Digest;

const ED25519_MAGIC_BYTES: [u8; 4] = [25, 85, 210, 14]; // 0xED25519 in LittleEndian
const DILITHIUM3_MAGIC_BYTES: [u8; 4] = [211, 12, 0, 0]; // 0xCD3 in LittleEndian
const MLDSA65_DOMAIN: &[u8] = b"SARE/ML-DSA-65/FIPS-204/v1";
const MLDSA65_SIGNING_CONTEXT: &[u8] = b"SARE/ML-DSA-65/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ECAlgorithm {
    Ed25519,
}

impl ToString for ECAlgorithm {
    fn to_string(&self) -> String {
        match self {
            Self::Ed25519 => String::from("Ed25519"),
        }
    }
}

pub struct ECKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: SecretBox<[u8]>,
    pub algorithm: ECAlgorithm,
}

impl ECKeyPair {
    pub fn from_secret_key(
        secret_key: &SecretBox<[u8]>,
        ec_algorithm: ECAlgorithm,
    ) -> Result<Self, HybridSignError> {
        match ec_algorithm {
            ECAlgorithm::Ed25519 => {
                let secret_key = ed25519::SecretKey::from_slice(secret_key.expose_secret())?;
                let public_key = secret_key.public_key();

                Ok(ECKeyPair {
                    public_key: public_key.to_vec(),
                    secret_key: SecretBox::new(secret_key.to_vec().into()),
                    algorithm: ec_algorithm,
                })
            }
        }
    }

    pub fn from_seed(seed: &Seed, ec_algorithm: ECAlgorithm) -> Self {
        match ec_algorithm {
            ECAlgorithm::Ed25519 => {
                let child_seed = seed.derive_32bytes_child_seed(Some(&ED25519_MAGIC_BYTES));
                let keypair = ed25519::KeyPair::from_seed(
                    ed25519::Seed::from_slice(child_seed.expose_secret()).unwrap(),
                );

                ECKeyPair {
                    public_key: keypair.pk.to_vec(),
                    secret_key: SecretBox::new(keypair.sk.to_vec().into()),
                    algorithm: ec_algorithm,
                }
            }
        }
    }
}

pub struct ECSignature<'a> {
    pub keypair: &'a ECKeyPair,
}

impl<'a> ECSignature<'a> {
    pub fn new(keypair: &'a ECKeyPair) -> Self {
        ECSignature { keypair }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature_algorithm = &self.keypair.algorithm;

        match signature_algorithm {
            ECAlgorithm::Ed25519 => {
                let secret_key =
                    ed25519::SecretKey::from_slice(self.keypair.secret_key.expose_secret())
                        .unwrap();
                let signature = secret_key.sign(message, Some(ed25519::Noise::generate()));
                signature.to_vec()
            }
        }
    }

    pub fn verify(
        signature_algorithm: &ECAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, HybridSignError> {
        match signature_algorithm {
            ECAlgorithm::Ed25519 => {
                let public_key = ed25519::PublicKey::from_slice(public_key)?;
                let signature = ed25519::Signature::from_slice(signature)?;
                let does_verify = public_key.verify(message, &signature);

                Ok(does_verify.is_ok())
            }
        }
    }

    fn hash_message(message: &[u8]) -> Vec<u8> {
        let mut hasher = sha3::Sha3_256::new();

        hasher.update(message);

        let result = hasher.finalize();

        result.to_vec()
    }

    pub fn hash_and_sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign(&Self::hash_message(message))
    }

    pub fn hash_and_verify(
        signature_algorithm: &ECAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, HybridSignError> {
        Self::verify(
            signature_algorithm,
            public_key,
            &Self::hash_message(message),
            signature,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PQAlgorithm {
    /// Legacy Dilithium: retained for existing keys and signatures.
    Dilithium3,
    MLDSA65,
    /// Original round-3 Falcon-512 with fixed-size padded signatures, not FN-DSA.
    Falcon512,
}

impl ToString for PQAlgorithm {
    fn to_string(&self) -> String {
        match self {
            Self::Dilithium3 => String::from("Dilithium3"),
            Self::MLDSA65 => String::from("MLDSA65"),
            Self::Falcon512 => String::from("Falcon512"),
        }
    }
}

pub struct PQKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: SecretBox<[u8]>,
    pub algorithm: PQAlgorithm,
}

impl PQKeyPair {
    pub fn from_seed(seed: &Seed, pq_algorithm: PQAlgorithm) -> Self {
        match pq_algorithm {
            PQAlgorithm::Falcon512 => falcon::keypair_from_seed(seed),
            PQAlgorithm::Dilithium3 => {
                let child_seed = seed.derive_32bytes_child_seed(Some(&DILITHIUM3_MAGIC_BYTES));
                // The child seed is always exactly 32 bytes, generation can not fail
                let keypair =
                    dilithium::dilithium3::Keypair::generate(Some(child_seed.expose_secret()))
                        .unwrap();
                PQKeyPair {
                    public_key: keypair.public.to_bytes().to_vec(),
                    secret_key: SecretBox::new(keypair.secret.to_bytes().to_vec().into()),
                    algorithm: pq_algorithm,
                }
            }
            PQAlgorithm::MLDSA65 => {
                let child_seed = seed.derive_32bytes_child_seed(Some(MLDSA65_DOMAIN));
                let ml_seed = Zeroizing::new(
                    ml_dsa::Seed::try_from(child_seed.expose_secret())
                        .expect("derived ML-DSA seed is exactly 32 bytes"),
                );
                let keypair = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
                PQKeyPair {
                    public_key: keypair.verifying_key().encode().to_vec(),
                    // Compact signing seed, not the 4032-byte expanded key.
                    secret_key: child_seed,
                    algorithm: pq_algorithm,
                }
            }
        }
    }
}

pub struct PQSignature<'a> {
    pub keypair: &'a PQKeyPair,
}

impl<'a> PQSignature<'a> {
    pub fn new(keypair: &'a PQKeyPair) -> Self {
        PQSignature { keypair }
    }

    fn hash_message(message: &[u8]) -> Vec<u8> {
        let mut hasher = sha3::Sha3_256::new();

        hasher.update(message);

        let result = hasher.finalize();

        result.to_vec()
    }

    /// Sign SARE's SHA3-256 digest. For ML-DSA this is pure ML-DSA over
    /// that digest with a SARE context, not the FIPS 204 HashML-DSA mode.
    pub fn hash_and_sign(&self, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
        self.sign(&Self::hash_message(message))
    }

    pub fn hash_and_verify(
        signature_algorithm: &PQAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, HybridSignError> {
        Self::verify(
            signature_algorithm,
            public_key,
            &Self::hash_message(message),
            signature,
        )
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
        let signature_algorithm = &self.keypair.algorithm;

        match signature_algorithm {
            PQAlgorithm::Falcon512 => falcon::sign(self.keypair, message),
            PQAlgorithm::Dilithium3 => {
                let secret_key = dilithium::dilithium3::SecretKey::from_bytes(
                    self.keypair.secret_key.expose_secret(),
                )
                .map_err(|_| HybridSignError::InvalidSecretKey(ErrSection::PQ))?;

                let signature = secret_key.sign(message);

                Ok(signature.to_vec())
            }
            PQAlgorithm::MLDSA65 => {
                let seed = Zeroizing::new(
                    ml_dsa::Seed::try_from(self.keypair.secret_key.expose_secret())
                        .map_err(|_| HybridSignError::InvalidSecretKey(ErrSection::PQ))?,
                );
                let keypair = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed);
                let signature = keypair
                    .expanded_key()
                    .sign_randomized(message, MLDSA65_SIGNING_CONTEXT, &mut rand::rngs::SysRng)
                    .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
                Ok(signature.encode().to_vec())
            }
        }
    }

    pub fn verify(
        signature_algorithm: &PQAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, HybridSignError> {
        match signature_algorithm {
            PQAlgorithm::Falcon512 => falcon::verify(public_key, message, signature),
            PQAlgorithm::Dilithium3 => {
                let public_key = dilithium::dilithium3::PublicKey::from_bytes(public_key)
                    .map_err(|_| HybridSignError::InvalidPublicKey(ErrSection::PQ))?;

                let does_verify = public_key.verify(message, signature);

                Ok(does_verify)
            }
            PQAlgorithm::MLDSA65 => {
                let public_key = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(public_key)
                    .map_err(|_| HybridSignError::InvalidPublicKey(ErrSection::PQ))?;
                let signature = match ml_dsa::Signature::<MlDsa65>::try_from(signature) {
                    Ok(signature) => signature,
                    Err(_) => return Ok(false),
                };
                Ok(public_key.verify_with_context(message, MLDSA65_SIGNING_CONTEXT, &signature))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;

    const TEST_SEED: [u8; 128] = [
        198, 44, 204, 124, 44, 49, 54, 122, 236, 122, 174, 6, 50, 107, 65, 214, 47, 51, 12, 251,
        107, 231, 10, 176, 23, 212, 180, 156, 17, 59, 207, 193, 239, 137, 69, 61, 25, 4, 0, 233,
        97, 31, 94, 200, 222, 243, 222, 181, 63, 225, 246, 49, 233, 246, 206, 13, 147, 85, 137, 5,
        165, 80, 188, 150, 198, 44, 204, 124, 44, 49, 54, 122, 236, 122, 174, 6, 50, 107, 65, 214,
        47, 51, 12, 251, 107, 231, 10, 176, 23, 212, 180, 156, 17, 59, 207, 193, 239, 137, 69, 61,
        25, 4, 0, 233, 97, 31, 94, 200, 222, 243, 222, 181, 63, 225, 246, 49, 233, 246, 206, 13,
        147, 85, 137, 5, 165, 80, 188, 150,
    ];

    const ED25519_SECRET_KEY: &str =
        "pVgbNU6QXuHBvsCKHZHE4yrViux9PCUf5XMznd9MYBNyVnUzMutKA/o7/WgEtu5P+aJWJ3MxXLyq+VvnwKC/ew==";

    const ED25519_PUBLIC_KEY: &str = "clZ1MzLrSgP6O/1oBLbuT/miVidzMVy8qvlb58Cgv3s=";
    const ED25519_SIGNATURE: &str =
        "fwzNIUJZdlUfd81dyxFhpRU1ePtnhx3KuQzaUYRmYfc5vkU1S+7cgI/A9v7W7jE1SNp1DpX2YwF8K3Ef0RujCA==";

    #[test]
    fn mldsa_keypair_is_deterministic_and_domain_separated() {
        let seed = Seed::new(SecretBox::new(TEST_SEED.to_vec().into()));
        let first = PQKeyPair::from_seed(&seed, PQAlgorithm::MLDSA65);
        let second = PQKeyPair::from_seed(&seed, PQAlgorithm::MLDSA65);
        let legacy = PQKeyPair::from_seed(&seed, PQAlgorithm::Dilithium3);
        assert_eq!(first.public_key.len(), 1952);
        assert_eq!(first.secret_key.expose_secret().len(), 32);
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(
            first.secret_key.expose_secret(),
            second.secret_key.expose_secret()
        );
        assert_ne!(first.public_key, legacy.public_key);
        assert_ne!(
            first.secret_key.expose_secret(),
            seed.derive_32bytes_child_seed(Some(&DILITHIUM3_MAGIC_BYTES))
                .expose_secret()
        );

        // Freeze legacy derivation behavior: same old context and expanded key encoding.
        let legacy_seed = seed.derive_32bytes_child_seed(Some(&DILITHIUM3_MAGIC_BYTES));
        let original =
            dilithium::dilithium3::Keypair::generate(Some(legacy_seed.expose_secret())).unwrap();
        assert_eq!(legacy.public_key, original.public.to_bytes());
        assert_eq!(
            legacy.secret_key.expose_secret(),
            original.secret.to_bytes()
        );
    }

    #[test]
    fn pq_signatures_roundtrip_and_reject_tampering() {
        for algorithm in [PQAlgorithm::MLDSA65, PQAlgorithm::Dilithium3] {
            let keypair = PQKeyPair::from_seed(&Seed::generate(), algorithm);
            let signer = PQSignature::new(&keypair);
            for message in [&b""[..], &b"signed message"[..]] {
                let signature = signer.hash_and_sign(message).unwrap();
                assert_eq!(
                    signature.len(),
                    if algorithm == PQAlgorithm::MLDSA65 {
                        3309
                    } else {
                        3293
                    }
                );
                assert!(
                    PQSignature::hash_and_verify(
                        &algorithm,
                        &keypair.public_key,
                        message,
                        &signature
                    )
                    .unwrap()
                );
                assert!(
                    !PQSignature::hash_and_verify(
                        &algorithm,
                        &keypair.public_key,
                        b"changed",
                        &signature
                    )
                    .unwrap()
                );
                let mut tampered = signature;
                tampered[0] ^= 1;
                assert!(
                    !PQSignature::hash_and_verify(
                        &algorithm,
                        &keypair.public_key,
                        message,
                        &tampered
                    )
                    .unwrap()
                );
            }
        }
    }

    #[test]
    fn mldsa_uses_hedging_sare_prehash_and_context() {
        let keypair = PQKeyPair::from_seed(&Seed::generate(), PQAlgorithm::MLDSA65);
        let signer = PQSignature::new(&keypair);
        let message = b"message before the SARE prehash";
        let first = signer.hash_and_sign(message).unwrap();
        let second = signer.hash_and_sign(message).unwrap();
        assert_ne!(first, second);
        let public = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(&keypair.public_key).unwrap();
        let signature = ml_dsa::Signature::<MlDsa65>::try_from(first.as_slice()).unwrap();
        let digest = sha3::Sha3_256::digest(message);
        assert!(public.verify_with_context(&digest, MLDSA65_SIGNING_CONTEXT, &signature));
        assert!(!public.verify_with_context(message, MLDSA65_SIGNING_CONTEXT, &signature));
        assert!(!public.verify_with_context(&digest, b"", &signature));
        let other = PQKeyPair::from_seed(&Seed::generate(), PQAlgorithm::MLDSA65);
        assert!(
            !PQSignature::hash_and_verify(&other.algorithm, &other.public_key, message, &first)
                .unwrap()
        );
        let legacy = PQKeyPair::from_seed(&Seed::generate(), PQAlgorithm::Dilithium3);
        assert!(
            !PQSignature::hash_and_verify(&legacy.algorithm, &legacy.public_key, message, &first)
                .unwrap()
        );
    }

    #[test]
    fn mldsa_malformed_inputs_return_errors_or_false() {
        let keypair = PQKeyPair::from_seed(&Seed::generate(), PQAlgorithm::MLDSA65);
        let signature = PQSignature::new(&keypair).sign(b"message").unwrap();
        for length in [0, 1, 1951, 1953] {
            assert!(
                PQSignature::verify(&keypair.algorithm, &vec![0; length], b"message", &signature)
                    .is_err()
            );
        }
        for length in [0, 1, 3293, 3308, 3310] {
            assert!(
                !PQSignature::verify(
                    &keypair.algorithm,
                    &keypair.public_key,
                    b"message",
                    &vec![0; length]
                )
                .unwrap()
            );
        }
        assert!(
            !PQSignature::verify(
                &keypair.algorithm,
                &keypair.public_key,
                b"message",
                &vec![0xff; 3309]
            )
            .unwrap()
        );
        for algorithm in [PQAlgorithm::MLDSA65, PQAlgorithm::Dilithium3] {
            let malformed = PQKeyPair {
                public_key: vec![],
                secret_key: SecretBox::new(vec![0; 31].into()),
                algorithm,
            };
            assert!(matches!(
                PQSignature::new(&malformed).sign(b"message"),
                Err(HybridSignError::InvalidSecretKey(ErrSection::PQ))
            ));
        }
    }

    #[test]
    fn mldsa_wycheproof_known_answer() {
        // C2SP/Wycheproof (Apache-2.0), testvectors_v1/mldsa_65_sign_seed_test.json,
        // tcId 1, source github/gendx 0.1. SHA-256 digests of published outputs
        // keep this fixture compact. The vector uses deterministic signing and
        // empty context, unlike production SARE's hedged/context-bound signing.
        let keypair = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[0x2a; 32].into());
        let public = keypair.verifying_key();
        let signature = keypair
            .expanded_key()
            .sign_deterministic(b"Hello world", b"")
            .unwrap();
        assert_eq!(
            BASE64_STANDARD.encode(sha2::Sha256::digest(public.encode())),
            "t6zOLdsR+MwapG4rr6xurPorcy7xkr1jatjTpW1knGY="
        );
        assert_eq!(
            BASE64_STANDARD.encode(sha2::Sha256::digest(signature.encode())),
            "Ofu7DZelLHmEQhOzJa+COn8WoXTgCls9rrPm5tHIloE="
        );
        assert!(public.verify_with_context(b"Hello world", b"", &signature));
    }

    #[test]
    fn ed25519_keypair_from_seed() {
        let keypair = ECKeyPair::from_seed(
            &Seed::new(SecretBox::new(TEST_SEED.to_vec().into())),
            ECAlgorithm::Ed25519,
        );

        assert_eq!(
            BASE64_STANDARD.encode(keypair.secret_key.expose_secret()),
            ED25519_SECRET_KEY,
        );
        assert_eq!(
            BASE64_STANDARD.encode(keypair.public_key),
            ED25519_PUBLIC_KEY,
        );
    }

    #[test]
    fn ed25519_keypair_from_secret_key() {
        let keypair = ECKeyPair::from_secret_key(
            &SecretBox::new(BASE64_STANDARD.decode(ED25519_SECRET_KEY).unwrap().into()),
            ECAlgorithm::Ed25519,
        )
        .unwrap();

        assert_eq!(
            BASE64_STANDARD.encode(keypair.public_key),
            ED25519_PUBLIC_KEY
        );
    }

    #[test]
    fn ed25519_sign() {
        assert!(
            ECSignature::verify(
                &ECAlgorithm::Ed25519,
                &BASE64_STANDARD.decode(ED25519_PUBLIC_KEY).unwrap(),
                b"SARE",
                &BASE64_STANDARD.decode(ED25519_SIGNATURE).unwrap()
            )
            .unwrap()
        );
    }
}
