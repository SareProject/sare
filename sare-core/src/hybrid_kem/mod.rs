pub mod error;

use crate::seed::Seed;

use ed25519_compact::x25519;
use ml_kem::{Decapsulate, Encapsulate, KeyExport, MlKem768, TryKeyInit};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use serde::{Deserialize, Serialize};

use crate::hybrid_kem::error::*;

pub(crate) const X25519_PUBLIC_KEY_LEN: usize = x25519::PublicKey::BYTES;
pub(crate) const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const X25519_MAGIC_BYTES: [u8; 4] = [25, 85, 2, 0]; // 0x25519 in LittleEndian
const MLKEM768_DOMAIN: &[u8] = b"SARE/ML-KEM-768/FIPS-203/v1";

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum DHAlgorithm {
    X25519,
}

impl std::fmt::Display for DHAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X25519 => f.write_str("X25519"),
        }
    }
}

pub struct DHKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: SecretBox<[u8]>,
    pub algorithm: DHAlgorithm,
}

impl DHKeyPair {
    pub fn from_secret_key(
        secret_key: &SecretBox<[u8]>,
        dh_algorithm: DHAlgorithm,
    ) -> Result<Self, HybridKEMError> {
        match dh_algorithm {
            DHAlgorithm::X25519 => {
                let secret_key = x25519::SecretKey::from_slice(secret_key.expose_secret())?;
                let public_key = secret_key.recover_public_key()?;

                Ok(DHKeyPair {
                    public_key: public_key.to_vec(),
                    secret_key: SecretBox::new(secret_key.to_vec().into()),
                    algorithm: dh_algorithm,
                })
            }
        }
    }

    pub fn from_seed(seed: &Seed, dh_algorithm: DHAlgorithm) -> Self {
        match dh_algorithm {
            DHAlgorithm::X25519 => {
                let child_seed = &seed.derive_32bytes_child_seed(Some(&X25519_MAGIC_BYTES));

                // Because we make sure the key is 32bytes it won't return errors
                let secret_key = x25519::SecretKey::from_slice(child_seed.expose_secret()).unwrap();
                let public_key = secret_key.recover_public_key().unwrap();

                DHKeyPair {
                    public_key: public_key.to_vec(),
                    secret_key: SecretBox::new(secret_key.to_vec().into()),
                    algorithm: dh_algorithm,
                }
            }
        }
    }
}

pub struct DiffieHellman<'a> {
    pub sender_keypair: &'a DHKeyPair,
    pub reciever_public_key: &'a Vec<u8>,
}

impl<'a> DiffieHellman<'a> {
    pub fn new(sender_keypair: &'a DHKeyPair, reciever_public_key: &'a Vec<u8>) -> Self {
        DiffieHellman {
            sender_keypair,
            reciever_public_key,
        }
    }

    pub fn calculate_shared_key(&self) -> Result<SecretBox<[u8]>, HybridKEMError> {
        let dh_algorithm = &self.sender_keypair.algorithm;

        match dh_algorithm {
            DHAlgorithm::X25519 => {
                let sender_key =
                    x25519::SecretKey::from_slice(self.sender_keypair.secret_key.expose_secret())?;
                let reciever_key = x25519::PublicKey::from_slice(self.reciever_public_key)?;

                Ok(reciever_key.dh(&sender_key)?.as_slice().to_vec().into())
            }
        }
    }
}

#[derive(Clone, Debug, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KEMAlgorithm {
    MLKEM768,
}

impl std::fmt::Display for KEMAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MLKEM768 => f.write_str("MLKEM768"),
        }
    }
}

pub struct KEMKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: SecretBox<[u8]>,
    pub algorithm: KEMAlgorithm,
}

impl KEMKeyPair {
    pub fn from_seed(seed: &Seed, kem_algorithm: KEMAlgorithm) -> Self {
        match kem_algorithm {
            KEMAlgorithm::MLKEM768 => {
                let child_seed = seed.derive_64bytes_child_seed(Some(MLKEM768_DOMAIN));
                let ml_seed = Zeroizing::new(
                    ml_kem::Seed::try_from(child_seed.expose_secret())
                        .expect("derived ML-KEM seed is exactly 64 bytes"),
                );
                let keypair = ml_kem::DecapsulationKey::<MlKem768>::from_seed(*ml_seed);

                KEMKeyPair {
                    public_key: keypair.encapsulation_key().to_bytes().to_vec(),
                    // Store the compact FIPS 203 d || z seed, not an expanded key.
                    secret_key: child_seed,
                    algorithm: kem_algorithm,
                }
            }
        }
    }
}

pub struct EncapsulatedSecret {
    pub shared_secret: SecretBox<[u8]>,
    pub cipher_text: Vec<u8>,
}

pub struct Encapsulation {
    public_key: Vec<u8>,
    algorithm: KEMAlgorithm,
}

impl Encapsulation {
    pub fn new(public_key: &[u8], algorithm: KEMAlgorithm) -> Self {
        Encapsulation {
            public_key: public_key.to_vec(),
            algorithm,
        }
    }

    pub fn encapsulate(&self) -> Result<EncapsulatedSecret, HybridKEMError> {
        match self.algorithm {
            KEMAlgorithm::MLKEM768 => {
                // Checks both the length and FIPS 203 public-key modulus bounds.
                let public_key =
                    ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(&self.public_key)
                        .map_err(|_| HybridKEMError::InvalidPublicKey(ErrSection::KEM))?;
                let (cipher_text, shared_secret) =
                    public_key.encapsulate_with_rng(&mut rand::rng());
                let shared_secret = Zeroizing::new(shared_secret);
                Ok(EncapsulatedSecret {
                    shared_secret: SecretBox::new(shared_secret.to_vec().into()),
                    cipher_text: cipher_text.to_vec(),
                })
            }
        }
    }
}

pub struct DecapsulatedSecret {
    shared_secret: SecretBox<[u8]>,
}

pub struct Decapsulation<'a> {
    secret_key: &'a SecretBox<[u8]>,
    algorithm: &'a KEMAlgorithm,
}

impl<'a> Decapsulation<'a> {
    pub fn new(secret_key: &'a SecretBox<[u8]>, algorithm: &'a KEMAlgorithm) -> Self {
        Decapsulation {
            secret_key,
            algorithm,
        }
    }

    pub fn decapsulate(&self, cipher_text: &[u8]) -> Result<DecapsulatedSecret, HybridKEMError> {
        match self.algorithm {
            KEMAlgorithm::MLKEM768 => {
                let seed = Zeroizing::new(
                    ml_kem::Seed::try_from(self.secret_key.expose_secret())
                        .map_err(|_| HybridKEMError::InvalidSecretKey(ErrSection::KEM))?,
                );
                let cipher_text = ml_kem::Ciphertext::<MlKem768>::try_from(cipher_text)
                    .map_err(|_| HybridKEMError::InvalidInput(ErrSection::KEM))?;
                let keypair = ml_kem::DecapsulationKey::<MlKem768>::from_seed(*seed);
                // FIPS 203 implicit rejection returns a pseudorandom secret for an
                // invalid, correctly sized ciphertext; the payload AEAD detects it.
                let shared_secret = Zeroizing::new(keypair.decapsulate(&cipher_text));
                Ok(DecapsulatedSecret {
                    shared_secret: SecretBox::new(shared_secret.to_vec().into()),
                })
            }
        }
    }
}

pub type SharedSecrets = (SecretBox<[u8]>, SecretBox<[u8]>);

pub struct HybridKEM {
    pub dh_keypair: DHKeyPair,
    pub kem_keypair: KEMKeyPair,
}

impl HybridKEM {
    pub fn new(dh_keypair: DHKeyPair, kem_keypair: KEMKeyPair) -> Self {
        HybridKEM {
            dh_keypair,
            kem_keypair,
        }
    }

    pub fn calculate_raw_shared_key(
        &self,
        kem_cipher_text: &[u8],
        dh_sender_public_key: &[u8],
    ) -> Result<SharedSecrets, HybridKEMError> {
        let binding = dh_sender_public_key.to_vec();
        let diffie_hellman = DiffieHellman::new(&self.dh_keypair, &binding);
        let kem_decapsulation =
            Decapsulation::new(&self.kem_keypair.secret_key, &self.kem_keypair.algorithm);

        let dh_shared_secret = diffie_hellman.calculate_shared_key()?;
        let kem_shared_secret = kem_decapsulation.decapsulate(kem_cipher_text)?;

        Ok((dh_shared_secret, kem_shared_secret.shared_secret))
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

    const X25519_SECRET_KEY: &str = "Hce1WL1kC3XHHSH+5EyDzoyraj9+bWZTX1R4A7ZougM=";
    const X25519_PUBLIC_KEY: &str = "P07nNmiMAgt4hSh8YMwQ58yRBxErKp9VXrh74RHz7Sw=";

    const X25519_RECV_SECRET_KEY: &str = "OCsYVt7xwPf11E8chbtRa+IRYgYsoEpbfRY8+R0hcEc=";
    const X25519_RECV_PUBLIC_KEY: &str = "3Yic3lphqfixI+rSbOiB91SCpEh0vPCrWu6n2YxzMn0=";

    const _X25519_SHARED_SECRET: [u8; 32] = [
        71, 141, 13, 166, 215, 13, 144, 138, 183, 233, 237, 240, 88, 255, 7, 135, 238, 98, 67, 21,
        233, 9, 99, 125, 193, 122, 201, 224, 41, 51, 100, 25,
    ];

    #[test]
    fn mlkem_keypair_is_deterministic() {
        let seed = Seed::new(SecretBox::new(TEST_SEED.to_vec().into()));
        let first = KEMKeyPair::from_seed(&seed, KEMAlgorithm::MLKEM768);
        let second = KEMKeyPair::from_seed(&seed, KEMAlgorithm::MLKEM768);
        assert_eq!(first.public_key.len(), 1184);
        assert_eq!(first.secret_key.expose_secret().len(), 64);
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(
            first.secret_key.expose_secret(),
            second.secret_key.expose_secret()
        );
    }

    #[test]
    fn mlkem_roundtrip_and_implicit_rejection() {
        let keypair = KEMKeyPair::from_seed(&Seed::generate(), KEMAlgorithm::MLKEM768);
        let encapsulated = Encapsulation::new(&keypair.public_key, keypair.algorithm)
            .encapsulate()
            .unwrap();
        assert_eq!(encapsulated.cipher_text.len(), 1088);
        assert_eq!(encapsulated.shared_secret.expose_secret().len(), 32);
        let decapsulation = Decapsulation::new(&keypair.secret_key, &keypair.algorithm);
        let shared = decapsulation
            .decapsulate(&encapsulated.cipher_text)
            .unwrap();
        assert_eq!(
            shared.shared_secret.expose_secret(),
            encapsulated.shared_secret.expose_secret()
        );

        let mut tampered = encapsulated.cipher_text;
        tampered[0] ^= 1;
        let rejected = decapsulation.decapsulate(&tampered).unwrap();
        assert_ne!(
            rejected.shared_secret.expose_secret(),
            encapsulated.shared_secret.expose_secret()
        );
        let other = KEMKeyPair::from_seed(&Seed::generate(), KEMAlgorithm::MLKEM768);
        let wrong_key = Decapsulation::new(&other.secret_key, &other.algorithm)
            .decapsulate(&tampered)
            .unwrap();
        assert_ne!(
            wrong_key.shared_secret.expose_secret(),
            encapsulated.shared_secret.expose_secret()
        );
    }

    #[test]
    fn mlkem_malformed_inputs_return_errors() {
        let keypair = KEMKeyPair::from_seed(&Seed::generate(), KEMAlgorithm::MLKEM768);
        for length in [0, 1, 1183, 1185] {
            assert!(
                Encapsulation::new(&vec![0; length], KEMAlgorithm::MLKEM768)
                    .encapsulate()
                    .is_err()
            );
        }
        // Correct length, but coefficients outside the canonical modulus range.
        assert!(
            Encapsulation::new(&vec![0xff; 1184], KEMAlgorithm::MLKEM768)
                .encapsulate()
                .is_err()
        );
        for length in [0, 1, 1087, 1089] {
            assert!(
                Decapsulation::new(&keypair.secret_key, &keypair.algorithm)
                    .decapsulate(&vec![0; length])
                    .is_err()
            );
        }
        for length in [0, 32, 63, 65, 2400] {
            let secret = SecretBox::new(vec![0; length].into());
            assert!(
                Decapsulation::new(&secret, &KEMAlgorithm::MLKEM768)
                    .decapsulate(&vec![0; 1088])
                    .is_err()
            );
        }
    }

    #[test]
    fn mlkem_wycheproof_known_answer() {
        use sha2::{Digest, Sha256};
        // C2SP/Wycheproof testvectors_v1/mlkem_768_test.json, tcId 1
        // (CCTV/strcmp 0.1). Tests the compact seed, public key and decapsulation
        // against independently published FIPS 203 values, not a self-roundtrip.
        let seed = BASE64_STANDARD.decode("y/xEBdGyo6OGyUwl4PLV9e6SywOI/01qoEIjCG1Rw/0kdS2hTJ/DuK4NnkqLEBa42Pxp4inAPqLvCKSuDP/Dfw==").unwrap();
        let key = ml_kem::DecapsulationKey::<MlKem768>::from_seed(
            ml_kem::Seed::try_from(seed.as_slice()).unwrap(),
        );
        assert_eq!(
            BASE64_STANDARD.encode(Sha256::digest(key.encapsulation_key().to_bytes())),
            "Z/4stgdo1VdYxnv9WEJpLe2xRRPVgcSNss0635RWgQY="
        );
        let ciphertext = BASE64_STANDARD
            .decode(include_str!("testdata/wycheproof-mlkem768-tc1.b64").trim())
            .unwrap();
        let secret = SecretBox::new(seed.into());
        let result = Decapsulation::new(&secret, &KEMAlgorithm::MLKEM768)
            .decapsulate(&ciphertext)
            .unwrap();
        assert_eq!(
            BASE64_STANDARD.encode(result.shared_secret.expose_secret()),
            "dsELsdhtltfrGOKYNj5R93KOET9FXffRUBeUDtNUFFE="
        );
    }

    #[test]
    fn x25519_keypair_from_seed() {
        let keypair = DHKeyPair::from_seed(
            &Seed::new(SecretBox::new(TEST_SEED.to_vec().into())),
            DHAlgorithm::X25519,
        );

        assert_eq!(
            X25519_SECRET_KEY,
            BASE64_STANDARD.encode(keypair.secret_key.expose_secret())
        );

        assert_eq!(
            X25519_PUBLIC_KEY,
            BASE64_STANDARD.encode(keypair.public_key)
        );
    }

    #[test]
    fn diffie_hellman_x25519() {
        let sender_keypair = DHKeyPair::from_seed(
            &Seed::new(SecretBox::new(TEST_SEED.to_vec().into())),
            DHAlgorithm::X25519,
        );

        let binding = BASE64_STANDARD.decode(X25519_RECV_PUBLIC_KEY).unwrap();

        let sender_dh = DiffieHellman::new(&sender_keypair, &binding);

        let sender_shared_secret = sender_dh.calculate_shared_key().unwrap();

        let reciever_keypair = DHKeyPair::from_secret_key(
            &SecretBox::new(
                BASE64_STANDARD
                    .decode(X25519_RECV_SECRET_KEY)
                    .unwrap()
                    .into(),
            ),
            DHAlgorithm::X25519,
        )
        .unwrap();

        let binding = BASE64_STANDARD.decode(X25519_PUBLIC_KEY).unwrap();
        let reciever_dh = DiffieHellman::new(&reciever_keypair, &binding);

        let reciever_shared_secret = reciever_dh.calculate_shared_key().unwrap();

        assert_eq!(
            reciever_shared_secret.expose_secret(),
            sender_shared_secret.expose_secret()
        );
    }
}
