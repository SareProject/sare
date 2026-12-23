use super::certificate::Certificate;
pub use sare_core::encryption::{EncryptionAlgorithm, KeyWrap};
pub use sare_core::format::encryption::*;
pub use sare_core::format::keys::*;
pub use sare_core::format::{EncodablePublic, EncodableSecret};
pub use sare_core::hybrid_kem::{DHAlgorithm, DHKeyPair, KEMAlgorithm, KEMKeyPair};
pub use sare_core::hybrid_sign::{ECAlgorithm, ECKeyPair, PQAlgorithm, PQKeyPair};
pub use sare_core::kdf::PKDFAlgorithm;
use sare_core::kdf::{KDF, PKDF};
use sare_core::pem;
pub use sare_core::seed::Seed;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::io::{Read, Write};

use crate::SareError;

pub const RECOMMENDED_PKDF_PARAMS: PKDFAlgorithm = PKDFAlgorithm::Argon2id(65536, 3, 4);

#[derive(Clone, Copy)]
pub struct HybridSignAlgorithm {
    ec_algorithm: ECAlgorithm,
    pq_algorithm: PQAlgorithm,
}

impl Default for HybridSignAlgorithm {
    fn default() -> Self {
        HybridSignAlgorithm {
            ec_algorithm: ECAlgorithm::Ed25519,
            pq_algorithm: PQAlgorithm::FNDSA512,
        }
    }
}

impl std::str::FromStr for HybridSignAlgorithm {
    type Err = &'static str;
    fn from_str(algo: &str) -> Result<Self, Self::Err> {
        Ok(match algo.to_ascii_uppercase().as_str() {
            "ED25519_FNDSA512" => HybridSignAlgorithm::default(),
            "ED25519_SLHDSASHA2128F" => HybridSignAlgorithm {
                ec_algorithm: ECAlgorithm::Ed25519,
                pq_algorithm: PQAlgorithm::SLHDSASHA2128F,
            },
            "ED25519_MLDSA65" => HybridSignAlgorithm {
                ec_algorithm: ECAlgorithm::Ed25519,
                pq_algorithm: PQAlgorithm::MLDSA65,
            },
            "ED25519_FALCON512" => HybridSignAlgorithm {
                ec_algorithm: ECAlgorithm::Ed25519,
                pq_algorithm: PQAlgorithm::Falcon512,
            },
            _ => return Err("Unsupported signing algorithm"),
        })
    }
}

#[derive(Clone, Copy)]
pub struct HybridKEMAlgorithm {
    pub dh_algorithm: DHAlgorithm,
    pub kem_algorithm: KEMAlgorithm,
}

impl Default for HybridKEMAlgorithm {
    fn default() -> Self {
        HybridKEMAlgorithm {
            dh_algorithm: DHAlgorithm::X25519,
            kem_algorithm: KEMAlgorithm::MLKEM768,
        }
    }
}

impl std::str::FromStr for HybridKEMAlgorithm {
    type Err = &'static str;
    fn from_str(algo: &str) -> Result<Self, Self::Err> {
        Ok(match algo.to_ascii_uppercase().as_str() {
            "X25519_MLKEM768" => HybridKEMAlgorithm::default(),
            _ => return Err("Unsupported KEM algorithm"),
        })
    }
}

pub struct MasterKey {
    hybrid_kem_algorithm: HybridKEMAlgorithm,
    hybrid_sign_algorithm: HybridSignAlgorithm,
    master_seed: Seed,
}

impl Clone for MasterKey {
    fn clone(&self) -> Self {
        MasterKey {
            hybrid_kem_algorithm: self.hybrid_kem_algorithm,
            hybrid_sign_algorithm: self.hybrid_sign_algorithm,
            master_seed: Seed::new(self.master_seed.clone_raw_seed()),
        }
    }
}

impl MasterKey {
    pub fn generate(
        hybrid_kem_algorithm: HybridKEMAlgorithm,
        hybrid_sign_algorithm: HybridSignAlgorithm,
    ) -> Self {
        let master_seed = Seed::generate();

        MasterKey {
            hybrid_kem_algorithm,
            hybrid_sign_algorithm,
            master_seed,
        }
    }

    pub fn export<W: Write>(
        &self,
        passphrase_bytes: Option<SecretBox<[u8]>>,
        mut output: W,
    ) -> Result<(), SareError> {
        match passphrase_bytes {
            Some(passphrase) => {
                let pkdf_salt = PKDF::generate_salt();

                let pkdf = PKDF::new(&passphrase, pkdf_salt.to_owned(), RECOMMENDED_PKDF_PARAMS);

                let pkdf_metadata = PKDFMetadataFormat {
                    pkdf_salt,
                    pkdf_algorithm: RECOMMENDED_PKDF_PARAMS,
                };

                let derived_key = pkdf.derive_key(32)?;
                let keywrap = KeyWrap::new(derived_key)?;

                let encrypted_seed = keywrap.wrap(self.master_seed.get_raw_seed())?;

                let encryption_metadata = EncryptionMetadataFormat {
                    kem_metadata: None,
                    nonce: None,
                    encryption_algorithm: EncryptionAlgorithm::AES256KW,
                    pkdf_metadata: Some(pkdf_metadata),
                };

                // TODO: impl `From` in sare_core::format::keys
                let secret_key_format = SecretKeyFormat {
                    ec_algorithm: self.hybrid_sign_algorithm.ec_algorithm,
                    pq_algorithm: self.hybrid_sign_algorithm.pq_algorithm,
                    dh_algorithm: self.hybrid_kem_algorithm.dh_algorithm,
                    kem_algorithm: self.hybrid_kem_algorithm.kem_algorithm,
                    master_seed: SecretBox::new(encrypted_seed.into()),
                    encryption_metadata: Some(encryption_metadata),
                };

                output.write_all(
                    secret_key_format
                        .encode_armored()?
                        .expose_secret()
                        .as_bytes(),
                )?;
            }
            None => {
                // TODO: impl `From` in sare_core::format::keys
                let secret_key_format = SecretKeyFormat {
                    ec_algorithm: self.hybrid_sign_algorithm.ec_algorithm,
                    pq_algorithm: self.hybrid_sign_algorithm.pq_algorithm,
                    dh_algorithm: self.hybrid_kem_algorithm.dh_algorithm,
                    kem_algorithm: self.hybrid_kem_algorithm.kem_algorithm,
                    master_seed: self.master_seed.clone_raw_seed(),
                    encryption_metadata: None,
                };

                output.write_all(
                    secret_key_format
                        .encode_armored()?
                        .expose_secret()
                        .as_bytes(),
                )?;
            }
        }

        Ok(())
    }

    pub fn is_encrypted(secret_key_format: &SecretKeyFormat) -> bool {
        secret_key_format.encryption_metadata.is_some()
    }

    pub fn decode_pem<R: Read>(serialized_master_key: R) -> Result<SecretKeyFormat, SareError> {
        let string_buf = String::from_utf8(crate::read_object(serialized_master_key)?)
            .map_err(|_| SareError::Unexpected("Invalid master key armor".into()))?;
        Ok(SecretKeyFormat::decode_pem(SecretString::from(string_buf))?)
    }

    pub fn import(
        decoded_master_key_format: SecretKeyFormat,
        passphrase_bytes: Option<SecretBox<[u8]>>,
    ) -> Result<Self, SareError> {
        if decoded_master_key_format.encryption_metadata.is_some() && passphrase_bytes.is_none() {
            return Err(SareError::Unexpected(
                "Passphrase is required for an encrypted master key".into(),
            ));
        }

        let hybrid_sign_algorithm = HybridSignAlgorithm {
            ec_algorithm: decoded_master_key_format.ec_algorithm,
            pq_algorithm: decoded_master_key_format.pq_algorithm,
        };

        let hybrid_kem_algorithm = HybridKEMAlgorithm {
            dh_algorithm: decoded_master_key_format.dh_algorithm,
            kem_algorithm: decoded_master_key_format.kem_algorithm,
        };

        match passphrase_bytes {
            Some(passphrase) => {
                let encryption_metadata = decoded_master_key_format
                    .encryption_metadata
                    .ok_or_else(|| {
                        SareError::Unexpected(
                            "Passphrase was provided for an unencrypted master key".into(),
                        )
                    })?;

                if !matches!(
                    encryption_metadata.encryption_algorithm,
                    EncryptionAlgorithm::AES256KW
                ) {
                    return Err(SareError::Unexpected(
                        "Unsupported master key encryption algorithm".into(),
                    ));
                }

                let pkdf_metadata = encryption_metadata.pkdf_metadata.ok_or_else(|| {
                    SareError::Unexpected("Missing PKDF metadata of the master key".into())
                })?;

                let pkdf = PKDF::new(
                    &passphrase,
                    pkdf_metadata.pkdf_salt,
                    pkdf_metadata.pkdf_algorithm,
                );

                let derived_key = pkdf.derive_key(32)?;

                let keywrap = KeyWrap::new(derived_key)?;

                let decrypted_master_seed =
                    keywrap.dewrap(&decoded_master_key_format.master_seed)?;

                if decrypted_master_seed.expose_secret().len() != 128 {
                    return Err(SareError::Unexpected("Invalid master seed length".into()));
                }

                Ok(MasterKey {
                    hybrid_sign_algorithm,
                    hybrid_kem_algorithm,
                    master_seed: Seed::new(decrypted_master_seed),
                })
            }
            None => {
                if decoded_master_key_format.master_seed.expose_secret().len() != 128 {
                    return Err(SareError::Unexpected("Invalid master seed length".into()));
                }

                Ok(MasterKey {
                    hybrid_sign_algorithm,
                    hybrid_kem_algorithm,
                    master_seed: Seed::new(decoded_master_key_format.master_seed),
                })
            }
        }
    }

    pub fn get_signing_keypair(&self) -> (ECKeyPair, PQKeyPair) {
        let ec_algorithm = self.hybrid_sign_algorithm.ec_algorithm;
        let pq_algorithm = self.hybrid_sign_algorithm.pq_algorithm;

        let ec_keypair = ECKeyPair::from_seed(&self.master_seed, ec_algorithm);
        let pq_keypair = PQKeyPair::from_seed(&self.master_seed, pq_algorithm);

        (ec_keypair, pq_keypair)
    }

    pub fn get_encryption_keypair(&self) -> (DHKeyPair, KEMKeyPair) {
        let dh_algorithm = self.hybrid_kem_algorithm.dh_algorithm;
        let kem_algorithm = self.hybrid_kem_algorithm.kem_algorithm;

        let dh_keypair = DHKeyPair::from_seed(&self.master_seed, dh_algorithm);
        let kem_keypair = KEMKeyPair::from_seed(&self.master_seed, kem_algorithm);

        (dh_keypair, kem_keypair)
    }

    pub fn get_signing_public_key(&self) -> SignaturePublicKeyFormat {
        let (ec_keypair, pq_keypair) = self.get_signing_keypair();

        SignaturePublicKeyFormat::from_keypairs(ec_keypair, pq_keypair)
    }

    pub fn get_encryption_public_key(&self) -> EncryptionPublicKeyFormat {
        let (dh_keypair, kem_keypair) = self.get_encryption_keypair();

        EncryptionPublicKeyFormat::from_keypairs(dh_keypair, kem_keypair)
    }

    pub fn export_signature_public<W: Write>(&self, mut output: W) -> Result<(), SareError> {
        let signature_public_key = self.get_signing_public_key();

        output.write_all(&signature_public_key.encode()?)?;
        Ok(())
    }

    pub fn export_encryption_public<W: Write>(&self, mut output: W) -> Result<(), SareError> {
        let encryption_public_key = self.get_encryption_public_key();

        output.write_all(&encryption_public_key.encode()?)?;
        Ok(())
    }

    pub fn get_fullchain_public_key(&self) -> FullChainPublicKeyFormat {
        let signature_public_key = self.get_signing_public_key();
        let encryption_public_key = self.get_encryption_public_key();

        FullChainPublicKeyFormat {
            signature_public_key,
            encryption_public_key,
        }
    }

    pub fn export_public<W: Write>(&self, mut output: W) -> Result<[u8; 32], SareError> {
        let fullchain_public_key = self.get_fullchain_public_key();

        output.write_all(&fullchain_public_key.encode()?)?;
        Ok(fullchain_public_key.calculate_fingerprint())
    }

    pub fn get_fullchain_public_fingerprint(&self) -> [u8; 32] {
        self.get_fullchain_public_key().calculate_fingerprint()
    }

    pub fn get_fullchain_private_fingerprint(&self) -> Vec<u8> {
        SecretKeyFormat::calculate_fingerprint(self.master_seed.clone_raw_seed())
    }

    pub fn to_mnemonic(&self) -> SecretString {
        self.master_seed.to_mnemonic()
    }
}

#[derive(Clone)]
pub struct SharedPublicKey {
    pub fullchain_public_key: FullChainPublicKeyFormat,
    pub validation_certificate: Option<Certificate>,
}

impl SharedPublicKey {
    pub fn new(fullchain: FullChainPublicKeyFormat, validation: Option<Certificate>) -> Self {
        SharedPublicKey {
            fullchain_public_key: fullchain,
            validation_certificate: validation,
        }
    }

    pub fn import(data: &[u8]) -> Result<Self, SareError> {
        if data.len() > crate::MAX_IMPORT_BYTES {
            return Err(SareError::Unexpected(
                "Public key exceeds import limit".into(),
            ));
        }
        if sare_core::format::wire::has_prefix(data) {
            return Ok(Self::new(FullChainPublicKeyFormat::decode(data)?, None));
        }
        Self::from_pem(
            std::str::from_utf8(data)
                .map_err(|e| SareError::Unexpected(e.to_string()))?
                .to_owned(),
        )
    }

    pub fn export_armored<W: Write>(&self, mut output: W) -> Result<(), SareError> {
        let block = pem::Pem::new(
            FULLCHAIN_PUBLIC_KEY_PEM_TAG,
            self.fullchain_public_key.encode()?,
        );
        output.write_all(pem::encode(&block).as_bytes())?;
        Ok(())
    }

    pub fn from_pem(pem_data: String) -> Result<Self, SareError> {
        if pem_data.len() > crate::MAX_IMPORT_BYTES {
            return Err(SareError::Unexpected(
                "Public key exceeds import limit".into(),
            ));
        }
        let all_pems =
            pem::parse_many(&pem_data).map_err(|e| SareError::Unexpected(e.to_string()))?;

        let mut fullchain_public_key: Option<FullChainPublicKeyFormat> = None;
        let mut validation_certificate: Option<Certificate> = None;

        for block in all_pems {
            match block.tag() {
                FULLCHAIN_PUBLIC_KEY_PEM_TAG if fullchain_public_key.is_none() => {
                    fullchain_public_key =
                        Some(if sare_core::format::wire::has_prefix(block.contents()) {
                            FullChainPublicKeyFormat::decode(block.contents())?
                        } else {
                            #[cfg(feature = "legacy-bson")]
                            {
                                FullChainPublicKeyFormat::decode_bson(block.contents())?
                            }
                            #[cfg(not(feature = "legacy-bson"))]
                            {
                                return Err(SareError::Unexpected(
                                    "Unsupported public key format".into(),
                                ));
                            }
                        });
                }
                sare_core::format::certificate::VALIDATION_PEM_TAG
                    if validation_certificate.is_none() =>
                {
                    validation_certificate = Some(Certificate::decode(block.contents())?)
                }
                _ => {
                    return Err(SareError::Unexpected(
                        "Unexpected public key bundle entry".into(),
                    ));
                }
            }
        }

        let fullchain_public_key = fullchain_public_key.ok_or(SareError::Unexpected(
            "Recipient's PublicKey is Missing".to_string(),
        ))?;

        Ok(SharedPublicKey {
            fullchain_public_key,
            validation_certificate,
        })
    }

    pub fn export<W: Write>(&self, mut output: W) -> Result<[u8; 32], SareError> {
        let fullchain_public_key = &self.fullchain_public_key;

        output.write_all(&fullchain_public_key.encode()?)?;

        Ok(fullchain_public_key.calculate_fingerprint())
    }

    /// Attach a separately supplied endorsement only if it authenticates this
    /// exact subject. This validates possession, not trust in the issuer.
    pub fn attach_validation_certificate(
        &mut self,
        certificate: Certificate,
    ) -> Result<(), SareError> {
        if certificate.get_subject_fingerprint()
            != Some(&self.fullchain_public_key.calculate_fingerprint())
        {
            return Err(SareError::Unexpected(
                "Validation certificate belongs to a different subject".into(),
            ));
        }
        if !certificate.verify()? {
            return Err(SareError::Unexpected(
                "Invalid validation certificate signature".into(),
            ));
        }
        self.validation_certificate = Some(certificate);
        Ok(())
    }
}
