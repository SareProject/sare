use crate::format::wire;
use serde::{Deserialize, Serialize};

use crate::encryption::EncryptionAlgorithm;
use crate::hybrid_kem::{DHAlgorithm, KEMAlgorithm};
use crate::kdf::{HKDFAlgorithm, PKDF_SALT_LEN, PKDFAlgorithm};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KEMMetadataFormat {
    pub kem_algorithm: KEMAlgorithm,
    pub dh_algorithm: DHAlgorithm,
    pub dh_sender_public_key: Vec<u8>,
    pub hkdf_algorithm: HKDFAlgorithm,
    pub kem_ciphertext: Vec<u8>,
    pub kdf_salt: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptionMetadataFormat {
    pub encryption_algorithm: EncryptionAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub kem_metadata: Option<KEMMetadataFormat>,
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub pkdf_metadata: Option<PKDFMetadataFormat>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PKDFMetadataFormat {
    pub pkdf_salt: Vec<u8>,
    pub pkdf_algorithm: PKDFAlgorithm,
}

impl PKDFMetadataFormat {
    pub fn encode(&self) -> Result<Vec<u8>, super::FormatError> {
        use crate::format::wire::Field::*;
        self.validate()?;
        let (id, cost, work, parallelism) = match self.pkdf_algorithm {
            PKDFAlgorithm::Scrypt(log_n, r, p) => (1, u32::from(log_n), r, p),
            PKDFAlgorithm::Argon2id(memory_kib, passes, lanes) => (2, memory_kib, passes, lanes),
        };
        Ok(wire::encode(&[
            Number(1, id),
            Bytes(2, &self.pkdf_salt),
            Number(3, cost.into()),
            Number(4, work.into()),
            Number(5, parallelism.into()),
        ])?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, super::FormatError> {
        use crate::format::wire::{Error, Field::*};
        let fields = wire::Fields::decode(input)?;
        let [
            Number(1, id),
            Bytes(2, salt),
            Number(3, cost),
            Number(4, work),
            Number(5, parallelism),
        ] = fields.as_slice()
        else {
            return Err(Error::InvalidField.into());
        };
        if salt.len() != PKDF_SALT_LEN {
            return Err(Error::InvalidLength.into());
        }
        let work = (*work).try_into().map_err(|_| Error::InvalidField)?;
        let parallelism = (*parallelism).try_into().map_err(|_| Error::InvalidField)?;
        let metadata = Self {
            pkdf_salt: salt.to_vec(),
            pkdf_algorithm: match id {
                1 => PKDFAlgorithm::Scrypt(
                    (*cost).try_into().map_err(|_| Error::InvalidField)?,
                    work,
                    parallelism,
                ),
                2 => PKDFAlgorithm::Argon2id(
                    (*cost).try_into().map_err(|_| Error::InvalidField)?,
                    work,
                    parallelism,
                ),
                _ => return Err(Error::InvalidField.into()),
            },
        };
        metadata.validate()?;
        Ok(metadata)
    }

    fn validate(&self) -> Result<(), super::FormatError> {
        if self.pkdf_salt.len() != PKDF_SALT_LEN {
            return Err(wire::Error::InvalidLength.into());
        }
        self.pkdf_algorithm
            .validate()
            .map_err(|e| super::FormatError::InvalidPKDFParameters(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::wire::Field::*;
    use crate::kdf::{KDF, PKDF};

    #[test]
    fn argon2id_rejects_unsupported_costs_before_derivation() {
        for (memory, passes, lanes) in [
            (16383, 3, 4),
            (262145, 1, 1),
            (65536, 0, 4),
            (65536, 3, 17),
            (262144, 16, 1),
            (u64::MAX, 1, 1),
        ] {
            let bytes = wire::encode(&[
                Number(1, 2),
                Bytes(2, &[0; 16]),
                Number(3, memory),
                Number(4, passes),
                Number(5, lanes),
            ])
            .unwrap();
            assert!(PKDFMetadataFormat::decode(&bytes).is_err());
        }
    }

    #[test]
    fn v4_scrypt_requires_a_128_bit_salt() {
        let metadata = PKDFMetadataFormat {
            pkdf_algorithm: PKDFAlgorithm::Scrypt(17, 8, 12),
            pkdf_salt: PKDF::generate_salt(),
        };
        let decoded = PKDFMetadataFormat::decode(&metadata.encode().unwrap()).unwrap();
        assert_eq!(decoded.pkdf_salt.len(), 16);
        assert_eq!(decoded.pkdf_salt, metadata.pkdf_salt);
        for length in [0, 8, 15, 17] {
            let bytes = wire::encode(&[
                Number(1, 1),
                Bytes(2, &vec![0; length]),
                Number(3, 17),
                Number(4, 8),
                Number(5, 12),
            ])
            .unwrap();
            assert!(PKDFMetadataFormat::decode(&bytes).is_err());
        }
    }
}
