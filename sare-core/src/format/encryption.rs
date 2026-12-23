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
        use sare_format::Field::*;
        let PKDFAlgorithm::Scrypt(log_n, r, p) = self.pkdf_algorithm;
        self.validate()?;
        Ok(sare_format::encode(&[
            Number(1, 1),
            Bytes(2, &self.pkdf_salt),
            Number(3, log_n.into()),
            Number(4, r.into()),
            Number(5, p.into()),
        ])?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, super::FormatError> {
        use sare_format::{Error, Field::*};
        let fields = sare_format::Fields::decode(input)?;
        let [
            Number(1, 1),
            Bytes(2, salt),
            Number(3, log_n),
            Number(4, r),
            Number(5, p),
        ] = fields.as_slice()
        else {
            return Err(Error::InvalidField.into());
        };
        if salt.len() != PKDF_SALT_LEN {
            return Err(Error::InvalidLength.into());
        }
        let metadata = Self {
            pkdf_salt: salt.to_vec(),
            pkdf_algorithm: PKDFAlgorithm::Scrypt(
                (*log_n).try_into().map_err(|_| Error::InvalidField)?,
                (*r).try_into().map_err(|_| Error::InvalidField)?,
                (*p).try_into().map_err(|_| Error::InvalidField)?,
            ),
        };
        metadata.validate()?;
        Ok(metadata)
    }

    fn validate(&self) -> Result<(), super::FormatError> {
        if self.pkdf_salt.len() != PKDF_SALT_LEN {
            return Err(sare_format::Error::InvalidLength.into());
        }
        self.pkdf_algorithm
            .validate()
            .map_err(|e| super::FormatError::InvalidPKDFParameters(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{KDF, PKDF};
    use sare_format::Field::*;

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
            let bytes = sare_format::encode(&[
                Number(1, 1),
                Bytes(2, &vec![0; length]),
                Number(3, 17),
                Number(4, 8),
                Number(5, 12),
            ]).unwrap();
            assert!(PKDFMetadataFormat::decode(&bytes).is_err());
        }
    }
}
