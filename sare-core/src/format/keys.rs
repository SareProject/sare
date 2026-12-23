#[cfg(feature = "legacy-bson")]
mod legacy;

use secrecy::{ExposeSecret, SecretBox, SecretString};
use serde::{Deserialize, Serialize};

#[cfg(feature = "legacy-bson")]
use super::compact::*;
use super::{EncodablePublic, EncodableSecret};

use crate::format::FormatError;
use crate::format::encryption::EncryptionMetadataFormat;
use crate::hybrid_kem::{DHAlgorithm, DHKeyPair, KEMAlgorithm, KEMKeyPair};
use crate::hybrid_sign::{ECAlgorithm, ECKeyPair, PQAlgorithm, PQKeyPair};

use sha2::{Digest, Sha256};

pub const FULLCHAIN_PUBLIC_KEY_PEM_TAG: &str = "SARE FULLCHAIN PUBLIC KEY";
pub const SIGNATURE_PUBLIC_KEY_PEM_TAG: &str = "SARE SIGNATURE PUBLIC KEY";
pub const ENCRYPTION_PUBLIC_KEY_PEM_TAG: &str = "SARE ENCRYPTION PUBLIC KEY";
pub const MASTER_KEY_PEM_TAG: &str = "SARE MASTER KEY";

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SignaturePublicKeyFormat {
    pub ec_algorithm: ECAlgorithm,
    pub pq_algorithm: PQAlgorithm,
    pub ec_public_key: Vec<u8>,
    pub pq_public_key: Vec<u8>,
}

impl SignaturePublicKeyFormat {
    pub fn from_keypairs(ec_keypair: ECKeyPair, pq_keypair: PQKeyPair) -> Self {
        SignaturePublicKeyFormat {
            ec_algorithm: ec_keypair.algorithm,
            pq_algorithm: pq_keypair.algorithm,
            ec_public_key: ec_keypair.public_key,
            pq_public_key: pq_keypair.public_key,
        }
    }
}

impl EncodablePublic for SignaturePublicKeyFormat {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&SigningPublicV3 {
            format_version: FORMAT_VERSION,
            signing: self.into(),
        })
        .unwrap()
    }

    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_data: &[u8]) -> Result<Self, FormatError> {
        if is_versioned(bson_data)? {
            let wire: SigningPublicV3 = bson::de::deserialize_from_slice(bson_data)?;
            check_version(wire.format_version)?;
            return Ok(wire.signing.into());
        }
        legacy::decode(bson_data)
    }

    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> String {
        let pem = pem::Pem::new(SIGNATURE_PUBLIC_KEY_PEM_TAG, self.encode_bson().as_slice());
        pem::encode(&pem)
    }

    fn decode_pem(pem_public_key: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_public_key)?;

        if sare_format::has_prefix(pem.contents()) {
            Self::decode(pem.contents())
        } else {
            #[cfg(feature = "legacy-bson")]
            {
                Self::decode_bson(pem.contents())
            }
            #[cfg(not(feature = "legacy-bson"))]
            {
                Err(sare_format::Error::InvalidPrefix.into())
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptionPublicKeyFormat {
    pub dh_algorithm: DHAlgorithm,
    pub kem_algorithm: KEMAlgorithm,
    pub dh_public_key: Vec<u8>,
    pub kem_public_key: Vec<u8>,
}

impl EncryptionPublicKeyFormat {
    pub fn from_keypairs(dh_keypair: DHKeyPair, kem_keypair: KEMKeyPair) -> Self {
        EncryptionPublicKeyFormat {
            dh_algorithm: dh_keypair.algorithm,
            kem_algorithm: kem_keypair.algorithm,
            dh_public_key: dh_keypair.public_key,
            kem_public_key: kem_keypair.public_key,
        }
    }
}

impl EncodablePublic for EncryptionPublicKeyFormat {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&EncryptionPublicV3 {
            format_version: FORMAT_VERSION,
            encryption: self.into(),
        })
        .unwrap()
    }

    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_data: &[u8]) -> Result<Self, FormatError> {
        if is_versioned(bson_data)? {
            let wire: EncryptionPublicV3 = bson::de::deserialize_from_slice(bson_data)?;
            check_version(wire.format_version)?;
            return Ok(wire.encryption.into());
        }
        legacy::decode(bson_data)
    }

    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> String {
        let pem = pem::Pem::new(ENCRYPTION_PUBLIC_KEY_PEM_TAG, self.encode_bson().as_slice());
        pem::encode(&pem)
    }

    fn decode_pem(pem_public_key: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_public_key)?;

        if sare_format::has_prefix(pem.contents()) {
            Self::decode(pem.contents())
        } else {
            #[cfg(feature = "legacy-bson")]
            {
                Self::decode_bson(pem.contents())
            }
            #[cfg(not(feature = "legacy-bson"))]
            {
                Err(sare_format::Error::InvalidPrefix.into())
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FullChainPublicKeyFormat {
    pub signature_public_key: SignaturePublicKeyFormat,
    pub encryption_public_key: EncryptionPublicKeyFormat,
}

impl EncodablePublic for FullChainPublicKeyFormat {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&FullChainV3::from(self)).unwrap()
    }

    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_data: &[u8]) -> Result<Self, FormatError> {
        if is_versioned(bson_data)? {
            let wire: FullChainV3 = bson::de::deserialize_from_slice(bson_data)?;
            return wire.into_key();
        }
        legacy::decode(bson_data)
    }

    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> String {
        let pem = pem::Pem::new(FULLCHAIN_PUBLIC_KEY_PEM_TAG, self.encode_bson().as_slice());
        pem::encode(&pem)
    }

    fn decode_pem(pem_public_key: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_public_key)?;

        if sare_format::has_prefix(pem.contents()) {
            Self::decode(pem.contents())
        } else {
            #[cfg(feature = "legacy-bson")]
            {
                Self::decode_bson(pem.contents())
            }
            #[cfg(not(feature = "legacy-bson"))]
            {
                Err(sare_format::Error::InvalidPrefix.into())
            }
        }
    }
}

impl FullChainPublicKeyFormat {
    pub fn calculate_fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        let ec_algorithm = &self.signature_public_key.ec_algorithm.to_string();
        hasher.update(ec_algorithm.as_bytes());
        let ec_public_key = &self.signature_public_key.ec_public_key;
        hasher.update(ec_public_key);

        let pq_algorithm = &self.signature_public_key.pq_algorithm.to_string();
        hasher.update(pq_algorithm.as_bytes());
        let pq_public_key = &self.signature_public_key.pq_public_key;
        hasher.update(pq_public_key);

        let dh_algorithm = &self.encryption_public_key.dh_algorithm.to_string();
        hasher.update(dh_algorithm.as_bytes());
        let dh_public_key = &self.encryption_public_key.dh_public_key;
        hasher.update(dh_public_key);

        let kem_algorithm = &self.encryption_public_key.kem_algorithm.to_string();
        hasher.update(kem_algorithm.as_bytes());
        let kem_public_key = &self.encryption_public_key.kem_public_key;
        hasher.update(kem_public_key);

        let fingerprint: [u8; 32] = hasher.finalize().into();

        fingerprint
    }
}

#[derive(Serialize, Deserialize)]
pub struct SecretKeyFormat {
    pub ec_algorithm: ECAlgorithm,
    pub pq_algorithm: PQAlgorithm,
    pub dh_algorithm: DHAlgorithm,
    pub kem_algorithm: KEMAlgorithm,
    #[serde(with = "secret_vec_serde")]
    pub master_seed: SecretBox<[u8]>,
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub encryption_metadata: Option<EncryptionMetadataFormat>,
}

impl SecretKeyFormat {
    pub fn encode_armored(&self) -> Result<SecretString, FormatError> {
        use crate::encryption::EncryptionAlgorithm;
        use sare_format::{Error, Field::*, Object};
        let mut fields = vec![Number(1, self.pq_algorithm.suite()), Number(2, 1)];
        let params;
        let seed = self.master_seed.expose_secret();
        match &self.encryption_metadata {
            None if seed.len() == 128 => fields.push(Number(3, 0)),
            Some(EncryptionMetadataFormat {
                encryption_algorithm: EncryptionAlgorithm::AES256KW,
                pkdf_metadata: Some(pkdf),
                kem_metadata: None,
                nonce: None,
            }) if seed.len() == 136 => {
                params = pkdf.encode()?;
                fields.extend([Number(3, 1), Bytes(4, &params)]);
            }
            _ => return Err(Error::InvalidField.into()),
        }
        let mut bytes = Object::MasterKey.encode(&fields)?;
        bytes.extend_from_slice(seed);
        let pem = pem::Pem::new(MASTER_KEY_PEM_TAG, bytes);
        let encoded = SecretString::from(pem::encode(&pem));
        zeroize::Zeroize::zeroize(&mut pem.into_contents());
        Ok(encoded)
    }

    fn decode_v4(input: &[u8]) -> Result<Self, FormatError> {
        use super::encryption::PKDFMetadataFormat;
        use crate::encryption::EncryptionAlgorithm;
        use sare_format::{Error, Field::*, Object};
        let (fields, seed) = Object::MasterKey.split(input)?;
        let [Number(1, suite), Number(2, 1), protection @ ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        let encryption_metadata = match protection {
            [Number(3, 0)] if seed.len() == 128 => None,
            [Number(3, 1), Bytes(4, params)] if seed.len() == 136 => {
                Some(EncryptionMetadataFormat {
                    encryption_algorithm: EncryptionAlgorithm::AES256KW,
                    pkdf_metadata: Some(PKDFMetadataFormat::decode(params)?),
                    kem_metadata: None,
                    nonce: None,
                })
            }
            _ => return Err(Error::InvalidField.into()),
        };
        Ok(Self {
            pq_algorithm: PQAlgorithm::from_suite(*suite)?,
            ec_algorithm: ECAlgorithm::Ed25519,
            dh_algorithm: DHAlgorithm::X25519,
            kem_algorithm: KEMAlgorithm::MLKEM768,
            master_seed: SecretBox::new(seed.into()),
            encryption_metadata,
        })
    }

    pub fn calculate_fingerprint(master_seed: SecretBox<[u8]>) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(master_seed.expose_secret());

        let fingerprint: [u8; 32] = hasher.finalize().into();

        fingerprint[..=16].to_vec()
    }
}

impl EncodableSecret for SecretKeyFormat {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> SecretBox<[u8]> {
        SecretBox::new(bson::ser::serialize_to_vec(&self).unwrap().into())
    }

    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_secretkey: &SecretBox<[u8]>) -> Result<Self, FormatError> {
        let secret_key =
            bson::de::deserialize_from_slice::<SecretKeyFormat>(bson_secretkey.expose_secret());

        Ok(secret_key?)
    }

    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> SecretString {
        let pem = pem::Pem::new(MASTER_KEY_PEM_TAG, self.encode_bson().expose_secret());

        SecretString::from(pem::encode(&pem))
    }

    fn decode_pem(pem_master_key: SecretString) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_master_key.expose_secret())?;

        if pem.tag() != MASTER_KEY_PEM_TAG {
            return Err(sare_format::Error::InvalidPrefix.into());
        }
        let data: SecretBox<[u8]> = SecretBox::new(pem.into_contents().into());
        if sare_format::has_prefix(data.expose_secret()) {
            Self::decode_v4(data.expose_secret())
        } else {
            #[cfg(feature = "legacy-bson")]
            {
                Self::decode_bson(&data)
            }
            #[cfg(not(feature = "legacy-bson"))]
            {
                Err(sare_format::Error::InvalidPrefix.into())
            }
        }
    }
}

mod secret_vec_serde {
    use secrecy::{ExposeSecret, SecretBox};
    use serde::{self, Deserialize, Deserializer, Serializer};
    use serde_bytes::ByteBuf;

    pub fn serialize<S>(data: &SecretBox<[u8]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(data.expose_secret())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretBox<[u8]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: ByteBuf = ByteBuf::deserialize(deserializer)?;
        Ok(SecretBox::new(bytes.into_vec().into()))
    }
}
