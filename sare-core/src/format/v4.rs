use super::error::FormatError;
use super::keys::{EncryptionPublicKeyFormat, FullChainPublicKeyFormat, SignaturePublicKeyFormat};
use crate::format::wire::{Error, Field::*, Object};
use crate::hybrid_kem::{
    DHAlgorithm, KEMAlgorithm, MLKEM768_PUBLIC_KEY_LEN, X25519_PUBLIC_KEY_LEN,
};
use crate::hybrid_sign::{ECAlgorithm, ED25519_PUBLIC_KEY_LEN, PQAlgorithm};

impl PQAlgorithm {
    pub fn suite(self) -> u64 {
        match self {
            Self::MLDSA65 => 1,
            Self::SLHDSASHA2128F => 2,
            Self::FNDSA512 => 3,
            Self::Falcon512 => 4,
        }
    }

    pub fn from_suite(suite: u64) -> Result<Self, Error> {
        match suite {
            1 => Ok(Self::MLDSA65),
            2 => Ok(Self::SLHDSASHA2128F),
            3 => Ok(Self::FNDSA512),
            4 => Ok(Self::Falcon512),
            _ => Err(Error::InvalidField),
        }
    }
}

impl SignaturePublicKeyFormat {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.ec_public_key.len() != ED25519_PUBLIC_KEY_LEN
            || self.pq_public_key.len() != self.pq_algorithm.public_length()
        {
            return Err(Error::InvalidLength.into());
        }
        Ok(Object::SigningKey.encode(&[
            Number(1, self.pq_algorithm.suite()),
            Bytes(2, &self.ec_public_key),
            Bytes(3, &self.pq_public_key),
        ])?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, FormatError> {
        let fields = Object::SigningKey.decode(input)?;
        let [Number(1, suite), Bytes(2, ec), Bytes(3, pq)] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        let algorithm = PQAlgorithm::from_suite(*suite)?;
        if ec.len() != ED25519_PUBLIC_KEY_LEN || pq.len() != algorithm.public_length() {
            return Err(Error::InvalidLength.into());
        }
        Ok(Self {
            ec_algorithm: ECAlgorithm::Ed25519,
            pq_algorithm: algorithm,
            ec_public_key: ec.to_vec(),
            pq_public_key: pq.to_vec(),
        })
    }
}

impl EncryptionPublicKeyFormat {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.dh_public_key.len() != X25519_PUBLIC_KEY_LEN
            || self.kem_public_key.len() != MLKEM768_PUBLIC_KEY_LEN
        {
            return Err(Error::InvalidLength.into());
        }
        Ok(Object::EncryptionKey.encode(&[
            Number(1, 1),
            Bytes(2, &self.dh_public_key),
            Bytes(3, &self.kem_public_key),
        ])?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, FormatError> {
        let fields = Object::EncryptionKey.decode(input)?;
        let [Number(1, 1), Bytes(2, dh), Bytes(3, kem)] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        if dh.len() != X25519_PUBLIC_KEY_LEN || kem.len() != MLKEM768_PUBLIC_KEY_LEN {
            return Err(Error::InvalidLength.into());
        }
        Ok(Self {
            dh_algorithm: DHAlgorithm::X25519,
            kem_algorithm: KEMAlgorithm::MLKEM768,
            dh_public_key: dh.to_vec(),
            kem_public_key: kem.to_vec(),
        })
    }
}

impl FullChainPublicKeyFormat {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        Ok(Object::FullChain.encode(&[
            Bytes(1, &self.signature_public_key.encode()?),
            Bytes(2, &self.encryption_public_key.encode()?),
        ])?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, FormatError> {
        let fields = Object::FullChain.decode(input)?;
        let [Bytes(1, signing), Bytes(2, encryption)] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        Ok(Self {
            signature_public_key: SignaturePublicKeyFormat::decode(signing)?,
            encryption_public_key: EncryptionPublicKeyFormat::decode(encryption)?,
        })
    }
}
