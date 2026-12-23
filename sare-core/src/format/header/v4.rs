use super::{FormatError, HeaderFormat, HeaderMetadataFormat};
use crate::encryption::{EncryptionAlgorithm, XCHACHA20POLY1305_NONCE_LEN};
use crate::format::encryption::{EncryptionMetadataFormat, KEMMetadataFormat, PKDFMetadataFormat};
use crate::format::signature::{SignatureFormat, SignatureMetadataFormat};
use crate::format::wire;
use crate::format::wire::{Error, Field::*, Fields, Object};
use crate::hybrid_kem::{
    DHAlgorithm, KEMAlgorithm, MLKEM768_CIPHERTEXT_LEN, X25519_PUBLIC_KEY_LEN,
};
use crate::hybrid_sign::{ECAlgorithm, PQAlgorithm};
use crate::kdf::{HKDF_SALT_LEN, HKDFAlgorithm};

impl HeaderMetadataFormat {
    fn encode_v4(&self) -> Result<Vec<u8>, FormatError> {
        let encryption = &self.encryption_metadata;
        let nonce = encryption.nonce.as_deref().ok_or(Error::InvalidField)?;
        if !matches!(
            encryption.encryption_algorithm,
            EncryptionAlgorithm::XCHACHA20POLY1305
        ) || nonce.len() != XCHACHA20POLY1305_NONCE_LEN
            || self.comment.is_some()
        {
            return Err(Error::InvalidField.into());
        }
        let mut fields = vec![Number(1, 1), Bytes(2, nonce)];
        let params;
        match (
            &encryption.pkdf_metadata,
            &encryption.kem_metadata,
            &self.signature_metadata,
        ) {
            (Some(pkdf), None, None) => {
                params = pkdf.encode()?;
                fields.push(Bytes(3, &params));
            }
            (None, Some(kem), Some(signing))
                if matches!(kem.hkdf_algorithm, HKDFAlgorithm::SHA256)
                    && kem.dh_sender_public_key.len() == X25519_PUBLIC_KEY_LEN
                    && kem.kem_ciphertext.len() == MLKEM768_CIPHERTEXT_LEN
                    && kem.kdf_salt.len() == HKDF_SALT_LEN =>
            {
                fields.extend([
                    Number(4, 1),
                    Bytes(5, &kem.dh_sender_public_key),
                    Bytes(6, &kem.kem_ciphertext),
                    Bytes(7, &kem.kdf_salt),
                    Number(8, signing.pq_algorithm.suite()),
                ]);
            }
            _ => return Err(Error::InvalidField.into()),
        }
        Ok(wire::encode(&fields)?)
    }

    fn decode_v4(input: &[u8]) -> Result<Self, FormatError> {
        let fields = Fields::decode(input)?;
        let [Number(1, 1), Bytes(2, nonce), body @ ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        if nonce.len() != XCHACHA20POLY1305_NONCE_LEN {
            return Err(Error::InvalidLength.into());
        }
        let mut encryption = EncryptionMetadataFormat {
            encryption_algorithm: EncryptionAlgorithm::XCHACHA20POLY1305,
            nonce: Some(nonce.to_vec()),
            kem_metadata: None,
            pkdf_metadata: None,
        };
        let signature_metadata = match body {
            [Bytes(3, params)] => {
                encryption.pkdf_metadata = Some(PKDFMetadataFormat::decode(params)?);
                None
            }
            [
                Number(4, 1),
                Bytes(5, dh),
                Bytes(6, ciphertext),
                Bytes(7, salt),
                Number(8, suite),
            ] if dh.len() == X25519_PUBLIC_KEY_LEN
                && ciphertext.len() == MLKEM768_CIPHERTEXT_LEN
                && salt.len() == HKDF_SALT_LEN =>
            {
                encryption.kem_metadata = Some(KEMMetadataFormat {
                    dh_algorithm: DHAlgorithm::X25519,
                    kem_algorithm: KEMAlgorithm::MLKEM768,
                    hkdf_algorithm: HKDFAlgorithm::SHA256,
                    dh_sender_public_key: dh.to_vec(),
                    kem_ciphertext: ciphertext.to_vec(),
                    kdf_salt: salt.to_vec(),
                });
                Some(SignatureMetadataFormat {
                    ec_algorithm: ECAlgorithm::Ed25519,
                    pq_algorithm: PQAlgorithm::from_suite(*suite)?,
                })
            }
            _ => return Err(Error::InvalidField.into()),
        };
        Ok(Self {
            encryption_metadata: encryption,
            signature_metadata,
            comment: None,
        })
    }
}

impl HeaderFormat {
    pub(super) fn encode_v4(&self) -> Result<Vec<u8>, FormatError> {
        let metadata = self.metadata.encode_v4()?;
        let mut fields = vec![Bytes(1, &metadata)];
        let encoded;
        if let Some(signature) = &self.signature {
            encoded = signature.encode_v4(Object::DetachedSignature)?;
            fields.push(Bytes(2, &encoded));
        }
        Ok(Object::EncryptedFile.encode(&fields)?)
    }

    pub(super) fn decode_v4(input: &[u8]) -> Result<Self, FormatError> {
        let fields = Object::EncryptedFile.decode(input)?;
        let [Bytes(1, raw), rest @ ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        let metadata = HeaderMetadataFormat::decode_v4(raw)?;
        let signature = match (&metadata.signature_metadata, rest) {
            (None, []) => None,
            (Some(suite), [Bytes(2, bytes)]) => {
                let signature = SignatureFormat::decode_v4(Object::DetachedSignature, bytes)?;
                let key = signature
                    .fullchain_public_key
                    .as_ref()
                    .ok_or(Error::InvalidField)?;
                if !signature.matches_signer(key, suite) {
                    return Err(Error::InvalidField.into());
                }
                Some(signature)
            }
            _ => return Err(Error::InvalidField.into()),
        };
        Ok(Self {
            version: wire::VERSION,
            metadata,
            signature,
        })
    }

    pub(super) fn unsigned_v4(input: &[u8]) -> Result<Vec<u8>, FormatError> {
        let fields = Object::EncryptedFile.decode(input)?;
        let [Bytes(1, metadata), ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        Ok(Object::EncryptedFile.encode(&[Bytes(1, metadata)])?)
    }
}
