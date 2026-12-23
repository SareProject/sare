#[cfg(feature = "legacy-bson")]
use std::io::Cursor;

use sare_format::{Error, Field::*, Object};
use serde::{Deserialize, Serialize};

#[cfg(feature = "legacy-bson")]
use crate::format::EncodablePublic;
#[cfg(feature = "legacy-bson")]
use crate::format::compact::{FORMAT_VERSION, FullChainV3, HybridSignaturesV3};
#[cfg(feature = "legacy-bson")]
use crate::format::error::ErrSection;
use crate::format::error::FormatError;
use crate::format::keys::FullChainPublicKeyFormat;
use crate::hybrid_sign::{ECAlgorithm, ED25519_SIGNATURE_LEN, PQAlgorithm};
#[cfg(feature = "legacy-bson")]
use byteorder::{LittleEndian, ReadBytesExt};

pub const SIGNATURE_TAG: &str = "SARE MESSAGE";
pub const SIGNATURE_MAGIC_BYTE: &[u8; 8] = b"SARESIGN";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureMetadataFormat {
    pub ec_algorithm: ECAlgorithm,
    pub pq_algorithm: PQAlgorithm,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureFormat {
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub signature_metadata: Option<SignatureMetadataFormat>,
    pub ec_public_key: Vec<u8>,
    pub pq_public_key: Vec<u8>,
    pub message: Option<Vec<u8>>, // Some(msg) would be attached & None would be detached signatures
    pub ec_signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
    pub fullchain_fingerprint: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullchain_public_key: Option<FullChainPublicKeyFormat>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SignatureHeaderFormat {
    pub version: u32,
    pub signature: SignatureFormat,
}

#[cfg(feature = "legacy-bson")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureEnvelopeV3 {
    signer_public_key: FullChainV3,
    signatures: HybridSignaturesV3,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    message: Option<Vec<u8>>,
}

impl SignatureFormat {
    pub fn encode_v4(&self, kind: Object) -> Result<Vec<u8>, FormatError> {
        let key = self
            .fullchain_public_key
            .as_ref()
            .ok_or(Error::InvalidField)?;
        let metadata = self
            .signature_metadata
            .as_ref()
            .ok_or(Error::InvalidField)?;
        if !self.matches_signer(key, metadata)
            || self.ec_signature.len() != ED25519_SIGNATURE_LEN
            || self.pq_signature.len() != metadata.pq_algorithm.signature_length()
        {
            return Err(Error::InvalidField.into());
        }
        let encoded_key = key.encode()?;
        let mut fields = vec![
            Bytes(1, &encoded_key),
            Bytes(2, &self.ec_signature),
            Bytes(3, &self.pq_signature),
        ];
        match (kind, self.message.as_deref()) {
            (Object::DetachedSignature, None) => {}
            (Object::Certificate, Some(payload)) => fields.push(Bytes(4, payload)),
            (Object::AttachedSignature, Some(message)) => {
                fields.push(Number(4, message.len() as u64));
                let mut encoded = kind.encode(&fields)?;
                encoded.extend_from_slice(message);
                return Ok(encoded);
            }
            _ => return Err(Error::InvalidField.into()),
        }
        Ok(kind.encode(&fields)?)
    }

    pub fn decode_v4(kind: Object, input: &[u8]) -> Result<Self, FormatError> {
        let (fields, tail) = kind.split(input)?;
        let [Bytes(1, key), Bytes(2, ec), Bytes(3, pq), rest @ ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        let key = FullChainPublicKeyFormat::decode(key)?;
        let signing = &key.signature_public_key;
        if ec.len() != ED25519_SIGNATURE_LEN || pq.len() != signing.pq_algorithm.signature_length()
        {
            return Err(Error::InvalidLength.into());
        }
        let message = match (kind, rest) {
            (Object::DetachedSignature, []) if tail.is_empty() => None,
            (Object::Certificate, [Bytes(4, payload)]) if tail.is_empty() => Some(payload.to_vec()),
            (Object::AttachedSignature, [Number(4, length)]) if *length == tail.len() as u64 => {
                Some(tail.to_vec())
            }
            _ => return Err(Error::InvalidField.into()),
        };
        Ok(Self {
            signature_metadata: Some(SignatureMetadataFormat {
                ec_algorithm: signing.ec_algorithm,
                pq_algorithm: signing.pq_algorithm,
            }),
            ec_public_key: signing.ec_public_key.clone(),
            pq_public_key: signing.pq_public_key.clone(),
            ec_signature: ec.to_vec(),
            pq_signature: pq.to_vec(),
            message,
            fullchain_fingerprint: key.calculate_fingerprint(),
            fullchain_public_key: Some(key),
        })
    }

    pub fn matches_signer(
        &self,
        key: &FullChainPublicKeyFormat,
        metadata: &SignatureMetadataFormat,
    ) -> bool {
        let signing = &key.signature_public_key;
        key.calculate_fingerprint() == self.fullchain_fingerprint
            && signing.ec_algorithm == metadata.ec_algorithm
            && signing.pq_algorithm == metadata.pq_algorithm
            && signing.ec_public_key == self.ec_public_key
            && signing.pq_public_key == self.pq_public_key
    }
}

#[cfg(feature = "legacy-bson")]
impl SignatureEnvelopeV3 {
    fn from_signature(signature: &SignatureFormat) -> Result<Self, FormatError> {
        let key = signature
            .fullchain_public_key
            .as_ref()
            .ok_or_else(|| FormatError::InvalidHeader("Missing signer public key".into()))?;
        let metadata = signature
            .signature_metadata
            .as_ref()
            .ok_or_else(|| FormatError::InvalidHeader("Missing signature metadata".into()))?;
        if !signature.matches_signer(key, metadata) {
            return Err(FormatError::InvalidHeader(
                "Inconsistent signer identity".into(),
            ));
        }
        Ok(Self {
            signer_public_key: key.into(),
            signatures: HybridSignaturesV3 {
                classical: signature.ec_signature.clone(),
                pq: signature.pq_signature.clone(),
            },
            message: signature.message.clone(),
        })
    }

    fn into_signature(self) -> Result<SignatureFormat, FormatError> {
        let key = self.signer_public_key.into_key()?;
        let signing = &key.signature_public_key;
        Ok(SignatureFormat {
            signature_metadata: Some(SignatureMetadataFormat {
                ec_algorithm: signing.ec_algorithm,
                pq_algorithm: signing.pq_algorithm,
            }),
            ec_public_key: signing.ec_public_key.clone(),
            pq_public_key: signing.pq_public_key.clone(),
            ec_signature: self.signatures.classical,
            pq_signature: self.signatures.pq,
            message: self.message,
            fullchain_fingerprint: key.calculate_fingerprint(),
            fullchain_public_key: Some(key),
        })
    }
}

impl SignatureHeaderFormat {
    #[cfg(feature = "legacy-bson")]
    fn verify_magic_bytes(header: &[u8], cursor: &mut usize) -> Result<bool, FormatError> {
        if header.len().saturating_sub(*cursor) < SIGNATURE_MAGIC_BYTE.len() {
            return Err(FormatError::InvalidHeader(
                "Signature header is too short".into(),
            ));
        }
        let magic_bytes = &header[*cursor..*cursor + SIGNATURE_MAGIC_BYTE.len()];
        *cursor += SIGNATURE_MAGIC_BYTE.len();
        Ok(magic_bytes == SIGNATURE_MAGIC_BYTE)
    }

    #[cfg(feature = "legacy-bson")]
    fn read_u32(header: &[u8], cursor: &mut usize) -> Result<u32, FormatError> {
        if header.len().saturating_sub(*cursor) < 4 {
            return Err(FormatError::InvalidHeader(
                "Signature header is too short".into(),
            ));
        }
        let mut rdr = Cursor::new(&header[*cursor..*cursor + 4]);
        *cursor += 4;
        rdr.read_u32::<LittleEndian>()
            .map_err(|_| FormatError::FailedToDecode(ErrSection::HEADER))
    }

    pub fn encode_with_magic_byte(&self) -> Vec<u8> {
        self.try_encode_with_magic_byte()
            .expect("invalid signature header")
    }

    pub fn try_encode_with_magic_byte(&self) -> Result<Vec<u8>, FormatError> {
        if self.version == sare_format::VERSION {
            return self
                .signature
                .encode_v4(if self.signature.message.is_some() {
                    Object::AttachedSignature
                } else {
                    Object::DetachedSignature
                });
        }
        #[cfg(feature = "legacy-bson")]
        {
            let mut header: Vec<u8> = Vec::new();
            header.extend(SIGNATURE_MAGIC_BYTE);
            header.extend(self.version.to_le_bytes());
            match self.version {
                1 | 2 => bson::ser::serialize_to_buffer(&self.signature, &mut header)?,
                FORMAT_VERSION => {
                    let envelope = SignatureEnvelopeV3::from_signature(&self.signature)?;
                    bson::ser::serialize_to_buffer(&envelope, &mut header)?;
                }
                _ => {
                    return Err(FormatError::InvalidHeader(
                        "Unsupported signature version".into(),
                    ));
                }
            }
            Ok(header)
        }
        #[cfg(not(feature = "legacy-bson"))]
        {
            Err(sare_format::Error::InvalidPrefix.into())
        }
    }

    pub fn decode_with_magic_byte(signature_header: &[u8]) -> Result<Self, FormatError> {
        if sare_format::has_prefix(signature_header) {
            let kind = if Object::AttachedSignature.matches(signature_header) {
                Object::AttachedSignature
            } else {
                Object::DetachedSignature
            };
            return Ok(Self {
                version: sare_format::VERSION,
                signature: SignatureFormat::decode_v4(kind, signature_header)?,
            });
        }
        #[cfg(feature = "legacy-bson")]
        {
            let mut cursor = 0;

            if !Self::verify_magic_bytes(signature_header, &mut cursor)? {
                return Err(FormatError::FailedToDecode(ErrSection::HEADER));
            }

            let version = Self::read_u32(signature_header, &mut cursor)?;

            let bson_data = &signature_header[cursor..];
            let signature = match version {
                1 | 2 => SignatureFormat::decode_bson(bson_data)?,
                FORMAT_VERSION => {
                    let envelope: SignatureEnvelopeV3 =
                        bson::de::deserialize_from_slice(bson_data)?;
                    envelope.into_signature()?
                }
                _ => {
                    return Err(FormatError::InvalidHeader(
                        "Unsupported signature version".into(),
                    ));
                }
            };

            Ok(SignatureHeaderFormat { version, signature })
        }
        #[cfg(not(feature = "legacy-bson"))]
        {
            Err(sare_format::Error::InvalidPrefix.into())
        }
    }
}

#[cfg(feature = "legacy-bson")]
impl EncodablePublic for SignatureFormat {
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&self).unwrap()
    }

    fn decode_bson(data: &[u8]) -> Result<Self, FormatError> {
        let metadata = bson::de::deserialize_from_slice::<SignatureFormat>(data);

        Ok(metadata?)
    }

    fn encode_pem(&self) -> String {
        let pem = pem::Pem::new(SIGNATURE_TAG, self.encode_bson());
        pem::encode(&pem)
    }

    fn decode_pem(pem_data: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_data)?;

        let bson_data = pem.contents();
        Self::decode_bson(bson_data)
    }
}
