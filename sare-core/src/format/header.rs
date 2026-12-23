#[cfg(feature = "legacy-bson")]
use byteorder::{LittleEndian, ReadBytesExt};
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(feature = "legacy-bson")]
use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;

#[cfg(feature = "legacy-bson")]
use crate::format::ErrSection;
use crate::format::FormatError;
use crate::format::encryption::*;
use crate::format::signature::*;

#[cfg(feature = "legacy-bson")]
use super::EncodablePublic;
use sare_format::Object;

mod v4;

const MAGIC_BYTES: &[u8; 9] = b"SARECRYPT";
const MAX_HEADER_LEN: usize = 4 * 1024 * 1024; // 4MiB, enough for signature and metadata

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeaderMetadataFormat {
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub signature_metadata: Option<SignatureMetadataFormat>,
    #[serde(flatten)]
    pub encryption_metadata: EncryptionMetadataFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[cfg(feature = "legacy-bson")]
impl HeaderMetadataFormat {
    pub fn encode(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&self).unwrap()
    }

    pub fn decode(bson_metadata: &[u8]) -> Result<Self, FormatError> {
        let metadata = bson::de::deserialize_from_slice::<HeaderMetadataFormat>(bson_metadata)?;

        Ok(metadata)
    }
}

#[derive(Debug)]
pub struct HeaderFormat {
    pub version: u32,
    pub metadata: HeaderMetadataFormat,
    pub signature: Option<SignatureFormat>,
}

impl HeaderFormat {
    #[cfg(feature = "legacy-bson")]
    fn verify_magic_bytes(header: &[u8], cursor: &mut usize) -> Result<bool, FormatError> {
        if header.len() < *cursor + MAGIC_BYTES.len() {
            return Err(FormatError::InvalidHeader("Header is too short".into()));
        }

        let magic_bytes = &header[*cursor..*cursor + MAGIC_BYTES.len()];
        *cursor += MAGIC_BYTES.len();
        Ok(magic_bytes == MAGIC_BYTES)
    }

    #[cfg(feature = "legacy-bson")]
    fn read_u64(header: &[u8], cursor: &mut usize) -> Result<u64, FormatError> {
        if header.len() < *cursor + 8 {
            return Err(FormatError::InvalidHeader("Header is too short".into()));
        }

        let mut rdr = Cursor::new(&header[*cursor..*cursor + 8]);
        *cursor += 8;
        rdr.read_u64::<LittleEndian>()
            .map_err(|_| FormatError::FailedToDecode(ErrSection::HEADER))
    }

    #[cfg(feature = "legacy-bson")]
    fn read_u32(header: &[u8], cursor: &mut usize) -> Result<u32, FormatError> {
        if header.len() < *cursor + 4 {
            return Err(FormatError::InvalidHeader("Header is too short".into()));
        }

        let mut rdr = Cursor::new(&header[*cursor..*cursor + 4]);
        *cursor += 4;
        rdr.read_u32::<LittleEndian>()
            .map_err(|_| FormatError::FailedToDecode(ErrSection::HEADER))
    }

    #[cfg(feature = "legacy-bson")]
    fn read_length(header: &[u8], cursor: &mut usize) -> Result<usize, FormatError> {
        let length = Self::read_u64(header, cursor)?;
        let length = usize::try_from(length)
            .map_err(|_| FormatError::InvalidHeader("Length exceeds the platform limit".into()))?;

        if length > header.len().saturating_sub(*cursor) {
            return Err(FormatError::InvalidHeader(
                "Length exceeds the header".into(),
            ));
        }

        Ok(length)
    }

    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.version == sare_format::VERSION {
            return self.encode_v4();
        }
        #[cfg(feature = "legacy-bson")]
        {
            if !matches!(self.version, 1 | 2) {
                return Err(sare_format::Error::InvalidPrefix.into());
            }
            let mut header: Vec<u8> = Vec::new();
            header.extend(MAGIC_BYTES);

            let mut header_buffer: Vec<u8> = Vec::new();

            header_buffer.extend(&self.version.to_le_bytes());

            let metadata_bson = self.metadata.encode();
            header_buffer.extend(&(metadata_bson.len() as u64).to_le_bytes());
            header_buffer.extend(metadata_bson);

            if let Some(signature) = &self.signature {
                let signature_bson = signature.encode_bson();
                header_buffer.extend(&(signature_bson.len() as u64).to_le_bytes());
                header_buffer.extend(signature_bson);
            } else {
                header_buffer.extend(&0u64.to_le_bytes());
            }

            header.extend(&(header_buffer.len() as u64).to_le_bytes());
            header.extend(header_buffer);

            Ok(header)
        }
        #[cfg(not(feature = "legacy-bson"))]
        {
            Err(sare_format::Error::InvalidPrefix.into())
        }
    }

    pub fn decode(header: &[u8]) -> Result<Self, FormatError> {
        if sare_format::has_prefix(header) {
            return Self::decode_v4(header);
        }
        #[cfg(feature = "legacy-bson")]
        {
            let mut cursor = 0;

            if !Self::verify_magic_bytes(header, &mut cursor)? {
                return Err(FormatError::FailedToDecode(ErrSection::HEADER));
            }

            let header_length = Self::read_length(header, &mut cursor)?;

            if header_length > MAX_HEADER_LEN || header_length != header.len() - cursor {
                return Err(FormatError::FailedToDecode(ErrSection::HEADER));
            }

            let version = Self::read_u32(header, &mut cursor)?;
            if !matches!(version, 1 | 2) {
                return Err(sare_format::Error::InvalidPrefix.into());
            }
            let metadata_length = Self::read_length(header, &mut cursor)?;

            let metadata_bson = &header[cursor..cursor + metadata_length];
            let metadata = HeaderMetadataFormat::decode(metadata_bson)?;
            cursor += metadata_length;

            let signature_length = Self::read_length(header, &mut cursor)?;

            let signature = if signature_length > 0 {
                let signature_bson = &header[cursor..cursor + signature_length];
                Some(SignatureFormat::decode_bson(signature_bson)?)
            } else {
                None
            };

            if cursor + signature_length != header.len() {
                return Err(FormatError::InvalidHeader(
                    "Trailing bytes in the header".into(),
                ));
            }

            Ok(HeaderFormat {
                version,
                metadata,
                signature,
            })
        }
        #[cfg(not(feature = "legacy-bson"))]
        {
            Err(sare_format::Error::InvalidPrefix.into())
        }
    }

    pub fn peek_header_seek<R: Read + Seek>(reader: &mut R) -> std::io::Result<Vec<u8>> {
        let pos = reader.stream_position()?;
        let header = Self::separate_header(reader);
        reader.seek(SeekFrom::Start(pos))?;
        header
    }

    pub fn separate_header<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
        let mut magic = [0u8; MAGIC_BYTES.len()];
        reader.read_exact(&mut magic)?;
        if sare_format::has_prefix(&magic) {
            let mut bytes = vec![0; sare_format::PREFIX_LENGTH];
            bytes[..magic.len()].copy_from_slice(&magic);
            reader.read_exact(&mut bytes[magic.len()..])?;
            let length = Object::EncryptedFile
                .length(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            bytes.resize(sare_format::PREFIX_LENGTH + length, 0);
            reader.read_exact(&mut bytes[sare_format::PREFIX_LENGTH..])?;
            return Ok(bytes);
        }
        if !cfg!(feature = "legacy-bson") || &magic != MAGIC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid file prefix",
            ));
        }

        let mut len_buf = [0u8; 8];
        reader.read_exact(&mut len_buf)?;
        let header_len = u64::from_le_bytes(len_buf);

        if header_len > MAX_HEADER_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Header length exceeds the maximum allowed size",
            ));
        }

        let mut header_buf = vec![0u8; header_len as usize];
        reader.read_exact(&mut header_buf)?;

        let mut full_header = Vec::with_capacity(magic.len() + len_buf.len() + header_buf.len());
        full_header.extend_from_slice(&magic);
        full_header.extend_from_slice(&len_buf);
        full_header.extend_from_slice(&header_buf);

        Ok(full_header)
    }

    pub fn is_asymmetric(&self) -> bool {
        let metadata = &self.metadata;

        metadata.encryption_metadata.kem_metadata.is_some()
    }

    /// Rebuild the header exactly as it was encoded without the signature,
    /// the signature itself is never covered by the signature
    pub fn rebuild_unsigned_header(header: &[u8]) -> Result<Vec<u8>, FormatError> {
        Self::decode(header)?;
        if sare_format::has_prefix(header) {
            return Self::unsigned_v4(header);
        }
        #[cfg(feature = "legacy-bson")]
        {
            let mut cursor = 0;

            if !Self::verify_magic_bytes(header, &mut cursor)? {
                return Err(FormatError::FailedToDecode(ErrSection::HEADER));
            }

            let _header_length = Self::read_u64(header, &mut cursor)?;
            let _version = Self::read_u32(header, &mut cursor)?;
            let metadata_length = Self::read_length(header, &mut cursor)?;

            let unsigned_buffer_len = 4 + 8 + metadata_length + 8;

            let mut unsigned_header = Vec::with_capacity(cursor + metadata_length + 8);
            unsigned_header.extend_from_slice(&header[..MAGIC_BYTES.len()]);
            unsigned_header.extend_from_slice(&(unsigned_buffer_len as u64).to_le_bytes());
            unsigned_header
                .extend_from_slice(&header[MAGIC_BYTES.len() + 8..cursor + metadata_length]);
            unsigned_header.extend_from_slice(&0u64.to_le_bytes());

            Ok(unsigned_header)
        }
        #[cfg(not(feature = "legacy-bson"))]
        {
            Err(sare_format::Error::InvalidPrefix.into())
        }
    }

    pub fn is_signed(&self) -> bool {
        let metadata = &self.metadata;

        metadata.signature_metadata.is_some()
    }
}

#[cfg(all(test, feature = "legacy-bson"))]
mod tests {
    use super::*;
    use crate::encryption::EncryptionAlgorithm;
    use crate::kdf::PKDFAlgorithm;
    use base64::prelude::*;

    const ENCODED_METADATA: &str = "ygAAAAJlbmNyeXB0aW9uX2FsZ29yaXRobQAKAAAAQUVTMjU2R0NNAARwa2RmX3NhbHQAPQAAABAwAAAAAAAQMQAAAAAAEDIAAAAAABAzAAAAAAAQNAAAAAAAEDUAAAAAABA2AAAAAAAQNwAAAAAAAANwa2RmX2FsZ29yaXRobQAvAAAABFNjcnlwdAAiAAAAEDAACgAAABIxAAgAAAAAAAAAEjIACgAAAAAAAAAAAAJjb21tZW50AA0AAABUZXN0IENvbW1lbnQAAA==";

    const ENCODED_HEADER: &str = "U0FSRUNSWVBU3gAAAAAAAAABAAAAygAAAAAAAADKAAAAAmVuY3J5cHRpb25fYWxnb3JpdGhtAAoAAABBRVMyNTZHQ00ABHBrZGZfc2FsdAA9AAAAEDAAAAAAABAxAAAAAAAQMgAAAAAAEDMAAAAAABA0AAAAAAAQNQAAAAAAEDYAAAAAABA3AAAAAAAAA3BrZGZfYWxnb3JpdGhtAC8AAAAEU2NyeXB0ACIAAAAQMAAKAAAAEjEACAAAAAAAAAASMgAKAAAAAAAAAAAAAmNvbW1lbnQADQAAAFRlc3QgQ29tbWVudAAAAAAAAAAAAAA=";

    #[test]
    fn metadata_format_encode() {
        let pkdf_metadata = PKDFMetadataFormat {
            pkdf_salt: vec![0, 0, 0, 0, 0, 0, 0, 0],
            pkdf_algorithm: PKDFAlgorithm::Scrypt(10, 8, 10),
        };

        let encryption_metadata = EncryptionMetadataFormat {
            encryption_algorithm: EncryptionAlgorithm::AES256GCM,
            nonce: None,
            pkdf_metadata: Some(pkdf_metadata),
            kem_metadata: None,
        };

        let metadata = HeaderMetadataFormat {
            signature_metadata: None,
            encryption_metadata,
            comment: Some("Test Comment".to_string()),
        };

        assert_eq!(ENCODED_METADATA, &BASE64_STANDARD.encode(metadata.encode()));
    }

    #[test]
    fn header_format_encode() {
        let header = HeaderFormat {
            version: 1,
            metadata: HeaderMetadataFormat::decode(
                &BASE64_STANDARD.decode(ENCODED_METADATA).unwrap(),
            )
            .unwrap(),
            signature: None,
        };

        assert_eq!(
            ENCODED_HEADER,
            BASE64_STANDARD.encode(header.encode().unwrap())
        );
    }

    #[test]
    fn header_format_decode() {
        let expected_header = HeaderFormat {
            version: 1,
            metadata: HeaderMetadataFormat::decode(
                &BASE64_STANDARD.decode(ENCODED_METADATA).unwrap(),
            )
            .unwrap(),
            signature: None,
        };

        let decoded_header =
            HeaderFormat::decode(&BASE64_STANDARD.decode(ENCODED_HEADER).unwrap()).unwrap();

        assert_eq!(
            expected_header.encode().unwrap(),
            decoded_header.encode().unwrap()
        );
    }
}
