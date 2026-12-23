#![forbid(unsafe_code)]

use minicbor::{Decoder, Encoder};
use std::fmt;

pub const VERSION: u32 = 4;
pub const MAX_LENGTH: usize = 65536;
pub const PREFIX_LENGTH: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Object {
    SigningKey = 1,
    EncryptionKey = 2,
    FullChain = 3,
    DetachedSignature = 4,
    AttachedSignature = 5,
    Certificate = 6,
    MasterKey = 7,
    EncryptedFile = 8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPrefix,
    InvalidLength,
    InvalidField,
    NonCanonical,
    TrailingBytes,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Invalid SARE v4 data: {self:?}")
    }
}

impl std::error::Error for Error {}

impl From<minicbor::decode::Error> for Error {
    fn from(_: minicbor::decode::Error) -> Self {
        Self::InvalidField
    }
}

impl From<minicbor::encode::Error<std::convert::Infallible>> for Error {
    fn from(_: minicbor::encode::Error<std::convert::Infallible>) -> Self {
        Self::InvalidLength
    }
}

pub fn has_prefix(input: &[u8]) -> bool {
    input.starts_with(b"SARE\0")
}

impl Object {
    pub fn matches(self, input: &[u8]) -> bool {
        input.starts_with(&self.magic())
    }

    fn magic(self) -> [u8; 8] {
        [b'S', b'A', b'R', b'E', 0, VERSION as u8, self as u8, b'\n']
    }

    pub fn length(self, prefix: &[u8]) -> Result<usize, Error> {
        let (magic, length) = prefix.split_at_checked(8).ok_or(Error::InvalidPrefix)?;
        if magic != self.magic() {
            return Err(Error::InvalidPrefix);
        }
        let length = u32::from_le_bytes(length.try_into().map_err(|_| Error::InvalidLength)?);
        if !(1..=MAX_LENGTH as u32).contains(&length) {
            return Err(Error::InvalidLength);
        }
        Ok(length as usize)
    }

    pub fn encode(self, fields: &[Field<'_>]) -> Result<Vec<u8>, Error> {
        let body = encode(fields)?;
        let mut output = Vec::with_capacity(PREFIX_LENGTH + body.len());
        output.extend(self.magic());
        let length = u32::try_from(body.len()).map_err(|_| Error::InvalidLength)?;
        output.extend(length.to_le_bytes());
        output.extend(body);
        Ok(output)
    }

    pub fn split(self, input: &[u8]) -> Result<(Fields<'_>, &[u8]), Error> {
        let (prefix, data) = input
            .split_at_checked(PREFIX_LENGTH)
            .ok_or(Error::InvalidPrefix)?;
        let (body, tail) = data
            .split_at_checked(self.length(prefix)?)
            .ok_or(Error::InvalidLength)?;
        Ok((Fields::decode(body)?, tail))
    }

    pub fn decode(self, input: &[u8]) -> Result<Fields<'_>, Error> {
        let (fields, tail) = self.split(input)?;
        if !tail.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(fields)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Field<'a> {
    Number(u8, u64),
    Bytes(u8, &'a [u8]),
    Text(u8, &'a str),
}

impl Field<'_> {
    fn key(&self) -> u8 {
        match self {
            Self::Number(key, _) | Self::Bytes(key, _) | Self::Text(key, _) => *key,
        }
    }
}

pub fn encode(fields: &[Field<'_>]) -> Result<Vec<u8>, Error> {
    if !(1..=32).contains(&fields.len()) {
        return Err(Error::InvalidLength);
    }
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(fields.len() as u64)?;
    let mut previous = 0;
    for field in fields {
        if field.key() <= previous {
            return Err(Error::NonCanonical);
        }
        previous = field.key();
        encoder.u8(previous)?;
        match field {
            Field::Number(_, value) => encoder.u64(*value)?,
            Field::Bytes(_, bytes) if bytes.len() <= MAX_LENGTH => encoder.bytes(bytes)?,
            Field::Text(_, text) if text.len() <= 256 => encoder.str(text)?,
            _ => return Err(Error::InvalidLength),
        };
        if encoder.writer().len() > MAX_LENGTH {
            return Err(Error::InvalidLength);
        }
    }
    Ok(encoder.into_writer())
}

#[derive(Debug)]
pub struct Fields<'a>(Vec<Field<'a>>);

impl<'a> Fields<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        use minicbor::data::Type;
        if !(1..=MAX_LENGTH).contains(&input.len()) {
            return Err(Error::InvalidLength);
        }
        let mut decoder = Decoder::new(input);
        let count = decoder
            .map()?
            .filter(|n| (1..=32).contains(n))
            .ok_or(Error::InvalidLength)?;
        let mut fields = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let key = decoder.u8()?;
            fields.push(match decoder.datatype()? {
                Type::Bytes => Field::Bytes(key, decoder.bytes()?),
                Type::String => Field::Text(key, decoder.str()?),
                Type::U8 | Type::U16 | Type::U32 | Type::U64 => Field::Number(key, decoder.u64()?),
                _ => return Err(Error::InvalidField),
            });
        }
        if decoder.position() != input.len() {
            return Err(Error::TrailingBytes);
        }
        if encode(&fields)? != input {
            return Err(Error::NonCanonical);
        }
        Ok(Self(fields))
    }

    pub fn as_slice(&self) -> &[Field<'a>] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{Field::*, Fields, Object};

    #[test]
    fn canonical_container_has_exact_bytes() {
        let bytes = Object::SigningKey
            .encode(&[Number(1, 1), Bytes(2, b"x")])
            .unwrap();
        assert_eq!(bytes, b"SARE\0\x04\x01\n\x06\0\0\0\xa2\x01\x01\x02\x41x");
        assert!(Object::SigningKey.decode(&bytes).is_ok());
        assert!(Object::EncryptionKey.decode(&bytes).is_err());
        for end in 0..bytes.len() {
            assert!(Object::SigningKey.decode(&bytes[..end]).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Object::SigningKey.decode(&trailing).is_err());
    }

    #[test]
    fn reject_ambiguous_and_unbounded_maps() {
        for bytes in [
            &b"\xa1\x01\x18\x01"[..],
            b"\xa1\x01\x58\x01x",
            b"\xa2\x01\x00\x01\x01",
            b"\xa2\x02\x00\x01\x01",
            b"\xbf\x01\x01\xff",
            b"\xa1\x01\x01\x00",
            b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\xa1\x01\x5b\xff\xff\xff\xff\xff\xff\xff\xff",
        ] {
            assert!(Fields::decode(bytes).is_err());
        }
    }
}
