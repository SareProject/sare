//! Unversioned, array-based public-key BSON compatibility.
//!
//! The shared key structs retain their legacy Serde representation because v2
//! general signatures still embed them directly. New public exports use v3.

use serde::de::DeserializeOwned;

use crate::format::error::FormatError;

pub(super) fn decode<T: DeserializeOwned>(data: &[u8]) -> Result<T, FormatError> {
    Ok(bson::de::deserialize_from_slice(data)?)
}
