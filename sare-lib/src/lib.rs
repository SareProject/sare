pub mod certificate;
pub mod encryption;
pub mod keys;
pub mod signing;

pub use sare_core::CoreErrorKind;
pub use sare_core::format;

use sare_core::format::error::*;
use std::fmt::{self};
use std::io::Error as IoError;

use sare_core::{
    encryption::error::EncryptionError, hybrid_kem::error::HybridKEMError,
    hybrid_sign::error::HybridSignError, kdf::error::KDFError,
};

pub const SARE_VERSION: u32 = sare_core::format::wire::VERSION;

pub const MAX_IMPORT_BYTES: usize = if cfg!(feature = "legacy-bson") {
    1024 * 1024
} else {
    128 * 1024
};

pub fn read_object(input: impl std::io::Read) -> Result<Vec<u8>, SareError> {
    use std::io::Read;
    let mut bytes = Vec::new();
    input
        .take(MAX_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(SareError::Unexpected("Object exceeds import limit".into()));
    }
    Ok(bytes)
}

#[derive(Debug)]
pub enum SareError {
    IoError(String),
    CoreError(CoreErrorKind),
    Unexpected(String),
}

impl From<IoError> for SareError {
    fn from(err: IoError) -> Self {
        SareError::IoError(err.to_string())
    }
}

impl From<FormatError> for SareError {
    fn from(err: FormatError) -> Self {
        SareError::CoreError(CoreErrorKind::Format(err))
    }
}

impl From<EncryptionError> for SareError {
    fn from(err: EncryptionError) -> Self {
        SareError::CoreError(CoreErrorKind::Encryption(err))
    }
}

impl From<KDFError> for SareError {
    fn from(err: KDFError) -> Self {
        SareError::CoreError(CoreErrorKind::KDF(err))
    }
}

impl From<HybridKEMError> for SareError {
    fn from(err: HybridKEMError) -> Self {
        SareError::CoreError(CoreErrorKind::HybridKEM(err))
    }
}

impl From<HybridSignError> for SareError {
    fn from(err: HybridSignError) -> Self {
        SareError::CoreError(CoreErrorKind::HybridSign(err))
    }
}

impl fmt::Display for SareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SareError::IoError(err) => write!(f, "IO Error: {}", err),
            SareError::CoreError(err) => write!(f, "Core Error: {}", err),
            SareError::Unexpected(err) => write!(f, "Unexpected Error: {}", err),
        }
    }
}
