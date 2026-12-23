#[cfg(feature = "legacy-bson")]
use secrecy::SecretBox;
use secrecy::SecretString;

pub mod certificate;
#[cfg(feature = "legacy-bson")]
pub mod compact;
pub mod encryption;
pub mod error;
pub mod header;
pub mod keys;
pub mod signature;
pub mod v4;
pub use sare_format as wire;

use error::*;

pub trait EncodablePublic {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> Vec<u8>;
    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_data: &[u8]) -> Result<Self, FormatError>
    where
        Self: Sized;
    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> String;
    fn decode_pem(pem_data: &str) -> Result<Self, FormatError>
    where
        Self: Sized;
}

pub trait EncodableSecret {
    #[cfg(feature = "legacy-bson")]
    fn encode_bson(&self) -> SecretBox<[u8]>;
    #[cfg(feature = "legacy-bson")]
    fn decode_bson(bson_data: &SecretBox<[u8]>) -> Result<Self, FormatError>
    where
        Self: Sized;
    #[cfg(feature = "legacy-bson")]
    fn encode_pem(&self) -> SecretString;
    fn decode_pem(pem_data: SecretString) -> Result<Self, FormatError>
    where
        Self: Sized;
}
