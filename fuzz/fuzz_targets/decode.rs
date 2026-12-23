#![no_main]

use libfuzzer_sys::fuzz_target;
use sare_core::format::header::HeaderFormat;
use sare_core::format::wire::Object;

fuzz_target!(|data: &[u8]| {
    for kind in [
        Object::SigningKey,
        Object::EncryptionKey,
        Object::FullChain,
        Object::DetachedSignature,
        Object::AttachedSignature,
        Object::Certificate,
        Object::MasterKey,
        Object::EncryptedFile,
    ] {
        if let Ok(fields) = kind.decode(data) {
            assert_eq!(kind.encode(fields.as_slice()).unwrap(), data);
        }
    }
    if let Ok(header) = HeaderFormat::decode(data) {
        assert_eq!(header.encode().unwrap(), data);
    }
});
