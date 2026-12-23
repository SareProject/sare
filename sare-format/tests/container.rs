use sare_format::{Field::*, Fields, Object};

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
