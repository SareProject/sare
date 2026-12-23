use std::io::Cursor;

use sare_core::{
    bson,
    format::{EncodablePublic, certificate::*, keys::*, signature::*},
};
use sare_lib::{
    certificate::Certificate,
    keys::{HybridKEMAlgorithm, HybridSignAlgorithm, MasterKey, SharedPublicKey},
    signing::Signing,
};

fn key() -> MasterKey {
    MasterKey::generate(
        HybridKEMAlgorithm::default(),
        "ED25519_FALCON512".parse::<HybridSignAlgorithm>().unwrap(),
    )
}
fn issuer() -> Issuer {
    Issuer::new("Issuer".into(), "issuer@example.com".into())
}
fn export(certificate: &Certificate) -> Vec<u8> {
    let mut bytes = Vec::new();
    certificate.export(&mut bytes).unwrap();
    bytes
}
fn document(data: &[u8]) -> bson::Document {
    bson::de::deserialize_from_slice(data).unwrap()
}
fn encode(document: &bson::Document) -> Vec<u8> {
    bson::ser::serialize_to_vec(document).unwrap()
}

#[test]
fn public_keys_are_small_binary_versioned_and_keep_legacy_fingerprints() {
    let master = key();
    let fullchain = master.get_fullchain_public_key();
    let legacy = bson::ser::serialize_to_vec(&fullchain).unwrap();
    let binary = fullchain.encode().unwrap();
    let decoded = FullChainPublicKeyFormat::decode(&binary).unwrap();
    assert_eq!(
        decoded.calculate_fingerprint(),
        fullchain.calculate_fingerprint()
    );
    let compact = fullchain.encode_bson();
    assert!(binary.len() < compact.len());
    let wire = document(&compact);
    assert_eq!(
        wire.get_i64("format_version")
            .unwrap_or_else(|_| i64::from(wire.get_i32("format_version").unwrap())),
        3
    );
    assert_eq!(
        wire.get_document("signing")
            .unwrap()
            .get_binary_generic("pq_key")
            .unwrap()
            .len(),
        897
    );
    assert_eq!(
        wire.get_document("encryption")
            .unwrap()
            .get_binary_generic("pq_key")
            .unwrap()
            .len(),
        1184
    );
    assert!(compact.len() < 2600);
    let pem = fullchain.encode_pem();
    assert!(pem.len() < 3700);
    assert!(legacy.len() > compact.len() * 6);
    for bytes in [&legacy, &compact] {
        let decoded = FullChainPublicKeyFormat::decode_bson(bytes).unwrap();
        assert_eq!(
            decoded.calculate_fingerprint(),
            fullchain.calculate_fingerprint()
        );
    }
    let signing = &fullchain.signature_public_key;
    let encryption = &fullchain.encryption_public_key;
    for bytes in [
        bson::ser::serialize_to_vec(signing).unwrap(),
        signing.encode_bson(),
    ] {
        assert_eq!(
            SignaturePublicKeyFormat::decode_bson(&bytes)
                .unwrap()
                .pq_public_key,
            signing.pq_public_key
        );
    }
    for bytes in [
        bson::ser::serialize_to_vec(encryption).unwrap(),
        encryption.encode_bson(),
    ] {
        assert_eq!(
            EncryptionPublicKeyFormat::decode_bson(&bytes)
                .unwrap()
                .kem_public_key,
            encryption.kem_public_key
        );
    }
    println!(
        "Falcon/ML-KEM public key: {} BSON bytes, {} PEM bytes (legacy BSON {})",
        compact.len(),
        pem.len(),
        legacy.len()
    );
}

#[test]
fn compact_keys_reject_unknown_versions_and_malformed_content() {
    let master = key();
    let fullchain = master.get_fullchain_public_key();
    for version in [
        bson::Bson::Int32(2),
        bson::Bson::Int32(4),
        bson::Bson::String("3".into()),
    ] {
        let mut bad = document(&fullchain.encode_bson());
        bad.insert("format_version", version);
        assert!(FullChainPublicKeyFormat::decode_bson(&encode(&bad)).is_err());
    }
    let mut bad = document(&fullchain.encode_bson());
    bad.remove("signing");
    assert!(FullChainPublicKeyFormat::decode_bson(&encode(&bad)).is_err());
    let mut bad = document(&fullchain.encode_bson());
    bad.insert("unexpected", true);
    assert!(FullChainPublicKeyFormat::decode_bson(&encode(&bad)).is_err());
}

#[test]
fn certificates_are_separate_compact_and_deduplicate_signer_keys() {
    let signer = key();
    let subject = key();
    let certificate =
        Certificate::new_validation(signer.clone(), &subject, Some(200), &issuer()).unwrap();
    let mut shared = SharedPublicKey::new(subject.get_fullchain_public_key(), None);
    shared
        .attach_validation_certificate(certificate.clone())
        .unwrap();
    let mut public_pem = Vec::new();
    shared.export_armored(&mut public_pem).unwrap();
    assert_eq!(sare_core::pem::parse_many(&public_pem).unwrap().len(), 1);
    assert!(
        SharedPublicKey::from_pem(String::from_utf8(public_pem).unwrap())
            .unwrap()
            .validation_certificate
            .is_none()
    );

    let pem = export(&certificate);
    let block = sare_core::pem::parse(&pem).unwrap();
    let wire = document(block.contents());
    assert!(wire.get("ec_public_key").is_none());
    assert!(wire.get("pq_public_key").is_none());
    assert!(wire.get("fullchain_fingerprint").is_none());
    assert!(
        wire.get_document("signatures")
            .unwrap()
            .get_binary_generic("pq")
            .is_ok()
    );
    let payload = document(wire.get_binary_generic("payload").unwrap());
    assert_eq!(
        payload
            .get_binary_generic("subject_fingerprint")
            .unwrap()
            .len(),
        32
    );
    assert!(pem.len() < 5500);
    let imported = Certificate::import(Cursor::new(&pem)).unwrap();
    assert!(
        imported
            .verify_with_issuer(&signer.get_signing_public_key(), 100)
            .unwrap()
    );
    assert!(
        !imported
            .verify_with_issuer(&signer.get_signing_public_key(), 201)
            .unwrap()
    );
    assert!(
        !imported
            .verify_with_issuer(&subject.get_signing_public_key(), 100)
            .unwrap()
    );
    println!(
        "Separate Falcon validation certificate: {} PEM bytes",
        pem.len()
    );
}

#[test]
fn certificate_authentication_covers_payload_issuer_keys_and_version() {
    let signer = key();
    let subject = key();
    let cert = Certificate::new_validation(signer.clone(), &subject, Some(200), &issuer()).unwrap();
    let encoded = export(&cert);
    let pem = sare_core::pem::parse(&encoded).unwrap();
    let baseline = document(pem.contents());

    let mut bad = baseline.clone();
    bad.insert("format_version", 4);
    assert!(Certificate::decode_bson(&encode(&bad)).is_err());
    let mut bad = baseline.clone();
    let mut payload = document(bad.get_binary_generic("payload").unwrap());
    payload.insert("expires_at", 300i64);
    bad.insert(
        "payload",
        bson::Binary {
            subtype: bson::spec::BinarySubtype::Generic,
            bytes: encode(&payload),
        },
    );
    let changed = Certificate::decode_bson(&encode(&bad)).unwrap();
    assert!(
        !changed
            .verify_with_issuer(&signer.get_signing_public_key(), 100)
            .unwrap()
    );

    let mut bad = baseline.clone();
    let other = key().get_fullchain_public_key();
    let mut wire = document(&other.encode_bson());
    // Preserve the signing keys but replace the encryption keys. The signer
    // fingerprint in the authenticated transcript must detect this substitution.
    wire.insert(
        "signing",
        baseline
            .get_document("signer_public_key")
            .unwrap()
            .get_document("signing")
            .unwrap()
            .clone(),
    );
    bad.insert("signer_public_key", wire);
    assert!(
        !Certificate::decode_bson(&encode(&bad))
            .unwrap()
            .verify()
            .unwrap()
    );

    let mut mutated = cert.clone();
    mutated.certificate.expiry_date = Some(999);
    assert!(
        !mutated
            .verify_with_issuer(&signer.get_signing_public_key(), 201)
            .unwrap()
    );
    mutated = cert.clone();
    mutated.signature.signature.pq_signature[0] ^= 1;
    assert!(!mutated.verify().unwrap());
    let mut wrong_subject = SharedPublicKey::new(signer.get_fullchain_public_key(), None);
    assert!(wrong_subject.attach_validation_certificate(cert).is_err());
}

#[test]
fn legacy_v2_certificates_and_bundles_still_verify_without_rewriting_them() {
    let signer = key();
    let subject = key();
    let data = CertificateFormat {
        issuer: issuer(),
        expiry_date: Some(200),
        certificate_type: CertificateType::Validation(ValidationCertificateFormat {
            fullchain_public_key_fingerprint: subject.get_fullchain_public_fingerprint(),
        }),
    };
    let mut signature = Signing::new(signer.clone())
        .sign_attached(&data.encode_bson())
        .unwrap();
    signature.version = 2;
    let legacy_pem = sare_core::pem::encode(&sare_core::pem::Pem::new(
        VALIDATION_PEM_TAG,
        signature.encode_with_magic_byte(),
    ));
    let imported = Certificate::import(Cursor::new(&legacy_pem)).unwrap();
    assert!(
        imported
            .verify_with_issuer(&signer.get_signing_public_key(), 100)
            .unwrap()
    );
    let legacy_key = bson::ser::serialize_to_vec(&subject.get_fullchain_public_key()).unwrap();
    let bundle = sare_core::pem::encode(&sare_core::pem::Pem::new(
        FULLCHAIN_PUBLIC_KEY_PEM_TAG,
        legacy_key,
    )) + &legacy_pem;
    let shared = SharedPublicKey::from_pem(bundle).unwrap();
    assert!(shared.validation_certificate.unwrap().verify().unwrap());
    let mut unbound = signature;
    unbound.version = 1;
    unbound.signature.fullchain_public_key = None;
    let cert = Certificate::decode_bson(&unbound.encode_with_magic_byte()).unwrap();
    assert!(cert.verify().is_err());
}

#[test]
fn malformed_certificates_fail_without_panicking_and_protocols_do_not_mix() {
    for bytes in [&b""[..], &b"not BSON"[..], &b"\x05\x00\x00\x00\x00"[..]] {
        assert!(Certificate::decode_bson(bytes).is_err());
        assert!(CertificateFormat::decode_bson(bytes).is_err());
    }
    let signer = key();
    let certificate = Certificate::new_revocation(
        signer.clone(),
        100,
        issuer(),
        RevocationReason::NoReasonSpecified,
    )
    .unwrap();
    assert!(certificate.verify().unwrap());
    let pem = sare_core::pem::parse(export(&certificate)).unwrap();
    assert!(SignatureHeaderFormat::decode_with_magic_byte(pem.contents()).is_err());
    let mistagged = sare_core::pem::encode(&sare_core::pem::Pem::new(
        VALIDATION_PEM_TAG,
        pem.contents(),
    ));
    assert!(Certificate::import(Cursor::new(mistagged)).is_err());
    let general = Signing::new(signer).sign_detached(b"message").unwrap();
    assert!(Certificate::decode_bson(&general.encode_with_magic_byte()).is_err());
}

#[test]
fn compact_signatures_preserve_identity_and_read_legacy_files() {
    let master = key();
    let public = master.get_signing_public_key();
    let signer = Signing::new(master);
    let message = b"message";
    let mut detached = signer.sign_detached(message).unwrap();
    let binary = detached.try_encode_with_magic_byte().unwrap();
    detached.version = 3;
    let compact = detached.try_encode_with_magic_byte().unwrap();
    assert!(binary.len() < compact.len());
    assert_eq!(&compact[..12], b"SARESIGN\x03\0\0\0");
    let wire = document(&compact[12..]);
    assert_eq!(wire.len(), 2);
    assert!(wire.get_document("signer_public_key").is_ok());
    let signatures = wire.get_document("signatures").unwrap();
    assert_eq!(signatures.get_binary_generic("pq").unwrap().len(), 666);
    assert_eq!(
        signatures.get_binary_generic("classical").unwrap().len(),
        64
    );

    detached.version = 2;
    let legacy = detached.encode_with_magic_byte();
    assert!(compact.len() * 10 < legacy.len());
    for bytes in [&binary, &compact, &legacy] {
        let decoded = SignatureHeaderFormat::decode_with_magic_byte(bytes).unwrap();
        assert!(Signing::verify_with_public_keys(&decoded, message, &public).unwrap());
        assert!(!Signing::verify_detached(&decoded, b"changed").unwrap());
    }

    for message in [b"".as_slice(), b"\0\xffbinary", &[42; 70000]] {
        let attached = signer
            .sign_attached(message)
            .unwrap()
            .encode_with_magic_byte();
        let decoded = SignatureHeaderFormat::decode_with_magic_byte(&attached).unwrap();
        assert_eq!(decoded.signature.message.as_deref(), Some(message));
        assert!(Signing::verify_attached(&decoded).unwrap());
        assert!(
            SignatureHeaderFormat::decode_with_magic_byte(&attached[..attached.len() - 1]).is_err()
        );
    }
}

#[test]
fn compact_signatures_reject_invalid_versions_and_conflicting_identity() {
    let mut signed = Signing::new(key()).sign_detached(b"test").unwrap();
    let mut bytes = signed.encode_with_magic_byte();
    for version in [0, 2, 5] {
        bytes[5] = version;
        assert!(SignatureHeaderFormat::decode_with_magic_byte(&bytes).is_err());
    }
    signed.signature.fullchain_fingerprint[0] ^= 1;
    assert!(signed.try_encode_with_magic_byte().is_err());
}
