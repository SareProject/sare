use std::io::Cursor;

use sare_lib::{
    certificate::Certificate,
    encryption::{Decryptor, Encryptor},
    format::certificate::Issuer,
    keys::{HybridKEMAlgorithm, HybridSignAlgorithm, MasterKey, SharedPublicKey},
};
use secrecy::SecretBox;

/// The tests exercise the streaming and framing logic, not the KDF strength,
/// so the key derivation runs with cheap scrypt parameters
const TEST_PKDF_PARAMS: sare_lib::keys::PKDFAlgorithm =
    sare_lib::keys::PKDFAlgorithm::Scrypt(10, 8, 1);

fn generate_masterkey() -> MasterKey {
    MasterKey::generate(
        HybridKEMAlgorithm::default(),
        HybridSignAlgorithm::default(),
    )
}

#[test]
fn default_v4_password_key_matches_argon2id_reference() {
    use sare_core::kdf::PKDF;
    use sare_lib::keys::{PKDFMetadataFormat, RECOMMENDED_PKDF_PARAMS};
    use secrecy::ExposeSecret;
    let metadata = PKDFMetadataFormat {
        pkdf_algorithm: RECOMMENDED_PKDF_PARAMS,
        pkdf_salt: (0..16).collect(),
    };
    let decoded = PKDFMetadataFormat::decode(&metadata.encode().unwrap()).unwrap();
    let password = SecretBox::new(b"sare test password".to_vec().into());
    let key = PKDF::new(&password, decoded.pkdf_salt, decoded.pkdf_algorithm)
        .derive_key(32)
        .unwrap();
    assert_eq!(
        key.expose_secret(),
        &[
            249, 198, 249, 164, 158, 177, 134, 129, 134, 118, 123, 214, 90, 169, 147, 78, 27, 119,
            92, 30, 43, 128, 139, 184, 254, 17, 13, 62, 26, 48, 63, 201
        ]
    );
}

#[test]
fn bounded_import_stops_before_reading_the_entire_stream() {
    let mut input = Cursor::new(vec![0; sare_lib::MAX_IMPORT_BYTES * 2]);
    assert!(sare_lib::read_object(&mut input).is_err());
    assert_eq!(input.position(), sare_lib::MAX_IMPORT_BYTES as u64 + 1);
}

#[test]
fn duplicate_public_keys_are_rejected() {
    let key = shared_public_key(&generate_masterkey());
    let mut bytes = Vec::new();
    key.export_armored(&mut bytes).unwrap();
    key.export_armored(&mut bytes).unwrap();
    assert!(SharedPublicKey::import(&bytes).is_err());
}

fn shared_public_key(masterkey: &MasterKey) -> SharedPublicKey {
    let mut buffer = Cursor::new(Vec::new());
    masterkey.export_public(&mut buffer).unwrap();
    SharedPublicKey::import(buffer.get_ref()).unwrap()
}

/// SARE-01 and SARE-02: a file encrypted for a recipient must decrypt
/// back into the exact plaintext on the recipient side
#[test]
fn asymmetric_roundtrip() {
    let sender = generate_masterkey();
    let recipient = generate_masterkey();
    let recipient_public = shared_public_key(&recipient);

    let plaintext: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();

    let mut encrypted = Cursor::new(Vec::new());
    Encryptor::new(sender)
        .encrypt_with_recipient(
            Cursor::new(plaintext.clone()),
            &mut encrypted,
            &recipient_public,
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();

    let encrypted_bytes = encrypted.into_inner();

    // The payload is no longer an empty AEAD tag over nothing
    assert!(
        encrypted_bytes.len() > plaintext.len(),
        "the encrypted file must carry the whole plaintext"
    );

    let mut decrypted = Cursor::new(Vec::new());
    Decryptor::new(recipient)
        .decrypt_with_recipient(Cursor::new(encrypted_bytes.clone()), &mut decrypted)
        .unwrap();

    assert_eq!(plaintext, decrypted.into_inner());
}

#[test]
fn unsupported_algorithms_do_not_fall_back_to_defaults() {
    assert!("X25519_KYBER768".parse::<HybridKEMAlgorithm>().is_err());
    for name in ["ED25519_DILITHIUM3", "ED25519_SHRINCS"] {
        assert!(name.parse::<HybridSignAlgorithm>().is_err());
    }
}

#[test]
fn kem_selection_defaults_to_mlkem() {
    use sare_lib::keys::KEMAlgorithm;

    assert_eq!(
        HybridKEMAlgorithm::default().kem_algorithm,
        KEMAlgorithm::MLKEM768
    );
    assert_eq!(
        "x25519_mlkem768"
            .parse::<HybridKEMAlgorithm>()
            .unwrap()
            .kem_algorithm,
        KEMAlgorithm::MLKEM768
    );
}

#[test]
fn mlkem_keys_survive_export_and_recipient_roundtrip() {
    use sare_lib::keys::KEMAlgorithm;

    let sender = MasterKey::generate(
        HybridKEMAlgorithm::default(),
        HybridSignAlgorithm::default(),
    );
    let recipient = MasterKey::generate(
        HybridKEMAlgorithm::default(),
        HybridSignAlgorithm::default(),
    );
    let mut exported = Vec::new();
    recipient.export(None, &mut exported).unwrap();
    let decoded = MasterKey::decode_pem(Cursor::new(exported)).unwrap();
    assert_eq!(decoded.kem_algorithm, KEMAlgorithm::MLKEM768);
    let imported = MasterKey::import(decoded, None).unwrap();
    assert_eq!(
        recipient.get_fullchain_public_fingerprint(),
        imported.get_fullchain_public_fingerprint()
    );
    assert_eq!(
        imported.get_encryption_public_key().kem_algorithm,
        KEMAlgorithm::MLKEM768
    );

    let plaintext = b"recipient contents";
    let mut encrypted = Vec::new();
    Encryptor::new(sender)
        .encrypt_with_recipient(
            Cursor::new(&plaintext[..]),
            &mut encrypted,
            &shared_public_key(&recipient),
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();
    let mut output = Vec::new();
    Decryptor::new(imported)
        .decrypt_with_recipient(Cursor::new(encrypted), &mut output)
        .unwrap();
    assert_eq!(output, plaintext);
}

#[test]
fn signature_selection_defaults_to_fndsa_and_retains_previous_algorithms() {
    use sare_lib::keys::PQAlgorithm;

    for (name, expected) in [
        (None, PQAlgorithm::FNDSA512),
        (Some("ed25519_fndsa512"), PQAlgorithm::FNDSA512),
        (Some("ed25519_mldsa65"), PQAlgorithm::MLDSA65),
        (Some("ED25519_SLHDSASHA2128F"), PQAlgorithm::SLHDSASHA2128F),
        (Some("ed25519_falcon512"), PQAlgorithm::Falcon512),
    ] {
        let algorithm = name
            .map(|name| name.parse::<HybridSignAlgorithm>().unwrap())
            .unwrap_or_default();
        let masterkey = MasterKey::generate(HybridKEMAlgorithm::default(), algorithm);
        assert_eq!(masterkey.get_signing_public_key().pq_algorithm, expected);
    }
}

#[test]
fn signing_keys_preserve_identity_and_verify_signatures() {
    use sare_lib::{keys::PQAlgorithm, signing::Signing};

    for (name, expected) in [
        ("ED25519_MLDSA65", PQAlgorithm::MLDSA65),
        ("ED25519_FNDSA512", PQAlgorithm::FNDSA512),
        ("ED25519_SLHDSASHA2128F", PQAlgorithm::SLHDSASHA2128F),
        ("ED25519_FALCON512", PQAlgorithm::Falcon512),
    ] {
        let original = MasterKey::generate(
            HybridKEMAlgorithm::default(),
            name.parse::<HybridSignAlgorithm>().unwrap(),
        );
        let mut exported = Vec::new();
        original.export(None, &mut exported).unwrap();
        let decoded = MasterKey::decode_pem(Cursor::new(exported)).unwrap();
        assert_eq!(decoded.pq_algorithm, expected);
        let imported = MasterKey::import(decoded, None).unwrap();
        assert_eq!(
            original.get_fullchain_public_fingerprint(),
            imported.get_fullchain_public_fingerprint()
        );
        assert_eq!(
            shared_public_key(&imported)
                .fullchain_public_key
                .signature_public_key
                .pq_algorithm,
            expected
        );
        let issuer_public = imported.get_signing_public_key();
        let signer = Signing::new(imported);
        let message = b"signature compatibility";
        let detached = signer.sign_detached(message).unwrap();
        assert_eq!(
            detached
                .signature
                .signature_metadata
                .as_ref()
                .unwrap()
                .pq_algorithm,
            expected
        );
        let encoded = detached.encode_with_magic_byte();
        let decoded =
            sare_lib::format::signature::SignatureHeaderFormat::decode_with_magic_byte(&encoded)
                .unwrap();
        assert!(Signing::verify_with_public_keys(&decoded, message, &issuer_public).unwrap());
        assert!(!Signing::verify_detached(&decoded, b"changed message").unwrap());
        let attached = signer.sign_attached(message).unwrap();
        assert!(Signing::verify_attached(&attached).unwrap());

        let mut relabeled = detached;
        relabeled
            .signature
            .signature_metadata
            .as_mut()
            .unwrap()
            .pq_algorithm = if expected == PQAlgorithm::MLDSA65 {
            PQAlgorithm::SLHDSASHA2128F
        } else {
            PQAlgorithm::MLDSA65
        };
        assert!(!Signing::verify_detached(&relabeled, message).unwrap());
    }
}

#[test]
fn all_signers_support_certificates_and_encrypted_files() {
    use sare_lib::format::certificate::RevocationReason;

    let mut keys = Vec::new();
    for signing in [
        "ED25519_FNDSA512",
        "ED25519_MLDSA65",
        "ED25519_SLHDSASHA2128F",
        "ED25519_FALCON512",
    ] {
        keys.push(MasterKey::generate(
            HybridKEMAlgorithm::default(),
            signing.parse::<HybridSignAlgorithm>().unwrap(),
        ));
    }
    let issuer = Issuer::new("Issuer".into(), "issuer@example.com".into());
    for sender in &keys {
        let issuer_public = sender.get_signing_public_key();
        let revocation = Certificate::new_revocation(
            sender.clone(),
            100,
            issuer.clone(),
            RevocationReason::NoReasonSpecified,
        )
        .unwrap();
        assert!(revocation.verify_with_issuer(&issuer_public, 100).unwrap());
        for recipient in &keys {
            let plaintext = b"mixed signing and encryption algorithms";
            let mut encrypted = Vec::new();
            Encryptor::new(sender.clone())
                .encrypt_with_recipient(
                    Cursor::new(plaintext),
                    &mut encrypted,
                    &shared_public_key(recipient),
                    sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
                )
                .unwrap();
            let mut output = Vec::new();
            let signature = Decryptor::new(recipient.clone())
                .decrypt_with_recipient(Cursor::new(encrypted), &mut output)
                .unwrap()
                .unwrap();
            assert_eq!(output, plaintext);
            assert_eq!(
                signature.signature_metadata.unwrap().pq_algorithm,
                issuer_public.pq_algorithm
            );
            if sender.get_fullchain_public_fingerprint()
                != recipient.get_fullchain_public_fingerprint()
            {
                let validation =
                    Certificate::new_validation(sender.clone(), recipient, None, &issuer).unwrap();
                let mut encoded = Vec::new();
                validation.export(&mut encoded).unwrap();
                let imported = Certificate::import(Cursor::new(encoded)).unwrap();
                assert!(imported.verify_with_issuer(&issuer_public, 100).unwrap());
            }
        }
    }
}

/// SARE-03: symmetric decryption must handle plaintexts of every size,
/// especially around the 2048 byte STREAM chunk boundary
#[test]
fn symmetric_roundtrip_chunk_boundaries() {
    for size in [0, 1, 100, 2047, 2048, 2049, 3000, 4096, 2064, 2065, 100_000] {
        let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let passphrase = SecretBox::new(b"correct horse battery staple".to_vec().into());

        let mut encrypted = Cursor::new(Vec::new());
        let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
        Encryptor::encrypt_with_passphrase(
            Cursor::new(plaintext.clone()),
            &mut encrypted,
            pkdf,
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();

        let mut decrypted = Cursor::new(Vec::new());
        Decryptor::decrypt_with_passphrase(
            SecretBox::new(b"correct horse battery staple".to_vec().into()),
            Cursor::new(encrypted.into_inner()),
            &mut decrypted,
        )
        .unwrap();

        assert_eq!(
            plaintext,
            decrypted.into_inner(),
            "roundtrip failed for size {}",
            size
        );
    }
}

/// SARE-04: a wrong passphrase must return an error, never a panic
#[test]
fn symmetric_wrong_passphrase_is_an_error() {
    let passphrase = SecretBox::new(b"correct horse battery staple".to_vec().into());

    let mut encrypted = Cursor::new(Vec::new());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    Encryptor::encrypt_with_passphrase(
        Cursor::new(b"secret contents".to_vec()),
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();

    let mut decrypted = Cursor::new(Vec::new());
    let result = Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"wrong passphrase".to_vec().into()),
        Cursor::new(encrypted.into_inner()),
        &mut decrypted,
    );

    assert!(result.is_err(), "wrong passphrase must not decrypt");
    assert!(decrypted.get_ref().is_empty());
}

/// SARE-04: a tampered payload must return an error, never a panic
#[test]
fn tampered_payload_is_an_error() {
    let sender = generate_masterkey();
    let recipient = generate_masterkey();
    let recipient_public = shared_public_key(&recipient);

    let plaintext = b"attack at dawn".to_vec();

    let mut encrypted = Cursor::new(Vec::new());
    Encryptor::new(sender.clone())
        .encrypt_with_recipient(
            Cursor::new(plaintext.clone()),
            &mut encrypted,
            &recipient_public,
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();

    let mut tampered = encrypted.into_inner();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;

    let mut decrypted = Cursor::new(Vec::new());
    let result = Decryptor::new(recipient)
        .decrypt_with_recipient(Cursor::new(tampered), &mut decrypted)
        .unwrap_err();

    assert!(
        result.to_string().contains("encrypt or decrypt"),
        "unexpected error: {}",
        result
    );
}

/// SARE-05 and SARE-08: a tampered signature must fail the decryption
/// and the header it was signed over must be verified
#[test]
fn tampered_signature_fails_decryption() {
    let sender = generate_masterkey();
    let recipient = generate_masterkey();
    let recipient_public = shared_public_key(&recipient);

    let plaintext = b"signed and encrypted".to_vec();

    let mut encrypted = Cursor::new(Vec::new());
    Encryptor::new(sender)
        .encrypt_with_recipient(
            Cursor::new(plaintext.clone()),
            &mut encrypted,
            &recipient_public,
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();

    let mut tampered = encrypted.into_inner();

    let header_len =
        sare_lib::format::header::HeaderFormat::separate_header(&mut Cursor::new(&tampered))
            .unwrap()
            .len()
            - 1;
    tampered[header_len] ^= 0xff;

    let mut decrypted = Cursor::new(Vec::new());
    let result =
        Decryptor::new(recipient).decrypt_with_recipient(Cursor::new(tampered), &mut decrypted);

    assert!(
        result.is_err(),
        "a tampered signature must never decrypt successfully"
    );
}

/// SARE-08: a header field the signature covers can not be modified in transit
#[test]
fn tampered_header_fails_decryption() {
    let sender = generate_masterkey();
    let recipient = generate_masterkey();
    let recipient_public = shared_public_key(&recipient);

    let plaintext = b"signed and encrypted".to_vec();

    let mut encrypted = Cursor::new(Vec::new());
    Encryptor::new(sender)
        .encrypt_with_recipient(
            Cursor::new(plaintext.clone()),
            &mut encrypted,
            &recipient_public,
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();

    let mut tampered = encrypted.into_inner();

    let bytes =
        sare_lib::format::header::HeaderFormat::separate_header(&mut Cursor::new(&tampered))
            .unwrap();
    let mut header = sare_lib::format::header::HeaderFormat::decode(&bytes).unwrap();
    header
        .metadata
        .encryption_metadata
        .kem_metadata
        .as_mut()
        .unwrap()
        .kdf_salt[0] ^= 1;
    tampered[..bytes.len()].copy_from_slice(&header.encode().unwrap());

    let mut decrypted = Cursor::new(Vec::new());
    let result =
        Decryptor::new(recipient).decrypt_with_recipient(Cursor::new(tampered), &mut decrypted);

    assert!(
        result.is_err(),
        "a modified header must never decrypt successfully"
    );
}

/// SARE-07: a corrupted header must return an error, never a panic
#[test]
fn corrupted_header_is_an_error() {
    let passphrase = SecretBox::new(b"correct horse battery staple".to_vec().into());

    let mut encrypted = Cursor::new(Vec::new());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    Encryptor::encrypt_with_passphrase(
        Cursor::new(b"secret contents".to_vec()),
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();

    let mut corrupted = encrypted.into_inner();

    corrupted[30] ^= 0xff;

    let mut decrypted = Cursor::new(Vec::new());
    let result = Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"correct horse battery staple".to_vec().into()),
        Cursor::new(corrupted),
        &mut decrypted,
    );

    assert!(result.is_err(), "a corrupted header must not decode");
}

/// SARE-07: an oversized header length field must return an error
/// instead of trying to allocate the requested memory
#[test]
fn huge_header_length_is_an_error() {
    let mut forged = Vec::new();
    forged.extend_from_slice(b"SARECRYPT");
    forged.extend_from_slice(&u64::MAX.to_le_bytes());

    let mut decrypted = Cursor::new(Vec::new());
    let result = Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"whatever".to_vec().into()),
        Cursor::new(forged),
        &mut decrypted,
    );

    assert!(result.is_err());
}

/// SARE-07: exaggerated KDF parameters from a header must be rejected
#[test]
fn exaggerated_kdf_parameters_are_rejected() {
    let passphrase = SecretBox::new(b"passphrase".to_vec().into());

    let mut encrypted = Cursor::new(Vec::new());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    Encryptor::encrypt_with_passphrase(
        Cursor::new(b"secret contents".to_vec()),
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();

    let mut amplified = encrypted.into_inner();

    let header =
        sare_lib::format::header::HeaderFormat::separate_header(&mut Cursor::new(&amplified))
            .unwrap();
    assert_eq!(&header[header.len() - 2..], &[5, 1]);
    amplified[header.len() - 1] = 17;

    let mut decrypted = Cursor::new(Vec::new());
    let result = Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"passphrase".to_vec().into()),
        Cursor::new(amplified),
        &mut decrypted,
    );

    assert!(
        result.is_err(),
        "exaggerated scrypt parameters must be rejected"
    );
}

/// SARE-06: a validation certificate must not be issuable by the subject key
#[test]
fn validation_certificate_can_not_be_self_signed() {
    let masterkey = generate_masterkey();
    let issuer = Issuer::new("Zola Gonano".to_string(), "zola@example.com".to_string());

    let result = Certificate::new_validation(masterkey.clone(), &masterkey, None, &issuer);

    assert!(result.is_err());
}

/// SARE-06: an attacker's self-signed certificate does not verify
/// against a trusted issuer key
#[test]
fn mallorys_self_signed_certificate_does_not_verify() {
    let mallory = generate_masterkey();
    let trusted_issuer = generate_masterkey();
    let issuer = Issuer::new(
        "Trusted Party".to_string(),
        "issuer@example.com".to_string(),
    );

    // Mallory signs a validation certificate with her own key
    let mallory_masterkey = mallory.clone();
    let forged = Certificate::new(
        mallory_masterkey,
        sare_lib::format::certificate::CertificateFormat {
            issuer: issuer.clone(),
            expiry_date: None,
            certificate_type: sare_lib::format::certificate::CertificateType::Validation(
                sare_lib::format::certificate::ValidationCertificateFormat {
                    fullchain_public_key_fingerprint: mallory.get_fullchain_public_fingerprint(),
                },
            ),
        },
    )
    .unwrap();

    let now = 1_800_000_000;
    let verifies = forged
        .verify_with_issuer(&trusted_issuer.get_signing_public_key(), now)
        .unwrap();

    assert!(
        !verifies,
        "a self-signed certificate must not verify against another key"
    );
}

/// SARE-09: export_encryption_public must export the encryption key
#[test]
fn export_encryption_public_exports_the_encryption_key() {
    let masterkey = generate_masterkey();

    let mut exported = Cursor::new(Vec::new());
    masterkey.export_encryption_public(&mut exported).unwrap();
    let decoded = sare_lib::keys::EncryptionPublicKeyFormat::decode(exported.get_ref()).unwrap();
    assert_eq!(
        decoded.kem_public_key,
        masterkey.get_encryption_public_key().kem_public_key
    );
}

/// The master key must survive a full export/import roundtrip
#[test]
fn masterkey_import_roundtrip() {
    let masterkey = generate_masterkey();

    let mut exported = Cursor::new(Vec::new());
    masterkey.export(None, &mut exported).unwrap();

    let secret_key_format = MasterKey::decode_pem(Cursor::new(exported.into_inner())).unwrap();
    let imported = MasterKey::import(secret_key_format, None).unwrap();

    assert_eq!(
        masterkey.get_fullchain_public_fingerprint(),
        imported.get_fullchain_public_fingerprint()
    );

    // Importing an unencrypted key with a passphrase must be an error, not a panic
    let mut exported = Cursor::new(Vec::new());
    masterkey.export(None, &mut exported).unwrap();

    let secret_key_format = MasterKey::decode_pem(Cursor::new(exported.into_inner())).unwrap();
    let result = MasterKey::import(
        secret_key_format,
        Some(SecretBox::new(b"passphrase".to_vec().into())),
    );

    assert!(result.is_err());
}

#[test]
fn signature_identity_is_bound_to_the_fullchain() {
    use sare_core::hybrid_sign::{ECSignature, PQSignature};
    use sare_lib::signing::Signing;

    let attacker = generate_masterkey();
    let victim = generate_masterkey();
    let message = b"a message signed by the attacker";
    let mut forged = Signing::new(attacker.clone())
        .sign_detached(message)
        .unwrap();
    assert!(Signing::verify_detached(&forged, message).unwrap());

    // Both signatures are valid under the attacker's keys, even though the
    // fingerprint claims another identity
    forged.signature.fullchain_fingerprint = victim.get_fullchain_public_fingerprint();
    let merged_message = [message.as_slice(), &forged.signature.fullchain_fingerprint].concat();
    let (ec_keypair, pq_keypair) = attacker.get_signing_keypair();
    forged.signature.ec_signature = ECSignature::new(&ec_keypair).hash_and_sign(&merged_message);
    forged.signature.pq_signature = PQSignature::new(&pq_keypair)
        .hash_and_sign(&merged_message)
        .unwrap();
    assert!(!Signing::verify_detached(&forged, message).unwrap());

    // Replacing the fullchain too must not bypass the signing-key comparison
    forged.signature.fullchain_public_key = Some(victim.get_fullchain_public_key());
    assert!(!Signing::verify_detached(&forged, message).unwrap());
    assert!(
        !Signing::verify_with_public_keys(&forged, message, &victim.get_signing_public_key())
            .unwrap()
    );
}

#[test]
fn legacy_signatures_without_a_fullchain_are_rejected() {
    use sare_lib::signing::Signing;

    let mut signature = Signing::new(generate_masterkey())
        .sign_detached(b"message")
        .unwrap();
    signature.signature.fullchain_public_key = None;
    assert!(Signing::verify_detached(&signature, b"message").is_err());
}

#[test]
fn known_issuer_verification_checks_version_and_identity() {
    use sare_lib::signing::Signing;

    let issuer = generate_masterkey();
    let public_key = issuer.get_signing_public_key();
    let mut signature = Signing::new(issuer).sign_detached(b"message").unwrap();
    assert!(Signing::verify_with_public_keys(&signature, b"message", &public_key).unwrap());
    signature.version += 1;
    assert!(Signing::verify_with_public_keys(&signature, b"message", &public_key).is_err());
}

#[cfg(feature = "legacy-bson")]
#[test]
fn malformed_public_keys_and_signatures_return_errors() {
    use sare_lib::{
        format::signature::SignatureHeaderFormat,
        keys::{
            EncodablePublic, EncryptionPublicKeyFormat, FullChainPublicKeyFormat,
            SignaturePublicKeyFormat,
        },
    };

    for length in 0..12 {
        let mut data = b"SARESIGN".to_vec();
        data.resize(length, 0);
        assert!(SignatureHeaderFormat::decode_with_magic_byte(&data).is_err());
    }

    for data in [&b""[..], &b"not BSON"[..], &b"\x05\x00\x00\x00\x00"[..]] {
        assert!(SignaturePublicKeyFormat::decode_bson(data).is_err());
        assert!(EncryptionPublicKeyFormat::decode_bson(data).is_err());
        assert!(FullChainPublicKeyFormat::decode_bson(data).is_err());
    }
}

#[test]
fn overflowing_inner_header_lengths_return_errors() {
    use sare_lib::format::header::HeaderFormat;

    let passphrase = SecretBox::new(b"passphrase".to_vec().into());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    let mut encrypted = Vec::new();
    Encryptor::encrypt_with_passphrase(
        &b"contents"[..],
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();
    let mut reader = Cursor::new(encrypted);
    let header = HeaderFormat::separate_header(&mut reader).unwrap();

    for length in [0u32, 65537, u32::MAX] {
        let mut malformed = header.clone();
        malformed[8..12].copy_from_slice(&length.to_le_bytes());
        assert!(HeaderFormat::separate_header(&mut Cursor::new(&malformed)).is_err());
        assert!(HeaderFormat::decode(&malformed).is_err());
    }
    #[cfg(feature = "legacy-bson")]
    {
        let mut legacy = HeaderFormat::decode(&header).unwrap();
        legacy.version = 2;
        let header = legacy.encode().unwrap();
        for length in [u64::MAX, u64::MAX - 20, 4 * 1024 * 1024] {
            let mut malformed = header.clone();
            malformed[21..29].copy_from_slice(&length.to_le_bytes());
            assert!(HeaderFormat::decode(&malformed).is_err());
            assert!(HeaderFormat::rebuild_unsigned_header(&malformed).is_err());
        }

        let decoded = HeaderFormat::decode(&header).unwrap();
        let signature_offset = 29 + decoded.metadata.encode().len();
        let mut malformed = header;
        malformed[signature_offset..signature_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(HeaderFormat::decode(&malformed).is_err());
    }
}

#[test]
fn asymmetric_authentication_failure_never_writes_plaintext() {
    use sare_lib::format::header::HeaderFormat;

    let sender = generate_masterkey();
    let recipient = generate_masterkey();
    let mut encrypted = Vec::new();
    Encryptor::new(sender)
        .encrypt_with_recipient(
            Cursor::new(vec![42u8; 4097]),
            &mut encrypted,
            &shared_public_key(&recipient),
            sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
        )
        .unwrap();
    let mut reader = Cursor::new(&encrypted);
    let header_bytes = HeaderFormat::separate_header(&mut reader).unwrap();
    let payload = &encrypted[header_bytes.len()..];

    for strip_signature in [false, true] {
        let mut header = HeaderFormat::decode(&header_bytes).unwrap();
        if strip_signature {
            header.signature = None;
        } else {
            header.signature.as_mut().unwrap().ec_signature[0] ^= 1;
        }
        let mut modified = header.encode().unwrap();
        modified.extend_from_slice(payload);
        let mut output = b"existing data".to_vec();
        let result = Decryptor::new(recipient.clone())
            .decrypt_with_recipient(Cursor::new(modified), &mut output);
        assert!(result.is_err());
        assert_eq!(output, b"existing data");
    }
}

#[test]
fn symmetric_truncation_never_writes_plaintext() {
    let passphrase = SecretBox::new(b"passphrase".to_vec().into());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    let mut encrypted = Vec::new();
    Encryptor::encrypt_with_passphrase(
        Cursor::new(vec![42u8; 4096]),
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();

    // Remove the empty last frame, leaving valid full frames before EOF
    encrypted.truncate(encrypted.len() - 16);
    let mut output = b"existing data".to_vec();
    assert!(
        Decryptor::decrypt_with_passphrase(
            SecretBox::new(b"passphrase".to_vec().into()),
            Cursor::new(encrypted),
            &mut output,
        )
        .is_err()
    );
    assert_eq!(output, b"existing data");
}

#[test]
fn masterkey_import_requires_a_passphrase_and_valid_seed_length() {
    use sare_core::kdf::{KDF, PKDF};
    use sare_lib::keys::{
        EncryptionAlgorithm, EncryptionMetadataFormat, KeyWrap, PKDFMetadataFormat,
    };

    let masterkey = generate_masterkey();
    let mut exported = Vec::new();
    masterkey.export(None, &mut exported).unwrap();
    let passphrase = SecretBox::new(b"passphrase".to_vec().into());

    for seed_length in [0, 120, 128] {
        let mut decoded = MasterKey::decode_pem(Cursor::new(&exported)).unwrap();
        if seed_length != 128 {
            decoded.master_seed = SecretBox::new(vec![0u8; seed_length].into());
        }
        if seed_length == 0 {
            assert!(MasterKey::import(decoded, None).is_err());
            continue;
        }

        let salt = PKDF::generate_salt();
        let pkdf = PKDF::new(&passphrase, salt.clone(), TEST_PKDF_PARAMS);
        let wrapped = KeyWrap::new(pkdf.derive_key(32).unwrap())
            .unwrap()
            .wrap(&decoded.master_seed)
            .unwrap();
        decoded.master_seed = SecretBox::new(wrapped.into());
        decoded.encryption_metadata = Some(EncryptionMetadataFormat {
            encryption_algorithm: EncryptionAlgorithm::AES256KW,
            nonce: None,
            kem_metadata: None,
            pkdf_metadata: Some(PKDFMetadataFormat {
                pkdf_salt: salt,
                pkdf_algorithm: TEST_PKDF_PARAMS,
            }),
        });

        if seed_length == 128 {
            // The missing-passphrase path must reject the encrypted seed,
            // not silently derive a new identity from its ciphertext

            use secrecy::ExposeSecret;
            let armored = decoded.encode_armored().unwrap();
            let imported = MasterKey::decode_pem(armored.expose_secret().as_bytes()).unwrap();
            let key = MasterKey::import(
                imported,
                Some(SecretBox::new(b"passphrase".to_vec().into())),
            )
            .unwrap();
            assert_eq!(
                key.get_fullchain_public_fingerprint(),
                masterkey.get_fullchain_public_fingerprint()
            );
            #[cfg(feature = "legacy-bson")]
            {
                use sare_lib::keys::EncodableSecret;
                let mut duplicate = Vec::new();
                duplicate.extend_from_slice(decoded.encode_pem().expose_secret().as_bytes());
                assert!(
                    MasterKey::import(MasterKey::decode_pem(Cursor::new(duplicate)).unwrap(), None)
                        .is_err()
                );
            }
        }
        let result =
            MasterKey::import(decoded, Some(SecretBox::new(b"passphrase".to_vec().into())));
        if seed_length == 128 {
            assert_eq!(
                result.unwrap().get_fullchain_public_fingerprint(),
                masterkey.get_fullchain_public_fingerprint()
            );
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn symmetric_roundtrip_across_parallel_batches() {
    let plaintext: Vec<u8> = (0..4 * 1024 * 1024 + 13)
        .map(|index| (index % 251) as u8)
        .collect();
    let passphrase = SecretBox::new(b"passphrase".to_vec().into());
    let pkdf = Encryptor::get_pkdf(&passphrase, TEST_PKDF_PARAMS, 1);
    let mut encrypted = Vec::new();
    Encryptor::encrypt_with_passphrase(
        Cursor::new(&plaintext),
        &mut encrypted,
        pkdf,
        sare_lib::keys::EncryptionAlgorithm::XCHACHA20POLY1305,
    )
    .unwrap();
    let mut output = Vec::new();
    Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"passphrase".to_vec().into()),
        Cursor::new(encrypted),
        &mut output,
    )
    .unwrap();
    assert_eq!(output, plaintext);
}

#[test]
fn validation_certificate_verifies_with_its_known_issuer() {
    let issuer_key = generate_masterkey();
    let subject_key = generate_masterkey();
    let issuer = Issuer::new("Issuer".into(), "issuer@example.com".into());
    let certificate =
        Certificate::new_validation(issuer_key.clone(), &subject_key, Some(200), &issuer).unwrap();
    let mut exported = Vec::new();
    certificate.export(&mut exported).unwrap();
    let imported = Certificate::import(Cursor::new(exported)).unwrap();
    assert!(
        imported
            .verify_with_issuer(&issuer_key.get_signing_public_key(), 100)
            .unwrap()
    );
    assert!(
        !imported
            .verify_with_issuer(&issuer_key.get_signing_public_key(), 201)
            .unwrap()
    );
    assert_eq!(
        imported.get_subject_fingerprint(),
        Some(&subject_key.get_fullchain_public_fingerprint())
    );
}

#[test]
#[cfg(feature = "legacy-bson")]
fn version_one_symmetric_files_remain_readable() {
    use sare_core::kdf::PKDF;
    use sare_lib::format::header::{HeaderFormat, HeaderMetadataFormat};
    use sare_lib::keys::{EncryptionAlgorithm, EncryptionMetadataFormat, PKDFMetadataFormat};

    let passphrase = SecretBox::new(b"passphrase".to_vec().into());
    let salt = vec![42; 8];
    let key = PKDF::new(&passphrase, salt.clone(), TEST_PKDF_PARAMS)
        .derive_key(32)
        .unwrap();
    let algorithm = EncryptionAlgorithm::XCHACHA20POLY1305;
    let encryptor = sare_core::encryption::Encryptor::new(key, algorithm);
    let header = HeaderFormat {
        version: 1,
        signature: None,
        metadata: HeaderMetadataFormat {
            comment: None,
            signature_metadata: None,
            encryption_metadata: EncryptionMetadataFormat {
                encryption_algorithm: algorithm,
                nonce: Some(encryptor.nonce.clone()),
                kem_metadata: None,
                pkdf_metadata: Some(PKDFMetadataFormat {
                    pkdf_salt: salt,
                    pkdf_algorithm: TEST_PKDF_PARAMS,
                }),
            },
        },
    };
    let mut legacy = header.encode().unwrap();
    encryptor
        .encrypt(&b"legacy contents"[..], &mut legacy)
        .unwrap();
    let mut output = Vec::new();
    Decryptor::decrypt_with_passphrase(
        SecretBox::new(b"passphrase".to_vec().into()),
        Cursor::new(legacy),
        &mut output,
    )
    .unwrap();
    assert_eq!(output, b"legacy contents");
}
