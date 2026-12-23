use sare_lib::{
    certificate::Certificate,
    keys::{EncodablePublic, MasterKey, SharedPublicKey},
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn run(home: &Path, arguments: &[&str], input: &str) -> std::process::Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_sare-cli"))
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    process.wait_with_output().unwrap()
}
fn success(output: std::process::Output) -> String {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
fn public_files(home: &Path) -> Vec<PathBuf> {
    fs::read_dir(home.join(".sare/public_keys"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}
fn fingerprint(path: &Path) -> String {
    path.file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("PUB_")
        .unwrap()
        .into()
}
fn generate(home: &Path, extra: &[&str], input: &str) -> String {
    let mut arguments = vec![
        "masterkey",
        "generate",
        "--unencrypted-keyfiles",
        "--hybrid-sign-algorithm",
        "ED25519_FALCON512",
    ];
    arguments.extend_from_slice(extra);
    success(run(home, &arguments, input))
}

#[test]
fn default_generation_never_prompts_for_an_old_key_or_bundles_certificates() {
    let home = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let output = generate(home.path(), &[], "Owner\ny\nowner@example.com\ny\n");
        assert!(!output.contains("Choose from the list"));
        assert!(!output.contains("valid for?"));
        assert!(!output.contains("Expires:"));
    }
    let paths = public_files(home.path());
    assert_eq!(paths.len(), 2);
    assert_eq!(
        fs::read_dir(home.path().join(".sare/validations"))
            .unwrap()
            .count(),
        0
    );
    for path in paths {
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.len() < 3700);
        assert_eq!(
            sare_lib::format::keys::FullChainPublicKeyFormat::decode_pem(
                &String::from_utf8(bytes.clone()).unwrap()
            )
            .unwrap()
            .signature_public_key
            .pq_public_key
            .len(),
            897
        );
        assert!(
            !String::from_utf8(bytes)
                .unwrap()
                .contains("VALIDATION CERTIFICATE")
        );
    }
    let listing = success(run(home.path(), &["masterkey", "list"], ""));
    assert!(listing.contains("Validation Certificate Not Found"));
}

#[test]
fn explicit_validation_is_separate_and_recipient_import_needs_no_private_key_prompt() {
    let home = tempfile::tempdir().unwrap();
    generate(home.path(), &[], "Owner\ny\nowner@example.com\ny\n");
    let issuer_public_path = public_files(home.path()).pop().unwrap();
    let db: serde_json::Value =
        serde_json::from_slice(&fs::read(home.path().join(".sare/saredb.json")).unwrap()).unwrap();
    let issuer_id = db["key_associations"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap();
    let binary = home.path().join("issuer.sare");
    let armored = home.path().join("issuer.pem");
    for path in [&binary, &armored] {
        let mut args = vec![
            "masterkey",
            "export",
            issuer_id,
            "--public",
            path.to_str().unwrap(),
        ];
        if path == &armored {
            args.push("--armor");
        }
        let output = success(run(home.path(), &args, ""));
        assert!(!output.contains("Mnemonic"));
        let key = SharedPublicKey::import(&fs::read(path).unwrap()).unwrap();
        assert_eq!(
            hex::encode_upper(key.fullchain_public_key.calculate_fingerprint()),
            fingerprint(&issuer_public_path)
        );
    }
    assert!(fs::read(binary).unwrap().starts_with(b"SARE\0\x04"));
    assert!(
        fs::read_to_string(armored)
            .unwrap()
            .starts_with("-----BEGIN")
    );
    let output = generate(
        home.path(),
        &["--validation-issuer", issuer_id],
        "Subject\ny\nsubject@example.com\ny\nIssuer\ny\nissuer@example.com\ny\n30d\ny\n",
    );
    assert!(!output.contains("Choose from the list"));
    let subject_path = public_files(home.path())
        .into_iter()
        .find(|path| path != &issuer_public_path)
        .unwrap();
    let subject_fingerprint = fingerprint(&subject_path);
    let certificate_path = home
        .path()
        .join(format!(".sare/validations/VALID_{subject_fingerprint}.asc"));
    let certificate = Certificate::import(fs::File::open(&certificate_path).unwrap()).unwrap();
    assert_eq!(certificate.signature.version, 4);
    assert_eq!(certificate.certificate.issuer.name, "Issuer");
    let issuer_public =
        SharedPublicKey::from_pem(fs::read_to_string(&issuer_public_path).unwrap()).unwrap();
    assert!(
        certificate
            .verify_with_issuer(&issuer_public.fullchain_public_key.signature_public_key, 0)
            .unwrap()
    );
    let subject = SharedPublicKey::from_pem(fs::read_to_string(&subject_path).unwrap()).unwrap();
    assert_eq!(
        certificate.get_subject_fingerprint(),
        Some(&subject.fullchain_public_key.calculate_fingerprint())
    );
    assert!(subject.validation_certificate.is_none());
    let output = success(run(
        home.path(),
        &[
            "recipient",
            "add",
            subject_path.to_str().unwrap(),
            "--validation-cert",
            certificate_path.to_str().unwrap(),
        ],
        "test recipient\ny\n",
    ));
    assert!(!output.contains("Choose from the list"));
    assert!(!output.contains("passphrase"));
    assert!(output.contains("Verified: Yes"));
    let recipient_path = home.path().join(format!(
        ".sare/recipients/RECIPIENT_{subject_fingerprint}.pem"
    ));
    assert!(
        !fs::read_to_string(recipient_path)
            .unwrap()
            .contains("VALIDATION CERTIFICATE")
    );
    let listing = success(run(home.path(), &["masterkey", "list"], ""));
    assert!(listing.contains("Issuer <issuer@example.com>"));

    // Reject a certificate supplied for a different subject before storing a recipient.
    let rejected = run(
        home.path(),
        &[
            "recipient",
            "add",
            issuer_public_path.to_str().unwrap(),
            "--validation-cert",
            certificate_path.to_str().unwrap(),
        ],
        "",
    );
    assert!(!rejected.status.success());
    assert_eq!(
        fs::read_dir(home.path().join(".sare/recipients"))
            .unwrap()
            .count(),
        1
    );

    // Ensure ordinary generation still does not depend on any endorsement key.
    let master_path = home
        .path()
        .join(format!(".sare/private_keys/MASTER_{issuer_id}.pem"));
    let decoded = MasterKey::decode_pem(fs::File::open(master_path).unwrap()).unwrap();
    assert!(decoded.encryption_metadata.is_none());
}
