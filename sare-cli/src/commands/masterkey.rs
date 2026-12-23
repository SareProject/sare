use std::{fs, io::Cursor, path::PathBuf, time::Duration};

use argh::FromArgs;
use colored::*;
use indicatif::ProgressBar;
use sare_lib::{
    certificate::Certificate,
    format::certificate::Issuer,
    keys::{HybridKEMAlgorithm, HybridSignAlgorithm, MasterKey, SharedPublicKey},
};
use secrecy::{ExposeSecret, SecretBox};

use crate::{
    SareCLIError,
    commands::revocation::RevocationCommand,
    common,
    db::{self, SareDB},
};

#[derive(FromArgs, Debug)]
#[argh(subcommand)]
enum MasterkeySubCommand {
    Generate(GenerateMasterkey),
    List(ListMasterkeys),
    Remove(RemoveMasterkey),
    Info(ExportMasterkey),
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "generate")]
/// Generate a new master key
struct GenerateMasterkey {
    /// generates key files without encryption (Not recommended)
    #[argh(switch)]
    unencrypted_keyfiles: Option<bool>,

    /// omit validation (the default); cannot be combined with --validation-issuer
    #[argh(switch)]
    no_validation_cert: Option<bool>,

    /// explicitly endorse the new key using this existing master key id
    #[argh(option)]
    validation_issuer: Option<String>,

    /// hybrid KEM algorithm: X25519_MLKEM768 (default)
    #[argh(option)]
    hybrid_kem_algorithm: Option<String>,

    /// signing algorithm: ED25519_FNDSA512 (draft, default), ED25519_MLDSA65,
    /// ED25519_FALCON512, or ED25519_SLHDSASHA2128F (FIPS 205)
    #[argh(option)]
    hybrid_sign_algorithm: Option<String>,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "remove")]
/// Remove an existing master key
struct RemoveMasterkey {
    /// masterkey id
    #[argh(positional)]
    masterkey_id: Option<String>,
    /// keep the key files
    #[argh(option)]
    keep_key_files: Option<bool>,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "export")]
/// Show information about a master key
struct ExportMasterkey {
    /// masterkey id
    #[argh(positional)]
    masterkey_id: Option<String>,
    #[argh(option, description = "write the public key to a new file")]
    public: Option<PathBuf>,
    #[argh(switch, description = "use PEM armor for the public key")]
    armor: bool,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "list")]
/// List all available master keys
struct ListMasterkeys {}

#[derive(FromArgs)]
/// Manage SARE master keys
#[argh(subcommand, name = "masterkey")]
pub struct MasterkeyCommand {
    #[argh(subcommand)]
    sub: MasterkeySubCommand,
}

impl MasterkeyCommand {
    pub fn execute(&self) -> Result<(), SareCLIError> {
        match &self.sub {
            MasterkeySubCommand::Generate(generate) => self.generate_masterkey(generate),
            MasterkeySubCommand::List(_) => self.list_masterkeys(),
            MasterkeySubCommand::Remove(rem) => self.remove_masterkey(rem),
            MasterkeySubCommand::Info(info) => self.masterkey_info(info),
        }
    }

    pub fn list_masterkeys(&self) -> Result<(), SareCLIError> {
        let sare_db = SareDB::import_from_json_file()?;
        let sare_directory = common::prepare_sare_directory()?;

        println!(
            "\n{}",
            "=== 🔑 Available Master Keys ===".bold().underline()
        );

        for (master_key_id, key) in sare_db.key_associations {
            println!(
                "{} {}",
                "Master Key ID:".bright_blue().bold(),
                master_key_id
            );
            println!(
                "   {} {}",
                "Public Key ID:".bright_green(),
                key.public_key_id
            );

            let publickey_path = sare_directory
                .join("public_keys")
                .join(format!("PUB_{}.pem", key.public_key_id));
            let shared_public_key =
                common::load_public_key_with_validation(&publickey_path, &sare_directory)?;
            let validation_cert = shared_public_key.validation_certificate;

            if let Some(validation_data) = validation_cert {
                let expiry_date =
                    common::format_expiry_date(validation_data.certificate.expiry_date);
                println!(
                    "   {} {} (expires: {})",
                    "Certificate issuer (not a trust verdict):".bright_green(),
                    validation_data.certificate.issuer.to_string(),
                    expiry_date
                );
            } else {
                println!("   {} Validation Certificate Not Found!", "⚠".yellow());
            }
            println!();
        }

        Ok(())
    }

    fn remove_masterkey(&self, rem: &RemoveMasterkey) -> Result<(), SareCLIError> {
        let masterkey = common::get_master_key_from_cli(&rem.masterkey_id)?;
        let confirmation_string = common::random_confirmaton_string(6);

        println!(
            "{} {}",
            "Confirmation Code:".bright_yellow().bold(),
            confirmation_string
        );
        let confirmed_input =
            common::get_confirmed_input("Type the confirmation code (case sensitive): ")?;

        if confirmation_string == confirmed_input {
            let sare_directory = common::prepare_sare_directory()?;
            let mut sare_db = SareDB::import_from_json_file()?;

            let key_id = hex::encode_upper(masterkey.get_fullchain_private_fingerprint());
            let fullchain_fingerprint =
                hex::encode_upper(masterkey.get_fullchain_public_fingerprint());

            sare_db.key_associations.remove(&key_id);
            sare_db.save_to_json_file()?;

            if !rem.keep_key_files.unwrap_or(false) {
                let masterkey_file = sare_directory
                    .join("private_keys")
                    .join(format!("MASTER_{key_id}.pem"));
                let publickey_file = sare_directory
                    .join("public_keys")
                    .join(format!("PUB_{fullchain_fingerprint}.pem"));
                let revoc_file = sare_directory
                    .join("revocations")
                    .join(format!("REVOC_{fullchain_fingerprint}.asc"));

                let progress = ProgressBar::new_spinner();
                progress.set_message("Removing key files...");
                progress.enable_steady_tick(Duration::from_millis(100));

                fs::remove_file(masterkey_file)?;
                fs::remove_file(publickey_file)?;
                fs::remove_file(revoc_file)?;
                let validation = common::validation_path(
                    &sare_directory,
                    &masterkey.get_fullchain_public_fingerprint(),
                );
                match fs::remove_file(validation) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }

                progress.finish_with_message("✅ Key files removed");
            }

            println!("{}", "✅ Masterkey successfully removed".green().bold());
        } else {
            println!(
                "{}",
                "❌ Operation canceled: confirmation code mismatch"
                    .red()
                    .bold()
            );
        }

        Ok(())
    }

    fn masterkey_info(&self, info: &ExportMasterkey) -> Result<(), SareCLIError> {
        if let Some(destination) = &info.public {
            let id = info.masterkey_id.as_ref().ok_or_else(|| {
                SareCLIError::Unexpected("Public export requires a master key ID".into())
            })?;
            let database = SareDB::import_from_json_file()?;
            let association = database
                .key_associations
                .get(&id.to_ascii_uppercase())
                .ok_or_else(|| SareCLIError::Unexpected("Unknown master key ID".into()))?;
            let path = common::prepare_sare_directory()?
                .join("public_keys")
                .join(format!("PUB_{}.pem", association.public_key_id));
            let key = SharedPublicKey::import(&sare_lib::read_object(fs::File::open(path)?)?)?;
            if hex::encode_upper(key.fullchain_public_key.calculate_fingerprint())
                != association.public_key_id
            {
                return Err(SareCLIError::Unexpected(
                    "Public key fingerprint mismatch".into(),
                ));
            }
            let mut bytes = Vec::new();
            if info.armor {
                key.export_armored(&mut bytes)?;
            } else {
                key.export(&mut bytes)?;
            }
            common::write_private_file(destination, &bytes)?;
            return Ok(());
        }
        if info.armor {
            return Err(SareCLIError::Unexpected("--armor requires --public".into()));
        }
        let masterkey = common::get_master_key_from_cli(&info.masterkey_id)?;

        let key_id = hex::encode_upper(masterkey.get_fullchain_private_fingerprint());
        let fullchain_fingerprint = hex::encode_upper(masterkey.get_fullchain_public_fingerprint());

        println!(
            "\n{}",
            "=== ℹ Master Key Information ===".bold().underline()
        );
        println!("{} {}", "Key ID:".bright_blue(), key_id);
        println!(
            "{} {}",
            "Public Key Fingerprint:".bright_green(),
            fullchain_fingerprint
        );

        let sare_directory = common::prepare_sare_directory()?;
        let publickey_file = sare_directory
            .join("public_keys")
            .join(format!("PUB_{fullchain_fingerprint}.pem"));

        let shared_public_key =
            common::load_public_key_with_validation(&publickey_file, &sare_directory)?;

        if let Some(validation_cert) = shared_public_key.validation_certificate {
            println!(
                "{} {} (expires: {})",
                "Certificate issuer (not a trust verdict):".bright_green(),
                validation_cert.certificate.issuer.to_string(),
                common::format_expiry_date(validation_cert.certificate.expiry_date)
            );
        }

        println!("{}", "Mnemonic Seed:".bright_yellow().bold());
        println!("{}", masterkey.to_mnemonic().expose_secret());

        Ok(())
    }

    fn generate_masterkey(&self, generate: &GenerateMasterkey) -> Result<(), SareCLIError> {
        if generate.no_validation_cert.unwrap_or(false) && generate.validation_issuer.is_some() {
            return Err(SareCLIError::Unexpected(
                "--no-validation-cert conflicts with --validation-issuer".into(),
            ));
        }
        let masterkey = MasterKey::generate(
            generate
                .hybrid_kem_algorithm
                .as_deref()
                .map(str::parse::<HybridKEMAlgorithm>)
                .transpose()
                .map_err(|e| SareCLIError::Unexpected(e.into()))?
                .unwrap_or_default(),
            generate
                .hybrid_sign_algorithm
                .as_deref()
                .map(str::parse::<HybridSignAlgorithm>)
                .transpose()
                .map_err(|e| SareCLIError::Unexpected(e.into()))?
                .unwrap_or_default(),
        );

        let fullchain_fingerprint = hex::encode_upper(masterkey.get_fullchain_public_fingerprint());
        let keyid = hex::encode_upper(masterkey.get_fullchain_private_fingerprint());

        let issuer_name =
            common::get_confirmed_input("Owner full name (for revocation certificate): ")?;
        let issuer_email =
            common::get_confirmed_input("Owner email (for revocation certificate): ")?;
        let issuer = Issuer::new(issuer_name, issuer_email);

        let sare_directory = common::prepare_sare_directory()?;
        let temp_dir = sare_directory.join(".temp");

        // Export master key to memory
        let mut master_buffer = Cursor::new(Vec::new());
        if generate.unencrypted_keyfiles.unwrap_or(false) {
            masterkey.export(None, &mut master_buffer)?;
        } else {
            let passphrase = common::read_cli_secret("Enter your passphrase: ")?;

            let progress_bar = ProgressBar::new_spinner();
            progress_bar.set_message("Encrypting Masterkey...");
            progress_bar.enable_steady_tick(Duration::from_millis(100));

            masterkey.export(
                Some(SecretBox::<[u8]>::from(
                    passphrase.expose_secret().as_bytes().to_vec(),
                )),
                &mut master_buffer,
            )?;

            progress_bar.finish_with_message("✅ Masterkey encrypted");
        }

        // Export public key
        let mut public_buffer = Cursor::new(Vec::new());
        SharedPublicKey::new(masterkey.get_fullchain_public_key(), None)
            .export_armored(&mut public_buffer)?;
        let validation = if let Some(issuer_id) = &generate.validation_issuer {
            let issuer_masterkey =
                common::get_master_key_from_cli(&Some(issuer_id.to_ascii_uppercase()))?;
            let name = common::get_confirmed_input("Validation issuer full name: ")?;
            let email = common::get_confirmed_input("Validation issuer email: ")?;
            let expires = common::human_readable_duration_to_timestamp(
                &common::get_confirmed_input("Validation certificate valid for? (e.g. 1y, 30d): ")?,
            )?;
            Some(Certificate::new_validation(
                issuer_masterkey,
                &masterkey,
                expires,
                &Issuer::new(name, email),
            )?)
        } else {
            None
        };

        // Export revocation file
        let revocation_path_temp = temp_dir
            .join("revocations")
            .join(format!("REVOC_{fullchain_fingerprint}.asc"));
        let mut revocation_output = common::AtomicOutput::new(&revocation_path_temp)?;
        RevocationCommand::revocate_no_reason(masterkey.clone(), issuer, revocation_output.file())?;
        revocation_output.commit()?;

        // write files to temp dir
        let master_path_temp = temp_dir
            .join("private_keys")
            .join(format!("MASTER_{keyid}.pem"));
        common::write_private_file(&master_path_temp, &master_buffer.into_inner())?;

        let public_path_temp = temp_dir
            .join("public_keys")
            .join(format!("PUB_{fullchain_fingerprint}.pem"));
        fs::write(&public_path_temp, public_buffer.into_inner())?;

        // Move files to actual directories
        let master_final = sare_directory
            .join("private_keys")
            .join(format!("MASTER_{keyid}.pem"));
        let public_final = sare_directory
            .join("public_keys")
            .join(format!("PUB_{fullchain_fingerprint}.pem"));
        let revocation_final = sare_directory
            .join("revocations")
            .join(format!("REVOC_{fullchain_fingerprint}.asc"));

        fs::rename(master_path_temp, master_final)?;
        fs::rename(public_path_temp, public_final)?;
        fs::rename(revocation_path_temp, revocation_final)?;

        if let Some(certificate) = &validation {
            let path = common::validation_path(
                &sare_directory,
                &masterkey.get_fullchain_public_fingerprint(),
            );
            let mut output = common::AtomicOutput::new(&path)?;
            certificate.export(output.file())?;
            output.commit()?;
            println!("Validation certificate: {}", path.display());
        }

        // Insert to DB
        let associated_key = db::SareDBAssociatedKey::new(
            &fullchain_fingerprint,
            &fullchain_fingerprint.to_string(),
        );
        let mut sare_db = SareDB::import_from_json_file()?;
        sare_db.add_key_association(&keyid, associated_key);
        sare_db.save_to_json_file()?;

        println!("\n{}", "✅ Keypair generated successfully!".green().bold());
        println!("   {} {:?}", "Location:".cyan(), sare_directory);
        println!(
            "   {} {}",
            "Public Fingerprint:".cyan(),
            fullchain_fingerprint
        );
        println!("   {} {}", "Master Key ID:".cyan(), keyid);
        if let Some(certificate) = validation {
            println!(
                "   Validation certificate expires: {}",
                common::format_expiry_date(certificate.certificate.expiry_date)
            );
        }

        Ok(())
    }
}
