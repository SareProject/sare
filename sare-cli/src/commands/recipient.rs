use std::{
    fs,
    io::{Cursor, Write},
    path::PathBuf,
};

use argh::FromArgs;
use colored::*;
use sare_lib::{certificate::Certificate, keys::SharedPublicKey};

use crate::{
    SareCLIError,
    common::{self, prepare_sare_directory},
    db::{SareDB, SareDBRecipient},
};

#[derive(FromArgs, Debug)]
#[argh(subcommand)]
enum RecipientSubCommand {
    Add(AddRecipient),
    Remove(RemoveRecipient),
    List(ListRecipients),
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "add")]
/// Add a new recipient
struct AddRecipient {
    #[argh(positional)]
    key: PathBuf,

    /// separately supplied validation certificate for this exact public key
    #[argh(option)]
    validation_cert: Option<PathBuf>,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "remove")]
/// Remove a recipient
struct RemoveRecipient {
    /// identifier (id or fingerprint)
    #[argh(positional)]
    id: String,
}

#[derive(FromArgs, Debug)]
#[argh(subcommand, name = "list")]
/// List all recipients
struct ListRecipients {}

#[derive(FromArgs)]
/// Adds/Removes/Lists Recipients
#[argh(subcommand, name = "recipient")]
pub struct RecipientCommand {
    #[argh(subcommand)]
    sub: RecipientSubCommand,
}

impl RecipientCommand {
    pub fn execute(&self) -> Result<(), SareCLIError> {
        match &self.sub {
            RecipientSubCommand::Add(add) => self.add_recipient(add)?,
            RecipientSubCommand::Remove(remove) => self.remove_recipient(remove)?,
            RecipientSubCommand::List(_) => Self::list_recipients()?,
        }
        Ok(())
    }

    fn add_recipient(&self, add: &AddRecipient) -> Result<(), SareCLIError> {
        let key = sare_lib::read_object(fs::File::open(&add.key)?)?;
        let mut recipient_key = SharedPublicKey::import(&key)?;
        if let Some(path) = &add.validation_cert {
            recipient_key
                .attach_validation_certificate(Certificate::import(fs::File::open(path)?)?)?;
        }
        let recipient_fingerprint_bytes =
            recipient_key.fullchain_public_key.calculate_fingerprint();
        let sare_directory = common::prepare_sare_directory()?;

        let fullchain_fingerprint = hex::encode_upper(recipient_fingerprint_bytes);

        let mut recipient_buffer = Cursor::new(Vec::new());
        recipient_key.export_armored(recipient_buffer.get_mut())?;

        let is_key_verified =
            if let Some(verification_certificate) = recipient_key.validation_certificate.as_ref() {
                let subject_matches = verification_certificate
                    .get_subject_fingerprint()
                    .is_some_and(|fingerprint| fingerprint == &recipient_fingerprint_bytes);

                // The certificate only counts as verification when it was issued
                // for exactly this key and checks out against a trusted issuer
                // master key of the local wallet
                if subject_matches {
                    common::validation_is_trusted(verification_certificate, &sare_directory)?
                } else {
                    false
                }
            } else {
                false
            };

        let comment = common::get_confirmed_input(&format!(
            "{} Add any comment or additional information for this recipient: ",
            "📝".blue()
        ))?;

        let recipient_final = sare_directory
            .join("recipients")
            .join(format!("RECIPIENT_{fullchain_fingerprint}.pem"));
        let mut output = common::AtomicOutput::new(&recipient_final)?;
        output.file().write_all(&recipient_buffer.into_inner())?;
        if let Some(certificate) = &recipient_key.validation_certificate {
            // Legacy bundles stay readable, but new storage never appends the
            // certificate back to the public-key file. Only persist a valid,
            // matching certificate; an unbound v1 bundle is not an endorsement.
            if certificate.get_subject_fingerprint() == Some(&recipient_fingerprint_bytes)
                && certificate.verify().unwrap_or(false)
            {
                let path = common::validation_path(&sare_directory, &recipient_fingerprint_bytes);
                let mut encoded = Vec::new();
                certificate.export(&mut encoded)?;
                match fs::read(&path) {
                    Ok(existing) if existing == encoded => {}
                    Ok(_) => {
                        return Err(SareCLIError::Unexpected(
                            "A different validation certificate already exists for this subject"
                                .into(),
                        ));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        common::write_private_file(&path, &encoded)?
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        }
        output.commit()?;

        let recipient = SareDBRecipient::new(&fullchain_fingerprint, Some(comment));

        let mut sare_db = SareDB::import_from_json_file()?;
        sare_db.add_recipient(fullchain_fingerprint[0..10].to_string(), recipient);
        sare_db.save_to_json_file()?;

        println!(
            "\n{} Recipient added successfully!\n  📂 Location: {:?}\n  🔑 Fingerprint: {}\n  🔒 Verified: {}",
            "✅".green(),
            sare_directory.join("recipients"),
            fullchain_fingerprint.cyan(),
            if is_key_verified {
                "Yes".green()
            } else {
                "No".red()
            }
        );

        Ok(())
    }

    fn remove_recipient(&self, remove: &RemoveRecipient) -> Result<(), SareCLIError> {
        let mut sare_db = SareDB::import_from_json_file()?;
        let removed_recipient = sare_db.remove_recipient(&remove.id);

        if removed_recipient.is_some() {
            println!("{} Recipient {} removed.", "🗑️".yellow(), remove.id.red());
        } else {
            println!(
                "{} No recipient found with id: {}",
                "⚠️".yellow(),
                remove.id
            );
        }

        sare_db.save_to_json_file()?;

        let sare_directory = prepare_sare_directory()?;
        let recipient_fingerprint = removed_recipient
            .map(|recipient| recipient.fullchain_fingerprint)
            .unwrap_or_else(|| remove.id.to_ascii_uppercase());
        let recipient_file = sare_directory
            .join("recipients")
            .join(format!("RECIPIENT_{recipient_fingerprint}.pem"));

        if recipient_file.exists() {
            fs::remove_file(recipient_file)?;
        }

        Ok(())
    }

    fn list_recipients() -> Result<(), SareCLIError> {
        let sare_db = SareDB::import_from_json_file()?;

        if sare_db.recipients.is_empty() {
            println!("{} No recipients found.", "⚠️".yellow());
            return Ok(());
        }

        println!("{} Recipients:", "📋".blue());
        for (idx, (id, r)) in sare_db.recipients.iter().enumerate() {
            println!(
                "{}. {}\n   🔑 Fingerprint: {}\n   📝 Comment: {}\n   📅 Added: {}\n",
                idx + 1,
                id.cyan(),
                r.fullchain_fingerprint.green(),
                r.comment.as_deref().unwrap_or("None").yellow(),
                common::format_expiry_date(Some(r.date_added)).blue(),
            );
        }

        Ok(())
    }
}
