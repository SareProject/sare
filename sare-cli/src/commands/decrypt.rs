use std::{fs::File, path::PathBuf};

use argh::FromArgs;
use colored::*;
use sare_lib::encryption::Decryptor;
use secrecy::{ExposeSecret, SecretBox};

use crate::{SareCLIError, common};

#[derive(FromArgs)]
/// Decrypt a SARE-encrypted file
#[argh(subcommand, name = "decrypt")]
pub struct DecryptCommand {
    #[argh(positional)]
    input_file: PathBuf,
    #[argh(positional)]
    output_file: PathBuf,
    /// masterkey id
    #[argh(option)]
    masterkey_id: Option<String>,
}

impl DecryptCommand {
    pub fn execute(&self) -> Result<(), SareCLIError> {
        self.decrypt()
    }

    fn decrypt(&self) -> Result<(), SareCLIError> {
        let mut input_file = File::open(&self.input_file)?;
        let mut output = common::AtomicOutput::new(&self.output_file)?;

        let file_header = Decryptor::decode_file_header_and_rewind(&mut input_file)?;

        if file_header.is_asymmetric() {
            let masterkey = common::get_master_key_from_cli(&self.masterkey_id)?;
            let decryptor = Decryptor::new(masterkey);

            println!("{} Starting asymmetric decryption...", "🔒".blue());
            let signature = decryptor.decrypt_with_recipient(&mut input_file, output.file())?;
            output.commit()?;

            println!(
                "{} File successfully decrypted!\n  📄 Input: {:?}\n  📂 Output: {:?}",
                "✅".green(),
                self.input_file,
                self.output_file
            );

            // The signature is already verified against the header and the
            // checksum of the decrypted file by the decryption itself
            if let Some(signature) = signature {
                println!(
                    "  {} Signature attached to the file is VALID\n  {} Signed by: {}",
                    "✅".green(),
                    "👤".blue(),
                    hex::encode_upper(signature.fullchain_fingerprint).cyan()
                );
            } else {
                println!("  {} No signature was attached to the file", "⚠️".yellow());
            }
        } else {
            let passphrase = common::read_cli_secret("Please enter passphrase for the file: ")?;
            let passphrase_bytes =
                SecretBox::new(passphrase.expose_secret().to_owned().into_bytes().into());

            println!("{} Starting symmetric decryption...", "🔐".blue());
            Decryptor::decrypt_with_passphrase(passphrase_bytes, &mut input_file, output.file())?;
            output.commit()?;

            println!(
                "{} File successfully decrypted\n  📄 Input: {:?}\n  📂 Output: {:?}",
                "✅".green(),
                self.input_file,
                self.output_file
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_input_does_not_delete_an_existing_output() {
        let directory = tempfile::tempdir().unwrap();
        let output_file = directory.path().join("output");
        std::fs::write(&output_file, b"existing data").unwrap();
        let command = DecryptCommand {
            input_file: directory.path().join("missing"),
            output_file: output_file.clone(),
            masterkey_id: None,
        };

        assert!(command.execute().is_err());
        assert_eq!(std::fs::read(output_file).unwrap(), b"existing data");
    }

    #[test]
    fn malformed_input_does_not_leave_an_output() {
        let directory = tempfile::tempdir().unwrap();
        let input_file = directory.path().join("input");
        let output_file = directory.path().join("output");
        std::fs::write(&input_file, b"not an encrypted file").unwrap();
        let command = DecryptCommand {
            input_file,
            output_file: output_file.clone(),
            masterkey_id: None,
        };

        assert!(command.execute().is_err());
        assert!(!output_file.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn input_cannot_be_used_as_output() {
        let directory = tempfile::tempdir().unwrap();
        let input_file = directory.path().join("input");
        std::fs::write(&input_file, b"existing data").unwrap();
        let command = DecryptCommand {
            input_file: input_file.clone(),
            output_file: input_file.clone(),
            masterkey_id: None,
        };

        assert!(command.execute().is_err());
        assert_eq!(std::fs::read(input_file).unwrap(), b"existing data");
    }
}
