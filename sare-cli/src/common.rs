use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use colored::*;
use rpassword;
use sare_lib::{
    certificate::Certificate,
    keys::{MasterKey, SharedPublicKey},
};
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;

use crate::{db::SareDB, error::SareCLIError};

pub const DEFAULT_SARE_DIRECTORY: &str = ".sare";
pub const DB_FILE: &str = "saredb.json";

/// Keep new output private and leave existing paths untouched, even on failure
pub struct AtomicOutput {
    temporary: tempfile::NamedTempFile,
    destination: PathBuf,
}

impl AtomicOutput {
    pub fn new(destination: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(destination) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Output already exists",
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        Ok(Self {
            temporary: tempfile::NamedTempFile::new_in(parent)?,
            destination: destination.to_owned(),
        })
    }

    pub fn file(&mut self) -> &mut File {
        self.temporary.as_file_mut()
    }

    pub fn commit(self) -> io::Result<()> {
        self.temporary.as_file().sync_all()?;
        self.temporary
            .persist_noclobber(&self.destination)
            .map_err(|err| err.error)?;
        Ok(())
    }
}

pub fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut output = AtomicOutput::new(path)?;
    output.file().write_all(data)?;
    output.commit()
}

pub fn random_confirmaton_string(len: usize) -> String {
    use rand::Rng;

    let charset = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut s = String::with_capacity(len);

    while s.len() < len {
        let mut buffer = [0u8; 32];
        rand::rng().fill_bytes(&mut buffer);

        for byte in buffer {
            if s.len() == len {
                break;
            }

            // Rejection sampling keeps every character equally likely
            if (byte as usize) < (256 / charset.len()) * charset.len() {
                s.push(charset[byte as usize % charset.len()] as char);
            }
        }
    }

    s
}

pub fn get_recipient_from_cli(
    recipient_id: &Option<String>,
) -> Result<SharedPublicKey, SareCLIError> {
    let sare_db = SareDB::import_from_json_file()?;

    if sare_db.recipients.is_empty() {
        println!(
            "{}",
            "⚠ No recipients found. Use `recipient add` command first.".yellow()
        );
        return Err(SareCLIError::Unexpected("no recipients found".into()));
    }

    let recipient_id = if let Some(recipient_id) = recipient_id {
        sare_db
            .resolve_recipient_fingerprint(recipient_id)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| recipient_id.to_ascii_uppercase())
    } else {
        println!("{}", "No recipient specified. Choose from the list:".cyan());

        let mut entries: Vec<_> = sare_db.recipients.iter().collect();
        entries.sort_by_key(|(k, _)| *k);

        for (idx, (_key, rec)) in entries.iter().enumerate() {
            println!("{}. {}", idx + 1, rec.fullchain_fingerprint);
        }

        let index_input = get_confirmed_input("Enter recipient number: ")?;
        let index: usize = index_input
            .parse()
            .map_err(|e: std::num::ParseIntError| SareCLIError::Unexpected(e.to_string()))?;

        if let Some((_key, value)) = entries.get(index - 1) {
            value.fullchain_fingerprint.clone()
        } else {
            println!("{} {}", "❌ Invalid index:".red(), index);
            return Err(SareCLIError::Unexpected("invalid recipient index".into()));
        }
    };

    let sare_directory = prepare_sare_directory()?;
    let recipient_file = sare_directory
        .join("recipients")
        .join(format!("RECIPIENT_{recipient_id}.pem"));

    load_public_key_with_validation(&recipient_file, &sare_directory)
}

pub fn validation_path(directory: &Path, fingerprint: &[u8; 32]) -> PathBuf {
    directory
        .join("validations")
        .join(format!("VALID_{}.asc", hex::encode_upper(fingerprint)))
}

/// Prefer a separate certificate, while retaining support for legacy PEM bundles.
pub fn load_public_key_with_validation(
    path: &Path,
    directory: &Path,
) -> Result<SharedPublicKey, SareCLIError> {
    let mut key = SharedPublicKey::import(&sare_lib::read_object(File::open(path)?)?)?;
    let certificate_path =
        validation_path(directory, &key.fullchain_public_key.calculate_fingerprint());
    match File::open(certificate_path) {
        Ok(file) => key.attach_validation_certificate(Certificate::import(file)?)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(key)
}

/// Endorsement trust comes from known local public keys, never from possessing
/// or unlocking an arbitrary private key chosen in a prompt.
pub fn validation_is_trusted(
    certificate: &Certificate,
    directory: &Path,
) -> Result<bool, SareCLIError> {
    let db = SareDB::import_from_json_file()?;
    for association in db.key_associations.values() {
        let path = directory
            .join("public_keys")
            .join(format!("PUB_{}.pem", association.public_key_id));
        let key = SharedPublicKey::import(&sare_lib::read_object(File::open(path)?)?)?;
        if certificate
            .verify_with_issuer(
                &key.fullchain_public_key.signature_public_key,
                get_now_timestamp(),
            )
            .unwrap_or(false)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn get_master_key_from_cli(masterkey_id: &Option<String>) -> Result<MasterKey, SareCLIError> {
    let sare_db = SareDB::import_from_json_file()?;
    let associated_keys = sare_db.key_associations;

    if associated_keys.is_empty() {
        println!(
            "{}",
            "⚠ No master keys found. Use `masterkey generate` first.".yellow()
        );
        return Err(SareCLIError::Unexpected("no master keys found".into()));
    }

    let masterkey_id = if let Some(masterkey_id) = masterkey_id {
        masterkey_id.to_owned()
    } else {
        println!(
            "{}",
            "No master key specified. Choose from the list:".cyan()
        );

        let mut entries: Vec<_> = associated_keys.iter().collect();
        entries.sort_by_key(|(k, _)| *k);

        for (idx, (id, _)) in entries.iter().enumerate() {
            println!("{}. {}", idx + 1, id);
        }

        let index_input = get_confirmed_input("Enter master key number: ")?;
        let index: usize = index_input
            .parse()
            .map_err(|e: std::num::ParseIntError| SareCLIError::Unexpected(e.to_string()))?;

        if let Some((id, _)) = entries.get(index - 1) {
            id.to_owned().to_string()
        } else {
            println!("{} {}", "❌ Invalid index:".red(), index);
            return Err(SareCLIError::Unexpected("invalid master key index".into()));
        }
    };

    let sare_directory = prepare_sare_directory()?;
    let masterkey_file =
        File::open(sare_directory.join(format!("private_keys/MASTER_{masterkey_id}.pem")))?;
    let secret_key_format = MasterKey::decode_pem(masterkey_file)?;

    let passphrase = if secret_key_format.encryption_metadata.is_some() {
        let input_passphrase = read_cli_secret("Please enter your passphrase: ")?;
        let passphrase_bytes =
            secrecy::SecretBox::new(input_passphrase.expose_secret().as_bytes().into());
        Some(passphrase_bytes)
    } else {
        None
    };

    Ok(MasterKey::import(secret_key_format, passphrase)?)
}

pub fn get_now_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time is before UNIX EPOCH")
        .as_secs()
}

pub fn human_readable_duration_to_timestamp(duration: &str) -> Result<Option<u64>, SareCLIError> {
    let duration_in_second = duration_str::parse(duration)
        .map_err(|e| SareCLIError::Unexpected(format!("Failed to parse duration: {e}")))?;

    let expiry_timestamp = SystemTime::now() + duration_in_second;
    let target_time = expiry_timestamp
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| SareCLIError::Unexpected(e.to_string()))?;

    Ok(Some(target_time))
}

pub fn format_expiry_date(expiry_timestamp: Option<u64>) -> String {
    match expiry_timestamp {
        Some(timestamp) => i64::try_from(timestamp)
            .ok()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
            .date()
            .to_string(),
        None => "Never".to_string(),
    }
}

pub fn read_cli_secret(prompt: impl ToString) -> Result<SecretString, String> {
    rpassword::prompt_password(prompt)
        .map_err(|e| e.to_string())
        .map(Into::into)
}

pub fn create_directory(path: &PathBuf) -> Result<PathBuf, SareCLIError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    match builder.create(path) {
        Ok(()) => log::debug!("Directory {} created", path.to_string_lossy()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(SareCLIError::Unexpected(
                    "SARE directory must not be a symlink".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            log::debug!("Directory {} exists, skipping", path.to_string_lossy());
        }
        Err(err) => return Err(err.into()),
    }
    Ok(path.to_owned())
}

pub fn prepare_sare_directory() -> Result<PathBuf, SareCLIError> {
    let home_directory = dirs::home_dir()
        .ok_or_else(|| SareCLIError::Unexpected("Home directory could not be found".into()))?;
    let sare_directory = create_directory(&home_directory.join(DEFAULT_SARE_DIRECTORY))?;

    for sub in [
        "private_keys",
        "public_keys",
        "revocations",
        "recipients",
        "validations",
    ] {
        create_directory(&sare_directory.join(sub))?;
    }

    let temp_dir = create_directory(&sare_directory.join(".temp"))?;
    for sub in [
        "private_keys",
        "public_keys",
        "revocations",
        "recipients",
        "validations",
    ] {
        create_directory(&temp_dir.join(sub))?;
    }

    Ok(sare_directory)
}

pub fn get_confirmed_input(prompt: &str) -> Result<String, SareCLIError> {
    loop {
        print!("{} ", prompt.cyan().bold());
        io::stdout().flush().unwrap();

        let mut input = String::new();
        match io::stdin().read_line(&mut input) {
            Ok(0) => {
                println!();
                return Err(SareCLIError::Unexpected(
                    "input closed before a value was provided".into(),
                ));
            }
            Ok(_) => {}
            Err(_) => {
                println!("{}", "❌ Error reading input. Try again.".red());
                continue;
            }
        }

        let input = input.trim().to_string();
        print!("You entered '{}'. Confirm (y/N): ", input);
        io::stdout().flush().unwrap();

        let mut confirmation = String::new();
        match io::stdin().read_line(&mut confirmation) {
            Ok(0) => {
                println!();
                return Err(SareCLIError::Unexpected(
                    "input closed before confirmation was provided".into(),
                ));
            }
            Ok(_) => {}
            Err(_) => {
                println!("{}", "❌ Error reading confirmation.".red());
                continue;
            }
        }

        match confirmation.trim().to_lowercase().as_str() {
            "y" => return Ok(input),
            "n" => println!("{}", "Let's try again.".yellow()),
            _ => println!("{}", "Invalid response. Enter 'y' or 'N'.".yellow()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_dates_use_utc() {
        assert_eq!(format_expiry_date(None), "Never");
        assert_eq!(format_expiry_date(Some(86_399)), "1970-01-01");
        assert_eq!(format_expiry_date(Some(86_400)), "1970-01-02");
    }

    #[test]
    fn output_is_only_published_on_commit() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("output");

        {
            let mut output = AtomicOutput::new(&destination).unwrap();
            output.file().write_all(b"partial plaintext").unwrap();
            assert!(!destination.exists());
        }
        assert!(!destination.exists());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        let mut output = AtomicOutput::new(&destination).unwrap();
        output.file().write_all(b"authenticated plaintext").unwrap();
        output.commit().unwrap();
        assert_eq!(fs::read(destination).unwrap(), b"authenticated plaintext");
    }

    #[test]
    fn existing_outputs_are_never_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("output");
        fs::write(&destination, b"existing data").unwrap();
        assert!(AtomicOutput::new(&destination).is_err());
        assert_eq!(fs::read(destination).unwrap(), b"existing data");
    }

    #[test]
    fn output_created_before_commit_is_not_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("output");
        let mut output = AtomicOutput::new(&destination).unwrap();
        output.file().write_all(b"new data").unwrap();
        fs::write(&destination, b"existing data").unwrap();
        assert!(output.commit().is_err());
        assert_eq!(fs::read(destination).unwrap(), b"existing data");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn private_paths_have_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let private_directory = directory.path().join("private");
        create_directory(&private_directory).unwrap();
        let destination = private_directory.join("secret");
        write_private_file(&destination, b"secret").unwrap();

        assert_eq!(
            fs::metadata(&private_directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Existing directories from older versions are tightened as well
        fs::set_permissions(&private_directory, fs::Permissions::from_mode(0o755)).unwrap();
        create_directory(&private_directory).unwrap();
        assert_eq!(
            fs::metadata(private_directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_outputs_and_private_directories_are_rejected() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("missing");
        let link = directory.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(AtomicOutput::new(&link).is_err());
        assert!(create_directory(&link).is_err());
        assert!(!target.exists());
    }
}
