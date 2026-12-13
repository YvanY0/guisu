//! Identity management for post-quantum age encryption.
//!
//! This module handles loading and managing age identities (private keys).

use crate::{Error, Recipient, Result};
use age::pq;
use age::secrecy::ExposeSecret;
use jiff::Timestamp;
use std::fmt;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::str::FromStr;

/// A post-quantum age identity (private key) for decryption.
#[derive(Clone)]
pub enum Identity {
    /// Post-quantum age identity.
    Pq(pq::Identity),
}

impl Identity {
    /// Generate a new random post-quantum age identity.
    #[must_use]
    pub fn generate() -> Self {
        Self::Pq(pq::Identity::generate())
    }

    /// Get the public key (recipient) for this identity.
    #[must_use]
    pub fn to_public(&self) -> Recipient {
        match self {
            Self::Pq(identity) => Recipient::from_pq(identity.to_public()),
        }
    }

    /// Get a reference to the inner identity as a trait object.
    pub(crate) fn as_dyn_identity(&self) -> &dyn age::Identity {
        match self {
            Self::Pq(identity) => identity,
        }
    }
}

impl FromStr for Identity {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        s.parse::<pq::Identity>()
            .map(Self::Pq)
            .map_err(|error| Error::InvalidIdentity {
                reason: error.to_owned(),
                path: "<string>".to_owned(),
            })
    }
}

impl fmt::Debug for Identity {
    /// Prints the *public* key, never the private one.
    ///
    /// `Display` deliberately exposes the secret (that is how identity
    /// files are written), so `Debug` must not: it is what ends up in
    /// `unwrap` messages, test output and error context.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity")
            .field(&self.to_public().to_string())
            .finish()
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pq(identity) => write!(f, "{}", identity.to_string().expose_secret()),
        }
    }
}

/// An identity file containing one or more post-quantum age identities.
pub struct IdentityFile {
    path: String,
    identities: Vec<Identity>,
}

impl IdentityFile {
    /// Load post-quantum identities from a file.
    ///
    /// The file should contain one identity per line in the age format.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or contains no valid identities.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_ref = path.as_ref();
        let path_str = path_ref.to_string_lossy().to_string();

        let file = fs::File::open(path_ref).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Error::IdentityNotFound {
                    path: path_str.clone(),
                }
            } else {
                Error::IdentityFile {
                    operation: "read".to_owned(),
                    path: path_str.clone(),
                    source: error,
                }
            }
        })?;

        let reader = BufReader::new(file);
        let mut identities = Vec::new();
        let mut line_num = 0;

        for line in reader.lines() {
            line_num += 1;
            let line = line.map_err(|error| Error::IdentityFile {
                operation: "read".to_owned(),
                path: path_str.clone(),
                source: error,
            })?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            match Identity::from_str(line) {
                Ok(identity) => identities.push(identity),
                Err(error) => {
                    return Err(Error::InvalidIdentity {
                        reason: format!(
                            "Invalid post-quantum identity on line {line_num}: {error}"
                        ),
                        path: path_str,
                    });
                }
            }
        }

        if identities.is_empty() {
            return Err(Error::InvalidIdentity {
                reason: "No valid post-quantum identities found in file".to_owned(),
                path: path_str,
            });
        }

        Ok(Self {
            path: path_str,
            identities,
        })
    }

    /// Save post-quantum identities to a file.
    ///
    /// This replaces the existing contents. On Unix, the file is written with
    /// owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn save<P: AsRef<Path>>(path: P, identities: &[Identity]) -> Result<()> {
        let path_ref = path.as_ref();
        let path_str = path_ref.to_string_lossy().to_string();
        let mut content = String::new();
        let now = Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.fZ");
        let _ = writeln!(content, "# created: {now}");

        for identity in identities {
            let public_key = identity.to_public();
            let _ = writeln!(content, "# public key: {public_key}");
            content.push_str(&identity.to_string());
            content.push('\n');
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path_ref)
                .map_err(|error| Error::IdentityFile {
                    operation: "write".to_owned(),
                    path: path_str.clone(),
                    source: error,
                })?;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .and_then(|()| file.set_len(0))
                .map_err(|error| Error::IdentityFile {
                    operation: "write".to_owned(),
                    path: path_str.clone(),
                    source: error,
                })?;
            file.write_all(content.as_bytes())
                .map_err(|error| Error::IdentityFile {
                    operation: "write".to_owned(),
                    path: path_str,
                    source: error,
                })?;
        }

        #[cfg(not(unix))]
        fs::write(path_ref, content).map_err(|error| Error::IdentityFile {
            operation: "write".to_string(),
            path: path_str,
            source: error,
        })?;

        Ok(())
    }

    /// Get the identity file path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Get the loaded identities.
    #[must_use]
    pub fn identities(&self) -> &[Identity] {
        &self.identities
    }

    /// Convert all identities in the file to recipients.
    #[must_use]
    pub fn to_recipients(&self) -> Vec<Recipient> {
        crate::identities_to_recipients(&self.identities)
    }

    /// Write recipients to the output.
    ///
    /// # Errors
    ///
    /// Returns an error if writing fails.
    pub fn write_recipients_file<W: Write>(&self, mut output: W) -> Result<()> {
        for recipient in self.to_recipients() {
            writeln!(output, "{recipient}")?;
        }
        Ok(())
    }
}

/// Load post-quantum age identities from a file.
///
/// The file should contain one identity per line, with blank lines and comments ignored.
///
/// # Errors
///
/// Returns an error if the file cannot be read or contains no valid identity data.
///
/// # Examples
///
/// ```no_run
/// use guisu_crypto::load_identities;
/// use std::path::Path;
///
/// let identities = load_identities(Path::new("~/.config/guisu/key.txt")).unwrap();
/// ```
pub fn load_identities<P: AsRef<Path>>(path: P) -> Result<Vec<Identity>> {
    Ok(IdentityFile::load(path)?.identities().to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn identity_generation_uses_pq_format() {
        let identity = Identity::generate();
        assert!(identity.to_string().starts_with("AGE-SECRET-KEY-PQ-"));
        assert!(identity.to_public().to_string().starts_with("age1pq"));
    }

    #[test]
    fn identity_roundtrips_through_string() {
        let identity = Identity::generate();
        let parsed: Identity = identity.to_string().parse().unwrap();
        assert_eq!(parsed.to_string(), identity.to_string());
        assert_eq!(
            parsed.to_public().to_string(),
            identity.to_public().to_string()
        );
    }

    #[test]
    fn identity_file_save_load_and_recipients() {
        let file = NamedTempFile::new().unwrap();
        let identities = vec![Identity::generate(), Identity::generate()];
        IdentityFile::save(file.path(), &identities).unwrap();

        let loaded = IdentityFile::load(file.path()).unwrap();
        assert_eq!(loaded.identities().len(), 2);
        for (actual, expected) in loaded.identities().iter().zip(&identities) {
            assert_eq!(actual.to_string(), expected.to_string());
        }

        let recipients = loaded.to_recipients();
        assert_eq!(recipients.len(), 2);
        assert!(
            recipients
                .iter()
                .all(|recipient| recipient.to_string().starts_with("age1pq"))
        );
    }

    #[test]
    fn identity_file_with_mixed_validity_is_rejected() {
        let file = NamedTempFile::new().unwrap();
        let identity = Identity::generate();
        fs::write(file.path(), format!("{identity}\nnot an identity\n")).unwrap();
        assert!(matches!(
            IdentityFile::load(file.path()),
            Err(Error::InvalidIdentity { .. })
        ));
    }

    #[test]
    fn missing_identity_file_is_reported() {
        assert!(matches!(
            IdentityFile::load("/nonexistent/guisu-pq-identity.txt"),
            Err(Error::IdentityNotFound { .. })
        ));
    }
}
