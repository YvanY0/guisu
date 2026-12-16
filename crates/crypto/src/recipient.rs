//! Post-quantum recipient types for age encryption.

use age::pq;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fmt::Write as _;
use std::str::FromStr;

/// A post-quantum recipient for age encryption.
///
/// A recipient is a public key, so it is safe to print.
#[derive(Clone, Debug)]
pub enum Recipient {
    /// Post-quantum age recipient.
    Pq(pq::Recipient),
}

impl Recipient {
    /// Convert to a boxed trait object for use with age encryption.
    #[must_use]
    pub fn to_boxed(&self) -> Box<dyn age::Recipient + Send> {
        match self {
            Self::Pq(recipient) => Box::new(recipient.clone()),
        }
    }

    /// Create from a post-quantum recipient.
    #[must_use]
    pub fn from_pq(recipient: pq::Recipient) -> Self {
        Self::Pq(recipient)
    }

    /// Return a short fingerprint for this recipient.
    ///
    /// The fingerprint is the first 16 hex characters of the SHA-256 hash of
    /// the canonical recipient string. Displaying it keeps terminal output
    /// readable; the full key is still required to encrypt.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.to_string().as_bytes());
        let mut fingerprint = String::with_capacity(16);
        for byte in digest.iter().take(8) {
            let _ = write!(fingerprint, "{byte:02x}");
        }
        fingerprint
    }
}

impl From<pq::Recipient> for Recipient {
    fn from(recipient: pq::Recipient) -> Self {
        Self::Pq(recipient)
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pq(recipient) => write!(f, "{recipient}"),
        }
    }
}

impl FromStr for Recipient {
    type Err = crate::Error;

    fn from_str(s: &str) -> crate::Result<Self> {
        s.parse::<pq::Recipient>()
            .map(Self::Pq)
            .map_err(|e| crate::Error::InvalidRecipient {
                recipient: s.to_owned(),
                reason: e.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::Identity;

    #[test]
    fn pq_recipient_roundtrips_through_string() {
        let recipient = Identity::generate().to_public();
        let encoded = recipient.to_string();
        let parsed: Recipient = encoded.parse().unwrap();
        assert!(matches!(parsed, Recipient::Pq(_)));
        assert_eq!(parsed.to_string(), encoded);
        assert!(encoded.starts_with("age1pq"));
    }

    #[test]
    fn pq_recipient_fingerprint_is_short_and_stable() {
        let recipient = Identity::generate().to_public();
        let fingerprint = recipient.fingerprint();
        assert_eq!(fingerprint.len(), 16);
        assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fingerprint, recipient.fingerprint());
        assert_ne!(fingerprint, Identity::generate().to_public().fingerprint());
    }

    #[test]
    fn pq_recipient_encrypts_and_decrypts() {
        let identity = Identity::generate();
        let recipient = identity.to_public();
        let encrypted = crate::encrypt(b"secret", &[recipient]).unwrap();
        assert_eq!(crate::decrypt(&encrypted, &[identity]).unwrap(), b"secret");
    }

    #[test]
    fn invalid_recipient_is_rejected() {
        assert!("age1invalid".parse::<Recipient>().is_err());
    }
}
