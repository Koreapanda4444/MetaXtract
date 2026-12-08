use std::{fmt, io};
use zeroize::Zeroizing;

/// A session-only credential for the explicitly selected next scan roots.
/// It is never forwarded to nested inputs or another queued scan, serialized,
/// cached, placed in request files, or formatted as plaintext. An empty supplied
/// value is distinct from absence and attempts the format's empty password.
pub struct SessionSecret(Zeroizing<Vec<u8>>);
impl SessionSecret {
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> io::Result<Self> {
        if bytes.len() > 16384 || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid protected-input password length or NUL",
            ));
        }
        Ok(Self(bytes))
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecret([redacted])")
    }
}

/// Compatibility name for callers of the original PDF-only API.
pub type PdfPassword = SessionSecret;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_debug_is_redacted_and_invalid_inputs_are_rejected() {
        let password = PdfPassword::new(Zeroizing::new(b"never-print-this".to_vec())).unwrap();
        assert!(!format!("{password:?}").contains("never-print-this"));
        let empty = SessionSecret::new(Zeroizing::new(Vec::new())).unwrap();
        assert!(empty.bytes().is_empty());
        assert_eq!(format!("{empty:?}"), "SessionSecret([redacted])");
        assert!(PdfPassword::new(Zeroizing::new(vec![0])).is_err());
        assert!(PdfPassword::new(Zeroizing::new(vec![1; 16385])).is_err());
    }
}
