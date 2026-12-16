//! Checked byte-oriented primitives. Provider types never cross this boundary.
//!
//! Secret input borrows remain the caller's erasure responsibility. Secret and
//! SecretBytes zeroize on drop and do not implement Clone or expose bytes in
//! Debug. This is buffer hygiene, not an audit of every provider temporary.
//! M1's unpatched secretstream provider does not erase its private retained
//! key/state copies. That requirement is deferred to release (release-todo item 1).

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

pub mod aead;
pub mod agreement;
pub mod digest;
pub mod kem;
pub mod persona;
pub mod pow_inner;
pub mod secretstream;
pub mod sign;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    Entropy,
    InvalidEncoding,
    InvalidPoint,
    InvalidSignature,
    InvalidKey,
    Authentication,
    Postage,
    Derivation,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "crypto: {self:?}")
    }
}

impl std::error::Error for CryptoError {}

/// Constant-time byte comparison for equal-length inputs. Length is public.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

/// Owned secret bytes. Explicit access does not transfer erasure responsibility.
pub struct Secret<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> Secret<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("len", &N)
            .finish_non_exhaustive()
    }
}

/// Owned authenticated plaintext; zeroizes its allocation on drop.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// OS-backed entropy only. Partial output is erased if the OS reports failure.
pub fn fill_random(destination: &mut [u8]) -> Result<(), CryptoError> {
    fill_random_with(destination, getrandom::fill)
}

fn fill_random_with<E>(
    destination: &mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<(), CryptoError> {
    if fill(destination).is_err() {
        destination.zeroize();
        return Err(CryptoError::Entropy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_access_and_debug_are_explicit() {
        let secret = Secret::new([123; 32]);
        assert_eq!(secret.as_bytes(), &[123; 32]);
        assert!(!format!("{secret:?}").contains("123"));
        let bytes = SecretBytes::new(vec![123; 3]);
        assert_eq!(bytes.as_slice(), &[123; 3]);
        assert!(!format!("{bytes:?}").contains("123"));
    }

    #[test]
    fn entropy_failure_erases_partial_output() {
        let mut bytes = [9; 8];
        let result = fill_random_with(&mut bytes, |out| {
            out[0] = 12;
            Err(())
        });
        assert_eq!(result, Err(CryptoError::Entropy));
        assert_eq!(bytes, [0; 8]);
        fill_random_with(&mut bytes, |out| {
            out.fill(7);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(bytes, [7; 8]);
    }

    #[test]
    fn constant_time_comparison_checks_all_bytes_and_lengths() {
        assert!(constant_time_eq(&[1, 2], &[1, 2]));
        assert!(!constant_time_eq(&[1, 2], &[1, 3]));
        assert!(!constant_time_eq(&[1, 2], &[1]));
        assert!(constant_time_eq(&[], &[]));
    }
}
