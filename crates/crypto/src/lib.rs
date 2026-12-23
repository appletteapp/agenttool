//! Encryption for stored secrets (docs/THREAT_MODEL.md "Stolen keys and
//! credentials"). M3 seals TOTP secrets and OAuth sign-in state under one
//! master key; M4 adds per-workspace data keys on top (envelope encryption).
//!
//! XChaCha20-Poly1305 (chacha20poly1305 0.11, https://docs.rs/chacha20poly1305/0.11.0):
//! 24-byte random nonces are safe to generate per message. Sealed blobs are
//! `version (1) || nonce (24) || ciphertext+tag`. Associated data binds a blob
//! to its row (for example the user id), so ciphertexts can't be swapped.

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

const VERSION: u8 = 1;
const NONCE: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SEALANT_MASTER_KEY must be 32 bytes, base64-encoded")]
    BadKey,
    #[error("couldn't encrypt")]
    Seal,
    #[error("couldn't decrypt: wrong key, wrong row, or tampered data")]
    Open,
    #[error("no randomness available")]
    Random,
}

#[derive(Clone)]
pub struct Sealer {
    cipher: XChaCha20Poly1305,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer([key hidden])")
    }
}

impl Sealer {
    /// From a base64-encoded 32-byte key.
    pub fn from_base64(key: &str) -> Result<Self, Error> {
        let raw = STANDARD.decode(key.trim()).map_err(|_| Error::BadKey)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&raw).map_err(|_| Error::BadKey)?;
        Ok(Self { cipher })
    }

    pub fn seal(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        let ct = self
            .cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
            .map_err(|_| Error::Seal)?;
        let mut out = Vec::with_capacity(1 + NONCE + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        if blob.len() < 1 + NONCE + 16 || blob[0] != VERSION {
            return Err(Error::Open);
        }
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&blob[1..1 + NONCE]);
        self.cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &blob[1 + NONCE..],
                    aad,
                },
            )
            .map_err(|_| Error::Open)
    }
}

/// `n` random bytes, hex-encoded: session cookies, CSRF and email tokens.
pub fn random_hex(n: usize) -> Result<String, Error> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(hex::encode(b))
}

/// A fresh base64 master key, for `.env` setup.
pub fn new_master_key() -> Result<String, Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(STANDARD.encode(b))
}

/// Envelope encryption (docs/AI.md "Bring your own key"): each workspace has
/// a random data key sealed by the master key; its secrets are sealed by the
/// data key. Rotating the master key re-seals data keys only.
pub struct Envelope;

impl Envelope {
    fn ws_aad(workspace: &str) -> Vec<u8> {
        format!("workspace-key:{workspace}").into_bytes()
    }

    fn secret_aad(workspace: &str, item: &str) -> Vec<u8> {
        format!("workspace-secret:{workspace}:{item}").into_bytes()
    }

    /// A new data key for `workspace`, sealed by `master`.
    pub fn new_data_key(master: &Sealer, workspace: &str) -> Result<Vec<u8>, Error> {
        let mut dk = [0u8; 32];
        getrandom::fill(&mut dk).map_err(|_| Error::Random)?;
        master.seal(&dk, &Self::ws_aad(workspace))
    }

    fn data_key(master: &Sealer, workspace: &str, wrapped: &[u8]) -> Result<Sealer, Error> {
        let raw = master.open(wrapped, &Self::ws_aad(workspace))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&raw).map_err(|_| Error::BadKey)?;
        Ok(Sealer { cipher })
    }

    /// Seals `secret` (an API key) for one row: `item` is the row's id.
    pub fn seal(
        master: &Sealer,
        workspace: &str,
        wrapped: &[u8],
        item: &str,
        secret: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Self::data_key(master, workspace, wrapped)?.seal(secret, &Self::secret_aad(workspace, item))
    }

    pub fn open(
        master: &Sealer,
        workspace: &str,
        wrapped: &[u8],
        item: &str,
        blob: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Self::data_key(master, workspace, wrapped)?.open(blob, &Self::secret_aad(workspace, item))
    }
}

/// Constant-time equality for tokens.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trip_needs_the_same_key_and_row() {
        let s = Sealer::from_base64(&new_master_key().unwrap()).unwrap();
        let blob = s.seal(b"JBSWY3DPEHPK3PXP", b"user-1").unwrap();
        assert_eq!(s.open(&blob, b"user-1").unwrap(), b"JBSWY3DPEHPK3PXP");
        assert!(
            s.open(&blob, b"user-2").is_err(),
            "a blob moved to another row must not open"
        );
        let other = Sealer::from_base64(&new_master_key().unwrap()).unwrap();
        assert!(other.open(&blob, b"user-1").is_err());
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(s.open(&tampered, b"user-1").is_err());
        assert_ne!(
            s.seal(b"x", b"").unwrap(),
            s.seal(b"x", b"").unwrap(),
            "nonces differ"
        );
    }

    #[test]
    fn bad_keys_are_refused() {
        assert!(Sealer::from_base64("short").is_err());
        assert!(Sealer::from_base64(&STANDARD.encode([0u8; 16])).is_err());
        assert!(format!("{:?}", Sealer::from_base64(&new_master_key().unwrap()).unwrap()).contains("hidden"));
    }

    #[test]
    fn envelope_binds_secrets_to_workspace_and_row() {
        let m = Sealer::from_base64(&new_master_key().unwrap()).unwrap();
        let dk = Envelope::new_data_key(&m, "ws1").unwrap();
        let blob = Envelope::seal(&m, "ws1", &dk, "key1", b"sk-secret").unwrap();
        assert_eq!(
            Envelope::open(&m, "ws1", &dk, "key1", &blob).unwrap(),
            b"sk-secret"
        );
        assert!(
            Envelope::open(&m, "ws1", &dk, "key2", &blob).is_err(),
            "moved to another row"
        );
        assert!(
            Envelope::open(&m, "ws2", &dk, "key1", &blob).is_err(),
            "moved to another workspace"
        );
        let dk2 = Envelope::new_data_key(&m, "ws1").unwrap();
        assert!(
            Envelope::open(&m, "ws1", &dk2, "key1", &blob).is_err(),
            "another data key"
        );
        // A data key is not a master-key-sealed secret: the two can't be swapped.
        assert!(m.open(&blob, b"workspace-secret:ws1:key1").is_err());
    }

    #[test]
    fn constant_time_compare() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
    }
}
