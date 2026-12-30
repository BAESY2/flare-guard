//! Per-device seed and deterministic key derivation.
//!
//! Every install has its own 256-bit seed. All decoy names, locations,
//! wording and puzzle parameters are derived from it with HMAC-SHA256, so two
//! devices never share a layout, and the owner can later prove that a string
//! seen in a leak ("marker") came from this device.

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

use crate::util;

type HmacSha256 = Hmac<Sha256>;

const DOMAIN: &str = "flare-guard/v1/";

#[derive(Clone, PartialEq, Eq)]
pub struct Seed([u8; 32]);

impl std::fmt::Debug for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print seed material.
        write!(f, "Seed(device {})", self.device_id())
    }
}

impl Seed {
    /// Fresh seed from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("OS random source failed: {e}"))?;
        Ok(Seed(b))
    }

    pub fn from_bytes(b: [u8; 32]) -> Self {
        Seed(b)
    }

    /// Accepts either 64 hex characters (used verbatim) or any other
    /// non-empty string, which is hashed with SHA-256 (a passphrase seed,
    /// handy for reproducible test installs).
    pub fn from_user_input(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            bail!("seed must not be empty");
        }
        if s.len() == 64 {
            if let Some(bytes) = util::unhex(s) {
                let mut b = [0u8; 32];
                b.copy_from_slice(&bytes);
                return Ok(Seed(b));
            }
        }
        let digest = Sha256::digest(s.as_bytes());
        let mut b = [0u8; 32];
        b.copy_from_slice(&digest);
        Ok(Seed(b))
    }

    pub fn to_hex(&self) -> String {
        util::hex(&self.0)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read seed file {}", path.display()))?;
        let bytes = util::unhex(text.trim()).filter(|b| b.len() == 32);
        match bytes {
            Some(bytes) => {
                let mut b = [0u8; 32];
                b.copy_from_slice(&bytes);
                Ok(Seed(b))
            }
            None => bail!("seed file {} is corrupt", path.display()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        util::atomic_write(path, self.to_hex().as_bytes())
            .with_context(|| format!("cannot write seed file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// 32 derived bytes for a purpose label.
    pub fn derive(&self, label: &str) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("hmac accepts any key length");
        mac.update(DOMAIN.as_bytes());
        mac.update(label.as_bytes());
        let out = mac.finalize().into_bytes();
        let mut b = [0u8; 32];
        b.copy_from_slice(&out);
        b
    }

    /// Deterministic RNG stream for a purpose label.
    pub fn rng(&self, label: &str) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(self.derive(label))
    }

    /// Short public identifier of this device. Not reversible to the seed.
    pub fn device_id(&self) -> String {
        util::hex(&self.derive("device-id")[..6])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    #[test]
    fn derivation_is_deterministic_and_label_separated() {
        let s = Seed::from_user_input("test").unwrap();
        assert_eq!(s.derive("a"), s.derive("a"));
        assert_ne!(s.derive("a"), s.derive("b"));
        let mut r1 = s.rng("x");
        let mut r2 = s.rng("x");
        assert_eq!(r1.next_u64(), r2.next_u64());
        let other = Seed::from_user_input("test2").unwrap();
        assert_ne!(s.derive("a"), other.derive("a"));
        assert_ne!(s.device_id(), other.device_id());
    }

    #[test]
    fn hex_seed_is_used_verbatim() {
        let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let s = Seed::from_user_input(hex).unwrap();
        assert_eq!(s.to_hex(), hex);
        assert!(Seed::from_user_input("  ").is_err());
    }

    #[test]
    fn save_load_roundtrip_and_debug_hides_seed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("seed");
        let s = Seed::generate().unwrap();
        s.save(&p).unwrap();
        assert_eq!(Seed::load(&p).unwrap(), s);
        assert!(!format!("{s:?}").contains(&s.to_hex()));
        fs::write(&p, "nonsense").unwrap();
        assert!(Seed::load(&p).is_err());
    }
}
