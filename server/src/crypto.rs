use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{bail, Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const SIGNING_PREFIX: &str = "dingo-v1";

static DUMMY_PASSWORD_HASH: OnceLock<String> = OnceLock::new();

/// Hash a plaintext password with Argon2id and a fresh CSPRNG salt.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?
        .to_string();
    Ok(hash)
}

/// Verify a plaintext password against a stored Argon2id PHC hash.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Perform an Argon2id verification against a dummy hash to reduce timing
/// differences when an account does not exist.
pub fn dummy_verify_password(password: &str) {
    let dummy = DUMMY_PASSWORD_HASH.get_or_init(|| {
        hash_password("dingo-dummy-constant-time-sentinel")
            .expect("dummy password hash generation must succeed")
    });
    let _ = verify_password(password, dummy);
}

/// Generate a 256-bit cryptographically random session bearer token.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Compute lowercase hex SHA-256 digest of a bearer token for storage/lookup.
pub fn hash_session_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Compute lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

pub const MIN_ADMIN_TOKEN_BYTES: usize = 32;

/// Compute raw 32-byte SHA-256 digest of arbitrary bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute standard base64 SHA-256 digest of arbitrary bytes (e.g. for CSP `'sha256-...'` hashes).
pub fn sha256_base64(data: &[u8]) -> String {
    STANDARD.encode(sha256_bytes(data))
}

/// Constant-time equality over two fixed-size 32-byte digests.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verifier for the admin bearer token. Stores only the SHA-256 digest of the token
/// (never plaintext) and verifies candidates in constant time without length leakage.
#[derive(Clone)]
pub struct AdminTokenVerifier {
    digest: [u8; 32],
}

impl std::fmt::Debug for AdminTokenVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTokenVerifier")
            .field("configured", &true)
            .finish()
    }
}

impl AdminTokenVerifier {
    pub fn from_token(token: &str) -> Result<Self> {
        if token.len() < MIN_ADMIN_TOKEN_BYTES {
            bail!(
                "DINGO_ADMIN_TOKEN must be at least {MIN_ADMIN_TOKEN_BYTES} bytes of strong random text"
            );
        }
        if token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("DINGO_ADMIN_TOKEN cannot contain whitespace or control characters");
        }
        Ok(Self {
            digest: sha256_bytes(token.as_bytes()),
        })
    }

    pub fn verify(&self, candidate: &str) -> bool {
        let candidate_digest = sha256_bytes(candidate.as_bytes());
        constant_time_eq_32(&self.digest, &candidate_digest)
    }
}

/// Build the exact wire-contract signing payload:
/// `"dingo-v1\n{deviceId}\n{revision}\n{expiresAt}\n{yaml}"`
/// with actual LF separators and verbatim `yaml`, no extra trailing newline.
pub fn build_config_signing_message(
    device_id: &str,
    revision: u64,
    expires_at: i64,
    yaml: &str,
) -> String {
    format!("{SIGNING_PREFIX}\n{device_id}\n{revision}\n{expires_at}\n{yaml}")
}

/// Verify a base64 Ed25519 signature over a config payload using a base64 raw 32-byte public key.
pub fn verify_config_signature(
    public_key_b64: &str,
    device_id: &str,
    revision: u64,
    expires_at: i64,
    yaml: &str,
    signature_b64: &str,
) -> Result<()> {
    let pub_bytes = STANDARD
        .decode(public_key_b64.trim())
        .context("invalid base64 public key")?;
    let pub_array: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must decode to 32 raw bytes"))?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_array).context("invalid Ed25519 public key")?;

    let sig_bytes = STANDARD
        .decode(signature_b64.trim())
        .context("invalid base64 signature")?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must decode to 64 raw bytes"))?;
    let signature = Signature::from_bytes(&sig_array);

    let message = build_config_signing_message(device_id, revision, expires_at, yaml);
    verifying_key
        .verify(message.as_bytes(), &signature)
        .context("Ed25519 signature verification failed")
}

/// Ed25519 signing key holder. Never implements Display or Debug printing secrets.
#[derive(Clone)]
pub struct ProfileSigner {
    signing_key: SigningKey,
}

impl std::fmt::Debug for ProfileSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileSigner")
            .field("public_key", &self.public_key_base64())
            .finish()
    }
}

impl ProfileSigner {
    /// Load an existing Ed25519 signing key from `path`, or create one atomically with 0600 permissions.
    /// Returns `(signer, created)`.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            return Ok((Self::load(path)?, false));
        }

        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let seed = signing_key.to_bytes();

        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("signing.key"),
            Uuid::new_v4()
        );
        let tmp_path = path.with_file_name(tmp_name);

        write_secret_file(&tmp_path, &seed)?;

        // Atomically link into place without overwriting if another process created it concurrently.
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Ok((Self { signing_key }, true))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                Ok((Self::load(path)?, false))
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(e).with_context(|| format!("failed to install signing key at {}", path.display()))
            }
        }
    }

    /// Load an existing Ed25519 signing key from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("failed to read signing key at {}", path.display()))?;
        if raw.len() != 32 {
            bail!(
                "invalid signing key length at {}: expected 32 bytes, found {}",
                path.display(),
                raw.len()
            );
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(Self { signing_key })
    }

    /// Atomically replace the signing key at `path` with a newly generated keypair.
    pub fn rotate(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let seed = signing_key.to_bytes();

        let tmp_name = format!(
            ".{}.rotate.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("signing.key"),
            Uuid::new_v4()
        );
        let tmp_path = path.with_file_name(tmp_name);
        write_secret_file(&tmp_path, &seed)?;

        fs::rename(&tmp_path, path).with_context(|| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to replace signing key at {}", path.display())
        })?;

        Ok(Self { signing_key })
    }

    /// Return the standard base64 encoding of the raw 32-byte Ed25519 public key (`DINGO_CONFIG_KEY`).
    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(self.signing_key.verifying_key().as_bytes())
    }

    /// Sign a device-bound profile payload per the wire contract, returning standard base64 signature.
    pub fn sign_config(
        &self,
        device_id: &str,
        revision: u64,
        expires_at: i64,
        yaml: &str,
    ) -> String {
        let message = build_config_signing_message(device_id, revision, expires_at, yaml);
        let signature = self.signing_key.sign(message.as_bytes());
        STANDARD.encode(signature.to_bytes())
    }
}

/// Ensure a directory exists with 0700 permissions on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create secret file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write secret file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync secret file {}", path.display()))?;
    Ok(())
}
