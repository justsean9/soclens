//! Encrypted 1-KEK keybag envelope (`soclens-keybag-v1`) and fail-closed atomic storage.

pub mod session;
#[cfg(test)]
mod tests;

pub use session::{
    DisabledKeybagKeystore, KeybagKeystore, KeybagMode, KeybagSession, SystemKeybagKeystore,
    PRIOR_KEYRING_SERVICE, PRIOR_MIGRATION_KEYS,
};

use crate::fs_secure::{write_private_atomic, write_private_atomic_if_absent};
use crate::settings_store::crypto::canonical_json_bytes;
use crate::SecretError;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use soclens_core::is_symlink_or_reparse_point;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

pub const KEYBAG_FORMAT: &str = "soclens-keybag-v1";
pub const KEYBAG_SCHEMA_VERSION: u32 = 1;
pub const KEYBAG_CIPHER: &str = "AES-256-GCM-SIV";
pub const KEYBAG_HKDF_INFO: &[u8] = b"soclens-keybag-v1";
pub const KEYBAG_HKDF_SALT: &[u8] = b"soclens-keybag-hkdf-salt-v1";
pub const KEYBAG_NONCE_LEN: usize = 12;
pub const MAX_KEYBAG_FILE_BYTES: u64 = 256 * 1024;
const KEYBAG_TAG_LEN: usize = 16;

pub const KEY_VAULT_MASTER: &str = "vault_master";
pub const KEY_POSTGRES_DB_DSN: &str = "postgres_db_dsn";
pub const KEY_ADMIN_SETTINGS_KEY: &str = "admin_settings_key";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeybagEnvelope {
    schema_version: u32,
    format: String,
    cipher: String,
    nonce: String,
    ciphertext: String,
}

/// Derive a domain-separated 256-bit keybag subkey from the 256-bit root KEK via HKDF-SHA512.
pub fn derive_keybag_subkey(root_kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    let hk = Hkdf::<Sha512>::new(Some(KEYBAG_HKDF_SALT), root_kek);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(KEYBAG_HKDF_INFO, subkey.as_mut())
        .map_err(|e| SecretError::Crypto(format!("HKDF-SHA512 keybag expansion failed: {e}")))?;
    Ok(subkey)
}

fn keybag_aad_bytes() -> Result<Vec<u8>, SecretError> {
    canonical_json_bytes(&serde_json::json!({
        "cipher": KEYBAG_CIPHER,
        "format": KEYBAG_FORMAT,
        "schema_version": KEYBAG_SCHEMA_VERSION,
    }))
}

struct BoundedZeroizingWriter {
    buf: Zeroizing<Vec<u8>>,
    max_len: usize,
    exceeded: bool,
}

impl BoundedZeroizingWriter {
    fn new(max_len: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(max_len)),
            max_len,
            exceeded: false,
        }
    }
}

impl io::Write for BoundedZeroizingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(new_len) = self.buf.len().checked_add(data.len()) else {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Keybag payload exceeds {} byte limit", self.max_len),
            ));
        };
        if new_len > self.max_len {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Keybag payload exceeds {} byte limit", self.max_len),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate_keybag_path(path: &Path) -> Result<(), SecretError> {
    if path.as_os_str().is_empty() {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "Keybag path must not be empty").into(),
        );
    }
    if !path.is_absolute() {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "Keybag path must be absolute").into(),
        );
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Keybag path must not contain parent-directory traversal segments",
        )
        .into());
    }
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Keybag path must reference a file name",
        )
        .into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Keybag path must include an explicit parent directory",
            )
        })?;
    let mut components = parent.components();
    if matches!(
        (components.next(), components.next()),
        (Some(Component::CurDir), None)
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Keybag path must include an explicit non-relative parent directory",
        )
        .into());
    }
    Ok(())
}

/// Returns `Ok(Some(meta))` if the parent directory exists and is a regular directory,
/// `Ok(None)` if it does not exist yet, and `Err` if it is a symlink/reparse point or non-dir.
fn check_parent_dir(path: &Path) -> Result<Option<fs::Metadata>, SecretError> {
    validate_keybag_path(path)?;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Keybag path must include an explicit parent directory",
        )
    })?;
    match fs::symlink_metadata(parent) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to access keybag through a symlink parent directory",
        )
        .into()),
        Ok(meta) if !meta.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Keybag parent path is not a directory",
        )
        .into()),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn ensure_size_within_limit(len: u64, context: &str) -> Result<(), SecretError> {
    if len > MAX_KEYBAG_FILE_BYTES {
        return Err(SecretError::Crypto(format!(
            "{context} exceeds {MAX_KEYBAG_FILE_BYTES} byte limit"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct KeybagStore {
    path: PathBuf,
}

impl KeybagStore {
    pub fn new(path: PathBuf) -> Result<Self, SecretError> {
        validate_keybag_path(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok()
    }

    pub fn seal_to_bytes(
        root_kek: &[u8; 32],
        entries: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let subkey = derive_keybag_subkey(root_kek)?;
        let plain_map: BTreeMap<&str, &str> = entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut writer = BoundedZeroizingWriter::new(MAX_KEYBAG_FILE_BYTES as usize);
        if serde_json::to_writer(&mut writer, &plain_map).is_err() {
            if writer.exceeded {
                return Err(SecretError::Crypto(format!(
                    "Keybag payload exceeds {MAX_KEYBAG_FILE_BYTES} byte limit"
                )));
            }
            return Err(SecretError::Crypto("Keybag serialization failed".into()));
        }
        let plaintext = writer.buf;
        ensure_size_within_limit(plaintext.len() as u64, "Keybag payload")?;

        let aad = keybag_aad_bytes()?;
        let nonce_bytes: [u8; KEYBAG_NONCE_LEN] = crate::os_random_array()?;
        let cipher = Aes256GcmSiv::new_from_slice(subkey.as_slice())
            .map_err(|e| SecretError::Crypto(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|e| SecretError::Crypto(format!("Keybag encryption failed: {e}")))?;

        let envelope = KeybagEnvelope {
            schema_version: KEYBAG_SCHEMA_VERSION,
            format: KEYBAG_FORMAT.to_string(),
            cipher: KEYBAG_CIPHER.to_string(),
            nonce: STANDARD.encode(nonce_bytes),
            ciphertext: STANDARD.encode(ciphertext),
        };
        let encoded = Zeroizing::new(
            serde_json::to_vec(&envelope)
                .map_err(|_| SecretError::Crypto("Keybag envelope encoding failed".into()))?,
        );
        ensure_size_within_limit(encoded.len() as u64, "Keybag envelope")?;
        Ok(encoded)
    }

    pub fn open_from_bytes(
        root_kek: &[u8; 32],
        raw: &[u8],
    ) -> Result<BTreeMap<String, Zeroizing<String>>, SecretError> {
        ensure_size_within_limit(raw.len() as u64, "Keybag envelope")?;
        let envelope: KeybagEnvelope = serde_json::from_slice(raw)
            .map_err(|_| SecretError::Crypto("Invalid keybag envelope JSON".into()))?;
        if envelope.schema_version != KEYBAG_SCHEMA_VERSION {
            return Err(SecretError::Crypto(format!(
                "Unsupported keybag schema_version: {}",
                envelope.schema_version
            )));
        }
        if envelope.format != KEYBAG_FORMAT {
            return Err(SecretError::Crypto("Unsupported keybag format".into()));
        }
        if envelope.cipher != KEYBAG_CIPHER {
            return Err(SecretError::Crypto("Unsupported keybag cipher".into()));
        }

        let nonce = STANDARD
            .decode(envelope.nonce.as_str())
            .map_err(|_| SecretError::Crypto("Invalid keybag nonce encoding".into()))?;
        if nonce.len() != KEYBAG_NONCE_LEN {
            return Err(SecretError::Crypto(format!(
                "Invalid keybag nonce length: expected {KEYBAG_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        let nonce_arr: [u8; KEYBAG_NONCE_LEN] = nonce
            .as_slice()
            .try_into()
            .map_err(|_| SecretError::Crypto("Invalid keybag nonce length".into()))?;

        let ciphertext = STANDARD
            .decode(envelope.ciphertext.as_str())
            .map_err(|_| SecretError::LockedOrInvalidKey)?;
        if ciphertext.len() < KEYBAG_TAG_LEN {
            return Err(SecretError::LockedOrInvalidKey);
        }

        let subkey = derive_keybag_subkey(root_kek)?;
        let aad = keybag_aad_bytes()?;
        let cipher = Aes256GcmSiv::new_from_slice(subkey.as_slice())
            .map_err(|e| SecretError::Crypto(e.to_string()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce_arr),
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| SecretError::LockedOrInvalidKey)?,
        );

        let raw_entries: BTreeMap<String, String> = serde_json::from_slice(plaintext.as_slice())
            .map_err(|_| SecretError::Crypto("Invalid keybag plaintext JSON payload".into()))?;
        Ok(raw_entries
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect())
    }

    pub fn load(
        &self,
        root_kek: &[u8; 32],
    ) -> Result<Option<BTreeMap<String, Zeroizing<String>>>, SecretError> {
        let Some(parent_meta) = check_parent_dir(&self.path)? else {
            return Ok(None);
        };
        let parent = self.path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Keybag path must include an explicit parent directory",
            )
        })?;
        let file_meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if is_symlink_or_reparse_point(&file_meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Refusing to read keybag from a symlink",
            )
            .into());
        }
        if !file_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Keybag path is not a regular file",
            )
            .into());
        }
        ensure_size_within_limit(file_meta.len(), "Keybag file")?;

        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }

        let file = match open_opts.open(&self.path) {
            Ok(f) => f,
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Refusing to read keybag from a symlink",
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        };

        let open_meta = file.metadata()?;
        if is_symlink_or_reparse_point(&open_meta) || !open_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Opened keybag path is not a regular file",
            )
            .into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if open_meta.dev() != file_meta.dev() || open_meta.ino() != file_meta.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Keybag file changed while opening",
                )
                .into());
            }
            let parent_after = fs::symlink_metadata(parent)?;
            if is_symlink_or_reparse_point(&parent_after) || !parent_after.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Refusing to access keybag through a symlink parent directory",
                )
                .into());
            }
            if parent_after.dev() != parent_meta.dev() || parent_after.ino() != parent_meta.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Keybag parent directory changed while opening",
                )
                .into());
            }
        }
        #[cfg(not(unix))]
        let _ = (parent, &parent_meta);
        ensure_size_within_limit(open_meta.len(), "Keybag file")?;

        let initial_cap = usize::try_from(open_meta.len()).unwrap_or(0).min(64 * 1024);
        let mut bytes = Zeroizing::new(Vec::with_capacity(initial_cap));
        file.take(MAX_KEYBAG_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        ensure_size_within_limit(bytes.len() as u64, "Keybag file")?;

        Self::open_from_bytes(root_kek, bytes.as_slice()).map(Some)
    }

    fn check_target_before_save(&self) -> Result<bool, SecretError> {
        let _ = check_parent_dir(&self.path)?;
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Refusing to overwrite symlink at keybag path",
                    )
                    .into());
                }
                if meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Keybag target path is a directory",
                    )
                    .into());
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(
        &self,
        root_kek: &[u8; 32],
        entries: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<(), SecretError> {
        let _ = self.check_target_before_save()?;
        let bytes = Self::seal_to_bytes(root_kek, entries)?;
        ensure_size_within_limit(bytes.len() as u64, "Keybag envelope")?;
        write_private_atomic(&self.path, bytes.as_slice())
    }

    pub fn save_if_absent(
        &self,
        root_kek: &[u8; 32],
        entries: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<bool, SecretError> {
        if self.check_target_before_save()? {
            return Ok(false);
        }
        let bytes = Self::seal_to_bytes(root_kek, entries)?;
        ensure_size_within_limit(bytes.len() as u64, "Keybag envelope")?;
        write_private_atomic_if_absent(&self.path, bytes.as_slice())
    }
}
