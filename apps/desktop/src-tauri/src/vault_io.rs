//! Scoped `.opvault` file I/O for the desktop shell.
//!
//! The webview never receives unrestricted filesystem access. Paths enter this
//! module only after the user picks them in a native dialog, drops/opens them
//! through the OS file association, or they were previously authorized in this
//! process. Only ciphertext envelopes are read or written.

use std::fs;
use std::path::{Path, PathBuf};

use vault_core::{parse_envelope_json, MAX_ENVELOPE_JSON_BYTES};

pub const MAX_VAULT_FILE_BYTES: u64 = MAX_ENVELOPE_JSON_BYTES as u64;
pub const MAX_EXPORT_FILE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFilePayload {
    pub file_name: String,
    pub contents: String,
}

pub fn is_allowed_vault_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("opvault") || ext.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
}

pub fn display_file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("vault.opvault")
        .to_string()
}

pub fn validate_vault_contents(raw: &str) -> Result<(), String> {
    if raw.len() as u64 > MAX_VAULT_FILE_BYTES {
        return Err("密码库文件超过大小上限".to_string());
    }
    parse_envelope_json(raw).map_err(|err| format!("无效的 .opvault 文件: {err}"))?;
    Ok(())
}

pub fn read_vault_file(path: &Path) -> Result<VaultFilePayload, String> {
    if !is_allowed_vault_extension(path) {
        return Err("只允许打开 .opvault 或 .json 密码库文件".to_string());
    }
    let metadata = fs::metadata(path).map_err(|err| format!("无法读取密码库文件: {err}"))?;
    if !metadata.is_file() {
        return Err("所选路径不是文件".to_string());
    }
    if metadata.len() > MAX_VAULT_FILE_BYTES {
        return Err("密码库文件超过大小上限".to_string());
    }
    let contents = fs::read_to_string(path).map_err(|err| format!("无法读取密码库文件: {err}"))?;
    validate_vault_contents(&contents)?;
    Ok(VaultFilePayload {
        file_name: display_file_name(path),
        contents,
    })
}

pub fn write_vault_file(path: &Path, contents: &str) -> Result<(), String> {
    if !is_allowed_vault_extension(path) {
        return Err("只允许保存 .opvault 或 .json 密码库文件".to_string());
    }
    validate_vault_contents(contents)?;
    atomic_write(path, contents.as_bytes())
}

pub fn write_export_file(path: &Path, contents: &str) -> Result<(), String> {
    if contents.len() > MAX_EXPORT_FILE_BYTES {
        return Err("导出文件超过大小上限".to_string());
    }
    if path.as_os_str().is_empty() {
        return Err("导出路径无效".to_string());
    }
    atomic_write(path, contents.as_bytes())
}

pub fn canonicalize_existing(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path).map_err(|err| format!("无法解析文件路径: {err}"))
}

pub fn canonicalize_for_write(path: &Path) -> Result<PathBuf, String> {
    if path.exists() {
        return canonicalize_existing(path);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "保存路径无效".to_string())?;
    let parent = fs::canonicalize(parent).map_err(|err| format!("无法解析保存目录: {err}"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| "保存路径缺少文件名".to_string())?;
    Ok(parent.join(file_name))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp_path = tmp_sibling(path)?;
    fs::write(&tmp_path, bytes).map_err(|err| format!("无法写入临时文件: {err}"))?;
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!("无法保存文件: {err}")
    })?;
    Ok(())
}

fn tmp_sibling(path: &Path) -> Result<PathBuf, String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "保存路径缺少文件名".to_string())?;
    Ok(path.with_file_name(format!(".{file_name}.openpass-tmp")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sample_envelope() -> String {
        serde_json::json!({
            "format": "openpass.vault",
            "version": 1,
            "vault_id": "550e8400-e29b-41d4-a716-446655440000",
            "revision": 1,
            "updated_at": "2026-12-31T00:00:00Z",
            "kdf": {
                "algorithm": "argon2id",
                "version": 19,
                "memory_kib": 65536,
                "iterations": 3,
                "parallelism": 1,
                "salt": "AAAAAAAAAAAAAAAAAAAAAA=="
            },
            "cipher": {
                "algorithm": "xchacha20-poly1305",
                "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            },
            "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA=="
        })
        .to_string()
    }

    #[test]
    fn accepts_opvault_and_json_extensions_only() {
        assert!(is_allowed_vault_extension(Path::new("vault.opvault")));
        assert!(is_allowed_vault_extension(Path::new("Vault.OPVAULT")));
        assert!(is_allowed_vault_extension(Path::new("backup.json")));
        assert!(!is_allowed_vault_extension(Path::new("notes.txt")));
        assert!(!is_allowed_vault_extension(Path::new("vault")));
    }

    #[test]
    fn reads_and_writes_validated_ciphertext_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.opvault");
        let envelope = sample_envelope();
        write_vault_file(&path, &envelope).unwrap();
        let loaded = read_vault_file(&path).unwrap();
        assert_eq!(loaded.file_name, "vault.opvault");
        assert_eq!(loaded.contents, envelope);
    }

    #[test]
    fn rejects_plaintext_or_truncated_payloads() {
        assert!(validate_vault_contents("{\"password\":\"secret\"}").is_err());
        assert!(validate_vault_contents("not-json").is_err());
        let oversized = "a".repeat((MAX_VAULT_FILE_BYTES as usize) + 1);
        assert!(validate_vault_contents(&oversized).is_err());
    }

    #[test]
    fn rejects_non_vault_files_and_oversize_reads() {
        let dir = tempfile::tempdir().unwrap();
        let txt = dir.path().join("notes.txt");
        fs::write(&txt, sample_envelope()).unwrap();
        assert!(read_vault_file(&txt).is_err());

        let huge = dir.path().join("huge.opvault");
        let mut file = fs::File::create(&huge).unwrap();
        file.write_all(&vec![b'a'; (MAX_VAULT_FILE_BYTES as usize) + 8])
            .unwrap();
        assert!(read_vault_file(&huge).is_err());
    }

    #[test]
    fn write_does_not_persist_invalid_or_plaintext_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.opvault");
        assert!(write_vault_file(&path, "{\"items\":[]}").is_err());
        assert!(!path.exists());
    }
}
