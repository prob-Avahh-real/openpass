mod vault_io;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use url::Url;

use crate::vault_io::{
    canonicalize_existing, canonicalize_for_write, display_file_name, read_vault_file,
    write_export_file, write_vault_file, VaultFilePayload,
};

const VAULT_OPENED_EVENT: &str = "opvault-opened";

#[derive(Default)]
struct AppState {
    pending: Mutex<Option<VaultFilePayload>>,
    current_path: Mutex<Option<PathBuf>>,
    allowed_paths: Mutex<HashSet<PathBuf>>,
}

#[derive(Clone, Serialize)]
struct OpenedVaultDto {
    file_name: String,
    contents: String,
}

impl From<VaultFilePayload> for OpenedVaultDto {
    fn from(value: VaultFilePayload) -> Self {
        Self {
            file_name: value.file_name,
            contents: value.contents,
        }
    }
}

fn authorize_path(state: &AppState, path: PathBuf) -> Result<PathBuf, String> {
    let canonical = if path.exists() {
        canonicalize_existing(&path)?
    } else {
        canonicalize_for_write(&path)?
    };
    state
        .allowed_paths
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())?
        .insert(canonical.clone());
    *state
        .current_path
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())? = Some(canonical.clone());
    Ok(canonical)
}

fn ensure_authorized(state: &AppState, path: &Path) -> Result<PathBuf, String> {
    let canonical = if path.exists() {
        canonicalize_existing(path)?
    } else {
        canonicalize_for_write(path)?
    };
    let allowed = state
        .allowed_paths
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())?;
    if allowed.contains(&canonical) {
        Ok(canonical)
    } else {
        Err("拒绝访问未由用户选择或打开的文件".to_string())
    }
}

fn ingest_opened_path(app: &AppHandle, path: PathBuf) {
    let state = app.state::<AppState>();
    match canonicalize_existing(&path).and_then(|canonical| {
        let payload = read_vault_file(&canonical)?;
        authorize_path(&state, canonical)?;
        Ok(payload)
    }) {
        Ok(payload) => {
            if let Ok(mut pending) = state.pending.lock() {
                *pending = Some(payload.clone());
            }
            let _ = app.emit(VAULT_OPENED_EVENT, OpenedVaultDto::from(payload));
        }
        Err(err) => {
            let _ = app.emit("opvault-open-error", err);
        }
    }
}

fn collect_argv_vault_paths() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for maybe_file in std::env::args().skip(1) {
        if maybe_file.starts_with('-') {
            continue;
        }
        if let Ok(url) = Url::parse(&maybe_file) {
            if let Ok(path) = url.to_file_path() {
                files.push(path);
            }
            continue;
        }
        files.push(PathBuf::from(maybe_file));
    }
    files
}

fn pick_file_blocking(
    app: &AppHandle,
    save: bool,
    default_name: Option<String>,
    filters: &[(&str, &[&str])],
) -> Result<Option<PathBuf>, String> {
    let mut builder = app.dialog().file();
    for (name, extensions) in filters {
        builder = builder.add_filter(*name, extensions);
    }
    if let Some(name) = default_name {
        builder = builder.set_file_name(name);
    }
    let picked = if save {
        builder.blocking_save_file()
    } else {
        builder.blocking_pick_file()
    };
    match picked {
        Some(file) => file
            .into_path()
            .map(Some)
            .map_err(|err| format!("无法解析所选路径: {err}")),
        None => Ok(None),
    }
}

#[tauri::command]
fn take_pending_vault(state: State<AppState>) -> Result<Option<OpenedVaultDto>, String> {
    let pending = state
        .pending
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())?
        .take();
    Ok(pending.map(OpenedVaultDto::from))
}

#[tauri::command]
fn current_vault_file_name(state: State<AppState>) -> Result<Option<String>, String> {
    let current = state
        .current_path
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())?;
    Ok(current.as_ref().map(|path| display_file_name(path)))
}

#[tauri::command]
async fn pick_and_open_vault(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<OpenedVaultDto>, String> {
    let app_for_dialog = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        pick_file_blocking(
            &app_for_dialog,
            false,
            None,
            &[("OpenPass Vault", &["opvault", "json"])],
        )
    })
    .await
    .map_err(|err| format!("打开文件对话框失败: {err}"))??;

    let Some(path) = picked else {
        return Ok(None);
    };
    let canonical = authorize_path(&state, path)?;
    let payload = read_vault_file(&canonical)?;
    Ok(Some(OpenedVaultDto::from(payload)))
}

#[tauri::command]
async fn pick_and_save_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    contents: String,
    default_name: Option<String>,
) -> Result<Option<String>, String> {
    vault_io::validate_vault_contents(&contents)?;
    let suggested = default_name.unwrap_or_else(|| "vault.opvault".to_string());
    let app_for_dialog = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        pick_file_blocking(
            &app_for_dialog,
            true,
            Some(suggested),
            &[("OpenPass Vault", &["opvault"])],
        )
    })
    .await
    .map_err(|err| format!("保存文件对话框失败: {err}"))??;

    let Some(path) = picked else {
        return Ok(None);
    };
    let canonical = authorize_path(&state, path)?;
    write_vault_file(&canonical, &contents)?;
    Ok(Some(display_file_name(&canonical)))
}

#[tauri::command]
fn save_current_vault(state: State<AppState>, contents: String) -> Result<bool, String> {
    let current = state
        .current_path
        .lock()
        .map_err(|_| "内部状态锁定失败".to_string())?
        .clone();
    let Some(path) = current else {
        return Ok(false);
    };
    let canonical = ensure_authorized(&state, &path)?;
    write_vault_file(&canonical, &contents)?;
    Ok(true)
}

#[tauri::command]
async fn pick_and_save_export(
    app: AppHandle,
    contents: String,
    default_name: String,
) -> Result<Option<String>, String> {
    if default_name.contains('/') || default_name.contains('\\') || default_name.contains("..") {
        return Err("导出文件名非法".to_string());
    }
    let extension = Path::new(&default_name)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("txt")
        .to_string();
    let app_for_dialog = app.clone();
    let suggested = default_name.clone();
    let ext_for_dialog = extension.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        pick_file_blocking(
            &app_for_dialog,
            true,
            Some(suggested),
            &[("Export", &[ext_for_dialog.as_str()])],
        )
    })
    .await
    .map_err(|err| format!("保存文件对话框失败: {err}"))??;

    let Some(path) = picked else {
        return Ok(None);
    };
    // Export paths are user-selected in this dialog invocation; write immediately
    // without retaining broader filesystem rights.
    let canonical = canonicalize_for_write(&path)?;
    write_export_file(&canonical, &contents)?;
    Ok(Some(display_file_name(&canonical)))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            take_pending_vault,
            current_vault_file_name,
            pick_and_open_vault,
            pick_and_save_vault,
            save_current_vault,
            pick_and_save_export
        ])
        .setup(|app| {
            for path in collect_argv_vault_paths() {
                ingest_opened_path(app.handle(), path);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while running OpenPass desktop")
        .run(|app, event| {
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
            if let tauri::RunEvent::Opened { urls } = event {
                for url in urls {
                    if let Ok(path) = url.to_file_path() {
                        ingest_opened_path(app, path);
                    }
                }
            }
            #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
            {
                let _ = (app, event);
            }
        });
}
