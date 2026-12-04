use std::path::{Path, PathBuf};

use keres::{
    decrypt_file as decrypt, encrypt_file as encrypt, EntryInfo, Result as KeresResult, Vault,
};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct VaultEntry {
    name: String,
    size: u64,
    is_directory: bool,
}

impl From<EntryInfo> for VaultEntry {
    fn from(entry: EntryInfo) -> Self {
        Self {
            name: entry.name,
            size: entry.size,
            is_directory: entry.is_directory,
        }
    }
}

fn with_unlocked_vault<T>(
    path: PathBuf,
    password: Zeroizing<String>,
    operation: impl FnOnce(&mut Vault) -> KeresResult<T>,
) -> Result<T, String> {
    let mut vault = Vault::new(path);
    vault.unlock(&password).map_err(|error| error.to_string())?;
    let result = operation(&mut vault).map_err(|error| error.to_string());
    vault.lock();
    result
}

async fn run_blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn encrypt_file(input: String, output: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        encrypt(&password, Path::new(&input), Some(Path::new(&output)))
            .map(|path| path.display().to_string())
            .map_err(|error| error.to_string())
    })
    .await
}

#[tauri::command]
async fn decrypt_file(input: String, output: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        let output = PathBuf::from(output);
        let original_name = decrypt(&password, Path::new(&input), &output)
            .map_err(|error| error.to_string())?;
        let restored_path = output_with_original_extension(&output, &original_name);
        if restored_path != output {
            std::fs::rename(&output, &restored_path).map_err(|error| {
                format!(
                    "File was decrypted to {} but its original extension could not be added: {error}",
                    output.display()
                )
            })?;
        }
        Ok(restored_path.display().to_string())
    })
    .await
}

fn output_with_original_extension(output: &Path, original_name: &str) -> PathBuf {
    if output.extension().is_some() || keres::sanitize::validate_root_name(original_name).is_err() {
        return output.to_path_buf();
    }

    let Some(extension) = Path::new(original_name)
        .extension()
        .and_then(|extension| extension.to_str())
    else {
        return output.to_path_buf();
    };

    let mut candidate = output.to_path_buf();
    candidate.set_extension(extension);
    if !candidate.exists() {
        return candidate;
    }

    let Some(file_name) = output.file_name().and_then(|name| name.to_str()) else {
        return output.to_path_buf();
    };
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    for suffix in 1..=9999 {
        let candidate = parent.join(format!("{file_name} ({suffix}).{extension}"));
        if !candidate.exists() {
            return candidate;
        }
    }

    output.to_path_buf()
}

#[tauri::command]
async fn create_vault(path: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        let mut vault = Vault::new(PathBuf::from(&path));
        vault.init(&password).map_err(|error| error.to_string())?;
        vault.lock();
        Ok(format!("Vault created at {path}"))
    })
    .await
}

#[tauri::command]
async fn list_vault(path: String, password: String) -> Result<Vec<VaultEntry>, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        with_unlocked_vault(PathBuf::from(path), password, |vault| {
            vault
                .list()
                .map(|entries| entries.into_iter().map(VaultEntry::from).collect())
        })
    })
    .await
}

#[tauri::command]
async fn add_to_vault(
    path: String,
    password: String,
    source: String,
    name: Option<String>,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        with_unlocked_vault(PathBuf::from(path), password, |vault| {
            vault.add(Path::new(&source), name.as_deref())?;
            Ok("Entry added to vault".to_owned())
        })
    })
    .await
}

#[tauri::command]
async fn extract_from_vault(
    path: String,
    password: String,
    name: String,
    destination: String,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        with_unlocked_vault(PathBuf::from(path), password, |vault| {
            vault
                .extract(&name, Path::new(&destination))
                .map(|output| format!("Extracted to {}", output.display()))
        })
    })
    .await
}

#[tauri::command]
async fn remove_from_vault(path: String, password: String, name: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    run_blocking(move || {
        with_unlocked_vault(PathBuf::from(path), password, |vault| {
            vault.remove(&name)?;
            Ok(format!("Removed {name}"))
        })
    })
    .await
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            encrypt_file,
            decrypt_file,
            create_vault,
            list_vault,
            add_to_vault,
            extract_from_vault,
            remove_from_vault
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Keres Desktop");
}

#[cfg(test)]
mod tests {
    use super::output_with_original_extension;
    use std::path::Path;

    #[test]
    fn restored_output_uses_original_extension_when_missing() {
        assert_eq!(
            output_with_original_extension(Path::new("restored-file"), "report.docx"),
            Path::new("restored-file.docx")
        );
    }

    #[test]
    fn restored_output_keeps_an_explicit_extension() {
        assert_eq!(
            output_with_original_extension(Path::new("custom.txt"), "report.docx"),
            Path::new("custom.txt")
        );
    }
}
