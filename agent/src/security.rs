use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::AgentConfig;

pub fn validate_destination(
    config: &AgentConfig,
    destination: &str,
    size_bytes: u64,
) -> Result<PathBuf> {
    // checked_mul: при неразумно большом значении в конфиге обычное умножение
    // паниковало бы в debug и молча заворачивалось в release.
    let max_size = config.files.max_file_size_mb.saturating_mul(1024 * 1024);
    if size_bytes > max_size {
        bail!("file exceeds configured size limit");
    }
    let path = Path::new(destination);
    validate_path_shape(path)?;
    validate_extension(config, path)?;

    let parent = path
        .parent()
        .context("destination has no parent directory")?;
    let file_name = path.file_name().context("destination has no file name")?;

    let normalized_parent = canonicalize_allowing_missing(parent)?;
    let candidate = normalized_parent.join(file_name);
    ensure_allowed_directory(config, &candidate)?;

    fs::create_dir_all(parent)
        .with_context(|| format!("create destination parent {}", parent.display()))?;
    let canonical_parent = parent
        .canonicalize()
        .with_context(|| format!("canonicalize {}", parent.display()))?;
    let canonical_parent = strip_windows_verbatim_prefix(&canonical_parent);
    let candidate = canonical_parent.join(file_name);
    ensure_allowed_directory(config, &candidate)?;
    Ok(candidate)
}

pub fn validate_executable(config: &AgentConfig, executable: &str) -> Result<PathBuf> {
    let path = Path::new(executable);
    validate_path_shape(path)?;
    validate_extension(config, path)?;
    let canonical = path
        .canonicalize()
        .with_context(|| format!("canonicalize executable {}", path.display()))?;
    if !canonical.is_file() {
        bail!("executable path is not a file");
    }
    let canonical = strip_windows_verbatim_prefix(&canonical);
    ensure_allowed_directory(config, &canonical)?;
    Ok(canonical)
}

pub fn validate_working_dir(path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    validate_path_shape(path)?;
    let canonical = path
        .canonicalize()
        .with_context(|| format!("canonicalize working dir {}", path.display()))?;
    if !canonical.is_dir() {
        bail!("working directory is not a directory");
    }
    Ok(strip_windows_verbatim_prefix(&canonical))
}

fn validate_path_shape(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("path must be absolute");
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("paths with '..' are not allowed");
    }
    Ok(())
}

fn validate_extension(config: &AgentConfig, path: &Path) -> Result<()> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!(".{}", extension.to_ascii_lowercase()))
        .unwrap_or_default();
    if !config
        .files
        .allowed_extensions
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&extension))
    {
        bail!("extension '{extension}' is not allowed");
    }
    Ok(())
}

fn canonicalize_allowing_missing(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        let canonical = path
            .canonicalize()
            .with_context(|| format!("canonicalize {}", path.display()))?;
        return Ok(strip_windows_verbatim_prefix(&canonical));
    }

    let mut missing = Vec::new();
    let mut cursor = path;
    loop {
        if cursor.exists() {
            let canonical = cursor
                .canonicalize()
                .with_context(|| format!("canonicalize {}", cursor.display()))?;
            let mut normalized = strip_windows_verbatim_prefix(&canonical);
            for component in missing.iter().rev() {
                normalized.push(component);
            }
            return Ok(normalized);
        }
        let Some(file_name) = cursor.file_name() else {
            bail!("no existing ancestor for {}", path.display());
        };
        missing.push(file_name.to_os_string());
        let Some(parent) = cursor.parent() else {
            bail!("no existing ancestor for {}", path.display());
        };
        cursor = parent;
    }
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let value = path.as_os_str().to_string_lossy();
        if let Some(rest) = value.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = value.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn ensure_allowed_directory(config: &AgentConfig, candidate: &Path) -> Result<()> {
    for allowed in &config.files.allowed_dirs {
        let allowed_path = Path::new(allowed);
        if allowed_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            continue;
        }
        fs::create_dir_all(allowed_path).ok();
        if let Ok(canonical_allowed) = allowed_path.canonicalize() {
            let canonical_allowed = strip_windows_verbatim_prefix(&canonical_allowed);
            if candidate.starts_with(&canonical_allowed) {
                return Ok(());
            }
        }
    }
    bail!("path is outside the configured allow-list")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "fleetcontrol-security-{name}-{}",
            uuid::Uuid::new_v4()
        ))
    }

    fn test_config(root: &Path) -> AgentConfig {
        let mut config = AgentConfig::default();
        config.files.storage_dir = root.display().to_string();
        config.files.allowed_dirs = vec![root.display().to_string()];
        config
    }

    #[test]
    fn rejects_parent_components() {
        assert!(validate_path_shape(Path::new(r"C:\ProgramData\..\Windows\evil.bat")).is_err());
    }

    #[test]
    fn allows_new_file_in_nested_allowed_directory() {
        let root = test_root("allowed");
        let config = test_config(&root);
        let destination = root.join("nested").join("script.bat");
        let validated =
            validate_destination(&config, &destination.display().to_string(), 128).unwrap();
        assert!(validated.ends_with("script.bat"));
        assert!(root.join("nested").is_dir());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_outside_allowlist_without_creating_directories() {
        let root = test_root("inside");
        let outside = test_root("outside");
        let config = test_config(&root);
        let destination = outside.join("created").join("script.bat");
        assert!(validate_destination(&config, &destination.display().to_string(), 128).is_err());
        assert!(!outside.exists());
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
    }
}
