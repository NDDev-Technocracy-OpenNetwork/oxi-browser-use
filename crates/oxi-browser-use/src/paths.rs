//! Per-user directory layout and private (`0700` / `0600`) filesystem primitives.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use oxi_browser_use_transport::ValidatedSocketPath;
use tokio::net::UnixListener;

use crate::error::HostError;

const APP_DIR: &str = "oxi-browser-use";
const MAX_PRIVATE_FILE_BYTES: u64 = 1024 * 1024;

/// Resolved per-user directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// Holds `config.toml` and `admission.json`.
    pub config_dir: PathBuf,
    /// Holds local diagnostics.
    pub state_dir: PathBuf,
    /// Holds sockets and the daemon lock.
    pub runtime_dir: PathBuf,
}

impl HostPaths {
    /// Resolve the layout from the environment.
    ///
    /// The runtime directory deliberately does not depend on `XDG_RUNTIME_DIR`: the browser, an
    /// SSH session, and a terminal can disagree on it and would then miss each other's socket.
    pub fn from_env() -> Result<Self, HostError> {
        let home = home_dir()?;
        let defaults = if cfg!(target_os = "macos") {
            Self::under(&home.join("Library/Application Support").join(APP_DIR))
        } else {
            let config = absolute_env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
            let state = home.join(".local/state").join(APP_DIR);
            Self {
                config_dir: config.join(APP_DIR),
                runtime_dir: state.join("run"),
                state_dir: state,
            }
        };
        Ok(Self {
            config_dir: absolute_env("OXI_BROWSER_USE_CONFIG_DIR").unwrap_or(defaults.config_dir),
            state_dir: absolute_env("OXI_BROWSER_USE_STATE_DIR").unwrap_or(defaults.state_dir),
            runtime_dir: absolute_env("OXI_BROWSER_USE_RUNTIME_DIR")
                .unwrap_or(defaults.runtime_dir),
        })
    }

    /// Place every directory below one private root.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        Self {
            config_dir: root.join("config"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        }
    }

    /// Daemon control socket.
    #[must_use]
    pub fn daemon_socket(&self) -> PathBuf {
        self.runtime_dir.join("daemon.sock")
    }

    /// Hub router control socket.
    #[must_use]
    pub fn router_socket(&self) -> PathBuf {
        self.runtime_dir.join("router.sock")
    }

    /// Single-daemon lock file.
    #[must_use]
    pub fn daemon_lock(&self) -> PathBuf {
        self.runtime_dir.join("daemon.lock")
    }

    /// Private directory of one session.
    #[must_use]
    pub fn session_dir(&self, session_id: &str) -> PathBuf {
        // A short prefix keeps the socket below the portable `sun_path` bound.
        let short: String = session_id.chars().take(8).collect();
        self.runtime_dir.join("s").join(short)
    }

    /// Native Messaging admission file.
    #[must_use]
    pub fn admission_file(&self) -> PathBuf {
        self.config_dir.join("admission.json")
    }

    /// Host configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Default fleet topology and caller policy of the hub router.
    #[must_use]
    pub fn fleet_file(&self) -> PathBuf {
        self.config_dir.join("fleet.toml")
    }

    /// Directory of `full`-mode diagnostic journals.
    #[must_use]
    pub fn diagnostics_dir(&self) -> PathBuf {
        self.state_dir.join("diagnostics")
    }
}

/// Resolve the invoking user's home directory.
pub fn home_dir() -> Result<PathBuf, HostError> {
    absolute_env("HOME").ok_or_else(|| HostError::Invalid("HOME is not an absolute path".into()))
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Create `path` if needed and enforce a real, user-owned `0700` directory.
pub fn ensure_private_dir(path: &Path) -> Result<(), HostError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|err| HostError::io("create directory", path, err))?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| HostError::io("inspect directory", path, err))?;
    if !meta.file_type().is_dir() {
        return Err(HostError::UnsafePath(format!(
            "{} is not a real directory",
            path.display()
        )));
    }
    // Only the owner can change the mode, so success also proves ownership.
    std::fs::set_permissions(path, Permissions::from_mode(0o700))
        .map_err(|err| HostError::io("restrict directory", path, err))
}

/// Read a bounded regular file that must not be a symlink nor accessible to group or others.
///
/// Returns `None` when the file does not exist.
pub fn read_private_file(path: &Path) -> Result<Option<String>, HostError> {
    let before = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(HostError::io("inspect", path, err)),
    };
    if !before.file_type().is_file() {
        return Err(HostError::UnsafePath(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let file = File::open(path).map_err(|err| HostError::io("open", path, err))?;
    let opened = file
        .metadata()
        .map_err(|err| HostError::io("inspect", path, err))?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
        return Err(HostError::UnsafePath(format!(
            "{} changed while it was opened",
            path.display()
        )));
    }
    if opened.mode() & 0o077 != 0 {
        return Err(HostError::UnsafePath(format!(
            "{} must have mode 0600",
            path.display()
        )));
    }
    if opened.len() > MAX_PRIVATE_FILE_BYTES {
        return Err(HostError::UnsafePath(format!(
            "{} exceeds {MAX_PRIVATE_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let mut text = String::new();
    file.take(MAX_PRIVATE_FILE_BYTES)
        .read_to_string(&mut text)
        .map_err(|err| HostError::io("read", path, err))?;
    Ok(Some(text))
}

/// Atomically replace `path` with `bytes` using the given mode.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), HostError> {
    let staging = staging_path(path)?;
    let result = (|| {
        let mut file = create_exclusive(&staging, mode)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| HostError::io("write", &staging, err))?;
        std::fs::rename(&staging, path).map_err(|err| HostError::io("replace", path, err))
    })();
    if result.is_err() {
        // The original error matters more than a leftover staging file.
        let _ = std::fs::remove_file(&staging);
    }
    result
}

/// Build a unique sibling path for staged writes.
pub fn staging_path(path: &Path) -> Result<PathBuf, HostError> {
    let name = path
        .file_name()
        .ok_or_else(|| HostError::Invalid(format!("{} has no file name", path.display())))?;
    let mut staged = std::ffi::OsString::from(".");
    staged.push(name);
    staged.push(format!(".{}.tmp", random_hex(4)?));
    Ok(path.with_file_name(staged))
}

/// Create a new file with an exact mode, refusing to follow or reuse an existing path.
pub fn create_exclusive(path: &Path, mode: u32) -> Result<File, HostError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|err| HostError::io("create", path, err))?;
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(|err| HostError::io("restrict", path, err))?;
    Ok(file)
}

/// Generate `bytes` random bytes as lowercase hex.
pub fn random_hex(bytes: usize) -> Result<String, HostError> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf)
        .map_err(|_| HostError::Invalid("OS random number generator unavailable".into()))?;
    Ok(hex::encode(buf))
}

/// Bind a `0600` Unix socket inside an already private directory.
///
/// A leftover socket is replaced, so callers must hold the daemon lock or own the directory.
pub fn bind_private_socket(path: &Path) -> Result<UnixListener, HostError> {
    let validated = ValidatedSocketPath::new(path.to_path_buf())?;
    let path = validated.as_path();
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)
            .map_err(|err| HostError::io("remove stale socket", path, err))?,
        Ok(_) => {
            return Err(HostError::UnsafePath(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(HostError::io("inspect", path, err)),
    }
    let listener =
        UnixListener::bind(path).map_err(|err| HostError::io("bind socket", path, err))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))
        .map_err(|err| HostError::io("restrict socket", path, err))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-p-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn private_dir_is_tightened_and_symlinks_are_refused() {
        let root = scratch("dir");
        let loose = root.join("loose");
        std::fs::create_dir(&loose).expect("create");
        std::fs::set_permissions(&loose, Permissions::from_mode(0o755)).expect("chmod");
        ensure_private_dir(&loose).expect("tighten");
        let mode = std::fs::metadata(&loose).expect("meta").mode() & 0o777;
        assert_eq!(mode, 0o700);

        let link = root.join("link");
        std::os::unix::fs::symlink(&loose, &link).expect("symlink");
        assert!(ensure_private_dir(&link).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn private_file_requires_0600_and_no_symlink() {
        let root = scratch("file");
        let file = root.join("a.json");
        assert!(read_private_file(&file).expect("absent").is_none());
        write_atomic(&file, b"{}", 0o600).expect("write");
        assert_eq!(read_private_file(&file).expect("read"), Some("{}".into()));
        let link = root.join("b.json");
        std::os::unix::fs::symlink(&file, &link).expect("symlink");
        assert!(read_private_file(&link).is_err());
        std::fs::set_permissions(&file, Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_private_file(&file).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
