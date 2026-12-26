//! Private page artifacts. Keep the checked directory entries alive across capture and publish.
//! Linux resolves each child through its parent's verified procfs descriptor. macOS has no
//! equivalent in stable std: opens refuse all symlinks and we recheck identities, but mkdir
//! and rename still require paths and cannot exclude a concurrent rename during the syscall.

use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::PageDriverError;
use crate::paths::staging_path;

/// Check an output path without creating missing ancestors or the artifact.
pub fn validate_private_output_path(path: &Path) -> Result<(), PageDriverError> {
    PrivateOutput::prepare(path).map(drop)
}

/// Atomically replace a regular output file with a private (0600) artifact.
pub fn write_private_output_file(path: &Path, bytes: &[u8]) -> Result<(), PageDriverError> {
    PrivateOutput::prepare(path)?.write(bytes)
}

fn invalid(message: impl ToString) -> PageDriverError {
    PageDriverError::InvalidInput(message.to_string())
}

fn write_error(error: impl std::fmt::Display) -> PageDriverError {
    PageDriverError::Driver(format!("write private output file: {error}"))
}

fn inspect(path: &Path) -> Result<Option<Metadata>, PageDriverError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(invalid("refusing symlink in output path")),
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(invalid(format!("cannot inspect output path: {err}"))),
    }
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

// Linux UAPI fcntl.h: O_PATH permits search-only parents. O_DIRECTORY and O_NOFOLLOW
// use different bits on ARM and PowerPC than on x86 and asm-generic targets.
#[cfg(target_os = "linux")]
fn directory_flags() -> Result<i32, PageDriverError> {
    let (directory, nofollow) = if cfg!(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )) {
        (1 << 14, 1 << 15)
    } else {
        (1 << 16, 1 << 17)
    };
    let path = if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
        1 << 24
    } else {
        1 << 21
    };
    Ok(path | directory | nofollow)
}

#[cfg(target_os = "macos")]
const O_NOFOLLOW_ANY: i32 = 0x2000_0000;

#[cfg(target_os = "macos")]
fn directory_flags() -> Result<i32, PageDriverError> {
    // Darwin sys/fcntl.h: O_SEARCH includes O_DIRECTORY.
    Ok(0x4010_0000 | O_NOFOLLOW_ANY)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn directory_flags() -> Result<i32, PageDriverError> {
    Err(invalid("private output is unsupported on this platform"))
}

struct Directory {
    entry: PathBuf,
    handle: File,
    base: PathBuf,
}

impl Directory {
    fn open(entry: PathBuf, before: Metadata) -> Result<Self, PageDriverError> {
        if !before.is_dir() {
            return Err(invalid("output parent path is not a directory"));
        }
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(directory_flags()?)
            .open(&entry)
            .map_err(invalid)?;
        let opened = handle.metadata().map_err(invalid)?;
        if !same_file(&before, &opened) {
            return Err(invalid("output directory changed while opening"));
        }
        #[cfg(target_os = "linux")]
        let base = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        #[cfg(not(target_os = "linux"))]
        let base = entry.clone();
        if !same_file(&opened, &fs::metadata(&base).map_err(invalid)?) {
            return Err(invalid("cannot verify output directory handle"));
        }
        Ok(Self {
            entry,
            handle,
            base,
        })
    }

    fn verify(&self) -> Result<(), PageDriverError> {
        let opened = self.handle.metadata().map_err(invalid)?;
        if !inspect(&self.entry)?.is_some_and(|current| same_file(&opened, &current)) {
            return Err(invalid("output directory changed after validation"));
        }
        Ok(())
    }
}

/// One destination with its existing directory identities held across capture.
pub struct PrivateOutput<'a> {
    parents: Vec<Directory>,
    missing: Vec<&'a OsStr>,
    name: &'a OsStr,
}

impl<'a> PrivateOutput<'a> {
    /// Check the path without creating any files or directories.
    pub fn prepare(path: &'a Path) -> Result<Self, PageDriverError> {
        let raw = path.as_os_str().as_bytes();
        if raw.contains(&0) || raw.ends_with(b"/") || raw.ends_with(b"/.") {
            return Err(invalid("invalid output file name"));
        }
        let mut components = path.components();
        let Some(Component::Normal(name)) = components.next_back() else {
            return Err(invalid("output path must include a file name"));
        };
        let start = PathBuf::from(if path.is_absolute() { "/" } else { "." });
        let meta = fs::symlink_metadata(&start).map_err(invalid)?;
        let mut output = Self {
            parents: vec![Directory::open(start, meta)?],
            missing: Vec::new(),
            name,
        };
        for component in components {
            let part = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(part) => part,
                _ => return Err(invalid("refusing path traversal in output path")),
            };
            if !output.missing.is_empty() {
                output.missing.push(part);
                continue;
            }
            let entry = output.parent()?.join(part);
            // Resolve only the system /tmp alias, never a caller-selected link.
            #[cfg(target_os = "macos")]
            let entry = if entry == Path::new("/tmp") && entry.is_symlink() {
                let target = fs::read_link(&entry).map_err(invalid)?;
                if target != Path::new("private/tmp") && target != Path::new("/private/tmp") {
                    return Err(invalid("unexpected /tmp alias"));
                }
                PathBuf::from("/private/tmp")
            } else {
                entry
            };
            match inspect(&entry)? {
                Some(meta) => output.parents.push(Directory::open(entry, meta)?),
                None => output.missing.push(part),
            }
        }
        if output.missing.is_empty() {
            output.destination()?;
        }
        Ok(output)
    }

    fn parent(&self) -> Result<&Path, PageDriverError> {
        self.parents
            .last()
            .map(|dir| dir.base.as_path())
            .ok_or_else(|| invalid("missing output directory"))
    }

    fn verify(&self) -> Result<(), PageDriverError> {
        self.parents.iter().try_for_each(Directory::verify)
    }

    fn destination(&self) -> Result<PathBuf, PageDriverError> {
        self.verify()?;
        let path = self.parent()?.join(self.name);
        if inspect(&path)?.is_some_and(|meta| !meta.is_file() || meta.nlink() != 1) {
            return Err(invalid("output path is not a single-link regular file"));
        }
        Ok(path)
    }

    /// Publish once, refusing a changed directory chain.
    pub fn write(mut self, bytes: &[u8]) -> Result<(), PageDriverError> {
        for part in &self.missing {
            self.verify()?;
            let entry = self.parent()?.join(part);
            // Never adopt a directory that appeared after validation or chmod by name.
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&entry)
                .map_err(write_error)?;
            let meta = fs::symlink_metadata(&entry).map_err(write_error)?;
            if meta.mode() & 0o777 != 0o700 {
                return Err(invalid("output directory must have mode 0700"));
            }
            self.parents.push(Directory::open(entry, meta)?);
        }
        self.publish(bytes)
    }

    fn publish(&self, bytes: &[u8]) -> Result<(), PageDriverError> {
        let path = self.destination()?;
        let staging = staging_path(&path).map_err(write_error)?;
        let mut options = OpenOptions::new();
        #[cfg(target_os = "macos")]
        options.custom_flags(O_NOFOLLOW_ANY);
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)
            .map_err(write_error)?;
        let staged = file.metadata().map_err(write_error)?;
        let is_ours = || fs::symlink_metadata(&staging).is_ok_and(|meta| same_file(&staged, &meta));
        let result = (|| {
            self.verify()?;
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(write_error)?;
            let meta = file.metadata().map_err(write_error)?;
            if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
                return Err(invalid("cannot verify private staging file"));
            }
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(write_error)?;
            self.destination()?;
            if !is_ours() || file.metadata().map_err(write_error)?.nlink() != 1 {
                return Err(invalid("staged output changed before publication"));
            }
            fs::rename(&staging, &path).map_err(write_error)
        })();
        if result.is_err() && (cfg!(target_os = "linux") || self.verify().is_ok()) && is_ours() {
            let _ = fs::remove_file(staging);
        }
        result
    }
}
