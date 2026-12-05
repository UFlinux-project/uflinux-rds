//! An OS-owned reservation spans one RDP, browser, or Moonlight session.
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Dropping the open file releases the slot, including on an abnormal exit.
pub fn reserve(runtime: &Path, limit: usize) -> io::Result<Option<File>> {
    let path = runtime.join("slots");
    if let Err(error) = DirBuilder::new().mode(0o700).create(&path) {
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("Unsafe RDS session slot directory"));
    }
    for id in 0..limit {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path.join(id.to_string()))?;
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
    Ok(None)
}
