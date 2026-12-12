//! One process per wallet home (design 7.1): an exclusive `flock` on
//! `<wallet home>/.xmr-lez.lock` for every wallet run, because two wallet
//! processes on one account would race for its nonce. The lock is released
//! when the guard drops (the file stays; it is empty and 0600).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const LOCK_FILE: &str = ".xmr-lez.lock";

/// Holds the lock until dropped.
#[derive(Debug)]
pub struct HomeLock {
    file: File,
    path: PathBuf,
}

impl HomeLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for HomeLock {
    fn drop(&mut self) {
        // SAFETY: flock on a file descriptor this guard owns.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Why the lock was not taken.
#[derive(Debug)]
pub enum LockError {
    /// Another process held it for the whole wait.
    Busy(PathBuf),
    Io(io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Busy(p) => write!(f, "another process holds {}; one wallet run per wallet home", p.display()),
            LockError::Io(e) => write!(f, "lock: {e}"),
        }
    }
}

impl std::error::Error for LockError {}

fn try_lock(file: &File) -> io::Result<bool> {
    // SAFETY: flock on a valid descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Takes the exclusive lock on `<home>/.xmr-lez.lock`, waiting up to `wait`.
pub fn lock_home(home: &Path, wait: Duration) -> Result<HomeLock, LockError> {
    let path = home.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(crate::modes::FILE_MODE)
        .open(&path)
        .map_err(LockError::Io)?;
    let start = Instant::now();
    loop {
        if try_lock(&file).map_err(LockError::Io)? {
            return Ok(HomeLock { file, path });
        }
        if start.elapsed() >= wait {
            return Err(LockError::Busy(path));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_until_dropped() {
        let root = std::env::temp_dir().join(format!("xmr-lez-client-test-lock-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let first = lock_home(&root, Duration::ZERO).unwrap();
        // flock locks belong to the open file description: a second open in
        // this process conflicts like another process would.
        match lock_home(&root, Duration::from_millis(120)) {
            Err(LockError::Busy(p)) => assert!(p.ends_with(LOCK_FILE)),
            other => panic!("{other:?}"),
        }
        // Another process (flock(1) is not on macOS; use the lock from a
        // thread with its own open file) waits until the first is dropped.
        let r2 = root.clone();
        let waiter = std::thread::spawn(move || lock_home(&r2, Duration::from_secs(5)).map(|_| ()));
        std::thread::sleep(Duration::from_millis(150));
        drop(first);
        waiter.join().unwrap().unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(root.join(LOCK_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
