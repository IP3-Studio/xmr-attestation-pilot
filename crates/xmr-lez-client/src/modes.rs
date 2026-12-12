//! The secrets checks of design 7.1: every directory at most 0700, every
//! file at most 0600, fixed and warned about when wider (Assumption A9: the
//! wallet's own file modes are not known). Applied to a wallet home before
//! and after every run, and meant for the whole `secrets/<deployment>/`
//! tree (the sequencer home included). Symbolic links are never followed;
//! one inside a checked tree is reported, not changed.

use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const DIR_MODE: u32 = 0o700;
pub const FILE_MODE: u32 = 0o600;

/// One fix or finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeWarning {
    pub path: PathBuf,
    /// The mode found (permission bits).
    pub found: u32,
    /// The mode set, `None` when nothing was changed (a symbolic link).
    pub fixed_to: Option<u32>,
}

impl std::fmt::Display for ModeWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.fixed_to {
            Some(to) => write!(f, "warning: {} had mode {:04o}; set to {:04o}", self.path.display(), self.found, to),
            None => write!(f, "warning: {} is a symbolic link; left unchanged", self.path.display()),
        }
    }
}

/// Creates `dir` (and missing parents) and sets it to 0700.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))
}

/// Checks `root` and everything under it, fixing wider modes. Returns one
/// warning per fix. A missing `root` is not an error (nothing to check).
pub fn check_and_fix_tree(root: &Path) -> io::Result<Vec<ModeWarning>> {
    let mut warnings = Vec::new();
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(warnings),
        Err(e) => return Err(e),
    };
    visit(root, &meta, &mut warnings)?;
    Ok(warnings)
}

fn visit(path: &Path, meta: &fs::Metadata, warnings: &mut Vec<ModeWarning>) -> io::Result<()> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        warnings.push(ModeWarning { path: path.to_owned(), found: meta.permissions().mode() & 0o7777, fixed_to: None });
        return Ok(());
    }
    let want = if ft.is_dir() { DIR_MODE } else { FILE_MODE };
    let found = meta.permissions().mode() & 0o7777;
    // Only wider modes are fixed: a bit outside 0700/0600 (group, other,
    // set-id, sticky) is cleared; a narrower mode (0400) is left alone.
    if found & !want != 0 {
        let to = found & want;
        fs::set_permissions(path, fs::Permissions::from_mode(to))?;
        warnings.push(ModeWarning { path: path.to_owned(), found, fixed_to: Some(to) });
    }
    if ft.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let m = fs::symlink_metadata(&p)?;
            visit(&p, &m, warnings)?;
        }
    }
    Ok(())
}

/// Writes `bytes` to `path` with mode 0600, atomically (a temporary file in
/// the same directory, then a rename). The directory must exist.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.{}.tmp", crate::wire::ids::to_hex(&nonce)));
    {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(FILE_MODE).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(FILE_MODE))?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Appends `bytes` to `path`, creating it with mode 0600 (and setting 0600
/// if it was wider).
pub fn append_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new().append(true).create(true).mode(FILE_MODE).open(path)?;
    let mode = f.metadata()?.permissions().mode() & 0o7777;
    if mode != FILE_MODE {
        fs::set_permissions(path, fs::Permissions::from_mode(FILE_MODE))?;
    }
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
pub(crate) mod tests_support {
    use std::fs;
    use std::path::PathBuf;

    /// A fresh scratch directory under the temporary directory.
    pub(crate) fn scratch(label: &str) -> PathBuf {
        let mut n = [0u8; 6];
        getrandom::getrandom(&mut n).unwrap();
        let dir = std::env::temp_dir().join(format!("xmr-lez-client-test-{label}-{}", crate::wire::ids::to_hex(&n)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::scratch;
    use super::*;

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_0644_file_is_fixed_and_warned_about() {
        let root = scratch("modes");
        let home = root.join("wallet-home");
        create_private_dir(&home).unwrap();
        let storage = home.join("storage.json");
        fs::write(&storage, b"{}").unwrap();
        fs::set_permissions(&storage, fs::Permissions::from_mode(0o644)).unwrap();
        let sub = home.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&storage, home.join("link")).unwrap();

        let warnings = check_and_fix_tree(&home).unwrap();
        assert_eq!(mode(&storage), 0o600);
        assert_eq!(mode(&sub), 0o700);
        assert_eq!(mode(&home), 0o700);
        let fixed: Vec<_> = warnings.iter().filter(|w| w.fixed_to.is_some()).collect();
        assert_eq!(fixed.len(), 2, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.path == storage && w.found == 0o644 && w.fixed_to == Some(0o600)));
        assert!(warnings.iter().any(|w| w.path.ends_with("link") && w.fixed_to.is_none()));
        assert!(warnings[0].to_string().starts_with("warning: "));
        // A narrower mode is left alone and not reported.
        let read_only = home.join("read-only");
        fs::write(&read_only, b"k").unwrap();
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o400)).unwrap();
        let w = check_and_fix_tree(&home).unwrap();
        assert_eq!(mode(&read_only), 0o400);
        assert!(w.iter().all(|w| w.path != read_only));
        // A group bit on a narrower file is still wider: cleared, the rest kept.
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o440)).unwrap();
        let w = check_and_fix_tree(&home).unwrap();
        assert_eq!(mode(&read_only), 0o400);
        assert!(w.iter().any(|w| w.path == read_only && w.found == 0o440 && w.fixed_to == Some(0o400)));
        // Second pass: only the link is reported.
        let again = check_and_fix_tree(&home).unwrap();
        assert!(again.iter().all(|w| w.fixed_to.is_none()));
        // A missing tree is fine.
        assert!(check_and_fix_tree(&root.join("absent")).unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn private_writes() {
        let root = scratch("write");
        let f = root.join("deployment.json");
        write_private_file(&f, b"one").unwrap();
        assert_eq!(mode(&f), 0o600);
        write_private_file(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        let log = root.join("tx-log.jsonl");
        fs::write(&log, b"").unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
        append_private_file(&log, b"a\n").unwrap();
        append_private_file(&log, b"b\n").unwrap();
        assert_eq!(fs::read(&log).unwrap(), b"a\nb\n");
        assert_eq!(mode(&log), 0o600);
        // No temporary file is left behind.
        let names: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        fs::remove_dir_all(&root).unwrap();
    }
}
