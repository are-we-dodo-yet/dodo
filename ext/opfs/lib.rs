// Copyright 2018-2026 the Deno authors. MIT license.

//! The Origin Private File System (`navigator.storage.getDirectory()`).
//!
//! The web surface is `01_opfs.js`, a factory over a small file API (its
//! `fs`), so the same code runs here and over the public `Deno.*` file APIs.
//! These ops are that file API for the built-in front end (`00_frontend.js`).
//! Every path an op takes is relative to this program's origin folder
//! (`<DENO_DIR>/location_data/opfs/<hash of the storage key>`, set through
//! `WorkerOptions`), `/`-separated, and each component is a name in the
//! factory's on-disk encoding (`01_opfs.js`, `encodeName`). [`checked_join`]
//! refuses anything else: an absolute path, `.` / `..`, a separator, a drive
//! prefix, a Windows device name. No op follows a symlink beneath the origin
//! folder: a symlink is reported as absent, a folder on the way that is one
//! fails the op with `NotFound`, and files open with `O_NOFOLLOW` (Unix).
//!
//! The ops need no permission grant: the folder belongs to the runtime, as
//! `localStorage`'s does (`ext/webstorage`). Without a storage key the
//! program has no origin folder and every op but `op_opfs_available` fails.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

use deno_core::OpState;
use deno_core::ResourceId;
use deno_core::op2;
use deno_core::unsync::spawn_blocking;
use deno_fs::FileSystem;
use deno_fs::OpenOptions;
use deno_fs::RealFs;
use deno_fs::open_options_for_checked_path;
use deno_io::StdFileResourceInner;
use deno_io::fs::FileResource;
use deno_io::fs::FsError;
use deno_io::fs::FsStat;
use deno_permissions::CheckedPath;

deno_core::extension!(
  deno_opfs,
  deps = [deno_web, deno_fs],
  ops = [
    op_opfs_available,
    op_opfs_mkdir,
    op_opfs_read_dir,
    op_opfs_lstat,
    op_opfs_remove,
    op_opfs_rename,
    op_opfs_open,
    op_opfs_estimate,
  ],
  lazy_loaded_js = [
    // Builds the `fs` and `env` that 01_opfs.js is a factory over.
    "00_frontend.js",
    "01_opfs.js",
  ],
  options = {
    origin_dir: Option<PathBuf>,
  },
  state = |state, options| {
    state.put(OpfsOriginDir(options.origin_dir));
  },
);

/// This program's origin folder (`<DENO_DIR>/location_data/opfs/<hash>`),
/// `None` without a storage key. It holds `root/` (the tree) and `swap/`
/// (the scratch files of `createWritable()`).
struct OpfsOriginDir(Option<PathBuf>);

/// The longest name on disk, in bytes: the limit of the common file systems
/// (ext4, APFS, NTFS in UTF-16 units, which an ASCII name never exceeds).
pub const MAX_NAME_BYTES: usize = 255;

/// Windows device names: reserved in any case and with any extension
/// (`con`, `con.txt`). The encoding escapes their first letter.
const RESERVED_NAMES: [&str; 24] = [
  "con", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4", "com5",
  "com6", "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4",
  "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, thiserror::Error, deno_error::JsError)]
pub enum OpfsError {
  #[class(not_supported)]
  #[error(
    "This program has no origin private file system: it has no storage key"
  )]
  NoStorage,
  #[class(type)]
  #[error("Invalid origin private file system path: {0:?}")]
  InvalidPath(String),
  #[class(inherit)]
  #[error(transparent)]
  Fs(#[from] FsError),
}

/// Whether `name` is a well-formed name of the on-disk encoding: 1 to 255
/// bytes of lowercase ASCII letters, digits, `-`, `_`, `.` and `%XX`
/// escapes (uppercase hex), not starting or ending with `.`, and not a
/// Windows device name before its first `.`. Such a name is one normal path
/// component on every platform and means the same file on case- and
/// normalization-insensitive file systems. Whether it is the canonical
/// encoding of a name is the factory's check (`decodeName`).
pub fn is_encoded_name(name: &str) -> bool {
  let bytes = name.as_bytes();
  if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
    return false;
  }
  if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
    return false;
  }
  let is_hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => i += 1,
      b'%' => {
        if i + 2 >= bytes.len() {
          return false;
        }
        if !is_hex(bytes[i + 1]) || !is_hex(bytes[i + 2]) {
          return false;
        }
        i += 3;
      }
      _ => return false,
    }
  }
  let base = name.split('.').next().unwrap_or(name);
  !RESERVED_NAMES.contains(&base)
}

/// Joins `rel`, a `/`-separated list of encoded names, beneath `base`.
/// Each component must be [`is_encoded_name`]; the result is checked to be
/// exactly that many normal components beneath `base`.
pub fn checked_join(base: &Path, rel: &str) -> Result<PathBuf, OpfsError> {
  let invalid = || OpfsError::InvalidPath(rel.to_string());
  let mut out = base.to_path_buf();
  let mut count = 0;
  for name in rel.split('/') {
    if !is_encoded_name(name) {
      return Err(invalid());
    }
    out.push(name);
    count += 1;
  }
  let tail = out.strip_prefix(base).map_err(|_| invalid())?;
  let mut components = 0;
  for component in tail.components() {
    if !matches!(component, Component::Normal(_)) {
      return Err(invalid());
    }
    components += 1;
  }
  if components != count {
    return Err(invalid());
  }
  Ok(out)
}

fn checked(path: &Path) -> CheckedPath<'_> {
  CheckedPath::unsafe_new(Cow::Borrowed(path))
}

fn lstat(path: &Path) -> Result<FsStat, FsError> {
  RealFs.lstat_sync(&checked(path))
}

fn not_found() -> FsError {
  FsError::Io(io::Error::from(io::ErrorKind::NotFound))
}

fn not_a_directory() -> FsError {
  FsError::Io(io::Error::from(io::ErrorKind::NotADirectory))
}

fn is_a_directory() -> FsError {
  FsError::Io(io::Error::from(io::ErrorKind::IsADirectory))
}

/// Checks the folders between `base` and `path`'s last component: each must
/// be a folder, not a symlink. A missing one fails with `NotFound`, unless
/// `missing_ok` (a recursive `mkdir` creates it).
fn check_parents(
  base: &Path,
  path: &Path,
  missing_ok: bool,
) -> Result<(), FsError> {
  let Ok(tail) = path.strip_prefix(base) else {
    return Err(not_found());
  };
  let components = tail.components().collect::<Vec<_>>();
  let mut current = base.to_path_buf();
  for component in &components[..components.len().saturating_sub(1)] {
    current.push(component);
    match lstat(&current) {
      Ok(stat) if stat.is_symlink => return Err(not_found()),
      Ok(stat) if !stat.is_directory => return Err(not_a_directory()),
      Ok(_) => {}
      Err(err) if missing_ok && err.kind() == io::ErrorKind::NotFound => {
        return Ok(());
      }
      Err(err) => return Err(err),
    }
  }
  Ok(())
}

/// The entry at `path`: `None` when nothing is there, or a symlink is (a
/// symlink is treated as absent and never followed).
fn entry(path: &Path) -> Result<Option<FsStat>, FsError> {
  match lstat(path) {
    Ok(stat) if stat.is_symlink => Ok(None),
    Ok(stat) => Ok(Some(stat)),
    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(err) => Err(err),
  }
}

fn origin_dir(state: &Rc<RefCell<OpState>>) -> Result<PathBuf, OpfsError> {
  state
    .borrow()
    .try_borrow::<OpfsOriginDir>()
    .and_then(|dir| dir.0.clone())
    .ok_or(OpfsError::NoStorage)
}

/// Runs `f` on the blocking pool.
async fn blocking<T: Send + 'static>(
  f: impl FnOnce() -> Result<T, FsError> + Send + 'static,
) -> Result<T, OpfsError> {
  spawn_blocking(f)
    .await
    .map_err(|err| OpfsError::Fs(FsError::JoinError(err)))?
    .map_err(OpfsError::Fs)
}

#[derive(deno_core::ToV8)]
struct OpfsEntry {
  name: String,
  is_file: bool,
  is_directory: bool,
  is_symlink: bool,
}

#[derive(deno_core::ToV8)]
struct OpfsStat {
  is_file: bool,
  is_directory: bool,
  is_symlink: bool,
  size: f64,
  /// Milliseconds since the epoch, like JavaScript's.
  mtime: Option<f64>,
  /// The inode (Unix) or file index (Windows), where the OS reports one.
  ino: Option<f64>,
}

#[derive(deno_core::ToV8)]
struct OpfsEstimate {
  /// The bytes of the files under the origin folder.
  usage: f64,
  /// The bytes free to this user on the origin folder's volume.
  available: f64,
}

/// Whether this program has an origin folder (it has a storage key).
#[op2(fast)]
fn op_opfs_available(state: &mut OpState) -> bool {
  state
    .try_borrow::<OpfsOriginDir>()
    .is_some_and(|dir| dir.0.is_some())
}

#[op2(async(deferred), fast)]
async fn op_opfs_mkdir(
  state: Rc<RefCell<OpState>>,
  #[string] path: String,
  recursive: bool,
) -> Result<(), OpfsError> {
  let base = origin_dir(&state)?;
  let path = checked_join(&base, &path)?;
  blocking(move || {
    check_parents(&base, &path, recursive)?;
    RealFs.mkdir_sync(&checked(&path), recursive, None)
  })
  .await
}

#[op2(async(deferred), fast)]
async fn op_opfs_read_dir(
  state: Rc<RefCell<OpState>>,
  #[string] path: String,
) -> Result<Vec<OpfsEntry>, OpfsError> {
  let base = origin_dir(&state)?;
  let path = checked_join(&base, &path)?;
  let entries = blocking(move || {
    check_parents(&base, &path, false)?;
    match entry(&path)? {
      None => return Err(not_found()),
      Some(stat) if !stat.is_directory => return Err(not_a_directory()),
      Some(_) => {}
    }
    RealFs.read_dir_sync(&checked(&path))
  })
  .await?;
  Ok(
    entries
      .into_iter()
      .map(|entry| OpfsEntry {
        name: entry.name,
        is_file: entry.is_file,
        is_directory: entry.is_directory,
        is_symlink: entry.is_symlink,
      })
      .collect(),
  )
}

#[op2(async(deferred), fast)]
async fn op_opfs_lstat(
  state: Rc<RefCell<OpState>>,
  #[string] path: String,
) -> Result<OpfsStat, OpfsError> {
  let base = origin_dir(&state)?;
  let path = checked_join(&base, &path)?;
  let stat = blocking(move || {
    check_parents(&base, &path, false)?;
    entry(&path)?.ok_or_else(not_found)
  })
  .await?;
  Ok(OpfsStat {
    is_file: stat.is_file,
    is_directory: stat.is_directory,
    is_symlink: false,
    size: stat.size as f64,
    mtime: stat.mtime.map(|mtime| mtime as f64),
    ino: stat.ino.map(|ino| ino as f64),
  })
}

#[op2(async(deferred), fast)]
async fn op_opfs_remove(
  state: Rc<RefCell<OpState>>,
  #[string] path: String,
  recursive: bool,
) -> Result<(), OpfsError> {
  let base = origin_dir(&state)?;
  let path = checked_join(&base, &path)?;
  blocking(move || {
    check_parents(&base, &path, false)?;
    if entry(&path)?.is_none() {
      return Err(not_found());
    }
    RealFs.remove_sync(&checked(&path), recursive)
  })
  .await
}

#[op2(async(deferred), fast)]
async fn op_opfs_rename(
  state: Rc<RefCell<OpState>>,
  #[string] from: String,
  #[string] to: String,
) -> Result<(), OpfsError> {
  let base = origin_dir(&state)?;
  let from = checked_join(&base, &from)?;
  let to = checked_join(&base, &to)?;
  blocking(move || {
    check_parents(&base, &from, false)?;
    if entry(&from)?.is_none() {
      return Err(not_found());
    }
    check_parents(&base, &to, false)?;
    RealFs.rename_sync(&checked(&from), &checked(&to))
  })
  .await
}

/// Opens the file at `path` and returns the rid of an `fsFile` resource, the
/// one `Deno.FsFile` wraps. Never through a symlink: an existing entry is
/// checked first, and Unix opens with `O_NOFOLLOW` (with `create_new`, the
/// open itself refuses an existing entry, a symlink too).
///
/// The resource carries no path. `Deno.FsFile`'s `stat()` (and its
/// `chmod` / `chown` / `utime`) check the permissions of the path a file
/// resource was opened at, so a file `RealFs` opens (which records its path)
/// needs `--allow-read` of the origin folder for `stat()`, and a program with
/// no grants failed there. These files need no grant, as the ops that open
/// them don't.
#[op2(async(deferred), fast)]
#[smi]
async fn op_opfs_open(
  state: Rc<RefCell<OpState>>,
  #[string] path: String,
  read: bool,
  write: bool,
  create: bool,
  create_new: bool,
  truncate: bool,
) -> Result<ResourceId, OpfsError> {
  let base = origin_dir(&state)?;
  let path = checked_join(&base, &path)?;
  #[allow(unused_mut, reason = "only Unix sets a custom flag (O_NOFOLLOW)")]
  let mut options = OpenOptions {
    read,
    write,
    create,
    truncate,
    append: false,
    create_new,
    custom_flags: None,
    mode: None,
  };
  #[cfg(unix)]
  {
    options.custom_flags = Some(libc::O_NOFOLLOW);
  }
  // on the blocking pool, as `RealFs::open_async` opens
  let std_file = blocking(move || {
    check_parents(&base, &path, false)?;
    if !create_new {
      match lstat(&path) {
        Ok(stat) if stat.is_symlink => return Err(not_found()),
        Ok(stat) if stat.is_directory => return Err(is_a_directory()),
        Ok(_) => {}
        Err(err) if create && err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
      }
    }
    open_options_for_checked_path(options, &checked(&path))
      .open(&path)
      .map_err(FsError::Io)
  })
  .await?;
  let file: Rc<dyn deno_io::fs::File> =
    Rc::new(StdFileResourceInner::file(std_file, None));
  let rid = state
    .borrow_mut()
    .resource_table
    .add(FileResource::new(file, "fsFile".to_string()));
  Ok(rid)
}

/// The bytes of the files under `path`, symlinks not followed.
fn usage(path: &Path) -> Result<u64, FsError> {
  let entries = match RealFs.read_dir_sync(&checked(path)) {
    Ok(entries) => entries,
    Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
    Err(err) => return Err(err),
  };
  let mut total = 0u64;
  for entry in entries {
    if entry.is_symlink {
      continue;
    }
    let child = path.join(&entry.name);
    if entry.is_directory {
      total = total.saturating_add(usage(&child)?);
    } else if entry.is_file {
      match lstat(&child) {
        Ok(stat) => total = total.saturating_add(stat.size),
        // removed meanwhile
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
      }
    }
  }
  Ok(total)
}

/// The bytes free to this user on the volume of `path`, or of its nearest
/// existing ancestor (the origin folder is created on first use).
fn available(path: &Path) -> Result<u64, FsError> {
  let mut current = Some(path);
  while let Some(path) = current {
    match RealFs.statfs_sync(&checked(path), false) {
      Ok(stat) => return Ok(stat.bavail.saturating_mul(stat.bsize)),
      Err(err) if err.kind() == io::ErrorKind::NotFound => {
        current = path.parent();
      }
      Err(err) => return Err(err),
    }
  }
  Ok(0)
}

#[op2(async(deferred), fast)]
async fn op_opfs_estimate(
  state: Rc<RefCell<OpState>>,
) -> Result<OpfsEstimate, OpfsError> {
  let base = origin_dir(&state)?;
  let (usage, available) =
    blocking(move || Ok((usage(&base)?, available(&base)?))).await?;
  Ok(OpfsEstimate {
    usage: usage as f64,
    available: available as f64,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn encoded_names() {
    for name in [
      "a",
      "file.txt",
      "a.b.c",
      "snake_case-name",
      "0",
      "%2Ehidden",
      "trailing%2E",
      "%41bc",
      "%F0%9F%98%BA",
      "%25",
      "%63on",
      "%63on.txt",
      "console",
      "com10",
      "lpt",
      "root",
      "swap",
    ] {
      assert!(is_encoded_name(name), "{name} is well-formed");
    }
    for name in [
      "",
      ".",
      "..",
      ".hidden",
      "trailing.",
      "Upper",
      "a/b",
      "a\\b",
      "c:",
      "a b",
      "%",
      "%4",
      "%4a",
      "%zz",
      "a%",
      "é",
      "con",
      "CON",
      "con.txt",
      "nul",
      "aux.tar.gz",
      "com1",
      "lpt9.log",
    ] {
      assert!(!is_encoded_name(name), "{name:?} is refused");
    }
    assert!(is_encoded_name(&"a".repeat(MAX_NAME_BYTES)));
    assert!(!is_encoded_name(&"a".repeat(MAX_NAME_BYTES + 1)));
    // a name of escapes alone: 85 escaped bytes fit, 86 don't
    assert!(is_encoded_name(&"%41".repeat(85)));
    assert!(!is_encoded_name(&"%41".repeat(86)));
  }

  #[test]
  fn checked_join_stays_beneath_the_base() {
    let base = std::env::temp_dir().join("opfs_checked_join");
    assert_eq!(checked_join(&base, "root").unwrap(), base.join("root"));
    assert_eq!(
      checked_join(&base, "root/a/b.txt").unwrap(),
      base.join("root").join("a").join("b.txt")
    );
    for rel in [
      "",
      "/",
      "/etc/passwd",
      "root/",
      "root//a",
      "root/../..",
      "root/./a",
      "..",
      "root/..",
      "root\\..\\..",
      "c:/windows",
      "c:",
      "\\\\server\\share",
      "root/con",
      "root/A",
    ] {
      assert!(checked_join(&base, rel).is_err(), "{rel:?} is refused");
    }
  }

  #[cfg(unix)]
  #[test]
  fn symlinks_are_absent() {
    let base = std::env::temp_dir().join(format!(
      "opfs_symlinks_{}_{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
    ));
    let target = base.join("target");
    RealFs.mkdir_sync(&checked(&target), true, None).unwrap();
    let link = base.join("link");
    RealFs
      .symlink_sync(&checked(&target), &checked(&link), None)
      .unwrap();
    // the link itself is absent, and nothing beneath it is reached
    assert!(entry(&link).unwrap().is_none());
    assert!(entry(&target).unwrap().is_some());
    let through = checked_join(&base, "link/file").unwrap();
    assert_eq!(
      check_parents(&base, &through, false).unwrap_err().kind(),
      io::ErrorKind::NotFound
    );
    assert_eq!(
      check_parents(&base, &through, true).unwrap_err().kind(),
      io::ErrorKind::NotFound
    );
    let missing = checked_join(&base, "missing/file").unwrap();
    assert!(check_parents(&base, &missing, true).is_ok());
    assert_eq!(
      check_parents(&base, &missing, false).unwrap_err().kind(),
      io::ErrorKind::NotFound
    );
    RealFs.remove_sync(&checked(&base), true).unwrap();
  }
}
