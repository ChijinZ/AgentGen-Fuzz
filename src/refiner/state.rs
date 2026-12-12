use super::checkpoint::checksum;
pub use super::checkpoint::{Artifact, Checkpoint};
pub use super::checks::*;
use eyre::{Result, WrapErr};
use std::{fs, io::Write, path::Path, sync::RwLock};
/// Closure access keeps guards out of async suspension points.
pub trait LockAccess<T> {
    fn with_read<R>(&self, f: impl FnOnce(&T) -> R) -> R;
    fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;
}
impl<T> LockAccess<T> for RwLock<T> {
    fn with_read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.read().expect("refiner state lock poisoned"))
    }
    fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.write().expect("refiner state lock poisoned"))
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| eyre::eyre!("no parent: {}", path.display()))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|err| err.error)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn new_run_id() -> String {
    format!("{}_{}", std::process::id(), rand::random::<u128>())
}

/// Scan all output artifacts, including work directories left by an interrupted task.
pub fn scan_next_seed_id(root: &Path, current: usize) -> Result<usize> {
    let mut next = current;
    if !root.exists() {
        return Ok(next);
    }
    let re = regex::Regex::new(r"^id_(\d+)(?:\D|$)")?;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).wrap_err_with(|| format!("scan {}", dir.display()))? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(caps) = re.captures(&name.to_string_lossy()) {
                let id: usize = caps[1].parse()?;
                next = next.max(
                    id.checked_add(1)
                        .ok_or_else(|| eyre::eyre!("seed ID overflow"))?,
                );
            }
            if entry.file_type()?.is_dir() && name != "checkpoints" {
                dirs.push(entry.path());
            }
        }
    }
    Ok(next)
}

/// Fingerprint sorted input paths and bytes so changed inputs cannot reuse a checkpoint.
pub fn input_fingerprint(root: &Path) -> Result<u64> {
    let mut paths = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            } else if entry.path().is_file() {
                paths.push(entry.path());
            }
        }
    }
    paths.sort();
    let mut hashes = Vec::new();
    for path in paths {
        hashes.extend_from_slice(path.strip_prefix(root)?.to_string_lossy().as_bytes());
        hashes.extend_from_slice(&checksum(&fs::read(path)?).to_le_bytes());
    }
    Ok(checksum(&hashes))
}

/// Prevent simultaneous writers from allocating the same IDs in one output tree.
/// Different targets have independent locks; readers use immutable checkpoints.
pub fn lock_output(misc: &Path) -> Result<fs::File> {
    use std::os::fd::AsRawFd;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(misc.join("refiner.lock"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).wrap_err_with(|| {
            format!(
                "Refiner output already owned by another run: {}",
                misc.display()
            )
        });
    }
    Ok(file)
}
