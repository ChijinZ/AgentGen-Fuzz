//! Keep mutable program files separate from immutable checkpoint data.
use super::{
    checkpoint::checksum,
    state::{atomic_write, Artifact},
};
use eyre::{ensure, Result, WrapErr};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

pub(super) const INVENTORY: &str = "program_files.json";
pub(super) type Inventory = BTreeMap<PathBuf, Artifact>;

fn blob_path(len: u64, hash: u64) -> PathBuf {
    PathBuf::from("checkpoints/blobs").join(format!("{len}-{hash:016x}"))
}

fn store(misc: &Path, root: &Path, relative: &Path, files: &mut Inventory) -> Result<()> {
    let bytes = fs::read(root.join(relative))
        .wrap_err_with(|| format!("snapshot {}", relative.display()))?;
    let len = bytes.len() as u64;
    let hash = checksum(&bytes);
    let path = blob_path(len, hash);
    let dest = misc.join(&path);
    if dest.try_exists()? {
        ensure!(
            fs::read(&dest)? == bytes,
            "checkpoint blob mismatch: {}",
            dest.display()
        );
    } else {
        atomic_write(&dest, &bytes)?;
    }
    files.insert(
        relative.to_owned(),
        Artifact {
            path,
            bytes: len,
            checksum: hash,
        },
    );
    Ok(())
}

pub(super) fn snapshot(misc: &Path, interrupted: &[std::ops::Range<usize>]) -> Result<Inventory> {
    let mut files = Inventory::new();
    let root = misc
        .parent()
        .ok_or_else(|| eyre::eyre!("missing output root"))?;
    if misc.file_name().is_none_or(|s| s != "misc") {
        return Ok(files);
    }
    let source = regex::Regex::new(r"^(id_[0-9]+)\.[A-Za-z0-9_]+$")?;
    for dir in ["seeds", "succ_seeds"] {
        let path = root.join(dir);
        if !path.try_exists()? {
            continue;
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(caps) = source.captures(name.to_str().unwrap_or_default()) else {
                continue;
            };
            let id = caps[1][3..].parse::<usize>()?;
            if interrupted.iter().any(|range| range.contains(&id)) {
                continue;
            }
            let relative = Path::new(dir).join(&name);
            store(misc, root, &relative, &mut files)?;
            let profile = Path::new("work").join(&caps[1]).join("default.profdata");
            if !files.contains_key(&profile) && root.join(&profile).try_exists()? {
                store(misc, root, &profile, &mut files)?;
            }
        }
    }
    let directory = misc.join("monitor_normal_fuzz");
    if directory.try_exists()? {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                continue;
            };
            if interrupted.iter().any(|range| range.contains(&id)) || !entry.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(entry.path())? {
                let file = file?;
                let path = file.path();
                if path
                    .file_stem()
                    .is_some_and(|s| s == format!("id_{id:06}").as_str())
                    && matches!(
                        path.extension().and_then(|e| e.to_str()),
                        Some("c" | "cc" | "cpp" | "cxx" | "C")
                    )
                {
                    store(misc, root, path.strip_prefix(root)?, &mut files)?;
                }
            }
        }
    }
    Ok(files)
}

pub(super) fn validate(misc: &Path, files: &Inventory) -> Result<()> {
    let pattern = regex::Regex::new(
        r"^(?:(?:seeds|succ_seeds)/id_[0-9]+\.[A-Za-z0-9_]+|misc/monitor_normal_fuzz/[0-9]+/id_[0-9]+\.(?:c|cc|cpp|cxx|C)|work/id_[0-9]+/default\.profdata)$",
    )?;
    for (name, artifact) in files {
        ensure!(
            pattern.is_match(name.to_str().unwrap_or_default())
                && artifact.path == blob_path(artifact.bytes, artifact.checksum),
            "invalid program artifact: {}",
            name.display()
        );
        artifact.validate(misc)?;
    }
    Ok(())
}

pub(super) fn restore(misc: &Path, files: &Inventory) -> Result<()> {
    let root = misc
        .parent()
        .ok_or_else(|| eyre::eyre!("missing output root"))?;
    for (name, artifact) in files {
        restore_copy(&misc.join(&artifact.path), &root.join(name))?;
    }
    Ok(())
}

pub(super) fn restore_copy(source: &Path, dest: &Path) -> Result<()> {
    let bytes = fs::read(source)?;
    if !dest.try_exists()? || fs::read(dest)? != bytes {
        atomic_write(dest, &bytes)?;
    }
    Ok(())
}
