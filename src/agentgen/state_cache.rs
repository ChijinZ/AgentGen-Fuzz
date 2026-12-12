use eyre::Result;
use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FileStamp(PathBuf, Option<(SystemTime, u64)>);

/// Stat legacy selectors (including absent paths) and committed artifacts. Only
/// the small checkpoint manifest is parsed; monitor/observer are cache values.
pub(super) fn stamps(misc: &Path, target: &str) -> Result<Vec<FileStamp>> {
    let mut paths = vec![
        misc.join("refiner_checkpoint.json"),
        misc.join("monitor.json"),
        misc.join("refiner_progress.json"),
        misc.join("refiner_summary.json"),
        misc.join(format!("{target}_monitor")),
        misc.join("bottleneck_functions.json"),
        misc.join("observer_final.json"),
        misc.join("observer_final.yaml"),
        misc.join("observer.yaml"),
        misc.join("observer"),
    ];
    if let Some(parent) = misc.parent() {
        paths.push(parent.join("adgs/observer.yaml"));
    }
    let checkpoint_path = misc.join("refiner_checkpoint.json");
    if checkpoint_path.exists() {
        let manifest: serde_json::Value = serde_json::from_slice(&fs::read(checkpoint_path)?)?;
        if let Some(artifacts) = manifest["artifacts"].as_object() {
            for artifact in artifacts.values() {
                if let Some(path) = artifact["path"].as_str() {
                    paths.push(misc.join(path));
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| {
            let stamp = match fs::metadata(&path) {
                Ok(meta) => Some((meta.modified()?, meta.len())),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            };
            Ok(FileStamp(path, stamp))
        })
        .collect()
}

pub(super) struct SnapshotCache<T> {
    pub target: String,
    pub misc: PathBuf,
    stamp: Vec<FileStamp>,
    value: Option<T>,
}
impl<T> SnapshotCache<T> {
    pub fn new(target: String, misc: PathBuf) -> Self {
        Self {
            target,
            misc,
            stamp: vec![],
            value: None,
        }
    }
    pub fn get(&mut self, load: impl FnOnce() -> Result<T>) -> Result<&T> {
        let before = stamps(&self.misc, &self.target)?;
        if self.value.is_none() || self.stamp != before {
            // Failed reloads must not return stale evidence.
            self.value = None;
            let value = load()?;
            let after = stamps(&self.misc, &self.target)?;
            eyre::ensure!(
                before == after,
                "target artifacts changed while loading; retry the tool call"
            );
            self.value = Some(value);
            self.stamp = after;
        }
        Ok(self.value.as_ref().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[test]
    fn cache_hits_and_invalidates_legacy_and_checkpoint_artifacts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let monitor = dir.path().join("monitor.json");
        fs::write(&monitor, b"a")?;
        let loads = Cell::new(0);
        let mut cache = SnapshotCache::new("fixture".into(), dir.path().into());
        let load = || {
            loads.set(loads.get() + 1);
            Ok(loads.get())
        };
        assert_eq!(*cache.get(load)?, 1);
        assert_eq!(*cache.get(load)?, 1);
        fs::write(&monitor, b"longer")?;
        assert_eq!(*cache.get(load)?, 2);
        // A same-size edit changes mtime; set explicitly to avoid clock granularity.
        let file = fs::File::options().write(true).open(&monitor)?;
        file.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(123))?;
        assert_eq!(*cache.get(load)?, 3);
        fs::write(dir.path().join("committed"), b"old")?;
        fs::write(
            dir.path().join("refiner_checkpoint.json"),
            br#"{"artifacts":{"monitor":{"path":"committed"}}}"#,
        )?;
        assert_eq!(*cache.get(load)?, 4);
        fs::write(dir.path().join("committed"), b"new data")?;
        assert_eq!(*cache.get(load)?, 5);
        fs::write(dir.path().join("observer_final.json"), b"{}")?;
        assert_eq!(*cache.get(load)?, 6);
        fs::remove_file(monitor)?;
        assert_eq!(*cache.get(load)?, 7);
        Ok(())
    }
}
