use super::state::{atomic_write, new_run_id};
use super::{
    error::{read_records, TASKS},
    files::{self, INVENTORY},
    reporting::{Progress, API_HISTORY, HISTORY, PROGRESS, SUMMARY},
};
use crate::{
    dynamic_analysis_helper::MyInstrumentationMonitor, feedback::observer::Observer, Deopt,
};
use eyre::{ensure, Result, WrapErr};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};
#[derive(Debug, Serialize, Deserialize)]
pub struct Artifact {
    pub path: PathBuf,
    pub bytes: u64,
    pub checksum: u64,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub run_id: String,
    pub stage: String,
    pub next_seed_id: usize,
    pub config: serde_json::Value,
    pub artifacts: HashMap<String, Artifact>,
}
pub(super) fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ *byte as u64).wrapping_mul(0x100000001b3)
    })
}
fn stage_rank(stage: &str) -> usize {
    match stage {
        "initial" | "legacy_resumed" => 1,
        "api_generated" => 2,
        "api_collected" => 3,
        "bottlenecks" => 4,
        "refined_generated" => 5,
        "refined_collected" => 6,
        "complete" => 7,
        _ => 0,
    }
}
impl Artifact {
    pub(super) fn validate(&self, misc: &Path) -> Result<()> {
        let bytes = fs::read(misc.join(&self.path))
            .wrap_err_with(|| format!("missing checkpoint artifact: {}", self.path.display()))?;
        ensure!(
            bytes.len() as u64 == self.bytes && checksum(&bytes) == self.checksum,
            "checkpoint artifact corrupt: {}",
            self.path.display()
        );
        Ok(())
    }
}

impl Checkpoint {
    pub fn required_files(stage: &str) -> impl Iterator<Item = &'static str> {
        let rank = stage_rank(stage);
        [
            (1, PROGRESS),
            (1, HISTORY),
            (1, TASKS),
            (1, "introspector_all_functions.json"),
            (2, "api_based_new_drivers_vec.json"),
            (3, API_HISTORY),
            (4, "bottleneck_functions.json"),
            (5, "new_drivers_vec.json"),
            (7, "observer_final.json"),
            (7, SUMMARY),
        ]
        .into_iter()
        .filter_map(move |(start, file)| (rank >= start).then_some(file))
    }

    fn validate_stage(&self, misc: &Path) -> Result<()> {
        ensure!(stage_rank(&self.stage) > 0, "unknown stage: {}", self.stage);
        for name in ["monitor", "observer", "deopt"] {
            ensure!(
                self.artifacts.contains_key(name),
                "incomplete checkpoint: {name}"
            );
        }
        if self.version == 1 {
            return Ok(());
        }
        for name in Self::required_files(&self.stage).chain([INVENTORY]) {
            ensure!(
                self.artifacts.contains_key(name),
                "incomplete checkpoint: {name}"
            );
        }
        let load = |name: &str| fs::read(misc.join(&self.artifacts[name].path));
        let progress: Progress = serde_json::from_slice(&load(PROGRESS)?)?;
        let _: crate::execution::logger::DriverCheckHistory =
            serde_json::from_slice(&load(HISTORY)?)?;
        if self.has_completed("api_collected") {
            let _: crate::execution::logger::DriverCheckHistory =
                serde_json::from_slice(&load(API_HISTORY)?)?;
        }
        let records = read_records(&misc.join(&self.artifacts[TASKS].path))?;
        super::error::validate_records(&records, &self.run_id)?;
        if self.has_completed("complete") {
            let summary: serde_json::Value = serde_json::from_slice(&load(SUMMARY)?)?;
            ensure!(
                summary["run_id"] == self.run_id
                    && matches!(summary["run_status"].as_str(), Some("complete" | "partial")),
                "inconsistent final summary"
            );
        }
        for (stage, metric) in [
            ("initial", "before_refine"),
            ("api_collected", "after_api"),
            ("refined_collected", "after_refine"),
        ] {
            if self.has_completed(stage) {
                ensure!(
                    progress.snapshots.contains_key(metric)
                        && progress.observer_counts.contains_key(metric),
                    "incomplete stage measurement: {metric}"
                );
            }
        }
        let inventory: files::Inventory = serde_json::from_slice(&load(INVENTORY)?)?;
        files::validate(misc, &inventory)?;
        for id in &progress.program_ids {
            let profile = PathBuf::from(format!("work/id_{id:06}/default.profdata"));
            ensure!(
                inventory.contains_key(&profile),
                "missing committed profile: {}",
                profile.display()
            );
            ensure!(
                ["seeds", "succ_seeds"]
                    .iter()
                    .any(|dir| inventory
                        .contains_key(&PathBuf::from(format!("{dir}/id_{id:06}.cc")))),
                "missing program file for ID {id}"
            );
        }
        for (stage, name) in [
            ("api_generated", "api_based_new_drivers_vec.json"),
            ("refined_generated", "new_drivers_vec.json"),
        ] {
            if self.has_completed(stage) {
                let drivers: Vec<crate::dynamic_analysis_helper::BottleneckAndDriver> =
                    serde_json::from_slice(&load(name)?)?;
                for d in drivers {
                    let profile =
                        PathBuf::from(format!("work/id_{:06}/default.profdata", d.driver_id));
                    ensure!(
                        inventory.contains_key(&profile),
                        "missing generated profile: {}",
                        profile.display()
                    );
                    let path = PathBuf::from(format!("succ_seeds/id_{:06}.cc", d.driver_id));
                    ensure!(
                        inventory.contains_key(&path),
                        "missing generated program: {}",
                        path.display()
                    );
                }
            }
        }
        Ok(())
    }

    /// Restore only committed outputs. Preserve reservations made after the last commit.
    pub fn restore_outputs(&self, misc: &Path) -> Result<()> {
        ensure!(self.version == 2, "checkpoint has no output inventory");
        let files = serde_json::from_slice(&fs::read(misc.join(&self.artifacts[INVENTORY].path))?)?;
        files::restore(misc, &files)?;
        for name in Self::required_files(&self.stage) {
            let source = misc.join(&self.artifacts[name].path);
            let dest = misc.join(name);
            if name == TASKS && !self.has_completed("complete") && dest.try_exists()? {
                let current = read_records(&dest)?;
                let committed = read_records(&source)?;
                if current.len() > committed.len() {
                    ensure!(
                        current.starts_with(&committed),
                        "task journal differs from checkpoint"
                    );
                    continue;
                }
            }
            files::restore_copy(&source, &dest)?;
        }
        for (name, artifact) in &self.artifacts {
            if name
                .strip_prefix("bottleneck_functions_round_")
                .and_then(|s| s.strip_suffix(".json"))
                .is_some_and(|n| n.parse::<usize>().is_ok())
            {
                files::restore_copy(&misc.join(&artifact.path), &misc.join(name))?;
            }
        }
        Ok(())
    }

    pub fn has_completed(&self, stage: &str) -> bool {
        stage_rank(stage) > 0 && stage_rank(&self.stage) >= stage_rank(stage)
    }
    pub fn load(misc: &Path, config: &serde_json::Value) -> Result<Option<Self>> {
        let checkpoint = Self::load_validated(misc)?;
        if let Some(checkpoint) = &checkpoint {
            ensure!(
                &checkpoint.config == config,
                "checkpoint configuration does not match this run"
            );
        }
        Ok(checkpoint)
    }
    pub fn load_validated(misc: &Path) -> Result<Option<Self>> {
        let path = misc.join("refiner_checkpoint.json");
        if !path.try_exists()? {
            return Ok(None);
        }
        let checkpoint: Self =
            serde_json::from_slice(&fs::read(&path)?).wrap_err("parse checkpoint manifest")?;
        ensure!(
            matches!(checkpoint.version, 1 | 2),
            "unsupported checkpoint version"
        );
        for (key, artifact) in &checkpoint.artifacts {
            ensure!(
                Path::new(key).file_name().and_then(|n| n.to_str()) == Some(key.as_str()),
                "invalid artifact key"
            );
            ensure!(
                !artifact.path.is_absolute()
                    && !artifact
                        .path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)),
                "invalid checkpoint artifact path"
            );
            artifact.validate(misc)?;
        }
        checkpoint.validate_stage(misc)?;
        Ok(Some(checkpoint))
    }
    pub fn restore(&self, misc: &Path) -> Result<(Deopt, MyInstrumentationMonitor, Observer)> {
        let path = |key: &str| misc.join(&self.artifacts[key].path);
        let mut deopt = Deopt::load_from_path(&path("deopt"))?;
        deopt.seed_id = deopt.seed_id.max(self.next_seed_id);
        Ok((
            deopt,
            MyInstrumentationMonitor::try_load_from_file(&path("monitor"))?,
            Observer::load_from_path(&path("observer"))?,
        ))
    }
    pub fn publish(
        misc: &Path,
        run_id: &str,
        stage: &str,
        config: &serde_json::Value,
        deopt: &Deopt,
        monitor: &MyInstrumentationMonitor,
        observer: &Observer,
    ) -> Result<Self> {
        let manifest_path = misc.join("refiner_checkpoint.json");
        ensure!(stage_rank(stage) > 0, "unknown stage: {stage}");
        ensure!(
            Path::new(run_id).file_name().and_then(|s| s.to_str()) == Some(run_id),
            "invalid run ID"
        );
        if manifest_path.exists() {
            let previous: Self = serde_json::from_slice(&fs::read(&manifest_path)?)?;
            if previous.run_id == run_id && stage_rank(&previous.stage) > stage_rank(stage) {
                return Ok(previous);
            }
        }
        // An immutable generation is fully durable before the single manifest rename.
        let generation = PathBuf::from("checkpoints").join(run_id).join(new_run_id());
        let mut payloads = vec![
            (
                "deopt".to_string(),
                "deopt.yaml".into(),
                serde_yaml::to_string(deopt)?.into_bytes(),
            ),
            (
                "monitor".into(),
                "monitor.json".into(),
                serde_json::to_vec(monitor)?,
            ),
            (
                "observer".into(),
                "observer.json".into(),
                serde_json::to_vec(observer)?,
            ),
        ];
        for name in Self::required_files(stage) {
            let bytes = fs::read(misc.join(name))
                .wrap_err_with(|| format!("read checkpoint input {name}"))?;
            payloads.push((name.into(), PathBuf::from(name), bytes));
        }
        // Optional additive artifacts keep old checkpoint manifests readable.
        for entry in fs::read_dir(misc)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name
                .strip_prefix("bottleneck_functions_round_")
                .and_then(|s| s.strip_suffix(".json"))
                .is_some_and(|n| n.parse::<usize>().is_ok())
            {
                payloads.push((name.clone(), PathBuf::from(name), fs::read(entry.path())?));
            }
        }
        let progress: Progress = serde_json::from_slice(
            &payloads
                .iter()
                .find(|(name, _, _)| name == PROGRESS)
                .ok_or_else(|| eyre::eyre!("incomplete checkpoint: {PROGRESS}"))?
                .2,
        )?;
        payloads.push((
            INVENTORY.into(),
            PathBuf::from(INVENTORY),
            serde_json::to_vec(&files::snapshot(misc, &progress.interrupted_ids)?)?,
        ));
        let mut artifacts = HashMap::new();
        for (key, name, bytes) in payloads {
            let path = generation.join(name);
            atomic_write(&misc.join(&path), &bytes)?;
            artifacts.insert(
                key,
                Artifact {
                    path,
                    bytes: bytes.len() as u64,
                    checksum: checksum(&bytes),
                },
            );
        }
        let checkpoint = Self {
            version: 2,
            run_id: run_id.into(),
            stage: stage.into(),
            next_seed_id: deopt.seed_id,
            config: config.clone(),
            artifacts,
        };
        checkpoint.validate_stage(misc)?;
        atomic_write(
            &misc.join("refiner_checkpoint.json"),
            &serde_json::to_vec_pretty(&checkpoint)?,
        )?;
        Ok(checkpoint)
    }
    pub fn committed_path(&self, misc: &Path, legacy: &Path) -> Option<PathBuf> {
        self.artifacts
            .get(legacy.file_name()?.to_str()?)
            .map(|a| misc.join(&a.path))
    }
}
