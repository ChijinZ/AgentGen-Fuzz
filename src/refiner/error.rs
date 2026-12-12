use super::state::{atomic_write, Checkpoint};
use eyre::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
use tokio::task::{Id, JoinSet};

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FailureCounts {
    pub timeout: u64,
    pub json_error: u64,
    pub compile_error: u64,
    pub target_miss: u64,
}

impl FailureCounts {
    pub fn add(&mut self, other: &Self) {
        self.timeout += other.timeout;
        self.json_error += other.json_error;
        self.compile_error += other.compile_error;
        self.target_miss += other.target_miss;
    }
}

pub enum FailureKind {
    Timeout,
    JsonError,
    CompileError,
    TargetMiss,
}

tokio::task_local! {
    static FAILURES: std::sync::Arc<std::sync::Mutex<FailureCounts>>;
}

pub fn record_failure(kind: FailureKind) {
    let _ = FAILURES.try_with(|counts| {
        let mut counts = counts.lock().unwrap_or_else(|e| e.into_inner());
        match kind {
            FailureKind::Timeout => counts.timeout += 1,
            FailureKind::JsonError => counts.json_error += 1,
            FailureKind::CompileError => counts.compile_error += 1,
            FailureKind::TargetMiss => counts.target_miss += 1,
        }
    });
}

pub fn record_request_failure(error: &str) {
    let error = error.to_ascii_lowercase();
    if error.contains("timed out") || error.contains("timeout") {
        record_failure(FailureKind::Timeout);
    } else if error.contains("json") || error.contains("serde") {
        record_failure(FailureKind::JsonError);
    }
}

/// Every submitted task has exactly one terminal outcome.
#[derive(Debug)]
pub enum TaskTerminal<T> {
    Produced(T),
    NoResult,
    Failed(String),
    Cancelled(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskRecord {
    #[serde(default)]
    pub telemetry: Option<super::reporting::TaskTelemetry>,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub submission: usize,
    pub stage: String,
    pub task_id: String,
    pub state: String,
    pub error: Option<String>,
    #[serde(default)]
    pub failure_counts: FailureCounts,
}

pub const TASKS: &str = "refiner_tasks.json";

/// The row is reserved before dispatch. A crash can leave a Pending row, but
/// cannot silently erase a submission. The output lock serializes writers.
pub struct TaskBatch<T: Send + 'static> {
    path: PathBuf,
    run_id: String,
    stage: String,
    records: Vec<TaskRecord>,
    submitted: usize,
    ids: HashMap<Id, usize>,
    tasks: JoinSet<Result<Option<T>>>,
    telemetry: HashMap<Id, std::sync::Arc<std::sync::Mutex<super::reporting::TaskTelemetry>>>,
    failures: HashMap<Id, std::sync::Arc<std::sync::Mutex<FailureCounts>>>,
}

pub fn read_records(path: &Path) -> Result<Vec<TaskRecord>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

pub(super) fn validate_records(records: &[TaskRecord], run_id: &str) -> Result<()> {
    for (i, record) in records.iter().filter(|r| r.run_id == run_id).enumerate() {
        ensure!(
            record.submission == i + 1
                && matches!(
                    record.state.as_str(),
                    "Produced" | "NoResult" | "Cancelled" | "Failed"
                ),
            "incomplete task journal for run {run_id} at submission {}",
            i + 1
        );
    }
    Ok(())
}

pub fn recover_pending(path: &Path, run_id: &str) -> Result<()> {
    let mut records = read_records(path)?;
    let mut changed = false;
    for record in records
        .iter_mut()
        .filter(|r| r.run_id == run_id && r.state == "Pending")
    {
        if let Some(t) = &mut record.telemetry {
            t.advance(super::reporting::TargetState::Cancelled);
        }
        record.state = "Cancelled".into();
        record.error = Some("interrupted before a terminal result was recorded".into());
        changed = true;
    }
    if changed {
        atomic_write(path, &serde_json::to_vec(&records)?)?;
    }
    Ok(())
}

impl<T: Send + 'static> TaskBatch<T> {
    pub fn new(deopt: &crate::Deopt, stage: &str) -> Result<Self> {
        let misc = deopt.get_library_misc_dir()?;
        let manifest = misc.join("refiner_checkpoint.json");
        let run_id = if manifest.try_exists()? {
            serde_json::from_slice::<Checkpoint>(&std::fs::read(manifest)?)?.run_id
        } else {
            "uncheckpointed".into()
        };
        Self::open(&misc, &run_id, stage)
    }

    pub fn open(misc: &Path, run_id: &str, stage: &str) -> Result<Self> {
        let path = misc.join(TASKS);
        let records = read_records(&path)?;
        let submitted = records.iter().filter(|r| r.run_id == run_id).count();
        Ok(Self {
            records,
            submitted,
            path,
            run_id: run_id.into(),
            stage: stage.into(),
            ids: HashMap::new(),
            tasks: JoinSet::new(),
            failures: HashMap::new(),
            telemetry: HashMap::new(),
        })
    }

    fn flush(&self) -> Result<()> {
        atomic_write(&self.path, &serde_json::to_vec(&self.records)?)
    }

    pub fn spawn(
        &mut self,
        task_id: String,
        task: impl std::future::Future<Output = Result<Option<T>>> + Send + 'static,
    ) -> Result<tokio::task::AbortHandle> {
        let stage = (self.stage == "apis").then_some(super::reporting::WorkStage::API);
        self.spawn_work(task_id, stage, None, task)
    }

    pub fn spawn_work(
        &mut self,
        task_id: String,
        stage: Option<super::reporting::WorkStage>,
        target_key: Option<crate::dynamic_analysis_helper::BottleneckTargetKey>,
        task: impl std::future::Future<Output = Result<Option<T>>> + Send + 'static,
    ) -> Result<tokio::task::AbortHandle> {
        use super::reporting::{task_event, TargetState, TaskTelemetry, TELEMETRY};
        let data = TaskTelemetry {
            work_stage: stage,
            target_key,
            lifecycle: vec![TargetState::Discovered, TargetState::Selected],
            ..Default::default()
        };
        let index = self.records.len();
        self.submitted += 1;
        self.records.push(TaskRecord {
            telemetry: Some(data.clone()),
            run_id: self.run_id.clone(),
            submission: self.submitted,
            stage: self.stage.clone(),
            task_id,
            state: "Pending".into(),
            error: None,
            failure_counts: FailureCounts::default(),
        });
        self.flush()?;
        let counts = std::sync::Arc::new(std::sync::Mutex::new(FailureCounts::default()));
        let telemetry = std::sync::Arc::new(std::sync::Mutex::new(data));
        let handle = self.tasks.spawn(TELEMETRY.scope(
            telemetry.clone(),
            FAILURES.scope(counts.clone(), async move {
                let start = std::time::Instant::now();
                task_event(|t| t.advance(TargetState::Started));
                let result = task.await;
                task_event(|t| t.wall_secs = start.elapsed().as_secs_f64());
                result
            }),
        ));
        self.telemetry.insert(handle.id(), telemetry);
        self.failures.insert(handle.id(), counts);
        self.ids.insert(handle.id(), index);
        Ok(handle)
    }

    pub async fn finish(mut self) -> Result<Vec<T>> {
        let mut produced = Vec::new();
        while let Some(result) = self.tasks.join_next_with_id().await {
            let (id, terminal) = match result {
                Ok((id, Ok(Some(value)))) => (id, TaskTerminal::Produced(value)),
                Ok((id, Ok(None))) => (id, TaskTerminal::NoResult),
                Ok((id, Err(err))) => (id, TaskTerminal::Failed(format!("{err:#}"))),
                Err(err) => (
                    err.id(),
                    if err.is_cancelled() {
                        TaskTerminal::Cancelled(err.to_string())
                    } else {
                        TaskTerminal::Failed(err.to_string())
                    },
                ),
            };
            let (state, error) = match terminal {
                TaskTerminal::Produced(value) => {
                    produced.push(value);
                    ("Produced", None)
                }
                TaskTerminal::NoResult => ("NoResult", None),
                TaskTerminal::Failed(err) => ("Failed", Some(err)),
                TaskTerminal::Cancelled(err) => ("Cancelled", Some(err)),
            };
            let index = self
                .ids
                .remove(&id)
                .ok_or_else(|| eyre::eyre!("unregistered task {id}"))?;
            let record = &mut self.records[index];
            if let Some(counts) = self.failures.remove(&id) {
                record.failure_counts = counts.lock().unwrap_or_else(|e| e.into_inner()).clone();
            }
            if let Some(data) = self.telemetry.remove(&id) {
                let mut data = data.lock().unwrap_or_else(|e| e.into_inner());
                use super::reporting::TargetState;
                if !matches!(
                    data.lifecycle.last(),
                    Some(TargetState::Covered | TargetState::MeasuredMiss)
                ) {
                    data.advance(if state == "Cancelled" {
                        TargetState::Cancelled
                    } else {
                        TargetState::MeasurementUnknown
                    });
                }
                record.telemetry = Some(data.clone());
            }
            record.state = state.into();
            record.error = error;
            if let Some(err) = &record.error {
                log::error!("{} task {} {}: {}", self.stage, record.task_id, state, err);
            }
            self.flush()?;
        }
        ensure!(self.ids.is_empty(), "missing task results");
        Ok(produced)
    }
}
