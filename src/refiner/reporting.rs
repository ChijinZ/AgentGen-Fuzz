use super::error::TaskRecord;
use crate::feedback::clang_coverage::CodeCoverage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSnapshot {
    pub status: String,
    pub reason: Option<String>,
    pub source: String,
    pub lines: Option<u64>,
    pub branches: Option<u64>,
    pub functions: Option<u64>,
    pub total_lines: Option<u64>,
    pub total_branches: Option<u64>,
    pub total_functions: Option<u64>,
}
impl CoverageSnapshot {
    pub fn from_result(result: &eyre::Result<Option<CodeCoverage>>) -> Self {
        let mut snapshot = Self {
            status: "missing".into(),
            reason: Some("No coverage profiles available".into()),
            source: "cumulative seeds, successful drivers and current stage profiles".into(),
            lines: None,
            branches: None,
            functions: None,
            total_lines: None,
            total_branches: None,
            total_functions: None,
        };
        match result {
            Ok(Some(cov)) => {
                let s = cov.get_total_summary();
                snapshot.status = "measured".into();
                snapshot.reason = None;
                snapshot.lines = Some(s.count_covered_lines() as u64);
                snapshot.branches = Some(s.count_covered_branches() as u64);
                snapshot.functions = Some(s.count_covered_functions() as u64);
                snapshot.total_lines = Some(s.count_total_lines() as u64);
                snapshot.total_branches = Some(s.count_total_branches() as u64);
                snapshot.total_functions = Some(s.count_total_functions() as u64);
            }
            Err(err) => {
                snapshot.status = "failed".into();
                snapshot.reason = Some(format!("{err:#}"));
            }
            Ok(None) => {}
        }
        snapshot
    }
}

pub const PROGRESS: &str = "refiner_progress.json";
pub const HISTORY: &str = "final_llm_driver_check_history.json";
pub const API_HISTORY: &str = "api_based_llm_driver_check_history.json";
pub const SUMMARY: &str = "refiner_summary.json";

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct RoundSummary {
    #[serde(default)]
    pub duration_secs: f64,
    #[serde(default)]
    pub new_branches: Option<u64>,
    #[serde(default)]
    pub roi_branches_per_min: Option<f64>,
    pub round: usize,
    pub discovered_bottlenecks: usize,
    pub accepted_drivers: usize,
    pub covered_branches_after: Option<u64>,
    pub covered_lines_after: Option<u64>,
    pub covered_functions_after: Option<u64>,
}

impl RoundSummary {
    pub fn should_stop(&self) -> bool {
        self.discovered_bottlenecks == 0
            || (self.accepted_drivers == 0 && self.new_branches.is_none())
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RefinementPhase {
    #[default]
    Discover,
    Discovered,
    Generated,
    Collected,
}

/// Optional additive progress state keeps legacy checkpoint manifests/stages readable.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RefinementProgress {
    #[serde(default)]
    pub duration_secs: f64,
    pub phase: RefinementPhase,
    pub attempted_targets:
        std::collections::HashSet<crate::dynamic_analysis_helper::BottleneckTargetKey>,
    pub driver_start: usize,
    pub discovered_bottlenecks: usize,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Progress {
    #[serde(default)]
    pub stage_ledgers: BTreeMap<WorkStage, StageLedger>,
    #[serde(default)]
    pub budget_decisions: Vec<BudgetDecision>,
    #[serde(default)]
    pub target_lifecycles: Vec<TargetLifecycle>,
    #[serde(default)]
    pub coverage_baseline_set: CoverageSet,
    #[serde(default)]
    pub accounted_submission: usize,
    #[serde(default)]
    pub api_duration_secs: f64,
    pub baseline_kind: String,
    pub timings: BTreeMap<String, u64>,
    pub snapshots: BTreeMap<String, CoverageSnapshot>,
    pub observer_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub interrupted_ids: Vec<std::ops::Range<usize>>,
    pub program_ids: std::collections::BTreeSet<usize>,
    #[serde(default)]
    pub rounds: Vec<RoundSummary>,
    #[serde(default)]
    pub refinement: Option<RefinementProgress>,
}

impl Progress {
    pub fn next_refinement_round(&self, limit: usize) -> Option<usize> {
        if self.rounds.len() >= limit
            || self.rounds.last().is_some_and(RoundSummary::should_stop)
            || (self.rounds.len() >= 2
                && self
                    .rounds
                    .iter()
                    .rev()
                    .take(2)
                    .all(|r| r.new_branches == Some(0)))
        {
            None
        } else {
            Some(self.rounds.len() + 1)
        }
    }

    pub fn record(&mut self, stage: &str, snapshot: CoverageSnapshot, covered: u64, total: u64) {
        self.snapshots.insert(stage.into(), snapshot);
        self.observer_counts.insert(stage.into(), covered);
        self.observer_counts.insert("total".into(), total);
    }

    pub fn summary(
        &self,
        run_id: &str,
        resumed_from: Option<&str>,
        records: Vec<TaskRecord>,
    ) -> eyre::Result<Value> {
        let tasks: Vec<_> = records.into_iter().filter(|r| r.run_id == run_id).collect();
        let count = |state: &str| tasks.iter().filter(|r| r.state == state).count();
        let submitted = tasks.last().map_or(0, |r| r.submission);
        super::error::validate_records(&tasks, run_id)?;
        let mut code = json!({});
        for (name, suffix) in [
            ("before_refine", "before_refine"),
            ("after_api", "after_api_based_driver_extraction"),
            ("after_refine", "after_refine"),
        ] {
            let cov = self
                .snapshots
                .get(name)
                .ok_or_else(|| eyre::eyre!("missing stage measurement: {name}"))?;
            for (kind, value) in [
                ("line", cov.lines),
                ("branch", cov.branches),
                ("function", cov.functions),
            ] {
                code[format!("{kind}_coverage_{suffix}")] = json!(value);
                if name == "after_refine" {
                    code[format!("total_{kind}_coverage")] = json!(value);
                }
            }
            if name == "after_refine" {
                code["total_lines"] = json!(cov.total_lines);
                code["total_branches"] = json!(cov.total_branches);
                code["total_functions"] = json!(cov.total_functions);
            }
        }
        let complete = count("Failed") + count("Cancelled") == 0
            && self.snapshots.values().all(|s| s.status == "measured");
        let api_new_branches = branch_delta(
            self.snapshots.get("before_refine").and_then(|s| s.branches),
            self.snapshots.get("after_api").and_then(|s| s.branches),
        );
        let mut failures = super::error::FailureCounts::default();
        for task in &tasks {
            failures.add(&task.failure_counts);
        }
        Ok(json!({
            "stage_ledger_basis": "target evaluation tasks; coverage set differences against a shared wave baseline; overlapping stage contributions are reported separately; ROI uses summed task wall seconds plus stage collection wall seconds",
            "task_budget_scope": "API/Inter/Intra target evaluation tasks (API selection requests are orchestration)",
            "stage_ledgers": self.stage_ledgers,
            "budget_decisions": self.budget_decisions,
            "target_lifecycles": self.target_lifecycles,
            "budget_policy": self.budget_decisions.last().map(|d| d.policy).unwrap_or_default(),
            "schema_version":2,"run_id":run_id,
            "check_history_scope":"committed_stages","tasks_scope":"run_id_including_resume_attempts",
            "run_status":if complete {"complete"} else {"partial"},
            "tasks":{"submitted":submitted,"produced":count("Produced"),"no_result":count("NoResult"),"failed":count("Failed"),"cancelled":count("Cancelled"),"records":tasks},
            "coverage_baseline":{"kind":self.baseline_kind,"scope":"cumulative","resumed_from_stage":resumed_from},
            "coverage_snapshots":self.snapshots,
            "timings_secs":self.timings,
            "coverage":{
                "covered_before_refine":self.observer_counts.get("before_refine"),
                "covered_after_api_based_driver_extraction":self.observer_counts.get("after_api"),
                "covered_after_refine":self.observer_counts.get("after_refine"),
                "total_branches":self.observer_counts.get("total")
            },
            "CodeCoverage":code,
            "rounds":self.rounds,
            "failure_counts":failures,
            "api_stage":{
                "duration_secs":self.api_duration_secs,
                "new_branches":api_new_branches,
                "roi_branches_per_min":branch_roi(api_new_branches, self.api_duration_secs)
            }
        }))
    }
}

/// Unknown measurements remain unknown; cumulative profiles can shrink when a
/// measurement is incomplete, which must never become negative coverage gain.
pub fn branch_delta(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    before
        .zip(after)
        .map(|(before, after)| after.saturating_sub(before))
}

pub fn branch_roi(new_branches: Option<u64>, duration_secs: f64) -> Option<f64> {
    new_branches
        .filter(|_| duration_secs.is_finite() && duration_secs > 0.0)
        .map(|n| n as f64 / (duration_secs / 60.0))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkStage {
    API,
    Inter,
    Intra,
}
impl WorkStage {
    pub const ALL: [Self; 3] = [Self::API, Self::Inter, Self::Intra];
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum TargetState {
    #[default]
    Discovered,
    Selected,
    Started,
    Measured,
    Covered,
    MeasuredMiss,
    MeasurementUnknown,
    Cancelled,
}
impl TargetState {
    pub fn excludes_retry(self) -> bool {
        matches!(self, Self::Covered | Self::MeasuredMiss)
    }
    pub fn transition(self, next: Self) -> Option<Self> {
        use TargetState::*;
        let valid = match (self, next) {
            (Discovered | MeasurementUnknown | Cancelled | MeasuredMiss, Selected) => true,
            (Selected, Started | Cancelled) => true,
            (Started, Measured | MeasurementUnknown | Cancelled) => true,
            (Measured, Covered | MeasuredMiss | MeasurementUnknown | Cancelled) => true,
            // A task can measure several attempts. A previous hit stays confirmed.
            (MeasuredMiss | MeasurementUnknown, Measured) => true,
            (Covered, _) => return Some(Covered),
            _ => self == next,
        };
        valid.then_some(next)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetLifecycle {
    pub key: crate::dynamic_analysis_helper::BottleneckTargetKey,
    pub state: TargetState,
    pub history: Vec<TargetState>,
}

/// Same source identities and baseline for all tasks in a wave. Contributions
/// may overlap across stages; overlap is reported instead of completion-order attribution.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CoverageSet {
    pub branches: std::collections::BTreeSet<String>,
    pub lines: std::collections::BTreeSet<String>,
    pub functions: std::collections::BTreeSet<String>,
}
impl CoverageSet {
    pub fn from_coverage(cov: &CodeCoverage) -> Self {
        let mut result = Self::default();
        for function in cov.iter_function_covs() {
            let identity = format!("{:?}:{}", function.filenames, function.name);
            if function.count > 0 {
                result.functions.insert(identity.clone());
            }
            for b in function.get_covered_banch() {
                result.branches.insert(format!("{identity}:{b:?}"));
            }
        }
        for line in cov.source_coverage().covered_lines {
            result.lines.insert(format!("{}:{}", line.file, line.line));
        }
        result
    }
    pub fn merge(&mut self, other: &Self) {
        self.branches.extend(other.branches.iter().cloned());
        self.lines.extend(other.lines.iter().cloned());
        self.functions.extend(other.functions.iter().cloned());
    }
    pub fn difference(&self, baseline: &Self) -> Self {
        Self {
            branches: self
                .branches
                .difference(&baseline.branches)
                .cloned()
                .collect(),
            lines: self.lines.difference(&baseline.lines).cloned().collect(),
            functions: self
                .functions
                .difference(&baseline.functions)
                .cloned()
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TaskTelemetry {
    pub work_stage: Option<WorkStage>,
    pub target_key: Option<crate::dynamic_analysis_helper::BottleneckTargetKey>,
    pub lifecycle: Vec<TargetState>,
    pub verify_secs: f64,
    pub measure_secs: f64,
    pub wall_secs: f64,
    pub measurement_attempts: u64,
    pub measurement_failures: u64,
    pub driver_ids: std::collections::BTreeSet<usize>,
    pub coverage: CoverageSet,
}
impl TaskTelemetry {
    pub fn advance(&mut self, next: TargetState) {
        let current = self.lifecycle.last().copied().unwrap_or_default();
        if let Some(state) = current.transition(next) {
            if self.lifecycle.last() != Some(&state) {
                self.lifecycle.push(state);
            }
        }
    }
}
tokio::task_local! { pub static TELEMETRY: std::sync::Arc<std::sync::Mutex<TaskTelemetry>>; }
pub fn task_event(f: impl FnOnce(&mut TaskTelemetry)) {
    let _ = TELEMETRY.try_with(|data| f(&mut data.lock().unwrap_or_else(|e| e.into_inner())));
}
pub fn record_target_measurement(hit: Option<bool>, seconds: f64) {
    task_event(|t| {
        t.measure_secs += seconds;
        t.measurement_attempts += 1;
        t.advance(TargetState::Measured);
        if hit.is_none() {
            t.measurement_failures += 1;
        }
        t.advance(match hit {
            Some(true) => TargetState::Covered,
            Some(false) => TargetState::MeasuredMiss,
            None => TargetState::MeasurementUnknown,
        });
    });
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StageLedger {
    pub submitted: u64,
    pub completed: u64,
    pub verify_secs: f64,
    pub measure_secs: f64,
    pub task_wall_secs: f64,
    pub collection_wall_secs: f64,
    pub measurement_attempts: u64,
    pub measurement_failures: u64,
    pub measurement_failure_rate: Option<f64>,
    pub new_branches: u64,
    pub new_lines: u64,
    pub new_functions: u64,
    pub overlapping_new_branches: u64,
    pub roi_branches_per_min: Option<f64>,
    pub credited: CoverageSet,
}
impl Progress {
    pub fn account_tasks(&mut self, records: &[TaskRecord]) {
        for stage in WorkStage::ALL {
            self.stage_ledgers.entry(stage).or_default();
        }
        let mut wave = BTreeMap::<WorkStage, CoverageSet>::new();
        for record in records
            .iter()
            .filter(|r| r.submission > self.accounted_submission)
        {
            let Some(t) = &record.telemetry else { continue };
            let Some(stage) = t.work_stage else { continue };
            let ledger = self.stage_ledgers.entry(stage).or_default();
            ledger.submitted += 1;
            ledger.completed += u64::from(matches!(record.state.as_str(), "Produced" | "NoResult"));
            ledger.verify_secs += t.verify_secs;
            ledger.measure_secs += t.measure_secs;
            ledger.task_wall_secs += t.wall_secs;
            ledger.measurement_attempts += t.measurement_attempts;
            ledger.measurement_failures += t.measurement_failures;
            wave.entry(stage)
                .or_default()
                .merge(&t.coverage.difference(&self.coverage_baseline_set));
            if let Some(key) = &t.target_key {
                let state = t
                    .lifecycle
                    .last()
                    .copied()
                    .unwrap_or(TargetState::MeasurementUnknown);
                if let Some(old) = self.target_lifecycles.iter_mut().find(|l| &l.key == key) {
                    if old.state != TargetState::Covered {
                        old.state = state;
                    }
                    old.history.extend(t.lifecycle.iter().copied());
                } else {
                    self.target_lifecycles.push(TargetLifecycle {
                        key: key.clone(),
                        state,
                        history: t.lifecycle.clone(),
                    });
                }
            }
        }
        for (stage, set) in &wave {
            self.stage_ledgers
                .get_mut(stage)
                .unwrap()
                .credited
                .merge(set);
        }
        for stage in WorkStage::ALL {
            let others: std::collections::BTreeSet<_> = self
                .stage_ledgers
                .iter()
                .filter(|(s, _)| **s != stage)
                .flat_map(|(_, l)| l.credited.branches.iter().cloned())
                .collect();
            let ledger = self.stage_ledgers.get_mut(&stage).unwrap();
            ledger.new_branches = ledger.credited.branches.len() as u64;
            ledger.new_lines = ledger.credited.lines.len() as u64;
            ledger.new_functions = ledger.credited.functions.len() as u64;
            ledger.overlapping_new_branches =
                ledger.credited.branches.intersection(&others).count() as u64;
            ledger.measurement_failure_rate = (ledger.measurement_attempts > 0)
                .then(|| ledger.measurement_failures as f64 / ledger.measurement_attempts as f64);
            ledger.roi_branches_per_min = (ledger.measurement_attempts
                > ledger.measurement_failures)
                .then(|| {
                    branch_roi(
                        Some(ledger.new_branches),
                        ledger.task_wall_secs + ledger.collection_wall_secs,
                    )
                })
                .flatten();
        }
        for set in wave.values() {
            self.coverage_baseline_set.merge(set);
        }
        self.accounted_submission = records
            .iter()
            .map(|r| r.submission)
            .max()
            .unwrap_or(self.accounted_submission);
    }
    pub fn excluded_targets(
        &self,
    ) -> std::collections::HashSet<crate::dynamic_analysis_helper::BottleneckTargetKey> {
        self.target_lifecycles
            .iter()
            .filter(|l| l.state.excludes_retry())
            .map(|l| l.key.clone())
            .collect()
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetPolicy {
    #[default]
    Fixed,
    RoiAdaptive,
}
impl BudgetPolicy {
    pub fn from_env() -> eyre::Result<Self> {
        match std::env::var("AGENTGEN_BUDGET_POLICY")
            .as_deref()
            .unwrap_or("fixed")
        {
            "fixed" => Ok(Self::Fixed),
            "roi_adaptive" => Ok(Self::RoiAdaptive),
            value => eyre::bail!("invalid AGENTGEN_BUDGET_POLICY: {value}"),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetDecision {
    pub round: usize,
    pub policy: BudgetPolicy,
    #[serde(default)]
    pub available: BTreeMap<WorkStage, usize>,
    #[serde(default)]
    pub round_task_cap: usize,
    pub allocations: BTreeMap<WorkStage, usize>,
    pub measured_roi: BTreeMap<WorkStage, Option<f64>>,
    pub minimum_tasks_per_stage: usize,
    pub remaining_total_tasks: usize,
    #[serde(default)]
    pub submitted_before: BTreeMap<WorkStage, u64>,
    pub reason: String,
}
/// Reserve minimum evaluations before assigning spare work to measured ROI.
/// Availability bounds and a global cap apply even when no measurements exist.
pub fn allocate_budget(
    policy: BudgetPolicy,
    round: usize,
    available: BTreeMap<WorkStage, usize>,
    ledgers: &BTreeMap<WorkStage, StageLedger>,
    minimum: usize,
    round_cap: usize,
    remaining: usize,
) -> BudgetDecision {
    let measured_roi: BTreeMap<_, _> = WorkStage::ALL
        .into_iter()
        .map(|s| {
            (
                s,
                ledgers
                    .get(&s)
                    .and_then(|l| l.roi_branches_per_min.filter(|v| v.is_finite())),
            )
        })
        .collect();
    let mut allocations: BTreeMap<_, _> = WorkStage::ALL.into_iter().map(|s| (s, 0)).collect();
    let mut spare = round_cap.min(remaining);
    // Under a tight total cap, evaluate stages still below their run-wide floor first.
    if policy == BudgetPolicy::RoiAdaptive {
        loop {
            let mut stages: Vec<_> = WorkStage::ALL
                .into_iter()
                .filter(|s| {
                    allocations[s] < available.get(s).copied().unwrap_or(0)
                        && ledgers
                            .get(s)
                            .map_or(0, |l| l.submitted as usize)
                            .saturating_add(allocations[s])
                            < minimum
                })
                .collect();
            if spare == 0 || stages.is_empty() {
                break;
            }
            stages.sort_by_key(|s| {
                (
                    ledgers
                        .get(s)
                        .map_or(0, |l| l.submitted as usize)
                        .saturating_add(allocations[s]),
                    *s,
                )
            });
            *allocations.get_mut(&stages[0]).unwrap() += 1;
            spare -= 1;
        }
    }
    // Round-robin floors are deterministic even if the total cap is below all floors.
    for _ in 0..minimum
        .min(available.values().copied().max().unwrap_or(0))
        .min(spare)
    {
        for stage in WorkStage::ALL {
            if spare > 0
                && allocations[&stage] < minimum
                && allocations[&stage] < available.get(&stage).copied().unwrap_or(0)
            {
                *allocations.get_mut(&stage).unwrap() += 1;
                spare -= 1;
            }
        }
    }
    while spare > 0 {
        let mut stages: Vec<_> = WorkStage::ALL
            .into_iter()
            .filter(|s| allocations[s] < available.get(s).copied().unwrap_or(0))
            .collect();
        if stages.is_empty() {
            break;
        }
        stages.sort_by(|a, b| {
            let score = |s: &WorkStage| {
                if policy == BudgetPolicy::RoiAdaptive {
                    // Unmeasured stages retain their floor; do not invent ROI.
                    measured_roi[s].unwrap_or(0.0)
                } else {
                    0.0
                }
            };
            score(b)
                .total_cmp(&score(a))
                .then_with(|| allocations[a].cmp(&allocations[b]))
                .then(a.cmp(b))
        });
        *allocations.get_mut(&stages[0]).unwrap() += 1;
        spare -= 1;
    }
    let reason = match policy {
        BudgetPolicy::Fixed => "fixed deterministic stage allocation",
        BudgetPolicy::RoiAdaptive => "minimum evaluation budgets, then highest measured branches/min; deterministic fallback for unknown ROI",
    };
    let submitted_before = WorkStage::ALL
        .into_iter()
        .map(|s| (s, ledgers.get(&s).map_or(0, |l| l.submitted)))
        .collect();
    BudgetDecision {
        round,
        policy,
        available,
        round_task_cap: round_cap,
        allocations,
        measured_roi,
        minimum_tasks_per_stage: minimum,
        remaining_total_tasks: remaining,
        submitted_before,
        reason: reason.into(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetConfig {
    pub policy: BudgetPolicy,
    pub minimum_tasks_per_stage: usize,
    pub round_tasks: usize,
    pub max_total_tasks: usize,
}
impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            policy: BudgetPolicy::Fixed,
            minimum_tasks_per_stage: 1,
            round_tasks: usize::MAX,
            max_total_tasks: usize::MAX,
        }
    }
}
impl BudgetConfig {
    pub fn configured() -> eyre::Result<Self> {
        let policy = BudgetPolicy::from_env()?;
        let value = |key: &str, default| -> eyre::Result<usize> {
            match std::env::var(key) {
                Ok(v) => v.parse().map_err(|_| eyre::eyre!("invalid {key}: {v}")),
                Err(_) => Ok(default),
            }
        };
        Ok(Self {
            policy,
            minimum_tasks_per_stage: value("AGENTGEN_MIN_STAGE_TASKS", 1)?,
            round_tasks: value(
                "AGENTGEN_ROUND_TASK_BUDGET",
                if policy == BudgetPolicy::Fixed {
                    usize::MAX
                } else {
                    30
                },
            )?,
            max_total_tasks: value("AGENTGEN_MAX_TOTAL_TASKS", usize::MAX)?,
        })
    }
}

impl BudgetDecision {
    pub fn remaining_for(
        &self,
        stage: WorkStage,
        ledgers: &BTreeMap<WorkStage, StageLedger>,
    ) -> usize {
        let used = ledgers
            .get(&stage)
            .map_or(0, |l| l.submitted)
            .saturating_sub(self.submitted_before.get(&stage).copied().unwrap_or(0));
        self.allocations
            .get(&stage)
            .copied()
            .unwrap_or(0)
            .saturating_sub(used as usize)
    }
}
