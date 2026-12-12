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

#[derive(Default, Serialize, Deserialize)]
pub struct Progress {
    pub baseline_kind: String,
    pub timings: BTreeMap<String, u64>,
    pub snapshots: BTreeMap<String, CoverageSnapshot>,
    pub observer_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub interrupted_ids: Vec<std::ops::Range<usize>>,
    pub program_ids: std::collections::BTreeSet<usize>,
}

impl Progress {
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
        Ok(json!({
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
            "CodeCoverage":code
        }))
    }
}
