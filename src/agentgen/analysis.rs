use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use eyre::{eyre, Result};
use serde::{Deserialize, Serialize};

use crate::{
    config,
    deopt::Deopt,
    dynamic_analysis_helper::{
        get_code_between_lines, BottleneckFunction, BranchArm, BranchFrequencySummary,
        BranchMetadata, DynamicInfoForAnalysis, FunctionFrequencySummary, InstrumentedFunction,
        MinBinaryHeap, MiscStorage, MyInstrumentationMonitor, OperandSummary,
        StaticInfoFromInstrumentation,
    },
    feedback::observer::Observer,
    program::gadget::get_func_gadgets,
};

/// Coverage is relative to the loaded aggregate API/driver observations, never
/// an assertion that an input cannot reach the target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    CurrentlyUncovered,
    Covered,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MeasurementQuality {
    pub status: String,
    pub measurement_complete: Option<bool>,
    pub diagnostics: Vec<String>,
}

/// Stable content identity, including legacy snapshots without persisted IDs.
/// Evidence sets have no trace ordering guarantees; normalize set arrays too.
pub fn evidence_snapshot_id(value: &impl Serialize) -> String {
    fn normalize(value: &mut serde_json::Value) {
        use serde_json::Value;
        match value {
            Value::Array(items) => items.iter_mut().for_each(normalize),
            Value::Object(items) => {
                items.values_mut().for_each(normalize);
                for name in ["input_ids", "driver_ids"] {
                    if let Some(Value::Array(ids)) = items.get_mut(name) {
                        ids.sort_by_cached_key(Value::to_string);
                    }
                }
                // Only these arrays are unordered sets. Function tables, API
                // slots and ordered path predicates retain their original order.
                if let Some(Value::Object(traces)) = items.get_mut("inner_map") {
                    for owners in traces.values_mut() {
                        if let Value::Array(owners) = owners {
                            owners.sort_by_cached_key(Value::to_string);
                        }
                    }
                }
                if let Some(Value::Object(callers)) = items.get_mut("CallGraph") {
                    for callees in callers.values_mut().filter_map(Value::as_object_mut) {
                        for paths in callees.values_mut().filter_map(Value::as_array_mut) {
                            paths.sort_by_cached_key(Value::to_string);
                        }
                    }
                }
            }
            _ => (),
        }
    }
    let mut value = serde_json::to_value(value).expect("serializable instrumentation evidence");
    normalize(&mut value);
    let bytes = serde_json::to_vec(&value).unwrap();
    let hash = bytes.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    });
    format!("coverage-{hash:016x}")
}

fn has_observations(dynamic: &DynamicInfoForAnalysis) -> bool {
    dynamic
        .traces_for_function
        .values()
        .any(|t| t.inner_map.values().any(|o| !o.is_empty()))
}

fn function_observed(dynamic: &DynamicInfoForAnalysis, id: usize) -> bool {
    dynamic
        .traces_for_function
        .get(&id)
        .is_some_and(|t| t.inner_map.values().any(|o| !o.is_empty()))
}

pub fn current_target_status(
    target: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    dynamic: &DynamicInfoForAnalysis,
) -> TargetStatus {
    if static_info.validate_protocol().is_err()
        || static_info.funcs.get(target.function.func_index) != Some(&target.function)
    {
        return TargetStatus::Unknown;
    }
    if target.is_intraprocedural() {
        let Some(required) = target.most_relevant_path.first() else {
            return TargetStatus::Unknown;
        };
        let Some(jump) = static_info.jumps.get(required.jump_id) else {
            return TargetStatus::Unknown;
        };
        if jump.func_index != target.function.func_index
            || if required.is_switch() {
                required.arm_id.is_none() || jump.arm(required).is_none()
            } else {
                !matches!(required.jump_direction, 0 | 1)
            }
        {
            return TargetStatus::Unknown;
        }
    }
    let covered = if target.is_intraprocedural() {
        target.is_covered(dynamic)
    } else {
        function_observed(dynamic, target.function.func_index)
    };
    if covered {
        TargetStatus::Covered
    } else if target.most_relevant_path.iter().any(|j| j.is_switch())
        && dynamic.switch_measurement_complete != Some(true)
    {
        TargetStatus::Unknown
    } else if has_observations(dynamic) {
        TargetStatus::CurrentlyUncovered
    } else {
        TargetStatus::Unknown
    }
}

fn measurement_quality(
    static_info: &StaticInfoFromInstrumentation,
    dynamic: &DynamicInfoForAnalysis,
) -> MeasurementQuality {
    let mut diagnostics = vec![
        "Aggregate coverage is scoped to instrumented API executions; legacy monitor data does not record attempted/measured input counts or completeness.".into(),

    ];
    if dynamic.switch_measurement_complete != Some(true) {
        diagnostics.push(
            "Switch extension unavailable or incomplete; absent switch arms are unknown.".into(),
        );
    }
    if dynamic.operand_measurement_complete == Some(false) {
        diagnostics.push("Operand summaries are incomplete (disabled for some observations or capacity exceeded).".into());
    }
    if static_info.is_legacy_protocol() {
        diagnostics
            .push("Legacy staticinfo has no schema/ABI/pass/capability declarations.".into());
    }
    if let Err(error) = static_info.validate_protocol() {
        diagnostics.push(error.to_string());
    }
    if !has_observations(dynamic) {
        diagnostics.push("No valid dynamic observations are present.".into());
    }
    MeasurementQuality {
        status: if has_observations(dynamic) && static_info.validate_protocol().is_ok() {
            "observed_completeness_unknown"
        } else {
            "unknown"
        }
        .into(),
        measurement_complete: None,
        diagnostics,
    }
}

fn ir_raw_confidence() -> String {
    "ir_raw".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "BranchConditionRecord")]
pub struct BranchConditionView {
    #[serde(default, flatten)]
    pub branch_metadata: BranchMetadata,
    #[serde(default)]
    pub required_arm: Option<BranchArm>,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub source_context: String,
    #[serde(default)]
    pub ir_condition: String,
    pub jump_id: usize,
    pub line: u64,
    pub col: u64,
    pub required_direction: String,
    #[serde(default)]
    pub raw_direction: i64,
    #[serde(default)]
    pub source_direction: Option<bool>,
    #[serde(default = "ir_raw_confidence")]
    pub direction_confidence: String,
    #[serde(default)]
    pub observed_directions: Vec<i64>,
    pub source_line: String,
}

// Old serialized views only carry `required_direction`; recover the raw value
// rather than defaulting legacy true/case directions to false.
#[derive(Deserialize)]
struct BranchConditionRecord {
    #[serde(default, flatten)]
    branch_metadata: BranchMetadata,
    #[serde(default)]
    required_arm: Option<BranchArm>,
    #[serde(default)]
    file_path: String,
    #[serde(default)]
    source_context: String,
    #[serde(default)]
    ir_condition: String,
    jump_id: usize,
    line: u64,
    col: u64,
    required_direction: String,
    source_line: String,
    #[serde(default)]
    raw_direction: Option<i64>,
    #[serde(default)]
    source_direction: Option<bool>,
    #[serde(default = "ir_raw_confidence")]
    direction_confidence: String,
    #[serde(default)]
    observed_directions: Vec<i64>,
}

impl From<BranchConditionRecord> for BranchConditionView {
    fn from(record: BranchConditionRecord) -> Self {
        let raw_direction =
            record
                .raw_direction
                .unwrap_or_else(|| match record.required_direction.as_str() {
                    "true" => 1,
                    "default" => -1,
                    direction => direction
                        .strip_prefix("case ")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                });
        Self {
            branch_metadata: record.branch_metadata,
            required_arm: record.required_arm,
            file_path: record.file_path,
            source_context: record.source_context,
            ir_condition: record.ir_condition,
            jump_id: record.jump_id,
            line: record.line,
            col: record.col,
            required_direction: record.required_direction,
            source_line: record.source_line,
            raw_direction,
            source_direction: record.source_direction,
            direction_confidence: record.direction_confidence,
            observed_directions: record.observed_directions,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckCandidateView {
    #[serde(default)]
    pub exclusive_uncovered_lines: Option<u64>,
    #[serde(default)]
    pub reachable_blocks: Option<u64>,
    #[serde(default)]
    pub gain_basis: String,
    #[serde(default)]
    pub target_status: TargetStatus,
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub target_kind: String,
    pub func_index: usize,
    pub name: String,
    pub signature: String,
    pub file_path: String,
    pub start_line: u64,
    pub end_line: u64,
    pub entry_distance: u64,
    pub remaining_jumps: u64,
    pub coverage_gain_lines: u64,
    pub most_relevant_driver_id: usize,
    pub most_relevant_caller_id: usize,
    pub most_relevant_caller_signature: Option<String>,
    pub most_relevant_api_id: usize,
    pub most_relevant_api_signature: Option<String>,
    pub uncovered_branch_conditions: Vec<BranchConditionView>,
    pub thought: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearestPathContext {
    #[serde(default)]
    pub operand_measurement_complete: Option<bool>,
    #[serde(default)]
    pub branch_frequencies: HashMap<usize, BranchFrequencySummary>,
    #[serde(default)]
    pub function_frequency: Option<FunctionFrequencySummary>,
    #[serde(default)]
    pub operand_summaries: HashMap<usize, HashMap<u32, OperandSummary>>,
    #[serde(default)]
    pub switch_operand_distributions: HashMap<usize, HashMap<u64, u64>>,
    #[serde(default)]
    pub switch_operand_distribution_dropped_counts: HashMap<usize, u64>,
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub target_status: TargetStatus,
    #[serde(default)]
    pub observation_scope: String,
    #[serde(default)]
    pub measurement_quality: MeasurementQuality,
    #[serde(default)]
    pub target_kind: String,
    #[serde(default)]
    pub target_function_preview: String,
    pub target_func_index: usize,
    pub target_signature: String,
    pub target_file_path: String,
    pub entry_distance: u64,
    pub matched_prefix_jumps: usize,
    pub total_path_jumps: usize,
    pub remaining_jumps: u64,
    pub call_chain_from_entry: Vec<String>,
    pub reference_driver_id: usize,
    pub reference_driver_path: Option<String>,
    pub reference_driver_code: Option<String>,
    pub caller_signature: Option<String>,
    pub caller_file_path: Option<String>,
    pub caller_source: Option<String>,
    pub uncovered_branch_conditions: Vec<BranchConditionView>,
    pub path_source_snippets: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelatedFuncView {
    pub func_index: usize,
    pub name: String,
    pub signature: String,
    pub file_path: String,
    pub start_line: u64,
    pub end_line: u64,
    pub covered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallContextView {
    #[serde(default)]
    pub call_sites: Vec<crate::dynamic_analysis_helper::CallSite>,
    #[serde(default)]
    pub indirect_calls: Vec<serde_json::Value>,
    #[serde(default)]
    pub dynamically_observed_relations: Vec<serde_json::Value>,
    pub function: RelatedFuncView,
    pub source_code: String,
    pub callers: Vec<RelatedFuncView>,
    pub callees: Vec<RelatedFuncView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiGadgetView {
    pub name: String,
    pub signature: String,
    pub covered: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSummaryView {
    #[serde(default)]
    pub stage_ledgers: serde_json::Value,
    #[serde(default)]
    pub budget_decisions: serde_json::Value,
    #[serde(default)]
    pub budget_policy: serde_json::Value,
    pub project: String,
    #[serde(default)]
    pub observer_snapshot_status: String,
    #[serde(default)]
    pub monitor_snapshot_status: String,
    pub observer_covered_branches: usize,
    pub observer_total_branches: usize,
    pub api_total: usize,
    pub api_covered: usize,
    pub api_uncovered: usize,
    pub instrumented_functions_total: usize,
    pub instrumented_functions_covered: usize,
    pub persisted_bottlenecks_count: usize,
}

/// Numbered source excerpts preserve the original condition and make the exact
/// branch location reviewable even when the model never invokes a source tool.
fn source_excerpt(file: &str, start: u64, end: u64) -> String {
    if end < start.max(1) {
        return String::new();
    }
    std::fs::read_to_string(file)
        .ok()
        .map(|source| {
            source
                .lines()
                .enumerate()
                .skip(start.max(1).saturating_sub(1) as usize)
                .take(end.saturating_sub(start.max(1)).saturating_add(1) as usize)
                .map(|(idx, line)| format!("{:>5} | {}", idx + 1, line))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Extract the uncovered suffix branch conditions Δ(d, π) along `bottleneck.most_relevant_path`.
pub fn extract_uncovered_branch_conditions(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
) -> Vec<BranchConditionView> {
    let total = bottleneck.most_relevant_path.len();
    let remaining = bottleneck.number_of_uncover_jumps_along_the_path as usize;
    let covered_prefix = total.saturating_sub(remaining);

    let caller_file = static_info
        .funcs
        .get(bottleneck.most_relevant_caller_id)
        .map(|f| f.file_path.as_str())
        .unwrap_or("");

    let mut out = Vec::new();
    for (idx, jump) in bottleneck.most_relevant_path.iter().enumerate() {
        if idx < covered_prefix {
            continue;
        }
        if let Some(jinfo) = static_info.jumps.get(jump.jump_id) {
            let file_for_line = static_info
                .funcs
                .get(jinfo.func_index)
                .map(|f| f.file_path.as_str())
                .filter(|p| !p.is_empty())
                .unwrap_or(caller_file);
            let source_line = if !file_for_line.is_empty() && Path::new(file_for_line).exists() {
                get_code_between_lines(file_for_line, jinfo.line, jinfo.line)
                    .trim()
                    .to_string()
            } else {
                String::new()
            };
            let mut metadata = jinfo.branch_metadata.clone();
            metadata.source_mapping = if jinfo.source_true_direction.is_some() {
                "source_verified"
            } else {
                "source_unknown"
            }
            .into();
            out.push(BranchConditionView {
                branch_metadata: metadata,
                required_arm: jinfo.arm(jump).cloned(),
                file_path: file_for_line.to_string(),
                source_context: source_excerpt(
                    file_for_line,
                    jinfo.line.saturating_sub(10).max(1),
                    jinfo.line.saturating_add(10),
                ),
                ir_condition: jinfo.ir_condition.clone(),
                jump_id: jump.jump_id,
                line: jinfo.line,
                col: jinfo.col,
                required_direction: if let Some(arm) = jinfo
                    .arm(jump)
                    .filter(|_| jump.is_switch() && jump.arm_id.is_some())
                {
                    if arm.arm_kind == "default" {
                        "default".into()
                    } else {
                        format!(
                            "case {} (i{}, arm {})",
                            arm.case_value.as_deref().unwrap_or("?"),
                            arm.case_bitwidth.unwrap_or(0),
                            arm.arm_id
                        )
                    }
                } else if jump.jump_type == "switch" {
                    if jump.jump_direction == -1 {
                        "default".to_string()
                    } else {
                        format!("case {}", jump.jump_direction)
                    }
                } else if jump.jump_direction == 1 {
                    "true".to_string()
                } else {
                    "false".to_string()
                },
                raw_direction: jump.jump_direction,
                source_direction: jinfo
                    .source_true_direction
                    .filter(|_| jump.jump_type != "switch")
                    .map(|source_true| {
                        if jump.jump_direction == 1 {
                            source_true
                        } else {
                            !source_true
                        }
                    }),
                direction_confidence: if jinfo.source_true_direction.is_some()
                    && jump.jump_type != "switch"
                {
                    "source_verified"
                } else if jinfo.branch_metadata.ir_confidence == "ir_exact" {
                    "ir_exact"
                } else {
                    "ir_raw"
                }
                .into(),
                observed_directions: jinfo.observed_directions.clone(),
                source_line,
            });
        }
    }
    out
}

/// Convert a `BottleneckFunction` into a serializable candidate view.
pub fn bottleneck_to_view(
    b: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
) -> BottleneckCandidateView {
    let caller_sig = static_info
        .funcs
        .get(b.most_relevant_caller_id)
        .map(|f| f.signature.clone());
    let api_sig = static_info
        .funcs
        .get(b.most_relevant_api_id)
        .map(|f| f.signature.clone());
    let conditions = extract_uncovered_branch_conditions(b, static_info);
    let arm = conditions.first().and_then(|c| c.required_arm.as_ref());
    let exclusive_uncovered_lines = arm.and_then(|a| a.exclusive_uncovered_lines);
    BottleneckCandidateView {
        exclusive_uncovered_lines,
        reachable_blocks: arm.and_then(|a| a.reachable_blocks),
        gain_basis: if exclusive_uncovered_lines.is_some() {
            "exclusive_uncovered_source_lines"
        } else if arm.is_some_and(|a| a.exclusive_source_lines.is_some()) {
            "static_exclusive_source_lines_unmeasured"
        } else {
            "legacy_function_estimate"
        }
        .into(),
        target_status: TargetStatus::Unknown,
        snapshot_id: String::new(),
        target_kind: b.target_kind().to_string(),
        func_index: b.function.func_index,
        name: b.function.name.clone(),
        signature: b.function.signature.clone(),
        file_path: b.function.file_path.clone(),
        start_line: b.function.start_line,
        end_line: b.function.end_line,
        entry_distance: b.distance_to_main_entry,
        remaining_jumps: b.number_of_uncover_jumps_along_the_path,
        coverage_gain_lines: static_info
            .arm_gain(
                &b.most_relevant_path[b
                    .most_relevant_path
                    .len()
                    .saturating_sub(b.number_of_uncover_jumps_along_the_path as usize)..],
            )
            .unwrap_or(b.number_of_lines_this_func_will_increase),
        most_relevant_driver_id: b.most_relevant_driver_id,
        most_relevant_caller_id: b.most_relevant_caller_id,
        most_relevant_caller_signature: caller_sig,
        most_relevant_api_id: b.most_relevant_api_id,
        most_relevant_api_signature: api_sig,
        uncovered_branch_conditions: extract_uncovered_branch_conditions(b, static_info),
        thought: b.thought_of_cover_it.clone(),
    }
}

/// Paper Algorithm 1 (`IdentifyBottleneckBranches`): rank bottleneck candidates by
/// (entry_distance ASC, remaining_jumps ASC, coverage_gain DESC), optionally filtering
/// by max remaining jumps and limiting to top-K.
pub fn rank_bottleneck_candidates(
    bottlenecks: &[BottleneckFunction],
    static_info: &StaticInfoFromInstrumentation,
    max_remaining_jumps: Option<u64>,
    limit: usize,
) -> Vec<BottleneckCandidateView> {
    ranked_bottlenecks(bottlenecks, static_info, max_remaining_jumps)
        .into_iter()
        .take(limit)
        .map(|b| bottleneck_to_view(b, static_info))
        .collect()
}

fn ranked_bottlenecks<'a>(
    bottlenecks: &'a [BottleneckFunction],
    static_info: &StaticInfoFromInstrumentation,
    max_remaining_jumps: Option<u64>,
) -> Vec<&'a BottleneckFunction> {
    let mut filtered: Vec<&BottleneckFunction> = bottlenecks
        .iter()
        .filter(|b| {
            b.has_uncovered_branches()
                && static_info.source_scope.contains(&b.function.file_path)
                && !crate::dynamic_analysis_helper::is_skip_func(b.function.func_index, static_info)
                && !crate::dynamic_analysis_helper::is_skip_func(
                    b.most_relevant_caller_id,
                    static_info,
                )
                && max_remaining_jumps
                    .map(|thr| b.number_of_uncover_jumps_along_the_path <= thr)
                    .unwrap_or(true)
        })
        .collect();

    filtered.sort_by(|a, b| {
        let gain = |target: &BottleneckFunction| {
            let start = target
                .most_relevant_path
                .len()
                .saturating_sub(target.number_of_uncover_jumps_along_the_path as usize);
            static_info
                .arm_gain(&target.most_relevant_path[start..])
                .unwrap_or(target.number_of_lines_this_func_will_increase)
        };
        a.cmp_with_gain(b, gain(a), gain(b))
    });

    filtered
}

/// Paper Algorithm 1 (`FindNearestPath`): retrieve the nearest matched path prefix π_ref,
/// remaining uncovered branch conditions Δ(d_ref, π_b), and executable reference driver d_ref.
pub fn build_nearest_path_context(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: Option<PathBuf>,
    driver_path_c: Option<PathBuf>,
) -> NearestPathContext {
    let total_path_jumps = bottleneck.most_relevant_path.len();
    let remaining_jumps = bottleneck.number_of_uncover_jumps_along_the_path;
    let matched_prefix_jumps = total_path_jumps.saturating_sub(remaining_jumps as usize);

    let resolved_driver_path = driver_path_cc
        .filter(|p| p.exists())
        .or_else(|| driver_path_c.filter(|p| p.exists()));
    let reference_driver_code = resolved_driver_path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok());

    let caller = static_info.funcs.get(bottleneck.most_relevant_caller_id);
    let caller_source = caller.and_then(|c| {
        if Path::new(&c.file_path).exists() && c.end_line >= c.start_line {
            Some(get_code_between_lines(
                &c.file_path,
                c.start_line,
                c.end_line,
            ))
        } else {
            None
        }
    });

    let path_source_snippets = bottleneck
        .function_source_code
        .as_ref()
        .map(|v| {
            v.iter()
                .map(|(fname, lines)| (fname.clone(), lines.join("\n")))
                .collect()
        })
        .unwrap_or_default();

    let path_ids: HashSet<_> = bottleneck
        .most_relevant_path
        .iter()
        .map(|j| j.jump_id)
        .collect();
    let jumps: Vec<_> = static_info
        .jumps
        .iter()
        .filter(|j| path_ids.contains(&j.jump_id))
        .collect();
    NearestPathContext {
        operand_measurement_complete: None,
        switch_operand_distribution_dropped_counts: jumps
            .iter()
            .filter(|j| j.observed_switch_operand_distribution_dropped_count > 0)
            .map(|j| {
                (
                    j.jump_id,
                    j.observed_switch_operand_distribution_dropped_count,
                )
            })
            .collect(),
        branch_frequencies: jumps
            .iter()
            .filter_map(|j| j.frequency_summary.clone().map(|s| (j.jump_id, s)))
            .collect(),
        function_frequency: None,
        operand_summaries: jumps
            .iter()
            .filter(|j| !j.observed_operand_summaries.is_empty())
            .map(|j| (j.jump_id, j.observed_operand_summaries.clone()))
            .collect(),
        switch_operand_distributions: jumps
            .iter()
            .filter(|j| !j.observed_switch_operand_distribution.is_empty())
            .map(|j| (j.jump_id, j.observed_switch_operand_distribution.clone()))
            .collect(),
        snapshot_id: String::new(),
        target_status: TargetStatus::Unknown,
        observation_scope: "persisted_candidate".into(),
        measurement_quality: MeasurementQuality {
            status: "unknown".into(),
            diagnostics: vec!["No dynamic snapshot was supplied to this in-memory context.".into()],
            ..Default::default()
        },
        target_kind: bottleneck.target_kind().to_string(),
        target_function_preview: source_excerpt(
            &bottleneck.function.file_path,
            bottleneck.function.start_line.max(1),
            bottleneck
                .function
                .start_line
                .max(1)
                .saturating_add(34)
                .min(bottleneck.function.end_line),
        ),
        target_func_index: bottleneck.function.func_index,
        target_signature: bottleneck.function.signature.clone(),
        target_file_path: bottleneck.function.file_path.clone(),
        entry_distance: bottleneck.distance_to_main_entry,
        matched_prefix_jumps,
        total_path_jumps,
        remaining_jumps,
        call_chain_from_entry: bottleneck.path_from_main_entry.clone().unwrap_or_default(),
        reference_driver_id: bottleneck.most_relevant_driver_id,
        reference_driver_path: resolved_driver_path.map(|p| p.to_string_lossy().to_string()),
        reference_driver_code,
        caller_signature: caller.map(|c| c.signature.clone()),
        caller_file_path: caller.map(|c| c.file_path.clone()),
        caller_source,
        uncovered_branch_conditions: extract_uncovered_branch_conditions(bottleneck, static_info),
        path_source_snippets,
    }
}

fn to_related_func(
    f: &InstrumentedFunction,
    dynamic_info: Option<&DynamicInfoForAnalysis>,
) -> RelatedFuncView {
    let covered = dynamic_info
        .map(|d| d.is_function_covered(f.func_index))
        .unwrap_or(false);
    RelatedFuncView {
        func_index: f.func_index,
        name: f.name.clone(),
        signature: f.signature.clone(),
        file_path: f.file_path.clone(),
        start_line: f.start_line,
        end_line: f.end_line,
        covered,
    }
}

/// Query static callers, callees, coverage status, and source code for a function by index or name/signature substring.
pub fn query_call_context_in_memory(
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: Option<&DynamicInfoForAnalysis>,
    func_index: Option<usize>,
    query: Option<&str>,
    max_neighbors: usize,
) -> Result<CallContextView> {
    let target: &InstrumentedFunction = if let Some(idx) = func_index {
        static_info
            .funcs
            .get(idx)
            .ok_or_else(|| eyre!("Function index {} out of bounds", idx))?
    } else if let Some(q) = query {
        static_info
            .funcs
            .iter()
            .find(|f| f.name == q || f.signature == q)
            .or_else(|| {
                static_info
                    .funcs
                    .iter()
                    .find(|f| f.signature.contains(q) || f.name.contains(q))
            })
            .ok_or_else(|| eyre!("No instrumented function matching `{}`", q))?
    } else {
        return Err(eyre!("Provide either `func_index` or `query`"));
    };

    let caller_ids: HashSet<usize> = static_info.get_callers_ids(target.func_index);
    let callee_ids: HashSet<usize> = static_info.get_callees_ids(target.func_index);

    let mut callers: Vec<RelatedFuncView> = caller_ids
        .into_iter()
        .filter_map(|id| static_info.funcs.get(id))
        .map(|f| to_related_func(f, dynamic_info))
        .collect();
    callers.sort_by(|a, b| {
        b.covered
            .cmp(&a.covered)
            .then_with(|| a.func_index.cmp(&b.func_index))
    });
    callers.truncate(max_neighbors);

    let mut callees: Vec<RelatedFuncView> = callee_ids
        .into_iter()
        .filter_map(|id| static_info.funcs.get(id))
        .map(|f| to_related_func(f, dynamic_info))
        .collect();
    callees.sort_by(|a, b| {
        b.covered
            .cmp(&a.covered)
            .then_with(|| a.func_index.cmp(&b.func_index))
    });
    callees.truncate(max_neighbors);

    let source_code = if !target.file_path.is_empty()
        && Path::new(&target.file_path).exists()
        && target.end_line >= target.start_line
    {
        get_code_between_lines(&target.file_path, target.start_line, target.end_line)
    } else {
        String::new()
    };

    let indirect_calls = static_info.indirect_calls.iter().filter(|site|
        site.caller_func_index == target.func_index || site.candidates.iter().any(|c| c.func_index == Some(target.func_index)))
        .take(max_neighbors).map(|site| serde_json::json!({
            "callsite": site,
            "dynamic_confirmation_status": "unknown_no_callsite_observations",
            "callsite_dynamically_confirmed": null,
            "candidates": site.candidates.iter().map(|c| serde_json::json!({
                "function_name": c.function_name, "func_index": c.func_index, "edge_kind": c.edge_kind,
                "function_observed": dynamic_info.and_then(|d| c.func_index.map(|id| function_observed(d, id))),
                "callsite_dynamically_confirmed": null,
                "confirmation_scope": "function/API observations cannot confirm a particular indirect callsite"
            })).collect::<Vec<_>>()
        })).collect();
    let mut observed = std::collections::BTreeSet::new();
    if let Some(dynamic) = dynamic_info {
        for (callee, traces) in &dynamic.traces_for_function {
            for (_, api) in traces.inner_map.values().flatten() {
                if *api == target.func_index || *callee == target.func_index {
                    observed.insert((*api, *callee));
                }
            }
        }
    }
    Ok(CallContextView {
        call_sites: static_info.call_sites.iter().filter(|s| s.caller_func_index == target.func_index
            || s.callee_func_index == Some(target.func_index)).take(max_neighbors).cloned().collect(),
        indirect_calls,
        dynamically_observed_relations: observed.into_iter().take(max_neighbors).map(|(api, callee)|
            serde_json::json!({"edge_kind": "DynamicallyObserved", "api_func_index": api,
                "callee_func_index": callee, "scope": "api_execution_reachability", "callsite_id": null})).collect(),
        function: to_related_func(target, dynamic_info),
        source_code,
        callers,
        callees,
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CoverageEvidenceQuery {
    pub func_index: Option<usize>,
    pub query: Option<String>,
    pub jump_id: Option<usize>,
    pub file_path: Option<String>,
    pub line: Option<u64>,
    pub col: Option<u64>,
    pub direction: Option<i64>,
    pub arm_id: Option<u32>,
}

/// Loaded target artifacts from `output/<target>/misc/`.
pub struct LoadedTargetState {
    pub deopt: Deopt,
    pub misc_dir: PathBuf,
    pub monitor: Option<MyInstrumentationMonitor>,
    pub bottlenecks: Vec<BottleneckFunction>,
    pub observer: Option<Observer>,
}

impl LoadedTargetState {
    /// Load build configuration without reading or validating coverage/checkpoint artifacts.
    pub fn load_build(target: &str) -> Result<(Deopt, PathBuf)> {
        // Ensure CONFIG_INSTANCE is initialized for library helpers that read target name.
        if config::CONFIG_INSTANCE.get().is_none() {
            let cfg = config::Config {
                target: target.to_string(),
                n_sample: 1,
                temperature: 0.9,
                disable_power_schedule: false,
                fuzz_round_succ: 1,
                fuzz_converge_round: 10,
                query_budget: 5.0,
                cores: 1,
                max_cores: 0,
                exponent_branch: false,
                recheck: false,
                fuzzer_run: false,
                refine_drivers_dir: None,
            };
            let _ = config::CONFIG_INSTANCE.set(std::sync::RwLock::new(cfg));
        }

        let deopt = Deopt::new(target.to_string())?;
        let misc_dir = deopt.get_library_misc_dir()?;
        Ok((deopt, misc_dir))
    }

    pub fn load(target: &str) -> Result<Self> {
        let (mut deopt, misc_dir) = Self::load_build(target)?;
        let storage = MiscStorage::new(misc_dir.clone());

        let checkpoint = crate::refiner::state::Checkpoint::load_validated(&misc_dir)?;
        let (monitor, observer) = if let Some(checkpoint) = &checkpoint {
            let (restored_deopt, monitor, observer) = checkpoint.restore(&misc_dir)?;
            deopt = restored_deopt;
            (Some(monitor), Some(observer))
        } else {
            let monitor_path = [
                misc_dir.join("monitor.json"),
                misc_dir.join(format!("{}_monitor", target)),
            ]
            .into_iter()
            .find(|p| p.exists());
            let monitor = monitor_path
                .map(|path| MyInstrumentationMonitor::try_load_from_file(&path))
                .transpose()?;
            let observer = match Observer::find_snapshot(&misc_dir) {
                Some(path) => Some(Observer::load_from_path(&path)?),
                None => {
                    log::info!("Observer snapshot missing in {}", misc_dir.display());
                    None
                }
            };
            if monitor.is_some() && observer.is_some() {
                log::warn!("Legacy monitor and Observer have no common checkpoint version; snapshot consistency is unknown");
            }
            (monitor, observer)
        };
        if let Some(monitor) = &monitor {
            monitor.initialize_source_scope();
            monitor
                .static_info
                .lock()
                .unwrap()
                .refresh_arm_gains(observer.as_ref().map(|o| &o.source_coverage));
        }
        let bottleneck_path = checkpoint
            .as_ref()
            .and_then(|c| c.committed_path(&misc_dir, &storage.bottleneck_path()))
            .or_else(|| {
                if checkpoint.is_none() && storage.bottleneck_path().exists() {
                    Some(storage.bottleneck_path())
                } else {
                    None
                }
            });
        let mut bottlenecks = Vec::new();
        if let Some(path) = bottleneck_path {
            let mut heap: MinBinaryHeap<BottleneckFunction> =
                serde_json::from_slice(&std::fs::read(&path)?)
                    .map_err(|err| eyre!("Cannot parse bottlenecks {}: {}", path.display(), err))?;
            while let Some(bottleneck) = heap.pop_min() {
                bottlenecks.push(bottleneck);
            }
        }

        Ok(Self {
            deopt,
            misc_dir,
            monitor,
            bottlenecks,
            observer,
        })
    }

    pub fn identify_bottlenecks(
        &self,
        max_remaining_jumps: Option<u64>,
        limit: usize,
    ) -> Result<Vec<BottleneckCandidateView>> {
        self.identify_bottlenecks_with_options(max_remaining_jumps, limit, false)
    }

    pub fn identify_bottlenecks_with_options(
        &self,
        max_remaining_jumps: Option<u64>,
        limit: usize,
        include_covered: bool,
    ) -> Result<Vec<BottleneckCandidateView>> {
        let monitor = self
            .monitor
            .as_ref()
            .ok_or_else(|| eyre!("No instrumentation monitor found in {:?}", self.misc_dir))?;
        let mut static_info = monitor.static_info.lock().unwrap().clone();
        let dynamic = monitor.dynamic_info.lock().unwrap();
        static_info.refresh_observed_directions(&dynamic);
        let snapshot_id = evidence_snapshot_id(&(&static_info, &*dynamic));
        Ok(
            ranked_bottlenecks(&self.bottlenecks, &static_info, max_remaining_jumps)
                .into_iter()
                .filter_map(|b| {
                    let status = current_target_status(b, &static_info, &dynamic);
                    if !include_covered && status != TargetStatus::CurrentlyUncovered {
                        return None;
                    }
                    let mut view = bottleneck_to_view(b, &static_info);
                    view.target_status = status;
                    view.snapshot_id = snapshot_id.clone();
                    Some(view)
                })
                .take(limit)
                .collect(),
        )
    }

    pub fn find_nearest_path(
        &self,
        func_index: Option<usize>,
        query: Option<&str>,
    ) -> Result<NearestPathContext> {
        self.find_nearest_path_for_jump(func_index, query, None)
    }

    /// Select a specific intra-procedural frontier when a function has several.
    pub fn find_nearest_path_for_jump(
        &self,
        func_index: Option<usize>,
        query: Option<&str>,
        jump_id: Option<usize>,
    ) -> Result<NearestPathContext> {
        self.find_nearest_path_for_arm(func_index, query, jump_id, None)
    }

    pub fn find_nearest_path_for_arm(
        &self,
        func_index: Option<usize>,
        query: Option<&str>,
        jump_id: Option<usize>,
        arm_id: Option<u32>,
    ) -> Result<NearestPathContext> {
        let monitor = self
            .monitor
            .as_ref()
            .ok_or_else(|| eyre!("No instrumentation monitor found in {:?}", self.misc_dir))?;
        let mut static_info = monitor.static_info.lock().unwrap().clone();
        let dynamic = monitor.dynamic_info.lock().unwrap();
        static_info.refresh_observed_directions(&dynamic);

        let bottleneck = self
            .bottlenecks
            .iter()
            .filter(|b| {
                static_info.source_scope.contains(&b.function.file_path)
                    && !crate::dynamic_analysis_helper::is_skip_func(
                        b.function.func_index,
                        &static_info,
                    )
                    && !crate::dynamic_analysis_helper::is_skip_func(
                        b.most_relevant_caller_id,
                        &static_info,
                    )
            })
            .filter(|b| {
                arm_id.is_none_or(|arm| {
                    b.most_relevant_path
                        .iter()
                        .any(|j| j.arm_id == Some(arm) && jump_id.is_none_or(|id| j.jump_id == id))
                })
            })
            .filter(|b| {
                jump_id
                    .map(|id| b.most_relevant_path.iter().any(|jump| jump.jump_id == id))
                    .unwrap_or(true)
            })
            .find(|b| {
                if let Some(idx) = func_index {
                    b.function.func_index == idx
                } else if let Some(q) = query {
                    b.function.name.contains(q) || b.function.signature.contains(q)
                } else {
                    true
                }
            })
            .ok_or_else(|| {
                eyre!(
                    "No bottleneck matching func_index={:?}, query={:?}, jump_id={:?}",
                    func_index,
                    query,
                    jump_id
                )
            })?;

        let cc =
            monitor.get_driver_file_path_for_monitor(bottleneck.most_relevant_driver_id, &None);
        let c = monitor.get_driver_file_path_for_monitor(
            bottleneck.most_relevant_driver_id,
            &Some("c".to_string()),
        );
        let mut context = build_nearest_path_context(bottleneck, &static_info, Some(cc), Some(c));
        context.operand_measurement_complete = dynamic.operand_measurement_complete;
        context.function_frequency = dynamic
            .function_frequencies
            .get(&bottleneck.function.func_index)
            .cloned();
        context.snapshot_id = evidence_snapshot_id(&(&static_info, &*dynamic));
        context.target_status = current_target_status(bottleneck, &static_info, &dynamic);
        context.observation_scope = "aggregate_instrumented_api_executions_all_drivers".into();
        context.measurement_quality = measurement_quality(&static_info, &dynamic);
        Ok(context)
    }

    pub fn refiner_budget_status(&self) -> serde_json::Value {
        use crate::refiner::{
            reporting::{Progress, PROGRESS},
            state::Checkpoint,
        };
        let read = || -> eyre::Result<Progress> {
            let legacy = self.misc_dir.join(PROGRESS);
            let checkpoint = Checkpoint::load_validated(&self.misc_dir)?;
            let path = checkpoint
                .as_ref()
                .and_then(|c| c.committed_path(&self.misc_dir, &legacy))
                .unwrap_or(legacy);
            Ok(serde_json::from_slice(&std::fs::read(path)?)?)
        };
        match read() {
            Ok(p) => serde_json::json!({"status": "loaded", "stage_ledgers": p.stage_ledgers,
                "budget_decisions": p.budget_decisions,
                "budget_policy": p.budget_decisions.last().map(|d| d.policy).unwrap_or_default()}),
            Err(e) => serde_json::json!({"status": "missing_or_unreadable", "stage_ledgers": {},
                "budget_decisions": [], "budget_policy": null, "diagnostic": e.to_string()}),
        }
    }

    pub fn get_instrumentation_status(&self) -> serde_json::Value {
        use serde_json::json;
        let budget = self.refiner_budget_status();
        let Some(monitor) = &self.monitor else {
            return json!({"stage_ledgers": budget["stage_ledgers"], "budget_decisions": budget["budget_decisions"],
                "budget_policy": budget["budget_policy"], "snapshot_id": null, "snapshot_status": "missing", "schema_version": null,
                "runtime_abi_version": null, "pass_version": null, "llvm_version": null,
                "build_id": null, "capabilities": [],
                "missing_data_diagnostics": ["Instrumentation monitor is missing."]});
        };
        let mut static_info = monitor.static_info.lock().unwrap().clone();
        let dynamic = monitor.dynamic_info.lock().unwrap();
        static_info.refresh_observed_directions(&dynamic);
        let quality = measurement_quality(&static_info, &dynamic);
        let mut diagnostics = quality.diagnostics.clone();
        if static_info.funcs.is_empty() {
            diagnostics.push("Static function table is empty.".into());
        }
        if static_info.jumps.is_empty() {
            diagnostics.push("Static jump table is empty.".into());
        }
        if self.observer.is_none() {
            diagnostics.push("LLVM source coverage Observer is missing.".into());
        }
        let snapshot_source = if self.misc_dir.join("refiner_checkpoint.json").is_file() {
            "committed_checkpoint"
        } else {
            diagnostics.push("Legacy artifacts have no common checkpoint identity; cross-artifact consistency is unknown.".into());
            "legacy_artifacts"
        };
        let status = if static_info.funcs.is_empty() {
            "empty"
        } else if static_info.validate_protocol().is_err() {
            "unsupported_protocol"
        } else if !has_observations(&dynamic) {
            "no_dynamic_observations"
        } else {
            "loaded"
        };
        json!({
            "stage_ledgers": budget["stage_ledgers"],
            "budget_decisions": budget["budget_decisions"],
            "budget_policy": budget["budget_policy"],
            "snapshot_id": evidence_snapshot_id(&(&static_info, &*dynamic)),
            "snapshot_status": status, "snapshot_source": snapshot_source,
            "protocol_status": if static_info.is_legacy_protocol() { "legacy_unversioned" }
                else if static_info.validate_protocol().is_ok() { "supported" } else { "unsupported" },
            "schema_version": static_info.schema_version, "runtime_abi_version": static_info.runtime_abi_version,
            "pass_version": static_info.pass_version, "llvm_version": static_info.llvm_version,
            "build_id": static_info.build_id, "build_ids": static_info.build_ids,
            "capabilities": static_info.capabilities,
            "switch_measurement_complete": dynamic.switch_measurement_complete,
            "observation_scope": "aggregate_instrumented_api_executions_all_drivers",
            "measurement_quality": quality, "missing_data_diagnostics": diagnostics,
        })
    }

    /// Return every matching IR location: one source line can contain several
    /// jumps, so a location query must never silently choose the first branch.
    pub fn get_coverage_evidence(
        &self,
        query: &CoverageEvidenceQuery,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        eyre::ensure!(
            query.func_index.is_some()
                || query.query.is_some()
                || query.jump_id.is_some()
                || query.file_path.is_some(),
            "provide func_index, query, jump_id or file_path (with optional line/col)"
        );
        let Some(monitor) = &self.monitor else {
            return Ok(
                json!({"snapshot_id": null, "target_status": "unknown", "matches": [],
                "missing_data_diagnostics": ["Instrumentation monitor is missing."]}),
            );
        };
        let mut static_info = monitor.static_info.lock().unwrap().clone();
        let dynamic = monitor.dynamic_info.lock().unwrap();
        static_info.refresh_observed_directions(&dynamic);
        let known = has_observations(&dynamic) && static_info.validate_protocol().is_ok();
        let function_status = |function: &InstrumentedFunction| {
            if function.func_index == 0 || function.name == "LLVMFuzzerTestOneInput" || !known {
                TargetStatus::Unknown
            } else if function_observed(&dynamic, function.func_index) {
                TargetStatus::Covered
            } else {
                TargetStatus::CurrentlyUncovered
            }
        };
        let mut matches = Vec::new();
        for function in static_info.funcs.iter().filter(|f| f.func_index != 0) {
            if query.func_index.is_some_and(|id| id != function.func_index)
                || query
                    .query
                    .as_ref()
                    .is_some_and(|q| !function.name.contains(q) && !function.signature.contains(q))
                || query
                    .file_path
                    .as_ref()
                    .is_some_and(|p| p != &function.file_path)
            {
                continue;
            }
            let jump_query = query.jump_id.is_some()
                || query.line.is_some()
                || query.col.is_some()
                || query.direction.is_some()
                || query.arm_id.is_some();
            let jumps: Vec<_> = static_info
                .jumps
                .iter()
                .filter(|j| {
                    j.func_index == function.func_index
                        && query.jump_id.is_none_or(|id| id == j.jump_id)
                        && query.line.is_none_or(|line| line == j.line)
                        && query.col.is_none_or(|col| col == j.col)
                })
                .collect();
            if jump_query
                && jumps.is_empty()
                && (query.jump_id.is_some()
                    || query.direction.is_some()
                    || query.col.is_some()
                    || query
                        .line
                        .is_some_and(|line| line < function.start_line || line > function.end_line))
            {
                continue;
            }
            let jump_evidence: Vec<_> = jumps.into_iter().map(|jump| {
                let switch = jump.jump_type == "switch";
                let arm = query.arm_id.and_then(|id| jump.branch_metadata.arms.iter().find(|a| a.arm_id == id));
                let required = query.arm_id.map(i64::from).or(query.direction);
                let valid = if switch {
                    query.arm_id.is_none_or(|_| arm.is_some()) && query.direction.is_none_or(|d|
                        jump.branch_metadata.arms.iter().any(|a| a.raw_direction == d))
                } else { query.arm_id.is_none() && query.direction.is_none_or(|d| matches!(d, 0 | 1)) };
                let covered = required.map(|d| jump.observed_directions.contains(&d))
                    .unwrap_or(!jump.observed_directions.is_empty());
                let measured = known && (!switch || (!jump.branch_metadata.arms.is_empty() && dynamic.switch_measurement_complete == Some(true)));
                let status = if !valid { TargetStatus::Unknown }
                    else if covered { TargetStatus::Covered }
                    else if measured { TargetStatus::CurrentlyUncovered } else { TargetStatus::Unknown };
                let mut owners: Vec<_> = dynamic.traces_for_function.get(&function.func_index)
                    .into_iter().flat_map(|t| t.inner_map.iter())
                    .filter(|(trace, _)| trace.iter().any(|hit| hit.jump_id == jump.jump_id &&
                        if switch { hit.switch_arm_counts.iter().any(|(a,n)| *n > 0 && required.is_none_or(|d| d == i64::from(*a))) }
                        else { required.map_or(hit.jump_true_count > 0 || hit.jump_false_count > 0,
                            |d| if d == 1 { hit.jump_true_count > 0 } else { hit.jump_false_count > 0 }) }))
                    .flat_map(|(_, owners)| owners.iter().copied()).collect();
                owners.sort(); owners.dedup();
                let arms: Vec<_> = jump.branch_metadata.arms.iter().map(|a| {
                    let hit = jump.observed_directions.contains(&a.raw_direction);
                    json!({"arm": a, "observed": hit, "target_status": if hit { TargetStatus::Covered }
                        else if measured { TargetStatus::CurrentlyUncovered } else { TargetStatus::Unknown }})
                }).collect();
                json!({"operand_origins": jump.branch_metadata.operand_origins, "static": jump, "required_direction": query.direction, "required_arm_id": query.arm_id,
                    "arms": arms, "observed_directions": jump.observed_directions, "target_status": status,
                    "switch_measurement_complete": dynamic.switch_measurement_complete,
                    "frequency_summary": dynamic.branch_frequencies.get(&jump.jump_id),
                    "operand_summaries": dynamic.operand_summaries.get(&jump.jump_id),
                    "operand_measurement_complete": dynamic.operand_measurement_complete,
                    "switch_operand_distribution": dynamic.switch_operand_distributions.get(&jump.jump_id),
                    "switch_operand_distribution_dropped_count": dynamic.switch_operand_distribution_dropped_counts.get(&jump.jump_id).copied().unwrap_or(0),
                    "driver_api_owners": owners, "ir_confidence": jump.branch_metadata.ir_confidence,
                    "source_mapping": if jump.source_true_direction.is_some() { "source_verified" } else { "source_unknown" }})
            }).collect();
            matches.push(json!({"function": function, "target_status": function_status(function),
                "frequency_summary": dynamic.function_frequencies.get(&function.func_index),
                "source_line_hit": null,
                "location_coverage_basis": "Function/IR-jump evidence only; source-line coverage is not inferred from a function hit.",
                "function_hit": if !known || function.name == "LLVMFuzzerTestOneInput" { None }
                    else { Some(function_observed(&dynamic, function.func_index)) }, "jumps": jump_evidence}));
        }
        let mut diagnostics = measurement_quality(&static_info, &dynamic).diagnostics;
        if matches.is_empty() {
            diagnostics.push("No matching instrumented function/jump/location.".into());
        }
        Ok(
            json!({"snapshot_id": evidence_snapshot_id(&(&static_info, &*dynamic)),
            "observation_scope": "aggregate_instrumented_api_executions_all_drivers",
            "measurement_quality": measurement_quality(&static_info, &dynamic),
            "matches": matches, "missing_data_diagnostics": diagnostics}),
        )
    }

    pub fn query_call_context(
        &self,
        func_index: Option<usize>,
        query: Option<&str>,
        max_neighbors: usize,
    ) -> Result<CallContextView> {
        let monitor = self
            .monitor
            .as_ref()
            .ok_or_else(|| eyre!("No instrumentation monitor found in {:?}", self.misc_dir))?;
        let static_info = monitor.static_info.lock().unwrap();
        let dynamic_info = monitor.dynamic_info.lock().unwrap();
        query_call_context_in_memory(
            &static_info,
            Some(&dynamic_info),
            func_index,
            query,
            max_neighbors,
        )
    }

    pub fn query_api_gadgets(
        &self,
        filter: Option<&str>,
        only_uncovered: bool,
        limit: usize,
    ) -> Vec<ApiGadgetView> {
        let api_status: HashMap<String, bool> = self
            .observer
            .as_ref()
            .map(|o| o.get_api_covered_status())
            .unwrap_or_default();

        let filter_lower = filter.map(|s| s.to_ascii_lowercase());
        let mut results: Vec<ApiGadgetView> = Vec::new();
        for g in get_func_gadgets().iter() {
            let name = g.get_func_name().to_string();
            let sig = g.gen_signature();
            let covered = api_status.get(&name).copied();
            if only_uncovered && covered == Some(true) {
                continue;
            }
            if let Some(ref f) = filter_lower {
                if !name.to_ascii_lowercase().contains(f) && !sig.to_ascii_lowercase().contains(f) {
                    continue;
                }
            }
            results.push(ApiGadgetView {
                name,
                signature: sig,
                covered,
            });
            if results.len() >= limit {
                break;
            }
        }
        results
    }

    pub fn coverage_summary(&self) -> CoverageSummaryView {
        let (observer_covered_branches, observer_total_branches) = self
            .observer
            .as_ref()
            .map(|o| o.get_global_branches().compute_branch_coverage())
            .unwrap_or((0, 0));

        let api_status = self
            .observer
            .as_ref()
            .map(|o| o.get_api_covered_status())
            .unwrap_or_default();
        let api_total = api_status.len();
        let api_covered = api_status.values().filter(|&&v| v).count();
        let api_uncovered = api_total.saturating_sub(api_covered);

        let (instrumented_functions_total, instrumented_functions_covered) =
            if let Some(mon) = &self.monitor {
                let s = mon.static_info.lock().unwrap();
                let d = mon.dynamic_info.lock().unwrap();
                // Index zero is the instrumentation ABI's placeholder.
                let total = s.funcs.iter().filter(|f| f.func_index != 0).count();
                let covered = s
                    .funcs
                    .iter()
                    .filter(|f| f.func_index != 0 && d.is_function_covered(f.func_index))
                    .count();
                (total, covered)
            } else {
                (0, 0)
            };

        let budget = self.refiner_budget_status();
        CoverageSummaryView {
            stage_ledgers: budget["stage_ledgers"].clone(),
            budget_decisions: budget["budget_decisions"].clone(),
            budget_policy: budget["budget_policy"].clone(),
            project: self.deopt.project_name.clone(),
            observer_snapshot_status: match &self.observer {
                None => "missing",
                Some(observer) if observer.get_global_branches().is_empty() => "empty",
                Some(_) => "loaded",
            }
            .to_string(),
            monitor_snapshot_status: match &self.monitor {
                None => "missing",
                Some(monitor) if monitor.static_info.lock().unwrap().funcs.is_empty() => "empty",
                Some(_) => "loaded",
            }
            .to_string(),
            observer_covered_branches,
            observer_total_branches,
            api_total,
            api_covered,
            api_uncovered,
            instrumented_functions_total,
            instrumented_functions_covered,
            persisted_bottlenecks_count: self.bottlenecks.len(),
        }
    }
}
