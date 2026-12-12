//! Independent raw observations; binary trace keys never contain these summaries.
use super::*;

pub fn input_content_id(bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    });
    format!("fnv1a64-{hash:016x}")
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BranchFrequencySummary {
    pub execution_count: u64,
    pub distinct_input_count: u64,
    pub distinct_driver_count: u64,
    pub count_saturated: bool,
    pub observed_arm_counts: HashMap<i64, u64>,
    pub representative_input_id: Option<String>,
}
/// Persisted separately so MCP summaries and static snapshots stay compact.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct FrequencyProvenance {
    pub input_ids: HashSet<String>,
    pub driver_ids: HashSet<usize>,
}
pub type FunctionFrequencySummary = BranchFrequencySummary;

impl BranchFrequencySummary {
    fn observe(
        &mut self,
        provenance: &mut FrequencyProvenance,
        count: u64,
        saturated: bool,
        input: Option<&str>,
        driver: usize,
    ) {
        if count == 0 {
            return;
        }
        self.execution_count = self.execution_count.saturating_add(count);
        self.count_saturated |= saturated;
        if let Some(input) = input {
            provenance.input_ids.insert(input.to_owned());
            self.distinct_input_count = provenance.input_ids.len() as u64;
            if self
                .representative_input_id
                .as_deref()
                .is_none_or(|old| input < old)
            {
                self.representative_input_id = Some(input.to_owned());
            }
        }
        provenance.driver_ids.insert(driver);
        self.distinct_driver_count = provenance.driver_ids.len() as u64;
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OperandSummary {
    pub kind: String,
    pub execution_count: u64,
    pub null_count: u64,
    pub non_null_count: u64,
    pub finite_count: u64,
    pub nan_count: u64,
    pub inf_count: u64,
    pub values: HashMap<u64, u64>,
    pub dropped_value_count: u64,
    pub bitmask_or: Option<u64>,
    pub bitmask_and: Option<u64>,
    pub raw_min: Option<u64>,
    pub raw_max: Option<u64>,
    pub signed_min: Option<i64>,
    pub signed_max: Option<i64>,
    pub bitwidth: Option<u32>,
    pub signed: Option<bool>,
    /// Decimal strings preserve all u64/i64 values for JSON clients.
    pub min: Option<String>,
    pub max: Option<String>,
}
impl OperandSummary {
    pub fn merge(&mut self, other: &Self) {
        if self.kind.is_empty() {
            *self = other.clone();
            return;
        }
        if self.kind != other.kind {
            return;
        }
        for (value, count) in &other.values {
            if self.values.contains_key(value) || self.values.len() < 16 {
                let n = self.values.entry(*value).or_default();
                *n = n.saturating_add(*count);
            } else {
                self.dropped_value_count = self.dropped_value_count.saturating_add(*count);
            }
        }
        self.dropped_value_count = self
            .dropped_value_count
            .saturating_add(other.dropped_value_count);
        for (to, from) in [
            (&mut self.execution_count, other.execution_count),
            (&mut self.null_count, other.null_count),
            (&mut self.non_null_count, other.non_null_count),
            (&mut self.finite_count, other.finite_count),
            (&mut self.nan_count, other.nan_count),
            (&mut self.inf_count, other.inf_count),
        ] {
            *to = to.saturating_add(from);
        }
        self.bitmask_or = combine(self.bitmask_or, other.bitmask_or, |a, b| a | b);
        self.bitmask_and = combine(self.bitmask_and, other.bitmask_and, |a, b| a & b);
        self.raw_min = combine(self.raw_min, other.raw_min, u64::min);
        self.raw_max = combine(self.raw_max, other.raw_max, u64::max);
        self.signed_min = match (self.signed_min, other.signed_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        self.signed_max = match (self.signed_max, other.signed_max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        // Recompute interpreted ranges after merging, using static metadata.
        self.min = None;
        self.max = None;
    }
    pub fn interpret(&mut self, jump: &InstrumentedJump, side: usize) {
        if self.kind != "integer" {
            return;
        }
        let meta = &jump.branch_metadata;
        self.bitwidth = meta
            .operands
            .get(side)
            .map(|o| o.bitwidth)
            .filter(|w| (1..=64).contains(w));
        self.signed = meta.operands.get(side).and_then(|o| o.signed).or_else(|| {
            match meta.predicate.as_str() {
                "sgt" | "sge" | "slt" | "sle" => Some(true),
                "ugt" | "uge" | "ult" | "ule" => Some(false),
                _ => None,
            }
        });
        let (Some(width), Some(lo), Some(hi)) = (self.bitwidth, self.raw_min, self.raw_max) else {
            return;
        };
        let mask = u64::MAX >> (64 - width);
        self.bitmask_or = self.bitmask_or.map(|v| v & mask);
        self.bitmask_and = self.bitmask_and.map(|v| v & mask);
        let signed = |v: u64| ((v << (64 - width)) as i64) >> (64 - width);
        if self.signed == Some(true) {
            if let (Some(min), Some(max)) = (self.signed_min, self.signed_max) {
                self.min = Some(min.to_string());
                self.max = Some(max.to_string());
                return;
            }
            if signed(lo) >= 0 && signed(hi) < 0 {
                // A legacy callback does not carry width. If the bounded set
                // overflowed, its signed extrema cannot be reconstructed.
                if self.dropped_value_count == 0 {
                    self.min = self
                        .values
                        .keys()
                        .map(|v| signed(*v))
                        .min()
                        .map(|v| v.to_string());
                    self.max = self
                        .values
                        .keys()
                        .map(|v| signed(*v))
                        .max()
                        .map(|v| v.to_string());
                }
            } else {
                self.min = Some(signed(lo).to_string());
                self.max = Some(signed(hi).to_string());
            }
        } else if self.signed == Some(false) {
            self.min = Some((lo & mask).to_string());
            self.max = Some((hi & mask).to_string());
        }
        // Equality comparisons have no signedness; retain raw extrema only.
    }
}
fn combine(a: Option<u64>, b: Option<u64>, f: impl FnOnce(u64, u64) -> u64) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(f(a, b)),
        (a, b) => a.or(b),
    }
}

impl DynamicInfoForAnalysis {
    pub(super) fn record_observation(
        &mut self,
        raw: &DynamicInfoFromInstrumentation,
        static_info: &StaticInfoFromInstrumentation,
        driver: usize,
    ) {
        let input = raw.input_id.as_deref();
        for jumps in raw.jumps_within_api_execution.values() {
            for (id, hit) in jumps {
                let summary = self.branch_frequencies.entry(*id).or_default();
                let mut arms = if !hit.switch_arm_counts.is_empty() {
                    hit.switch_arm_counts
                        .iter()
                        .map(|(a, n)| (i64::from(*a), *n))
                        .collect::<HashMap<_, _>>()
                } else if !hit.switch_jump_count.is_empty() {
                    hit.switch_jump_count.clone()
                } else {
                    HashMap::from([(0, hit.jump_false_count), (1, hit.jump_true_count)])
                };
                let mut total: u64 = arms.values().copied().fold(0, u64::saturating_add);
                if total == 0 {
                    total = hit
                        .switch_operand_counts
                        .values()
                        .copied()
                        .fold(0, u64::saturating_add);
                }
                summary.observe(
                    self.branch_provenance.entry(*id).or_default(),
                    total,
                    hit.count_saturated,
                    input,
                    driver,
                );
                for (arm, n) in arms.drain().filter(|(_, n)| *n > 0) {
                    let count = summary.observed_arm_counts.entry(arm).or_default();
                    *count = count.saturating_add(n);
                }
                if !hit.operand_summaries.is_empty() {
                    let operands = self.operand_summaries.entry(*id).or_default();
                    for (side, incoming) in &hit.operand_summaries {
                        let operand = operands.entry(*side).or_default();
                        operand.merge(incoming);
                        if let Some(jump) = static_info.jumps.get(*id) {
                            operand.interpret(jump, *side as usize);
                        }
                    }
                }
                if !hit.switch_operand_distribution.is_empty()
                    || hit.switch_operand_distribution_dropped_count > 0
                {
                    let dropped = self
                        .switch_operand_distribution_dropped_counts
                        .entry(*id)
                        .or_default();
                    *dropped =
                        dropped.saturating_add(hit.switch_operand_distribution_dropped_count);
                    let counts = self.switch_operand_distributions.entry(*id).or_default();
                    for (value, n) in &hit.switch_operand_distribution {
                        if counts.contains_key(value) || counts.len() < 16 {
                            *counts.entry(*value).or_default() += n;
                        } else {
                            *dropped = dropped.saturating_add(*n);
                        }
                    }
                }
            }
        }
        for (api, funcs) in &raw.funcs_within_api_execution {
            for (id, n) in funcs {
                self.function_frequencies.entry(*id).or_default().observe(
                    self.function_provenance.entry(*id).or_default(),
                    *n,
                    raw.saturated_functions
                        .get(api)
                        .is_some_and(|fs| fs.contains(id)),
                    input,
                    driver,
                );
            }
        }
    }
}
