use super::*;

/// Exact LLVM facts; source expression polarity requires separate calibration.
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BranchMetadata {
    pub block_id: Option<u32>,
    pub jump_fingerprint: String,
    pub operand_origins: Vec<OperandOrigin>,
    pub condition_kind: String,
    pub predicate: String,
    pub condition_bitwidth: u32,
    pub operands: Vec<BranchOperand>,
    #[serde(alias = "successors")]
    pub arms: Vec<BranchArm>,
    pub ir_confidence: String,
    pub source_mapping: String,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BranchOperand {
    pub signed: Option<bool>,
    #[serde(rename = "type")]
    pub operand_type: String,
    pub bitwidth: u32,
    pub constant_kind: Option<String>,
    /// Fixed-width hexadecimal bit pattern, independent of signedness.
    pub constant_bits: Option<String>,
    pub argument_index: Option<u32>,
    pub debug_name: Option<String>,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceLine {
    pub file: String,
    pub line: u64,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BranchSourceLocation {
    pub file: String,
    pub line: u64,
    pub col: u64,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BranchArm {
    pub arm_fingerprint: String,
    pub arm_id: u32,
    pub arm_kind: String,
    pub raw_direction: i64,
    pub case_bitwidth: Option<u32>,
    pub case_value: Option<String>,
    pub target_block_id: u32,
    pub target_source: Option<BranchSourceLocation>,
    pub direct_callees: Vec<String>,
    pub edge_dominated_blocks: Option<u64>,
    pub reachable_blocks: Option<u64>,
    /// None means old metadata; Some(empty) is a measured static empty set.
    pub exclusive_source_lines: Option<Vec<SourceLine>>,
    pub exclusive_uncovered_lines: Option<u64>,
    pub exclusive_covered_lines: Option<u64>,
    pub source_lines_measured: bool,
}

impl BranchMetadata {
    pub(super) fn compatible_arms(&self, other: &Self) -> bool {
        if self.condition_kind.is_empty() || other.condition_kind.is_empty() {
            return true;
        }
        let arms = |m: &Self| {
            m.arms
                .iter()
                .map(|a| {
                    (
                        a.arm_id,
                        a.arm_kind.clone(),
                        a.raw_direction,
                        a.case_bitwidth,
                        a.case_value.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        self.condition_kind == other.condition_kind
            && self.predicate == other.predicate
            && self.condition_bitwidth == other.condition_bitwidth
            && arms(self) == arms(other)
    }
}

impl InstrumentedJump {
    pub fn arm(&self, required: &ConditionalJump) -> Option<&BranchArm> {
        if required.is_switch() && required.arm_id.is_none() {
            return None;
        }
        self.branch_metadata.arms.iter().find(|a| {
            required
                .arm_id
                .map_or(a.raw_direction == required.jump_direction, |id| {
                    a.arm_id == id
                })
        })
    }
}

impl ConditionalJump {
    pub fn is_switch(&self) -> bool {
        self.jump_type == "switch"
    }
}

impl DynamicJumpInfo {
    pub(super) fn directions(&self) -> impl Iterator<Item = i64> + '_ {
        self.switch_arm_counts
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(arm, _)| i64::from(*arm))
            .chain(
                self.switch_jump_count
                    .iter()
                    .filter(|(_, count)| **count > 0)
                    .map(|(value, _)| *value),
            )
            .chain((self.jump_false_count > 0).then_some(0))
            .chain((self.jump_true_count > 0).then_some(1))
    }

    pub fn hits(&self, required: &ConditionalJump) -> bool {
        if self.jump_id != required.jump_id {
            return false;
        }
        if required.is_switch() {
            if let Some(arm) = required.arm_id {
                self.switch_arm_counts.get(&arm).is_some_and(|n| *n > 0)
            } else {
                self.switch_jump_count
                    .get(&required.jump_direction)
                    .is_some_and(|n| *n > 0)
            }
        } else if required.jump_direction == 1 {
            self.jump_true_count > 0
        } else if required.jump_direction == 0 {
            self.jump_false_count > 0
        } else {
            false
        }
    }
}

impl StaticInfoFromInstrumentation {
    /// A legacy callback stores only operand bits. Map it only when the static
    /// condition width and complete typed case table are known. Old -1 default
    /// paths are ambiguous and remain unknown.
    pub fn normalize_switch_observations(&self, dynamic: &mut DynamicInfoFromInstrumentation) {
        for jumps in dynamic.jumps_within_api_execution.values_mut() {
            for hit in jumps.values_mut() {
                let Some(jump) = self.jumps.get(hit.jump_id) else {
                    continue;
                };
                let meta = &jump.branch_metadata;
                if meta.condition_kind != "switch"
                    || !(1..=64).contains(&meta.condition_bitwidth)
                    || meta.arms.is_empty()
                {
                    continue;
                }
                if meta.arms.iter().filter(|a| a.arm_kind == "case").any(|a| {
                    a.case_bitwidth != Some(meta.condition_bitwidth)
                        || a.case_value
                            .as_ref()
                            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                            .is_none()
                }) {
                    continue;
                }
                let mask = u64::MAX >> (64 - meta.condition_bitwidth);
                for (value, count) in &hit.switch_operand_counts {
                    let bits = *value & mask;
                    let case = meta.arms.iter().find(|a| {
                        a.arm_kind == "case"
                            && a.case_value.as_ref().and_then(|v| {
                                u64::from_str_radix(v.trim_start_matches("0x"), 16).ok()
                            }) == Some(bits)
                    });
                    if let Some(arm) =
                        case.or_else(|| meta.arms.iter().find(|a| a.arm_kind == "default"))
                    {
                        *hit.switch_arm_counts.entry(arm.arm_id).or_default() += count;
                    }
                }
                // Do not leave raw operand values in the legacy case/default namespace.
                hit.switch_operand_counts.clear();
            }
        }
    }

    pub fn refresh_arm_gains(
        &mut self,
        covered: Option<&crate::feedback::clang_coverage::SourceCoverage>,
    ) {
        for jump in &mut self.jumps {
            for arm in &mut jump.branch_metadata.arms {
                let Some(lines) = &arm.exclusive_source_lines else {
                    continue;
                };
                let lines: HashSet<_> = lines
                    .iter()
                    .filter(|l| self.source_scope.contains(&l.file))
                    .collect();
                let covered = covered.filter(|c| {
                    !c.measured_files.is_empty()
                        && lines.iter().all(|l| c.measured_files.contains(&l.file))
                });
                arm.source_lines_measured = covered.is_some();
                arm.exclusive_covered_lines = covered.map(|c| {
                    lines
                        .iter()
                        .filter(|l| c.covered_lines.contains(*l))
                        .count() as u64
                });
                arm.exclusive_uncovered_lines = covered.map(|c| {
                    lines
                        .iter()
                        .filter(|l| !c.covered_lines.contains(*l))
                        .count() as u64
                });
            }
        }
    }

    pub fn arm_gain(&self, path: &[ConditionalJump]) -> Option<u64> {
        // The first missing edge constrains the frontier. Do not substitute a
        // later edge's range if the first one has no debug metadata.
        let required = path.first()?;
        let arm = self.jumps.get(required.jump_id)?.arm(required)?;
        arm.exclusive_uncovered_lines.or_else(|| {
            Some(
                arm.exclusive_source_lines
                    .as_ref()?
                    .iter()
                    .filter(|line| self.source_scope.contains(&line.file))
                    .collect::<HashSet<_>>()
                    .len() as u64,
            )
        })
    }
}

pub(super) fn decode_switch_region(
    ext: &[u8],
    result: &mut DynamicInfoFromInstrumentation,
) -> eyre::Result<()> {
    eyre::ensure!(
        ext.len() >= 64 && &ext[..8] == b"AGSW0001",
        "invalid switch extension header"
    );
    let u32_at = |offset| u32::from_le_bytes(ext[offset..offset + 4].try_into().unwrap());
    eyre::ensure!(
        u32_at(8) == 1 && u32_at(12) == 48,
        "unsupported switch extension version/record size"
    );
    let capacity = u32_at(16) as usize;
    eyre::ensure!(
        capacity == 65536 && ext.len() == 64 + capacity * 48,
        "truncated/invalid switch extension size"
    );
    let dropped = u64::from_le_bytes(ext[24..32].try_into().unwrap());
    result.switch_measurement_complete = Some(dropped == 0);
    for record in ext[64..].chunks_exact(48) {
        let u32_at = |offset| u32::from_le_bytes(record[offset..offset + 4].try_into().unwrap());
        let count = u64::from_le_bytes(record[32..40].try_into().unwrap());
        if count == 0 {
            continue;
        }
        let (api, jump, arm, kind, width) = (
            u32_at(0) as usize,
            u32_at(4) as usize,
            u32_at(8),
            u32_at(12),
            u32_at(16),
        );
        eyre::ensure!(
            api > 0 && api < MAX_API_SIZE && jump > 0 && jump < MAX_JUMPS_SIZE,
            "invalid switch record IDs"
        );
        let hit = result
            .jumps_within_api_execution
            .entry(api)
            .or_default()
            .entry(jump)
            .or_insert_with(|| DynamicJumpInfo {
                jump_id: jump,
                ..Default::default()
            });
        let bits = u64::from_le_bytes(record[24..32].try_into().unwrap());
        // A v1 exact-arm record's bits are only its LAST operand: default
        // hits may have had many values. Never treat that as a distribution.
        // Legacy kind=2 records are genuinely keyed by the observed raw bits.
        if kind == 2
            && !hit
                .operand_summaries
                .get(&0)
                .is_some_and(|s| s.kind == "switch")
        {
            if hit.switch_operand_distribution.contains_key(&bits)
                || hit.switch_operand_distribution.len() < 16
            {
                *hit.switch_operand_distribution.entry(bits).or_default() += count;
            } else {
                hit.switch_operand_distribution_dropped_count = hit
                    .switch_operand_distribution_dropped_count
                    .saturating_add(count);
            }
        }
        match kind {
            1 => {
                eyre::ensure!(width > 0, "invalid switch condition width");
                *hit.switch_arm_counts.entry(arm).or_default() += count;
            }
            2 => {
                let bits = u64::from_le_bytes(record[24..32].try_into().unwrap());
                *hit.switch_operand_counts.entry(bits).or_default() += count;
            }
            _ => eyre::bail!("unsupported switch record kind {kind}"),
        }
    }
    Ok(())
}

/// Bounded local hints. Memory aliases, limits and merged dependencies remain explicit.
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OperandOrigin {
    pub kind: String,
    pub arg_index: Option<u32>,
    pub arg_name: Option<String>,
    pub field_name: Option<String>,
    pub offset: Option<i64>,
    #[serde(rename = "type")]
    pub value_type: String,
    pub confidence: String,
    pub uncertainty_reason: Option<String>,
    pub origins: Vec<OperandOrigin>,
}

impl InstrumentedJump {
    fn identity_score(&self, other: &Self) -> Option<u8> {
        if (self.line, self.col, &self.jump_type) != (other.line, other.col, &other.jump_type) {
            return None;
        }
        let a = &self.branch_metadata;
        let b = &other.branch_metadata;
        if !a.jump_fingerprint.is_empty() && !b.jump_fingerprint.is_empty() {
            return (a.jump_fingerprint == b.jump_fingerprint).then_some(3);
        }
        if !a.compatible_arms(b) {
            return None;
        }
        if !a.condition_kind.is_empty() && !b.condition_kind.is_empty() {
            let shape = |m: &BranchMetadata| {
                m.operands
                    .iter()
                    .map(|o| {
                        (
                            o.operand_type.clone(),
                            o.bitwidth,
                            o.constant_kind.clone(),
                            o.constant_bits.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            // Avoid SSA/debug names, which are build-local.
            if shape(a) != shape(b) {
                return None;
            }
            let successors = |m: &BranchMetadata| {
                m.arms
                    .iter()
                    .map(|arm| (arm.arm_id, arm.target_block_id, arm.direct_callees.clone()))
                    .collect::<Vec<_>>()
            };
            return Some(if successors(a) == successors(b) { 2 } else { 1 });
        }
        Some(0)
    }
}

/// Match only uniquely supported identities. Ambiguous legacy duplicates stay separate.
pub(super) fn match_jump_identities(
    old: &StaticInfoFromInstrumentation,
    new: &StaticInfoFromInstrumentation,
    old_ids: &[usize],
    new_ids: &[usize],
) -> HashMap<usize, usize> {
    let mut result = HashMap::new();
    for &old_id in old_ids {
        let score = |old_id: usize, new_id: usize| {
            let mut instances = old.jumps[old_id].build_instances.clone();
            if !old.build_id.is_empty() && old.build_ids.len() <= 1 {
                instances.push(JumpBuildInstance {
                    build_id: old.build_id.clone(),
                    local_jump_id: old_id,
                });
            }
            if instances
                .iter()
                .any(|i| new.jumps[new_id].build_instances.contains(i))
            {
                Some(4)
            } else {
                old.jumps[old_id].identity_score(&new.jumps[new_id])
            }
        };
        let scores: Vec<_> = new_ids
            .iter()
            .filter_map(|&new_id| score(old_id, new_id).map(|s| (new_id, s)))
            .collect();
        let Some(best) = scores.iter().map(|(_, s)| *s).max() else {
            continue;
        };
        let choices: Vec<_> = scores.iter().filter(|(_, s)| *s == best).collect();
        if choices.len() != 1 {
            continue;
        }
        let new_id = choices[0].0;
        let reverse: Vec<_> = old_ids
            .iter()
            .filter_map(|&id| score(id, new_id).map(|s| (id, s)))
            .collect();
        let reverse_best = reverse.iter().map(|(_, s)| *s).max().unwrap();
        if reverse_best == best && reverse.iter().filter(|(_, s)| *s == best).count() == 1 {
            result.insert(old_id, new_id);
        }
    }
    result
}
