use super::*;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TargetFeedback {
    pub inputs_attempted: usize,
    pub inputs_measured: usize,
    pub measurement_complete: bool,
    pub unsupported_observations: Vec<String>,
    pub snapshot_id: String,
    pub function_hit: Option<bool>,
    pub direction_hit: Option<bool>,
    pub matched_prefix: Option<usize>,
    pub observed_directions: Vec<i64>,
    pub new_branch_count: usize,
    pub measurement_error: Option<String>,
}

impl TargetFeedback {
    pub fn target_hit(&self, target: &BottleneckFunction) -> Option<bool> {
        if target.is_intraprocedural() {
            self.direction_hit
        } else {
            self.function_hit
        }
    }

    pub fn prompt_text(&self) -> String {
        format!("Structured TargetFeedback:\n{}\nGlobal new branches and target success are independent. null means unknown, never a miss. Target fields describe a bounded representative-input check; a miss only describes those sampled inputs. If function_hit=false, reach the target function first. If direction_hit=false, the required LLVM IR direction remains unmet; compare observed_directions with the target raw_direction. matched_prefix counts matched path predicates in a single input observation, not an ordered execution trace. A measurement_error means this measurement is incomplete.\n", serde_json::to_string_pretty(self).unwrap())
    }

    pub fn from_dynamic(
        target: &BottleneckFunction,
        dynamic: &DynamicInfoForAnalysis,
        driver: usize,
    ) -> Self {
        // This convenience API infers one observation only when the driver
        // owns evidence. An empty dynamic map cannot prove a measured miss.
        if !dynamic.traces_for_function.values().any(|traces| {
            traces
                .inner_map
                .values()
                .flatten()
                .any(|(id, _)| *id == driver)
        }) {
            return Self::default();
        }
        let mut feedback = Self::from_measured_dynamic(target, dynamic, driver);
        feedback.inputs_attempted = 1;
        feedback.inputs_measured = 1;
        feedback.measurement_complete = feedback.unsupported_observations.is_empty();
        feedback.snapshot_id = crate::agentgen::analysis::evidence_snapshot_id(dynamic);
        feedback
    }

    fn from_measured_dynamic(
        target: &BottleneckFunction,
        dynamic: &DynamicInfoForAnalysis,
        driver: usize,
    ) -> Self {
        let caller = target.most_relevant_caller_id;
        let path = &target.most_relevant_path;
        let matched_prefix = dynamic
            .traces_for_function
            .get(&caller)
            .map(|traces| {
                traces
                    .inner_map
                    .iter()
                    .filter(|(_, owners)| owners.iter().any(|(id, _)| *id == driver))
                    .map(|(trace, _)| {
                        path.iter()
                            .take_while(|required| {
                                trace.iter().any(|hit| {
                                    hit.jump_id == required.jump_id
                                        && if required.jump_type == "switch" {
                                            hit.switch_jump_count
                                                .get(&required.jump_direction)
                                                .copied()
                                                .unwrap_or(0)
                                                > 0
                                        } else if required.jump_direction == 1 {
                                            hit.jump_true_count > 0
                                        } else {
                                            hit.jump_false_count > 0
                                        }
                                })
                            })
                            .count()
                    })
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let observed_directions = path
            .get(matched_prefix.min(path.len().saturating_sub(1)))
            .map(|jump| dynamic.observed_directions(caller, jump.jump_id, Some(driver)))
            .unwrap_or_default();
        Self {
            function_hit: Some(
                dynamic.is_function_covered_by_driver(target.function.func_index, driver),
            ),
            unsupported_observations: if path.iter().any(|j| j.jump_type == "switch") {
                vec!["switch directions are unsupported by runtime ABI 1".into()]
            } else {
                vec![]
            },
            direction_hit: if path.iter().any(|j| j.jump_type == "switch") {
                None
            } else if target.is_intraprocedural() {
                Some(target.is_covered_by_driver(dynamic, driver))
            } else if !path.is_empty() && path.iter().all(|j| j.jump_type != "switch") {
                Some(matched_prefix == path.len())
            } else {
                None
            },
            matched_prefix: Some(matched_prefix),
            observed_directions,
            ..Default::default()
        }
    }
}

/// Isolated, bounded target measurement. It neither merges global observations
/// nor fuzzes for the normal pipeline budget. IDs are calibrated on a clone.
pub fn measure_target(
    program: &Program,
    target: &BottleneckFunction,
    baseline: &StaticInfoFromInstrumentation,
    executor: &Executor,
    deopt: &Deopt,
) -> TargetFeedback {
    let mut feedback = TargetFeedback {
        snapshot_id: crate::refiner::state::new_run_id(),
        ..Default::default()
    };
    let mut dynamic = DynamicInfoForAnalysis::default();
    let result = (|| -> eyre::Result<()> {
        eyre::ensure!(
            std::env::var_os("INSTRUMENTATION_RUNTIME_LIB_PATH").is_some(),
            "target measurement: INSTRUMENTATION_RUNTIME_LIB_PATH is missing"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let root = deopt.get_library_misc_dir()?.join("target_checks");
        std::fs::create_dir_all(&root)?;
        let scratch = tempfile::Builder::new()
            .prefix("target_")
            .tempdir_in(root)?;
        let source = scratch.path().join("candidate.cc");
        // Full verification already prepared the work source (file-input shim,
        // size guards and FDSan). Reuse it rather than repeating unbounded AST
        // subprocesses inside this independently timed check.
        let prepared = deopt.get_work_seed_by_id(program.id)?;
        if prepared.is_file() {
            std::fs::copy(prepared, &source)?;
        } else {
            std::fs::write(
                &source,
                format!(
                    "{}{}",
                    crate::deopt::utils::format_library_header_strings(deopt),
                    program.serialize()
                ),
            )?;
        }
        let remaining = || {
            deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| eyre::eyre!("target measurement exceeded 30s budget"))
        };
        let binary = scratch.path().join("candidate.instr_out");
        executor.compile_with_envs_timeout(
            vec![&source],
            &binary,
            crate::execution::Compile::CUSTOM,
            config::instrumentation_envs(&binary),
            remaining()?,
        )?;
        let local: StaticInfoFromInstrumentation = serde_json::from_slice(&std::fs::read(
            binary.with_extension("instr_out.staticinfo.json"),
        )?)?;
        eyre::ensure!(
            !local.apis.is_empty(),
            "target measurement has no instrumented API call sites; reachability is unknown"
        );
        eyre::ensure!(
            local.apis.len() < MAX_API_SIZE
                && local.jumps.len() < MAX_JUMPS_SIZE
                && local.funcs.len() < MAX_FUNCS_SIZE,
            "target instrumentation exceeds bitmap limits"
        );
        // Validate before calling the legacy calibration routine, which asserts
        // on incompatible per-function jump tables.
        let mut global = baseline.clone();
        global.validate_calibration_compatibility(&local)?;
        let (func_map, jump_map) = global.calibrate_and_update_from(&local);
        let corpus = deopt.get_library_shared_corpus_dir()?;
        let mut inputs: Vec<_> = std::fs::read_dir(corpus)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<_>>()?;
        inputs.retain(|p| p.is_file());
        inputs.sort();
        inputs.truncate(4);
        if inputs.is_empty() {
            let input = scratch.path().join("input");
            std::fs::write(&input, [0u8; 32])?;
            inputs.push(input);
        }
        deopt.copy_library_init_file(scratch.path())?;
        for (i, input) in inputs.iter().enumerate() {
            let bitmap = scratch.path().join(format!("bitmap_{i}"));
            feedback.inputs_attempted += 1;
            let measured = (|| -> eyre::Result<()> {
                let child = executor.try_spawn(
                    &binary,
                    vec![
                        "-runs=1",
                        input
                            .to_str()
                            .ok_or_else(|| eyre::eyre!("invalid input path"))?,
                    ],
                    vec![("MY_DYNAMIC_INFO_FILE", bitmap.to_str().unwrap())],
                    Some(scratch.path().to_path_buf()),
                    None,
                    false,
                )?;
                let output = crate::execution::process::wait_with_output_timeout(
                    child,
                    remaining()?.min(Duration::from_secs(3)),
                )?;
                eyre::ensure!(
                    !output.timed_out && output.output.status.success(),
                    "target measurement execution failed (timeout={}): {}",
                    output.timed_out,
                    String::from_utf8_lossy(&output.output.stderr)
                );
                if bitmap.exists() {
                    eyre::ensure!(
                        std::fs::metadata(&bitmap)?.len() == SHM_SIZE as u64,
                        "incomplete target bitmap"
                    );
                    let info = MyInstrumentationMonitor::try_read_dynamic_info_from_file(&bitmap)?
                        .resolve_api_slots(&local.apis)?;
                    dynamic
                        .update_from_dynamic_info(info, &global, &func_map, &jump_map, program.id);
                    feedback.inputs_measured += 1;
                    std::fs::remove_file(bitmap)?;
                } else {
                    feedback
                        .unsupported_observations
                        .push(format!("input {i}: no dynamic bitmap emitted"));
                }
                Ok(())
            })();
            if let Err(error) = measured {
                feedback.measurement_error = Some(format!("{error:#}"));
            }
        }
        remaining()?;
        feedback.measurement_complete = feedback.inputs_attempted == inputs.len()
            && feedback.inputs_measured == feedback.inputs_attempted
            && feedback.measurement_error.is_none()
            && feedback.unsupported_observations.is_empty();
        Ok(())
    })();
    if let Err(error) = result {
        feedback.measurement_error = Some(format!("{error:#}"));
        feedback.measurement_complete = false;
    }
    if feedback.inputs_measured > 0 {
        let evidence = TargetFeedback::from_measured_dynamic(target, &dynamic, program.id);
        feedback.function_hit = evidence.function_hit;
        feedback.direction_hit = evidence.direction_hit;
        feedback.matched_prefix = evidence.matched_prefix;
        feedback.observed_directions = evidence.observed_directions;
        feedback
            .unsupported_observations
            .extend(evidence.unsupported_observations);
    }
    feedback.measurement_complete &= feedback.unsupported_observations.is_empty();
    feedback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the local cJSON build, LLVM-17 and instrumentation runtime"]
    fn cjson_lightweight_target_check_reports_normal_and_null_paths() -> eyre::Result<()> {
        let (deopt, misc) = crate::agentgen::analysis::LoadedTargetState::load_build("cJSON")?;
        let monitor = MyInstrumentationMonitor::try_load_from_file(&misc.join("monitor.json"))?;
        let baseline = monitor.static_info.lock().unwrap().clone();
        let function = baseline
            .funcs
            .iter()
            .find(|f| f.name == "cJSON_Duplicate")
            .unwrap()
            .clone();
        let jump = baseline
            .jumps
            .iter()
            .find(|j| j.func_index == function.func_index && j.line == 2714)
            .unwrap();
        let target = BottleneckFunction {
            branch_value: Default::default(),
            most_relevant_caller_id: function.func_index,
            most_relevant_api_id: function.func_index,
            function,
            most_relevant_driver_id: 1,
            most_relevant_path: vec![ConditionalJump {
                jump_id: jump.jump_id,
                jump_direction: 0,
                jump_type: "br".into(),
            }],
            number_of_uncover_jumps_along_the_path: 1,
            number_of_lines_this_func_will_increase: 1,
            thought_of_cover_it: None,
            distance_to_main_entry: 1,
            path_from_main_entry: None,
            function_source_code: None,
        };
        let executor = Executor::new(&deopt)?;
        for (item, expected) in [("cJSON_CreateObject()", false), ("NULL", true)] {
            let code = format!(
                r#"
#include <cJSON.h>
#include <stdint.h>
#include <stddef.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
    cJSON *root = {item};
    cJSON *copy = cJSON_Duplicate(root, 0);
    cJSON_Delete(copy);
    cJSON_Delete(root);
    return 0;
}}
"#
            );
            let mut program = Program::new(&code);
            program.id = 12345;
            let feedback = measure_target(&program, &target, &baseline, &executor, &deopt);
            eprintln!("cJSON lightweight check ({item}): {feedback:?}");
            assert!(
                feedback.measurement_error.is_none(),
                "{:?}",
                feedback.measurement_error
            );
            assert_eq!(feedback.function_hit, Some(true));
            assert_eq!(feedback.direction_hit, Some(expected));
            assert_eq!(feedback.observed_directions, [i64::from(!expected)]);
        }
        Ok(())
    }
}
