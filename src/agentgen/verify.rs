use std::path::PathBuf;

use eyre::Result;
use serde::{Deserialize, Serialize};

use crate::{
    dynamic_analysis_helper::{
        extract_useful_error_message, validate_no_bad_string_escapes, TargetFeedback,
    },
    execution::{logger::ProgramError, Executor},
    feedback::observer::Observer,
    program::{serde::Serialize as PSerialize, Program},
};

use super::analysis::LoadedTargetState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    CompileOnly,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverVerificationReport {
    #[serde(default)]
    pub target_feedback: TargetFeedback,
    #[serde(default)]
    pub measurement_error: Option<String>,
    pub compilable: bool,
    pub executable: bool,
    pub usable: bool,
    pub useful: Option<bool>,
    pub stage_reached: String,
    pub new_branch_count: Option<usize>,
    pub error_kind: Option<String>,
    pub error_message: Option<String>,
    pub candidate_path: Option<String>,
}

impl DriverVerificationReport {
    pub fn from_program_error(err: &ProgramError, candidate_path: Option<String>) -> Self {
        let raw_msg = err.get_err_msg();
        let concise = extract_useful_error_message(&raw_msg).unwrap_or(raw_msg);
        let mut report = match err {
            ProgramError::Syntax(_) => Self {
                target_feedback: TargetFeedback::default(),
                measurement_error: None,
                compilable: false,
                executable: false,
                usable: false,
                useful: Some(false),
                stage_reached: "syntax".to_string(),
                new_branch_count: None,
                error_kind: Some("Syntax".to_string()),
                error_message: Some(concise),
                candidate_path,
            },
            ProgramError::Link(_) => Self {
                target_feedback: TargetFeedback::default(),
                measurement_error: None,
                compilable: false,
                executable: false,
                usable: false,
                useful: Some(false),
                stage_reached: "link".to_string(),
                new_branch_count: None,
                error_kind: Some("Link".to_string()),
                error_message: Some(concise),
                candidate_path,
            },
            ProgramError::Execute(_) | ProgramError::Hang(_) => Self {
                target_feedback: TargetFeedback::default(),
                measurement_error: None,
                compilable: true,
                executable: false,
                usable: false,
                useful: Some(false),
                stage_reached: "execute".to_string(),
                new_branch_count: None,
                error_kind: Some(
                    if matches!(err, ProgramError::Hang(_)) {
                        "Hang"
                    } else {
                        "Execute"
                    }
                    .to_string(),
                ),
                error_message: Some(concise),
                candidate_path,
            },
            ProgramError::Fuzzer(_) | ProgramError::Coverage(_) => Self {
                target_feedback: TargetFeedback::default(),
                measurement_error: None,
                compilable: true,
                executable: true,
                usable: false,
                useful: Some(false),
                stage_reached: "fuzz".to_string(),
                new_branch_count: None,
                error_kind: Some(
                    if matches!(err, ProgramError::Fuzzer(_)) {
                        "Fuzzer"
                    } else {
                        "Coverage"
                    }
                    .to_string(),
                ),
                error_message: Some(concise),
                candidate_path,
            },
        };
        if matches!(err, ProgramError::Coverage(_)) {
            report.measurement_error = report.error_message.clone();
            report.target_feedback.measurement_error = report.measurement_error.clone();
            report.useful = None;
            report.stage_reached = "coverage".into();
        }
        report
    }

    fn apply_coverage_measurement(&mut self, measurement: Result<usize>) {
        match measurement {
            Ok(count) => {
                self.new_branch_count = Some(count);
                self.target_feedback.new_branch_count = count;
                self.useful = Some(count > 0);
                if count > 0 {
                    self.stage_reached = "useful".into();
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                self.measurement_error = Some(error.clone());
                self.target_feedback.measurement_error = Some(error.clone());
                self.error_message = Some(error);
                self.error_kind = Some("Coverage".into());
                self.stage_reached = "coverage".into();
                self.new_branch_count = None;
                self.useful = None;
            }
        }
    }
}

/// Paper Table 1 (`VerifyDriverUsability`):
/// Run staged verification (escape check -> compile & link -> sanitizer runtime -> short fuzz ->
/// optional observer new-branch check) on candidate C/C++ driver source code in an isolated scratch
/// directory under `output/<target>/misc/opencode_verify/`.
pub fn verify_driver_source(
    target: &str,
    driver_code: &str,
    check_new_coverage: bool,
) -> Result<DriverVerificationReport> {
    verify_driver_source_with_mode(
        target,
        driver_code,
        check_new_coverage,
        VerificationMode::Full,
    )
}

/// Compile-only never executes the candidate, including when coverage is requested.
pub fn verify_driver_source_with_mode(
    target: &str,
    driver_code: &str,
    check_new_coverage: bool,
    mode: VerificationMode,
) -> Result<DriverVerificationReport> {
    if let Err(e) = validate_no_bad_string_escapes(driver_code) {
        return Ok(DriverVerificationReport {
            target_feedback: TargetFeedback::default(),
            measurement_error: None,
            compilable: false,
            executable: false,
            usable: false,
            useful: Some(false),
            stage_reached: "precheck".to_string(),
            new_branch_count: None,
            error_kind: Some("BadStringEscapes".to_string()),
            error_message: Some(e.to_string()),
            candidate_path: None,
        });
    }

    let (deopt, misc_dir, observer) = match mode {
        VerificationMode::CompileOnly => {
            let (deopt, misc_dir) = LoadedTargetState::load_build(target)?;
            (deopt, misc_dir, None)
        }
        VerificationMode::Full => {
            let state = LoadedTargetState::load(target)?;
            (state.deopt, state.misc_dir, state.observer)
        }
    };
    let verify_root = misc_dir.join("opencode_verify");
    std::fs::create_dir_all(&verify_root)?;

    let run_dir = tempfile::Builder::new()
        .prefix("cand_")
        .tempdir_in(&verify_root)?
        .keep();

    let program = Program::new(driver_code);
    let candidate_path: PathBuf = run_dir.join("candidate.cc");
    std::fs::write(&candidate_path, program.serialize())?;

    let executor = Executor::new(&deopt)?;
    let check_err = match mode {
        VerificationMode::CompileOnly => executor.check_program_compiles(&candidate_path)?,
        VerificationMode::Full => executor.check_program_is_correct(&candidate_path)?,
    };
    let path_str = Some(candidate_path.to_string_lossy().to_string());

    if let Some(err) = check_err {
        return Ok(DriverVerificationReport::from_program_error(&err, path_str));
    }

    if mode == VerificationMode::CompileOnly {
        return Ok(DriverVerificationReport {
            target_feedback: TargetFeedback::default(),
            measurement_error: None,
            compilable: true,
            executable: false,
            usable: false,
            useful: None,
            stage_reached: "compile_only".into(),
            new_branch_count: None,
            error_kind: None,
            error_message: None,
            candidate_path: path_str,
        });
    }

    let mut report = DriverVerificationReport {
        target_feedback: TargetFeedback::default(),
        measurement_error: None,
        compilable: true,
        executable: true,
        usable: true,
        useful: None,
        stage_reached: "usable".into(),
        new_branch_count: None,
        error_kind: None,
        error_message: None,
        candidate_path: path_str,
    };
    if check_new_coverage {
        let measurement = (|| -> Result<usize> {
            let mut observer = observer.ok_or_else(|| {
                eyre::eyre!("Coverage measurement unavailable: Observer snapshot missing")
            })?;
            let cov_bin = run_dir.join("candidate_cov");
            let corpus_dir = run_dir.join("corpus");
            std::fs::create_dir_all(&corpus_dir)?;
            // Use representative inputs; an empty corpus otherwise measures nothing.
            let shared = deopt.get_library_shared_corpus_dir()?;
            let mut seeds: Vec<_> = std::fs::read_dir(shared)?
                .map(|e| e.map(|e| e.path()))
                .collect::<std::io::Result<_>>()?;
            seeds.retain(|p| p.is_file());
            seeds.sort();
            seeds.truncate(4);
            if seeds.is_empty() {
                std::fs::write(corpus_dir.join("input"), [0u8; 32])?;
            }
            for (i, seed) in seeds.iter().enumerate() {
                std::fs::copy(seed, corpus_dir.join(format!("input_{i}")))?;
            }
            executor
                .compile(
                    vec![candidate_path.as_path()],
                    &cov_bin,
                    crate::execution::Compile::COVERAGE,
                )
                .map_err(|e| eyre::eyre!("Coverage compilation failed: {e:#}"))?;
            let cov = executor
                .collect_code_coverage(
                    Some(candidate_path.as_path()),
                    &cov_bin,
                    vec![corpus_dir.as_path()],
                )
                .map_err(|e| eyre::eyre!("Coverage collection failed: {e:#}"))?;
            Ok(observer
                .has_unique_branch(&cov)
                .values()
                .map(|v| v.len())
                .sum())
        })();
        report.apply_coverage_measurement(measurement);
    }
    Ok(report)
}

/// Pure helper to classify whether an observer check produced new coverage.
pub fn summarize_observer_useful(observer: &mut Observer, new_branches_count: usize) -> bool {
    let _ = observer;
    new_branches_count > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usable_report() -> DriverVerificationReport {
        DriverVerificationReport {
            target_feedback: TargetFeedback::default(),
            measurement_error: None,
            compilable: true,
            executable: true,
            usable: true,
            useful: None,
            stage_reached: "usable".into(),
            new_branch_count: None,
            error_kind: None,
            error_message: None,
            candidate_path: None,
        }
    }

    #[test]
    fn coverage_failures_are_unknown_and_retain_the_actual_error() {
        for message in [
            "Coverage compilation failed: missing library",
            "Coverage collection failed: llvm-profdata failed",
            "Coverage measurement unavailable: Observer snapshot missing",
        ] {
            let mut report = usable_report();
            report.apply_coverage_measurement(Err(eyre::eyre!(message.to_string())));
            assert_eq!(report.useful, None);
            assert_eq!(report.new_branch_count, None);
            assert_eq!(report.error_message.as_deref(), Some(message));
            assert_eq!(report.measurement_error.as_deref(), Some(message));
            assert_eq!(
                report.target_feedback.measurement_error.as_deref(),
                Some(message)
            );
            assert_eq!(report.target_feedback.function_hit, None);
            assert!(report.usable);
        }
        let mut measured_zero = usable_report();
        measured_zero.apply_coverage_measurement(Ok(0));
        assert_eq!(measured_zero.useful, Some(false));
        assert_eq!(measured_zero.new_branch_count, Some(0));
        assert!(measured_zero.measurement_error.is_none());
    }

    #[test]
    fn staged_coverage_error_also_populates_measurement_error() {
        let report = DriverVerificationReport::from_program_error(
            &ProgramError::Coverage("profdata failed".into()),
            None,
        );
        assert_eq!(report.useful, None);
        assert_eq!(report.new_branch_count, None);
        assert!(report
            .measurement_error
            .as_deref()
            .unwrap()
            .contains("profdata failed"));
        assert_eq!(
            report.target_feedback.measurement_error,
            report.measurement_error
        );
    }

    #[test]
    fn legacy_verification_reports_load_with_unknown_feedback() {
        let mut value = serde_json::to_value(usable_report()).unwrap();
        value.as_object_mut().unwrap().remove("target_feedback");
        value.as_object_mut().unwrap().remove("measurement_error");
        let report: DriverVerificationReport = serde_json::from_value(value).unwrap();
        assert_eq!(report.target_feedback, TargetFeedback::default());
        assert_eq!(report.measurement_error, None);
    }
}
