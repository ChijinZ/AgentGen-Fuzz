use std::path::PathBuf;

use eyre::Result;
use serde::{Deserialize, Serialize};

use crate::{
    dynamic_analysis_helper::{extract_useful_error_message, validate_no_bad_string_escapes},
    execution::{logger::ProgramError, Executor},
    feedback::observer::Observer,
    program::{serde::Serialize as PSerialize, Program},
};

use super::analysis::LoadedTargetState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverVerificationReport {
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
        match err {
            ProgramError::Syntax(_) => Self {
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
    if let Err(e) = validate_no_bad_string_escapes(driver_code) {
        return Ok(DriverVerificationReport {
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

    let state = LoadedTargetState::load(target)?;
    let verify_root = state.misc_dir.join("opencode_verify");
    std::fs::create_dir_all(&verify_root)?;

    let run_id = format!(
        "cand_{}_{}",
        chrono::Utc::now().timestamp_millis(),
        std::process::id()
    );
    let run_dir = verify_root.join(&run_id);
    std::fs::create_dir_all(&run_dir)?;

    let program = Program::new(driver_code);
    let candidate_path: PathBuf = run_dir.join("candidate.cc");
    std::fs::write(&candidate_path, program.serialize())?;

    let executor = Executor::new(&state.deopt)?;
    let check_err = executor.check_program_is_correct(&candidate_path)?;
    let path_str = Some(candidate_path.to_string_lossy().to_string());

    if let Some(err) = check_err {
        return Ok(DriverVerificationReport::from_program_error(&err, path_str));
    }

    let mut useful: Option<bool> = None;
    let mut new_branch_count: Option<usize> = None;

    if check_new_coverage {
        if let Some(mut observer) = state.observer {
            let cov_bin = run_dir.join("candidate_cov");
            let corpus_dir = run_dir.join("corpus");
            let _ = std::fs::create_dir_all(&corpus_dir);
            if executor
                .compile(
                    vec![candidate_path.as_path()],
                    &cov_bin,
                    crate::execution::Compile::COVERAGE,
                )
                .is_ok()
            {
                if let Ok(cov) = executor.collect_code_coverage(
                    Some(candidate_path.as_path()),
                    &cov_bin,
                    vec![corpus_dir.as_path()],
                ) {
                    let new_branches = observer.has_new_branch(&cov);
                    let count: usize = new_branches.values().map(|v| v.len()).sum();
                    new_branch_count = Some(count);
                    useful = Some(count > 0);
                }
            }
        }
    }

    Ok(DriverVerificationReport {
        compilable: true,
        executable: true,
        usable: true,
        useful,
        stage_reached: if useful == Some(true) {
            "useful".to_string()
        } else {
            "usable".to_string()
        },
        new_branch_count,
        error_kind: None,
        error_message: None,
        candidate_path: path_str,
    })
}

/// Pure helper to classify whether an observer check produced new coverage.
pub fn summarize_observer_useful(observer: &mut Observer, new_branches_count: usize) -> bool {
    let _ = observer;
    new_branches_count > 0
}
