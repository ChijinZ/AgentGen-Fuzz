use crate::{execution::Executor, feedback::clang_coverage::CodeCoverage, program::Program, Deopt};
use eyre::{Result, WrapErr};
use std::collections::BTreeSet;

/// Cumulative coverage includes historical seeds, successful drivers, and the
/// current stage. Missing or unreadable inputs must never yield a measured zero
/// or a silently incomplete union.
pub fn compute_library_coverage_from_seeds(
    deopt: &Deopt,
    executor: &Executor,
    program_ids: &[usize],
) -> Result<Option<CodeCoverage>> {
    compute_stage_coverage(deopt, executor, program_ids, &[])
}

pub(super) fn compute_stage_coverage(
    deopt: &Deopt,
    executor: &Executor,
    program_ids: &[usize],
    interrupted: &[std::ops::Range<usize>],
) -> Result<Option<CodeCoverage>> {
    let mut ids: BTreeSet<usize> = program_ids.iter().copied().collect();
    for dir in [
        deopt.get_library_seed_dir()?,
        deopt.get_library_succ_seed_dir()?,
    ] {
        for path in crate::deopt::utils::read_sort_dir(&dir)? {
            if path.is_file() {
                // A partially written source may not even parse. Reserve its ID but
                // exclude it from cumulative measurements after an interruption.
                let id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("id_"))
                    .and_then(|s| s.parse::<usize>().ok());
                if id.is_some_and(|id| interrupted.iter().any(|r| r.contains(&id))) {
                    continue;
                }
                let program = Program::load_from_path(&path)
                    .wrap_err_with(|| format!("read coverage source {}", path.display()))?;
                ids.insert(program.id);
            }
        }
    }
    if ids.is_empty() {
        return Ok(None);
    }
    let profiles: Result<Vec<_>> = ids
        .into_iter()
        .map(|id| {
            let path = deopt.get_seed_coverage_file(id)?;
            eyre::ensure!(
                path.is_file(),
                "coverage profile missing for program {}: {}",
                id,
                path.display()
            );
            Ok(path)
        })
        .collect();
    let merged = deopt
        .get_library_misc_dir()?
        .join("refiner_seeds_merged.profdata");
    Executor::merge_profdata(&profiles?, &merged).wrap_err("merge cumulative coverage profiles")?;
    Ok(Some(
        executor
            .obtain_cov_from_profdata(&merged)
            .wrap_err("read cumulative coverage metrics")?,
    ))
}
