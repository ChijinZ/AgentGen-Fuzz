use crate::{
    execution::{
        logger::{add_driver_check_record, DriverCheckCategory, DriverCheckRecord, ProgramError},
        Executor,
    },
    program::Program,
};
use crate::{feedback::observer::Observer, Deopt};
use eyre::{Result, WrapErr};
pub fn check_program_with_tracking(
    program: &Program,
    deopt: &Deopt,
    executor: &Executor,
) -> Result<Option<ProgramError>> {
    let started = std::time::Instant::now();
    let result = (|| {
        let mut results = executor
            .check_programs_are_correct_with_tracking(&[program.clone()], deopt, true)
            .map_err(|err| {
                add_driver_check_record(DriverCheckRecord {
                    program_id: program.id,
                    category: DriverCheckCategory::ExecutionError,
                    error_message: Some(format!("{err:#}")),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                });
                err
            })?;
        results
            .pop()
            .ok_or_else(|| eyre::eyre!("missing check result for program {}", program.id))
    })();
    super::reporting::task_event(|t| t.verify_secs += started.elapsed().as_secs_f64());
    result
}

pub fn save_program(
    program: &Program,
    has_err: Option<ProgramError>,
    deopt: &mut Deopt,
) -> Result<Result<(), ProgramError>> {
    let saved = if let Some(err) = &has_err {
        deopt
            .save_err_program(program, err)
            .wrap_err_with(|| format!("save failed program {} ({err:?})", program.id))
    } else {
        deopt
            .save_succ_program(program)
            .wrap_err_with(|| format!("save successful program {}", program.id))
    };
    saved.map_err(|err| {
        add_driver_check_record(DriverCheckRecord {
            program_id: program.id,
            category: DriverCheckCategory::ExecutionError,
            error_message: Some(format!("{err:#}")),
            timestamp: chrono::Utc::now().to_rfc3339(),
        });
        err
    })?;
    Ok(match has_err {
        Some(err) => Err(err),
        None => Ok(()),
    })
}

/// update the driver quality and put it into the seed queue.
/// update the observer with the new coverage.
#[allow(unused)]
pub fn update_observer_and_queue_and_its_quality(
    driver: &mut Program,
    deopt: &mut Deopt,
    observer: &mut Observer,
) -> Result<bool> {
    let started = std::time::Instant::now();
    let result = (|| -> Result<bool> {
        let coverage = deopt
            .get_seed_coverage(driver.id)
            .wrap_err_with(|| format!("read coverage for program {}", driver.id))?;
        super::reporting::task_event(|t| {
            t.driver_ids.insert(driver.id);
            t.coverage
                .merge(&super::reporting::CoverageSet::from_coverage(&coverage));
            t.advance(super::reporting::TargetState::Measured);
        });
        let unique_branches = observer.has_unique_branch(&coverage);
        let has_new = !unique_branches.is_empty();
        driver.update_quality(unique_branches, deopt)?;
        deopt.update_seed_queue(driver.clone(), &coverage, has_new)?;
        observer.merge_coverage(&coverage);
        Ok(has_new)
    })();
    super::reporting::task_event(|t| {
        t.measure_secs += started.elapsed().as_secs_f64();
        t.measurement_attempts += 1;
        t.measurement_failures += u64::from(result.is_err());
    });
    if let Err(err) = &result {
        add_driver_check_record(DriverCheckRecord {
            program_id: driver.id,
            category: DriverCheckCategory::CoverageCollectionError,
            error_message: Some(format!("{err:#}")),
            timestamp: chrono::Utc::now().to_rfc3339(),
        });
    }
    result
}

/// check if the driver is correct, save it to the deopt directory, and update the
/// seed queue.
/// If the driver is correct, it will be put into the seed queue.
/// return a vector of usable drivers.
/// it is check_and_save_for_program + update_observer_and_queue_and_its_quality
#[allow(unused)]
pub fn check_and_save_and_update_for_programs(
    drivers: &[Program],
    deopt: &mut Deopt,
    observer: &mut Observer,
    executor: &Executor,
) -> Result<Vec<Program>> {
    let results = executor.check_programs_are_correct(drivers, deopt)?;
    eyre::ensure!(
        results.len() == drivers.len(),
        "missing initial check results"
    );
    let mut usable = Vec::new();
    // Check expensive programs concurrently above; commit each coverage decision and
    // queue/observer update together under this single owner.
    for (program, error) in drivers.iter().zip(results) {
        if save_program(program, error, deopt)?.is_ok() {
            let mut driver = program.clone();
            update_observer_and_queue_and_its_quality(&mut driver, deopt, observer)?;
            usable.push(driver);
        }
    }
    Ok(usable)
}
