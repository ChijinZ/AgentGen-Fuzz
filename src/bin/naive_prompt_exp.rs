use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_openai::types::{ChatCompletionRequestMessage, CreateChatCompletionRequest, ResponseFormat};
use eyre::Result;
use log::{error, info, warn};
use serde::Deserialize;

use prompt_fuzz::config::{self, get_library_name};
use prompt_fuzz::deopt::utils::get_library_headers;
use prompt_fuzz::dynamic_analysis_helper::{
    extract_useful_error_message, validate_no_bad_string_escapes, MiscStorage, MyInstrumentationMonitor,
    NEW_DRIVER_FUZZ_TIME_OUT,
};
use prompt_fuzz::execution::logger::{
    add_driver_check_record, init_driver_check_history, DriverCheckCategory, DriverCheckRecord,
    ProgramError,
};
use prompt_fuzz::execution::{logger::init_gtl, Executor};
use prompt_fuzz::feedback::{clang_coverage::CodeCoverage, observer::Observer};
use prompt_fuzz::init_logger;
use prompt_fuzz::program::Program;
use prompt_fuzz::request;
use prompt_fuzz::deopt::Deopt;

/// Simple timing helpers (copied from `refiner.rs`)
fn stage_begin(label: &str) -> std::time::Instant {
    info!("✅ [{}] START", label);
    std::time::Instant::now()
}

fn stage_end(label: &str, start: std::time::Instant) {
    info!("✅ [{}] END ({}s)", label, start.elapsed().as_secs());
}

/// check_program with tracking for LLM-generated drivers (copied from `refiner.rs`)
fn check_program_with_tracking(program: &Program, deopt: &Deopt, executor: &Executor) -> Option<ProgramError> {
    let programs: Vec<Program> = vec![program.clone()];
    let mut has_errs = executor
        .check_programs_are_correct_with_tracking(&programs, &deopt, true)
        .unwrap();
    has_errs.pop().unwrap()
}

/// Save program into deopt directories according to its correctness (copied from `refiner.rs`)
fn save_program(program: &Program, has_err: Option<ProgramError>, deopt: &mut Deopt) -> Result<(), ProgramError> {
    if let Some(err_msg) = has_err {
        match deopt.save_err_program(program, &err_msg) {
            Ok(_) => {}
            Err(err) => {
                error!("save err program failed: {:?}", err);
            }
        }
        Err(err_msg)
    } else {
        match deopt.save_succ_program(program) {
            Ok(_) => {}
            Err(err) => {
                error!("save succ program failed: {:?}", err);
            }
        }
        Ok(())
    }
}

/// update the driver quality and put it into the seed queue,
/// and update the observer with the new coverage (copied from `refiner.rs`)
fn update_observer_and_queue_and_its_quality(
    driver: &mut Program,
    deopt: &mut Deopt,
    observer: &mut Observer,
) -> bool {
    let coverage = match deopt.get_seed_coverage(driver.id) {
        Ok(coverage) => coverage,
        Err(err) => {
            error!("get seed coverage failed: {:?}", err);
            return false;
        }
    };

    let unique_branches = observer.has_unique_branch(&coverage);
    let has_new = !unique_branches.is_empty();
    if let Err(err) = driver.update_quality(unique_branches, &deopt) {
        error!("update quality failed: {:?}", err);
        return false;
    }
    if let Err(err) = deopt.update_seed_queue(driver.clone(), &coverage, has_new) {
        error!("update seed queue failed: {:?}", err);
        return false;
    }
    observer.merge_coverage(&coverage);
    has_new
}

/// Compute aggregated library coverage by merging coverage profiles.
/// This is a simplified copy of `compute_library_coverage_from_seeds` in `refiner.rs`.
fn compute_library_coverage_from_seeds(
    deopt: &Deopt,
    executor: &Executor,
    program_ids: &[usize],
) -> eyre::Result<Option<CodeCoverage>> {
    let mut prof_files: Vec<PathBuf> = Vec::new();
    let mut seen_ids: HashSet<usize> = HashSet::new();

    // 1) Historical seeds under seeds/
    let seed_dir = deopt.get_library_seed_dir()?;
    let seed_files = prompt_fuzz::deopt::utils::read_sort_dir(&seed_dir)?;
    for seed in &seed_files {
        let program = match Program::load_from_path(seed) {
            Ok(p) => p,
            Err(e) => {
                warn!("failed to load seed program from {:?}: {:?}", seed, e);
                continue;
            }
        };
        if !seen_ids.insert(program.id) {
            continue;
        }
        let prof: PathBuf = match deopt.get_seed_coverage_file(program.id) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "failed to get coverage file for seed {} ({:?}): {:?}",
                    program.id, seed, e
                );
                continue;
            }
        };
        if prof.exists() {
            prof_files.push(prof);
        }
    }

    // 2) Historical successful drivers under succ_seeds/
    let succ_dir = deopt.get_library_succ_seed_dir()?;
    let succ_files = prompt_fuzz::deopt::utils::read_sort_dir(&succ_dir)?;
    for succ in &succ_files {
        let program = match Program::load_from_path(succ) {
            Ok(p) => p,
            Err(e) => {
                warn!("failed to load succ_seed program from {:?}: {:?}", succ, e);
                continue;
            }
        };
        if !seen_ids.insert(program.id) {
            continue;
        }
        let prof: PathBuf = match deopt.get_seed_coverage_file(program.id) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "failed to get coverage file for succ_seed {} ({:?}): {:?}",
                    program.id, succ, e
                );
                continue;
            }
        };
        if prof.exists() {
            prof_files.push(prof);
        }
    }

    // 3) Drivers run in the current session (program_ids)
    for id in program_ids {
        if !seen_ids.insert(*id) {
            continue;
        }
        let prof: PathBuf = match deopt.get_seed_coverage_file(*id) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "failed to get coverage file for driver id {}: {:?}",
                    id, e
                );
                continue;
            }
        };
        if prof.exists() {
            prof_files.push(prof);
        }
    }

    if prof_files.is_empty() {
        warn!("no seed coverage profiles found when computing library coverage");
        return Ok(None);
    }

    let mut merged_profdata: PathBuf = deopt.get_library_misc_dir()?;
    merged_profdata.push("naive_exp_seeds_merged.profdata");

    if let Err(e) = Executor::merge_profdata(&prof_files, &merged_profdata) {
        warn!(
            "failed to merge seed coverage profiles into {:?}: {:?}",
            merged_profdata, e
        );
        return Ok(None);
    }

    match executor.obtain_cov_from_profdata(&merged_profdata) {
        Ok(cov) => Ok(Some(cov)),
        Err(e) => {
            warn!(
                "failed to obtain merged code coverage from {:?}: {:?}",
                merged_profdata, e
            );
            Ok(None)
        }
    }
}

/// Error statistics for naive driver generation
#[derive(Default)]
struct ErrorStats {
    total_generated: usize,
    success: usize,
    syntax: usize,
    link: usize,
    hang: usize,
    fuzzer: usize,
    execute: usize,
    coverage: usize,
}

impl ErrorStats {
    fn record(&mut self, res: &Result<(), ProgramError>) {
        self.total_generated += 1;
        match res {
            Ok(_) => {
                self.success += 1;
            }
            Err(e) => match e {
                ProgramError::Syntax(_) => self.syntax += 1,
                ProgramError::Link(_) => self.link += 1,
                ProgramError::Hang(_) => self.hang += 1,
                ProgramError::Fuzzer(_) => self.fuzzer += 1,
                ProgramError::Execute(_) => self.execute += 1,
                ProgramError::Coverage(_) => self.coverage += 1,
            },
        }
    }
}

/// JSON format for naive batch driver generation: { "drivers": ["...", "...", ...] }
#[derive(Debug, Deserialize)]
struct NaiveDriverBatch {
    drivers: Vec<String>,
}

/// Generate a batch of naive drivers (aiming for 10 different drivers per call).
async fn generate_naive_drivers_batch(
    project_name: &str,
    llm_record_file: Arc<Mutex<File>>,
) -> eyre::Result<Vec<String>> {
    let all_headers = get_library_headers(&Deopt::new(project_name.to_string())?)?;
    let system_prompt = format!(
        "You are an expert fuzzing engineer. You generate minimal C/C++ fuzz drivers for project `{project}`.\n\
         Use the provided library headers to include the right headers and call into the library.",
        project = project_name
    );
    let user_prompt = format!(
        "Generate a complete fuzz driver implementing `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)` \
for the library `{project}`.\n\
The driver should:\n\
- Include the necessary headers from the following list:\n{headers}\n\
- Parse the input bytes and call one or more library APIs in interesting ways.\n\
Generate **exactly 10 different** fuzz drivers in one response. Each driver must:\n\
- Be valid, compilable C or C++ code.\n\
- Implement `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)`.\n\
- Avoid numeric escape sequences in string literals: do not use sequences like \\0, \\1, \\12 or \\123; if you need a zero byte, write it as \\x00 instead.\n\
Return a single JSON object only, in the form {{\"drivers\":[\"driver1_code\",\"driver2_code\",...]}}.\n\
The `drivers` array MUST contain exactly 10 elements (no more, no fewer); if you draft more than 10 drivers, include only the first 10 in the array.\n\
Do not include any natural language explanation, comments, or extra fields.",
        project = project_name,
        headers = all_headers.join("\n"),
    );

    let system_msg = ChatCompletionRequestMessage::System(system_prompt.into());
    let user_msg = ChatCompletionRequestMessage::User(user_prompt.clone().into());

    let req: CreateChatCompletionRequest =
        request::create_chat_request_with_model(
            config::get_model_for_api_gen(),
            vec![system_msg, user_msg],
            None,
            Some(ResponseFormat::JsonObject),
        )?;

    {
        let mut f = llm_record_file.lock().unwrap();
        let _ = writeln!(
            &mut *f,
            "[{}]naive driver request:\nuser:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            user_prompt
        );
    }

    let resp = request::get_chat_response(req).await?;
    let content = resp.choices[0]
        .message
        .content
        .clone()
        .unwrap_or_default();

    {
        let mut f = llm_record_file.lock().unwrap();
        let _ = writeln!(
            &mut *f,
            "[{}]naive driver response:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            content
        );
    }

    let mut batch: NaiveDriverBatch = serde_json::from_str(&content).map_err(|e| {
        eyre::eyre!(
            "failed to parse NaiveDriverBatch: {:?}, raw: {}",
            e,
            content
        )
    })?;

    let driver_len = batch.drivers.len();
    if driver_len != 10 {
        warn!(
            "naive batch generation returned {} drivers instead of 10",
            driver_len
        );
    }

    // Be robust to over-generation: if the model returns more than 10 drivers,
    // keep only the first 10 so the rest of the pipeline always sees 10 or fewer.
    if driver_len > 10 {
        batch.drivers.truncate(10);
    }

    Ok(batch.drivers)
}

fn main() -> Result<()> {
    let _t_main = stage_begin("Naive prompt experiment main");
    config::init_llm_env();
    config::parse_config()?;
    init_logger()?;
    init_gtl();
    init_driver_check_history();

    let target_library = get_library_name();
    info!("target_library: {:?}", target_library);

    let mut deopt: Deopt = Deopt::new(target_library.clone())?;
    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let storage: MiscStorage = MiscStorage::new(misc_path.clone());
    let llm_record_file: File = storage.open_llm_record_append()?;

    let executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    let mut instrumention_monitor: MyInstrumentationMonitor = MyInstrumentationMonitor::new(
        target_library.clone(),
        deopt.get_library_misc_dir().unwrap(),
        deopt.get_library_build_dir().unwrap(),
    );

    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::cmp::max(1, num_cpus::get()))
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let llm_file_arc: Arc<Mutex<File>> =
        Arc::new(Mutex::new(llm_record_file.try_clone().unwrap()));

    let mut usable_drivers: Vec<Program> = Vec::new();
    let mut error_stats = ErrorStats::default();
    // Keep for potential future debugging/logging use; currently unused.

    let _t_gen = stage_begin("Naive driver generation loop");

    while usable_drivers.len() < 20 {
        let drivers_batch = match rt.block_on(generate_naive_drivers_batch(
            &target_library,
            Arc::clone(&llm_file_arc),
        )) {
            Ok(v) => v,
            Err(e) => {
                warn!("naive driver generation failed: {:?}", e);
                continue;
            }
        };

        for raw in drivers_batch {
            if usable_drivers.len() >= 20 {
                break;
            }

            let raw_code = request::openai::strip_code_wrapper(&raw);
            if let Err(e) = validate_no_bad_string_escapes(&raw_code) {
                warn!("rejecting naive LLM driver due to bad escapes: {}", e);
                // record as syntax error in stats via a synthetic ProgramError
                error_stats.record(&Err(ProgramError::Syntax(format!("{}", e))));
                continue;
            }

            let mut program: Program = Program::new(&raw_code);
            program.id = deopt.inc_seed_id();

            // Step 1: check_program with tracking (records into driver_check_history)
            let deopt_cloned = deopt.clone();
            let has_err: Option<ProgramError> =
                check_program_with_tracking(&program, &deopt_cloned, &executor);

            // Step 2: save_program into deopt dirs
            let check_res: std::result::Result<(), ProgramError> =
                save_program(&program, has_err, &mut deopt);

            error_stats.record(&check_res);

            if let Err(program_error) = check_res {
                error!(
                    "naive driver {} failed sanitization: {:?}",
                    program.id, program_error
                );
                // record concise error for potential debugging
                let err_msg_str_all: String = match program_error {
                    ProgramError::Syntax(err) => err,
                    ProgramError::Link(err) => err,
                    ProgramError::Hang(err) => err,
                    ProgramError::Fuzzer(err) => err,
                    ProgramError::Execute(err) => err,
                    ProgramError::Coverage(err) => err,
                };
                let _concise_err_msg: String =
                    extract_useful_error_message(&err_msg_str_all)
                        .unwrap_or_else(|| err_msg_str_all);
                continue;
            }

            info!(
                "naive driver {} passed sanitization and was saved successfully",
                program.id
            );

            // Update observer and seed queue with coverage
            if update_observer_and_queue_and_its_quality(&mut program, &mut deopt, &mut observer) {
                info!(
                    "naive driver {} brought new coverage (current usable: {})",
                    program.id,
                    usable_drivers.len() + 1
                );
            } else {
                // Treat "coverage not increased" as a special error category in driver history
                let timestamp = chrono::Utc::now().to_rfc3339();
                let record = DriverCheckRecord {
                    program_id: program.id,
                    category: DriverCheckCategory::CoverageNotIncreasedError,
                    error_message: Some(
                        "Although the driver can be compiled and fuzzed, it does not bring any coverage-increasing"
                            .to_string(),
                    ),
                    timestamp,
                };
                add_driver_check_record(record);
            }

            usable_drivers.push(program);
        }
    }

    stage_end("Naive driver generation loop", _t_gen);

    if usable_drivers.is_empty() {
        error!("no usable drivers were generated in naive experiment");
        return Err(eyre::eyre!(
            "no usable drivers were generated in naive experiment"
        ));
    }

    info!(
        "naive experiment generated {} total drivers, {} usable",
        error_stats.total_generated, usable_drivers.len()
    );

    let _t_run = stage_begin("Run naive drivers and collect dynamic info");
    instrumention_monitor.run_drivers_and_collect_dynamic_info(
        &usable_drivers,
        &executor,
        &deopt,
        NEW_DRIVER_FUZZ_TIME_OUT,
    );
    stage_end("Run naive drivers and collect dynamic info", _t_run);

    // Observer-based coverage
    let current_cov = observer.dump_global_states();
    info!("observer-based coverage after naive experiment: {:?}", current_cov);
    let (covered_branches, total_branches) =
        observer.get_global_branches().compute_branch_coverage();

    // Clang coverage (CodeCoverage)
    let program_ids: Vec<usize> = usable_drivers.iter().map(|p| p.id).collect();
    let mut line_cov: u64 = 0;
    let mut branch_cov: u64 = 0;
    let mut func_cov: u64 = 0;
    let mut total_lib_lines: u64 = 0;
    let mut total_lib_branches: u64 = 0;
    let mut total_lib_functions: u64 = 0;

    if let Ok(Some(cov)) = compute_library_coverage_from_seeds(&deopt, &executor, &program_ids) {
        let summary = cov.get_total_summary();
        total_lib_lines = summary.count_total_lines() as u64;
        total_lib_branches = summary.count_total_branches() as u64;
        total_lib_functions = summary.count_total_functions() as u64;
        line_cov = summary.count_covered_lines() as u64;
        branch_cov = summary.count_covered_branches() as u64;
        func_cov = summary.count_covered_functions() as u64;
    }

    // Persist summary
    // Allow overriding the default summary path via environment variable:
    //   NAIVE_PROMPT_EXP_SUMMARY_PATH=/abs/or/relative/path.json
    // If not set, fall back to `<misc_path>/naive_prompt_exp_summary.json`.
    let summary_path: PathBuf = std::env::var("NAIVE_PROMPT_EXP_SUMMARY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| misc_path.join("naive_prompt_exp_summary.json"));
    let summary_json = serde_json::json!({
        "drivers": {
            "usable_count": usable_drivers.len(),
            "total_generated": error_stats.total_generated,
        },
        "errors": {
            "success": error_stats.success,
            "syntax": error_stats.syntax,
            "link": error_stats.link,
            "hang": error_stats.hang,
            "fuzzer": error_stats.fuzzer,
            "execute": error_stats.execute,
            "coverage": error_stats.coverage,
        },
        "observer_coverage": {
            "covered_branches": covered_branches as u64,
            "total_branches": total_branches as u64,
        },
        "CodeCoverage": {
            "line_coverage": line_cov,
            "branch_coverage": branch_cov,
            "function_coverage": func_cov,
            "total_lines": total_lib_lines,
            "total_branches": total_lib_branches,
            "total_functions": total_lib_functions,
        },
    });

    std::fs::write(
        &summary_path,
        serde_json::to_string_pretty(&summary_json).unwrap(),
    )?;
    info!("save naive prompt experiment summary to {:?}", summary_path);

    stage_end("Naive prompt experiment main", _t_main);
    Ok(())
}


