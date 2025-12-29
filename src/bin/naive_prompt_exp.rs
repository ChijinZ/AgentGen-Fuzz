use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use async_openai::types::{ChatCompletionRequestMessage, CreateChatCompletionRequest, ResponseFormat};
use eyre::Result;
use log::{error, info, warn};
use serde::Deserialize;

use prompt_fuzz::config::{self, get_library_name};
use prompt_fuzz::deopt::utils::get_library_headers;
use prompt_fuzz::dynamic_analysis_helper::{
    extract_useful_error_message, validate_no_bad_string_escapes, MiscStorage, MyInstrumentationMonitor,
    NEW_DRIVER_FUZZ_TIME_OUT, BottleneckAndDriver, BottleneckFunction, DriverFromLLM,
    MAX_LLM_REQUEST_PAR_N,
};
use prompt_fuzz::execution::logger::{
    add_driver_check_record, get_driver_check_history, init_driver_check_history, DriverCheckCategory, DriverCheckRecord,
    ProgramError,
};
use prompt_fuzz::execution::{logger::init_gtl, Executor};
use prompt_fuzz::feedback::{clang_coverage::CodeCoverage, observer::Observer};
use prompt_fuzz::init_logger;
use prompt_fuzz::program::gadget::{dump_func_gadgets_tostr_with_limit, dump_func_gadgets_tostr, get_func_gadgets};
use prompt_fuzz::program::Program;
use prompt_fuzz::program::rand::random_sample;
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

// Shared wrappers for safe cross-task access (copied from refiner.rs)
struct SharedMut<'a, T> {
    ptr: *mut T,
    lock: Arc<Mutex<()>>,
    _marker: std::marker::PhantomData<&'a mut T>,
}
unsafe impl<'a, T> Send for SharedMut<'a, T> {}
unsafe impl<'a, T> Sync for SharedMut<'a, T> {}
impl<'a, T> SharedMut<'a, T> {
    fn new(ptr: *mut T, lock: Arc<Mutex<()>>) -> Self {
        Self {
            ptr,
            lock,
            _marker: std::marker::PhantomData,
        }
    }
    fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let _g = self.lock.lock().unwrap();
        let r = unsafe { &mut *self.ptr };
        f(r)
    }
}

// Shared wrapper with RwLock for better concurrency
struct SharedMutRw<'a, T> {
    ptr: *mut T,
    lock: Arc<RwLock<()>>,
    _marker: std::marker::PhantomData<&'a mut T>,
}
unsafe impl<'a, T> Send for SharedMutRw<'a, T> {}
unsafe impl<'a, T> Sync for SharedMutRw<'a, T> {}
impl<'a, T> SharedMutRw<'a, T> {
    fn new(ptr: *mut T, lock: Arc<RwLock<()>>) -> Self {
        Self {
            ptr,
            lock,
            _marker: std::marker::PhantomData,
        }
    }
    fn with_read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let _g = self.lock.read().unwrap();
        let r = unsafe { &*self.ptr };
        f(r)
    }
    fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let _g = self.lock.write().unwrap();
        let r = unsafe { &mut *self.ptr };
        f(r)
    }
}

struct SharedRef<'a, T> {
    ptr: *const T,
    _marker: std::marker::PhantomData<&'a T>,
}
unsafe impl<'a, T> Send for SharedRef<'a, T> {}
unsafe impl<'a, T> Sync for SharedRef<'a, T> {}
impl<'a, T> SharedRef<'a, T> {
    fn new(ptr: *const T) -> Self {
        Self {
            ptr,
            _marker: std::marker::PhantomData,
        }
    }
    fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let r = unsafe { &*self.ptr };
        f(r)
    }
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
    #[allow(dead_code)]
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

// Structures for API-based driver generation
#[derive(Debug, Deserialize, Clone)]
struct ApiPick {
    api_signature: String,
    reason: String,
}

fn truncate_to_token_limit(text: &str, max_tokens: usize) -> String {
    let tokens = text.split_whitespace();
    let mut result = String::new();
    let mut token_count = 0;

    for token in tokens {
        if token_count >= max_tokens {
            result.push_str("... [truncated]");
            break;
        }
        if !result.is_empty() {
            result.push(' ');
        }
        result.push_str(token);
        token_count += 1;
    }

    result
}

fn verbose_get_err_msg_and_program_from_check_failure_rw(
    program_error: ProgramError,
    program_id: usize,
    shared_deopt: &SharedMutRw<'_, Deopt>,
) -> (String, String) {
    let err_msg_str_all: String = match program_error {
        ProgramError::Syntax(err) => err,
        ProgramError::Link(err) => err,
        ProgramError::Hang(err) => err,
        ProgramError::Fuzzer(err) => err,
        ProgramError::Execute(err) => err,
        ProgramError::Coverage(err) => err,
    };
    let concise_err_msg: String = extract_useful_error_message(&err_msg_str_all)
        .unwrap_or_else(|| truncate_to_token_limit(&err_msg_str_all, 1000));
    let err_program_path: PathBuf =
        shared_deopt.with_read(|d| d.get_work_seed_by_id(program_id).unwrap());
    let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
    (concise_err_msg, err_program)
}

/// Generate drivers from given APIs (identical to refiner's generate_drivers_from_uncovered_apis)
/// The only difference is the input: we pass randomly selected APIs instead of uncovered ones
fn generate_drivers_from_uncovered_apis(
    uncovered_apis: Vec<&String>,
    deopt: &mut Deopt,
    instrumention_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
) -> Vec<BottleneckAndDriver> {
    let mut new_drivers: Vec<BottleneckAndDriver> = vec![];
    if uncovered_apis.is_empty() {
        warn!("no apis provided");
        return new_drivers;
    }

    let project_name = get_library_name();
    let full_api_list: String = dump_func_gadgets_tostr();
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::cmp::max(
            1,
            std::cmp::min(MAX_LLM_REQUEST_PAR_N, num_cpus::get()),
        ))
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    // Simply wrap APIs into ApiPick with a generic reason
    // Note: in refiner.rs, this list comes from coverage analysis; here it's randomly selected
    let selected_items: Vec<ApiPick> = uncovered_apis.iter().map(|api_sig| {
        ApiPick {
            api_signature: (*api_sig).clone(),
            reason: "Randomly selected API for naive driver generation".to_string(),
        }
    }).collect();

    info!(
        "selected {} APIs for generation: {:?}",
        selected_items.len(),
        selected_items
            .iter()
            .map(|s| s.api_signature.clone())
            .collect::<Vec<String>>()
    );

    // Per-API system prompt
    let per_api_system_prompt: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE2
        .replace("{project}", &project_name)
        .replace("{APIs}", &full_api_list);

    // Concurrency: pure parallel per-pick tasks (attempts+compile+coverage within)
    let llm_file_arc: Arc<Mutex<File>> = Arc::new(Mutex::new(llm_record_file.try_clone().unwrap()));

    let deopt_lock: Arc<RwLock<()>> = Arc::new(RwLock::new(()));
    let observer_lock: Arc<Mutex<()>> = Arc::new(Mutex::new(()));
    let shared_deopt: SharedMutRw<'_, Deopt> =
        SharedMutRw::new(deopt as *mut Deopt, Arc::clone(&deopt_lock));
    let shared_observer: SharedMut<'_, Observer> =
        SharedMut::new(observer as *mut Observer, Arc::clone(&observer_lock));
    let shared_exec: SharedRef<'_, Executor> = SharedRef::new(executor as *const Executor);
    let shared_monitor: SharedRef<'_, MyInstrumentationMonitor> =
        SharedRef::new(instrumention_monitor as *const MyInstrumentationMonitor);

    let results: Vec<BottleneckAndDriver> = rt.block_on(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_LLM_REQUEST_PAR_N));
        let mut join_set: tokio::task::JoinSet<Option<BottleneckAndDriver>> = tokio::task::JoinSet::new();

        for pick in selected_items.into_iter() {
            let permit = semaphore.clone();
            let per_api_system_prompt = per_api_system_prompt.clone();
            let project_name = project_name.clone();
            let llm_file_arc = Arc::clone(&llm_file_arc);
            let shared_deopt = SharedMutRw { ptr: shared_deopt.ptr, lock: Arc::clone(&shared_deopt.lock), _marker: std::marker::PhantomData };
            let shared_observer = SharedMut { ptr: shared_observer.ptr, lock: Arc::clone(&shared_observer.lock), _marker: std::marker::PhantomData };
            let shared_exec = SharedRef { ptr: shared_exec.ptr, _marker: std::marker::PhantomData };
            let shared_monitor = SharedRef { ptr: shared_monitor.ptr, _marker: std::marker::PhantomData };

            join_set.spawn(async move {
                let _p = permit.acquire_owned().await.unwrap();
                let mut last_err_msg: Option<String> = None;
                let mut last_err_program: Option<String> = None;
                let per_api_max_retry: usize = std::cmp::max(3, config::RETRY_N as usize);
                let mut attempts: usize = 0;

                while attempts < per_api_max_retry {
                    attempts += 1;
                    let mut user_prompt = format!(
                        "Generate a complete fuzz driver function `LLVMFuzzerTestOneInput` to exercise this single API from `{project}`:\n\n{api}\n\nReturn JSON only as {{\"driver\":\"...\",\"thought\":\"...\"}}.",
                        project = project_name,
                        api = pick.api_signature,
                    );
                    if let (Some(err_msg), Some(err_prog)) = (&last_err_msg, &last_err_program) {
                        let adjust = config::ADJUST_ERROR_GENERATION_TEMPLATE
                            .replace("{bottleneck_function_signature}", &pick.api_signature)
                            .replace("{error_message}", err_msg)
                            .replace("{error_program}", err_prog);
                        user_prompt = format!("{}\n{}", user_prompt, adjust);
                    }

                    let req = match request::create_chat_request_with_model(
                        config::get_model_for_api_gen(),
                        vec![
                            ChatCompletionRequestMessage::System(per_api_system_prompt.clone().into()),
                            ChatCompletionRequestMessage::User(user_prompt.clone().into()),
                        ],
                        None,
                        Some(ResponseFormat::JsonObject),
                    ) {
                        Ok(v) => v,
                        Err(e) => { error!("failed to create per-api request: {:?}", e); continue; }
                    };
                    {
                        let mut file = llm_file_arc.lock().unwrap();
                        let _ = writeln!(
                            &mut *file,
                            "[{}]per-api driver request for {}:\nsystem:\n{}\nuser:\n{}",
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                            pick.api_signature,
                            per_api_system_prompt,
                            user_prompt
                        );
                    }

                    let resp = request::get_chat_response(req).await;
                    let resp = match resp {
                        Ok(v) => v,
                        Err(e) => { error!("failed to get per-api response: {:?}", e); continue; }
                    };
                    let response: String = resp.choices[0].message.content.clone().unwrap_or_default();
                    {
                        let mut file = llm_file_arc.lock().unwrap();
                        let _ = writeln!(
                            &mut *file,
                            "[{}]per-api driver response for {}:\n{}",
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                            pick.api_signature,
                            response
                        );
                    }
                    let driver_from_llm = match serde_json::from_str::<DriverFromLLM>(&response) {
                        Ok(v) => v,
                        Err(e) => { warn!("parse driver_from_llm failed: {:?}, raw: {}", e, response); continue; }
                    };
                    let raw_code: String = request::openai::strip_code_wrapper(&driver_from_llm.driver);
                    if let Err(e) = validate_no_bad_string_escapes(&raw_code) {
                        warn!("rejecting per-api LLM driver due to bad escapes: {}", e);
                        last_err_program = Some(raw_code);
                        last_err_msg = Some(format!("{}", e));
                        continue;
                    }
                    let mut program: Program = Program::new(&raw_code);
                    program.id = shared_deopt.with_mut(|d| d.inc_seed_id());
                    
                    // Step 1: check_program with read lock (can run in parallel)
                    let deopt_cloned = shared_deopt.with_read(|d| d.clone());
                    let has_err: Option<ProgramError> = shared_exec.with(|e| check_program_with_tracking(&program, &deopt_cloned, e));
                    
                    // Step 2: save_program with write lock (fast, needs exclusive access)
                    let check_res: std::result::Result<(), ProgramError> = shared_deopt.with_mut(|d| save_program(&program, has_err, d));
                    
                    if let Err(err) = check_res {
                        let (msg, prog) = verbose_get_err_msg_and_program_from_check_failure_rw(err, program.id, &shared_deopt);
                        last_err_msg = Some(msg);
                        last_err_program = Some(prog);
                        continue;
                    }

                    let has_new_cov: bool = shared_deopt.with_mut(|d| shared_observer.with_mut(|o| update_observer_and_queue_and_its_quality(&mut program, d, o)));
                    if !has_new_cov {
                        // Track "coverage not increased" error
                        let timestamp = chrono::Utc::now().to_rfc3339();
                        let record = DriverCheckRecord {
                            program_id: program.id,
                            category: DriverCheckCategory::CoverageNotIncreasedError,
                            error_message: Some("Driver compiled and ran but did not bring new coverage".to_string()),
                            timestamp,
                        };
                        add_driver_check_record(record);
                        last_err_program = Some(raw_code);
                        last_err_msg = Some("Driver compiled and ran but did not bring new coverage".to_string());
                        continue;
                    }

                    let (chosen_func_index, chosen_func) = shared_monitor.with(|m| {
                        let static_info = m.static_info.lock().unwrap();
                        let mut chosen_func_index: Option<usize> = None;
                        let mut chosen_func = prompt_fuzz::dynamic_analysis_helper::InstrumentedFunction::default();
                        if let Some((idx, func)) = static_info
                            .funcs
                            .iter()
                            .enumerate()
                            .find(|(_, f)| f.signature == pick.api_signature)
                        {
                            chosen_func_index = Some(idx);
                            chosen_func = func.clone();
                        }
                        (chosen_func_index, chosen_func)
                    });

                    let bottleneck = BottleneckFunction {
                        function: chosen_func,
                        most_relevant_driver_id: program.id,
                        most_relevant_api_id: chosen_func_index.unwrap_or(0),
                        most_relevant_caller_id: chosen_func_index.unwrap_or(0),
                        most_relevant_path: Vec::new(),
                        number_of_uncover_jumps_along_the_path: 0,
                        number_of_lines_this_func_will_increase: 0,
                        thought_of_cover_it: Some(pick.reason.clone()),
                        distance_to_main_entry: 0,
                        path_from_main_entry: None,
                        function_source_code: None,
                    };

                    info!("generated driver for {} with new coverage", pick.api_signature);
                    return Some(BottleneckAndDriver { bottleneck_function: bottleneck, driver_id: program.id, thought: driver_from_llm.thought });
                }

                None
            });
        }

        let mut collected: Vec<BottleneckAndDriver> = vec![];
        while let Some(res) = join_set.join_next().await {
            match res { Ok(Some(b)) => collected.push(b), _ => {} }
        }
        collected
    });

    new_drivers.extend(results);

    new_drivers
}

/// JSON format for naive batch driver generation: { "drivers": ["...", "...", ...] }
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct NaiveDriverBatch {
    drivers: Vec<String>,
}

/// JSON format for single driver refinement: { "driver": "...", "thought": "..." }
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct RefinedDriver {
    driver: String,
    #[allow(dead_code)]
    thought: Option<String>,
}

/// Maximum number of refinement iterations for a single failed driver
#[allow(dead_code)]
const MAX_NAIVE_REFINE_ITERATION: u64 = 3;

/// Attempt to refine a failed naive driver using the LLM with error feedback.
#[allow(dead_code)]
async fn refine_naive_driver(
    project_name: &str,
    error_program: &str,
    error_message: &str,
    llm_record_file: Arc<Mutex<File>>,
) -> eyre::Result<String> {
    let all_headers = get_library_headers(&Deopt::new(project_name.to_string())?)?;
    let api_list: String = dump_func_gadgets_tostr_with_limit(Some(20));
    
    let system_prompt = format!(
        "You are an expert fuzzing engineer. You fix C/C++ fuzz drivers for project `{project}`.\n\
         - Avoid numeric escape sequences in string literals: do not use sequences like \\0, \\1, \\12, \\x or \\123; \
         if you need a zero byte, write it as \\x00 instead.\n\
Return a single JSON object only, in the form {{\"driver\":\"fixed_driver_code\",\"thought\":\"explanation\"}}.\n\
Do not include any natural language explanation outside the JSON.",
        project = project_name
    );

    let user_prompt = config::ADJUST_ERROR_GENERATION_TEMPLATE
        .replace("{bottleneck_function_signature}", &format!("fuzz driver for {}", project_name))
        .replace("{error_program}", error_program)
        .replace("{error_message}", error_message);

    let context_info = format!(
        "\n\nAdditional context:\n\
         - Available headers:\n{headers}\n\
         - Available APIs:\n{apis}\n\
         - The driver must implement `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)`.",
        headers = all_headers.join("\n"),
        apis = api_list,
    );

    let full_user_prompt = format!("{}{}", user_prompt, context_info);

    let system_msg = ChatCompletionRequestMessage::System(system_prompt.into());
    let user_msg = ChatCompletionRequestMessage::User(full_user_prompt.clone().into());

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
            "[{}]naive driver refinement request:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            full_user_prompt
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
            "[{}]naive driver refinement response:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            content
        );
    }

    let refined: RefinedDriver = serde_json::from_str(&content).map_err(|e| {
        eyre::eyre!(
            "failed to parse RefinedDriver: {:?}, raw: {}",
            e,
            content
        )
    })?;

    Ok(refined.driver)
}

/// Generate a batch of naive drivers (aiming for 10 different drivers per call).
#[allow(dead_code)]
async fn generate_naive_drivers_batch(
    project_name: &str,
    llm_record_file: Arc<Mutex<File>>,
) -> eyre::Result<Vec<String>> {
    let all_headers = get_library_headers(&Deopt::new(project_name.to_string())?)?;
    // Use a smaller random sample of APIs for naive prompts
    const MAX_APIS_FOR_NAIVE_PROMPT: usize = 20;
    let api_list: String = dump_func_gadgets_tostr_with_limit(Some(MAX_APIS_FOR_NAIVE_PROMPT));
    let system_prompt = format!(
        "You are an expert fuzzing engineer. You generate minimal C/C++ fuzz drivers for project `{project}`.\n\
         Use the provided library headers to include the right headers and call into the library.
         - Avoid numeric escape sequences in string literals: do not use sequences like \\0, \\1, \\12, \\x or \\123; 
         if you need a zero byte, write it as \\x00 instead.\n\
Return a single JSON object only, in the form {{\"drivers\":[\"driver1_code\",\"driver2_code\",...]}}.\n\
Do not include any natural language explanation, comments, or extra fields.",
        project = project_name
    );
    let user_prompt = format!(
        "Generate a complete fuzz driver implementing `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)` \
for the library `{project}`.\n\
The driver should:\n\
- Include the necessary headers from the following list:\n{headers}\n\
- Parse the input bytes and call one or more library APIs in interesting ways.\n\
- Use the following exact API list to call library functions:\n{apis}\n\
Generate 1 or 2 fuzz drivers in one response. Each driver must:\n\
- Be valid, compilable C or C++ code.\n\
- Implement `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)`.\n\
- Avoid numeric escape sequences in string literals: do not use sequences like \\0, \\1, \\12 or \\123; if you need a zero byte, write it as \\x00 instead.\n\
Return a single JSON object only, in the form {{\"drivers\":[\"driver1_code\",\"driver2_code\",...]}}.\n\
Do not include any natural language explanation, comments, or extra fields.",
        project = project_name,
        headers = all_headers.join("\n"),
        apis = api_list,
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

    let mut usable_drivers: Vec<Program> = Vec::new();
    let mut all_selected_apis: HashSet<String> = HashSet::new();  // Track already tried APIs

    let _t_gen = stage_begin("API-based naive driver generation");

    // Get all available APIs from the library
    let all_gadgets = get_func_gadgets();
    info!("Total APIs available: {}", all_gadgets.len());

    // Keep generating until we have 20 usable drivers
    while usable_drivers.len() < 20 {
        info!(
            "Current usable drivers: {}/20, generating more...",
            usable_drivers.len()
        );

        // Randomly select APIs (target: generate enough to reach 20 total drivers)
        // NOTE: The key difference from refiner.rs is HERE - we randomly select APIs
        // instead of filtering for uncovered ones based on observer.get_api_covered_status()
        let num_apis_to_select = std::cmp::min(
            20 - usable_drivers.len() + 5,  // Generate a few extra to account for failures
            all_gadgets.len()
        );
        
        // Filter out already tried APIs and randomly select from remaining ones
        let available_gadgets: Vec<&_> = all_gadgets
            .iter()
            .filter(|g| !all_selected_apis.contains(&g.gen_signature()))
            .collect();
        
        if available_gadgets.is_empty() {
            warn!(
                "No more APIs to try, stopping with {} usable drivers",
                usable_drivers.len()
            );
            break;
        }
        
        let selected_gadgets = random_sample(
            &available_gadgets,
            std::cmp::min(num_apis_to_select, available_gadgets.len())
        );
        
        // Convert selected gadgets to API signatures for the generation function
        let random_api_sigs: Vec<String> = selected_gadgets
            .iter()
            .map(|g| g.gen_signature())
            .collect();
        
        // Mark these APIs as tried
        for sig in &random_api_sigs {
            all_selected_apis.insert(sig.clone());
        }
        
        let random_api_refs: Vec<&String> = random_api_sigs.iter().collect();

        info!(
            "Randomly selected {} APIs for driver generation (total tried: {})",
            random_api_refs.len(),
            all_selected_apis.len()
        );

        // Call the same generation function as refiner.rs, but with randomly selected APIs
        let api_based_drivers: Vec<BottleneckAndDriver> = generate_drivers_from_uncovered_apis(
            random_api_refs,
            &mut deopt,
            &instrumention_monitor,
            &executor,
            &mut observer,
            &mut llm_record_file.try_clone().unwrap(),
        );

        info!(
            "API-based generation batch produced {} drivers with new coverage",
            api_based_drivers.len()
        );

        // Extract usable programs from BottleneckAndDriver results
        for bottleneck_driver in api_based_drivers {
            if usable_drivers.len() >= 20 {
                break;
            }
            
            let driver_id = bottleneck_driver.driver_id;
            
            // Load the program that was generated and saved
            let program_path = match deopt.get_work_seed_by_id(driver_id) {
                Ok(p) => p,
                Err(e) => {
                    error!("failed to get program path for driver id {}: {:?}", driver_id, e);
                    continue;
                }
            };

            let program = match Program::load_from_path(&program_path) {
                Ok(p) => p,
                Err(e) => {
                    error!("failed to load program from {:?}: {:?}", program_path, e);
                    continue;
                }
            };

            usable_drivers.push(program);
            info!("Added driver {} to usable drivers (total: {})", driver_id, usable_drivers.len());
        }
    }

    stage_end("API-based naive driver generation", _t_gen);

    // Export and print LLM driver check history
    let driver_history = get_driver_check_history();
    let driver_history_path: PathBuf = misc_path.join("naive_llm_driver_check_history.json");
    let driver_history_json = driver_history.export_to_json_string()?;
    std::fs::write(&driver_history_path, &driver_history_json)?;
    info!("save LLM driver check history to {:?}", driver_history_path);
    
    // Print summary to console and log
    info!("===== LLM Driver Check Summary =====");
    driver_history.print_summary();
    info!("====================================");

    if usable_drivers.is_empty() {
        error!("no usable drivers were generated in naive experiment");
        return Err(eyre::eyre!(
            "no usable drivers were generated in naive experiment"
        ));
    }

    info!(
        "API-based naive experiment generated {} usable drivers",
        usable_drivers.len()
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
            "generation_method": "api_based_random_selection",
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


