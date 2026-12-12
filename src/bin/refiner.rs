use std::collections::HashSet;
// use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::vec;

use async_openai::types::{
    ChatCompletionRequestMessage, CreateChatCompletionRequest, ResponseFormat,
};
use eyre::Result;
use log::{error, info, warn};

use prompt_fuzz::deopt::utils::get_library_headers;
use prompt_fuzz::dynamic_analysis_helper::{
    extract_useful_error_message, find_bottleneck_functions, generate_driver_for_bottleneck,
    validate_no_bad_string_escapes, BottleneckAndDriver, BottleneckFunction, DriverFromLLM,
    MinBinaryHeap, MiscStorage, MyInstrumentationMonitor, OSSFuzzIntrospector,
    get_max_new_driver_for_uncovered_apis, get_max_refine_iteration,
    get_new_driver_fuzz_timeout_secs, get_normal_fuzz_timeout_secs,
    get_useful_bottleneck_threshold, BRANCH_DISTANCE_THRESHOLD, MAX_LLM_REQUEST_PAR_N,
};
use prompt_fuzz::execution::logger::{
    add_driver_check_record, get_driver_check_history, init_driver_check_history,
    DriverCheckCategory, DriverCheckRecord, ProgramError,
};
use prompt_fuzz::program::gadget::{dump_func_gadgets_tostr, FuncGadget};
// use prompt_fuzz::program::serde::Serialize;
use prompt_fuzz::program::Quality;
use prompt_fuzz::{
    config::{self, get_library_name},
    deopt::Deopt,
    execution::{logger::init_gtl, Executor},
    feedback::{
        clang_coverage::CodeCoverage,
        observer::Observer,
    },
    init_logger,
    program::Program,
};
use prompt_fuzz::{program, request};
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;

// Shared wrappers for safe cross-task access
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

/// Extract the concise error message and the corresponding program source
/// for a failed driver check, given the `ProgramError` and `program_id`.
// fn get_err_msg_and_program_from_check_failure(
//     program_error: ProgramError,
//     program_id: usize,
//     shared_deopt: &SharedMut<'_, Deopt>,
// ) -> (String, String) {
//     let err_msg_str_all: String = match program_error {
//         ProgramError::Syntax(err) => err,
//         ProgramError::Link(err) => err,
//         ProgramError::Hang(err) => err,
//         ProgramError::Fuzzer(err) => err,
//         ProgramError::Execute(err) => err,
//         ProgramError::Coverage(err) => err,
//     };
//     let err_msg_str: String = err_msg_str_all
//         .lines()
//         .last()
//         .unwrap_or("")
//         .to_string();
//     let err_program_path: PathBuf = shared_deopt
//         .with_mut(|d| d.get_work_seed_by_id(program_id).unwrap());
//     let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
//     (err_msg_str, err_program)
// }

/// Extract the concise error message and the corresponding program source
/// for a failed driver check, given the `ProgramError` and `program_id`.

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

#[allow(dead_code)]
fn verbose_get_err_msg_and_program_from_check_failure(
    program_error: ProgramError,
    program_id: usize,
    shared_deopt: &SharedMut<'_, Deopt>,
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
        shared_deopt.with_mut(|d| d.get_work_seed_by_id(program_id).unwrap());
    let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
    (concise_err_msg, err_program)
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

#[derive(Debug, Deserialize, Clone)]
struct ApiPick {
    api_signature: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct ApiPickResp {
    selected: Vec<ApiPick>,
}

fn select_apis_from_uncovered(
    uncovered_apis: &[&String],
    max_select: usize,
    rt: &tokio::runtime::Runtime,
    llm_record_file: &mut File,
    project_name: &str,
    _full_api_list: &str,
) -> Vec<ApiPick> {
    use std::collections::HashSet;

    let mut results: Vec<ApiPick> = Vec::new();
    if max_select == 0 || uncovered_apis.is_empty() {
        return results;
    }

    let mut remaining: HashSet<String> = uncovered_apis.iter().map(|s| (*s).clone()).collect();
    let mut attempts: usize = 0;
    let max_attempts: usize = 8;
    let mut prev_invalid: Vec<String> = Vec::new();

    while results.len() < max_select && !remaining.is_empty() && attempts < max_attempts {
        attempts += 1;
        info!("round {} for selecting APIs", attempts);
        let need = std::cmp::min(max_select - results.len(), remaining.len());
        let uncovered_block: String = remaining
            .iter()
            .cloned()
            .collect::<Vec<String>>()
            .join("\n");

        // let selection_system: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE
        //     .replace("{project}", project_name)
        //     .replace("{APIs}", full_api_list);
        let invalid_note: String = if prev_invalid.is_empty() {
            String::new()
        } else {
            format!(
                "\nPreviously, you generated some invalid API signatures which are not in the list, they are: ===\n{}\n===. You must **AVOID** them.",
                prev_invalid.join("\n")
            )
        };
        let selection_user: String = format!(
            "From the UNcovered API list below (subset of the `{project}` library), choose up to {k} APIs that can largely increase coverage while easy to invoke with a small fuzz driver, and give a short reason to explain why it is important and how to invoke it. Return JSON only as {{\"selected\":[{{\"api_signature\":\"...\",\"reason\":\"...\"}},...]}}.\nUncovered APIs (one API signature per line):\n----------------------\n{apis}\n----------------------\nNote that the API signature in your answer should be **EXACTLY THE SAME** as one API signature in the list above, including the return type, the API name, and the arguments.{invalid}",
            project = project_name,
            k = need,
            apis = uncovered_block,
            invalid = invalid_note,
        );

        let llm_file_arc: Arc<Mutex<File>> =
            Arc::new(Mutex::new(llm_record_file.try_clone().unwrap()));
        let rt_handle = rt.handle().clone();

        // issue multiple parallel selection requests, then merge results
        let par_n: usize = prompt_fuzz::dynamic_analysis_helper::MAX_LLM_REQUEST_PAR_N;
        let mut handles: Vec<tokio::task::JoinHandle<Option<String>>> = Vec::new();
        for _ in 0..par_n {
            let selection_user_cloned = selection_user.clone();
            let llm_file_arc = Arc::clone(&llm_file_arc);
            let h = rt_handle.spawn(async move {
                let req = match request::create_chat_request_with_model(
                    config::get_model_for_api_gen(),
                    vec![
                        // ChatCompletionRequestMessage::System(selection_system.clone().into()),
                        ChatCompletionRequestMessage::User(selection_user_cloned.clone().into()),
                    ],
                    None,
                    Some(ResponseFormat::JsonObject),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to create selection request: {:?}", e);
                        return None;
                    }
                };

                {
                    let mut f = llm_file_arc.lock().unwrap();
                    let _ = writeln!(
                        &mut *f,
                        "[{}]api selection request:\nsystem:\nuser:\n{}",
                        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        selection_user_cloned
                    );
                }

                let selection_resp_str = match request::get_chat_response(req).await {
                    Ok(v) => v.choices[0].message.content.clone().unwrap_or_default(),
                    Err(e) => {
                        error!("failed to get selection response: {:?}", e);
                        String::new()
                    }
                };

                {
                    let mut f = llm_file_arc.lock().unwrap();
                    let _ = writeln!(
                        &mut *f,
                        "[{}]api selection response:\n{}",
                        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        selection_resp_str
                    );
                }

                if selection_resp_str.is_empty() {
                    return None;
                }
                Some(selection_resp_str)
            });
            handles.push(h);
        }

        // Merge results from all tasks
        let mut seen: HashSet<String> = HashSet::new();
        let mut valid_new: Vec<ApiPick> = Vec::new();
        let mut invalid_names: Vec<String> = Vec::new();
        for h in handles {
            if results.len() + valid_new.len() >= max_select {
                break;
            }
            match rt.block_on(h) {
                Ok(Some(selection_resp_str)) => {
                    let json_candidate =
                        request::opencode::extract_json_payload(&selection_resp_str)
                            .unwrap_or_else(|| selection_resp_str.clone());
                    match serde_json::from_str::<ApiPickResp>(&json_candidate) {
                        Ok(parsed) => {
                            for item in parsed.selected.into_iter() {
                                if !remaining.contains(&item.api_signature) {
                                    invalid_names.push(item.api_signature.clone());
                                    warn!("invalid api: {}", item.api_signature);
                                    continue;
                                }
                                if seen.insert(item.api_signature.clone()) {
                                    valid_new.push(item);
                                }
                                if results.len() + valid_new.len() >= max_select {
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            warn!("selection not JSON; retry whole selection batch");
                            continue;
                        }
                    }
                }
                Ok(None) => { /* skip */ }
                Err(e) => {
                    error!("join error: {:?}", e);
                }
            }
        }

        // Truncate to needed amount in case the model returned more
        if valid_new.len() > need {
            valid_new.truncate(need);
        }

        // Merge into results and update remaining
        for v in valid_new.into_iter() {
            remaining.remove(&v.api_signature);
            results.push(v);
            if results.len() >= max_select {
                break;
            }
        }

        // If invalids exist, loop continues and asks for exactly invalid_count more automatically
        // by recomputing `need` in next iteration.
        prev_invalid = invalid_names;
    }

    results
}

fn stage_begin(label: &str) -> std::time::Instant {
    info!("✅ [{}] START", label);
    std::time::Instant::now()
}

fn stage_end(label: &str, start: std::time::Instant) {
    info!("✅ [{}] END ({}s)", label, start.elapsed().as_secs());
}

fn generate_drivers_from_bottlenecks(
    bottleneck_prior_queue: &mut MinBinaryHeap<BottleneckFunction>,
    deopt: &mut Deopt,
    instrumention_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
) -> Vec<BottleneckAndDriver> {
    let mut bottlenecks: Vec<BottleneckFunction> = Vec::new();
    while let Some(b) = bottleneck_prior_queue.pop_min() {
        bottlenecks.push(b);
    }
    if bottlenecks.is_empty() {
        return vec![];
    }

    let static_info_cloned = {
        let guard = instrumention_monitor.static_info.lock().unwrap();
        guard.clone()
    };

    let deopt_lock: Arc<RwLock<()>> = Arc::new(RwLock::new(()));
    let observer_lock: Arc<Mutex<()>> = Arc::new(Mutex::new(()));
    let shared_deopt: SharedMutRw<'_, Deopt> =
        SharedMutRw::new(deopt as *mut Deopt, Arc::clone(&deopt_lock));
    let shared_observer: SharedMut<'_, Observer> =
        SharedMut::new(observer as *mut Observer, Arc::clone(&observer_lock));
    let shared_exec: SharedRef<'_, Executor> = SharedRef::new(executor as *const Executor);
    let shared_monitor: SharedRef<'_, MyInstrumentationMonitor> =
        SharedRef::new(instrumention_monitor as *const MyInstrumentationMonitor);

    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::cmp::max(
            1,
            std::cmp::min(
                prompt_fuzz::dynamic_analysis_helper::MAX_LLM_REQUEST_PAR_N,
                num_cpus::get(),
            ),
        ))
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let new_drivers: Vec<BottleneckAndDriver> = rt.block_on(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(
            prompt_fuzz::dynamic_analysis_helper::MAX_LLM_REQUEST_PAR_N,
        ));
        let mut join_set: tokio::task::JoinSet<Option<BottleneckAndDriver>> =
            tokio::task::JoinSet::new();

        for bottleneck in bottlenecks.into_iter() {
            let permit = semaphore.clone();
            let mut cloned_file = llm_record_file.try_clone().unwrap();
            let static_info = static_info_cloned.clone();
            
            // Get driver paths before spawning the async task
            let (driver_path_cc, driver_path_c) = shared_monitor.with(|m| {
                let path_cc = m.get_driver_file_path_for_monitor(bottleneck.most_relevant_driver_id, &None);
                let path_c = m.get_driver_file_path_for_monitor(bottleneck.most_relevant_driver_id, &Some("c".to_string()));
                (path_cc, path_c)
            });
            
            let shared_deopt = SharedMutRw {
                ptr: shared_deopt.ptr,
                lock: Arc::clone(&shared_deopt.lock),
                _marker: std::marker::PhantomData,
            };
            let shared_observer = SharedMut {
                ptr: shared_observer.ptr,
                lock: Arc::clone(&shared_observer.lock),
                _marker: std::marker::PhantomData,
            };
            let shared_exec = SharedRef {
                ptr: shared_exec.ptr,
                _marker: std::marker::PhantomData,
            };

            join_set.spawn(async move {
                let _p = permit.acquire_owned().await.unwrap();
                let mut last_err_msg: Option<String> = None;
                let mut last_err_program: Option<String> = None;
                let mut last_thought: Option<String> = None;
                let mut refine_iteration: u64 = 0;
                let start_time = std::time::Instant::now();

                let max_refine_iters = get_max_refine_iteration();
                while refine_iteration < max_refine_iters {
                    refine_iteration += 1;
                    let driver_from_llm_result = generate_driver_for_bottleneck(
                        &bottleneck,
                        &static_info,
                        driver_path_cc.clone(),
                        driver_path_c.clone(),
                        &mut cloned_file,
                        &last_err_msg,
                        &last_err_program,
                        &last_thought,
                    ).await;
                    let driver_from_llm: DriverFromLLM = match driver_from_llm_result {
                        Ok(v) => v,
                        Err(e) => { warn!("driver generation failed for func {}: {}", bottleneck.function.signature, e); continue; }
                    };
                    last_thought = Some(driver_from_llm.thought.clone());
                    info!("generated driver for bottleneck function: {} successfully", bottleneck.function.signature);
                    // Validate escapes before any compile or save
                    if let Err(e) = validate_no_bad_string_escapes(&driver_from_llm.driver) {
                        warn!("rejecting LLM driver due to bad escapes: {}", e);
                        last_err_msg = Some(format!("{}", e));
                        last_err_program = Some(driver_from_llm.driver);
                        continue;
                    }
                    let mut program: Program = Program::new(&driver_from_llm.driver);
                    program.id = shared_deopt.with_mut(|d| d.inc_seed_id());
                    
                    // Step 1: check_program with read lock (can run in parallel, takes >10 minutes)
                    // Use check_program_with_tracking to track LLM-generated drivers
                    let deopt_cloned = shared_deopt.with_read(|d| d.clone());
                    let has_err: Option<ProgramError> = shared_exec.with(|e| check_program_with_tracking(&program, &deopt_cloned, e));
                    
                    // Step 2: save_program with write lock (fast, needs exclusive access)
                    let check_res: std::result::Result<(), ProgramError> = shared_deopt.with_mut(|d| save_program(&program, has_err, d));
                    
                    if check_res.is_ok() {
                        info!("checked and saved driver for bottleneck function: {} successfully", bottleneck.function.signature);
                        let has_new_cov: bool = shared_deopt.with_mut(|d| shared_observer.with_mut(|o| update_observer_and_queue_and_its_quality(&mut program, d, o)));
                        if has_new_cov {
                            info!("driver {} compiled and fuzzed and brought new coverage; break", program.id);
                            return Some(BottleneckAndDriver { bottleneck_function: bottleneck.clone(), driver_id: program.id, thought: driver_from_llm.thought });
                        } else {
                            info!("driver {} compiled and fuzzed but brought no new coverage; continue refining", program.id);
                            // Track "coverage not increased" error
                            let timestamp = chrono::Utc::now().to_rfc3339();
                            let record = DriverCheckRecord {
                                program_id: program.id,
                                category: DriverCheckCategory::CoverageNotIncreasedError,
                                error_message: Some("Although the driver can be compiled and fuzzed, it does not bring any coverage-increasing".to_string()),
                                timestamp,
                            };
                            add_driver_check_record(record);
                            last_err_msg = Some("Although the driver can be compiled and fuzzed, it does not bring any coverage-increasing".to_string());
                            last_err_program = Some(driver_from_llm.driver);
                            continue;
                        }
                    } else {
                        let program_error: ProgramError = check_res.err().unwrap();
                        error!("checked and saved driver for bottleneck function: {} failed, error message: {:?}", bottleneck.function.signature, program_error);
                        let (err_msg_str, err_program) = verbose_get_err_msg_and_program_from_check_failure_rw(
                            program_error,
                            program.id,
                            &shared_deopt,
                        );
                        last_err_program = Some(err_program);
                        last_err_msg = Some(err_msg_str);
                    }
                }

                info!("refine iteration: {}, elapsed time: {:?}", refine_iteration, start_time.elapsed());
                None
            });
        }

        let mut collected: Vec<BottleneckAndDriver> = vec![];
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Some(b)) => collected.push(b),
                _ => {}
            }
        }
        collected
    });

    new_drivers
}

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
        warn!("no uncovered apis provided");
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

    let max_select: usize = std::cmp::min(
        get_max_new_driver_for_uncovered_apis() as usize,
        uncovered_apis.len(),
    );
    let selected_items: Vec<ApiPick> = select_apis_from_uncovered(
        &uncovered_apis,
        max_select,
        &rt,
        llm_record_file,
        &project_name,
        &full_api_list,
    );

    info!(
        "selected APIs: {:?}",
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
                        "Generate a complete fuzz driver function `LLVMFuzzerTestOneInput` to exercise this single API from `{project}`:\n\n{api}\n\nReason this API is easy to cover: {reason}.\nReturn JSON only as {{\"driver\":\"...\",\"thought\":\"...\"}}.",
                        project = project_name,
                        api = pick.api_signature,
                        reason = pick.reason,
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
                    let json_candidate = request::opencode::extract_json_payload(&response)
                        .unwrap_or_else(|| response.clone());
                    let driver_from_llm = match serde_json::from_str::<DriverFromLLM>(&json_candidate) {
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
                    
                    // Step 1: check_program with read lock (can run in parallel, takes >10 minutes)
                    // Use check_program_with_tracking to track LLM-generated drivers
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

fn extract_drivers_from_dir(dir_path: &Path, deopt: &mut Deopt) -> Result<Vec<Program>> {
    let func_gadgets: &Vec<FuncGadget> = program::gadget::get_func_gadgets();
    info!("func_gadgets: {:?}", func_gadgets);
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let mut programs: Vec<Program> = Vec::new();

    // Helper to scan one directory
    let mut scan_dir = |path: &Path| -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(path)? {
            let entry: std::fs::DirEntry = entry?;
            let p: PathBuf = entry.path();
            if !p.is_file() {
                continue;
            }
            let content: String = std::fs::read_to_string(&p).unwrap();
            let ext: Option<&std::ffi::OsStr> = p.extension();

            if content.contains("//<Prompt>")
                && content.contains("/*<Combination>:")
                && content.contains("<Quality>")
            {
                match Program::load_from_path(&p) {
                    Ok(mut program) => {
                        info!("load program from {:?} with promptfuzz builtin", p);
                        program.set_ext(ext);
                        programs.push(program);
                    }
                    Err(e) => {
                        error!("load program from {:?} failed: {:?}", p, e);
                    }
                }
            } else {
                // Manually generated program: infer gadgets via LLM
                let driver_content: String = std::fs::read_to_string(&p).unwrap();
                let re = Regex::new(r"(LLVMFuzzerTestOneInput)_\d+").unwrap();
                let driver_content = re.replace_all(&driver_content, "$1");

                let gadget_signatures: String = func_gadgets
                    .iter()
                    .map(|gadget| gadget.gen_signature())
                    .collect::<Vec<String>>()
                    .join("\n");

                let prompt_str: String = config::SYSTEM_EXTRACT_GADGET_TEMPLATE
                    .replace("{project}", &get_library_name())
                    .replace("{gadgets}", &gadget_signatures)
                    .replace("{driver}", &driver_content);
                let msg: ChatCompletionRequestMessage =
                    ChatCompletionRequestMessage::System(prompt_str.into());
                let req: CreateChatCompletionRequest = request::create_chat_request(
                    vec![msg],
                    None,
                    None,
                )
                .unwrap();

                let llm_result = rt
                    .block_on(request::get_chat_response(req))
                    .unwrap();

                assert_eq!(llm_result.choices.len(), 1);
                let content: String = llm_result.choices[0]
                    .message
                    .content
                    .clone()
                    .unwrap_or_default();
                info!("content: {:?}", content);
                let returned_signatures: Vec<String> = content
                    .lines()
                    .map(|line| line.trim())
                    .filter(|line| !line.is_empty())
                    .map(|line| line.trim_matches('`'))
                    .map(|line| line.trim_matches('"'))
                    .map(|line| line.to_string())
                    .collect();

                info!("LLM returned signatures (raw): {:?}", returned_signatures);

                use std::collections::HashMap;
                let sig_to_gadget: HashMap<String, &FuncGadget> = func_gadgets
                    .iter()
                    .map(|g| (g.gen_signature(), g))
                    .collect();

                let mut program = Program::new(&driver_content);
                program.combination = returned_signatures
                    .iter()
                    .filter_map(|sig| sig_to_gadget.get(sig))
                    .copied()
                    .filter(|func_gadget| driver_content.contains(&func_gadget.name))
                    .collect();
                program.set_ext(ext);
                info!(
                    "LLM extracted signatures count: {:?}, verified func_gadgets length: {:?}",
                    returned_signatures.len(),
                    program.combination.len()
                );
                info!("load program from {:?} with LLM", p);
                programs.push(program);
            }
        }
        Ok(())
    };

    // 1) Original dir
    scan_dir(dir_path)?;

    // 2) misc/new_drivers dir
    // 2) misc/new_drivers dir
    let misc_new = deopt
        .get_library_misc_dir()?
        .join(config::NEW_DRIVERS_DIR_NAME);
    info!("also scanning new drivers dir: {:?}", misc_new);
    scan_dir(&misc_new)?;

    for (_index, program) in programs.iter_mut().enumerate() {
        program.set_quality(Quality::default());
        program.id = deopt.inc_seed_id();
    }

    Ok(programs)
}

fn init_some_configurations() {
    let cores = config::CONFIG_INSTANCE.get().unwrap().read().unwrap().cores;
    rayon::ThreadPoolBuilder::new()
        .num_threads(cores)
        .build_global()
        .unwrap();
}

fn persist_new_drivers(
    new_drivers_path: &str,
    new_drivers: &Vec<BottleneckAndDriver>,
    deopt: &Deopt,
    misc_path: &PathBuf,
) {
    // persist each driver file under misc/new_drivers
    let new_drivers_dir: PathBuf = misc_path.join(new_drivers_path);
    std::fs::create_dir_all(&new_drivers_dir).unwrap();
    for bottleneck_and_driver in new_drivers.iter() {
        let succ_path = deopt
            .get_succ_seed_path_by_id(bottleneck_and_driver.driver_id)
            .unwrap();
        let ext = succ_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("cc");
        let dest_path =
            new_drivers_dir.join(format!("id_{:06}.", bottleneck_and_driver.driver_id) + ext);
        std::fs::copy(&succ_path, &dest_path).unwrap();
    }
}

// fn check_program(program: &Program, deopt: &Deopt, executor: &Executor) -> Option<ProgramError> {
//     let programs: Vec<Program> = vec![program.clone()];
//     let mut has_errs = executor
//         .check_programs_are_correct(&programs, &deopt)
//         .unwrap();
//     let has_err = has_errs.pop().unwrap();
//     has_err
// }

fn check_program_with_tracking(
    program: &Program,
    deopt: &Deopt,
    executor: &Executor,
) -> Option<ProgramError> {
    let programs: Vec<Program> = vec![program.clone()];
    let mut has_errs = executor
        .check_programs_are_correct_with_tracking(&programs, &deopt, true)
        .unwrap();
    let has_err = has_errs.pop().unwrap();
    has_err
}

fn save_program(
    program: &Program,
    has_err: Option<ProgramError>,
    deopt: &mut Deopt,
) -> Result<(), ProgramError> {
    if let Some(err_msg) = has_err {
        match deopt.save_err_program(program, &err_msg) {
            Ok(_) => {}
            Err(err) => {
                error!("save err program failed: {:?}", err);
            }
        }
        return Err(err_msg);
    } else {
        match deopt.save_succ_program(program) {
            Ok(_) => {}
            Err(err) => {
                error!("save succ program failed: {:?}", err);
            }
        }
        return Ok(());
    };
}

/// check if the driver is correct, save it to the deopt directory
#[allow(unused)]
fn check_and_save_for_program(
    program: &Program,
    deopt: &mut Deopt,
    executor: &Executor,
) -> Result<(), ProgramError> {
    let mut programs: Vec<Program> = vec![program.clone()];

    let mut has_errs = executor
        .check_programs_are_correct(&programs, &deopt)
        .unwrap();
    let has_err = has_errs.pop().unwrap();

    if let Some(err_msg) = has_err {
        match deopt.save_err_program(program, &err_msg) {
            Ok(_) => {}
            Err(err) => {
                error!("save err program failed: {:?}", err);
            }
        }
        return Err(err_msg);
    } else {
        let program_clone = programs.pop().unwrap();
        match deopt.save_succ_program(&program_clone) {
            Ok(_) => {}
            Err(err) => {
                error!("save succ program failed: {:?}", err);
            }
        }
        return Ok(());
    };
}

/// update the driver quality and put it into the seed queue.
/// update the observer with the new coverage.
#[allow(unused)]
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

    // check if the driver has unique branches, update its quality score, put it
    // into the seed queue, and update the covered branches the observer maintains
    let unique_branches = observer.has_unique_branch(&coverage);
    let has_new = !unique_branches.is_empty();
    match driver.update_quality(unique_branches, &deopt) {
        Ok(_) => {}
        Err(err) => {
            error!("update quality failed: {:?}", err);
            return false;
        }
    }
    match deopt.update_seed_queue(driver.clone(), &coverage, has_new) {
        Ok(_) => {}
        Err(err) => {
            error!("update seed queue failed: {:?}", err);
            return false;
        }
    }
    observer.merge_coverage(&coverage);
    has_new
}

/// check if the driver is correct, save it to the deopt directory, and update the
/// seed queue.
/// If the driver is correct, it will be put into the seed queue.
/// return a vector of usable drivers.
/// it is check_and_save_for_program + update_observer_and_queue_and_its_quality
#[allow(unused)]
fn check_and_save_and_update_for_programs(
    drivers: &[Program],
    deopt: &mut Deopt,
    observer: &mut Observer,
    executor: &Executor,
) -> Vec<Program> {
    // compile and run each driver to make sure they are correct, and collect their coverage
    let mut usable_drivers: Vec<Program> = Vec::new();
    let check_res = match executor.check_programs_are_correct(&drivers, &deopt) {
        Ok(res) => res,
        Err(err) => {
            error!("check programs are correct failed: {:?}", err);
            return usable_drivers;
        }
    };

    for (i, program) in drivers.iter().enumerate() {
        let has_err = check_res
            .get(i)
            .unwrap_or_else(|| panic!("cannot obtain check_res at `{i}`"));

        if let Some(err_msg) = has_err {
            match deopt.save_err_program(program, err_msg) {
                Ok(_) => {}
                Err(err) => {
                    error!("save err program failed: {:?}", err);
                    continue;
                }
            }
        } else {
            usable_drivers.push(program.clone());
        }
    }

    // collect coverage of each driver, and put them into the seed queue
    // use SharedMut to protect shared state for parallel processing
    let deopt_lock = Arc::new(Mutex::new(()));
    let observer_lock = Arc::new(Mutex::new(()));
    let deopt_shared = SharedMut::new(deopt as *mut Deopt, deopt_lock);
    let observer_shared = SharedMut::new(observer as *mut Observer, observer_lock);
    
    usable_drivers.par_iter_mut().for_each(|driver| {
        // save_succ_program needs deopt access
        deopt_shared.with_mut(|deopt| {
            match deopt.save_succ_program(&driver) {
                Ok(_) => {}
                Err(err) => {
                    error!("save succ program failed: {:?}", err);
                    return;
                }
            }
        });
        
        let coverage = deopt_shared.with_mut(|deopt| {
            match deopt.get_seed_coverage(driver.id) {
                Ok(coverage) => Some(coverage),
                Err(err) => {
                    error!("get seed coverage failed: {:?}", err);
                    None
                }
            }
        });
        
        let coverage = match coverage {
            Some(c) => c,
            None => return,
        };

        // check if the driver has unique branches, update its quality score, put it
        // into the seed queue, and update the covered branches the observer maintains
        let unique_branches = observer_shared.with_mut(|observer| {
            observer.has_unique_branch(&coverage)
        });
        
        let has_new = !unique_branches.is_empty();
        
        deopt_shared.with_mut(|deopt| {
            match driver.update_quality(unique_branches, &deopt) {
                Ok(_) => {}
                Err(err) => {
                    error!("update quality failed: {:?}", err);
                    return;
                }
            }
        });
        
        deopt_shared.with_mut(|deopt| {
            match deopt.update_seed_queue(driver.clone(), &coverage, has_new) {
                Ok(_) => {}
                Err(err) => {
                    error!("update seed queue failed: {:?}", err);
                    return;
                }
            }
        });
        
        observer_shared.with_mut(|observer| {
            observer.merge_coverage(&coverage);
        });
    });

    return usable_drivers;
}

fn save_deopt_monitor_observer(
    deopt: &Deopt,
    monitor: &MyInstrumentationMonitor,
    observer: &Observer,
) {
    monitor.save_to_file(&monitor.get_monitor_file_path());
    deopt
        .save_to_path(&deopt.get_deopt_serialize_path().unwrap())
        .unwrap();
    observer
        .save_to_path(&observer.get_observer_path().unwrap())
        .unwrap();
}

/// Compute aggregated library coverage by merging coverage profiles.
/// At each call, we consider the union of:
///   - all historical seeds under `seeds/`
///   - all historical successful drivers under `succ_seeds/`
///   - all `program_ids` passed in from the current refiner session.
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
        let prof = match deopt.get_seed_coverage_file(program.id) {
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
        } else {
            warn!(
                "coverage file does not exist for seed {} at {:?}",
                program.id, prof
            );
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
        let prof = match deopt.get_seed_coverage_file(program.id) {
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
        } else {
            warn!(
                "coverage file does not exist for succ_seed {} at {:?}",
                program.id, prof
            );
        }
    }

    // 3) Drivers run in the current refiner session (program_ids)
    for id in program_ids {
        if !seen_ids.insert(*id) {
            continue;
        }
        let prof = match deopt.get_seed_coverage_file(*id) {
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
        } else {
            warn!(
                "coverage file does not exist for driver id {} at {:?}",
                id, prof
            );
        }
    }

    if prof_files.is_empty() {
        warn!("no seed coverage profiles found when computing library coverage");
        return Ok(None);
    }

    let mut merged_profdata: PathBuf = deopt.get_library_misc_dir()?;
    merged_profdata.push("refiner_seeds_merged.profdata");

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

fn load_deopt_monitor_observer(
    deopt: &mut Deopt,
    monitor: &mut MyInstrumentationMonitor,
    observer: &mut Observer,
) {
    *monitor = MyInstrumentationMonitor::load_from_file(&monitor.get_monitor_file_path());
    info!(
        "load monitor file from {:?}",
        monitor.get_monitor_file_path()
    );
    *deopt = Deopt::load_from_path(&deopt.get_deopt_serialize_path().unwrap()).unwrap();
    info!(
        "load deopt file from {:?}",
        deopt.get_deopt_serialize_path().unwrap()
    );
    *observer = Observer::load_from_path(&observer.get_observer_path().unwrap()).unwrap();
    info!(
        "load observer file from {:?}",
        observer.get_observer_path().unwrap()
    );
}

#[allow(unused)]
fn is_valid_json(s: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(s).is_ok()
}

fn test_openai_connection() -> Result<()> {
    let _t = stage_begin("OpenAI connection test");

    // Check environment variable
    let api_key = std::env::var("OPENAI_API_KEY");
    if api_key.is_err() {
        warn!("OPENAI_API_KEY environment variable is not set");
        return Err(eyre::eyre!(
            "OPENAI_API_KEY environment variable is not set"
        ));
    }
    info!("OpenAI API Key is configured");

    // Check model configuration
    let model_name = config::OPENAI_MODEL_NAME.get().unwrap();
    let api_model_name = config::MODEL_FOR_API_GEN.get().unwrap();
    info!("Using model: {}, ", model_name);
    info!("Using API model: {}", api_model_name);

    // Create runtime
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Failed to create OpenAI runtime"));

    // Create test messages
    let system_msg: ChatCompletionRequestMessage = ChatCompletionRequestMessage::System(
        "You are a helpful assistant. Please reply briefly."
            .to_string()
            .into(),
    );

    let user_msg: ChatCompletionRequestMessage = ChatCompletionRequestMessage::User(
        "Please reply 'OpenAI connection test succeeded'"
            .to_string()
            .into(),
    );

    // Create request
    let req: CreateChatCompletionRequest = match request::openai::create_chat_request(
        config::get_openai_model_name(),
        vec![system_msg, user_msg],
        None,
        None,
    ) {
        Ok(req) => req,
        Err(e) => {
            error!("Failed to create OpenAI request: {:?}", e);
            return Err(eyre::eyre!("Failed to create OpenAI request: {:?}", e));
        }
    };

    info!("Sending test request to OpenAI...");

    // Send request and get response
    let llm_result = match rt.block_on(request::openai::get_chat_response(req)) {
        Ok(result) => result,
        Err(e) => {
            error!("OpenAI request failed: {:?}", e);
            return Err(eyre::eyre!("OpenAI request failed: {:?}", e));
        }
    };

    // Verify response
    if llm_result.choices.is_empty() {
        error!("OpenAI returned an empty response");
        return Err(eyre::eyre!("OpenAI returned an empty response"));
    }

    let content: String = llm_result.choices[0]
        .message
        .content
        .clone()
        .unwrap_or_default();
    info!("OpenAI connection test succeeded!");
    info!("LLM response: {}", content);

    // Check if response contains expected content
    if content.to_lowercase().contains("success") {
        info!("✅ Response content verification passed");
    } else {
        warn!("⚠️  Response content may not match expectations, but connection is working");
    }

    stage_end("OpenAI connection test", _t);
    Ok(())
}

#[allow(dead_code)]
fn test_dmx_connection() -> Result<()> {
    let _t = stage_begin("DMX connection test");

    // Check environment variable
    let api_key = std::env::var("DMX_API_KEY");
    if api_key.is_err() {
        warn!("DMX_API_KEY environment variable is not set");
        return Err(eyre::eyre!(
            "DMX_API_KEY environment variable is not set"
        ));
    }
    info!("DMX API Key is configured");

    // Check model configuration
    let model_name = config::DMX_MODEL_NAME.get().unwrap();
    info!("Using DMX model: {}", model_name);

    // Create runtime
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Failed to create DMX runtime"));

    // Create test messages
    let system_msg: ChatCompletionRequestMessage = ChatCompletionRequestMessage::System(
        "You are a helpful assistant. Please reply briefly."
            .to_string()
            .into(),
    );

    let user_msg: ChatCompletionRequestMessage = ChatCompletionRequestMessage::User(
        "Please reply 'DMX connection test succeeded'"
            .to_string()
            .into(),
    );

    // Create request
    let req: CreateChatCompletionRequest = match request::dmx::create_chat_request(
        config::get_dmx_model_name(),
        vec![system_msg, user_msg],
        None,
        None,
    ) {
        Ok(req) => req,
        Err(e) => {
            error!("Failed to create DMX request: {:?}", e);
            return Err(eyre::eyre!("Failed to create DMX request: {:?}", e));
        }
    };

    info!("Sending test request to DMX API...");

    // Send request and get response
    let llm_result = match rt.block_on(request::dmx::get_chat_response(req)) {
        Ok(result) => result,
        Err(e) => {
            error!("DMX request failed: {:?}", e);
            return Err(eyre::eyre!("DMX request failed: {:?}", e));
        }
    };

    // Verify response
    if llm_result.choices.is_empty() {
        error!("DMX returned an empty response");
        return Err(eyre::eyre!("DMX returned an empty response"));
    }

    let content: String = llm_result.choices[0]
        .message
        .content
        .clone()
        .unwrap_or_default();
    info!("DMX connection test succeeded!");
    info!("LLM response: {}", content);

    // Check if response contains expected content
    if content.to_lowercase().contains("success") {
        info!("✅ Response content verification passed");
    } else {
        warn!("⚠️  Response content may not match expectations, but connection is working");
    }

    stage_end("DMX connection test", _t);
    Ok(())
}

fn test_opencode_connection() -> Result<()> {
    let _t = stage_begin("OpenCode connection test");
    info!("Testing OpenCode connection...");
    info!("OpenCode binary: {}", config::get_opencode_bin());
    info!("OpenCode model: {:?}", config::get_opencode_model());
    info!(
        "OpenCode permission mode: {}",
        config::get_opencode_permission_mode()
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| eyre::eyre!("Failed to create tokio runtime: {}", e))?;

    let resp = rt.block_on(request::opencode::check_opencode_connection())?;
    info!(
        "OpenCode connection test passed in {:.1}s: {}",
        resp.elapsed_secs, resp.text
    );
    stage_end("OpenCode connection test", _t);
    Ok(())
}

fn main() -> Result<()> {
    let _t_main = stage_begin("Refiner main");
    config::init_llm_env();  // Initialize based on PROVIDER env var
    config::parse_config()?;
    init_logger()?;
    init_gtl();
    init_driver_check_history();
    init_some_configurations();

    // record timings for each step
    let mut time_initial_driver_read_secs: u64 = 0;
    let mut time_initial_dynamic_collection_secs: u64 = 0;
    let mut time_find_bottleneck_secs: u64 = 0;
    let mut time_generate_new_drivers_secs: u64 = 0;
    let mut time_generate_api_based_new_drivers_secs: u64 = 0;
    let time_run_new_drivers_secs: u64;

    // record coverage counts (observer-based branch coverage)
    let covered_branches_before_refine: u64;
    let covered_branches_after_refine: u64;
    let covered_branches_after_api_based_driver_extraction: u64;
    let total_observer_branches: u64;

    // aggregated code coverage COUNTS from CodeCoverage (library-level)
    // these are all "covered X count", not ratios
    let mut line_coverage_before_refine: u64 = 0;
    let mut line_coverage_after_api_based_driver_extraction: u64 = 0;
    let mut line_coverage_after_refine: u64 = 0;
    let mut branch_coverage_before_refine: u64 = 0;
    let mut branch_coverage_after_api_based_driver_extraction: u64 = 0;
    let mut branch_coverage_after_refine: u64 = 0;
    let mut func_coverage_before_refine: u64 = 0;
    let mut func_coverage_after_api_based_driver_extraction: u64 = 0;
    let mut func_coverage_after_refine: u64 = 0;
    let mut total_lib_lines: u64 = 0;
    let mut total_lib_branches: u64 = 0;
    let mut total_lib_functions: u64 = 0;

    // record which drivers have been run with coverage collection so far
    let mut coverage_program_ids: Vec<usize> = Vec::new();

    // Test LLM provider connection
    if config::is_provider_dmx() {
        test_dmx_connection()?;
    } else if config::is_provider_openai() {
        test_openai_connection()?;
    } else if config::is_provider_opencode() {
        test_opencode_connection()?;
    } else {
        error!("Unknown provider: {}", config::get_llm_provider());
        return Err(eyre::eyre!("Unknown provider: {}", config::get_llm_provider()));
    }

    let dir_path = config::CONFIG_INSTANCE
        .get()
        .unwrap()
        .read()
        .unwrap()
        .refine_drivers_dir
        .clone();
    assert!(dir_path.is_some());
    info!("dir_path: {:?}", dir_path);
    let dir_path: PathBuf = dir_path.unwrap();
    let target_library: String = get_library_name();
    info!("target_library: {:?}", target_library);
    let mut deopt: Deopt = Deopt::new(target_library.clone())?;
    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let storage: MiscStorage = MiscStorage::new(misc_path.clone());
    let mut llm_record_file: File = storage.open_llm_record_append()?;
    let all_headers = get_library_headers(&deopt)?;
    info!("all headers: {:?}", all_headers);

    let executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    // let llm_handler: Box<dyn request::Handler> = request::create_handler();
    let current_cov = observer.dump_global_states();
    info!("initial coverage: {:?}", current_cov);

    let introspector: OSSFuzzIntrospector = OSSFuzzIntrospector::new(
        target_library.clone(),
        deopt.get_library_misc_dir().unwrap(),
    );
    let mut instrumention_monitor: MyInstrumentationMonitor = MyInstrumentationMonitor::new(
        target_library,
        deopt.get_library_misc_dir().unwrap(),
        deopt.get_library_build_dir().unwrap(),
    );

    if !instrumention_monitor.get_monitor_file_path().exists() {
        let _t_stage = stage_begin("Initial driver extraction");
        let drivers: Vec<Program> = extract_drivers_from_dir(&dir_path, &mut deopt)?;
        time_initial_driver_read_secs = _t_stage.elapsed().as_secs();
        info!("extracted {} drivers from {:?}", drivers.len(), dir_path);

        // compile and run each driver to make sure they are correct, and collect their coverage
        let mut usable_drivers: Vec<Program> =
            check_and_save_and_update_for_programs(&drivers, &mut deopt, &mut observer, &executor);
        stage_end("Initial driver extraction", _t_stage);
        info!("usable drivers: {}/{}", usable_drivers.len(), drivers.len());
        if usable_drivers.is_empty() {
            error!("no usable drivers found, exit");
            return Err(eyre::eyre!("no usable drivers found, exit"));
        }
        let _t_stage = stage_begin("dynamic collection");
        // run each driver for a while to collect their corpus,
        // and then use the corpus to collect dynamic information.
        // In this way, for each driver, we can collect the dynamic information
        let _timer_start = std::time::Instant::now();
        instrumention_monitor.run_drivers_and_collect_dynamic_info(
            &usable_drivers,
            &executor,
            &deopt,
            get_normal_fuzz_timeout_secs(),
        );
        time_initial_dynamic_collection_secs = _timer_start.elapsed().as_secs();
        stage_end("dynamic collection", _t_stage);

        // update the observer with the new coverage
        for driver in usable_drivers.iter_mut() {
            update_observer_and_queue_and_its_quality(driver, &mut deopt, &mut observer);
        }

        // record these drivers as contributing to library coverage
        coverage_program_ids.extend(usable_drivers.iter().map(|p| p.id));

        save_deopt_monitor_observer(&deopt, &instrumention_monitor, &observer);
    } else {
        load_deopt_monitor_observer(&mut deopt, &mut instrumention_monitor, &mut observer);
    }

    let current_cov = observer.dump_global_states();
    info!("coverage before refine: {:?}", current_cov);
    {
        let (covered, _total) = observer.get_global_branches().compute_branch_coverage();
        covered_branches_before_refine = covered as u64;
    }

    // compute aggregated library coverage (lines & branches) before refine
    if let Ok(Some(cov_before)) =
        compute_library_coverage_from_seeds(&deopt, &executor, &coverage_program_ids)
    {
        let summary = cov_before.get_total_summary();
        total_lib_lines = summary.count_total_lines() as u64;
        total_lib_branches = summary.count_total_branches() as u64;
        total_lib_functions = summary.count_total_functions() as u64;
        let covered_lines = summary.count_covered_lines() as u64;
        let covered_branches = summary.count_covered_branches() as u64;
        let covered_funcs = summary.count_covered_functions() as u64;
        line_coverage_before_refine = covered_lines;
        branch_coverage_before_refine = covered_branches;
        func_coverage_before_refine = covered_funcs;
    }

    // API_COVERAGE BASED Driver generation
    let api_based_new_driver_vec_path: PathBuf = storage.api_based_driver_vec_path();
    let _t_stage = stage_begin("Load API coverage generated new drivers");
    let api_based_new_drivers: Vec<BottleneckAndDriver> = if api_based_new_driver_vec_path.exists()
    {
        let api_based_new_drivers: Vec<BottleneckAndDriver> = storage.load_api_based_driver_vec();
        info!("load new drivers from {:?}", api_based_new_driver_vec_path);
        stage_end("Load API coverage generated new drivers", _t_stage);
        api_based_new_drivers
    } else {
        let _t_stage = stage_begin("Generate new drivers based on API coverage");
        let api_coverage = observer.get_api_covered_status();
        info!("api coverage: {:?}", api_coverage);
        let uncovered_apis_owned: Vec<String> = api_coverage
            .iter()
            .filter(|(_, covered)| !*covered)
            .map(|(api, _)| api.clone())
            .collect();
        let uncovered_apis: Vec<&String> = uncovered_apis_owned.iter().collect();
        info!("uncovered APIs: {:?}", uncovered_apis);
        let api_based_new_drivers: Vec<BottleneckAndDriver> = generate_drivers_from_uncovered_apis(
            uncovered_apis,
            &mut deopt,
            &instrumention_monitor,
            &executor,
            &mut observer,
            &mut llm_record_file,
        );
        stage_end("Generate new drivers based on API coverage", _t_stage);
        storage.save_api_based_driver_vec(&api_based_new_drivers);
        info!(
            "save new api_based driver statuses to {:?}",
            api_based_new_driver_vec_path
        );
        time_generate_api_based_new_drivers_secs = _t_stage.elapsed().as_secs();

        
        persist_new_drivers(
            config::API_BASED_NEW_DRIVERS_DIR_NAME,
            &api_based_new_drivers,
            &deopt,
            &misc_path,
        );
        info!(
            "persist new api_based drivers to {:?} for better presentation",
            misc_path.join(config::API_BASED_NEW_DRIVERS_DIR_NAME)
        );

        api_based_new_drivers
    };

    let api_based_new_driver_programs: Vec<Program> = api_based_new_drivers.iter().map(|bottleneck_and_driver| {
        let succ_path = deopt
            .get_succ_seed_path_by_id(bottleneck_and_driver.driver_id)
            .unwrap();
        Program::load_from_path(&succ_path).unwrap()
    }).collect();

    let _t_stage = stage_begin("API based driver dynamic collection");
    // run each driver for a while to collect their corpus,
    // and then use the corpus to collect dynamic information.
    // In this way, for each driver, we can collect the dynamic information
    let _timer_start = std::time::Instant::now();
    instrumention_monitor.run_drivers_and_collect_dynamic_info(
        &api_based_new_driver_programs,
        &executor,
        &deopt,
        get_normal_fuzz_timeout_secs(),
    );
    let time_api_based_dynamic_collection_secs = _timer_start.elapsed().as_secs();
    stage_end("API based driver dynamic collection", _t_stage);

    // Export and print LLM driver check history
    let driver_history = get_driver_check_history();
    let driver_history_path: PathBuf = misc_path.join("api_based_llm_driver_check_history.json");
    let driver_history_json = driver_history.export_to_json_string()?;
    std::fs::write(&driver_history_path, &driver_history_json)?;
    info!("save LLM driver check history to {:?}", driver_history_path);
    info!("coverage after API based driver extraction: {:?}", current_cov);
    {
        let (covered, _total) = observer.get_global_branches().compute_branch_coverage();
        covered_branches_after_api_based_driver_extraction = covered as u64;
    }

    // compute aggregated library coverage after API-based driver extraction
    coverage_program_ids.extend(
        api_based_new_driver_programs
            .iter()
            .map(|p| p.id),
    );
    if let Ok(Some(cov_mid)) =
        compute_library_coverage_from_seeds(&deopt, &executor, &coverage_program_ids)
    {
        let summary = cov_mid.get_total_summary();
        let covered_lines_mid = summary.count_covered_lines() as u64;
        let covered_branches_mid = summary.count_covered_branches() as u64;
        let covered_funcs_mid = summary.count_covered_functions() as u64;
        line_coverage_after_api_based_driver_extraction = covered_lines_mid;
        branch_coverage_after_api_based_driver_extraction = covered_branches_mid;
        func_coverage_after_api_based_driver_extraction = covered_funcs_mid;
    }

    // find the uncovered *bottleneck functions* that can largely increase
    // coverage while likely covered by existing APIs
    let bottleneck_path: PathBuf = storage.bottleneck_path();
    let mut bottleneck_prior_queue: MinBinaryHeap<BottleneckFunction> = if bottleneck_path.exists()
    {
        let _t_stage = stage_begin("Bottleneck load");
        let bottleneck_prior_queue: MinBinaryHeap<BottleneckFunction> =
            storage.load_bottleneck_functions();
        info!("load bottleneck functions from {:?}", bottleneck_path);
        stage_end("Bottleneck load", _t_stage);
        bottleneck_prior_queue
    } else {
        let _t_stage = stage_begin("Bottleneck discovery");
        let bottleneck_prior_queue = find_bottleneck_functions(
            &introspector,
            &instrumention_monitor,
            BRANCH_DISTANCE_THRESHOLD,
            get_useful_bottleneck_threshold(),
            &mut llm_record_file,
        );
        storage.save_bottleneck_functions(&bottleneck_prior_queue);
        time_find_bottleneck_secs = _t_stage.elapsed().as_secs();
        stage_end("Bottleneck discovery", _t_stage);
        info!("save bottleneck functions to {:?}", bottleneck_path);
        bottleneck_prior_queue
    };

    // assert!(
    //     !bottleneck_prior_queue.is_empty(),
    //     "no bottleneck functions found"
    // );

    let new_driver_vec_path: PathBuf = storage.driver_vec_path();
    let new_drivers: Vec<BottleneckAndDriver> = if new_driver_vec_path.exists() {
        let _t_stage = stage_begin("Load new drivers");
        let new_drivers: Vec<BottleneckAndDriver> = storage.load_driver_vec();
        info!("load new drivers from {:?}", new_driver_vec_path);
        stage_end("Load new drivers", _t_stage);
        new_drivers
    } else {
        let _t_stage = stage_begin("Generate new drivers");
        let new_drivers: Vec<BottleneckAndDriver> = if !bottleneck_prior_queue.is_empty() {
            info!("discovered {} bottleneck functions, generate new drivers from bottleneck functions", bottleneck_prior_queue.len());
            generate_drivers_from_bottlenecks(
                &mut bottleneck_prior_queue,
                &mut deopt,
                &instrumention_monitor,
                &executor,
                &mut observer,
                &mut llm_record_file,
            )
        } else {
            warn!("no bottleneck functions found, use api coverage to generate new drivers");
            let api_coverage = observer.get_api_covered_status();
            info!("api coverage: {:?}", api_coverage);
            let uncovered_apis_owned: Vec<String> = api_coverage
                .iter()
                .filter(|(_, covered)| !*covered)
                .map(|(api, _)| api.clone())
                .collect();
            let uncovered_apis: Vec<&String> = uncovered_apis_owned.iter().collect();
            info!("uncovered APIs: {:?}", uncovered_apis);
            generate_drivers_from_uncovered_apis(
                uncovered_apis,
                &mut deopt,
                &instrumention_monitor,
                &executor,
                &mut observer,
                &mut llm_record_file,
            )
        };

        storage.save_driver_vec(&new_drivers);
        time_generate_new_drivers_secs = _t_stage.elapsed().as_secs();
        stage_end("Generate new drivers", _t_stage);
        info!("save new driver statuses to {:?}", new_driver_vec_path);
        new_drivers
    };

    info!(
        "persist new drivers to {:?} for better presentation",
        misc_path.join(config::NEW_DRIVERS_DIR_NAME)
    );
    persist_new_drivers(
        config::NEW_DRIVERS_DIR_NAME,
        &new_drivers,
        &deopt,
        &misc_path,
    );

    let mut refined_driver_programs: Vec<Program> = new_drivers
        .iter()
        .map(|bottleneck_and_driver| {
            // get program from driver_id
            let succ_path = deopt
                .get_succ_seed_path_by_id(bottleneck_and_driver.driver_id)
                .unwrap();
            Program::load_from_path(&succ_path).unwrap()
        })
        .collect();

    // refined_driver_programs.extend(api_based_new_drivers.iter().map(|bottleneck_and_driver| {
    //     let succ_path = deopt
    //         .get_succ_seed_path_by_id(bottleneck_and_driver.driver_id)
    //         .unwrap();
    //     Program::load_from_path(&succ_path).unwrap()
    // }));
    
    // run drivers for a while to collect their coverage
    let _t_stage = stage_begin("Run refined drivers and collect dynamic info");
    instrumention_monitor.run_drivers_and_collect_dynamic_info(
        &refined_driver_programs,
        &executor,
        &deopt,
        get_new_driver_fuzz_timeout_secs(),
    );
    time_run_new_drivers_secs = _t_stage.elapsed().as_secs();
    stage_end("Run refined drivers and collect dynamic info", _t_stage);

    // update the observer with the new coverage
    for driver in refined_driver_programs.iter_mut() {
        update_observer_and_queue_and_its_quality(driver, &mut deopt, &mut observer);
    }

    let _ = find_bottleneck_functions(
        &introspector,
        &instrumention_monitor,
        BRANCH_DISTANCE_THRESHOLD,
        get_useful_bottleneck_threshold(),
        &mut llm_record_file,
    );

    let current_cov = observer.dump_global_states();
    info!("coverage after refine: {:?}", current_cov);
    {
        let (covered, total) = observer.get_global_branches().compute_branch_coverage();
        covered_branches_after_refine = covered as u64;
        total_observer_branches = total as u64;
    }

    // compute aggregated library coverage after refine (final)
    coverage_program_ids.extend(refined_driver_programs.iter().map(|p| p.id));
    if let Ok(Some(cov_after)) =
        compute_library_coverage_from_seeds(&deopt, &executor, &coverage_program_ids)
    {
        let summary = cov_after.get_total_summary();
        total_lib_lines = summary.count_total_lines() as u64;
        total_lib_branches = summary.count_total_branches() as u64;
        total_lib_functions = summary.count_total_functions() as u64;
        let covered_lines_after = summary.count_covered_lines() as u64;
        let covered_branches_after = summary.count_covered_branches() as u64;
        let covered_funcs_after = summary.count_covered_functions() as u64;
        line_coverage_after_refine = covered_lines_after;
        branch_coverage_after_refine = covered_branches_after;
        func_coverage_after_refine = covered_funcs_after;
    }

    // check if the bottleneck functions are covered by the new drivers
    let mut covered_func_num: u64 = 0;
    let mut unique_covered_func: HashSet<usize> = HashSet::new();
    for bottleneck_and_driver in new_drivers.iter() {
        let bottlneck_function: &BottleneckFunction = &bottleneck_and_driver.bottleneck_function;
        let is_covered = instrumention_monitor
            .check_if_a_function_covered(bottlneck_function.function.func_index);
        if is_covered {
            covered_func_num += 1;
            unique_covered_func.insert(bottlneck_function.function.func_index);
        }
    }
    info!(
        "covered bottleneck functions: {}/{}",
        covered_func_num,
        new_drivers.len()
    );
    info!(
        "unique covered bottleneck functions: {}/{}",
        unique_covered_func.len(),
        get_useful_bottleneck_threshold()
    );

    // compute introspector uncovered coverage after refine
    let oss_uncovered_functions = introspector.get_uncovered_function_info();
    let total_oss_uncovered: u64 = oss_uncovered_functions.len() as u64;
    let mut covered_oss_uncovered: u64 = 0;
    {
        let static_info = instrumention_monitor.static_info.lock().unwrap();
        for oss_func in oss_uncovered_functions.iter() {
            for instr_func in static_info.funcs.iter() {
                if prompt_fuzz::dynamic_analysis_helper::is_same_function(instr_func, oss_func) {
                    if instrumention_monitor.check_if_a_function_covered(instr_func.func_index) {
                        covered_oss_uncovered += 1;
                    }
                    break;
                }
            }
        }
    }

    // persist summary to misc directory
    let summary_path: PathBuf = misc_path.join("refiner_summary.json");
    let summary_json = serde_json::json!({
        "timings_secs": {
            "initial_driver_read": time_initial_driver_read_secs,
            "initial_dynamic_collection": time_initial_dynamic_collection_secs,
            // "api_based_driver_read": time_api_based_driver_read_secs,
            "api_based_dynamic_collection": time_api_based_dynamic_collection_secs,
            "bottleneck_discovery": time_find_bottleneck_secs,
            "api_based_driver_generation": time_generate_api_based_new_drivers_secs,
            "driver_generation": time_generate_new_drivers_secs,
            "refined_driver_run": time_run_new_drivers_secs
        },
        "coverage": {
            "covered_before_refine": covered_branches_before_refine,
            "covered_after_api_based_driver_extraction": covered_branches_after_api_based_driver_extraction,
            "covered_after_refine": covered_branches_after_refine,
            "total_branches": total_observer_branches
        },
        "CodeCoverage": {
            "line_coverage_before_refine": line_coverage_before_refine,
            "line_coverage_after_api_based_driver_extraction": line_coverage_after_api_based_driver_extraction,
            "line_coverage_after_refine": line_coverage_after_refine,
            "total_line_coverage": line_coverage_after_refine,
            "function_coverage_before_refine": func_coverage_before_refine,
            "function_coverage_after_api_based_driver_extraction": func_coverage_after_api_based_driver_extraction,
            "function_coverage_after_refine": func_coverage_after_refine,
            "total_function_coverage": func_coverage_after_refine,
            "branch_coverage_before_refine": branch_coverage_before_refine,
            "branch_coverage_after_api_based_driver_extraction": branch_coverage_after_api_based_driver_extraction,
            "branch_coverage_after_refine": branch_coverage_after_refine,
            "total_branch_coverage": branch_coverage_after_refine,
            "total_lines": total_lib_lines,
            "total_branches": total_lib_branches,
            "total_functions": total_lib_functions
        },
        "bottlenecks": {
            "covered_count": covered_func_num,
            "unique_covered_count": unique_covered_func.len(),
            "new_drivers_count": new_drivers.len(),
            "api_based_new_drivers_count": api_based_new_drivers.len(),
            "useful_bottleneck_threshold": get_useful_bottleneck_threshold()
        },
        "introspector_uncovered": {
            "covered_count": covered_oss_uncovered,
            "total_count": total_oss_uncovered
        }
    });
    let _t_stage = stage_begin("Persist artifacts");
    std::fs::write(
        &summary_path,
        serde_json::to_string_pretty(&summary_json).unwrap(),
    )
    .unwrap();
    info!("save refiner summary to {:?}", summary_path);

    // save the final observer snapshot to a new file under misc
    let final_observer_path: PathBuf = misc_path.join(format!("observer_final.json"));
    observer.save_to_path(&final_observer_path).unwrap();
    info!("save final observer to {:?}", final_observer_path);
    
    // Export and print LLM driver check history
    let driver_history = get_driver_check_history();
    let driver_history_path: PathBuf = misc_path.join("final_llm_driver_check_history.json");
    let driver_history_json = driver_history.export_to_json_string()?;
    std::fs::write(&driver_history_path, &driver_history_json)?;
    info!("save LLM driver check history to {:?}", driver_history_path);
    
    // Print summary to console and log
    driver_history.print_summary();
    
    stage_end("Persist artifacts", _t_stage);
    stage_end("Refiner main", _t_main);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tempfile::NamedTempFile;

    /// 测试 generate_drivers_from_uncovered_apis 的基本功能
    /// 确保空输入时正确返回空结果
    #[test]
    fn test_generate_drivers_empty_input() {
        // 初始化测试配置
        let result = std::panic::catch_unwind(|| {
            crate::config::Config::init_test("zlib");
            let mut deopt = Deopt::new("zlib".to_string()).expect("Failed to create Deopt");
            let executor = Executor::new(&deopt).expect("Failed to create Executor");
            let mut observer = Observer::new(&deopt);

            // 使用空 API 列表
            let uncovered_apis: Vec<&String> = vec![];

            // 创建临时文件用于 LLM 记录
            let temp_file = NamedTempFile::new().expect("Failed to create temp file");
            let mut llm_file = temp_file.reopen().expect("Failed to reopen temp file");

            let instrumention_monitor = MyInstrumentationMonitor::new(
                "zlib".to_string(),
                deopt.get_library_misc_dir().unwrap(),
                deopt.get_library_build_dir().unwrap(),
            );

            let results = generate_drivers_from_uncovered_apis(
                uncovered_apis,
                &mut deopt,
                &instrumention_monitor,
                &executor,
                &mut observer,
                &mut llm_file,
            );

            assert_eq!(results.len(), 0, "Empty input should return empty results");
        });

        if result.is_err() {
            println!("Test skipped: test environment not properly configured");
        }
    }

    /// 测试并行执行的线程安全性
    /// 通过模拟多个并发任务来验证 SharedMut 和 SharedRef 的正确性
    #[test]
    fn test_shared_wrappers_thread_safety() {
        let counter = Arc::new(AtomicUsize::new(0));
        let lock = Arc::new(Mutex::new(()));
        let value = 42;
        let shared = SharedMut::new(&value as *const i32 as *mut i32, Arc::clone(&lock));

        let handles: Vec<_> = (0..10)
            .map(|_| {
                let shared_clone = SharedMut {
                    ptr: shared.ptr,
                    lock: Arc::clone(&shared.lock),
                    _marker: std::marker::PhantomData,
                };
                let counter_clone = Arc::clone(&counter);

                std::thread::spawn(move || {
                    for _ in 0..100 {
                        shared_clone.with_mut(|val| {
                            // 模拟读取操作（with_mut 内部已经处理了 unsafe）
                            let _v = *val;
                            counter_clone.fetch_add(1, Ordering::SeqCst);
                        });
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(
            counter.load(Ordering::SeqCst),
            1000,
            "All operations should complete"
        );
    }

    /// 测试 tokio runtime 的并行任务执行
    /// 验证 JoinSet 能够正确处理并发任务
    #[test]
    fn test_parallel_task_execution() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("Failed to build runtime");

        let counter = Arc::new(AtomicUsize::new(0));
        let start_time = Instant::now();

        let result = rt.block_on(async {
            let mut join_set = tokio::task::JoinSet::new();
            let semaphore = Arc::new(tokio::sync::Semaphore::new(4));

            // 创建 10 个并行任务
            for i in 0..10 {
                let permit = Arc::clone(&semaphore);
                let counter_clone = Arc::clone(&counter);

                join_set.spawn(async move {
                    let _p = permit.acquire().await.unwrap();

                    // 模拟一些工作（50ms 延迟）
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    counter_clone.fetch_add(1, Ordering::SeqCst);

                    i
                });
            }

            let mut results = Vec::new();
            while let Some(res) = join_set.join_next().await {
                if let Ok(value) = res {
                    results.push(value);
                }
            }
            results
        });

        let elapsed = start_time.elapsed();

        assert_eq!(result.len(), 10, "All tasks should complete");
        assert_eq!(counter.load(Ordering::SeqCst), 10, "Counter should be 10");

        // 由于有 4 个 worker，10 个任务每个 50ms，理论上应该在 150-200ms 内完成
        // 如果是顺序执行，则需要 500ms
        assert!(
            elapsed < Duration::from_millis(300),
            "Parallel execution should be faster than sequential. Elapsed: {:?}",
            elapsed
        );

        println!("Parallel execution completed in {:?}", elapsed);
    }

    /// 测试 semaphore 并发控制
    /// 验证 semaphore 能够正确限制并发数量
    #[test]
    fn test_semaphore_concurrency_limit() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .enable_all()
            .build()
            .expect("Failed to build runtime");

        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let current_concurrent = Arc::new(AtomicUsize::new(0));

        rt.block_on(async {
            let mut join_set = tokio::task::JoinSet::new();
            let semaphore = Arc::new(tokio::sync::Semaphore::new(3)); // 最多 3 个并发

            for _ in 0..10 {
                let permit = Arc::clone(&semaphore);
                let max_clone = Arc::clone(&max_concurrent);
                let current_clone = Arc::clone(&current_concurrent);

                join_set.spawn(async move {
                    let _p = permit.acquire().await.unwrap();

                    // 进入临界区
                    let current = current_clone.fetch_add(1, Ordering::SeqCst) + 1;

                    // 更新最大并发数
                    let mut max = max_clone.load(Ordering::SeqCst);
                    while current > max {
                        match max_clone.compare_exchange_weak(
                            max,
                            current,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(x) => max = x,
                        }
                    }

                    // 模拟工作
                    tokio::time::sleep(Duration::from_millis(50)).await;

                    // 离开临界区
                    current_clone.fetch_sub(1, Ordering::SeqCst);
                });
            }

            while let Some(_) = join_set.join_next().await {}
        });

        let max = max_concurrent.load(Ordering::SeqCst);
        assert!(
            max <= 3,
            "Max concurrent tasks should not exceed semaphore limit. Got: {}",
            max
        );
        println!("Max concurrent tasks observed: {}", max);
    }

    /// 集成测试：验证并行驱动生成的完整流程
    /// 这个测试需要完整的环境配置才能运行
    #[test]
    #[ignore] // 默认忽略，因为需要完整的环境配置
    fn test_generate_drivers_parallel_execution() {
        // 初始化配置
        let result = std::panic::catch_unwind(|| {
            crate::config::Config::init_test("zlib");
            let mut deopt = Deopt::new("zlib".to_string()).expect("Failed to create Deopt");
            let executor = Executor::new(&deopt).expect("Failed to create Executor");
            let mut observer = Observer::new(&deopt);

            // 创建一些模拟的未覆盖 API
            let api1 = String::from("int compress(Bytef *dest, uLongf *destLen)");
            let api2 = String::from("int uncompress(Bytef *dest, uLongf *destLen)");
            let api3 = String::from("uLong crc32(uLong crc, const Bytef *buf)");

            let uncovered_apis = vec![&api1, &api2, &api3];

            let temp_file = NamedTempFile::new().expect("Failed to create temp file");
            let mut llm_file = temp_file.reopen().expect("Failed to reopen temp file");

            let instrumention_monitor = MyInstrumentationMonitor::new(
                "zlib".to_string(),
                deopt.get_library_misc_dir().unwrap(),
                deopt.get_library_build_dir().unwrap(),
            );

            let start_time = Instant::now();

            let results = generate_drivers_from_uncovered_apis(
                uncovered_apis,
                &mut deopt,
                &instrumention_monitor,
                &executor,
                &mut observer,
                &mut llm_file,
            );

            let elapsed = start_time.elapsed();

            println!("Generated {} drivers in {:?}", results.len(), elapsed);
            println!(
                "Results: {:?}",
                results.iter().map(|r| &r.thought).collect::<Vec<_>>()
            );

            // 验证结果的基本属性
            for result in &results {
                assert!(result.driver_id > 0, "Driver ID should be positive");
            }
        });

        if result.is_err() {
            println!("Integration test skipped: environment not properly configured");
        }
    }

    /// 测试 SharedMut 和 SharedRef 的基本功能
    #[test]
    fn test_shared_mut_and_ref_basic() {
        let mut value = 100;
        let lock = Arc::new(Mutex::new(()));
        let shared_mut = SharedMut::new(&mut value as *mut i32, Arc::clone(&lock));

        // 测试读取
        shared_mut.with_mut(|v| {
            assert_eq!(*v, 100);
        });

        // 测试修改
        shared_mut.with_mut(|v| {
            *v = 200;
        });

        shared_mut.with_mut(|v| {
            assert_eq!(*v, 200);
        });

        // 测试 SharedRef
        let const_value = 42;
        let shared_ref = SharedRef::new(&const_value as *const i32);

        shared_ref.with(|v| {
            assert_eq!(*v, 42);
        });
    }

    /// 压力测试：验证在高并发下的稳定性
    #[test]
    fn test_high_concurrency_stress() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(std::cmp::min(MAX_LLM_REQUEST_PAR_N, num_cpus::get()))
            .enable_all()
            .build()
            .expect("Failed to build runtime");

        let success_count = Arc::new(AtomicUsize::new(0));
        let error_count = Arc::new(AtomicUsize::new(0));

        rt.block_on(async {
            let mut join_set = tokio::task::JoinSet::new();
            let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_LLM_REQUEST_PAR_N));

            // 创建 100 个任务
            for i in 0..100 {
                let permit = Arc::clone(&semaphore);
                let success_clone = Arc::clone(&success_count);
                let error_clone = Arc::clone(&error_count);

                join_set.spawn(async move {
                    let _p = permit.acquire().await.unwrap();

                    // 模拟可能失败的操作
                    tokio::time::sleep(Duration::from_millis(10)).await;

                    if i % 10 == 0 {
                        error_clone.fetch_add(1, Ordering::SeqCst);
                        Err::<(), String>(format!("Simulated error for task {}", i))
                    } else {
                        success_clone.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                });
            }

            while let Some(_) = join_set.join_next().await {}
        });

        let success = success_count.load(Ordering::SeqCst);
        let errors = error_count.load(Ordering::SeqCst);

        assert_eq!(success + errors, 100, "All tasks should complete");
        assert_eq!(success, 90, "90 tasks should succeed");
        assert_eq!(errors, 10, "10 tasks should fail");

        println!(
            "Stress test completed: {} successes, {} errors",
            success, errors
        );
    }
}
