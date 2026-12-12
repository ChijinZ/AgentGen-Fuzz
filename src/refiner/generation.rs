use super::{
    budget::{request_with_deadline, with_target_deadline, TargetDeadline},
    error::{record_failure, record_request_failure, FailureKind},
};
use super::{
    error::TaskBatch,
    state::{
        check_program_with_tracking, save_program, update_observer_and_queue_and_its_quality,
        LockAccess,
    },
};
use crate::{
    config::{self, get_library_name},
    dynamic_analysis_helper::{
        extract_useful_error_message, generate_driver_for_bottleneck_with_feedback,
        get_max_new_driver_for_uncovered_apis, get_max_refine_iteration, measure_target,
        validate_no_bad_string_escapes, BottleneckAndDriver, BottleneckFunction, DriverFromLLM,
        MinBinaryHeap, MyInstrumentationMonitor, TargetFeedback, MAX_LLM_REQUEST_PAR_N,
    },
    execution::{
        logger::{add_driver_check_record, DriverCheckCategory, DriverCheckRecord, ProgramError},
        Executor,
    },
    feedback::observer::Observer,
    program::{gadget::dump_func_gadgets_tostr, Program},
    request, Deopt,
};
use async_openai::types::{ChatCompletionRequestMessage, ResponseFormat};
use eyre::Result;
use log::{error, info, warn};
use serde::Deserialize;
use std::{
    fs::File,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
};

struct BatchState {
    deopt: Arc<RwLock<Deopt>>,
    observer: Arc<RwLock<Observer>>,
}

impl BatchState {
    fn new(deopt: &Deopt, observer: &Observer) -> Self {
        Self {
            deopt: Arc::new(RwLock::new(deopt.clone())),
            observer: Arc::new(RwLock::new(observer.clone())),
        }
    }
    fn commit(self, deopt: &mut Deopt, observer: &mut Observer) -> Result<()> {
        let programs = self
            .deopt
            .read()
            .map_err(|_| eyre::eyre!("Deopt state poisoned by failed task"))?;
        let observations = self
            .observer
            .read()
            .map_err(|_| eyre::eyre!("Observer state poisoned by failed task"))?;
        *deopt = programs.clone();
        *observer = observations.clone();
        Ok(())
    }
}

fn truncate_to_token_limit(text: &str, max_tokens: usize) -> String {
    let tokens = text.split_whitespace();
    let mut result = String::new();

    for (token_count, token) in tokens.enumerate() {
        if token_count >= max_tokens {
            result.push_str("... [truncated]");
            break;
        }
        if !result.is_empty() {
            result.push(' ');
        }
        result.push_str(token);
    }

    result
}

fn verbose_get_err_msg_and_program_from_check_failure_rw(
    program_error: ProgramError,
    program_id: usize,
    shared_deopt: &Arc<RwLock<Deopt>>,
) -> Result<(String, String)> {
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
        shared_deopt.with_read(|d| d.get_work_seed_by_id(program_id))?;
    let err_program: String = std::fs::read_to_string(&err_program_path)?;
    Ok((concise_err_msg, err_program))
}

#[derive(Debug, Deserialize, Clone)]
pub struct ApiPick {
    pub api_signature: String,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
struct ApiPickResp {
    selected: Vec<ApiPick>,
}

/// Bound requests by the number of APIs still needed, including on legacy
/// providers. A zero/invalid override cannot disable progress or create a storm.
fn api_selection_batch_size(need: usize, opencode: bool, configured: Option<&str>) -> usize {
    let default_cap = if opencode { 1 } else { MAX_LLM_REQUEST_PAR_N };
    let cap = configured
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(default_cap);
    need.min(cap)
}

fn select_apis_from_uncovered(
    uncovered_apis: &[&String],
    max_select: usize,
    rt: &tokio::runtime::Runtime,
    llm_record_file: &mut File,
    project_name: &str,
    _full_api_list: &str,
    deopt: &Deopt,
) -> Result<Vec<ApiPick>> {
    use std::collections::HashSet;

    let mut results: Vec<ApiPick> = Vec::new();
    if max_select == 0 || uncovered_apis.is_empty() {
        return Ok(results);
    }

    let mut remaining: HashSet<String> = uncovered_apis.iter().map(|s| (*s).clone()).collect();
    let mut attempts: usize = 0;
    let max_attempts: usize = 8;
    let mut prev_invalid: Vec<String> = Vec::new();

    while results.len() < max_select && !remaining.is_empty() && attempts < max_attempts {
        attempts += 1;
        info!("round {attempts} for selecting APIs");
        let need = std::cmp::min(max_select - results.len(), remaining.len());
        let mut ordered: Vec<_> = remaining.iter().cloned().collect();
        ordered.sort();
        let uncovered_block = ordered.join("\n");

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
            "From the UNcovered API list below (subset of the `{project_name}` library), choose up to {need} APIs that can largely increase coverage while easy to invoke with a small fuzz driver, and give a short reason to explain why it is important and how to invoke it. Return JSON only as {{\"selected\":[{{\"api_signature\":\"...\",\"reason\":\"...\"}},...]}}.\nUncovered APIs (one API signature per line):\n----------------------\n{uncovered_block}\n----------------------\nNote that the API signature in your answer should be **EXACTLY THE SAME** as one API signature in the list above, including the return type, the API name, and the arguments.{invalid_note}",
        );

        let llm_file_arc: Arc<Mutex<File>> = Arc::new(Mutex::new(llm_record_file.try_clone()?));

        // issue multiple parallel selection requests, then merge results
        let par_n = api_selection_batch_size(
            need,
            config::is_provider_opencode(),
            std::env::var("AGENTGEN_API_SELECT_PAR_N").ok().as_deref(),
        );
        let mut tasks = TaskBatch::new(deopt, "api_selection")?;
        let _runtime_guard = rt.enter();
        for index in 0..par_n {
            let selection_user_cloned = selection_user.clone();
            let llm_file_arc = Arc::clone(&llm_file_arc);
            tasks.spawn(format!("batch_{attempts}_request_{index}"), async move {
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
                        error!("failed to create selection request: {e:?}");
                        return Err(e);
                    }
                };

                {
                    let mut f = llm_file_arc
                        .lock()
                        .map_err(|_| eyre::eyre!("log lock poisoned"))?;
                    writeln!(
                        &mut *f,
                        "[{}]api selection request:\nsystem:\nuser:\n{}",
                        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                        selection_user_cloned
                    )?;
                }

                let selection_resp_str = match request::get_chat_response(req).await {
                    Ok(v) => v
                        .choices
                        .first()
                        .ok_or_else(|| eyre::eyre!("empty API selection response"))?
                        .message
                        .content
                        .clone()
                        .unwrap_or_default(),
                    Err(e) => {
                        record_request_failure(&e.to_string());
                        return Err(e);
                    }
                };

                {
                    let mut f = llm_file_arc
                        .lock()
                        .map_err(|_| eyre::eyre!("log lock poisoned"))?;
                    writeln!(
                        &mut *f,
                        "[{}]api selection response:\n{}",
                        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                        selection_resp_str
                    )?;
                }

                if selection_resp_str.is_empty() {
                    return Ok(None);
                }
                let candidate = request::opencode::extract_json_payload(&selection_resp_str)
                    .unwrap_or(selection_resp_str);
                let parsed = serde_json::from_str::<ApiPickResp>(&candidate).map_err(|error| {
                    record_failure(FailureKind::JsonError);
                    error
                })?;
                Ok(Some(parsed))
            })?;
        }

        // Merge results from all tasks
        let mut seen: HashSet<String> = HashSet::new();
        let mut valid_new: Vec<ApiPick> = Vec::new();
        let mut invalid_names: Vec<String> = Vec::new();
        let responses = rt.block_on(tasks.finish())?;
        for parsed in responses {
            for item in parsed.selected {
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

    Ok(results)
}

pub fn generate_drivers_from_bottlenecks(
    bottleneck_prior_queue: &mut MinBinaryHeap<BottleneckFunction>,
    deopt: &mut Deopt,
    instrumentation_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
) -> Result<Vec<BottleneckAndDriver>> {
    let static_info_cloned = {
        let guard = instrumentation_monitor
            .static_info
            .lock()
            .map_err(|_| eyre::eyre!("monitor lock poisoned"))?;
        Arc::new(guard.clone())
    };

    let mut bottlenecks: Vec<BottleneckFunction> = Vec::new();
    while let Some(b) = bottleneck_prior_queue.pop_min() {
        if b.has_uncovered_branches()
            && static_info_cloned
                .source_scope
                .contains(&b.function.file_path)
            && !crate::dynamic_analysis_helper::is_skip_func(
                b.function.func_index,
                &static_info_cloned,
            )
            && !crate::dynamic_analysis_helper::is_skip_func(
                b.most_relevant_caller_id,
                &static_info_cloned,
            )
        {
            bottlenecks.push(b);
        }
    }
    if bottlenecks.is_empty() {
        return Ok(vec![]);
    }

    let batch = BatchState::new(deopt, observer);
    let shared_deopt = Arc::clone(&batch.deopt);
    let shared_observer = Arc::clone(&batch.observer);
    let shared_exec = Arc::new(executor.clone());

    let rt = super::runtime()?;

    let log_files = bottlenecks
        .iter()
        .map(|_| llm_record_file.try_clone())
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut tasks = TaskBatch::new(deopt, "bottlenecks")?;
    let new_drivers = rt.block_on(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(
            crate::dynamic_analysis_helper::MAX_LLM_REQUEST_PAR_N,
        ));


        for (bottleneck, mut cloned_file) in bottlenecks.into_iter().zip(log_files) {
            let permit = semaphore.clone();
            let static_info = Arc::clone(&static_info_cloned);

            // Get driver paths before spawning the async task
            let driver_path_cc = instrumentation_monitor.get_driver_file_path_for_monitor(bottleneck.most_relevant_driver_id, &None);
            let driver_path_c = instrumentation_monitor.get_driver_file_path_for_monitor(bottleneck.most_relevant_driver_id, &Some("c".to_string()));

            let shared_deopt = Arc::clone(&shared_deopt);
            let shared_observer = Arc::clone(&shared_observer);
            let shared_exec = Arc::clone(&shared_exec);

            let task_id = if bottleneck.is_intraprocedural() {
                let jump = &bottleneck.most_relevant_path[0];
                format!("{}:jump={}:direction={}", bottleneck.function.signature, jump.jump_id, jump.jump_direction)
            } else { bottleneck.function.signature.clone() };
            let work_stage = if bottleneck.is_intraprocedural() { super::reporting::WorkStage::Intra }
                else { super::reporting::WorkStage::Inter };
            let target_key = bottleneck.target_key();
            tasks.spawn_work(task_id, Some(work_stage), Some(target_key), async move {
                let _p = permit.acquire_owned().await?;
                with_target_deadline(async move {
                let mut last_failure: Option<eyre::Report> = None;
                let mut last_err_msg: Option<String> = None;
                let mut last_err_program: Option<String> = None;
                let mut last_thought: Option<String> = None;
                let mut session_id = None;
                let mut target_feedback: Option<TargetFeedback> = None;
                let mut produced = Vec::new();
                let mut directed_retry = false;
                let mut directed_attempt = false;
                let mut refine_iteration: u64 = 0;
                let start_time = std::time::Instant::now();

                let max_refine_iters = get_max_refine_iteration();
                while refine_iteration < max_refine_iters || directed_retry {
                    if let Err(err) = TargetDeadline::current().remaining() {
                        record_failure(FailureKind::Timeout);
                        last_failure = Some(err);
                        break;
                    }
                    if directed_attempt { break; }
                    directed_attempt = std::mem::take(&mut directed_retry);
                    refine_iteration += 1;
                    let driver_from_llm_result = request_with_deadline(async {
                        generate_driver_for_bottleneck_with_feedback(
                        &bottleneck,
                        &static_info,
                        driver_path_cc.clone(),
                        driver_path_c.clone(),
                        &mut cloned_file,
                        &last_err_msg,
                        &last_err_program,
                        &last_thought,
                        &mut session_id,
                        target_feedback.as_ref(),
                    ).await.map_err(eyre::Report::from)
                    }).await;
                    let driver_from_llm: DriverFromLLM = match driver_from_llm_result {
                        Ok(v) => v,
                        Err(e) => {
                            record_request_failure(&e.to_string());
                            warn!("driver generation failed for func {}: {}", bottleneck.function.signature, e);
                            last_failure = Some(e);
                            if TargetDeadline::current().remaining().is_err() { break; }
                            continue;
                        }
                    };
                    last_failure = None;
                    target_feedback = None;
                    last_thought = Some(driver_from_llm.thought.clone());
                    info!("generated driver for bottleneck function: {} successfully", bottleneck.function.signature);
                    // Validate escapes before any compile or save
                    if let Err(e) = validate_no_bad_string_escapes(&driver_from_llm.driver) {
                        record_failure(FailureKind::CompileError);
                        warn!("rejecting LLM driver due to bad escapes: {e}");
                        last_err_msg = Some(format!("{e}"));
                        last_err_program = Some(driver_from_llm.driver);
                        continue;
                    }
                    let mut program: Program = Program::new(&driver_from_llm.driver);
                    program.id = shared_deopt.with_mut(|d| d.inc_seed_id());

                    // Compile and execute against an immutable state snapshot.
                    // Use check_program_with_tracking to track LLM-generated drivers
                    let deopt_cloned = shared_deopt.with_read(|d| d.clone());
                    let has_err = check_program_with_tracking(&program, &deopt_cloned, &shared_exec)?;

                    // Step 2: save_program with write lock (fast, needs exclusive access)
                    let check_res = shared_deopt.with_mut(|d| save_program(&program, has_err, d))?;

                    match check_res {
                        Ok(()) => {
                            info!("checked and saved driver for bottleneck function: {} successfully", bottleneck.function.signature);
                            let coverage_result = shared_deopt.with_mut(|d| {
                                shared_observer.with_mut(|o| {
                                    update_observer_and_queue_and_its_quality(&mut program, d, o)
                                })
                            });
                            let measure_started = std::time::Instant::now();
                            let mut feedback = measure_target(
                                &program, &bottleneck, &static_info, &shared_exec, &deopt_cloned,
                            );
                            let has_new_cov = match coverage_result {
                                Ok(increased) => {
                                    feedback.new_branch_count = program.get_quality().get_nr_unique_branches();
                                    increased
                                }
                                Err(error) => {
                                    let previous = feedback.measurement_error.as_ref()
                                        .map(|e| format!("{e}; ")).unwrap_or_default();
                                    feedback.measurement_error = Some(format!(
                                        "{previous}coverage collection failed: {error:#}"
                                    ));
                                    false
                                }
                            };
                            if let Some(message) = &feedback.measurement_error {
                                add_driver_check_record(DriverCheckRecord {
                                    program_id: program.id,
                                    category: DriverCheckCategory::CoverageCollectionError,
                                    error_message: Some(message.clone()),
                                    timestamp: chrono::Utc::now().to_rfc3339(),
                                });
                            }
                            let target_hit = feedback.target_hit(&bottleneck);
                            super::reporting::record_target_measurement(target_hit, measure_started.elapsed().as_secs_f64());
                            if target_hit == Some(false) { record_failure(FailureKind::TargetMiss); }
                            let feedback_text = feedback.prompt_text();
                            if has_new_cov || target_hit == Some(true) {
                                produced.push(BottleneckAndDriver {
                                    bottleneck_function: bottleneck.clone(),
                                    driver_id: program.id,
                                    thought: driver_from_llm.thought,
                                    target_feedback: feedback.clone(),
                                });
                            }
                            target_feedback = Some(feedback);
                            // Keep coverage gains. A measured target miss receives
                            // one directed retry, including on the last normal iteration.
                            if target_hit == Some(true) || (has_new_cov && target_hit.is_none()) {
                                return Ok(Some(produced));
                            }
                            last_err_msg = Some(feedback_text);
                            last_err_program = Some(driver_from_llm.driver);
                            if directed_attempt {
                                return Ok(if produced.is_empty() { None } else { Some(produced) });
                            }
                            if has_new_cov && target_hit == Some(false) {
                                directed_retry = true;
                            }
                            if !has_new_cov && target_feedback.as_ref()
                                .is_some_and(|f| f.measurement_error.is_none())
                            {
                                add_driver_check_record(DriverCheckRecord {
                                    program_id: program.id,
                                    category: DriverCheckCategory::CoverageNotIncreasedError,
                                    error_message: last_err_msg.clone(),
                                    timestamp: chrono::Utc::now().to_rfc3339(),
                                });
                            }
                        }
                        Err(program_error) => {
                            if matches!(&program_error, ProgramError::Syntax(_) | ProgramError::Link(_)) {
                                record_failure(FailureKind::CompileError);
                            }
                            error!("checked and saved driver for bottleneck function: {} failed, error message: {:?}", bottleneck.function.signature, program_error);
                            if let ProgramError::Coverage(message) = &program_error {
                                target_feedback = Some(TargetFeedback {
                                    measurement_error: Some(message.clone()),
                                    ..Default::default()
                                });
                            }
                            let (err_msg_str, err_program) = verbose_get_err_msg_and_program_from_check_failure_rw(
                                program_error, program.id, &shared_deopt,
                            )?;
                            last_err_program = Some(err_program);
                            last_err_msg = Some(err_msg_str);
                        }
                    }
                }

                info!("refine iteration: {}, elapsed time: {:?}", refine_iteration, start_time.elapsed());
                if !produced.is_empty() { return Ok(Some(produced)); }
                if let Some(err) = last_failure { return Err(err); }
                Ok(None)
                }).await
            })?;
        }
        tasks.finish().await
    })?;
    batch.commit(deopt, observer)?;
    Ok(new_drivers.into_iter().flatten().collect())
}

pub fn generate_drivers_from_uncovered_apis(
    uncovered_apis: Vec<&String>,
    deopt: &mut Deopt,
    instrumentation_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
) -> Result<Vec<BottleneckAndDriver>> {
    generate_drivers_from_uncovered_apis_with_limit(
        uncovered_apis,
        deopt,
        instrumentation_monitor,
        executor,
        observer,
        llm_record_file,
        usize::MAX,
    )
}

pub fn generate_drivers_from_uncovered_apis_with_limit(
    uncovered_apis: Vec<&String>,
    deopt: &mut Deopt,
    instrumentation_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
    limit: usize,
) -> Result<Vec<BottleneckAndDriver>> {
    if uncovered_apis.is_empty() {
        warn!("no uncovered apis provided");
        return Ok(Vec::new());
    }

    let project_name = get_library_name();
    let full_api_list: String = dump_func_gadgets_tostr();
    let rt = super::runtime()?;

    let max_select: usize = std::cmp::min(
        get_max_new_driver_for_uncovered_apis() as usize,
        uncovered_apis.len().min(limit),
    );
    if max_select == 0 {
        return Ok(Vec::new());
    }
    let selected_items: Vec<ApiPick> = select_apis_from_uncovered(
        &uncovered_apis,
        max_select,
        rt,
        llm_record_file,
        &project_name,
        &full_api_list,
        deopt,
    )?;

    generate_drivers_for_api_picks(
        selected_items,
        true,
        deopt,
        instrumentation_monitor,
        executor,
        observer,
        llm_record_file,
    )
}

pub fn generate_drivers_for_api_picks(
    selected_items: Vec<ApiPick>,
    include_reason: bool,
    deopt: &mut Deopt,
    instrumentation_monitor: &MyInstrumentationMonitor,
    executor: &Executor,
    observer: &mut Observer,
    llm_record_file: &mut File,
) -> Result<Vec<BottleneckAndDriver>> {
    if selected_items.is_empty() {
        return Ok(Vec::new());
    }
    let mut new_drivers = Vec::new();
    let project_name = get_library_name();
    let full_api_list = dump_func_gadgets_tostr();
    let rt = super::runtime()?;
    info!(
        "selected APIs: {:?}",
        selected_items
            .iter()
            .map(|p| &p.api_signature)
            .collect::<Vec<_>>()
    );
    let per_api_system_prompt = config::SYSTEM_LIGHTWEIGHT_TEMPLATE2
        .replace("{project}", &project_name)
        .replace("{APIs}", &full_api_list);

    // Concurrency: pure parallel per-pick tasks (attempts+compile+coverage within)
    let llm_file_arc: Arc<Mutex<File>> = Arc::new(Mutex::new(llm_record_file.try_clone()?));

    let batch = BatchState::new(deopt, observer);
    let shared_deopt = Arc::clone(&batch.deopt);
    let shared_observer = Arc::clone(&batch.observer);
    let shared_exec = Arc::new(executor.clone());
    let shared_static_info = Arc::new(
        instrumentation_monitor
            .static_info
            .lock()
            .map_err(|_| eyre::eyre!("monitor lock poisoned"))?
            .clone(),
    );

    let mut tasks = TaskBatch::new(deopt, "apis")?;
    let results = rt.block_on(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_LLM_REQUEST_PAR_N));


        for pick in selected_items.into_iter() {
            let permit = semaphore.clone();
            let per_api_system_prompt = per_api_system_prompt.clone();
            let project_name = project_name.clone();
            let llm_file_arc = Arc::clone(&llm_file_arc);
            let shared_deopt = Arc::clone(&shared_deopt);
            let shared_observer = Arc::clone(&shared_observer);
            let shared_exec = Arc::clone(&shared_exec);
            let shared_static_info = Arc::clone(&shared_static_info);

            let task_id = pick.api_signature.clone();
            tasks.spawn(task_id, async move {
                let _p = permit.acquire_owned().await?;
                with_target_deadline(async move {
                let mut last_failure: Option<eyre::Report> = None;
                let mut last_err_msg: Option<String> = None;
                let mut last_err_program: Option<String> = None;
                let mut session_id = None;
                let per_api_max_retry: usize = std::cmp::max(3, config::RETRY_N as usize);
                let mut attempts: usize = 0;

                while attempts < per_api_max_retry {
                    if let Err(err) = TargetDeadline::current().remaining() {
                        record_failure(FailureKind::Timeout);
                        last_failure = Some(err);
                        break;
                    }
                    attempts += 1;
                    let mut user_prompt = format!(
                        "Generate a complete fuzz driver function `LLVMFuzzerTestOneInput` to exercise this single API from `{project}`:\n\n{api}\n\nReason this API is easy to cover: {reason}.\nReturn JSON only as {{\"driver\":\"...\",\"thought\":\"...\"}}.",
                        project = project_name,
                        api = pick.api_signature,
                        reason = pick.reason,
                    );
                    if !include_reason {
                        user_prompt = format!("Generate a complete fuzz driver function `LLVMFuzzerTestOneInput` to exercise this single API from `{project_name}`:\n\n{}\n\nReturn JSON only as {{\"driver\":\"...\",\"thought\":\"...\"}}.", pick.api_signature);
                    }
                    if let (Some(err_msg), Some(err_prog)) = (&last_err_msg, &last_err_program) {
                        let adjust = config::ADJUST_ERROR_GENERATION_TEMPLATE
                            .replace("{bottleneck_function_signature}", &pick.api_signature)
                            .replace("{error_message}", err_msg)
                            .replace("{error_program}", err_prog);
                        user_prompt = format!("{user_prompt}\n{adjust}");
                    }

                    {
                        let mut file = llm_file_arc.lock().map_err(|_|eyre::eyre!("log lock poisoned"))?;
                        writeln!(
                            &mut *file,
                            "[{}]per-api driver request for {}:\nsystem:\n{}\nuser:\n{}",
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                            pick.api_signature,
                            per_api_system_prompt,
                            user_prompt
                        )?;
                    }

                    let response_result: Result<String> = request_with_deadline(async {
                    if config::is_provider_opencode() {
                        crate::agentgen::refiner_bridge::generate_api_driver_with_opencode(
                            &project_name,
                            &per_api_system_prompt,
                            &user_prompt,
                            &mut session_id,
                        ).await
                    } else {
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
                            Err(e) => {
                                error!("failed to create per-api request: {e:?}");
                                return Err(e);
                            }
                        };
                        request::get_chat_response(req).await.and_then(|resp| {
                            Ok(resp.choices.first()
                                .ok_or_else(|| eyre::eyre!("empty driver generation response"))?
                                .message.content.clone().unwrap_or_default())
                        })
                    }
                    }).await;
                    let response = match response_result {
                        Ok(v) => v,
                        Err(e) => {
                            record_request_failure(&e.to_string());
                            error!("failed to get per-api response: {e:?}");
                            last_failure = Some(e);
                            if TargetDeadline::current().remaining().is_err() { break; }
                            continue;
                        }
                    };
                    {
                        let mut file = llm_file_arc.lock().map_err(|_|eyre::eyre!("log lock poisoned"))?;
                        writeln!(
                            &mut *file,
                            "[{}]per-api driver response for {}:\n{}",
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                            pick.api_signature,
                            response
                        )?;
                    }
                    let json_candidate = request::opencode::extract_json_payload(&response)
                        .unwrap_or_else(|| response.clone());
                    let driver_from_llm = match serde_json::from_str::<DriverFromLLM>(&json_candidate) {
                        Ok(v) => v,
                        Err(e) => { record_failure(FailureKind::JsonError); warn!("parse driver_from_llm failed: {e:?}"); last_failure = Some(e.into()); continue; }
                    };
                    last_failure = None;
                    let raw_code: String = request::openai::strip_code_wrapper(&driver_from_llm.driver);
                    if let Err(e) = validate_no_bad_string_escapes(&raw_code) {
                        record_failure(FailureKind::CompileError);
                        warn!("rejecting per-api LLM driver due to bad escapes: {e}");
                        last_err_program = Some(raw_code);
                        last_err_msg = Some(format!("{e}"));
                        continue;
                    }
                    let mut program: Program = Program::new(&raw_code);
                    program.id = shared_deopt.with_mut(|d| d.inc_seed_id());

                    // Compile and execute against an immutable state snapshot.
                    // Use check_program_with_tracking to track LLM-generated drivers
                    let deopt_cloned = shared_deopt.with_read(|d| d.clone());
                    let has_err = check_program_with_tracking(&program, &deopt_cloned, &shared_exec)?;

                    // Step 2: save_program with write lock (fast, needs exclusive access)
                    let check_res = shared_deopt.with_mut(|d| save_program(&program, has_err, d))?;

                    if let Err(err) = check_res {
                        if matches!(&err, ProgramError::Syntax(_) | ProgramError::Link(_)) {
                            record_failure(FailureKind::CompileError);
                        }
                        let (msg, prog) = verbose_get_err_msg_and_program_from_check_failure_rw(err, program.id, &shared_deopt)?;
                        last_err_msg = Some(msg);
                        last_err_program = Some(prog);
                        continue;
                    }

                    if let Some(function) = shared_static_info.funcs.iter().find(|f| f.signature == pick.api_signature) {
                        let target = BottleneckFunction { function: function.clone(), ..Default::default() };
                        let started = std::time::Instant::now();
                        let feedback = measure_target(&program, &target, &shared_static_info, &shared_exec, &deopt_cloned);
                        super::reporting::record_target_measurement(feedback.target_hit(&target), started.elapsed().as_secs_f64());
                    }
                    let has_new_cov = shared_deopt.with_mut(|d| shared_observer.with_mut(|o| update_observer_and_queue_and_its_quality(&mut program, d, o)))?;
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

                    let (chosen_func_index, chosen_func) = shared_static_info.funcs.iter().enumerate()
                        .find(|(_, f)| f.signature == pick.api_signature)
                        .map(|(idx, func)| (Some(idx), func.clone()))
                        .unwrap_or_default();

                    let bottleneck = BottleneckFunction {
                        branch_value: Default::default(),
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
                    return Ok(Some(BottleneckAndDriver { bottleneck_function: bottleneck, driver_id: program.id, thought: driver_from_llm.thought, target_feedback: TargetFeedback { new_branch_count: program.get_quality().get_nr_unique_branches(), ..Default::default() } }));
                }

                if let Some(err) = last_failure { return Err(err); }
                Ok(None)
                }).await
            })?;
        }
        tasks.finish().await
    })?;
    batch.commit(deopt, observer)?;
    new_drivers.extend(results);
    Ok(new_drivers)
}

#[cfg(test)]
mod tests {
    use super::api_selection_batch_size;

    #[test]
    fn api_selection_scales_with_remaining_work() {
        for opencode in [true, false] {
            assert_eq!(api_selection_batch_size(0, opencode, None), 0);
            assert_eq!(api_selection_batch_size(1, opencode, None), 1);
            assert_eq!(
                api_selection_batch_size(2, opencode, None),
                if opencode { 1 } else { 2 }
            );
            assert_eq!(api_selection_batch_size(2, opencode, Some("100")), 2);
            assert_eq!(api_selection_batch_size(8, opencode, Some("3")), 3);
        }
        for invalid in [None, Some("0"), Some("bad"), Some("-1")] {
            assert_eq!(api_selection_batch_size(100, true, invalid), 1);
            assert_eq!(api_selection_batch_size(100, false, invalid), 30);
        }
    }
}
