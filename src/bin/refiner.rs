use std::collections::HashSet;
// use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::vec;

use async_openai::types::{
    ChatCompletionRequestMessage, CreateChatCompletionRequest, ResponseFormat,
};
use eyre::Result;
use log::{error, info, warn};

use prompt_fuzz::deopt::utils::get_library_headers;
use prompt_fuzz::dynamic_analysis_helper::{
    find_bottleneck_functions, generate_driver_for_bottleneck, BottleneckAndDriver,
    BottleneckFunction, DriverFromLLM, MinBinaryHeap, MiscStorage, MyInstrumentationMonitor,
    OSSFuzzIntrospector, BRANCH_DISTANCE_THRESHOLD, MAX_NEW_DRIVER_FOR_UNCOVERED_APIS,
    MAX_REFINE_ITERATION, NEW_DRIVER_FUZZ_TIME_OUT, NORMAL_FUZZ_TIME_OUT,
    USEFUL_BOTTLENECK_THRESHOLD,
};
use prompt_fuzz::execution::logger::ProgramError;
use prompt_fuzz::program::gadget::{dump_func_gadgets_tostr, FuncGadget};
// use prompt_fuzz::program::serde::Serialize;
use prompt_fuzz::program::Quality;
use prompt_fuzz::{
    config::{self, get_library_name},
    deopt::Deopt,
    execution::{logger::init_gtl, Executor},
    feedback::{
        // clang_coverage::{CodeCoverage, CovFunction},
        observer::Observer,
    },
    init_logger,
    program::Program,
};
use prompt_fuzz::{program, request};
// use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;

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
            "From the UNcovered API list below (subset of the `{project}` library), choose up to {k} APIs that can largely increase coverage while easy to invoke with a small fuzz driver, and give a short reason to explain why it is important and how to invoke it. Return JSON only as {{\"selected\":[{{\"api_signature\":\"...\",\"reason\":\"...\"}},...]}}.\nUncovered APIs:\n----------------------\n{apis}\n----------------------\nNote that the API signature you generated should be exactly the same as I listed above.{invalid}",
            project = project_name,
            k = need,
            apis = uncovered_block,
            invalid = invalid_note,
        );

        let req = if let Some(model) = config::get_model_for_api_gen() {
            match request::openai::create_chat_request_with_model(
                vec![
                    // ChatCompletionRequestMessage::System(selection_system.clone().into()),
                    ChatCompletionRequestMessage::User(selection_user.clone().into()),
                ],
                None,
                Some(ResponseFormat::JsonObject),
                model,
            ) {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to create selection request: {:?}", e);
                    break;
                }
            }
        } else {
            match request::openai::create_chat_request(
                vec![
                    // ChatCompletionRequestMessage::System(selection_system.clone().into()),
                    ChatCompletionRequestMessage::User(selection_user.clone().into()),
                ],
                None,
                Some(ResponseFormat::JsonObject),
            ) {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to create selection request: {:?}", e);
                    break;
                }
            }
        };

        let _ = writeln!(
            llm_record_file,
            "[{}]api selection request:\nsystem:\nuser:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            // selection_system,
            selection_user
        );

        let selection_resp_str: String = match rt.block_on(request::openai::get_chat_response(req))
        {
            Ok(v) => v.choices[0].message.content.clone().unwrap_or_default(),
            Err(e) => {
                error!("failed to get selection response: {:?}", e);
                String::new()
            }
        };

        let _ = writeln!(
            llm_record_file,
            "[{}]api selection response:\n{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            selection_resp_str
        );

        // If not JSON, retry the entire batch
        let parsed: ApiPickResp = match serde_json::from_str::<ApiPickResp>(&selection_resp_str) {
            Ok(r) => r,
            Err(_) => {
                warn!("selection not JSON; retry whole selection batch");
                continue;
            }
        };

        // Validate membership; keep valid, count invalid, dedup
        let mut seen: HashSet<String> = HashSet::new();
        let mut valid_new: Vec<ApiPick> = Vec::new();
        let mut invalid_names: Vec<String> = Vec::new();
        for item in parsed.selected.into_iter() {
            if !remaining.contains(&item.api_signature) {
                invalid_names.push(item.api_signature.clone());
                warn!("invalid api: {}", item.api_signature);
                continue;
            }
            if seen.insert(item.api_signature.clone()) {
                valid_new.push(item);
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
    let mut new_drivers: Vec<BottleneckAndDriver> = vec![];
    while !bottleneck_prior_queue.is_empty() {
        let bottleneck: BottleneckFunction = bottleneck_prior_queue.pop_min().unwrap();
        info!(
            "refining bottleneck function: {}",
            bottleneck.function.signature
        );
        let static_info = instrumention_monitor.static_info.lock().unwrap();

        let mut last_err_msg: Option<String> = None;
        let mut last_err_program: Option<String> = None;
        let mut last_thought: Option<String> = None;
        let mut refine_iteration = 0;
        let start_time = std::time::Instant::now();
        while refine_iteration < MAX_REFINE_ITERATION {
            refine_iteration += 1;
            let driver_from_llm_result = generate_driver_for_bottleneck(
                &bottleneck,
                &static_info,
                &instrumention_monitor,
                llm_record_file,
                &last_err_msg,
                &last_err_program,
                &last_thought,
            );
            let driver_from_llm: DriverFromLLM = match driver_from_llm_result {
                Ok(v) => v,
                Err(e) => {
                    warn!(
                        "driver generation failed for func {}: {}",
                        bottleneck.function.signature, e
                    );
                    continue;
                }
            };
            // record last thought for next iteration regardless of success
            last_thought = Some(driver_from_llm.thought.clone());
            info!(
                "generated driver for bottleneck function: {} successfully",
                bottleneck.function.signature
            );
            let mut program: Program = Program::new(&driver_from_llm.driver);
            program.id = deopt.inc_seed_id();
            let check_res: std::result::Result<(), ProgramError> =
                check_and_save_for_program(&program, deopt, executor);
            if check_res.is_ok() {
                info!(
                    "checked and saved driver for bottleneck function: {} successfully",
                    bottleneck.function.signature
                );
                new_drivers.push(BottleneckAndDriver {
                    bottleneck_function: bottleneck.clone(),
                    driver_id: program.id,
                    thought: driver_from_llm.thought,
                });
                let has_new_cov: bool =
                    update_observer_and_queue_and_its_quality(&mut program, deopt, observer);
                if has_new_cov {
                    info!(
                        "driver {} compiled and fuzzed and brought new coverage; break",
                        program.id
                    );
                    break;
                } else {
                    info!(
                        "driver {} compiled and fuzzed but brought no new coverage; continue refining",
                        program.id
                    );
                    // Provide feedback to next LLM iteration
                    last_err_msg = Some("Although the driver can be compiled and fuzzed, it does not bring any coverage-increasing".to_string());
                    last_err_program = Some(driver_from_llm.driver);
                    continue;
                }
            } else {
                let program_error: ProgramError = check_res.err().unwrap();
                error!("checked and saved driver for bottleneck function: {} failed, error message: {:?}", 
                bottleneck.function.signature, program_error);
                let err_msg_str_all: String = match program_error {
                    ProgramError::Syntax(err) => err,
                    ProgramError::Link(err) => err,
                    ProgramError::Hang(err) => err,
                    ProgramError::Fuzzer(err) => err,
                    ProgramError::Execute(err) => err,
                    ProgramError::Coverage(err) => err,
                };
                let err_msg_str: String = err_msg_str_all.lines().last().unwrap_or("").to_string();
                let err_program_path: PathBuf = deopt.get_work_seed_by_id(program.id).unwrap();
                let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
                last_err_program = Some(err_program);
                last_err_msg = Some(err_msg_str);
            }
        }

        info!(
            "refine iteration: {}, elapsed time: {:?}",
            refine_iteration,
            start_time.elapsed()
        );
    }
    new_drivers
}

fn generate_drivers_from_all_uncovered_apis(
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
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let max_select: usize = uncovered_apis.len();

    // Simplified: enumerate uncovered APIs directly (no LLM pre-selection)
    let mut selected_items: Vec<ApiPick> = uncovered_apis
        .iter()
        .take(max_select)
        .map(|sig| ApiPick {
            api_signature: (*sig).clone(),
            reason: "Uncovered API; attempt to cover it with a small fuzz driver.".to_string(),
        })
        .collect();

    info!(
        "selected APIs (enumerated): {:?}",
        selected_items
            .iter()
            .map(|s| s.api_signature.clone())
            .collect::<Vec<String>>()
    );

    // 2) For each selected API, generate driver using system (all APIs) and user (single API + reason)
    let per_api_system_prompt: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE_FOR_UNCOVERED_APIS
        .replace("{project}", &project_name);

    for pick in selected_items.drain(..) {
        let mut last_err_msg: Option<String> = None;
        let mut last_err_program: Option<String> = None;
        let per_api_max_retry: usize = config::RETRY_N as usize;
        let mut attempts: usize = 0;
        while attempts < per_api_max_retry {
            attempts += 1;
            let mut user_prompt = config::PER_API_DRIVER_USER_TEMPLATE
                .replace("{project}", &project_name)
                .replace("{api}", &pick.api_signature)
                .replace("{reason}", &pick.reason);
            if let (Some(err_msg), Some(err_prog)) = (&last_err_msg, &last_err_program) {
                let adjust = config::ADJUST_ERROR_GENERATION_TEMPLATE
                    .replace("{bottleneck_function_signature}", &pick.api_signature)
                    .replace("{error_message}", err_msg)
                    .replace("{error_program}", err_prog);
                user_prompt = format!("{}\n{}", user_prompt, adjust);
            }
            let req: CreateChatCompletionRequest = if let Some(model) = config::get_model_for_api_gen() {
                match request::openai::create_chat_request_with_model(
                    vec![
                        ChatCompletionRequestMessage::System(per_api_system_prompt.clone().into()),
                        ChatCompletionRequestMessage::User(user_prompt.clone().into()),
                    ],
                    None,
                    Some(ResponseFormat::JsonObject),
                    model,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to create per-api request: {:?}", e);
                        break;
                    }
                }
            } else {
                match request::openai::create_chat_request(
                    vec![
                        ChatCompletionRequestMessage::System(per_api_system_prompt.clone().into()),
                        ChatCompletionRequestMessage::User(user_prompt.clone().into()),
                    ],
                    None,
                    Some(ResponseFormat::JsonObject),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to create per-api request: {:?}", e);
                        break;
                    }
                }
            };
            let _ = writeln!(
                llm_record_file,
                "[{}]per-api driver request for {}:\nsystem:\n{}\nuser:\n{}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                pick.api_signature,
                per_api_system_prompt,
                user_prompt
            );
            let resp = match rt.block_on(request::openai::get_chat_response(req)) {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to get per-api response: {:?}", e);
                    break;
                }
            };
            let response: String = resp.choices[0].message.content.clone().unwrap_or_default();
            let _ = writeln!(
                llm_record_file,
                "[{}]per-api driver response for {}:\n{}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                pick.api_signature,
                response
            );
            let driver_from_llm: DriverFromLLM =
                match serde_json::from_str::<DriverFromLLM>(&response) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("parse driver_from_llm failed: {:?}, raw: {}", e, response);
                        continue;
                    }
                };
            let raw_code: String = request::openai::strip_code_wrapper(&driver_from_llm.driver);
            let mut program: Program = Program::new(&raw_code);
            program.id = deopt.inc_seed_id();
            let check_res: std::result::Result<(), ProgramError> =
                check_and_save_for_program(&program, deopt, executor);
            if let Err(err) = check_res {
                let err_msg_str_all = match err {
                    ProgramError::Syntax(s) => s,
                    ProgramError::Link(s) => s,
                    ProgramError::Hang(s) => s,
                    ProgramError::Fuzzer(s) => s,
                    ProgramError::Execute(s) => s,
                    ProgramError::Coverage(s) => s,
                };
                last_err_program = Some(raw_code);
                last_err_msg = Some(err_msg_str_all.lines().last().unwrap_or("").to_string());
                continue;
            }
            let has_new_cov: bool =
                update_observer_and_queue_and_its_quality(&mut program, deopt, observer);
            if !has_new_cov {
                last_err_program = Some(raw_code);
                last_err_msg =
                    Some("Driver compiled and ran but did not bring new coverage".to_string());
                continue;
            }

            // Map API to instrumented function metadata
            let static_info = instrumention_monitor.static_info.lock().unwrap();
            let mut chosen_func_index: Option<usize> = None;
            let mut chosen_func =
                prompt_fuzz::dynamic_analysis_helper::InstrumentedFunction::default();
            if let Some((idx, func)) = static_info
                .funcs
                .iter()
                .enumerate()
                .find(|(_, f)| f.signature == pick.api_signature)
            {
                chosen_func_index = Some(idx);
                chosen_func = func.clone();
            }
            drop(static_info);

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
            new_drivers.push(BottleneckAndDriver {
                bottleneck_function: bottleneck,
                driver_id: program.id,
                thought: driver_from_llm.thought,
            });

            // Success for this API; move to next
            info!(
                "generated driver for {} with new coverage",
                pick.api_signature
            );
            break;
        }
    }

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
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let max_select: usize = std::cmp::min(
        MAX_NEW_DRIVER_FOR_UNCOVERED_APIS as usize,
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

    // 2) For each selected API, generate driver using system (all APIs) and user (single API + reason)
    let per_api_system_prompt: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE2
        .replace("{project}", &project_name)
        .replace("{APIs}", &full_api_list);

    let mut selected_items = selected_items;
    for pick in selected_items.drain(..) {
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
            let req: CreateChatCompletionRequest = if let Some(model) = config::get_model_for_api_gen() {
                match request::openai::create_chat_request_with_model(
                    vec![
                        ChatCompletionRequestMessage::System(per_api_system_prompt.clone().into()),
                        ChatCompletionRequestMessage::User(user_prompt.clone().into()),
                    ],
                    None,
                    Some(ResponseFormat::JsonObject),
                    model,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to create per-api request: {:?}", e);
                        break;
                    }
                }
            } else {
                match request::openai::create_chat_request(
                    vec![
                        ChatCompletionRequestMessage::System(per_api_system_prompt.clone().into()),
                        ChatCompletionRequestMessage::User(user_prompt.clone().into()),
                    ],
                    None,
                    Some(ResponseFormat::JsonObject),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        error!("failed to create per-api request: {:?}", e);
                        break;
                    }
                }
            };
            let _ = writeln!(
                llm_record_file,
                "[{}]per-api driver request for {}:\nsystem:\n{}\nuser:\n{}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                pick.api_signature,
                per_api_system_prompt,
                user_prompt
            );
            let resp = match rt.block_on(request::openai::get_chat_response(req)) {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to get per-api response: {:?}", e);
                    break;
                }
            };
            let response: String = resp.choices[0].message.content.clone().unwrap_or_default();
            let _ = writeln!(
                llm_record_file,
                "[{}]per-api driver response for {}:\n{}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                pick.api_signature,
                response
            );
            let driver_from_llm: DriverFromLLM =
                match serde_json::from_str::<DriverFromLLM>(&response) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("parse driver_from_llm failed: {:?}, raw: {}", e, response);
                        continue;
                    }
                };
            let raw_code: String = request::openai::strip_code_wrapper(&driver_from_llm.driver);
            let mut program: Program = Program::new(&raw_code);
            program.id = deopt.inc_seed_id();
            let check_res: std::result::Result<(), ProgramError> =
                check_and_save_for_program(&program, deopt, executor);
            if let Err(err) = check_res {
                let err_msg_str_all = match err {
                    ProgramError::Syntax(s) => s,
                    ProgramError::Link(s) => s,
                    ProgramError::Hang(s) => s,
                    ProgramError::Fuzzer(s) => s,
                    ProgramError::Execute(s) => s,
                    ProgramError::Coverage(s) => s,
                };
                last_err_program = Some(raw_code);
                last_err_msg = Some(err_msg_str_all.lines().last().unwrap_or("").to_string());
                continue;
            }
            let has_new_cov: bool =
                update_observer_and_queue_and_its_quality(&mut program, deopt, observer);
            if !has_new_cov {
                last_err_program = Some(raw_code);
                last_err_msg =
                    Some("Driver compiled and ran but did not bring new coverage".to_string());
                continue;
            }

            // Map API to instrumented function metadata
            let static_info = instrumention_monitor.static_info.lock().unwrap();
            let mut chosen_func_index: Option<usize> = None;
            let mut chosen_func =
                prompt_fuzz::dynamic_analysis_helper::InstrumentedFunction::default();
            if let Some((idx, func)) = static_info
                .funcs
                .iter()
                .enumerate()
                .find(|(_, f)| f.signature == pick.api_signature)
            {
                chosen_func_index = Some(idx);
                chosen_func = func.clone();
            }
            drop(static_info);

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
            new_drivers.push(BottleneckAndDriver {
                bottleneck_function: bottleneck,
                driver_id: program.id,
                thought: driver_from_llm.thought,
            });

            // Success for this API; move to next
            info!(
                "generated driver for {} with new coverage",
                pick.api_signature
            );
            break;
        }
    }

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
        if !path.exists() { return Ok(()); }
        for entry in std::fs::read_dir(path)? {
            let entry: std::fs::DirEntry = entry?;
            let p: PathBuf = entry.path();
            if !p.is_file() { continue; }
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
                let req: CreateChatCompletionRequest =
                    request::openai::create_chat_request(vec![msg], None, None).unwrap();

                let llm_result = rt
                    .block_on(request::openai::get_chat_response(req))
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
    let misc_new = deopt.get_library_misc_dir()?.join(config::NEW_DRIVERS_DIR_NAME);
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

fn persist_new_drivers(new_drivers: &Vec<BottleneckAndDriver>, deopt: &Deopt, misc_path: &PathBuf) {
    // persist each driver file under misc/new_drivers
    let new_drivers_dir: PathBuf = misc_path.join(config::NEW_DRIVERS_DIR_NAME);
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
    for driver in usable_drivers.iter_mut() {
        match deopt.save_succ_program(&driver) {
            Ok(_) => {}
            Err(err) => {
                error!("save succ program failed: {:?}", err);
                continue;
            }
        }
        let coverage = match deopt.get_seed_coverage(driver.id) {
            Ok(coverage) => coverage,
            Err(err) => {
                error!("get seed coverage failed: {:?}", err);
                continue;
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
                continue;
            }
        }
        match deopt.update_seed_queue(driver.clone(), &coverage, has_new) {
            Ok(_) => {}
            Err(err) => {
                error!("update seed queue failed: {:?}", err);
                continue;
            }
        }
        observer.merge_coverage(&coverage);
    }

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
    info!("Using model: {}", model_name);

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
    let req: CreateChatCompletionRequest =
        match request::openai::create_chat_request(vec![system_msg, user_msg], None, None) {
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

fn main() -> Result<()> {
    let _t_main = stage_begin("Refiner main");
    config::init_openai_env();
    config::parse_config()?;
    init_logger()?;
    init_gtl();
    init_some_configurations();

    // record timings for each step
    let mut time_initial_driver_read_secs: u64 = 0;
    let mut time_initial_dynamic_collection_secs: u64 = 0;
    let mut time_find_bottleneck_secs: u64 = 0;
    let mut time_generate_new_drivers_secs: u64 = 0;
    let mut time_run_new_drivers_secs: u64 = 0;

    // record coverage counts
    let mut covered_branches_before_refine: u64 = 0;
    let mut covered_branches_after_refine: u64 = 0;
    let mut total_branches: u64 = 0;

    // test OpenAI connection
    test_openai_connection()?;

    let dir_path = config::CONFIG_INSTANCE
        .get()
        .unwrap()
        .read()
        .unwrap()
        .refine_drivers_dir
        .clone();
    assert!(dir_path.is_some());
    let dir_path: PathBuf = dir_path.unwrap();
    let target_library: String = get_library_name();

    let mut deopt: Deopt = Deopt::new(target_library.clone())?;
    let all_headers = get_library_headers(&deopt)?;
    info!("all headers: {:?}", all_headers);

    let executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    // let llm_handler: Box<dyn request::Handler> = Box::<request::openai::OpenAIHanler>::default();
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

    
    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let storage: MiscStorage = MiscStorage::new(misc_path.clone());
    let bottleneck_path: PathBuf = storage.bottleneck_path();
    let mut llm_record_file: File = storage.open_llm_record_append()?;

    for iteration in 0..config::REFINE_MAX_ITERS {
        if !instrumention_monitor.get_monitor_file_path().exists() {
            // TODO : check that even if the monitor file exists, is there exist new drivers different from previous run.
            let _t_stage = stage_begin("Initial driver extraction");
            let drivers: Vec<Program> = extract_drivers_from_dir(&dir_path, &mut deopt)?;
            time_initial_driver_read_secs = _t_stage.elapsed().as_secs();
            info!(
                "extracted {} drivers from base {:?} and {:?}",
                drivers.len(),
                dir_path,
                deopt.get_library_misc_dir().unwrap().join(config::NEW_DRIVERS_DIR_NAME)
            );

            // compile and run each driver to make sure they are correct, and collect their coverage
            let mut usable_drivers: Vec<Program> =
                check_and_save_and_update_for_programs(&drivers, &mut deopt, &mut observer, &executor);
            stage_end(&format!("(iter {}) Initial driver extraction", iteration + 1), _t_stage);
            let _t_stage = stage_begin("dynamic collection");
            info!("usable drivers: {}/{}", usable_drivers.len(), drivers.len());
            // run each driver for a while to collect their corpus,
            // and then use the corpus to collect dynamic information.
            // In this way, for each driver, we can collect the dynamic information
            let _timer_start = std::time::Instant::now();
            instrumention_monitor.run_drivers_and_collect_dynamic_info(
                &usable_drivers,
                &executor,
                &deopt,
                NORMAL_FUZZ_TIME_OUT,
            );
            time_initial_dynamic_collection_secs = _timer_start.elapsed().as_secs();
            stage_end(&format!("(iter {}) dynamic collection", iteration + 1), _t_stage);

            // record fingerprints of usable drivers so future runs can detect new ones
            for d in &usable_drivers {
                instrumention_monitor
                    .known_driver_fingerprints
                    .insert(d.fingerprint());
            }

            // update the observer with the new coverage
            for driver in usable_drivers.iter_mut() {
                update_observer_and_queue_and_its_quality(driver, &mut deopt, &mut observer);
            }

            save_deopt_monitor_observer(&deopt, &instrumention_monitor, &observer);
        } else {
            // Load existing artifacts
            load_deopt_monitor_observer(&mut deopt, &mut instrumention_monitor, &mut observer);

            // Detect and run only new drivers
            let _t_stage = stage_begin(&format!("(iter {}) Initial driver extraction", iteration + 1));
            let drivers: Vec<Program> = extract_drivers_from_dir(&dir_path, &mut deopt)?;
            time_initial_driver_read_secs = _t_stage.elapsed().as_secs();
            info!(
                "(iter {}) extracted {} drivers from base {:?} and {:?}",
                iteration + 1,
                drivers.len(),
                dir_path,
                deopt.get_library_misc_dir().unwrap().join(config::NEW_DRIVERS_DIR_NAME)
            );
            let known = &instrumention_monitor.known_driver_fingerprints;
            let new_drivers: Vec<Program> = drivers
                .into_iter()
                .filter(|p| !known.contains(&p.fingerprint()))
                .collect();

            if new_drivers.is_empty() {
                info!("(iter {}) no new drivers detected; skip dynamic collection", iteration + 1);
            } else {
                // compile/check only new drivers, update queue/observer for them
                let usable_new: Vec<Program> = check_and_save_and_update_for_programs(
                    &new_drivers,
                    &mut deopt,
                    &mut observer,
                    &executor,
                );
                info!("(iter {}) usable new drivers: {}/{}", iteration + 1, usable_new.len(), new_drivers.len());

                // collect dynamic info only for new usable drivers
                let _t_stage = stage_begin(&format!("(iter {}) dynamic collection (new drivers)", iteration + 1));
                let _timer_start = std::time::Instant::now();
                instrumention_monitor.run_drivers_and_collect_dynamic_info(
                    &usable_new,
                    &executor,
                    &deopt,
                    NORMAL_FUZZ_TIME_OUT,
                );
                time_initial_dynamic_collection_secs = _timer_start.elapsed().as_secs();
                stage_end(&format!("(iter {}) dynamic collection (new drivers)", iteration + 1), _t_stage);

                // append new fingerprints, then persist
                for d in &usable_new {
                    instrumention_monitor
                        .known_driver_fingerprints
                        .insert(d.fingerprint());
                }
                save_deopt_monitor_observer(&deopt, &instrumention_monitor, &observer);
            }
        }

        // find the uncovered *bottleneck functions* that can largely increase
        // coverage while likely covered by existing APIs
        let mut bottleneck_prior_queue: MinBinaryHeap<BottleneckFunction> = {
            if bottleneck_path.exists() {
                if let Ok(bk) = backup_with_iteration(&bottleneck_path, iteration) {
                    info!("(iter {}) backed up previous bottleneck_functions.json to {:?}", iteration + 1, bk);
                } else {
                    warn!("(iter {}) failed to back up previous bottleneck_functions.json", iteration + 1);
                }
            }
            let _t_stage = stage_begin(&format!("(iter {}) Bottleneck discovery", iteration + 1));
            let bottleneck_prior_queue = find_bottleneck_functions(
                &introspector,
                &instrumention_monitor,
                BRANCH_DISTANCE_THRESHOLD,
                USEFUL_BOTTLENECK_THRESHOLD,
                &mut llm_record_file,
            );
            storage.save_bottleneck_functions(&bottleneck_prior_queue);
            time_find_bottleneck_secs = _t_stage.elapsed().as_secs();
            stage_end(&format!("(iter {}) Bottleneck discovery", iteration + 1), _t_stage);
            info!("(iter {}) save bottleneck functions to {:?}", iteration + 1, bottleneck_path);
            bottleneck_prior_queue
        };

        let current_cov = observer.dump_global_states();
        info!("(iter {}) coverage before refine: {:?}", iteration + 1, current_cov);
        {
            let (covered, _total) = observer.get_global_branches().compute_branch_coverage();
            covered_branches_before_refine = covered as u64;
        }

        // assert!(
        //     !bottleneck_prior_queue.is_empty(),
        //     "no bottleneck functions found"
        // );

        let new_driver_vec_path: PathBuf = storage.driver_vec_path();

        if new_driver_vec_path.exists() {
            if let Ok(bk) = backup_with_iteration(&new_driver_vec_path, iteration) {
                info!("(iter {}) backed up previous new_driver_vec.json to {:?}", iteration + 1, bk);
            } else {
                warn!("(iter {}) failed to back up previous new_driver_vec.json", iteration + 1);
            }
        }

        let _t_stage = stage_begin(&format!("(iter {}) Generate new drivers", iteration + 1));
        let new_drivers: Vec<BottleneckAndDriver> = if iteration == 0 {
            let api_coverage = observer.get_api_covered_status();
            info!("(iter {}) api coverage: {:?}", iteration + 1, api_coverage);
            let uncovered_apis_owned: Vec<String> = api_coverage
                .iter()
                .filter(|(_, covered)| !*covered)
                .map(|(api, _)| api.clone())
                .collect();
            let uncovered_apis: Vec<&String> = uncovered_apis_owned.iter().collect();
            info!("(iter {}) uncovered APIs: {:?}", iteration + 1, uncovered_apis);
            generate_drivers_from_uncovered_apis(
                uncovered_apis,
                &mut deopt,
                &instrumention_monitor,
                &executor,
                &mut observer,
                &mut llm_record_file,
            )
        } else {
            if !bottleneck_prior_queue.is_empty() {
                info!(
                    "(iter {}) discovered {} bottleneck functions, generate new drivers from bottleneck functions",
                    iteration + 1,
                    bottleneck_prior_queue.len()
                );
                generate_drivers_from_bottlenecks(
                    &mut bottleneck_prior_queue,
                    &mut deopt,
                    &instrumention_monitor,
                    &executor,
                    &mut observer,
                    &mut llm_record_file,
                )
            } else {
                warn!("no bottleneck functions found, skip driver generation");
                vec![]
            }
        };

        storage.save_driver_vec(&new_drivers);
        time_generate_new_drivers_secs = _t_stage.elapsed().as_secs();
        stage_end(&format!("(iter {}) Generate new drivers", iteration + 1), _t_stage);
        info!("save new driver statuses to {:?}", new_driver_vec_path);


        info!(
            "persist new drivers to {:?} for better presentation",
            misc_path.join(config::NEW_DRIVERS_DIR_NAME)
        );
        persist_new_drivers(&new_drivers, &deopt, &misc_path);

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

        // run drivers for a while to collect their coverage
        let _t_stage = stage_begin("Run refined drivers and collect dynamic info");
        instrumention_monitor.run_drivers_and_collect_dynamic_info(
            &refined_driver_programs,
            &executor,
            &deopt,
            NEW_DRIVER_FUZZ_TIME_OUT,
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
            USEFUL_BOTTLENECK_THRESHOLD,
            &mut llm_record_file,
        );

        let current_cov = observer.dump_global_states();
        info!("(iter {}) coverage after refine: {:?}", iteration + 1, current_cov);
        {
            let (covered, total) = observer.get_global_branches().compute_branch_coverage();
            covered_branches_after_refine = covered as u64;
            total_branches = total as u64;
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
            "(iter {}) covered bottleneck functions: {}/{}",
            iteration + 1,
            covered_func_num,
            new_drivers.len()
        );
        info!(
            "(iter {}) unique covered bottleneck functions: {}/{}",
            iteration + 1,
            unique_covered_func.len(),
            USEFUL_BOTTLENECK_THRESHOLD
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
        let summary_path: PathBuf = misc_path.join(format!("refiner_summary_{}.json", iteration + 1));
        let summary_json = serde_json::json!({
            "timings_secs": {
                "initial_driver_read": time_initial_driver_read_secs,
                "initial_dynamic_collection": time_initial_dynamic_collection_secs,
                "bottleneck_discovery": time_find_bottleneck_secs,
                "driver_generation": time_generate_new_drivers_secs,
                "refined_driver_run": time_run_new_drivers_secs
            },
            "coverage": {
                "covered_before_refine": covered_branches_before_refine,
                "covered_after_refine": covered_branches_after_refine,
                "total_branches": total_branches
            },
            "bottlenecks": {
                "covered_count": covered_func_num,
                "unique_covered_count": unique_covered_func.len(),
                "new_drivers_count": new_drivers.len(),
                "useful_bottleneck_threshold": USEFUL_BOTTLENECK_THRESHOLD
            },
            "introspector_uncovered": {
                "covered_count": covered_oss_uncovered,
                "total_count": total_oss_uncovered
            }
        });
        std::fs::write(
            &summary_path,
            serde_json::to_string_pretty(&summary_json).unwrap(),
        )
        .unwrap();
        info!("(iter {}) save refiner summary to {:?}", iteration + 1, summary_path);
    }
    let _t_stage = stage_begin("Persist artifacts");
    // save the final observer snapshot to a new file under misc
    let final_observer_path: PathBuf = misc_path.join(format!("observer_final.json"));
    observer.save_to_path(&final_observer_path).unwrap();
    info!("save final observer to {:?}", final_observer_path);
    stage_end("Persist artifacts", _t_stage);
    stage_end("Refiner main", _t_main);
    Ok(())
}

fn backup_with_iteration(original: &std::path::Path, iteration: usize) -> std::io::Result<std::path::PathBuf> {
    let parent = original.parent().unwrap_or(std::path::Path::new("."));
    let stem = original.file_stem().and_then(|s| s.to_str()).unwrap_or("backup");
    let ext = original.extension().and_then(|e| e.to_str()).unwrap_or("");
    let backup_name = if ext.is_empty() {
        format!("{}_iter{}", stem, iteration)
    } else {
        format!("{}_iter{}.{}", stem, iteration, ext)
    };
    let backup_path = parent.join(backup_name);
    std::fs::copy(original, &backup_path)?;
    Ok(backup_path)
}
