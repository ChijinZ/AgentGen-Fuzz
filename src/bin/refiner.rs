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
    extract_useful_error_message, find_bottleneck_functions, generate_driver_for_bottleneck, BottleneckAndDriver,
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

        let req = match request::openai::create_chat_request(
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
                info!("err_msg_str_all: {:?}", err_msg_str_all);
                // let err_msg_str: String = err_msg_str_all.lines().last().unwrap_or("").to_string();
                let err_program_path: PathBuf = deopt.get_work_seed_by_id(program.id).unwrap();
                let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
                last_err_program = Some(err_program);
                last_err_msg = Some(err_msg_str_all);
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
            let req: CreateChatCompletionRequest = match request::openai::create_chat_request(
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
                let err_msg_str_all: String = match err {
                    ProgramError::Syntax(s) => s,
                    ProgramError::Link(s) => s,
                    ProgramError::Hang(s) => s,
                    ProgramError::Fuzzer(s) => s,
                    ProgramError::Execute(s) => s,
                    ProgramError::Coverage(s) => s,
                };
                last_err_program = Some(raw_code);
                let full_err_msg: &String = &err_msg_str_all;
                let concise_err_msg: String = extract_useful_error_message(full_err_msg)
                    .unwrap_or_else(|| full_err_msg.clone());
                last_err_msg = Some(concise_err_msg);
                // last_err_msg = Some(err_msg_str_all.lines().last().unwrap_or("").to_string());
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
            info!("generated driver for {} with new coverage", pick.api_signature);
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
    for entry in std::fs::read_dir(dir_path)? {
        let entry: std::fs::DirEntry = entry?;
        let path: PathBuf = entry.path();
        if path.is_file() {
            let ext: Option<&std::ffi::OsStr> = path.extension();
            if let Ok(mut program) = Program::load_from_path(&path) {
                info!("load program from {:?} with promptfuzz builtin", path);
                program.set_ext(ext);
                programs.push(program);
            } else {
                // we need to use LLM to extract its funcgadgets combination
                let driver_content: String = std::fs::read_to_string(&path).unwrap();
                let re = Regex::new(r"(LLVMFuzzerTestOneInput)_\d+").unwrap();
                let driver_content = re.replace_all(&driver_content, "$1");

                let gadget_signature_with_index: String = func_gadgets
                    .iter()
                    .enumerate()
                    .map(|(index, gadget)| (index, gadget.gen_signature()))
                    .map(|(index, signature)| format!("{}: {}", index, signature))
                    .collect::<Vec<String>>()
                    .join("\n");

                let prompt_str: String = config::SYSTEM_EXTRACT_GADGET_TEMPLATE
                    .replace("{project}", &get_library_name())
                    .replace("{gadgets}", &gadget_signature_with_index)
                    .replace("{driver}", &driver_content);
                let msg: ChatCompletionRequestMessage =
                    ChatCompletionRequestMessage::System(prompt_str.into());
                let req: CreateChatCompletionRequest =
                    request::openai::create_chat_request(vec![msg], None, None).unwrap();

                let llm_result = rt
                    .block_on(request::openai::get_chat_response(req))
                    .unwrap();

                assert_eq!(llm_result.choices.len(), 1);
                // it will answer with a list of func_gadgets' index, separated by comma. e.g., "1,3,5"
                let content: String = llm_result.choices[0]
                    .message
                    .content
                    .clone()
                    .unwrap_or_default();
                info!("content: {:?}", content);
                let func_gadget_indices: Vec<usize> = content
                    .split(",")
                    .map(|x| {
                        if let Ok(index) = x.parse::<usize>() {
                            index
                        } else {
                            usize::MAX
                        }
                    })
                    .collect();
                info!(
                    "LLM extracted func_gadget_indices: {:?}",
                    func_gadget_indices
                );
                // info!("func_gadgets length: {:?}", func_gadgets.len());

                let mut program = Program::new(&driver_content);
                program.combination = func_gadget_indices
                    .iter()
                    .filter_map(|&index| {
                        if index < func_gadgets.len() {
                            let func_gadget = func_gadgets.get(index).unwrap();
                            if driver_content.contains(&func_gadget.name) {
                                Some(func_gadget)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                    .collect();
                program.set_ext(ext);
                info!(
                    "LLM  extracted func_gadgets length: {:?},
                    verified func_gadgets length: {:?}",
                    func_gadget_indices.len(),
                    program.combination.len()
                );
                // info!("program combination: {:?}", program.combination);
                info!("load program from {:?} with LLM", path);
                programs.push(program);
            }
        }
    }

    for (_index, program) in programs.iter_mut().enumerate() {
        program.set_quality(Quality::default());
        program.id = deopt.inc_seed_id();
        // program.id = _index;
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
    let new_drivers_dir: PathBuf = misc_path.join("new_drivers");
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
    let time_run_new_drivers_secs: u64;

    // record coverage counts
    let covered_branches_before_refine: u64;
    let covered_branches_after_refine: u64;
    let total_branches: u64;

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
    info!("dir_path: {:?}", dir_path);
    let dir_path: PathBuf = dir_path.unwrap();
    let target_library: String = get_library_name();
    info!("target_library: {:?}", target_library);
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

    if !instrumention_monitor.get_monitor_file_path().exists() {
        let _t_stage = stage_begin("Initial driver extraction");
        let drivers: Vec<Program> = extract_drivers_from_dir(&dir_path, &mut deopt)?;
        time_initial_driver_read_secs = _t_stage.elapsed().as_secs();
        info!("extracted {} drivers from {:?}", drivers.len(), dir_path);

        // compile and run each driver to make sure they are correct, and collect their coverage
        let mut usable_drivers: Vec<Program> =
            check_and_save_and_update_for_programs(&drivers, &mut deopt, &mut observer, &executor);
        stage_end("Initial driver extraction", _t_stage);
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
        stage_end("dynamic collection", _t_stage);

        // update the observer with the new coverage
        for driver in usable_drivers.iter_mut() {
            update_observer_and_queue_and_its_quality(driver, &mut deopt, &mut observer);
        }

        save_deopt_monitor_observer(&deopt, &instrumention_monitor, &observer);
    } else {
        load_deopt_monitor_observer(&mut deopt, &mut instrumention_monitor, &mut observer);
    }

    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let storage: MiscStorage = MiscStorage::new(misc_path.clone());
    let bottleneck_path: PathBuf = storage.bottleneck_path();
    let mut llm_record_file: File = storage.open_llm_record_append()?;

    // find the uncovered *bottleneck functions* that can largely increase
    // coverage while likely covered by existing APIs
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
            USEFUL_BOTTLENECK_THRESHOLD,
            &mut llm_record_file,
        );
        storage.save_bottleneck_functions(&bottleneck_prior_queue);
        time_find_bottleneck_secs = _t_stage.elapsed().as_secs();
        stage_end("Bottleneck discovery", _t_stage);
        info!("save bottleneck functions to {:?}", bottleneck_path);
        bottleneck_prior_queue
    };

    let current_cov = observer.dump_global_states();
    info!("coverage before refine: {:?}", current_cov);
    {
        let (covered, _total) = observer.get_global_branches().compute_branch_coverage();
        covered_branches_before_refine = covered as u64;
    }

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
        misc_path.join("new_drivers")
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
    info!("coverage after refine: {:?}", current_cov);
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
        "covered bottleneck functions: {}/{}",
        covered_func_num,
        new_drivers.len()
    );
    info!(
        "unique covered bottleneck functions: {}/{}",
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
    let summary_path: PathBuf = misc_path.join("refiner_summary.json");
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
    stage_end("Persist artifacts", _t_stage);
    stage_end("Refiner main", _t_main);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prompt_fuzz::execution::Executor;
    use prompt_fuzz::execution::logger::ProgramError;
    use prompt_fuzz::program::Program;
    use prompt_fuzz::deopt::Deopt;
    use prompt_fuzz::config;

    const TEST_PROJECT: &str = "lcms_tests";

    // Copy the real config to a test-only data dir so Deopt can initialize
    fn ensure_test_data_dir() -> eyre::Result<()> {
        let crate_dir = prompt_fuzz::deopt::Deopt::get_crate_dir()?;
        let src = std::path::Path::new(crate_dir).join("data/lcms/config.yaml");
        let dst_dir = std::path::Path::new(crate_dir).join(format!("data/{}", TEST_PROJECT));
        std::fs::create_dir_all(&dst_dir)?;
        let dst = dst_dir.join("config.yaml");
        if !dst.exists() {
            std::fs::copy(src, &dst)?;
        }
        Ok(())
    }

    // Helper function to create test program
    fn create_test_program(content: &str, id: usize) -> Program {
        let mut program = Program::new(content);
        program.id = id;
        program
    }

    fn setup_test_env() -> Result<(Deopt, Executor), Box<dyn std::error::Error>> {
        // make clang++ visible (no source changes)
        let llvm_bin = "/root/llvm-17/release/INSTALL/bin";
        let old_path = std::env::var("PATH").unwrap_or_default();
        if !old_path.split(':').any(|p| p == llvm_bin) {
            std::env::set_var("PATH", format!("{llvm_bin}:{old_path}"));
        }

        // config and runtime init
        config::Config::init_test(TEST_PROJECT);
        init_gtl();
        init_some_configurations();

        // ensure test-only data dir exists with a proper config.yaml
        ensure_test_data_dir()?;

        // use the test-only project name so output goes to output/lcms_tests/...
        let mut deopt = Deopt::new(TEST_PROJECT.to_string())?;

        // make required dirs and minimal toolchain scaffold for compile/link
        std::fs::create_dir_all(deopt.get_library_output_dir()?)?;
        std::fs::create_dir_all(deopt.get_library_seed_dir()?)?;
        std::fs::create_dir_all(deopt.get_library_succ_seed_dir()?)?;
        std::fs::create_dir_all(deopt.get_library_misc_dir()?)?;
        std::fs::create_dir_all(deopt.get_library_build_dir()?)?;
        let include_dir = deopt.get_library_build_header_path()?;
        std::fs::create_dir_all(&include_dir)?;
        let hdr = include_dir.join("lcms2.h");
        if !hdr.exists() { std::fs::write(&hdr, "// stub lcms2.h\n")?; }
        let lib_dir = deopt.get_library_build_lib_path()?;
        std::fs::create_dir_all(&lib_dir)?;
        for name in ["liblcms2_fuzzer.a", "liblcms2_san.a", "liblcms2_cov.a"] {
            let lib = lib_dir.join(name);
            if !lib.exists() {
                let _ = std::process::Command::new("ar").args(["rcs", lib.to_str().unwrap()]).status()?;
            }
        }

        // start seed ids from 1 so you get work/id_000001
        deopt.seed_id = 1;

        let executor = Executor::new(&deopt)?;
        Ok((deopt, executor))
    }

    #[test]
    fn test_check_and_save_for_program() {
        // Setup test environment
        let (mut deopt, executor) = setup_test_env().expect("setup failed");

        // Test Case 1: Valid program that should succeed
        let valid_program = create_test_program(
            r#"
            #include <lcms2.h>
            extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
                if(size<0) return 0;
            }
            "#,
            1
        );
        
        let result = check_and_save_for_program(&valid_program, &mut deopt, &executor);
        let program_error: ProgramError = result.err().unwrap();
        println!("error message: {:?}", program_error);
        let err_msg_str_all: String = match program_error {
            ProgramError::Syntax(err) => err,
            ProgramError::Link(err) => err,
            ProgramError::Hang(err) => err,
            ProgramError::Fuzzer(err) => err,
            ProgramError::Execute(err) => err,
            ProgramError::Coverage(err) => err,
        };
        println!("err_msg_str_all: {:?}", err_msg_str_all);
        let err_msg_str: String = err_msg_str_all.lines().last().unwrap_or("").to_string();
        println!("err_msg_str: {:?}", err_msg_str);
        let err_program_path: PathBuf = deopt.get_work_seed_by_id(valid_program.id).unwrap();
        println!("err_program_path: {:?}", err_program_path);
        let err_program: String = std::fs::read_to_string(&err_program_path).unwrap();
        println!("err_program: {:?}", err_program);
        let last_err_program = Some(err_program);
        let last_err_msg = Some(err_msg_str);
        println!("last_err_program: {:?}", last_err_program);
        println!("last_err_msg: {:?}", last_err_msg);
        // assert!(result.is_ok(), "Valid program should be accepted");

        // Cleanup test files
        let _ = std::fs::remove_dir_all(deopt.get_library_output_dir().unwrap());
    }

    // #[test]
    // fn test_error_message_extraction() {
    //     // Ensure env and dirs are set up exactly like the working test
    //     let (mut deopt, executor) = setup_test_env().expect("Failed to setup test environment");

    //     // Helper: mimic production extraction (take last line from ProgramError payload)
    //     fn extract_final_line(e: &ProgramError) -> String {
    //         let raw = match e {
    //             ProgramError::Syntax(m)
    //             | ProgramError::Link(m)
    //             | ProgramError::Execute(m)
    //             | ProgramError::Fuzzer(m)
    //             | ProgramError::Coverage(m)
    //             | ProgramError::Hang(m) => m,
    //         };
    //         raw.lines().last().unwrap_or("").to_string()
    //     }

    //     // Case 1: Syntax error (missing semicolon)
    //     let prog_syntax = create_test_program(
    //         r#"
    //         #include <lcms2.h>
    //         int main() {
    //             return 0   // <- missing semicolon
    //         }
    //         "#,
    //         1001,
    //     );
    //     let res = check_and_save_for_program(&prog_syntax, &mut deopt, &executor);
    //     match res {
    //         Err(e @ ProgramError::Syntax(_)) => {
    //             let last = extract_final_line(&e);
    //             println!("[syntax] final line: {}", last);
    //             assert!(!last.is_empty());
    //         }
    //         _ => panic!("Expected a Syntax error"),
    //     }

    //     // Case 2: Link error (undefined symbol)
    //     let prog_link = create_test_program(
    //         r#"
    //         #include <lcms2.h>
    //         extern "C" void undefined_function();
    //         int main() { undefined_function(); return 0; }
    //         "#,
    //         1002,
    //     );
    //     let res = check_and_save_for_program(&prog_link, &mut deopt, &executor);
    //     match res {
    //         Err(e @ ProgramError::Link(_)) => {
    //             let last = extract_final_line(&e);
    //             println!("[link] final line: {}", last);
    //             assert!(!last.is_empty());
    //             // often contains "undefined reference" on lld/gnu ld
    //             // (don't hard assert; toolchains differ)
    //         }
    //         _ => panic!("Expected a Link error"),
    //     }

    //     // Case 3: Execute error (ASan crash)
    //     let prog_exec = create_test_program(
    //         r#"
    //         #include <stdint.h>
    //         extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    //             int *p = (int*)0;
    //             *p = 1;  // crash
    //             return 0;
    //         }
    //         int main(int argc, char** argv) { return LLVMFuzzerTestOneInput((const uint8_t*)"A", 1); }
    //         "#,
    //         1003,
    //     );
    //     let res = check_and_save_for_program(&prog_exec, &mut deopt, &executor);
    //     match res {
    //         Err(e @ ProgramError::Execute(_)) => {
    //             let last = extract_final_line(&e);
    //             println!("[execute] final line: {}", last);
    //             assert!(!last.is_empty());
    //             // ASan often ends with a SUMMARY line; not hard asserting to keep it portable
    //         }
    //         _ => panic!("Expected an Execute error"),
    //     }
    // }
}