use std::path::Path;
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque},
    ffi::CString,
    fmt,
    hash::{Hash, Hasher},
    io::{self, BufRead, Read},
    path::PathBuf,
    // process::exit,
    sync::{atomic::AtomicUsize, Mutex},
    time::Duration,
};

use async_openai::types::{ChatCompletionRequestMessage, CreateChatCompletionRequest};
use log::{debug, error, info, trace, warn};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::Write;
use strsim::normalized_levenshtein;

use crate::{
    config::{self, get_library_name},
    deopt::Deopt,
    execution::Executor,
    program::{
        gadget::dump_func_gadgets_tostr, serde::Serialize as PSerialize, transform::Transformer,
        Program,
    },
    request::{self, openai::strip_code_wrapper},
};
// use memmap::{Mmap, MmapOptions};
use rand::{random, seq::IteratorRandom};
use rayon::prelude::*;

// they are the constants from instrumentations, should be
// consistent with the instrumentation code.
pub const SHM_SIZE: usize = 1 << 28;
pub const MAX_JUMPS_SIZE: usize = 1 << 19;
pub const TRUE_FALSE_SIZE: usize = 1 << 1;
pub const MAX_FUNCS_SIZE: usize = 1 << 20;
pub const MAX_API_SIZE: usize = 1 << 7;

pub const BRANCH_DISTANCE_THRESHOLD: u64 = 3;
pub const USEFUL_BOTTLENECK_THRESHOLD: u64 = 40;

pub const NORMAL_FUZZ_TIME_OUT: u64 = 60 * 60 * 2; // in seconds
pub const NEW_DRIVER_FUZZ_TIME_OUT: u64 = 60 * 60 * 6; // in seconds

pub const MAX_REFINE_ITERATION: u64 = 10;

pub const MAX_NEW_DRIVER_FOR_UNCOVERED_APIS: u64 = 30;
pub const MAX_RETRY_FOR_UNCOVERED_APIS: u64 = 5;

fn env_u64_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

pub fn get_normal_fuzz_timeout_secs() -> u64 {
    env_u64_or("AGENTGEN_NORMAL_FUZZ_TIMEOUT_SECS", NORMAL_FUZZ_TIME_OUT)
}

pub fn get_new_driver_fuzz_timeout_secs() -> u64 {
    env_u64_or("AGENTGEN_NEW_DRIVER_FUZZ_TIMEOUT_SECS", NEW_DRIVER_FUZZ_TIME_OUT)
}

pub fn get_max_refine_iteration() -> u64 {
    env_u64_or("AGENTGEN_MAX_REFINE_ITERATION", MAX_REFINE_ITERATION)
}

pub fn get_refine_rounds() -> usize {
    env_u64_or("AGENTGEN_REFINE_ROUNDS", 1).clamp(1, 10) as usize
}

pub fn get_max_intra_per_func() -> usize {
    env_u64_or("AGENTGEN_MAX_INTRA_PER_FUNC", 2).clamp(1, usize::MAX as u64) as usize
}

pub fn get_useful_bottleneck_threshold() -> u64 {
    env_u64_or("AGENTGEN_USEFUL_BOTTLENECK_THRESHOLD", USEFUL_BOTTLENECK_THRESHOLD)
}

pub fn get_branch_distance_threshold() -> u64 {
    env_u64_or("AGENTGEN_BRANCH_DISTANCE_THRESHOLD", BRANCH_DISTANCE_THRESHOLD)
}

fn branch_distance_thresholds(initial: u64, fallback_limit: u64) -> Vec<u64> {
    let mut thresholds = vec![initial];
    for threshold in [5, fallback_limit] {
        if threshold > *thresholds.last().unwrap() && threshold <= fallback_limit {
            thresholds.push(threshold);
        }
    }
    thresholds
}

pub fn get_max_new_driver_for_uncovered_apis() -> u64 {
    env_u64_or(
        "AGENTGEN_MAX_NEW_DRIVER_FOR_UNCOVERED_APIS",
        MAX_NEW_DRIVER_FOR_UNCOVERED_APIS,
    )
}

// Global concurrency limit for parallel LLM requests
pub const MAX_LLM_REQUEST_PAR_N: usize = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EasyOrNotFromLLM {
    pub is_easy: bool,
    pub thought: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverFromLLM {
    pub driver: String,
    pub thought: String,
}

#[derive(Debug)]
pub enum RefineError {
    Io(io::Error),
    OpenAI(String),
    Serde(String),
    Runtime(String),
}

impl fmt::Display for RefineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefineError::Io(e) => write!(f, "IO error: {}", e),
            RefineError::OpenAI(e) => write!(f, "OpenAI error: {}", e),
            RefineError::Serde(e) => write!(f, "Serde error: {}", e),
            RefineError::Runtime(e) => write!(f, "Runtime error: {}", e),
        }
    }
}

impl std::error::Error for RefineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self { RefineError::Io(err) => Some(err), _ => None }
    }
}

impl From<io::Error> for RefineError {
    fn from(e: io::Error) -> Self {
        RefineError::Io(e)
    }
}

mod heap;
pub use heap::MinBinaryHeap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckAndDriver {
    pub bottleneck_function: BottleneckFunction,
    pub driver_id: usize,
    pub thought: String,
}

pub fn extract_useful_error_message(s: &str) -> Option<String> {
    let start = s.find("ERROR:")?;
    let rest = &s[start..];
    if let Some(end_rel) = rest.find("SUMMARY") {
        Some(rest[..end_rel].to_string())
    } else {
        Some(rest.to_string())
    }
}

pub async fn generate_driver_for_bottleneck(
    bottleneck_function: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
) -> Result<DriverFromLLM, RefineError> {
    generate_driver_for_bottleneck_with_session(
        bottleneck_function,
        static_info,
        driver_path_cc,
        driver_path_c,
        prompt_record_file,
        last_error_msg,
        last_error_program,
        last_thought,
        &mut None,
    )
    .await
}

pub async fn generate_driver_for_bottleneck_with_session(
    bottleneck_function: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
    session_id: &mut Option<String>,
) -> Result<DriverFromLLM, RefineError> {
    if config::is_provider_opencode() {
        return crate::agentgen::refiner_bridge::generate_driver_for_bottleneck_with_opencode_session(
            bottleneck_function,
            static_info,
            driver_path_cc,
            driver_path_c,
            prompt_record_file,
            last_error_msg,
            last_error_program,
            last_thought,
            session_id,
        )
        .await;
    }

    let project_name: String = get_library_name();
    let bottleneck_func_signature: &str = &bottleneck_function.function.signature;

    let mut driver_path: PathBuf = driver_path_cc;
    if !driver_path.exists() {
        driver_path = driver_path_c;
    }

    // open driver file and get the driver content
    let driver_file = std::fs::File::open(&driver_path).map_err(|e| {
        error!(
            "failed to open driver file: {:?}, err: {:?}",
            &driver_path, e
        );
        e
    })?;
    let mut driver_reader = std::io::BufReader::new(driver_file);
    let mut original_driver_content: String = String::new();
    driver_reader
        .read_to_string(&mut original_driver_content)
        .unwrap();

    // let (original_driver_content, _removed_lines) =
    //     clean_comments_from_string(&original_driver_content);
    // // debug!("removed lines: {}", removed_lines);

    let caller = static_info
        .funcs
        .get(bottleneck_function.most_relevant_caller_id)
        .unwrap();
    // let caller_func_body: String =
    //     get_code_between_lines(&caller.file_path, caller.start_line, caller.end_line);
    let _caller_func_body: String =
        get_code_between_lines(&caller.file_path, caller.start_line, caller.end_line);

    let covered_jump_number: usize = bottleneck_function.most_relevant_path.len()
        - bottleneck_function.number_of_uncover_jumps_along_the_path as usize;
    let mut uncovered_branch_condition_bodies: Vec<String> = vec![];
    for (jump_count_along_the_path, jump) in
        bottleneck_function.most_relevant_path.iter().enumerate()
    {
        if jump_count_along_the_path < covered_jump_number {
            continue;
        }
        let jump_info = static_info.jumps.get(jump.jump_id).unwrap();
        let body = get_code_between_lines(&caller.file_path, jump_info.line, jump_info.line);
        let true_or_false: String = if jump.jump_direction == 1 {
            "true".to_string()
        } else {
            "false".to_string()
        };
        let comment = format!("// this branch need to be {}", true_or_false);
        let body = format!("{}{}", body, comment);
        uncovered_branch_condition_bodies.push(body);
    }
    let uncovered_branch_condition_bodies_str: String =
        uncovered_branch_condition_bodies.join("\n");

    // let certain_api = static_info
    //     .funcs
    //     .get(bottleneck_function.most_relevant_api_id)
    //     .unwrap();
    // let examples: String = config::EXAMPLES_OF_GEN_DRIVER.to_string();
    let system_prompt_str: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE2
        .replace("{project}", &project_name)
        .replace("{APIs}", &dump_func_gadgets_tostr());
    // .replace("{EXAMPLES}", &examples);
    // .replace("{APIs}", &dump_func_gadgets_tostr());
    // Format source code from bottleneck function
    let source_code_str = if let Some(sources) = &bottleneck_function.function_source_code {
        sources
            .iter()
            .map(|(_, lines)| {
                // Only use lines since they already start with function name
                lines.join("\n")
            })
            .collect::<Vec<_>>()
            .join("\n\n") // Add double newline between functions
    } else {
        "".to_string()
    };

    let mut user_prompt_str: String = config::REFINED_DRIVER_GENERATION_TEMPLATE2
        .replace("{project}", &project_name)
        .replace(
            "{branch_count}",
            &bottleneck_function
                .number_of_uncover_jumps_along_the_path
                .to_string(),
        )
        .replace(
            "{bottleneck_function_signature}",
            &bottleneck_func_signature,
        )
        .replace("{branch_condition}", &uncovered_branch_condition_bodies_str)
        // .replace(
        //     "{thoughts}",
        //     bottleneck_function.thought_of_cover_it.as_ref().unwrap(),
        // )
        .replace("{source_code}", &source_code_str); // Add the source code to the template

    if last_error_msg.is_some() {
        info!("last_error_msg: {:?}", last_error_msg);
        let full_err_msg: &String = last_error_msg.as_ref().unwrap();
        let concise_err_msg: String =
            extract_useful_error_message(full_err_msg).unwrap_or_else(|| full_err_msg.clone());
        // let truncated_err_msg: String = if full_err_msg.len() > 700 {
        //     format!("{}...", &full_err_msg[..700])
        // } else {
        //     full_err_msg.clone()
        // };
        info!("concise_err_msg: {:?}", concise_err_msg);
        user_prompt_str = format!(
            "{}",
            // "{}\n{}",
            // user_prompt_str, remove the user prompt, only keep the error message and the error program
            config::ADJUST_ERROR_GENERATION_TEMPLATE2
                .replace(
                    "{bottleneck_function_signature}",
                    &bottleneck_func_signature
                )
                .replace("{error_message}", &concise_err_msg)
                .replace("{error_program}", last_error_program.as_ref().unwrap())
        );
    }

    if last_thought.is_some() {
        user_prompt_str = format!(
            "{}\nThe thought of your last iteration:\n----------------------\n{}\n----------------------",
            user_prompt_str,
            last_thought.as_ref().unwrap()
        );
    }

    let system_msg: ChatCompletionRequestMessage =
        ChatCompletionRequestMessage::System(system_prompt_str.into());
    let user_msg: ChatCompletionRequestMessage =
        ChatCompletionRequestMessage::User(user_prompt_str.into());

    let req: CreateChatCompletionRequest =
        request::create_chat_request(vec![system_msg, user_msg], None, None)
            .map_err(|e| RefineError::OpenAI(format!("failed to create chat request: {:?}", e)))?;

    writeln!(
        prompt_record_file,
        "[{}]generating driver request:\n{}\n=====\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        match &req.messages[0] {
            ChatCompletionRequestMessage::System(msg) => format!("{:?}", msg.content),
            _ => "No content".to_string(),
        },
        match &req.messages[1] {
            ChatCompletionRequestMessage::User(msg) => format!("{:?}", msg.content),
            _ => "No content".to_string(),
        },
    )?;

    let llm_result = request::get_chat_response(req)
        .await
        .map_err(|e| RefineError::OpenAI(format!("failed to get chat response: {:?}", e)))?;
    let response: String = llm_result.choices.first().ok_or_else(|| RefineError::OpenAI("empty generation response".into()))?
        .message
        .content
        .clone()
        .unwrap_or_default();

    writeln!(
        prompt_record_file,
        "[{}]generating driver response:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        response
    )?;

    let driver_from_llm = serde_json::from_str::<DriverFromLLM>(&response).map_err(|e| {
        RefineError::Serde(format!(
            "parse driver_from_llm failed: {:?}, raw: {}",
            e, response
        ))
    })?;
    let raw_code: String = strip_code_wrapper(&driver_from_llm.driver);
    Ok(DriverFromLLM {
        driver: raw_code,
        thought: driver_from_llm.thought,
    })
}

pub use crate::refiner::storage::MiscStorage;

static FILE_OPEN_ERROR_COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn get_code_between_lines(file_path: &str, start_line: u64, end_line: u64) -> String {
    let file = match std::fs::File::open(file_path) {
        Ok(file) => file,
        Err(e) => {
            let count =
                FILE_OPEN_ERROR_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            error!(
                "inside the get_code_between_lines, failed to open file: {:?}, error: {:?}, failure_count: {}",
                file_path, e, count
            );
            if count > 5 {
                panic!(
                    "get_code_between_lines: failed to open file more than 5 times ({}). Aborting.",
                    count
                );
            }
            return String::new();
        }
    };
    let reader = std::io::BufReader::new(file);
    let mut lines: Vec<String> = Vec::new();
    for (line_number, line) in reader.lines().enumerate() {
        let line_number = line_number as u64 + 1; // 1-based index
        if line_number >= start_line && line_number <= end_line {
            lines.push(line.unwrap());
        }
    }
    lines.join("\n")
}

pub fn clean_comments_from_string(input: &str) -> (String, String) {
    let mut result = String::new();
    let mut removed = String::new();

    let mut inside_block_comment = false;
    let mut block_should_be_skipped = false;
    let mut block_buffer = Vec::new();

    let block_keywords = ["<Combination>"];
    let line_keywords = ["<Prompt>", "<score>", "<Quality>", "<ID>"];

    for line in input.lines() {
        let trimmed = line.trim();

        if inside_block_comment {
            block_buffer.push(line);

            if trimmed.contains("*/") {
                inside_block_comment = false;

                if block_should_be_skipped {
                    for buffered_line in &block_buffer {
                        removed.push_str(buffered_line);
                        removed.push('\n');
                    }
                } else {
                    for buffered_line in &block_buffer {
                        result.push_str(buffered_line);
                        result.push('\n');
                    }
                }

                block_buffer.clear();
                block_should_be_skipped = false;
            } else if block_keywords.iter().any(|kw| trimmed.contains(kw)) {
                block_should_be_skipped = true;
            }

            continue;
        }

        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            inside_block_comment = true;
            block_buffer.push(line);

            if block_keywords.iter().any(|kw| trimmed.contains(kw)) {
                block_should_be_skipped = true;
            }

            continue;
        }

        if trimmed.starts_with("//") && line_keywords.iter().any(|kw| trimmed.contains(kw)) {
            removed.push_str(line);
            removed.push('\n');
            continue;
        }

        result.push_str(line);
        result.push('\n');
    }

    (result, removed)
}

/// Validate that C/C++ string/char literals in `code` do not contain
/// escape sequences that our AST `unescape_string` cannot handle.
///
/// Specifically rejects:
/// - \x.. (hex) escapes
/// - \u or \U unicode escapes
/// - octal/decimal numeric escapes like \0, \123
/// - dangling trailing backslash inside a literal
///
/// It ignores content inside comments and outside of literals.
pub fn validate_no_bad_string_escapes(code: &str) -> Result<(), RefineError> {
    #[derive(Copy, Clone, Eq, PartialEq)]
    enum State {
        Normal,
        LineComment,
        BlockComment,
        String,
        Char,
    }

    let mut state = State::Normal;
    let mut chars = code.chars().peekable();
    let mut line: usize = 1;
    let mut col: usize = 0;

    // Helper to produce a consistent runtime error
    let mk_err = |line: usize, col: usize, msg: &str| -> RefineError {
        RefineError::Runtime(format!(
            "invalid escape at line {}, col {}: {}",
            line, col, msg
        ))
    };

    // Track if previous char was a backslash within a literal
    let mut pending_escape = false;

    while let Some(c) = chars.next() {
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }

        match state {
            State::Normal => {
                if c == '"' {
                    state = State::String;
                    pending_escape = false;
                } else if c == '\'' {
                    state = State::Char;
                    pending_escape = false;
                } else if c == '/' {
                    if let Some('/') = chars.peek().copied() {
                        // // line comment
                        let _ = chars.next();
                        state = State::LineComment;
                    } else if let Some('*') = chars.peek().copied() {
                        // /* block comment */
                        let _ = chars.next();
                        state = State::BlockComment;
                    }
                }
            }
            State::LineComment => {
                if c == '\n' {
                    state = State::Normal;
                }
            }
            State::BlockComment => {
                if c == '*' {
                    if let Some('/') = chars.peek().copied() {
                        let _ = chars.next();
                        state = State::Normal;
                        col += 1; // account for '/'
                    }
                }
            }
            State::String | State::Char => {
                if pending_escape {
                    // Validate the escape sequence
                    match c {
                        '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => {
                            // allowed by our unescape_string
                        }
                        'u' | 'U' => {
                            return Err(mk_err(
                                line,
                                col,
                                "\\u/\\U unicode escapes are not supported",
                            ));
                        }
                        'x' => {
                            return Err(mk_err(line, col, "\\x hex escapes are not supported"));
                        }
                        '0'..='9' => {
                            return Err(mk_err(line, col, "numeric (octal/decimal) escapes like \\0 or \\123 are not supported"));
                        }
                        _ => {
                            return Err(mk_err(line, col, &format!("unsupported escape \\{}", c)));
                        }
                    }
                    pending_escape = false;
                    continue;
                }

                match c {
                    '\\' => {
                        pending_escape = true;
                    }
                    '"' if state == State::String => {
                        state = State::Normal;
                    }
                    '\'' if state == State::Char => {
                        state = State::Normal;
                    }
                    _ => {}
                }
            }
        }
    }

    // If literal ended with a trailing backslash
    if matches!(state, State::String | State::Char) && pending_escape {
        return Err(mk_err(
            line,
            col.saturating_sub(1),
            "dangling backslash at end of literal",
        ));
    }

    Ok(())
}

fn is_skip_func(func_index: usize, static_info: &StaticInfoFromInstrumentation) -> bool {
    return static_info.funcs[static_info.funcs[func_index].func_index]
        .file_path
        .ends_with("FDSan.h");
}

// return a bool indicating if the function is easy to cover via LLM,
// and a string indicating the thought of how to cover it.
fn is_easy_to_cover_via_llm(
    bottleneck_function: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    monitor: &MyInstrumentationMonitor,
    prompt_record_file: &mut std::fs::File,
) -> Result<(bool, String), RefineError> {
    if config::is_provider_opencode() {
        let driver_path_cc = monitor
            .get_driver_file_path_for_monitor(bottleneck_function.most_relevant_driver_id, &None);
        let driver_path_c = monitor.get_driver_file_path_for_monitor(
            bottleneck_function.most_relevant_driver_id,
            &Some("c".to_string()),
        );
        let rt = crate::refiner::runtime()?;
        return rt.block_on(
            crate::agentgen::refiner_bridge::evaluate_bottleneck_feasibility_with_opencode(
                bottleneck_function,
                static_info,
                driver_path_cc,
                driver_path_c,
                prompt_record_file,
            ),
        );
    }

    let project_name: String = get_library_name();
    let bottleneck_func_signature: &str = &bottleneck_function.function.signature;

    let mut driver_path: PathBuf = monitor
        .get_driver_file_path_for_monitor(bottleneck_function.most_relevant_driver_id, &None);
    if !driver_path.exists() {
        driver_path = monitor.get_driver_file_path_for_monitor(
            bottleneck_function.most_relevant_driver_id,
            &Some("c".to_string()),
        );
    }

    // open driver file and get the driver content
    let driver_file = std::fs::File::open(&driver_path).map_err(|e| {
        error!(
            "failed to open driver file for easy_check: {:?}, err: {:?}",
            &driver_path, e
        );
        e
    })?;
    let mut driver_reader = std::io::BufReader::new(driver_file);
    let mut driver_content: String = String::new();
    driver_reader.read_to_string(&mut driver_content).unwrap();
    // remove the line start with "//<Quality>"
    // let re = Regex::new(r"//<Quality>.*").unwrap();
    // driver_content = re.replace_all(&driver_content, "").to_string();
    let (driver_content, _removed_lines) = clean_comments_from_string(&driver_content);
    // debug!("removed lines: {}", removed_lines);

    let caller = static_info
        .funcs
        .get(bottleneck_function.most_relevant_caller_id)
        .unwrap();
    let caller_func_body: String =
        get_code_between_lines(&caller.file_path, caller.start_line, caller.end_line);

    let covered_jump_number: usize = bottleneck_function.most_relevant_path.len()
        - bottleneck_function.number_of_uncover_jumps_along_the_path as usize;
    let mut uncovered_branch_condition_bodies: Vec<String> = vec![];
    for (jump_count_along_the_path, jump) in
        bottleneck_function.most_relevant_path.iter().enumerate()
    {
        if jump_count_along_the_path < covered_jump_number {
            continue;
        }
        let jump_info = static_info.jumps.get(jump.jump_id).unwrap();
        let body = get_code_between_lines(&caller.file_path, jump_info.line, jump_info.line);
        let true_or_false: String = if jump.jump_direction == 1 {
            "true".to_string()
        } else {
            "false".to_string()
        };
        let comment = format!("// this branch need to be {}", true_or_false);
        let body = format!("{}{}", body, comment);
        uncovered_branch_condition_bodies.push(body);
    }
    let uncovered_branch_condition_bodies_str: String =
        uncovered_branch_condition_bodies.join("\n");

    let certain_api = static_info
        .funcs
        .get(bottleneck_function.most_relevant_api_id)
        .unwrap();

    let system_prompt_str: String = config::SYSTEM_LIGHTWEIGHT_TEMPLATE
        .replace("{project}", &project_name)
        .replace("{APIs}", &dump_func_gadgets_tostr());
    let user_prompt_str: String = config::CHECK_IF_FUNCTION_IS_EASY_TO_COVER_TEMPLATE
        .replace("{project}", &project_name)
        .replace(
            "{bottleneck_function_signature}",
            &bottleneck_func_signature,
        )
        .replace(
            "{branch_count}",
            &bottleneck_function
                .number_of_uncover_jumps_along_the_path
                .to_string(),
        )
        .replace("{certain_api}", &certain_api.signature)
        .replace("{driver}", &driver_content)
        .replace("{call_site}", &caller_func_body)
        .replace("{branch_condition}", &uncovered_branch_condition_bodies_str);

    let system_msg: ChatCompletionRequestMessage =
        ChatCompletionRequestMessage::System(system_prompt_str.into());
    let user_msg: ChatCompletionRequestMessage =
        ChatCompletionRequestMessage::User(user_prompt_str.into());

    let req: CreateChatCompletionRequest =
        request::create_chat_request(vec![system_msg, user_msg], None, None)
            .map_err(|e| RefineError::OpenAI(format!("failed to create chat request: {:?}", e)))?;

    let _ = writeln!(
        prompt_record_file,
        "[{}]request:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        match &req.messages[1] {
            ChatCompletionRequestMessage::User(msg) => format!("{:?}", msg.content),
            _ => "No content".to_string(),
        }
    )
    .map_err(|e| {
        error!(
            "fail to write the prompt to file: {:?}, error: {:?}",
            prompt_record_file, e
        )
    });

    let rt = crate::refiner::runtime()?;
    let llm_result = rt
        .block_on(request::get_chat_response(req))
        .map_err(|e| RefineError::OpenAI(format!("failed to get chat response: {:?}", e)))?;
    let response = llm_result.choices.first().and_then(|choice|choice.message.content.clone())
        .filter(|text|!text.trim().is_empty()).ok_or_else(||RefineError::OpenAI("missing response content".into()))?;

    let _ = writeln!(
        prompt_record_file,
        "[{}]response:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        response
    )
    .map_err(|e| {
        error!(
            "fail to write the response to file: {:?}, error: {:?}",
            prompt_record_file, e
        )
    });

    let easy_or_not: EasyOrNotFromLLM = serde_json::from_str(&response).map_err(|e| {
        RefineError::Serde(format!(
            "fail to deserialize easy-or-not: {:?}, raw: {}",
            e, response
        ))
    })?;
    Ok((easy_or_not.is_easy, easy_or_not.thought))
}

fn get_distance_from_main_entry(
    target_func_index: usize,
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: &DynamicInfoForAnalysis,
) -> (u64, Option<Vec<String>>, Option<Vec<(String, Vec<String>)>>) {
    // Added return type for source code
    // Ensure the function is covered in the dynamic info
    assert!(dynamic_info.is_function_covered(target_func_index));

    // Older installed passes omit driver functions. The APIs are explicit
    // driver call sites, so they also form roots at distance one.
    let mut roots: Vec<(usize, u64)> = static_info
        .funcs
        .iter()
        .filter(|f| {
            f.name == "LLVMFuzzerTestOneInput" || f.name.starts_with("LLVMFuzzerTestOneInput(")
        })
        .map(|f| (f.func_index, 0))
        .collect();
    roots.extend(
        static_info
            .apis
            .iter()
            .copied()
            .filter(|id| dynamic_info.is_function_covered(*id))
            .map(|id| (id, 1)),
    );
    let mut best_distance: u64 = u64::MAX;
    let mut best_path: Option<Vec<String>> = None;
    let mut best_source_code: Option<Vec<(String, Vec<String>)>> = None; // Added for source code

    for (entry_function_index, root_distance) in roots {
        // Use BFS to find the shortest **covered** path from the entry function to the given function
        let mut visited: HashSet<usize> = HashSet::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        let mut distance_map: HashMap<usize, u64> = HashMap::new();
        let mut predecessor: HashMap<usize, usize> = HashMap::new();

        queue.push_back(entry_function_index);
        distance_map.insert(entry_function_index, root_distance);

        while let Some(current_func_index) = queue.pop_front() {
            let distance: u64 = *distance_map.get(&current_func_index).unwrap();

            if current_func_index == target_func_index {
                if distance < best_distance {
                    best_distance = distance;
                    // reconstruct path from entry to target
                    let mut path_rev: Vec<usize> = Vec::new();
                    let mut node: usize = current_func_index;
                    path_rev.push(node);
                    while node != entry_function_index {
                        if let Some(prev) = predecessor.get(&node) {
                            node = *prev;
                            path_rev.push(node);
                        } else {
                            break;
                        }
                    }
                    path_rev.reverse();

                    // map indices to function signatures
                    let mut path_signatures: Vec<String> = path_rev
                        .iter()
                        .map(|idx| static_info.funcs.get(*idx).unwrap().signature.clone())
                        .collect();
                    if root_distance == 1 {
                        path_signatures.insert(0, "LLVMFuzzerTestOneInput [API call site]".into());
                    }
                    best_path = Some(path_signatures);

                    // Collect source code for each function in the path
                    let mut sources = Vec::new();
                    for func_idx in path_rev {
                        let func = &static_info.funcs[func_idx];
                        // Read the source file
                        if let Ok(content) = std::fs::read_to_string(&func.file_path) {
                            // Split into lines
                            let all_lines: Vec<String> =
                                content.lines().map(String::from).collect();

                            // Extract the function's lines using start_line and end_line
                            // Note: Converting from 1-based to 0-based indexing
                            let start_idx = func.start_line.saturating_sub(1) as usize;
                            let end_idx = func.end_line as usize;

                            if start_idx <= end_idx
                                && start_idx < all_lines.len()
                                && end_idx <= all_lines.len()
                            {
                                let func_lines = all_lines[start_idx..end_idx].to_vec();
                                sources.push((func.signature.clone(), func_lines));
                            }
                        }
                    }

                    if !sources.is_empty() {
                        best_source_code = Some(sources);
                    }
                }
                break;
            }

            if visited.contains(&current_func_index) {
                continue;
            }
            visited.insert(current_func_index);

            let callees = static_info.get_callees_ids(current_func_index);
            for callee in callees {
                if !dynamic_info.is_function_covered(callee) {
                    continue;
                }
                if !distance_map.contains_key(&callee) {
                    distance_map.insert(callee, distance + 1);
                    predecessor.insert(callee, current_func_index);
                    queue.push_back(callee);
                }
            }
        }
    }
    if best_distance == u64::MAX {
        // A bitmap also proves reachability under an API across indirect calls,
        // but cannot recover stack depth. Use a marked two-edge estimate only
        // when no explicit covered call chain exists.
        if let Some(trace) = dynamic_info.traces_for_function.get(&target_func_index) {
            let mut apis: Vec<usize> = trace
                .inner_map
                .values()
                .flatten()
                .map(|(_, api)| *api)
                .filter(|api| {
                    static_info.apis.contains(api) && dynamic_info.is_function_covered(*api)
                })
                .collect();
            apis.sort_unstable();
            apis.dedup();
            if let Some(api) = apis.first() {
                best_distance = 2;
                best_path = Some(vec![
                    "LLVMFuzzerTestOneInput [API call site]".into(),
                    static_info.funcs[*api].signature.clone(),
                    format!(
                        "{} [dynamic API reachability; depth unknown]",
                        static_info.funcs[target_func_index].signature
                    ),
                ]);
            }
        }
    }
    if best_distance == u64::MAX {
        // perhaps the actual dynamic path contains some indirect calls that are not captured in
        // the static call graph. we just print a warning and return a large distance.
        warn!(
        "No explicit path found from entry function to target function {}. Returning a large distance.",
        target_func_index
    );
    }
    return (best_distance, best_path, best_source_code);
}

/// get potential lines that can be newly covered if the function is covered.
/// Its basic idea is to traverse the call graph and recursively find all the uncovered
/// functions that may be called by this function. We sum up the lines of these functions.
fn get_potential_lines_to_newly_cover(
    function: &InstrumentedFunction,
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: &DynamicInfoForAnalysis,
) -> u64 {
    let mut potential_lines: u64 = 0;
    let mut visited: HashSet<usize> = HashSet::new();
    let mut stack: Vec<usize> = vec![function.func_index];
    while !stack.is_empty() {
        let current_func_index: usize = stack.pop().unwrap();
        if visited.contains(&current_func_index) {
            continue;
        }
        visited.insert(current_func_index);
        // let current_function: &InstrumentedFunction =
        //     static_info.funcs.get(current_func_index).unwrap();
        if dynamic_info.is_function_covered(current_func_index) {
            continue;
        }
        let callees: HashSet<usize> = static_info.get_callees_ids(current_func_index);
        for callee in callees.iter() {
            stack.push(*callee);
        }
    }

    for func_index in visited.iter() {
        let function: &InstrumentedFunction = static_info.funcs.get(*func_index).unwrap();
        if dynamic_info.is_function_covered(*func_index) {
            continue;
        }
        let lines = if function.start_line > 0 && function.end_line >= function.start_line {
            function.end_line - function.start_line + 1
        } else {
            0
        };
        potential_lines += lines;
    }

    return potential_lines;
}

// Keep raw discovery independent of the provider feasibility check so persisted
// traces can be audited and regression-tested without generating new drivers.
fn collect_branch_bottlenecks(
    uncovered_functions: &[usize],
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: &DynamicInfoForAnalysis,
    thresholds: &[u64],
) -> MinBinaryHeap<BottleneckFunction> {
    let mut result = MinBinaryHeap::new();
    // for each uncovered function, we need to check if it is covered in the dynamic info
    let initial_uncovered_len: usize = uncovered_functions.len();
    for &branch_distance_threshold in thresholds {
        let mut cnt_skip_target_by_is_skip: u64 = 0;
        let mut cnt_skip_caller_by_is_skip: u64 = 0;
        let mut cnt_caller_never_covered: u64 = 0;
        let mut cnt_no_feasible_path: u64 = 0;

        for current_func_index in uncovered_functions.iter().copied() {
            let is_cover = dynamic_info.is_function_covered(current_func_index);
            if is_cover {
                info!(
                    "the function is covered: {}, {:?}",
                    current_func_index, static_info.funcs[current_func_index]
                );
                continue;
            }
            if is_skip_func(current_func_index, &static_info) {
                cnt_skip_target_by_is_skip += 1;
                continue;
            }
            let caller_indices: HashSet<usize> = static_info.get_callers_ids(current_func_index);
            let mut any_caller_has_dynamic: bool = false;
            let mut any_caller_has_feasible_path: bool = false;
            for caller in caller_indices.iter() {
                if is_skip_func(*caller, &static_info) {
                    cnt_skip_caller_by_is_skip += 1;
                    continue;
                }

                let static_paths: &HashSet<Vec<ConditionalJump>> = static_info
                    .call_graph
                    .get(caller)
                    .unwrap()
                    .get(&current_func_index)
                    .unwrap();

                let static_paths_list: Vec<Vec<ConditionalJump>> =
                    static_paths.iter().cloned().collect::<Vec<_>>();

                let dynamic_jump_set_map: Option<&JumpSetMappingToDriver> =
                    dynamic_info.traces_for_function.get(caller);

                if dynamic_jump_set_map.is_none() {
                    // the caller has never been covered
                    // info!("the caller has never been covered");
                    continue;
                }

                any_caller_has_dynamic = true;
                let dynamic_jump_set_map: &JumpSetMappingToDriver = dynamic_jump_set_map.unwrap();

                let (
                    _most_feasible_dynamic_path,
                    most_feasible_conditional_path,
                    most_feasible_driver_and_api_set,
                    least_uncvoered_jump_count,
                ) = dynamic_jump_set_map.find_the_most_feasible_branch_path(
                    &static_paths_list,
                    branch_distance_threshold,
                );
                // A fully matched aggregate trace does not identify a missing branch.
                // In particular, inline copies and observations from different inputs
                // must not become zero-constraint bottleneck targets.
                if !is_branch_bottleneck(least_uncvoered_jump_count) {
                    // no feasible path for this caller
                    warn!(
                        "{}",
                        dynamic_jump_set_map.rejection_diagnostic(
                            &static_info.funcs[current_func_index],
                            &static_info.funcs[*caller],
                            &static_paths_list,
                            branch_distance_threshold
                        )
                    );
                    continue;
                }

                any_caller_has_feasible_path = true;
                info!(
                    "the most feasible path info: {:?}",
                    most_feasible_conditional_path
                        .iter()
                        .map(|x| static_info.jumps.get(x.jump_id).unwrap())
                        .collect::<Vec<_>>()
                );
                info!(
                    "the most feasible path: {:?}",
                    most_feasible_conditional_path
                );
                info!("{:?}", _most_feasible_dynamic_path);
                info!(
                    "caller index, callee index: {}, {}",
                    caller, current_func_index
                );
                let bottleneck_func: InstrumentedFunction =
                    static_info.funcs.get(current_func_index).unwrap().clone();
                // the lines of code in this bottleneck function
                let line_of_code: u64 = get_potential_lines_to_newly_cover(
                    &bottleneck_func,
                    &static_info,
                    &dynamic_info,
                );

                // randomly select one driver from the feasible driver and api set
                let mut rng: rand::prelude::ThreadRng = rand::thread_rng();
                let Some(&(relevant_driver_id, relevant_api_id)) =
                    most_feasible_driver_and_api_set.iter().choose(&mut rng)
                else {
                    trace!(
                        "feasible set empty for caller {} -> callee {}",
                        caller,
                        current_func_index
                    );
                    continue;
                };

                // find the distance from the main entry (LLVMFuzzerTestOneInput) to the caller
                let (distance_from_main_entry, path_from_entry, source_code) =
                    get_distance_from_main_entry(*caller, &static_info, &dynamic_info);

                let bottleneck: BottleneckFunction = BottleneckFunction {
                    function: bottleneck_func,
                    most_relevant_caller_id: caller.clone(),
                    most_relevant_driver_id: relevant_driver_id,
                    most_relevant_api_id: relevant_api_id,
                    most_relevant_path: most_feasible_conditional_path,
                    number_of_uncover_jumps_along_the_path: least_uncvoered_jump_count,
                    number_of_lines_this_func_will_increase: line_of_code,
                    thought_of_cover_it: None,
                    distance_to_main_entry: distance_from_main_entry,
                    path_from_main_entry: path_from_entry,
                    function_source_code: source_code,
                };
                result.push(bottleneck);
            }

            if !any_caller_has_dynamic {
                cnt_caller_never_covered += 1;
            } else if !any_caller_has_feasible_path {
                cnt_no_feasible_path += 1;
            }
        }

        if result.is_empty() {
            warn!(
                "no bottleneck candidates found: initial_uncovered={}, skipped_target_by_is_skip={}, skipped_caller_by_is_skip={}, callers_never_covered={}, no_feasible_path={}, branch_distance_threshold={}",
                initial_uncovered_len,
                cnt_skip_target_by_is_skip,
                cnt_skip_caller_by_is_skip,
                cnt_caller_never_covered,
                cnt_no_feasible_path,
                branch_distance_threshold
            );
            if cnt_no_feasible_path == 0 {
                break; // Increasing the distance cannot create a covered caller.
            }
            if let Some(next) = thresholds.iter().find(|&&t| t > branch_distance_threshold) {
                warn!("retrying empty bottleneck discovery with branch_distance_threshold={next}");
            }
        } else {
            break;
        }
    }

    result
}

/// Discover the one-flip frontier inside functions which already execute. Direction
/// coverage is unioned across *all* drivers/APIs before declaring a direction absent.
/// Keep the original jump ID/location: only the required direction is flipped.
pub fn find_intraprocedural_branch_bottlenecks(
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: &DynamicInfoForAnalysis,
) -> MinBinaryHeap<BottleneckFunction> {
    let mut result = MinBinaryHeap::new();
    let mut jumps_by_function: HashMap<usize, Vec<&InstrumentedJump>> = HashMap::new();
    for jump in &static_info.jumps {
        if matches!(jump.jump_type.as_str(), "if" | "br" | "branch" | "bool") {
            jumps_by_function
                .entry(jump.func_index)
                .or_default()
                .push(jump);
        }
    }
    for function in &static_info.funcs {
        let path = function.file_path.as_str();
        if function.func_index == 0
            || is_skip_func(function.func_index, static_info)
            || function.name.starts_with("LLVMFuzzerTestOneInput")
            || [
                "/usr/include/",
                "/usr/local/include/",
                "/usr/lib/",
                "/lib/clang/",
            ]
            .iter()
            .any(|prefix| path.starts_with(prefix))
            || path.contains("/lib/clang/")
        {
            continue;
        }
        let Some(traces) = dynamic_info.traces_for_function.get(&function.func_index) else {
            continue;
        };
        let Some(jumps) = jumps_by_function.get(&function.func_index) else {
            continue;
        };
        // jump -> (true observed, false observed, deterministic reference driver/API)
        let mut observed: HashMap<usize, (bool, bool, (usize, usize))> = HashMap::new();
        for (trace, owners) in &traces.inner_map {
            let Some(owner) = owners.iter().min().copied() else {
                continue;
            };
            for hit in trace {
                if hit.jump_true_count == 0 && hit.jump_false_count == 0 {
                    continue;
                }
                let entry = observed.entry(hit.jump_id).or_insert((false, false, owner));
                entry.0 |= hit.jump_true_count > 0;
                entry.1 |= hit.jump_false_count > 0;
                entry.2 = entry.2.min(owner);
            }
        }
        let frontier: Vec<_> = jumps
            .iter()
            .filter_map(|jump| {
                let &(hit_true, hit_false, owner) = observed.get(&jump.jump_id)?;
                (hit_true != hit_false).then_some((*jump, i64::from(!hit_true), owner))
            })
            .collect();
        if frontier.is_empty() {
            continue;
        }
        let size = function
            .end_line
            .saturating_sub(function.start_line)
            .saturating_add(1);
        let missing = frontier.len() as u64;
        // Estimate untested lines using the fraction of missing directions, while
        // allowing both function size and the number of frontiers to affect rank.
        let gain = size
            .saturating_mul(missing)
            .checked_div(jumps.len() as u64 + missing)
            .unwrap_or(0)
            .max(missing)
            .min(size)
            .max(1);
        let (distance, chain, source) =
            get_distance_from_main_entry(function.func_index, static_info, dynamic_info);
        for (jump, required_direction, (driver_id, api_id)) in frontier {
            result.push(BottleneckFunction {
                function: function.clone(),
                most_relevant_driver_id: driver_id,
                most_relevant_api_id: api_id,
                most_relevant_caller_id: function.func_index,
                most_relevant_path: vec![ConditionalJump {
                    jump_id: jump.jump_id,
                    jump_type: jump.jump_type.clone(),
                    jump_direction: required_direction,
                }],
                number_of_uncover_jumps_along_the_path: 1,
                number_of_lines_this_func_will_increase: gain,
                thought_of_cover_it: None,
                distance_to_main_entry: distance,
                path_from_main_entry: chain.clone(),
                function_source_code: source.clone(),
            });
        }
    }
    result
}

/// return a prior queue of bottleneck functions
pub fn find_bottleneck_functions(
    inspector: &OSSFuzzIntrospector,
    instrumentor: &MyInstrumentationMonitor,
    branch_distance_threshold: u64,
    useful_bottleneck_theshold: u64,
    prompt_record_file: &mut std::fs::File,
) -> MinBinaryHeap<BottleneckFunction> {
    find_bottleneck_functions_excluding(
        inspector,
        instrumentor,
        branch_distance_threshold,
        useful_bottleneck_theshold,
        prompt_record_file,
        &HashSet::new(),
    )
}

/// Exclude attempted/covered targets before top-K selection and LLM feasibility calls.
pub fn find_bottleneck_functions_excluding(
    inspector: &OSSFuzzIntrospector,
    instrumentor: &MyInstrumentationMonitor,
    branch_distance_threshold: u64,
    useful_bottleneck_theshold: u64,
    prompt_record_file: &mut std::fs::File,
    attempted: &HashSet<BottleneckTargetKey>,
) -> MinBinaryHeap<BottleneckFunction> {
    let oss_uncovered_functions: Vec<FuzzIntrospectorFunction> =
        inspector.get_uncovered_function_info();
    let my_instrumented_uncovered_functions: Vec<usize> = instrumentor.get_uncovered_functions();

    let static_info = instrumentor.static_info.lock().unwrap(); // lock it
    let dynamic_info = instrumentor.dynamic_info.lock().unwrap(); // lock it
                                                                  // info!("dynamic_info: {:?}", dynamic_info);

    let all_instrumented_functions: &[InstrumentedFunction] = &static_info.funcs.as_slice();
    let mut function_index_map: HashMap<usize, usize> = HashMap::new();
    for (oss_func_index, oss_function) in oss_uncovered_functions.iter().enumerate() {
        let mut is_found = false;
        for (instrumented_func_index, instrumented_function) in
            all_instrumented_functions.iter().enumerate()
        {
            if is_same_function(instrumented_function, oss_function) {
                // info!(
                //     "oss function: {:?} is instrumented as: {:?}",
                //     oss_function, instrumented_function
                // );
                function_index_map.insert(oss_func_index, instrumented_func_index);
                is_found = true;
                break;
            }
        }
        if !is_found {
            warn!("cannot find function: {:?}", oss_function);
        }
    }

    // [test] check if all the instrumented functions are in the oss introspector functions
    // for instrumented_function in all_instrumented_functions.iter() {
    //     let mut is_found = false;
    //     for oss_function in inspector.get_all_functions_info().iter() {
    //         if is_same_function(instrumented_function, oss_function) {
    //             is_found = true;
    //             break;
    //         }
    //     }
    //     if !is_found {
    //         debug!(
    //             "instrumented function {:?} is not in the introspector",
    //             instrumented_function
    //         );
    //     }
    // }

    // union the uncovered functions from oss and my instrumented
    let mut uncovered_functions: HashSet<usize> = HashSet::new();
    for instrumented_func_index in my_instrumented_uncovered_functions.iter() {
        uncovered_functions.insert(*instrumented_func_index);
    }
    let mut cnt_of_covered_oss_uncovered_functions = 0;
    for (oss_func_index, _oss_function) in oss_uncovered_functions.iter().enumerate() {
        if let Some(instrumented_func_index) = function_index_map.get(&oss_func_index) {
            if dynamic_info.is_function_covered(*instrumented_func_index) {
                info!(
                    "the function is covered by my fuzzer: {:?}",
                    static_info.funcs[*instrumented_func_index]
                );
                cnt_of_covered_oss_uncovered_functions += 1;
                continue;
            }
            uncovered_functions.insert(*instrumented_func_index);
        }
    }
    info!(
        "covered {}/{} oss uncovered functions",
        cnt_of_covered_oss_uncovered_functions,
        oss_uncovered_functions.len()
    );
    let mut uncovered_functions: Vec<usize> = uncovered_functions.into_iter().collect();
    uncovered_functions.sort();
    // Exclude inter-procedural attempts before distance fallback too: otherwise
    // stale low-distance candidates can prevent discovery at the next threshold.
    uncovered_functions.retain(|func_index| !attempted.contains(&(*func_index, None)));

    // for (caller, callee_info) in static_info.call_graph.iter() {
    //     let callees: Vec<usize> = callee_info.keys().cloned().collect();
    //     if dynamic_info.is_function_covered(*caller) {
    //         for callee in callees.iter() {
    //             if !dynamic_info.is_function_covered(*callee) {
    //                 info!(
    //                     "caller is covered, {:?}; callee is not covered: {:?}",
    //                     caller, callee
    //                 );
    //             }
    //         }
    //     }
    // }

    info!(
        "number of uncovered functions: {}",
        uncovered_functions.len()
    );
    if uncovered_functions.is_empty() {
        warn!("no uncovered functions remain; checking the intra-procedural branch frontier");
    }
    info!("number of all functions: {}", static_info.funcs.len());

    let thresholds = branch_distance_thresholds(
        branch_distance_threshold,
        env_u64_or("AGENTGEN_BRANCH_DISTANCE_FALLBACK_THRESHOLD", 6),
    );
    let result = collect_branch_bottlenecks(
        &uncovered_functions,
        &static_info,
        &dynamic_info,
        &thresholds,
    );

    let result = select_bottleneck_candidates(
        result,
        || find_intraprocedural_branch_bottlenecks(&static_info, &dynamic_info),
        &dynamic_info,
        attempted,
        useful_bottleneck_theshold as usize,
        get_max_intra_per_func(),
        |bottleneck| match is_easy_to_cover_via_llm(
            bottleneck,
            &static_info,
            instrumentor,
            prompt_record_file,
        ) {
            Ok((true, thought)) => Some(thought),
            Ok((false, _)) => None,
            Err(e) => {
                warn!(
                    "LLM easy-check failed for func {}: {}",
                    bottleneck.function.signature, e
                );
                None
            }
        },
    );
    info!("find {} bottleneck functions", result.len());
    result
}

/// Apply exclusions and the per-function cap before top-K truncation. Keep the
/// complete raw frontier so capped/skipped targets remain available next round.
/// Feasibility is lazy: rejected targets do not consume the diversity allowance.
pub fn select_bottleneck_candidates(
    mut candidates: MinBinaryHeap<BottleneckFunction>,
    intra_frontier: impl FnOnce() -> MinBinaryHeap<BottleneckFunction>,
    dynamic: &DynamicInfoForAnalysis,
    attempted: &HashSet<BottleneckTargetKey>,
    limit: usize,
    max_intra: usize,
    mut assess: impl FnMut(&BottleneckFunction) -> Option<String>,
) -> MinBinaryHeap<BottleneckFunction> {
    let mut result = MinBinaryHeap::new();
    let mut intra_frontier = Some(intra_frontier);
    let mut seen = HashSet::new();
    let mut counts = HashMap::new();
    while result.len() < limit {
        let Some(mut target) = candidates.pop_min() else {
            let Some(frontier) = intra_frontier.take() else {
                break;
            };
            candidates = frontier();
            continue;
        };
        let key = target.target_key();
        if attempted.contains(&key)
            || !seen.insert(key)
            || target.is_covered(dynamic)
            || !target.within_intra_cap(&counts, max_intra)
        {
            continue;
        }
        let Some(thought) = assess(&target) else {
            continue;
        };
        target.thought_of_cover_it = Some(thought);
        if target.is_intraprocedural() {
            *counts.entry(target.function.func_index).or_insert(0) += 1;
        }
        result.push(target);
    }
    result
}

pub fn is_same_function(
    function1: &InstrumentedFunction,
    function2: &FuzzIntrospectorFunction,
) -> bool {
    if !function1.file_path.ends_with(&function2.source_file) {
        return false;
    }
    // Fast path: exact name match and parameter count match within the same file
    if function1.name == function2.function_name && function1.parameters.len() == function2.para_len
    {
        return true;
    }

    if function1.signature == function2.function_signature {
        return true;
    }

    // Normalize signatures to be robust to whitespace (e.g., void* vs void *)
    let sig1 = normalize_signature(&function1.signature);
    let sig2 = normalize_signature(&function2.function_signature);
    if sig1 == sig2 {
        return true;
    }

    return false;
}

fn normalize_signature(sig: &str) -> String {
    // Remove all whitespace characters to canonicalize spacing differences
    sig.chars().filter(|c| !c.is_whitespace()).collect()
}

#[allow(unused)]
fn calculate_edit_distance_rate_of_two_names(name1: &str, name2: &str) -> f64 {
    return normalized_levenshtein(name1, name2);
}

mod introspector;
pub use introspector::{FuzzIntrospectorFunction, OSSFuzzIntrospector};

// ================== from my LLVM instrumentation ===============

#[derive(Debug, Serialize, Deserialize)]
pub struct MyInstrumentationMonitor {
    pub project_name: String,
    pub misc_dir: PathBuf,
    pub shm_tmp_dir: PathBuf,
    #[serde(skip)]
    owned_shm_dir: Option<tempfile::TempDir>,
    /// Track which drivers we've already processed (by content fingerprint).
    /// Old `monitor.json` files load fine due to serde default.
    #[serde(default)]
    pub known_driver_fingerprints: HashSet<u64>,
    /// global static information. Initially, it is from the default driver's
    /// binary. Then, it will be updated by other drivers' binaries.
    // #[serde(
    //     serialize_with = "serialize_mutex",
    //     deserialize_with = "deserialize_mutex"
    // )]
    pub static_info: Mutex<StaticInfoFromInstrumentation>,
    /// global dynamic information collected from each driver's binary. Updated
    /// as we try more and more drivers.
    #[serde(
        serialize_with = "serialize_mutex",
        deserialize_with = "deserialize_mutex"
    )]
    pub dynamic_info: Mutex<DynamicInfoForAnalysis>,
}

// custom serialization and deserialization for Mutex
fn serialize_mutex<T, S>(mutex: &Mutex<T>, serializer: S) -> Result<S::Ok, S::Error>
where
    T: Serialize,
    S: Serializer,
{
    let lock = mutex.lock().map_err(serde::ser::Error::custom)?;
    lock.serialize(serializer)
}

fn deserialize_mutex<'de, T, D>(deserializer: D) -> Result<Mutex<T>, D::Error>
where
    T: Deserialize<'de> + std::fmt::Debug,
    D: Deserializer<'de>,
{
    let value = T::deserialize(deserializer)?;
    let value = Mutex::new(value);
    // info!("deserializing mutex: {:#?}", value.lock().unwrap());
    Ok(value)
}

impl MyInstrumentationMonitor {
    // save self to a file
    pub fn save_to_file(&self, file_path: &PathBuf) {
        self.try_save_to_file(file_path).expect("save instrumentation monitor");
    }

    pub fn try_save_to_file(&self, file_path: &Path) -> eyre::Result<()> {
        crate::refiner::state::atomic_write(file_path, &serde_json::to_vec(self)?)
    }

    pub fn load_from_file(file_path: &PathBuf) -> Self {
        Self::try_load_from_file(file_path).expect("load instrumentation monitor")
    }

    pub fn try_load_from_file(file_path: &Path) -> eyre::Result<Self> {
        // Loading a snapshot never takes ownership of its serialized shm path.
        Ok(serde_json::from_slice(&std::fs::read(file_path)?)?)
    }

    pub fn isolate_shm(&mut self) -> eyre::Result<()> {
        self.isolate_shm_in(Path::new("/dev/shm"))
    }

    pub fn isolate_shm_in(&mut self, root: &Path) -> eyre::Result<()> {
        let project: String = self.project_name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let dir = tempfile::Builder::new().prefix(&format!("my_instrumentation_{}_{}_", project, std::process::id())).tempdir_in(root)?;
        self.shm_tmp_dir = dir.path().to_path_buf();
        // TempDir removes only the directory created by this owner, including on Drop.
        self.owned_shm_dir = Some(dir);
        Ok(())
    }

    pub fn new(project_name: String, misc_dir: PathBuf, project_build_dir: PathBuf) -> Self {
        Self::try_new(project_name, misc_dir, project_build_dir).expect("create instrumentation monitor")
    }

    pub fn try_new(project_name: String, misc_dir: PathBuf, project_build_dir: PathBuf) -> eyre::Result<Self> {
        let static_info = Self::get_static_info(project_build_dir)?;
        Self::from_static_info(project_name, misc_dir, static_info)
    }

    pub fn from_static_info(project_name: String, misc_dir: PathBuf, static_info: StaticInfoFromInstrumentation) -> eyre::Result<Self> {
        let dynamic_info = Mutex::new(DynamicInfoForAnalysis::default());
        let static_info = Mutex::new(static_info);
        let mut monitor = Self {
            project_name,
            misc_dir,
            shm_tmp_dir: PathBuf::new(),
            owned_shm_dir: None,
            known_driver_fingerprints: HashSet::new(),
            static_info,
            dynamic_info,
        };
        monitor.isolate_shm()?;
        Ok(monitor)
    }

    pub fn check_if_a_function_covered(&self, function_id: usize) -> bool {
        let dynamic_info = self
            .dynamic_info
            .try_lock()
            .expect("failed to lock dynamic_info");
        return dynamic_info.is_function_covered(function_id);
    }

    pub fn get_monitor_file_path(&self) -> PathBuf {
        self.misc_dir.join("monitor.json")
    }

    // return a list of uncovered functions' ids
    pub fn get_uncovered_functions(&self) -> Vec<usize> {
        let static_info = self
            .static_info
            .try_lock()
            .expect("failed to lock static_info");
        let dynamic_info = self
            .dynamic_info
            .try_lock()
            .expect("failed to lock dynamic_info");
        let uncovered_functions: Vec<usize> = static_info
            .funcs
            .iter()
            .filter_map(|func| {
                let func_id = func.func_index;
                let is_covered = dynamic_info.is_function_covered(func_id);
                if func_id != 0 && !is_covered {
                    Some(func_id)
                } else {
                    None
                }
            })
            .collect();
        return uncovered_functions;
    }

    fn get_shm_dir(&self) -> PathBuf {
        self.shm_tmp_dir.clone()
    }

    fn get_dir_for_monitor(&self) -> PathBuf {
        let dir_path: PathBuf = self.misc_dir.join("monitor_normal_fuzz");
        dir_path
    }

    fn get_program_dir_for_monitor(&self, program_id: usize) -> PathBuf {
        let dir_path = self.get_dir_for_monitor().join(program_id.to_string());
        dir_path
    }

    pub fn get_driver_file_path_for_monitor(
        &self,
        program_id: usize,
        ext: &Option<String>,
    ) -> PathBuf {
        let tmp_path = self.get_driver_file_path_tmp_for_monitor(program_id);
        let ext_str = match ext {
            Some(ext) => ext,
            None => "cc",
        };
        let file_path = tmp_path.with_extension(ext_str);
        return file_path;
    }

    pub fn get_driver_cov_profdata_path(&self, program_id: usize) -> PathBuf {
        let work_dir = self.get_program_dir_for_monitor(program_id);
        let profdata_path = crate::deopt::Deopt::get_coverage_file_by_dir(&work_dir);
        return profdata_path;
    }

    fn get_driver_file_path_tmp_for_monitor(&self, program_id: usize) -> PathBuf {
        let file_name = format!("id_{number:>0width$}.tmp", number = program_id, width = 6);
        let file_path: PathBuf = self
            .get_program_dir_for_monitor(program_id)
            .join(&file_name);
        return file_path;
    }

    fn get_driver_normal_binary_path(&self, program_id: usize) -> PathBuf {
        let driver_path: PathBuf = self.get_driver_file_path_tmp_for_monitor(program_id);
        let normal_binary_path: PathBuf = driver_path.with_extension("out");
        return normal_binary_path;
    }

    fn get_driver_cov_binary_path(&self, program_id: usize) -> PathBuf {
        let driver_path: PathBuf = self.get_driver_file_path_tmp_for_monitor(program_id);
        let cov_binary_path: PathBuf = driver_path.with_extension("cov.out");
        return cov_binary_path;
    }

    fn get_normal_run_corpus_dir(&self, program_id: usize) -> std::io::Result<PathBuf> {
        let corpus_dir = self.get_program_dir_for_monitor(program_id).join("corpus");
        std::fs::create_dir_all(&corpus_dir)?;
        Ok(corpus_dir)
    }

    fn get_driver_instrumented_binary_path(&self, program_id: usize) -> PathBuf {
        let driver_path: PathBuf = self.get_driver_file_path_tmp_for_monitor(program_id);
        let instrumented_binary_path: PathBuf = driver_path.with_extension("instr_out");
        return instrumented_binary_path;
    }

    fn get_driver_static_info_path(&self, program_id: usize) -> PathBuf {
        let instrumented_binary_path: PathBuf =
            self.get_driver_instrumented_binary_path(program_id);
        let static_info_path: PathBuf = PathBuf::from(
            instrumented_binary_path.to_str().unwrap().to_string() + ".staticinfo.json",
        );
        return static_info_path;
    }

    /// run each driver for a while to collect their corpus,
    /// and then use the corpus to collect dynamic information.
    /// In this way, for each driver, we can collect the dynamic information.
    /// Besides, we also collect the coverage for each driver.
    pub fn run_drivers_and_collect_dynamic_info(
        &mut self, drivers: &[Program], executor: &Executor, deopt: &Deopt, fuzz_time_out: u64,
    ) -> eyre::Result<()> {
        if self.owned_shm_dir.is_none() { self.isolate_shm()?; }
        let driver_paths: eyre::Result<Vec<PathBuf>> = drivers.par_iter().map(|program| {
            let path = self.get_driver_file_path_for_monitor(program.id, &program.ext);
            let content = format!("{}{}", crate::deopt::utils::format_library_header_strings(deopt), program.serialize());
            crate::refiner::state::atomic_write(&path, content.as_bytes())?;
            let mut transformer = Transformer::new(&path, deopt)?;
            transformer.add_fd_sanitizer()?;
            transformer.preprocess()?;
            Ok(path)
        }).collect();
        let driver_paths = driver_paths?;
        let tasks: Vec<_> = drivers.iter().zip(driver_paths.iter()).collect();
        tasks.par_iter().try_for_each(|(driver, path)| -> eyre::Result<()> {
            let binary = self.get_driver_normal_binary_path(driver.id);
            let cov_binary = self.get_driver_cov_binary_path(driver.id);
            let corpus = self.get_normal_run_corpus_dir(driver.id)?;
            executor.compile(vec![path], &binary, crate::execution::Compile::FUZZER)?;
            executor.compile(vec![path], &cov_binary, crate::execution::Compile::COVERAGE)?;
            let shared_corpus = deopt.get_library_shared_corpus_dir()?;
            executor.execute_fuzzer_long_term_with_fork(&binary, vec![&corpus, &shared_corpus], fuzz_time_out)?;
            executor.collect_code_coverage(Some(path), &cov_binary, vec![&corpus, &shared_corpus])?;
            let source = self.get_driver_cov_profdata_path(driver.id);
            let dest = deopt.get_seed_coverage_file(driver.id)?;
            // Keep the previous profile intact until the replacement is durable.
            crate::refiner::state::atomic_write(&dest, &std::fs::read(&source)?)?;
            std::fs::remove_file(&source)?;
            Ok(())
        })?;

        for (driver, path) in tasks {
            let envs = [("ENABLE_MY_INSTRUMENTATION".to_string(), "true".to_string()), ("ENABLE_DEBUG_INFO".to_string(), "true".to_string())].into_iter().collect();
            let binary = self.get_driver_instrumented_binary_path(driver.id);
            executor.compile_with_envs(vec![path], &binary, crate::execution::Compile::CUSTOM, envs)?;
            let static_path = self.get_driver_static_info_path(driver.id);
            let static_info: StaticInfoFromInstrumentation = serde_json::from_slice(&std::fs::read(&static_path)?)?;
            eyre::ensure!(static_info.jumps.len() < MAX_JUMPS_SIZE && static_info.apis.len() < MAX_API_SIZE && static_info.funcs.len() < MAX_FUNCS_SIZE, "instrumentation exceeds shared memory limits");
            let corpus = self.get_normal_run_corpus_dir(driver.id)?;
            let shared_corpus = deopt.get_library_shared_corpus_dir()?;
            let mut inputs = Vec::new();
            for dir in [&corpus, &shared_corpus] {
                inputs.extend(
                    std::fs::read_dir(dir)?
                        .map(|entry| entry.map(|e| e.path()))
                        .collect::<std::io::Result<Vec<_>>>()?,
                );
            }
            inputs.sort();
            inputs.dedup();
            let collected: eyre::Result<Vec<Option<DynamicInfoFromInstrumentation>>> = inputs.into_par_iter().filter(|p| p.is_file()).map(|input| {
                Self::run_an_input_to_collect_dynamic_info(driver.id, executor, &binary, &input, self.get_shm_dir())
            }).collect();
            let collected = collected?;
            let mut global_static = self.static_info.lock().unwrap();
            let mut global_dynamic = self.dynamic_info.lock().unwrap();
            let (func_map, jump_map) = global_static.calibrate_and_update_from(&static_info);
            for info in collected.into_iter().flatten() {
                let info = info.resolve_api_slots(&static_info.apis)?;
                global_dynamic.update_from_dynamic_info(
                    info,
                    &global_static,
                    &func_map,
                    &jump_map,
                    driver.id,
                );
            }
        }
        Ok(())
    }

    fn run_an_input_to_collect_dynamic_info(
        id: usize,
        executor: &Executor,
        instrumented_binary_path: &PathBuf,
        input_path: &PathBuf,
        tmp_shm_dir_for_dynamic_info: PathBuf,
    ) -> eyre::Result<Option<DynamicInfoFromInstrumentation>> {
        eyre::ensure!(instrumented_binary_path.exists(), "instrumented binary not found: {}", instrumented_binary_path.display());

        match get_available_space(&tmp_shm_dir_for_dynamic_info) {
            Ok(available_space) => {
                if available_space < (SHM_SIZE * 2) as u64 {
                    eyre::bail!("not enough space for dynamic info: {}", available_space);
                }
            }
            Err(err) => {
                return Err(err.into());
            }
        }

        let random_suffix: u128 = random();
        let dynamic_info_path_buf: PathBuf =
            tmp_shm_dir_for_dynamic_info.join(id.to_string() + "-" + &random_suffix.to_string());
        let child: std::process::Child = executor.try_spawn(
            &instrumented_binary_path,
            vec!["-runs=1", &input_path.to_str().unwrap()],
            vec![(
                "MY_DYNAMIC_INFO_FILE",
                &dynamic_info_path_buf.to_str().unwrap(),
            )],
            None,
            None,
            false,
        )?;
        let result = crate::execution::process::wait_with_output_timeout(child, Duration::from_secs(60))?;
        eyre::ensure!(!result.timed_out && result.output.status.success(), "instrumented input {} failed (status {}, timeout {}): {}", id, result.output.status, result.timed_out, String::from_utf8_lossy(&result.output.stderr));
        if !dynamic_info_path_buf.exists() {
            debug!(
                "id: {}, input path: {} exited cleanly without triggering any instrumented API; skipping dynamic info",
                id,
                input_path.display()
            );
            return Ok(None);
        }
        // assert!(dynamic_info_path_buf.exists(), "dynamic info not found");

        let start_time = std::time::Instant::now();
        let dynamic_info: DynamicInfoFromInstrumentation =
            Self::try_read_dynamic_info_from_file(&dynamic_info_path_buf)?;
        debug!(
            "id: {}, input path: {}, dynamic info read time: {:?}",
            id,
            input_path.to_str().unwrap(),
            start_time.elapsed()
        );

        // remove the dynamic info file
        std::fs::remove_file(&dynamic_info_path_buf)?;

        return Ok(Some(dynamic_info));
    }

    fn get_static_info(project_build_dir: PathBuf) -> eyre::Result<StaticInfoFromInstrumentation> {
        let custom_fuzzer_dir = project_build_dir.join("out/custom_fuzzer");
        for entry in std::fs::read_dir(&custom_fuzzer_dir)? {
            let path = entry?.path();
            if path.is_file() && path.file_name().is_some_and(|name| name.to_string_lossy().ends_with(".staticinfo.json")) {
                return Ok(serde_json::from_slice(&std::fs::read(&path)?)?);
            }
        }
        Ok(StaticInfoFromInstrumentation::default())
    }

    pub fn read_static_info_from_file(file_path: &PathBuf) -> StaticInfoFromInstrumentation {
        let file =
            std::fs::File::open(file_path).expect(&format!("file not found: {:?}", file_path));
        let reader = std::io::BufReader::new(file);
        let static_info: StaticInfoFromInstrumentation = serde_json::from_reader(reader).expect(
            &format!("fail to deserialize static info from file: {:?}", file_path),
        );

        // do some assertions to make sure the shm file size can hold the data
        assert!(
            static_info.jumps.len() < MAX_JUMPS_SIZE,
            "jumps size too large, len: {}",
            static_info.jumps.len()
        );
        assert!(
            static_info.apis.len() < MAX_API_SIZE,
            "invoked apis size too large, len: {}",
            static_info.apis.len()
        );
        assert!(
            static_info.funcs.len() < MAX_FUNCS_SIZE,
            "funcs size too large, len: {}",
            static_info.funcs.len()
        );

        return static_info;
    }

    // [0, ..., MAX_API_SIZE*MAX_JUMPS_SIZE*TRUE_FALSE_SIZE) for branch jumps within api execution
    // [MAX_API_SIZE*MAX_JUMPS_SIZE*TRUE_FALSE_SIZE, ...,
    //    MAX_API_SIZE*MAX_JUMPS_SIZE*TRUE_FALSE_SIZE+MAX_API_SIZE*MAX_FUNCS_SIZE)
    //
    // for the branch jumps: mmap[api_id][jump_id][true/false]
    // for the function calls: mmap[api_id][func_id]
    pub fn read_dynamic_info_from_file(file_path: &PathBuf) -> DynamicInfoFromInstrumentation {
        Self::try_read_dynamic_info_from_file(file_path).expect("read dynamic instrumentation data")
    }

    fn try_read_dynamic_info_from_file(file_path: &Path) -> eyre::Result<DynamicInfoFromInstrumentation> {
        let file: std::fs::File = std::fs::File::open(file_path)?;
        // let mmap: Mmap = unsafe { MmapOptions::new().map(&file).unwrap() }; // this might trigger SIGBUS if the mmap's backing file is not large enough

        // we just use normal read instead of mmap
        let mut mmap: Vec<u8> = Vec::new();
        let mut reader = std::io::BufReader::new(file);
        reader.read_to_end(&mut mmap)?;
        let mmap_len: usize = mmap.len();

        let mut dynamic_info: DynamicInfoFromInstrumentation = Default::default();

        for i in 0..std::cmp::min(MAX_API_SIZE * MAX_JUMPS_SIZE * TRUE_FALSE_SIZE, mmap_len) {
            if mmap[i] == 0 {
                continue;
            }
            let count: u8 = mmap[i];

            // we have verified that this calculation is correct
            let api_id: usize = i / (MAX_JUMPS_SIZE * TRUE_FALSE_SIZE);
            let jump_id: usize = (i / TRUE_FALSE_SIZE) % MAX_JUMPS_SIZE;
            let true_or_false: usize = i % TRUE_FALSE_SIZE; // 1 for true, 0 for false

            let jump_info: &mut DynamicJumpInfo = dynamic_info
                .jumps_within_api_execution
                .entry(api_id)
                .or_insert(HashMap::new())
                .entry(jump_id)
                .or_insert_with(|| DynamicJumpInfo {
                    jump_id,
                    ..Default::default()
                });
            if true_or_false == 1 {
                jump_info.jump_true_count += count as u64;
            } else {
                jump_info.jump_false_count += count as u64;
            }
        }

        let function_start_index: usize = MAX_API_SIZE * MAX_JUMPS_SIZE * TRUE_FALSE_SIZE;
        for i in function_start_index
            ..std::cmp::min(
                function_start_index + MAX_API_SIZE * MAX_FUNCS_SIZE,
                mmap_len,
            )
        {
            if mmap[i] == 0 {
                continue;
            }
            let count: u8 = mmap[i];

            // we have verified that this calculation is correct
            let api_id: usize = (i - function_start_index) / MAX_FUNCS_SIZE;
            let func_id: usize = (i - function_start_index) % MAX_FUNCS_SIZE;

            let func_map: &mut HashMap<usize, u64> = dynamic_info
                .funcs_within_api_execution
                .entry(api_id)
                .or_insert(HashMap::new());
            let count_in_this_func: &mut u64 = func_map.entry(func_id).or_insert(0);
            *count_in_this_func += count as u64;
        }

        return Ok(dynamic_info);
    }
}

fn get_available_space<P: AsRef<std::path::Path>>(path: P) -> io::Result<u64> {
    let c_path = CString::new(path.as_ref().to_string_lossy().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return Err(io::Error::last_os_error());
        }
        let available = stat.f_bavail as u64 * stat.f_frsize as u64;
        Ok(available)
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct DynamicInfoFromInstrumentation {
    // api function id -> {jump id -> jump info}
    pub jumps_within_api_execution: HashMap<usize, HashMap<usize, DynamicJumpInfo>>,
    // api function id -> {func id -> execution count}
    pub funcs_within_api_execution: HashMap<usize, HashMap<usize, u64>>,
}

impl DynamicInfoFromInstrumentation {
    /// Runtime API slots are one-based positions in the binary's APIs array.
    pub fn resolve_api_slots(self, apis: &[usize]) -> eyre::Result<Self> {
        let resolve = |slot: usize| -> eyre::Result<usize> {
            apis.get(slot.wrapping_sub(1))
                .copied()
                .ok_or_else(|| eyre::eyre!("invalid instrumentation API slot {}", slot))
        };
        let mut result = Self::default();
        for (slot, jumps) in self.jumps_within_api_execution {
            let api = resolve(slot)?;
            let mut part = Self::default();
            part.jumps_within_api_execution.insert(api, jumps);
            result.merge(&part);
        }
        for (slot, funcs) in self.funcs_within_api_execution {
            let api = resolve(slot)?;
            let counts = result.funcs_within_api_execution.entry(api).or_default();
            for (func, count) in funcs {
                *counts.entry(func).or_default() += count;
            }
        }
        Ok(result)
    }

    pub fn merge(&mut self, other: &DynamicInfoFromInstrumentation) {
        for (api_id, jump_map) in other.jumps_within_api_execution.iter() {
            let self_jump_map: &mut HashMap<usize, DynamicJumpInfo> = self
                .jumps_within_api_execution
                .entry(*api_id)
                .or_insert(HashMap::new());

            for (jump_id, jump_info) in jump_map.iter() {
                let self_jump_info: &mut DynamicJumpInfo = self_jump_map
                    .entry(*jump_id)
                    .or_insert_with(|| DynamicJumpInfo {
                        jump_id: *jump_id,
                        ..Default::default()
                    });
                self_jump_info.merge(jump_info);
            }
        }

        for (api_id, func_map) in other.funcs_within_api_execution.iter() {
            let self_func_map: &mut HashMap<usize, u64> = self
                .funcs_within_api_execution
                .entry(*api_id)
                .or_insert(HashMap::new());

            for (func_id, count) in func_map.iter() {
                let self_count = self_func_map.entry(*func_id).or_insert(0);
                *self_count += count;
            }
        }
    }

    /// we can assume that all the function ids and ids in self are in the two maps because the map
    /// is generated from the calibrate_and_update_from() function. It garantees that all the
    /// functions and jumps in the old dynamic info are in the new dynamic info.
    pub fn transform_func_id_and_jump_id(
        self,
        old_new_func_id_map: &HashMap<usize, usize>,
        old_new_jump_id_map: &HashMap<usize, usize>,
    ) -> DynamicInfoFromInstrumentation {
        let mut new_dynamic_info: DynamicInfoFromInstrumentation =
            DynamicInfoFromInstrumentation::default();
        for (api_id, jump_map) in self.jumps_within_api_execution.iter() {
            let new_api_id = *old_new_func_id_map.get(api_id).unwrap();
            let new_jump_map: HashMap<usize, DynamicJumpInfo> = jump_map
                .iter()
                .map(|(jump_id, jump_info)| {
                    let new_jump_id: usize = *old_new_jump_id_map.get(jump_id).unwrap();
                    let mut new_jump_info: DynamicJumpInfo = jump_info.clone();
                    new_jump_info.jump_id = new_jump_id;
                    (new_jump_id, new_jump_info)
                })
                .collect();
            new_dynamic_info
                .jumps_within_api_execution
                .insert(new_api_id, new_jump_map);
        }

        for (api_id, func_map) in self.funcs_within_api_execution.iter() {
            let new_api_id: usize = *old_new_func_id_map.get(api_id).unwrap();
            let new_func_map: HashMap<usize, u64> = func_map
                .iter()
                .map(|(func_id, count)| {
                    let new_func_id: usize = *old_new_func_id_map.get(func_id).unwrap();
                    (new_func_id, *count)
                })
                .collect();
            new_dynamic_info
                .funcs_within_api_execution
                .insert(new_api_id, new_func_map);
        }

        return new_dynamic_info;
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicJumpInfo {
    pub jump_id: usize,
    pub jump_true_count: u64,
    pub jump_false_count: u64,
    pub switch_jump_count: HashMap<i64, u64>,
}

impl DynamicJumpInfo {
    pub fn merge(&mut self, other: &DynamicJumpInfo) {
        assert_eq!(self.jump_id, other.jump_id);
        self.jump_true_count += other.jump_true_count;
        self.jump_false_count += other.jump_false_count;
        for (key, value) in other.switch_jump_count.iter() {
            let self_value = self.switch_jump_count.entry(*key).or_insert(0);
            *self_value += value;
        }
    }
}

impl Hash for DynamicJumpInfo {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.jump_id.hash(state);
        self.jump_true_count.hash(state);
        self.jump_false_count.hash(state);
        // ignore switch_jump_count
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct DynamicInfoForAnalysis {
    #[serde(
        serialize_with = "serialize_usize",
        deserialize_with = "deserialize_usize"
    )]
    pub traces_for_function: HashMap<usize, JumpSetMappingToDriver>,
}

fn serialize_usize<S>(
    value: &HashMap<usize, JumpSetMappingToDriver>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut map = serde_json::Map::new();
    for (key, val) in value {
        map.insert(key.to_string(), serde_json::to_value(val).unwrap());
    }
    map.serialize(serializer)
}

fn deserialize_usize<'de, D>(
    deserializer: D,
) -> Result<HashMap<usize, JumpSetMappingToDriver>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let map: HashMap<String, JumpSetMappingToDriver> = HashMap::deserialize(deserializer)?;
    let mut result = HashMap::new();
    for (key, val) in map {
        result.insert(key.parse::<usize>().map_err(serde::de::Error::custom)?, val);
    }
    Ok(result)
}

impl DynamicInfoForAnalysis {
    pub fn is_function_covered(&self, func_id: usize) -> bool {
        self.traces_for_function.contains_key(&func_id)
    }

    pub fn update_from_dynamic_info(
        &mut self,
        dynamic_info: DynamicInfoFromInstrumentation,
        static_info: &StaticInfoFromInstrumentation,
        old_new_func_id_map: &HashMap<usize, usize>,
        old_new_jump_id_map: &HashMap<usize, usize>,
        driver_id: usize,
    ) {
        let calibrated_dynamic_info: DynamicInfoFromInstrumentation =
            dynamic_info.transform_func_id_and_jump_id(old_new_func_id_map, old_new_jump_id_map);

        for (api_id, jump_map) in calibrated_dynamic_info.jumps_within_api_execution.iter() {
            let mut function_to_jumps_map: HashMap<usize, Vec<DynamicJumpInfo>> = HashMap::new();

            // we need to group the jumps by the function id
            for (jump_id, jump_info) in jump_map.iter() {
                let function_id_of_this_jump: usize =
                    static_info.jumps.get(*jump_id).unwrap().func_index;
                function_to_jumps_map
                    .entry(function_id_of_this_jump)
                    .or_insert_with(Vec::new)
                    .push(jump_info.clone());
            }

            for (function_id, jump_vec) in function_to_jumps_map.iter() {
                let jump_set_map_to_driver: &mut JumpSetMappingToDriver = self
                    .traces_for_function
                    .entry(*function_id)
                    .or_insert(JumpSetMappingToDriver::default());
                jump_set_map_to_driver.insert(jump_vec, driver_id, *api_id);
            }
        }
        for (api_id, func_map) in calibrated_dynamic_info.funcs_within_api_execution.iter() {
            let functions_with_jumps: HashSet<usize> = calibrated_dynamic_info
                .jumps_within_api_execution
                .get(api_id)
                .into_iter()
                .flat_map(|jumps| jumps.keys())
                .map(|j| static_info.jumps[*j].func_index)
                .collect();
            for (func_index, count) in func_map {
                // Even a branchless observation needs its driver/API provenance.
                if *count > 0 && !functions_with_jumps.contains(func_index) {
                    self.traces_for_function
                        .entry(*func_index)
                        .or_default()
                        .insert(&Vec::new(), driver_id, *api_id);
                }
            }
        }
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct JumpSetMappingToDriver {
    // a vec of sorted jump ids -> a set of (driver id, api id)
    // it tells us for this jump set, which driver has executed this jump set,
    // and which api function in this driver visited this jump set.
    // all the jump true/false counts are become 0 or 1.
    #[serde(
        serialize_with = "serialize_inner_map",
        deserialize_with = "deserialize_inner_map"
    )]
    inner_map: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, usize)>>,
}

fn serialize_inner_map<S>(
    value: &HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, usize)>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut map = serde_json::Map::new();
    for (key, val) in value {
        let serialized_key = serde_json::to_value(key).unwrap();
        let serialized_val = serde_json::to_value(val).unwrap();
        // turn the key into string
        map.insert(serialized_key.to_string(), serialized_val);
    }
    map.serialize(serializer)
}

fn deserialize_inner_map<'de, D>(
    deserializer: D,
) -> Result<HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, usize)>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let map: HashMap<String, serde_json::Value> = HashMap::deserialize(deserializer)?;
    let mut result = HashMap::new();

    for (key, val) in map {
        let deserialized_key: Vec<DynamicJumpInfo> =
            serde_json::from_str(key.as_str()).map_err(serde::de::Error::custom)?;
        let deserialized_val: HashSet<(usize, usize)> =
            serde_json::from_value(val).map_err(serde::de::Error::custom)?;
        result.insert(deserialized_key, deserialized_val);
    }
    Ok(result)
}

impl JumpSetMappingToDriver {
    pub fn insert(&mut self, jump_vec: &Vec<DynamicJumpInfo>, driver_id: usize, api_id: usize) {
        let mut new_jump_vec: Vec<DynamicJumpInfo> = jump_vec
            .iter()
            .map(|jump_info| {
                let mut new_jump_info: DynamicJumpInfo = jump_info.clone();
                new_jump_info.jump_true_count = if new_jump_info.jump_true_count > 0 {
                    1
                } else {
                    0
                };
                new_jump_info.jump_false_count = if new_jump_info.jump_false_count > 0 {
                    1
                } else {
                    0
                };
                for count in new_jump_info.switch_jump_count.values_mut() {
                    *count = u64::from(*count > 0);
                }
                new_jump_info
            })
            .collect();
        // sort it in an ascending order
        new_jump_vec.sort_by(|a, b| a.jump_id.cmp(&b.jump_id));

        let set = self.inner_map.entry(new_jump_vec).or_insert(HashSet::new());
        set.insert((driver_id, api_id));
    }

    // return the most feasible dynamic path, static path, driver and api set, and how many jumps left to reach the end of the path
    pub fn find_the_most_feasible_path(
        &self,
        static_paths: &[ConditionalJumpPath],
        branch_distance_threshold: u64,
    ) -> (
        Vec<DynamicJumpInfo>,
        ConditionalJumpPath,
        HashSet<(usize, usize)>,
        u64,
    ) {
        self.select_feasible_path(static_paths, branch_distance_threshold, false)
    }

    // Fully matched aggregate paths do not constrain a new branch. Exclude
    // them BEFORE choosing a minimum so they cannot hide a useful sibling path.
    fn find_the_most_feasible_branch_path(
        &self,
        static_paths: &[ConditionalJumpPath],
        branch_distance_threshold: u64,
    ) -> (Vec<DynamicJumpInfo>, ConditionalJumpPath, HashSet<(usize, usize)>, u64) {
        self.select_feasible_path(static_paths, branch_distance_threshold, true)
    }

    fn rejection_diagnostic(
        &self,
        target: &InstrumentedFunction,
        caller: &InstrumentedFunction,
        paths: &[ConditionalJumpPath],
        threshold: u64,
    ) -> String {
        let minimum = self.find_the_most_feasible_branch_path(paths, u64::MAX).3;
        let (reason, minimum) = if minimum != u64::MAX {
            ("distance_exceeds_threshold", minimum.to_string())
        } else if paths.is_empty() {
            ("missing_static_paths", "none".into())
        } else if self.get_hit_status().is_empty() {
            ("missing_dynamic_trace_provenance", "none".into())
        } else {
            ("all_paths_fully_matched", "none".into())
        };
        format!("no feasible branch path: target={}({}), caller={}({}), reason={}, min_remaining_jumps={}, threshold={}, static_paths={}, dynamic_traces={}",
            target.name, target.func_index, caller.name, caller.func_index,
            reason, minimum, threshold, paths.len(), self.inner_map.len())
    }

    fn select_feasible_path(
        &self,
        static_paths: &[ConditionalJumpPath],
        branch_distance_threshold: u64,
        branch_only: bool,
    ) -> (Vec<DynamicJumpInfo>, ConditionalJumpPath, HashSet<(usize, usize)>, u64) {
        let hit_status: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, i64)>> =
            self.get_hit_status();

        let mut most_feasible_dynamic_path: Vec<DynamicJumpInfo> = Vec::new();
        let mut most_feasible_conditional_path: ConditionalJumpPath = Vec::new();
        let mut most_feasible_driver_and_api_set: HashSet<(usize, usize)> = HashSet::new();
        let mut least_uncvoered_jump_count: u64 = u64::MAX;
        for static_path in static_paths.iter() {
            let len_of_static_path: usize = static_path.len();

            let mut min_uncovered_jump_hit_count: u64 = u64::MAX;
            let mut min_dynamic_path: Vec<DynamicJumpInfo> = Vec::new();
            let mut min_driver_id_set: HashSet<(usize, usize)> = HashSet::new();
            for (dynamic_path, hit_status_tmp) in hit_status.iter() {
                let mut jump_hit_count: u64 = 0;
                for jump in static_path.iter() {
                    let jump_id: usize = jump.jump_id;
                    let jump_direction: i64 = jump.jump_direction;
                    if hit_status_tmp.contains(&(jump_id, jump_direction)) {
                        jump_hit_count += 1;
                    } else {
                        break;
                    }
                }
                let uncovered_jump_count: u64 = len_of_static_path as u64 - jump_hit_count;
                if uncovered_jump_count < min_uncovered_jump_hit_count {
                    min_uncovered_jump_hit_count = uncovered_jump_count;
                    min_dynamic_path = dynamic_path.clone();
                    min_driver_id_set = self.inner_map.get(dynamic_path).unwrap().clone();
                }
            }
            if min_uncovered_jump_hit_count <= branch_distance_threshold
                && (!branch_only || min_uncovered_jump_hit_count > 0)
                && min_uncovered_jump_hit_count < least_uncvoered_jump_count {
                least_uncvoered_jump_count = min_uncovered_jump_hit_count;
                most_feasible_dynamic_path = min_dynamic_path.clone();
                most_feasible_conditional_path = static_path.clone();
                most_feasible_driver_and_api_set = min_driver_id_set.clone();
            }
        }

        return (
            most_feasible_dynamic_path,
            most_feasible_conditional_path,
            most_feasible_driver_and_api_set,
            least_uncvoered_jump_count,
        );
    }

    fn get_hit_status(&self) -> HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, i64)>> {
        let mut hit_status: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, i64)>> = HashMap::new();
        for (key, val) in self.inner_map.iter() {
            if val.is_empty() {
                // this function is covered but there is no jumps in this function
                continue;
            }

            let mut new_key: Vec<DynamicJumpInfo> = key.clone();
            let mut this_hit_status: HashSet<(usize, i64)> = HashSet::new();
            for jump in new_key.iter_mut() {
                for (value, count) in &jump.switch_jump_count {
                    if *count > 0 {
                        this_hit_status.insert((jump.jump_id, *value));
                    }
                }
                if jump.jump_true_count > 0 {
                    this_hit_status.insert((jump.jump_id, 1));
                }
                if jump.jump_false_count > 0 {
                    this_hit_status.insert((jump.jump_id, 0));
                }
            }
            hit_status.insert(new_key, this_hit_status);
        }
        return hit_status;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq, Hash)]
pub struct ConditionalJump {
    pub jump_direction: i64,
    pub jump_id: usize,
    pub jump_type: String,
}

type ConditionalJumpPath = Vec<ConditionalJump>;

// caller -> {callee -> paths}
type PathSensitiveCallGraph = HashMap<usize, HashMap<usize, HashSet<ConditionalJumpPath>>>;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct StaticInfoFromInstrumentation {
    #[serde(rename = "APIs")]
    pub apis: Vec<usize>,
    #[serde(rename = "CallGraph")]
    pub call_graph: PathSensitiveCallGraph,
    #[serde(rename = "Funcs", deserialize_with = "deserialize_funcs")]
    pub funcs: Vec<InstrumentedFunction>,
    #[serde(rename = "Jumps", deserialize_with = "deserialize_block")]
    pub jumps: Vec<InstrumentedJump>,
}

fn deserialize_block<'de, D>(deserializer: D) -> Result<Vec<InstrumentedJump>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Vec<serde_json::Value> = Vec::deserialize(deserializer)?;
    raw.into_iter()
        .map(|v| {
            if v == serde_json::json!({}) {
                Ok(InstrumentedJump::default())
            } else {
                Ok(serde_json::from_value(v.clone())
                    .expect(format!("fail to deserialize: {:?}", v).as_str()))
            }
        })
        .collect()
}

fn deserialize_funcs<'de, D>(deserializer: D) -> Result<Vec<InstrumentedFunction>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Vec<serde_json::Value> = Vec::deserialize(deserializer)?;
    raw.into_iter()
        .map(|v| {
            if v == serde_json::json!({}) {
                Ok(InstrumentedFunction::default())
            } else {
                Ok(serde_json::from_value(v.clone())
                    .expect(format!("fail to deserialize: {:?}", v).as_str()))
            }
        })
        .collect()
}

impl StaticInfoFromInstrumentation {
    /// calibrate the static information from other source, and merge them into
    /// the current static information.
    ///
    /// The return value is a tuple of two hashmaps:
    /// the first hashmap is the mapping from the function id in "other" to the
    /// function id in "self".
    /// the second hashmap is the mapping from the jump id in "other" to the jump
    /// id in "self".
    /// After collibration, all things in "other" should be contained in "self".
    ///
    /// This is needed because when linking a libary to different drivers, the function id and
    /// jump id in the instrumented binary may not be the same. We need to deal with the offset.
    ///
    /// The basic idea is to use function signature to match the functions in two binaries.
    /// we don't consider anonymous functions. So the function signature should be unique.
    /// Then, we look into the jumps in each function. For the same function, the jumps should
    /// be identical and in the same order. Therefore, we can match the jumps by their order.
    pub fn calibrate_and_update_from(
        &mut self,
        other: &StaticInfoFromInstrumentation,
    ) -> (HashMap<usize, usize>, HashMap<usize, usize>) {
        // we refer to "old" as the "other", and "new" as the updated "self"
        let mut old_new_func_id_map: HashMap<usize, usize> = HashMap::new();
        let mut old_new_jump_id_map: HashMap<usize, usize> = HashMap::new();
        // Matching must be injective: header inline/static functions can have
        // identical source metadata but distinct instrumented instances.
        let mut matched_function_ids = HashSet::new();
        // LTO can reorder identical header instances between drivers (e.g.
        // _cmsQuickSaturateWord 645 becomes 636). Match their source callers,
        // rather than assuming identical metadata implies identical instance.
        let old_contexts = other.caller_source_contexts();
        let new_contexts = self.caller_source_contexts();

        // record the new function id in the updated "self"
        let mut functions_in_other_but_not_in_current_self: HashSet<usize> = HashSet::new();

        // first, we need to match the functions

        let mut old_func_to_jumps_map: HashMap<usize, Vec<usize>> = HashMap::new();
        for (old_jump_id, old_jump) in other.jumps.iter().enumerate() {
            let old_func_id = old_jump.func_index;
            old_func_to_jumps_map
                .entry(old_func_id)
                .or_insert_with(Vec::new)
                .push(old_jump_id);
        }
        let mut new_func_to_jumps_map: HashMap<usize, Vec<usize>> = HashMap::new();
        for (new_jump_id, new_jump) in self.jumps.iter().enumerate() {
            let new_func_id = new_jump.func_index;
            new_func_to_jumps_map
                .entry(new_func_id)
                .or_insert_with(Vec::new)
                .push(new_jump_id);
        }

        for (old_func_id, old_func) in other.funcs.iter().enumerate() {
            let mut matched = false;
            let mut candidates: Vec<usize> = self
                .funcs
                .iter()
                .enumerate()
                .filter(|(id, f)| {
                    !matched_function_ids.contains(id)
                        && f.signature == old_func.signature
                        && f.file_path == old_func.file_path
                        && f.start_line == old_func.start_line
                        && f.end_line == old_func.end_line
                })
                .map(|(id, _)| id)
                .collect();
            candidates.sort_by_key(|id| {
                let empty = HashSet::new();
                old_contexts[old_func_id]
                    .symmetric_difference(new_contexts.get(*id).unwrap_or(&empty))
                    .count()
            });
            for new_func_id in candidates {
                let new_func = &self.funcs[new_func_id];
                if !matched_function_ids.contains(&new_func_id)
                    && new_func.signature == old_func.signature
                    && new_func.file_path == old_func.file_path
                    && new_func.start_line == old_func.start_line
                    && new_func.end_line == old_func.end_line
                {
                    // check the jumps inside the functions are the same
                    let empty_vec: Vec<usize> = Vec::new();
                    let old_jump_ids: &Vec<usize> = old_func_to_jumps_map
                        .get(&old_func_id)
                        .unwrap_or(&empty_vec);
                    let new_jump_ids: &Vec<usize> = new_func_to_jumps_map
                        .get(&new_func_id)
                        .unwrap_or(&empty_vec);
                    if old_jump_ids.len() != new_jump_ids.len() {
                        error!(
                            "although the functions are the same, the jumps inside are different\n
                        old: {:?}, new: {:?}, old_func_info: {:?}, new_func_info: {:?}",
                            old_jump_ids,
                            new_jump_ids,
                            other.funcs[old_func_id],
                            self.funcs[new_func_id]
                        );
                        for old_jump_id in old_jump_ids {
                            error!(
                                "{} old_jump_info: {:?}",
                                *old_jump_id, other.jumps[*old_jump_id]
                            );
                        }
                        for new_jump_id in new_jump_ids {
                            error!(
                                "{} new_jump_info: {:?}",
                                *new_jump_id, self.jumps[*new_jump_id]
                            );
                        }
                        continue;
                    } else {
                        let mut has_different_jump = false;
                        for (old_jump_id, new_jump_id) in
                            old_jump_ids.iter().zip(new_jump_ids.iter())
                        {
                            if !(other.jumps[*old_jump_id].line == self.jumps[*new_jump_id].line
                                && other.jumps[*old_jump_id].col == self.jumps[*new_jump_id].col
                                && other.jumps[*old_jump_id].jump_type
                                    == self.jumps[*new_jump_id].jump_type)
                            {
                                // "old: {:?}, new: {:?}, old_jump_info: {:?}, new_jump_info: {:?}",
                                // old_jump_id,
                                // new_jump_id,
                                // other.jumps[*old_jump_id],
                                // self.jumps[*new_jump_id]
                                error!(
                                    "although the functions are the same and the length of jumps inside them are the same, the jumps are different. function signature: \n
                                    old: {:?}, new: {:?}, old_func_info: {:?}, new_func_info: {:?}",old_jump_ids,
                                    new_jump_ids,
                                    other.funcs[old_func_id],
                                    self.funcs[new_func_id]
                                );
                                error!(
                                    "old: {:?}, new: {:?}, old_jump_info: {:?}, new_jump_info: {:?}",
                                    old_jump_id,
                                    new_jump_id,
                                    other.jumps[*old_jump_id],
                                    self.jumps[*new_jump_id]
                                );
                                has_different_jump = true;
                            }
                        }
                        if has_different_jump {
                            continue;
                        }
                    }

                    old_new_func_id_map.insert(old_func_id, new_func_id);
                    matched_function_ids.insert(new_func_id);
                    matched = true;
                    break;
                }
            }
            if !matched {
                // we need to add this function into the current static info
                let new_func_id = self.funcs.len();
                let mut new_func = old_func.clone();
                new_func.func_index = new_func_id;
                self.funcs.push(new_func);
                old_new_func_id_map.insert(old_func_id, new_func_id);
                functions_in_other_but_not_in_current_self.insert(new_func_id);
                matched_function_ids.insert(new_func_id);
            }
        }

        // second, we need to match the jumps.
        // we can only match the jumps by their functions. The basic idea is that
        // the jumps in the same function should be the same and in the same order.
        for (old_func_id, old_jump_ids) in old_func_to_jumps_map.iter() {
            let new_func_id = *old_new_func_id_map.get(old_func_id).unwrap();

            let empty_vec: Vec<usize> = Vec::new();
            let new_jump_ids = new_func_to_jumps_map
                .get(&new_func_id)
                .unwrap_or(&empty_vec);

            if functions_in_other_but_not_in_current_self.contains(&new_func_id) {
                // we need to add the jumps into the current "self"
                assert!(
                    new_jump_ids.is_empty(),
                    "new jump ids should be empty. ids: {:?}",
                    new_jump_ids
                );
                for old_jump_id in old_jump_ids {
                    let new_jump_id = self.jumps.len();
                    let mut new_jump = other.jumps[*old_jump_id].clone();
                    new_jump.jump_id = new_jump_id;
                    new_jump.func_index = new_func_id;
                    self.jumps.push(new_jump);
                    old_new_jump_id_map.insert(*old_jump_id, new_jump_id);
                }
            } else {
                // we just need to match the jumps by their order
                assert!(
                    old_jump_ids.len() == new_jump_ids.len(),
                    "old: {:?}, new: {:?}, old_func_info: {:?}, new_func_info: {:?}",
                    old_jump_ids,
                    new_jump_ids,
                    other.funcs[*old_func_id],
                    self.funcs[new_func_id]
                );

                for (old_jump_id, new_jump_id) in old_jump_ids.iter().zip(new_jump_ids.iter()) {
                    assert!(
                        other.jumps[*old_jump_id].line == self.jumps[*new_jump_id].line
                            && other.jumps[*old_jump_id].col == self.jumps[*new_jump_id].col
                            && other.jumps[*old_jump_id].jump_type
                                == self.jumps[*new_jump_id].jump_type,
                        "old: {:?}, new: {:?}, old_jump_info: {:?}, new_jump_info: {:?}",
                        old_jump_id,
                        new_jump_id,
                        other.jumps[*old_jump_id],
                        self.jumps[*new_jump_id]
                    );
                    old_new_jump_id_map.insert(*old_jump_id, *new_jump_id);
                }
            }
        }

        // Third, we need to update the call graph.
        // Basically, we only need to append the paths of the old's call graph to the current self's call graph.
        // Be careful that the function id and jump id in the paths should be updated.
        for (old_caller_id, old_callee_map) in other.call_graph.iter() {
            let new_caller_id: usize = *old_new_func_id_map.get(old_caller_id).unwrap();
            let new_callee_map: &mut HashMap<usize, HashSet<ConditionalJumpPath>> = self
                .call_graph
                .entry(new_caller_id)
                .or_insert(HashMap::new());

            for (old_callee_id, old_paths) in old_callee_map.iter() {
                let new_callee_id = *old_new_func_id_map.get(old_callee_id).unwrap();
                let new_paths: HashSet<ConditionalJumpPath> = old_paths
                    .iter()
                    .map(|old_path| {
                        old_path
                            .iter()
                            .map(|old_jump| {
                                let new_jump_id: usize =
                                    *old_new_jump_id_map.get(&old_jump.jump_id).unwrap();
                                let new_jump: ConditionalJump = ConditionalJump {
                                    jump_direction: old_jump.jump_direction,
                                    jump_id: new_jump_id,
                                    jump_type: old_jump.jump_type.clone(),
                                };
                                new_jump
                            })
                            .collect()
                    })
                    .collect();
                new_callee_map
                    .entry(new_callee_id)
                    .or_default()
                    .extend(new_paths);
            }
        }

        // finally, we update the APIs
        for api_id in other.apis.iter() {
            let new_api_id = *old_new_func_id_map.get(api_id).unwrap();
            if !self.apis.contains(&new_api_id) {
                self.apis.push(new_api_id);
            }
        }

        return (old_new_func_id_map, old_new_jump_id_map);
    }

    fn caller_source_contexts(&self) -> Vec<HashSet<String>> {
        let mut contexts = vec![HashSet::new(); self.funcs.len()];
        for (caller, callees) in &self.call_graph {
            let f = &self.funcs[*caller];
            let identity = format!(
                "{}:{}:{}:{}",
                f.file_path, f.start_line, f.end_line, f.signature
            );
            for callee in callees.keys() {
                contexts[*callee].insert(identity.clone());
            }
        }
        contexts
    }

    pub fn validate(&self) {
        for (func_id, func) in self.funcs.iter().enumerate() {
            assert_eq!(func_id, func.func_index);
        }

        for (jump_id, jump) in self.jumps.iter().enumerate() {
            assert_eq!(jump_id, jump.jump_id);
            assert!(jump.func_index < self.funcs.len() && jump.func_index != 0);
        }
    }

    pub fn get_callers_ids(&self, callee_id: usize) -> HashSet<usize> {
        let mut callers_id: HashSet<usize> = HashSet::new();
        for (caller_id, callee_map) in self.call_graph.iter() {
            if let Some(_paths) = callee_map.get(&callee_id) {
                callers_id.insert(*caller_id);
            }
        }
        return callers_id;
    }

    pub fn get_callees_ids(&self, caller_id: usize) -> HashSet<usize> {
        let mut callees_id: HashSet<usize> = HashSet::new();
        if let Some(callee_map) = self.call_graph.get(&caller_id) {
            for callee_id in callee_map.keys() {
                callees_id.insert(*callee_id);
            }
        }
        return callees_id;
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct InstrumentedJump {
    pub col: u64,
    pub func_index: usize,
    pub jump_id: usize,
    pub line: u64,
    #[serde(rename = "type")]
    pub jump_type: String,
}

#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstrumentedFunction {
    pub name: String,
    pub signature: String,
    #[serde(rename = "returnType")]
    pub return_type: String,
    pub parameters: Vec<String>,
    pub start_line: u64,
    pub start_scope_line: u64,
    pub end_line: u64,
    pub file_path: String,
    pub func_index: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BottleneckFunction {
    pub function: InstrumentedFunction,
    pub most_relevant_driver_id: usize,
    pub most_relevant_api_id: usize,
    pub most_relevant_caller_id: usize,
    pub most_relevant_path: ConditionalJumpPath,
    pub number_of_uncover_jumps_along_the_path: u64,
    pub number_of_lines_this_func_will_increase: u64,
    pub thought_of_cover_it: Option<String>,
    pub distance_to_main_entry: u64,
    pub path_from_main_entry: Option<Vec<String>>,
    pub function_source_code: Option<Vec<(String, Vec<String>)>>, // (function_name, source_lines)
}

fn is_branch_bottleneck(remaining: u64) -> bool {
    remaining > 0 && remaining != u64::MAX
}

pub type BottleneckTargetKey = (usize, Option<ConditionalJump>);

impl BottleneckFunction {
    /// Structural tagging keeps existing persisted bottleneck artifacts compatible.
    pub fn is_intraprocedural(&self) -> bool {
        self.function.func_index == self.most_relevant_caller_id
            && self.number_of_uncover_jumps_along_the_path == 1
            && self.most_relevant_path.len() == 1
    }

    pub fn target_kind(&self) -> &'static str {
        if self.is_intraprocedural() {
            "intraprocedural_branch"
        } else {
            "uncovered_function"
        }
    }

    pub fn target_key(&self) -> BottleneckTargetKey {
        (
            self.function.func_index,
            if self.is_intraprocedural() {
                self.most_relevant_path.first().cloned()
            } else {
                None
            },
        )
    }

    pub fn within_intra_cap(&self, counts: &HashMap<usize, usize>, cap: usize) -> bool {
        !self.is_intraprocedural()
            || counts.get(&self.function.func_index).copied().unwrap_or(0) < cap
    }

    /// Union coverage across all drivers, used when choosing the next round's frontier.
    pub fn is_covered(&self, dynamic: &DynamicInfoForAnalysis) -> bool {
        if !self.is_intraprocedural() {
            return dynamic.is_function_covered(self.function.func_index);
        }
        let required = &self.most_relevant_path[0];
        dynamic
            .traces_for_function
            .get(&self.function.func_index)
            .is_some_and(|traces| {
                traces.inner_map.iter().any(|(trace, owners)| {
                    !owners.is_empty()
                        && trace.iter().any(|hit| {
                            hit.jump_id == required.jump_id
                                && if required.jump_direction == 1 {
                                    hit.jump_true_count > 0
                                } else {
                                    hit.jump_false_count > 0
                                }
                        })
                })
            })
    }

    /// Intra-procedural success requires the missing direction to be hit by the
    /// generated harness itself, not merely a previously covered function entry.
    pub fn is_covered_by_driver(&self, dynamic: &DynamicInfoForAnalysis, driver_id: usize) -> bool {
        if !self.is_intraprocedural() {
            return dynamic.is_function_covered(self.function.func_index);
        }
        let required = &self.most_relevant_path[0];
        dynamic
            .traces_for_function
            .get(&self.function.func_index)
            .map(|traces| {
                traces.inner_map.iter().any(|(trace, owners)| {
                    owners.iter().any(|(driver, _)| *driver == driver_id)
                        && trace.iter().any(|hit| {
                            hit.jump_id == required.jump_id
                                && if required.jump_direction == 1 {
                                    hit.jump_true_count > 0
                                } else {
                                    hit.jump_false_count > 0
                                }
                        })
                })
            })
            .unwrap_or(false)
    }

    pub fn has_uncovered_branches(&self) -> bool {
        is_branch_bottleneck(self.number_of_uncover_jumps_along_the_path)
    }
}

/// we should first cmp by the distance_to_main_entry,
/// then by number_of_uncover_jumps_along_the_path,
/// and then by number_of_lines_this_func_contains.
impl Ord for BottleneckFunction {
    fn cmp(&self, other: &Self) -> Ordering {
        self.distance_to_main_entry
            .cmp(&other.distance_to_main_entry)
            .then_with(|| {
                self.number_of_uncover_jumps_along_the_path
                    .cmp(&other.number_of_uncover_jumps_along_the_path)
            })
            .then_with(|| {
                other
                    .number_of_lines_this_func_will_increase
                    .cmp(&self.number_of_lines_this_func_will_increase)
            })
    }
}

/// we should first cmp by the distance_to_main_entry,
/// then by number_of_uncover_jumps_along_the_path,
/// and then by number_of_lines_this_func_contains.
impl PartialOrd for BottleneckFunction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_heap_basic_pop_order() {
        let mut heap: MinBinaryHeap<i32> = MinBinaryHeap::new();
        for v in [5, 1, 3, 2, 4] {
            heap.push(v);
        }
        let mut popped: Vec<i32> = Vec::new();
        while !heap.is_empty() {
            popped.push(heap.pop_min().unwrap());
        }
        assert_eq!(popped, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn min_heap_with_duplicates_and_negatives() {
        let mut heap: MinBinaryHeap<i32> = MinBinaryHeap::new();
        for v in [0, -2, -2, 3, 1, 1, -1] {
            heap.push(v);
        }
        let mut popped: Vec<i32> = Vec::new();
        while let Some(v) = heap.pop_min() {
            popped.push(v);
        }
        assert_eq!(popped, vec![-2, -2, -1, 0, 1, 1, 3]);
    }

    #[test]
    fn min_heap_len_and_is_empty() {
        let mut heap: MinBinaryHeap<u32> = MinBinaryHeap::new();
        assert!(heap.is_empty());
        assert_eq!(heap.len(), 0);
        heap.push(10);
        heap.push(5);
        assert!(!heap.is_empty());
        assert_eq!(heap.len(), 2);
        assert_eq!(heap.pop_min(), Some(5));
        assert_eq!(heap.len(), 1);
        assert_eq!(heap.pop_min(), Some(10));
        assert!(heap.is_empty());
    }

    #[test]
    fn min_heap_serde_roundtrip() {
        let mut heap: MinBinaryHeap<i32> = MinBinaryHeap::new();
        for v in [10, 1, 7, 3] {
            heap.push(v);
        }
        let s = serde_json::to_string(&heap).unwrap();
        let mut de_heap: MinBinaryHeap<i32> = serde_json::from_str(&s).unwrap();
        let mut popped: Vec<i32> = Vec::new();
        while let Some(v) = de_heap.pop_min() {
            popped.push(v);
        }
        assert_eq!(popped, vec![1, 3, 7, 10]);
    }

    fn make_instrumented_function(func_index: usize, signature: &str) -> InstrumentedFunction {
        InstrumentedFunction {
            name: format!("func_{}", func_index),
            signature: signature.to_string(),
            return_type: "void".to_string(),
            parameters: vec!["int".to_string()],
            start_line: 1,
            start_scope_line: 1,
            end_line: 10,
            file_path: "/tmp/dummy.c".to_string(),
            func_index,
        }
    }

    fn make_bottleneck(
        func_index: usize,
        distance: u64,
        jumps_left: u64,
        lines_inc: u64,
    ) -> BottleneckFunction {
        BottleneckFunction {
            function: make_instrumented_function(func_index, &format!("sig_{}", func_index)),
            most_relevant_driver_id: 0,
            most_relevant_api_id: 0,
            most_relevant_caller_id: 0,
            most_relevant_path: Vec::<ConditionalJump>::new(),
            number_of_uncover_jumps_along_the_path: jumps_left,
            number_of_lines_this_func_will_increase: lines_inc,
            thought_of_cover_it: None,
            distance_to_main_entry: distance,
            path_from_main_entry: None,
            function_source_code: None,
        }
    }

    #[test]
    fn min_heap_bottleneck_ordering() {
        let mut heap: MinBinaryHeap<BottleneckFunction> = MinBinaryHeap::new();
        // Distances: B(0), D/C/A(1); tie-breaker by jumps_left then lines_inc
        let a = make_bottleneck(1, 1, 3, 100);
        let b = make_bottleneck(2, 0, 10, 1);
        let c = make_bottleneck(3, 1, 2, 100);
        let d = make_bottleneck(4, 1, 2, 50);

        heap.push(a);
        heap.push(b);
        heap.push(c);
        heap.push(d);

        let mut popped: Vec<(u64, u64, u64)> = Vec::new();
        while let Some(v) = heap.pop_min() {
            popped.push((
                v.distance_to_main_entry,
                v.number_of_uncover_jumps_along_the_path,
                v.number_of_lines_this_func_will_increase,
            ));
        }

        assert_eq!(
            popped,
            vec![
                (0, 10, 1),  // b
                (1, 2, 100), // c
                (1, 2, 50),  // d
                (1, 3, 100), // a
            ]
        );
    }

    #[test]
    fn min_heap_bottleneck_serde_roundtrip() {
        let mut heap: MinBinaryHeap<BottleneckFunction> = MinBinaryHeap::new();
        let x = make_bottleneck(10, 5, 4, 30);
        let y = make_bottleneck(11, 2, 1, 100);
        let z = make_bottleneck(12, 2, 1, 10);
        heap.push(x);
        heap.push(y);
        heap.push(z);

        let s = serde_json::to_string(&heap).unwrap();
        let mut de_heap: MinBinaryHeap<BottleneckFunction> = serde_json::from_str(&s).unwrap();
        let mut popped: Vec<(u64, u64, u64)> = Vec::new();
        while let Some(v) = de_heap.pop_min() {
            popped.push((
                v.distance_to_main_entry,
                v.number_of_uncover_jumps_along_the_path,
                v.number_of_lines_this_func_will_increase,
            ));
        }
        // y and z tie on distance/jumps; higher gain comes first
        assert_eq!(popped, vec![(2, 1, 100), (2, 1, 10), (5, 4, 30)]);
    }
    fn fixture() -> StaticInfoFromInstrumentation {
        StaticInfoFromInstrumentation {
            funcs: vec![
                InstrumentedFunction::default(),
                make_instrumented_function(1, "void api()"),
                make_instrumented_function(2, "void inline_helper()"),
                make_instrumented_function(3, "void inline_helper()"),
            ],
            jumps: vec![
                InstrumentedJump::default(),
                InstrumentedJump {
                    func_index: 1,
                    jump_id: 1,
                    line: 2,
                    col: 3,
                    jump_type: "br".into(),
                },
            ],
            apis: vec![1],
            call_graph: HashMap::from([(
                1,
                HashMap::from([(
                    3,
                    HashSet::from([vec![ConditionalJump {
                        jump_id: 1,
                        jump_direction: 1,
                        jump_type: "br".into(),
                    }]]),
                )]),
            )]),
        }
    }

    #[test]
    fn calibration_preserves_distinct_inline_instances_and_coverage() {
        let local = fixture();
        let mut global = local.clone();
        let (funcs, jumps) = global.calibrate_and_update_from(&local);
        assert_eq!(funcs[&2], 2);
        assert_eq!(funcs[&3], 3); // used to collapse onto 2
        let raw = DynamicInfoFromInstrumentation {
            funcs_within_api_execution: HashMap::from([(1, HashMap::from([(3, 1)]))]),
            ..Default::default()
        };
        let monitor = MyInstrumentationMonitor::from_static_info(
            "fixture".into(),
            PathBuf::new(),
            global.clone(),
        )
        .unwrap();
        assert!(!monitor.check_if_a_function_covered(3));
        assert_eq!(monitor.get_uncovered_functions(), [1, 2, 3]);
        monitor
            .dynamic_info
            .lock()
            .unwrap()
            .update_from_dynamic_info(raw, &global, &funcs, &jumps, 42);
        assert!(monitor.check_if_a_function_covered(3));
        assert!(!monitor.check_if_a_function_covered(2));
        let info = monitor.dynamic_info.lock().unwrap();
        let (_, path, origins, remaining) =
            info.traces_for_function[&3].find_the_most_feasible_path(&[vec![]], 5);
        assert!(path.is_empty());
        assert_eq!(remaining, 0);
        assert!(origins.contains(&(42, 1))); // branchless provenance is retained
    }

    #[test]
    fn calibration_unions_paths_and_remaps_all_ids() {
        let mut global = fixture();
        let mut local = fixture();
        local
            .call_graph
            .get_mut(&1)
            .unwrap()
            .get_mut(&3)
            .unwrap()
            .clear();
        local
            .call_graph
            .get_mut(&1)
            .unwrap()
            .get_mut(&3)
            .unwrap()
            .insert(vec![ConditionalJump {
                jump_id: 1,
                jump_direction: 0,
                jump_type: "br".into(),
            }]);
        // Insert an unrelated function/jump into the global namespace.
        global
            .funcs
            .insert(1, make_instrumented_function(1, "void unrelated()"));
        for (id, func) in global.funcs.iter_mut().enumerate() {
            func.func_index = id;
        }
        global.jumps[1].func_index = 2;
        global.call_graph =
            HashMap::from([(2, HashMap::from([(4, global.call_graph[&1][&3].clone())]))]);
        let (funcs, jumps) = global.calibrate_and_update_from(&local);
        assert_eq!(funcs[&1], 2);
        assert_eq!(funcs[&3], 4);
        assert_eq!(global.call_graph[&2][&4].len(), 2);
        let raw = DynamicInfoFromInstrumentation {
            jumps_within_api_execution: HashMap::from([(
                1,
                HashMap::from([(
                    1,
                    DynamicJumpInfo {
                        jump_id: 1,
                        jump_true_count: 2,
                        ..Default::default()
                    },
                )]),
            )]),
            funcs_within_api_execution: HashMap::from([(1, HashMap::from([(3, 7)]))]),
        }
        .resolve_api_slots(&local.apis)
        .unwrap()
        .transform_func_id_and_jump_id(&funcs, &jumps);
        assert_eq!(raw.funcs_within_api_execution[&2][&4], 7);
        assert_eq!(
            raw.jumps_within_api_execution[&2][&jumps[&1]].jump_id,
            jumps[&1]
        );
    }

    #[test]
    fn api_slots_resolve_through_local_api_list_before_global_function_map() {
        let mut raw = DynamicInfoFromInstrumentation::default();
        raw.jumps_within_api_execution.insert(
            2,
            HashMap::from([(
                17,
                DynamicJumpInfo {
                    jump_id: 17,
                    jump_false_count: 3,
                    ..Default::default()
                },
            )]),
        );
        raw.funcs_within_api_execution
            .insert(2, HashMap::from([(90, 4)]));
        let raw = raw.resolve_api_slots(&[90, 800]).unwrap();
        let result = raw.transform_func_id_and_jump_id(
            &HashMap::from([(800, 900), (90, 100)]),
            &HashMap::from([(17, 42)]),
        );
        assert_eq!(result.funcs_within_api_execution[&900][&100], 4);
        assert_eq!(
            result.jumps_within_api_execution[&900][&42].jump_false_count,
            3
        );
        let mut invalid = DynamicInfoFromInstrumentation::default();
        invalid.funcs_within_api_execution.insert(0, HashMap::new());
        assert!(invalid.resolve_api_slots(&[90]).is_err());
    }

    #[test]
    fn bitmap_decode_and_merge_preserve_jump_ids_and_both_directions() {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let offset = 3 * MAX_JUMPS_SIZE * TRUE_FALSE_SIZE + 17 * TRUE_FALSE_SIZE;
        file.seek(SeekFrom::Start(offset as u64)).unwrap();
        file.write_all(&[2, 5]).unwrap();
        let decoded =
            MyInstrumentationMonitor::try_read_dynamic_info_from_file(file.path()).unwrap();
        assert_eq!(decoded.jumps_within_api_execution[&3][&17].jump_id, 17);
        let mut merged = DynamicInfoFromInstrumentation::default();
        merged.merge(&decoded); // previously asserted 0 == 17 for non-default IDs
        merged.merge(&decoded);
        assert_eq!(
            merged.jumps_within_api_execution[&3][&17].jump_false_count,
            4
        );
        assert_eq!(
            merged.jumps_within_api_execution[&3][&17].jump_true_count,
            10
        );
    }

    #[test]
    fn feasible_path_preserves_input_boundaries_and_prefix_direction() {
        let mut traces = JumpSetMappingToDriver::default();
        traces.insert(
            &vec![DynamicJumpInfo {
                jump_id: 1,
                jump_true_count: 1,
                ..Default::default()
            }],
            4,
            90,
        );
        traces.insert(
            &vec![DynamicJumpInfo {
                jump_id: 2,
                jump_true_count: 1,
                ..Default::default()
            }],
            4,
            90,
        );
        let path: Vec<_> = [1, 2]
            .into_iter()
            .map(|id| ConditionalJump {
                jump_id: id,
                jump_direction: 1,
                jump_type: "br".into(),
            })
            .collect();
        let (_, selected, origins, remaining) =
            traces.find_the_most_feasible_path(&[path.clone()], 2);
        assert_eq!(remaining, 1); // union of different inputs incorrectly gave zero
        assert_eq!(selected, path);
        assert!(origins.contains(&(4, 90)));
        assert_eq!(traces.find_the_most_feasible_path(&[path], 0).3, u64::MAX);
        let opposite = vec![ConditionalJump {
            jump_id: 1,
            jump_direction: 0,
            jump_type: "br".into(),
        }];
        assert_eq!(traces.find_the_most_feasible_path(&[opposite], 2).3, 1);
    }

    #[test]
    fn zlib_crc32_real_frontier_does_not_let_zero_distance_hide_branch_target() {
        #[derive(Deserialize)]
        struct Frontier {
            caller: InstrumentedFunction,
            target: InstrumentedFunction,
            paths: Vec<ConditionalJumpPath>,
            traces: JumpSetMappingToDriver,
        }
        let f: Frontier = serde_json::from_str(include_str!(
            "../tests/fixtures/zlib_crc32_frontier.json"
        )).unwrap();
        assert_eq!(f.caller.name, "inflate");
        assert_eq!(f.target.name, "crc32");
        assert_eq!(f.traces.find_the_most_feasible_path(&f.paths, 3).3, 0);
        let (_, path, origins, remaining) = f.traces.find_the_most_feasible_branch_path(&f.paths, 3);
        assert_eq!(remaining, 1);
        assert_eq!(path.iter().map(|j| j.jump_id).collect::<Vec<_>>(), [464, 465, 647, 648, 649]);
        assert!(!origins.is_empty());
        assert!(origins.iter().all(|&(driver, api)| [3, 4].contains(&driver) && api == 134));
        let fully_matched = f.paths.iter().find(|p| p.len() == 2).unwrap().clone();
        assert_eq!(f.traces.find_the_most_feasible_branch_path(&[fully_matched], 6).3, u64::MAX);
    }

    #[test]
    fn branch_distance_fallback_and_rejection_diagnostics() {
        assert_eq!(branch_distance_thresholds(3, 6), [3, 5, 6]);
        assert_eq!(branch_distance_thresholds(3, 3), [3]);
        assert_eq!(branch_distance_thresholds(8, 6), [8]);
        let mut traces = JumpSetMappingToDriver::default();
        traces.insert(&vec![], 7, 9);
        let paths = vec![(1..=6).map(|jump_id| ConditionalJump {
            jump_id, jump_direction: 1, jump_type: "br".into(),
        }).collect::<Vec<_>>()];
        let remaining: Vec<_> = branch_distance_thresholds(3, 6).iter()
            .map(|&t| traces.find_the_most_feasible_branch_path(&paths, t).3).collect();
        assert_eq!(remaining, [u64::MAX, u64::MAX, 6]);
        let diagnostic = traces.rejection_diagnostic(
            &make_instrumented_function(22, "crc32"),
            &make_instrumented_function(59, "inflate"), &paths, 3);
        for field in ["target=func_22(22)", "caller=func_59(59)",
            "reason=distance_exceeds_threshold", "min_remaining_jumps=6", "threshold=3"] {
            assert!(diagnostic.contains(field), "{diagnostic}");
        }
        assert!(traces.rejection_diagnostic(&InstrumentedFunction::default(),
            &InstrumentedFunction::default(), &[vec![]], 3).contains("all_paths_fully_matched"));
        assert!(JumpSetMappingToDriver::default().rejection_diagnostic(
            &InstrumentedFunction::default(), &InstrumentedFunction::default(), &paths, 3)
            .contains("missing_dynamic_trace_provenance"));
    }

    #[test]
    fn discovery_relaxes_only_when_no_candidate_exists() {
        let mut s = fixture();
        let path: Vec<_> = (1..=6).map(|jump_id| ConditionalJump {
            jump_id, jump_direction: 1, jump_type: "br".into(),
        }).collect();
        s.call_graph.get_mut(&1).unwrap().insert(3, HashSet::from([path]));
        s.jumps = (0..=6).map(|jump_id| InstrumentedJump {
            jump_id, func_index: 1, line: 1, ..Default::default()
        }).collect();
        let mut d = DynamicInfoForAnalysis::default();
        d.traces_for_function.entry(1).or_default().insert(&vec![], 7, 1);
        assert!(collect_branch_bottlenecks(&[3], &s, &d, &[3]).is_empty());
        let mut found = collect_branch_bottlenecks(&[3], &s, &d, &[3, 5, 6]);
        let target = found.pop_min().unwrap();
        assert_eq!(target.function.func_index, 3);
        assert_eq!(target.most_relevant_driver_id, 7);
        assert_eq!(target.number_of_uncover_jumps_along_the_path, 6);

        // An already feasible sibling prevents admission of the distant target.
        let longer = s.call_graph[&1][&3].clone();
        s.call_graph.get_mut(&1).unwrap().insert(2, longer);
        s.call_graph.get_mut(&1).unwrap().insert(3, HashSet::from([vec![ConditionalJump {
            jump_id: 1, jump_direction: 1, jump_type: "br".into(),
        }]]));
        let mut found = collect_branch_bottlenecks(&[2, 3], &s, &d, &[3, 5, 6]);
        assert_eq!(found.len(), 1);
        assert_eq!(found.pop_min().unwrap().function.func_index, 3);
        assert!(collect_branch_bottlenecks(&[2, 3], &s, &Default::default(), &[3, 5, 6]).is_empty());
    }

    #[test]
    fn switch_case_values_are_matched_without_boolean_aliases() {
        let mut traces = JumpSetMappingToDriver::default();
        traces.insert(&vec![DynamicJumpInfo {
            jump_id: 469,
            switch_jump_count: HashMap::from([(16180, 1)]),
            ..Default::default()
        }], 4, 134);
        let path = |direction| vec![ConditionalJump {
            jump_id: 469, jump_direction: direction, jump_type: "switch".into(),
        }];
        assert_eq!(traces.find_the_most_feasible_path(&[path(16180)], 3).3, 0);
        assert_eq!(traces.find_the_most_feasible_branch_path(&[path(16181)], 3).3, 1);
    }

    #[test]
    fn missing_driver_entry_uses_covered_api_call_sites() {
        let mut s = fixture();
        s.call_graph
            .get_mut(&1)
            .unwrap()
            .insert(2, HashSet::from([vec![]]));
        let mut d = DynamicInfoForAnalysis::default();
        for id in [1, 2] {
            d.traces_for_function.insert(id, Default::default());
        }
        let (distance, path, _) = get_distance_from_main_entry(2, &s, &d);
        assert_eq!(distance, 2);
        assert_eq!(path.unwrap().len(), 3);
        // An explicit driver helper without an active API context is not observed
        // by the runtime; covered library nodes still remain reachable via APIs.
        assert_eq!(get_distance_from_main_entry(1, &s, &d).0, 1);
        s.apis.clear();
        assert_eq!(get_distance_from_main_entry(2, &s, &d).0, u64::MAX);
    }

    #[test]
    fn potential_gain_excludes_covered_descendants_and_invalid_line_ranges() {
        let mut s = fixture();
        let mut d = DynamicInfoForAnalysis::default();
        d.traces_for_function.insert(3, Default::default());
        assert_eq!(get_potential_lines_to_newly_cover(&s.funcs[1], &s, &d), 10);
        s.funcs[1].end_line = 0;
        assert_eq!(get_potential_lines_to_newly_cover(&s.funcs[1], &s, &d), 0);
    }

    #[test]
    fn fully_matched_paths_and_unreachable_paths_are_not_branch_targets() {
        assert!(!make_bottleneck(1, 1, 0, 100).has_uncovered_branches());
        assert!(!make_bottleneck(1, 1, u64::MAX, 100).has_uncovered_branches());
        assert!(make_bottleneck(1, 1, 1, 100).has_uncovered_branches());
    }

    #[test]
    #[ignore = "requires local lcms binaries and headers"]
    fn replay_lcms_artifact_counts_original_target() -> eyre::Result<()> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("output/lcms/misc");
        let binary = root.join("monitor_normal_fuzz/2/id_000002.instr_out");
        let local: StaticInfoFromInstrumentation = serde_json::from_slice(&std::fs::read(
            binary.with_extension("instr_out.staticinfo.json"),
        )?)?;
        let monitor = MyInstrumentationMonitor::try_load_from_file(&root.join("monitor.json"))?;
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("input");
        let shm = dir.path().join("coverage");
        std::fs::write(&input, [0u8; 32])?;
        let output = std::process::Command::new(&binary)
            .arg("-runs=1")
            .arg(&input)
            .env("MY_DYNAMIC_INFO_FILE", &shm)
            .output()?;
        eyre::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let raw = MyInstrumentationMonitor::try_read_dynamic_info_from_file(&shm)?
            .resolve_api_slots(&local.apis)?;
        let mut global = monitor.static_info.lock().unwrap();
        let (funcs, jumps) = global.calibrate_and_update_from(&local);
        let mut dynamic = DynamicInfoForAnalysis::default();
        dynamic.update_from_dynamic_info(raw, &global, &funcs, &jumps, 2);
        assert!(
            dynamic.is_function_covered(645),
            "original selected inline instance must receive coverage"
        );
        assert!(dynamic.traces_for_function[&645]
            .inner_map
            .values()
            .flatten()
            .any(|(_, api)| *api == 809));
        assert_eq!(get_distance_from_main_entry(809, &global, &dynamic).0, 1);
        eprintln!(
            "lcms replay: target 645 covered, API cmsEvalToneCurveFloat=809, entry distance=1"
        );
        Ok(())
    }

    #[test]
    fn calibration_matches_reordered_inline_instances_by_callers() {
        let mut global = fixture();
        let mut local = fixture();
        // Local caller invokes instance 2; original/global caller invokes 3.
        let paths = local.call_graph.get_mut(&1).unwrap().remove(&3).unwrap();
        local.call_graph.get_mut(&1).unwrap().insert(2, paths);
        let (funcs, _) = global.calibrate_and_update_from(&local);
        assert_eq!(funcs[&2], 3);
        assert_eq!(funcs[&3], 2);
        assert!(!global.call_graph[&1].contains_key(&2));
    }

    #[test]
    fn indirect_calls_use_marked_dynamic_api_reachability() {
        let mut s = fixture();
        s.call_graph.clear();
        let mut d = DynamicInfoForAnalysis::default();
        d.traces_for_function
            .entry(1)
            .or_default()
            .insert(&vec![], 7, 1);
        d.traces_for_function
            .entry(2)
            .or_default()
            .insert(&vec![], 7, 1);
        let (distance, path, _) = get_distance_from_main_entry(2, &s, &d);
        assert_eq!(distance, 2);
        assert!(path.unwrap().last().unwrap().contains("depth unknown"));
    }
    fn cjson_frontier_fixture() -> (StaticInfoFromInstrumentation, DynamicInfoForAnalysis) {
        let value: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/cjson_intra_frontier.json"))
                .unwrap();
        (
            serde_json::from_value(value["static_info"].clone()).unwrap(),
            serde_json::from_value(value["dynamic_info"].clone()).unwrap(),
        )
    }

    #[test]
    fn cjson_frontier_without_any_interprocedural_edges() {
        let (s, d) = cjson_frontier_fixture();
        assert!(s.call_graph.is_empty());
        assert!(collect_branch_bottlenecks(&[3], &s, &d, &[1, 6]).is_empty());
        let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
        assert_eq!(heap.len(), 3); // neither unseen, fully hit, nor switch branches
        let first = heap.pop_min().unwrap();
        assert_eq!(first.function.func_index, 2); // larger function, more frontiers
        assert_eq!(first.distance_to_main_entry, 1);
        assert_eq!(first.most_relevant_driver_id, 8);
        assert_eq!(first.most_relevant_api_id, 2);
        let second = heap.pop_min().unwrap();
        assert_eq!(second.function.func_index, 2);
        assert_ne!(first.target_key(), second.target_key());
        let third = heap.pop_min().unwrap();
        assert!(
            first.number_of_lines_this_func_will_increase
                > third.number_of_lines_this_func_will_increase
        );
        assert_eq!(third.most_relevant_caller_id, 1);
        assert_eq!(third.most_relevant_driver_id, 3);
        assert_eq!(third.most_relevant_api_id, 1);
        assert_eq!(
            third.most_relevant_path,
            vec![ConditionalJump {
                jump_id: 1,
                jump_type: "br".into(),
                jump_direction: 0,
            }]
        );
        assert_eq!(third.number_of_uncover_jumps_along_the_path, 1);
        assert!(third.is_intraprocedural());
        // No schema change: existing artifacts still load and retain target identity.
        let roundtrip: BottleneckFunction =
            serde_json::from_str(&serde_json::to_string(&third).unwrap()).unwrap();
        assert_eq!(roundtrip.target_key(), third.target_key());
    }

    #[test]
    fn intra_frontier_unions_directions_across_drivers_and_apis() {
        let (s, mut d) = cjson_frontier_fixture();
        d.traces_for_function.get_mut(&1).unwrap().insert(
            &vec![DynamicJumpInfo {
                jump_id: 1,
                jump_false_count: 1,
                ..Default::default()
            }],
            20,
            2,
        );
        let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
        assert_eq!(heap.len(), 2);
        while let Some(b) = heap.pop_min() {
            assert_eq!(b.function.func_index, 2);
        }
    }

    #[test]
    fn intra_frontier_coverage_requires_exact_direction_and_generated_driver() {
        let (s, mut d) = cjson_frontier_fixture();
        let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
        let mut targets = Vec::new();
        while let Some(b) = heap.pop_min() {
            targets.push(b);
        }
        let target = targets.iter().find(|b| b.function.func_index == 1).unwrap();
        assert!(d.is_function_covered(1));
        assert!(!target.is_covered_by_driver(&d, 3)); // original opposite direction
        let traces = d.traces_for_function.get_mut(&1).unwrap();
        traces.insert(
            &vec![DynamicJumpInfo {
                jump_id: 1,
                jump_true_count: 1,
                ..Default::default()
            }],
            42,
            1,
        );
        assert!(!target.is_covered_by_driver(&d, 42));
        d.traces_for_function.get_mut(&1).unwrap().insert(
            &vec![DynamicJumpInfo {
                jump_id: 1,
                jump_false_count: 1,
                ..Default::default()
            }],
            43,
            1,
        );
        assert!(!target.is_covered_by_driver(&d, 42)); // another harness hit it
        assert!(target.is_covered_by_driver(&d, 43));
        let other = targets
            .iter()
            .find(|b| b.most_relevant_path[0].jump_id == 6)
            .unwrap();
        assert_eq!(other.most_relevant_path[0].jump_direction, 1);
        assert!(!other.is_covered_by_driver(&d, 8));
        d.traces_for_function.get_mut(&2).unwrap().insert(
            &vec![DynamicJumpInfo {
                jump_id: 6,
                jump_true_count: 1,
                ..Default::default()
            }],
            44,
            2,
        );
        assert!(other.is_covered_by_driver(&d, 44));
        assert!(!targets
            .iter()
            .find(|b| b.most_relevant_path[0].jump_id == 7)
            .unwrap()
            .is_covered_by_driver(&d, 44));
    }

    #[test]
    fn intra_frontier_skips_instrumentation_system_and_driver_functions() {
        for excluded in [
            "/tmp/FDSan.h",
            "/usr/include/stdlib.h",
            "/usr/local/include/system.h",
            "/opt/llvm/lib/clang/18/include/stdint.h",
        ] {
            let (mut s, d) = cjson_frontier_fixture();
            s.funcs[1].file_path = excluded.into();
            s.funcs[2].name = "LLVMFuzzerTestOneInput".into();
            assert!(
                find_intraprocedural_branch_bottlenecks(&s, &d).is_empty(),
                "{excluded}"
            );
        }
    }

    #[test]
    fn intra_frontier_ranking_rewards_more_missing_branches_at_equal_size() {
        let (mut s, d) = cjson_frontier_fixture();
        s.funcs[1].end_line = s.funcs[2].end_line;
        let best = find_intraprocedural_branch_bottlenecks(&s, &d)
            .pop_min()
            .unwrap();
        assert_eq!(best.function.func_index, 2);
    }

    #[test]
    fn cjson_scale_33_covered_functions_expose_578_uncovered_directions() {
        let mut s = StaticInfoFromInstrumentation::default();
        let mut d = DynamicInfoForAnalysis::default();
        s.funcs.push(InstrumentedFunction::default());
        s.jumps.push(InstrumentedJump::default());
        for func_id in 1..=33 {
            let mut function =
                make_instrumented_function(func_id, &format!("cJSON_func_{func_id}"));
            function.end_line = 100 + func_id as u64;
            s.funcs.push(function);
            s.apis.push(func_id);
            let mut trace = Vec::new();
            for _ in 0..(17 + usize::from(func_id <= 17)) {
                let jump_id = s.jumps.len();
                s.jumps.push(InstrumentedJump {
                    func_index: func_id,
                    jump_id,
                    jump_type: "br".into(),
                    line: 2,
                    col: 1,
                });
                trace.push(DynamicJumpInfo {
                    jump_id,
                    jump_true_count: 1,
                    ..Default::default()
                });
            }
            d.traces_for_function.entry(func_id).or_default().insert(
                &trace,
                func_id + 100,
                func_id,
            );
        }
        assert_eq!(d.traces_for_function.len(), 33);
        assert!(s.call_graph.is_empty());
        let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
        assert_eq!(heap.len(), 578);
        while let Some(target) = heap.pop_min() {
            assert!(target.is_intraprocedural());
            assert_eq!(target.number_of_uncover_jumps_along_the_path, 1);
            assert_eq!(target.most_relevant_path[0].jump_direction, 0);
            assert_eq!(
                target.most_relevant_driver_id,
                target.function.func_index + 100
            );
        }
    }
    #[test]
    fn intra_top_k_caps_large_functions_without_losing_next_round_frontiers() {
        let (mut s, mut d) = cjson_frontier_fixture();
        // Fifty additional observed one-sided branches in the higher-ranked function.
        for jump_id in 100..150 {
            s.jumps.push(InstrumentedJump {
                func_index: 2,
                jump_id,
                jump_type: "br".into(),
                ..Default::default()
            });
            d.traces_for_function.get_mut(&2).unwrap().insert(
                &vec![DynamicJumpInfo {
                    jump_id,
                    jump_true_count: 1,
                    ..Default::default()
                }],
                8,
                2,
            );
        }
        let select = |attempted: &HashSet<BottleneckTargetKey>| {
            select_bottleneck_candidates(
                MinBinaryHeap::new(),
                || find_intraprocedural_branch_bottlenecks(&s, &d),
                &d,
                attempted,
                3,
                2,
                |_| Some("feasible".into()),
            )
        };
        let mut first = select(&HashSet::new());
        assert_eq!(first.len(), 3);
        let mut counts = HashMap::new();
        let mut attempted = HashSet::new();
        while let Some(target) = first.pop_min() {
            *counts.entry(target.function.func_index).or_insert(0) += 1;
            attempted.insert(target.target_key());
        }
        assert_eq!(counts, HashMap::from([(1, 1), (2, 2)]));
        let mut next = select(&attempted);
        assert_eq!(next.len(), 2); // old targets never consume the next round's cap
        while let Some(target) = next.pop_min() {
            assert!(!attempted.contains(&target.target_key()));
            assert_eq!(target.function.func_index, 2);
        }
    }
}
