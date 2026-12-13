mod observation;
pub use observation::{
    input_content_id, BranchFrequencySummary, FrequencyProvenance, FunctionFrequencySummary,
    OperandSummary,
};
mod branch_metadata;
mod shm_reader;
pub use branch_metadata::{
    BranchArm, BranchMetadata, BranchOperand, BranchSourceLocation, OperandOrigin, SourceLine,
};
mod branch_value;
use branch_value::classify_branch_value;
pub use branch_value::BranchValue;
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
use rand::random;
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
    env_u64_or(
        "AGENTGEN_NEW_DRIVER_FUZZ_TIMEOUT_SECS",
        NEW_DRIVER_FUZZ_TIME_OUT,
    )
}

pub fn get_max_refine_iteration() -> u64 {
    env_u64_or("AGENTGEN_MAX_REFINE_ITERATION", MAX_REFINE_ITERATION)
}

pub fn get_refine_rounds() -> usize {
    env_u64_or("AGENTGEN_REFINE_ROUNDS", 1).clamp(1, 10) as usize
}

pub fn get_max_intra_per_func() -> usize {
    env_u64_or("AGENTGEN_MAX_INTRA_PER_FUNC", 1).clamp(1, usize::MAX as u64) as usize
}

pub fn get_useful_bottleneck_threshold() -> u64 {
    env_u64_or(
        "AGENTGEN_USEFUL_BOTTLENECK_THRESHOLD",
        USEFUL_BOTTLENECK_THRESHOLD,
    )
}

pub fn get_branch_distance_threshold() -> u64 {
    env_u64_or(
        "AGENTGEN_BRANCH_DISTANCE_THRESHOLD",
        BRANCH_DISTANCE_THRESHOLD,
    )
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
        match self {
            RefineError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for RefineError {
    fn from(e: io::Error) -> Self {
        RefineError::Io(e)
    }
}

mod heap;
mod source_scope;
mod target_feedback;
pub use heap::MinBinaryHeap;
pub use source_scope::TargetSourceScope;
pub use target_feedback::{measure_target, TargetFeedback};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckAndDriver {
    pub bottleneck_function: BottleneckFunction,
    pub driver_id: usize,
    pub thought: String,
    #[serde(default)]
    pub target_feedback: TargetFeedback,
}

impl BottleneckAndDriver {
    pub fn summary(
        &self,
        static_info: &StaticInfoFromInstrumentation,
        dynamic: &DynamicInfoForAnalysis,
    ) -> serde_json::Value {
        let target = &self.bottleneck_function;
        let hit = target.is_covered_by_driver(dynamic, self.driver_id);
        serde_json::json!({
            "target": crate::agentgen::analysis::bottleneck_to_view(target, static_info),
            "driver_id": self.driver_id,
            "covered": hit,
            "target_hit_by_driver": hit,
            "target_hit_globally": target.is_covered(dynamic),
            "target_hit_by_other_driver": target.hit_by_other_driver(dynamic, self.driver_id),
            "new_branch_count": self.target_feedback.new_branch_count,
            "target_feedback": self.target_feedback,
        })
    }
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
    generate_driver_for_bottleneck_with_feedback(
        bottleneck_function,
        static_info,
        driver_path_cc,
        driver_path_c,
        prompt_record_file,
        last_error_msg,
        last_error_program,
        last_thought,
        session_id,
        None,
    )
    .await
}

pub async fn generate_driver_for_bottleneck_with_feedback(
    bottleneck_function: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
    session_id: &mut Option<String>,
    target_feedback: Option<&TargetFeedback>,
) -> Result<DriverFromLLM, RefineError> {
    if config::is_provider_opencode() {
        return crate::agentgen::refiner_bridge::generate_driver_for_bottleneck_with_opencode_feedback(
            bottleneck_function,
            static_info,
            driver_path_cc,
            driver_path_c,
            prompt_record_file,
            last_error_msg,
            last_error_program,
            last_thought,
            session_id,
            target_feedback,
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

    let branch_context = crate::agentgen::analysis::build_nearest_path_context(
        bottleneck_function,
        static_info,
        None,
        None,
    );
    let uncovered_branch_condition_bodies_str =
        crate::agentgen::refiner_bridge::bundled_branch_context(&branch_context);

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

    if last_error_msg.is_none() {
        if let Some(thought) = &bottleneck_function.thought_of_cover_it {
            user_prompt_str.push_str(&format!(
                "\nPickBranch source analysis and reachability plan:\n{thought}\n"
            ));
        }
    }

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
                .replace(
                    "{error_program}",
                    last_error_program
                        .as_deref()
                        .unwrap_or("(candidate unavailable)")
                )
        );
    }

    // Legacy providers start a fresh request on each retry; retain the target
    // predicates alongside feedback instead of relying on conversation history.
    if last_error_msg.is_some() {
        user_prompt_str.push_str(&format!(
            "\nTarget branch requirements remain:\n{}\n",
            uncovered_branch_condition_bodies_str
        ));
    }

    if last_thought.is_some() {
        user_prompt_str = format!(
            "{}\nThe thought of your last iteration:\n----------------------\n{}\n----------------------",
            user_prompt_str,
            last_thought.as_ref().unwrap()
        );
    }

    if let Some(feedback) = target_feedback {
        user_prompt_str.push_str(&feedback.prompt_text());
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
    let response: String = llm_result
        .choices
        .first()
        .ok_or_else(|| RefineError::OpenAI("empty generation response".into()))?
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

pub fn is_skip_func(func_index: usize, static_info: &StaticInfoFromInstrumentation) -> bool {
    static_info.funcs.get(func_index).map_or(true, |f| {
        f.func_index == 0
            || f.name.starts_with("LLVMFuzzerTestOneInput")
            || !static_info.source_scope.contains(&f.file_path)
    })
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

    let branch_context = crate::agentgen::analysis::build_nearest_path_context(
        bottleneck_function,
        static_info,
        None,
        None,
    );
    let uncovered_branch_condition_bodies_str =
        crate::agentgen::refiner_bridge::bundled_branch_context(&branch_context);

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
    let response = llm_result
        .choices
        .first()
        .and_then(|choice| choice.message.content.clone())
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| RefineError::OpenAI("missing response content".into()))?;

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

fn function_has_owner(
    dynamic: &DynamicInfoForAnalysis,
    func: usize,
    owner: (usize, usize),
) -> bool {
    dynamic
        .traces_for_function
        .get(&func)
        .is_some_and(|traces| {
            traces
                .inner_map
                .values()
                .any(|owners| owners.contains(&owner))
        })
}

fn get_distance_from_main_entry(
    target_func_index: usize,
    static_info: &StaticInfoFromInstrumentation,
    dynamic_info: &DynamicInfoForAnalysis,
    owner: Option<(usize, usize)>,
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
    if let Some((_, api)) = owner {
        roots = vec![(api, 1)];
        roots.retain(|(id, _)| function_has_owner(dynamic_info, *id, owner.unwrap()));
    }
    roots.sort_unstable();
    roots.dedup();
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

            let mut callees: Vec<_> = static_info
                .get_callees_ids(current_func_index)
                .into_iter()
                .collect();
            callees.sort_unstable();
            for callee in callees {
                if !dynamic_info.is_function_covered(callee)
                    || owner.is_some_and(|o| !function_has_owner(dynamic_info, callee, o))
                {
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
                .filter(|o| owner.is_none_or(|wanted| **o == wanted))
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
    if owner.is_some() && best_distance == u64::MAX {
        let (distance, path, sources) =
            get_distance_from_main_entry(target_func_index, static_info, dynamic_info, None);
        return (
            distance,
            path.map(|mut path| {
                if let Some(first) = path.first_mut() {
                    first.push_str(" [global shortest path estimate; owner path unavailable]");
                }
                path
            }),
            sources,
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
        if dynamic_info.is_function_covered(*func_index) || is_skip_func(*func_index, static_info) {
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

                // All owners here have the same minimum remaining jump count.
                let Some(&(relevant_driver_id, relevant_api_id)) =
                    most_feasible_driver_and_api_set.iter().min()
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
                    get_distance_from_main_entry(
                        *caller,
                        &static_info,
                        &dynamic_info,
                        Some((relevant_driver_id, relevant_api_id)),
                    );

                let bottleneck: BottleneckFunction = BottleneckFunction {
                    branch_value: BranchValue::Functional,
                    function: bottleneck_func,
                    most_relevant_caller_id: caller.clone(),
                    most_relevant_driver_id: relevant_driver_id,
                    most_relevant_api_id: relevant_api_id,
                    most_relevant_path: most_feasible_conditional_path.clone(),
                    number_of_uncover_jumps_along_the_path: least_uncvoered_jump_count,
                    number_of_lines_this_func_will_increase: static_info
                        .arm_gain(
                            &most_feasible_conditional_path[most_feasible_conditional_path
                                .len()
                                .saturating_sub(least_uncvoered_jump_count as usize)..],
                        )
                        .unwrap_or(line_of_code),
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
        if matches!(
            jump.jump_type.as_str(),
            "if" | "br" | "branch" | "bool" | "switch"
        ) {
            jumps_by_function
                .entry(jump.func_index)
                .or_default()
                .push(jump);
        }
    }
    for function in &static_info.funcs {
        if is_skip_func(function.func_index, static_info) {
            continue;
        }
        let Some(traces) = dynamic_info.traces_for_function.get(&function.func_index) else {
            continue;
        };
        let Some(jumps) = jumps_by_function.get(&function.func_index) else {
            continue;
        };
        let mut observed: HashMap<usize, (std::collections::BTreeSet<i64>, (usize, usize))> =
            HashMap::new();
        for (trace, owners) in &traces.inner_map {
            let Some(owner) = owners.iter().min().copied() else {
                continue;
            };
            for hit in trace {
                let mut directions = hit.directions().peekable();
                if directions.peek().is_none() {
                    continue;
                }
                let entry = observed
                    .entry(hit.jump_id)
                    .or_insert_with(|| (Default::default(), owner));
                entry.0.extend(directions);
                entry.1 = entry.1.min(owner);
            }
        }
        let mut frontier = Vec::new();
        for jump in jumps {
            let Some((seen, owner)) = observed.get(&jump.jump_id) else {
                continue;
            };
            let owner = *owner;
            if jump.jump_type == "switch" {
                if dynamic_info.switch_measurement_complete != Some(true) {
                    continue;
                }
                for arm in &jump.branch_metadata.arms {
                    if !seen.contains(&i64::from(arm.arm_id)) {
                        frontier.push((*jump, i64::from(arm.arm_id), Some(arm.arm_id), owner));
                    }
                }
            } else if seen.len() == 1 {
                frontier.push((*jump, 1 - *seen.first().unwrap(), None, owner));
            }
        }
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
        let source_text = std::fs::read_to_string(&function.file_path).unwrap_or_default();
        for (jump, required_direction, arm_id, (driver_id, api_id)) in frontier {
            let (distance, chain, source) = get_distance_from_main_entry(
                function.func_index,
                static_info,
                dynamic_info,
                Some((driver_id, api_id)),
            );
            result.push(BottleneckFunction {
                branch_value: classify_branch_value(
                    jump,
                    required_direction,
                    function,
                    &source_text,
                ),
                function: function.clone(),
                most_relevant_driver_id: driver_id,
                most_relevant_api_id: api_id,
                most_relevant_caller_id: function.func_index,
                most_relevant_path: vec![ConditionalJump {
                    arm_id,
                    jump_id: jump.jump_id,
                    jump_type: jump.jump_type.clone(),
                    jump_direction: required_direction,
                }],
                number_of_uncover_jumps_along_the_path: 1,
                number_of_lines_this_func_will_increase: static_info
                    .arm_gain(&[ConditionalJump {
                        jump_id: jump.jump_id,
                        jump_type: jump.jump_type.clone(),
                        jump_direction: required_direction,
                        arm_id,
                    }])
                    .unwrap_or(gain),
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
    find_bottleneck_functions_excluding_with_cap(
        inspector,
        instrumentor,
        branch_distance_threshold,
        useful_bottleneck_theshold,
        prompt_record_file,
        attempted,
        get_max_intra_per_func(),
    )
}

pub(crate) fn find_bottleneck_functions_excluding_with_cap(
    inspector: &OSSFuzzIntrospector,
    instrumentor: &MyInstrumentationMonitor,
    branch_distance_threshold: u64,
    useful_bottleneck_theshold: u64,
    prompt_record_file: &mut std::fs::File,
    attempted: &HashSet<BottleneckTargetKey>,
    max_intra: usize,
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
        max_intra,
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
    let mut reserved_intra = MinBinaryHeap::new();
    if limit >= 2 {
        reserved_intra = intra_frontier.take().unwrap()();
    }
    // Reserve one feasible slot per kind at K >= 2, then compete by rank.
    let mut has_inter = false;
    let mut has_intra = false;
    let mut seen = HashSet::new();
    let mut counts = HashMap::new();
    while result.len() < limit {
        let next = if limit >= 2 && !has_inter && !candidates.is_empty() {
            candidates.pop_min()
        } else if limit >= 2 && !has_intra && !reserved_intra.is_empty() {
            reserved_intra.pop_min()
        } else if reserved_intra
            .peek_min()
            .is_some_and(|intra| candidates.peek_min().is_none_or(|inter| intra < inter))
        {
            reserved_intra.pop_min()
        } else {
            candidates.pop_min()
        };
        let Some(mut target) = next else {
            let Some(frontier) = intra_frontier.take() else {
                break;
            };
            candidates = frontier();
            continue;
        };
        let key = target.target_key();
        if attempted.contains(&key)
            || seen.contains(&key)
            || target.is_covered(dynamic)
            || !target.within_intra_cap(&counts, max_intra)
        {
            continue;
        }
        let Some(thought) = assess(&target) else {
            continue;
        };
        seen.insert(key);
        target.thought_of_cover_it = Some(thought);
        if target.is_intraprocedural() {
            has_intra = true;
            *counts.entry(target.function.func_index).or_insert(0) += 1;
        }
        has_inter |= !target.is_intraprocedural();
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
        self.try_save_to_file(file_path)
            .expect("save instrumentation monitor");
    }

    pub fn try_save_to_file(&self, file_path: &Path) -> eyre::Result<()> {
        crate::refiner::state::atomic_write(file_path, &serde_json::to_vec(self)?)
    }

    pub fn load_from_file(file_path: &PathBuf) -> Self {
        Self::try_load_from_file(file_path).expect("load instrumentation monitor")
    }

    pub fn try_load_from_file(file_path: &Path) -> eyre::Result<Self> {
        // Loading a snapshot never takes ownership of its serialized shm path.
        let monitor: Self = serde_json::from_slice(&std::fs::read(file_path)?)?;
        monitor.initialize_source_scope();
        monitor
            .static_info
            .lock()
            .unwrap()
            .refresh_observed_directions(&monitor.dynamic_info.lock().unwrap());
        Ok(monitor)
    }

    pub fn initialize_source_scope(&self) {
        let build = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("output/build");
        let mut info = self.static_info.lock().unwrap();
        // Resolve build aliases from the target configuration (e.g. cJSON -> cjson).
        let project = Deopt::new(self.project_name.clone())
            .ok()
            .and_then(|d| d.get_library_build_dir().ok())
            .unwrap_or_else(|| build.join(&self.project_name));
        info.source_scope = TargetSourceScope::from_build_dir(&project);
    }

    pub fn isolate_shm(&mut self) -> eyre::Result<()> {
        self.isolate_shm_in(Path::new("/dev/shm"))
    }

    pub fn isolate_shm_in(&mut self, root: &Path) -> eyre::Result<()> {
        let project: String = self
            .project_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let dir = tempfile::Builder::new()
            .prefix(&format!(
                "my_instrumentation_{}_{}_",
                project,
                std::process::id()
            ))
            .tempdir_in(root)?;
        self.shm_tmp_dir = dir.path().to_path_buf();
        // TempDir removes only the directory created by this owner, including on Drop.
        self.owned_shm_dir = Some(dir);
        Ok(())
    }

    pub fn new(project_name: String, misc_dir: PathBuf, project_build_dir: PathBuf) -> Self {
        Self::try_new(project_name, misc_dir, project_build_dir)
            .expect("create instrumentation monitor")
    }

    pub fn try_new(
        project_name: String,
        misc_dir: PathBuf,
        project_build_dir: PathBuf,
    ) -> eyre::Result<Self> {
        let mut static_info = Self::get_static_info(project_build_dir.clone())?;
        static_info.source_scope = TargetSourceScope::from_build_dir(&project_build_dir);
        Self::from_static_info(project_name, misc_dir, static_info)
    }

    pub fn from_static_info(
        project_name: String,
        misc_dir: PathBuf,
        static_info: StaticInfoFromInstrumentation,
    ) -> eyre::Result<Self> {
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
        &mut self,
        drivers: &[Program],
        executor: &Executor,
        deopt: &Deopt,
        fuzz_time_out: u64,
    ) -> eyre::Result<()> {
        if self.owned_shm_dir.is_none() {
            self.isolate_shm()?;
        }
        let driver_paths: eyre::Result<Vec<PathBuf>> = drivers
            .par_iter()
            .map(|program| {
                let path = self.get_driver_file_path_for_monitor(program.id, &program.ext);
                let content = format!(
                    "{}{}",
                    crate::deopt::utils::format_library_header_strings(deopt),
                    program.serialize()
                );
                crate::refiner::state::atomic_write(&path, content.as_bytes())?;
                let mut transformer = Transformer::new(&path, deopt)?;
                transformer.add_fd_sanitizer()?;
                transformer.preprocess()?;
                Ok(path)
            })
            .collect();
        let driver_paths = driver_paths?;
        let tasks: Vec<_> = drivers.iter().zip(driver_paths.iter()).collect();
        tasks
            .par_iter()
            .try_for_each(|(driver, path)| -> eyre::Result<()> {
                let binary = self.get_driver_normal_binary_path(driver.id);
                let cov_binary = self.get_driver_cov_binary_path(driver.id);
                let corpus = self.get_normal_run_corpus_dir(driver.id)?;
                executor.compile(vec![path], &binary, crate::execution::Compile::FUZZER)?;
                executor.compile(vec![path], &cov_binary, crate::execution::Compile::COVERAGE)?;
                let shared_corpus = deopt.get_library_shared_corpus_dir()?;
                executor.execute_fuzzer_long_term_with_fork(
                    &binary,
                    vec![&corpus, &shared_corpus],
                    fuzz_time_out,
                )?;
                executor.collect_code_coverage(
                    Some(path),
                    &cov_binary,
                    vec![&corpus, &shared_corpus],
                )?;
                let source = self.get_driver_cov_profdata_path(driver.id);
                let dest = deopt.get_seed_coverage_file(driver.id)?;
                // Keep the previous profile intact until the replacement is durable.
                crate::refiner::state::atomic_write(&dest, &std::fs::read(&source)?)?;
                std::fs::remove_file(&source)?;
                Ok(())
            })?;

        for (driver, path) in tasks {
            let binary = self.get_driver_instrumented_binary_path(driver.id);
            let envs = config::instrumentation_envs(&binary);
            executor.compile_with_envs(
                vec![path],
                &binary,
                crate::execution::Compile::CUSTOM,
                envs,
            )?;
            let static_path = self.get_driver_static_info_path(driver.id);
            let static_info: StaticInfoFromInstrumentation =
                serde_json::from_slice(&std::fs::read(&static_path)?)?;
            eyre::ensure!(
                static_info.jumps.len() < MAX_JUMPS_SIZE
                    && static_info.apis.len() < MAX_API_SIZE
                    && static_info.funcs.len() < MAX_FUNCS_SIZE,
                "instrumentation exceeds shared memory limits"
            );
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
            let collected: eyre::Result<Vec<Option<DynamicInfoFromInstrumentation>>> = inputs
                .into_par_iter()
                .filter(|p| p.is_file())
                .map(|input| {
                    Self::run_an_input_to_collect_dynamic_info(
                        driver.id,
                        executor,
                        &binary,
                        &input,
                        self.get_shm_dir(),
                    )
                })
                .collect();
            let collected = collected?;
            let mut global_static = self.static_info.lock().unwrap();
            let mut global_dynamic = self.dynamic_info.lock().unwrap();
            global_static.validate_protocol_compatibility(&static_info)?;
            let (func_map, jump_map) = global_static.calibrate_and_update_from(&static_info);
            for info in collected.into_iter().flatten() {
                let mut info = info.resolve_api_slots(&static_info.apis)?;
                static_info.normalize_switch_observations(&mut info);
                global_dynamic.update_from_dynamic_info(
                    info,
                    &global_static,
                    &func_map,
                    &jump_map,
                    driver.id,
                );
            }
            global_static.refresh_observed_directions(&global_dynamic);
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
        eyre::ensure!(
            instrumented_binary_path.exists(),
            "instrumented binary not found: {}",
            instrumented_binary_path.display()
        );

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
        let input_id = input_content_id(&std::fs::read(input_path)?);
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
        let result =
            crate::execution::process::wait_with_output_timeout(child, Duration::from_secs(60))?;
        eyre::ensure!(
            !result.timed_out && result.output.status.success(),
            "instrumented input {} failed (status {}, timeout {}): {}",
            id,
            result.output.status,
            result.timed_out,
            String::from_utf8_lossy(&result.output.stderr)
        );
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
        let mut dynamic_info: DynamicInfoFromInstrumentation =
            Self::try_read_dynamic_info_from_file(&dynamic_info_path_buf)?;
        dynamic_info.input_id = Some(input_id);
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
        let mut paths = std::fs::read_dir(&custom_fuzzer_dir)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.retain(|p| p.is_file() && p.to_string_lossy().ends_with(".staticinfo.json"));
        paths.sort();
        // Lexical first is the documented baseline identity. Merge only files
        // with matching protocol and compatible per-function branch tables.
        let mut baseline: Option<StaticInfoFromInstrumentation> = None;
        for path in paths {
            let info: StaticInfoFromInstrumentation =
                serde_json::from_slice(&std::fs::read(&path)?)?;
            info.validate_protocol()?;
            if let Some(base) = &mut baseline {
                if let Err(error) = base.validate_calibration_compatibility(&info) {
                    log::warn!("Skipping incompatible baseline {}: {error}", path.display());
                    continue;
                }
                base.calibrate_and_update_from(&info);
            } else {
                baseline = Some(info);
            }
        }
        Ok(baseline.unwrap_or_default())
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

    fn try_read_dynamic_info_from_file(
        file_path: &Path,
    ) -> eyre::Result<DynamicInfoFromInstrumentation> {
        let file = std::fs::File::open(file_path)?;
        let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
        shm_reader::read(&mut reader)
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
    #[serde(default)]
    pub saturated_functions: HashMap<usize, HashSet<usize>>,
    #[serde(default)]
    pub input_id: Option<String>,
    #[serde(default)]
    pub operand_measurement_complete: Option<bool>,
    #[serde(default)]
    pub switch_measurement_complete: Option<bool>,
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
        let mut result = Self {
            input_id: self.input_id.clone(),
            operand_measurement_complete: self.operand_measurement_complete,
            switch_measurement_complete: self.switch_measurement_complete,
            ..Default::default()
        };
        for (slot, jumps) in self.jumps_within_api_execution {
            let api = resolve(slot)?;
            let mut part = Self {
                input_id: result.input_id.clone(),
                ..Default::default()
            };
            part.jumps_within_api_execution.insert(api, jumps);
            result.merge(&part);
        }
        for (slot, funcs) in self.saturated_functions {
            result
                .saturated_functions
                .entry(resolve(slot)?)
                .or_default()
                .extend(funcs);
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
        if self.input_id != other.input_id {
            self.input_id = None;
        }
        if let Some(complete) = other.operand_measurement_complete {
            self.operand_measurement_complete =
                Some(self.operand_measurement_complete.unwrap_or(true) && complete);
        }
        if let Some(complete) = other.switch_measurement_complete {
            self.switch_measurement_complete =
                Some(self.switch_measurement_complete.unwrap_or(true) && complete);
        }
        for (api, funcs) in &other.saturated_functions {
            self.saturated_functions
                .entry(*api)
                .or_default()
                .extend(funcs);
        }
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
        let mut new_dynamic_info: DynamicInfoFromInstrumentation = DynamicInfoFromInstrumentation {
            input_id: self.input_id.clone(),
            operand_measurement_complete: self.operand_measurement_complete,
            switch_measurement_complete: self.switch_measurement_complete,
            ..Default::default()
        };
        for (api, funcs) in &self.saturated_functions {
            new_dynamic_info.saturated_functions.insert(
                old_new_func_id_map[api],
                funcs.iter().map(|f| old_new_func_id_map[f]).collect(),
            );
        }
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
    #[serde(default)]
    pub count_saturated: bool,
    #[serde(default)]
    pub operand_summaries: HashMap<u32, OperandSummary>,
    #[serde(default)]
    pub switch_operand_distribution: HashMap<u64, u64>,
    #[serde(default)]
    pub switch_operand_distribution_dropped_count: u64,
    #[serde(default)]
    pub switch_arm_counts: HashMap<u32, u64>,
    /// Raw legacy callback operands, never interpreted as default sentinels.
    #[serde(default)]
    pub switch_operand_counts: HashMap<u64, u64>,
    pub jump_id: usize,
    pub jump_true_count: u64,
    pub jump_false_count: u64,
    pub switch_jump_count: HashMap<i64, u64>,
}

impl DynamicJumpInfo {
    pub fn merge(&mut self, other: &DynamicJumpInfo) {
        assert_eq!(self.jump_id, other.jump_id);
        self.count_saturated |= other.count_saturated;
        for (side, summary) in &other.operand_summaries {
            self.operand_summaries
                .entry(*side)
                .or_default()
                .merge(summary);
        }
        self.switch_operand_distribution_dropped_count = self
            .switch_operand_distribution_dropped_count
            .saturating_add(other.switch_operand_distribution_dropped_count);
        for (bits, n) in &other.switch_operand_distribution {
            if self.switch_operand_distribution.contains_key(bits)
                || self.switch_operand_distribution.len() < 16
            {
                *self.switch_operand_distribution.entry(*bits).or_default() += n;
            } else {
                self.switch_operand_distribution_dropped_count = self
                    .switch_operand_distribution_dropped_count
                    .saturating_add(*n);
            }
        }
        for (bits, count) in &other.switch_operand_counts {
            *self.switch_operand_counts.entry(*bits).or_default() += count;
        }
        for (arm, count) in &other.switch_arm_counts {
            *self.switch_arm_counts.entry(*arm).or_default() += count;
        }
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
        let mut operands: Vec<_> = self.switch_operand_counts.iter().collect();
        operands.sort();
        operands.hash(state);
        let mut arms: Vec<_> = self.switch_arm_counts.iter().collect();
        arms.sort();
        arms.hash(state);
        let mut values: Vec<_> = self.switch_jump_count.iter().collect();
        values.sort();
        values.hash(state);
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct DynamicInfoForAnalysis {
    #[serde(default)]
    pub branch_provenance: HashMap<usize, FrequencyProvenance>,
    #[serde(default)]
    pub function_provenance: HashMap<usize, FrequencyProvenance>,
    #[serde(default)]
    pub branch_frequencies: HashMap<usize, BranchFrequencySummary>,
    #[serde(default)]
    pub function_frequencies: HashMap<usize, FunctionFrequencySummary>,
    #[serde(default)]
    pub operand_summaries: HashMap<usize, HashMap<u32, OperandSummary>>,
    #[serde(default)]
    pub switch_operand_distributions: HashMap<usize, HashMap<u64, u64>>,
    #[serde(default)]
    pub switch_operand_distribution_dropped_counts: HashMap<usize, u64>,
    #[serde(default)]
    pub operand_measurement_complete: Option<bool>,
    #[serde(default)]
    pub switch_measurement_complete: Option<bool>,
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

    pub fn is_function_covered_by_driver(&self, func_id: usize, driver_id: usize) -> bool {
        self.traces_for_function
            .get(&func_id)
            .is_some_and(|traces| {
                traces
                    .inner_map
                    .values()
                    .flatten()
                    .any(|(owner, _)| *owner == driver_id)
            })
    }

    pub fn observed_directions(
        &self,
        func_id: usize,
        jump_id: usize,
        driver: Option<usize>,
    ) -> Vec<i64> {
        let mut observed = std::collections::BTreeSet::new();
        if let Some(traces) = self.traces_for_function.get(&func_id) {
            for (trace, owners) in &traces.inner_map {
                if owners.is_empty()
                    || driver.is_some_and(|d| !owners.iter().any(|(id, _)| *id == d))
                {
                    continue;
                }
                for hit in trace.iter().filter(|h| h.jump_id == jump_id) {
                    observed.extend(hit.directions());
                }
            }
        }
        observed.into_iter().collect()
    }

    pub fn update_from_dynamic_info(
        &mut self,
        dynamic_info: DynamicInfoFromInstrumentation,
        static_info: &StaticInfoFromInstrumentation,
        old_new_func_id_map: &HashMap<usize, usize>,
        old_new_jump_id_map: &HashMap<usize, usize>,
        driver_id: usize,
    ) {
        let had_observations = !self.traces_for_function.is_empty();
        self.operand_measurement_complete = match (
            self.operand_measurement_complete,
            dynamic_info.operand_measurement_complete,
        ) {
            (None, None) => None,
            (previous, incoming) => {
                Some(previous.unwrap_or(!had_observations) && incoming.unwrap_or(false))
            }
        };
        self.switch_measurement_complete = match (
            self.switch_measurement_complete,
            dynamic_info.switch_measurement_complete,
        ) {
            (None, None) => None,
            (previous, incoming) => {
                Some(previous.unwrap_or(!had_observations) && incoming.unwrap_or(false))
            }
        };
        let calibrated_dynamic_info: DynamicInfoFromInstrumentation =
            dynamic_info.transform_func_id_and_jump_id(old_new_func_id_map, old_new_jump_id_map);

        self.record_observation(&calibrated_dynamic_info, static_info, driver_id);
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
    pub(crate) inner_map: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, usize)>>,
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
                new_jump_info.count_saturated = false;
                new_jump_info.operand_summaries.clear();
                new_jump_info.switch_operand_distribution.clear();
                new_jump_info.switch_operand_distribution_dropped_count = 0;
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
                for count in new_jump_info.switch_operand_counts.values_mut() {
                    *count = u64::from(*count > 0);
                }
                for count in new_jump_info.switch_arm_counts.values_mut() {
                    *count = u64::from(*count > 0);
                }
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
    ) -> (
        Vec<DynamicJumpInfo>,
        ConditionalJumpPath,
        HashSet<(usize, usize)>,
        u64,
    ) {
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
    ) -> (
        Vec<DynamicJumpInfo>,
        ConditionalJumpPath,
        HashSet<(usize, usize)>,
        u64,
    ) {
        let hit_status: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, i64)>> =
            self.get_hit_status();

        let mut most_feasible_dynamic_path: Vec<DynamicJumpInfo> = Vec::new();
        let mut most_feasible_conditional_path: ConditionalJumpPath = Vec::new();
        let mut most_feasible_driver_and_api_set: HashSet<(usize, usize)> = HashSet::new();
        let mut least_uncvoered_jump_count: u64 = u64::MAX;
        let mut ordered_paths: Vec<_> = static_paths.iter().collect();
        ordered_paths.sort_by_key(|path| {
            path.iter()
                .map(|j| (j.jump_id, j.jump_direction, &j.jump_type))
                .collect::<Vec<_>>()
        });
        for static_path in ordered_paths {
            let len_of_static_path: usize = static_path.len();

            let mut min_uncovered_jump_hit_count: u64 = u64::MAX;
            let mut min_dynamic_path: Vec<DynamicJumpInfo> = Vec::new();
            let mut min_driver_id_set: HashSet<(usize, usize)> = HashSet::new();
            for (dynamic_path, _) in hit_status.iter() {
                let mut jump_hit_count: u64 = 0;
                for jump in static_path.iter() {
                    if dynamic_path.iter().any(|hit| hit.hits(jump)) {
                        jump_hit_count += 1;
                    } else {
                        break;
                    }
                }
                let uncovered_jump_count: u64 = len_of_static_path as u64 - jump_hit_count;
                if uncovered_jump_count < min_uncovered_jump_hit_count
                    || (uncovered_jump_count == min_uncovered_jump_hit_count
                        && self
                            .inner_map
                            .get(dynamic_path)
                            .and_then(|o| o.iter().min())
                            < min_driver_id_set.iter().min())
                {
                    min_uncovered_jump_hit_count = uncovered_jump_count;
                    min_dynamic_path = dynamic_path.clone();
                    min_driver_id_set = self.inner_map.get(dynamic_path).unwrap().clone();
                }
            }
            if min_uncovered_jump_hit_count <= branch_distance_threshold
                && (!branch_only || min_uncovered_jump_hit_count > 0)
                && (min_uncovered_jump_hit_count < least_uncvoered_jump_count
                    || (min_uncovered_jump_hit_count == least_uncvoered_jump_count
                        && min_driver_id_set.iter().min()
                            < most_feasible_driver_and_api_set.iter().min()))
            {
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
                for (arm, count) in &jump.switch_arm_counts {
                    if *count > 0 {
                        this_hit_status.insert((jump.jump_id, i64::from(*arm)));
                    }
                }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm_id: Option<u32>,
    pub jump_direction: i64,
    pub jump_id: usize,
    pub jump_type: String,
}

type ConditionalJumpPath = Vec<ConditionalJump>;

// caller -> {callee -> paths}
type PathSensitiveCallGraph = HashMap<usize, HashMap<usize, HashSet<ConditionalJumpPath>>>;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct StaticInfoFromInstrumentation {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub runtime_abi_version: u32,
    #[serde(default)]
    pub pass_version: String,
    #[serde(default)]
    pub llvm_version: String,
    #[serde(default)]
    pub build_id: String,
    /// All contributing binaries when a monitor calibrates several builds.
    #[serde(default)]
    pub build_ids: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub source_scope: TargetSourceScope,
    #[serde(rename = "APIs")]
    pub apis: Vec<usize>,
    #[serde(default, rename = "IndirectCalls")]
    pub indirect_calls: Vec<IndirectCallSite>,
    #[serde(default, rename = "CallSites")]
    pub call_sites: Vec<CallSite>,
    #[serde(rename = "CallGraph")]
    pub call_graph: PathSensitiveCallGraph,
    #[serde(rename = "Funcs", deserialize_with = "deserialize_funcs")]
    pub funcs: Vec<InstrumentedFunction>,
    #[serde(rename = "Jumps", deserialize_with = "deserialize_block")]
    pub jumps: Vec<InstrumentedJump>,
}

/// Static candidates never enter CallGraph or dynamic coverage counters.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct IndirectCallCandidate {
    pub function_name: String,
    pub func_index: Option<usize>,
    pub edge_kind: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct IndirectCallSite {
    pub callsite_id: usize,
    pub local_callsite_id: Option<usize>,
    pub build_id: String,
    pub caller_func_index: usize,
    pub edge_kind: String,
    pub has_unknown_candidates: bool,
    pub candidates: Vec<IndirectCallCandidate>,
}
impl Default for IndirectCallSite {
    fn default() -> Self {
        Self {
            callsite_id: 0,
            local_callsite_id: None,
            build_id: String::new(),
            caller_func_index: 0,
            edge_kind: "Unresolved".into(),
            has_unknown_candidates: true,
            candidates: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CallControlDependency {
    pub control_kind: String,
    pub jump_id: Option<usize>,
    pub arm_id: u32,
    pub control_block_id: u32,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CallSite {
    pub callsite_id: usize,
    pub local_callsite_id: Option<usize>,
    pub build_id: String,
    pub caller_func_index: usize,
    pub callee_func_index: Option<usize>,
    pub callee_name: String,
    pub indirect_callsite_id: Option<usize>,
    pub edge_kind: String,
    pub block_id: u32,
    pub source_location: Option<BranchSourceLocation>,
    pub control_dependencies: Vec<CallControlDependency>,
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
                serde_json::from_value(v).map_err(serde::de::Error::custom)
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
                serde_json::from_value(v).map_err(serde::de::Error::custom)
            }
        })
        .collect()
}

impl StaticInfoFromInstrumentation {
    pub fn is_legacy_protocol(&self) -> bool {
        self.schema_version == 0
            && self.runtime_abi_version == 0
            && self.pass_version.is_empty()
            && self.llvm_version.is_empty()
            && self.build_id.is_empty()
            && self.capabilities.is_empty()
    }

    /// Missing metadata is accepted only as a fully legacy protocol. A partial
    /// or unsupported version is an error rather than an implicit ABI match.
    pub fn validate_protocol(&self) -> eyre::Result<()> {
        if self.is_legacy_protocol() {
            return Ok(());
        }
        eyre::ensure!(
            self.schema_version == 1,
            "unsupported static schema {}",
            self.schema_version
        );
        eyre::ensure!(
            self.runtime_abi_version == 1,
            "unsupported runtime ABI {}",
            self.runtime_abi_version
        );
        eyre::ensure!(
            !self.pass_version.is_empty() && !self.build_id.is_empty(),
            "incomplete instrumentation metadata"
        );
        eyre::ensure!(
            self.llvm_version
                .split_once('.')
                .is_some_and(|(major, version)| matches!(major, "17" | "20")
                    && version.as_bytes().first().is_some_and(u8::is_ascii_digit)),
            "unsupported instrumentation LLVM version {:?}; expected LLVM 17 or 20",
            self.llvm_version
        );
        for required in [
            "function_hits",
            "branch_directions",
            "api_slots",
            "invoke_apis",
            "ir_condition",
        ] {
            eyre::ensure!(
                self.capabilities.iter().any(|c| c == required),
                "missing instrumentation capability {required}"
            );
        }
        Ok(())
    }

    pub fn validate_protocol_compatibility(&self, other: &Self) -> eyre::Result<()> {
        self.validate_protocol()?;
        other.validate_protocol()?;
        if self.funcs.is_empty() {
            return Ok(());
        }
        let analysis_only = |c: &str| {
            matches!(
                c,
                "operand_origins" | "indirect_calls" | "call_sites" | "jump_fingerprints"
            )
        };
        let mut ours: Vec<_> = self
            .capabilities
            .iter()
            .filter(|c| !analysis_only(c))
            .cloned()
            .collect();
        ours.sort();
        let mut theirs: Vec<_> = other
            .capabilities
            .iter()
            .filter(|c| !analysis_only(c))
            .cloned()
            .collect();
        theirs.sort();
        eyre::ensure!(self.schema_version == other.schema_version
            && self.runtime_abi_version == other.runtime_abi_version
            && (self.pass_version == other.pass_version ||
                ["1.1.0", "1.2.0"].contains(&self.pass_version.as_str()) && ["1.1.0", "1.2.0"].contains(&other.pass_version.as_str()))
            && self.llvm_version == other.llvm_version
            && ours == theirs,
            "incompatible instrumentation protocols; rebuild baselines or select legacy_builtin for legacy artifacts");
        Ok(())
    }

    pub fn validate_calibration_compatibility(&self, other: &Self) -> eyre::Result<()> {
        self.validate_protocol_compatibility(other)?;
        for function in &other.funcs {
            for existing in self.funcs.iter().filter(|f| {
                f.signature == function.signature
                    && f.file_path == function.file_path
                    && f.start_line == function.start_line
            }) {
                let positions = |info: &Self, id| {
                    let mut positions = info
                        .jumps
                        .iter()
                        .filter(|j| j.func_index == id)
                        .map(|j| (j.line, j.col, j.jump_type.clone()))
                        .collect::<Vec<_>>();
                    positions.sort();
                    positions.dedup();
                    positions
                };
                eyre::ensure!(
                    positions(self, existing.func_index) == positions(other, function.func_index),
                    "incompatible instrumentation for {}",
                    function.signature
                );
                for theirs in other
                    .jumps
                    .iter()
                    .filter(|j| j.func_index == function.func_index)
                {
                    eyre::ensure!(
                        self.jumps
                            .iter()
                            .filter(|j| j.func_index == existing.func_index)
                            .any(|ours| (ours.line, ours.col, &ours.jump_type)
                                == (theirs.line, theirs.col, &theirs.jump_type)
                                && ours
                                    .branch_metadata
                                    .compatible_arms(&theirs.branch_metadata)),
                        "incompatible branch predicates or switch arm IDs for {}",
                        function.signature
                    );
                }
            }
        }
        Ok(())
    }

    pub fn refresh_observed_directions(&mut self, dynamic: &DynamicInfoForAnalysis) {
        for jump in &mut self.jumps {
            jump.observed_switch_operand_distribution_dropped_count = dynamic
                .switch_operand_distribution_dropped_counts
                .get(&jump.jump_id)
                .copied()
                .unwrap_or(0);
            jump.frequency_summary = dynamic.branch_frequencies.get(&jump.jump_id).cloned();
            jump.observed_operand_summaries = dynamic
                .operand_summaries
                .get(&jump.jump_id)
                .cloned()
                .unwrap_or_default();
            jump.observed_switch_operand_distribution = dynamic
                .switch_operand_distributions
                .get(&jump.jump_id)
                .cloned()
                .unwrap_or_default();
            jump.observed_directions =
                dynamic.observed_directions(jump.func_index, jump.jump_id, None);
        }
    }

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
    /// Match source locations, then structural fingerprints or legacy predicate/arm facts.
    /// Ambiguous instances remain separate so observations cannot be silently conflated.
    pub fn calibrate_and_update_from(
        &mut self,
        other: &StaticInfoFromInstrumentation,
    ) -> (HashMap<usize, usize>, HashMap<usize, usize>) {
        if self.funcs.is_empty() {
            self.schema_version = other.schema_version;
            self.runtime_abi_version = other.runtime_abi_version;
            self.pass_version = other.pass_version.clone();
            self.llvm_version = other.llvm_version.clone();
            self.build_id = other.build_id.clone();
            self.capabilities = other.capabilities.clone();
        }
        if !self.build_id.is_empty() && self.build_ids.len() <= 1 {
            for jump in &mut self.jumps {
                if jump.build_instances.is_empty() {
                    jump.build_instances.push(JumpBuildInstance {
                        build_id: self.build_id.clone(),
                        local_jump_id: jump.jump_id,
                    });
                }
            }
        }
        if !self.build_id.is_empty() && !self.build_ids.contains(&self.build_id) {
            self.build_ids.push(self.build_id.clone());
        }
        for id in other
            .build_ids
            .iter()
            .chain(std::iter::once(&other.build_id))
        {
            if !id.is_empty() && !self.build_ids.contains(id) {
                self.build_ids.push(id.clone());
            }
        }
        self.build_ids.sort();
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
                matched_function_ids.insert(new_func_id);
            }
        }

        // second, we need to match the jumps.
        // Keep injective structural matches within calibrated functions.
        let mut ordered_old_func_ids: Vec<_> = old_func_to_jumps_map.keys().collect();
        ordered_old_func_ids.sort();
        for old_func_id in ordered_old_func_ids {
            let old_jump_ids = &old_func_to_jumps_map[old_func_id];
            let new_func_id = *old_new_func_id_map.get(old_func_id).unwrap();

            let empty_vec: Vec<usize> = Vec::new();
            let new_jump_ids = new_func_to_jumps_map
                .get(&new_func_id)
                .unwrap_or(&empty_vec);

            let identities =
                branch_metadata::match_jump_identities(other, self, old_jump_ids, new_jump_ids);
            for old_jump_id in old_jump_ids {
                if let Some(new_id) = identities.get(old_jump_id) {
                    let old = &other.jumps[*old_jump_id];
                    let new = &mut self.jumps[*new_id];
                    new.calibration_status = if !old.branch_metadata.jump_fingerprint.is_empty()
                        && old.branch_metadata.jump_fingerprint
                            == new.branch_metadata.jump_fingerprint
                    {
                        "unique_fingerprint"
                    } else if !old.branch_metadata.condition_kind.is_empty() {
                        "unique_structure"
                    } else {
                        "unique_location_or_build_identity"
                    }
                    .into();
                    new.calibration_reason = None;
                    let mut instances = old.build_instances.clone();
                    if !other.build_id.is_empty() && other.build_ids.len() <= 1 {
                        instances.push(JumpBuildInstance {
                            build_id: other.build_id.clone(),
                            local_jump_id: old.jump_id,
                        });
                    }
                    for instance in instances {
                        if !new.build_instances.contains(&instance) {
                            new.build_instances.push(instance);
                        }
                    }
                    old_new_jump_id_map.insert(*old_jump_id, *new_id);
                } else {
                    let new_id = self.jumps.len();
                    let mut jump = other.jumps[*old_jump_id].clone();
                    jump.jump_id = new_id;
                    jump.func_index = new_func_id;
                    if !other.build_id.is_empty() && other.build_ids.len() <= 1 {
                        let instance = JumpBuildInstance {
                            build_id: other.build_id.clone(),
                            local_jump_id: *old_jump_id,
                        };
                        if !jump.build_instances.contains(&instance) {
                            jump.build_instances.push(instance);
                        }
                    }
                    jump.calibration_status = if new_jump_ids.is_empty() {
                        "new_instance"
                    } else {
                        "independent_instance"
                    }
                    .into();
                    jump.calibration_reason = (!new_jump_ids.is_empty()).then(|| {
                        "ambiguous or changed structural identity; observations kept separate"
                            .into()
                    });
                    self.jumps.push(jump);
                    old_new_jump_id_map.insert(*old_jump_id, new_id);
                }
            }
        }
        // Callsite IDs are module-local; remap both tables and control dependencies.
        let mut site_ids = HashMap::new();
        for site in &other.call_sites {
            let mut site = site.clone();
            let old_id = site.callsite_id;
            site.local_callsite_id = Some(site.local_callsite_id.unwrap_or(old_id));
            site.caller_func_index = old_new_func_id_map[&site.caller_func_index];
            site.callee_func_index = site
                .callee_func_index
                .and_then(|id| old_new_func_id_map.get(&id).copied());
            if site.build_id.is_empty() {
                site.build_id = other.build_id.clone();
            }
            for dep in &mut site.control_dependencies {
                dep.jump_id = dep
                    .jump_id
                    .and_then(|id| old_new_jump_id_map.get(&id).copied());
            }
            let id = self
                .call_sites
                .iter()
                .find(|s| {
                    s.build_id == site.build_id
                        && s.local_callsite_id == site.local_callsite_id
                        && s.caller_func_index == site.caller_func_index
                        && s.block_id == site.block_id
                })
                .map(|s| s.callsite_id)
                .unwrap_or_else(|| self.call_sites.len() + 1);
            site.callsite_id = id;
            if site.indirect_callsite_id.is_some() {
                site.indirect_callsite_id = Some(id);
            }
            site_ids.insert(old_id, id);
            if !self.call_sites.contains(&site) {
                self.call_sites.push(site);
            }
        }
        for call in &other.indirect_calls {
            let mut call = call.clone();
            call.local_callsite_id = Some(call.local_callsite_id.unwrap_or(call.callsite_id));
            call.callsite_id = *site_ids
                .entry(call.callsite_id)
                .or_insert_with(|| self.call_sites.len() + self.indirect_calls.len() + 1);
            call.caller_func_index = old_new_func_id_map[&call.caller_func_index];
            if call.build_id.is_empty() {
                call.build_id = other.build_id.clone();
            }
            for c in &mut call.candidates {
                c.func_index = c
                    .func_index
                    .and_then(|id| old_new_func_id_map.get(&id).copied());
            }
            if !self.indirect_calls.contains(&call) {
                self.indirect_calls.push(call);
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
                                    arm_id: old_jump.arm_id,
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JumpBuildInstance {
    pub build_id: String,
    pub local_jump_id: usize,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct InstrumentedJump {
    #[serde(default)]
    pub build_instances: Vec<JumpBuildInstance>,
    #[serde(default)]
    pub calibration_status: String,
    #[serde(default)]
    pub calibration_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency_summary: Option<BranchFrequencySummary>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub observed_operand_summaries: HashMap<u32, OperandSummary>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub observed_switch_operand_distribution: HashMap<u64, u64>,
    #[serde(default)]
    pub observed_switch_operand_distribution_dropped_count: u64,
    /// Optional per-jump calibration: source predicate value when IR is true.
    /// Never infer this from a source line, which may contain several predicates.
    #[serde(default)]
    pub source_true_direction: Option<bool>,
    #[serde(default, flatten)]
    pub branch_metadata: BranchMetadata,
    #[serde(default)]
    pub direction_confidence: String,
    #[serde(default)]
    pub cases: Vec<i64>,
    #[serde(default)]
    pub ir_condition: String,
    #[serde(default)]
    pub observed_directions: Vec<i64>,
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

#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BottleneckFunction {
    #[serde(default)]
    pub branch_value: BranchValue,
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
                    !owners.is_empty() && trace.iter().any(|hit| hit.hits(required))
                })
            })
    }

    /// Intra-procedural success requires the missing direction to be hit by the
    /// generated harness itself, not merely a previously covered function entry.
    pub fn is_covered_by_driver(&self, dynamic: &DynamicInfoForAnalysis, driver_id: usize) -> bool {
        if !self.is_intraprocedural() {
            return dynamic.is_function_covered_by_driver(self.function.func_index, driver_id);
        }
        let required = &self.most_relevant_path[0];
        dynamic
            .traces_for_function
            .get(&self.function.func_index)
            .map(|traces| {
                traces.inner_map.iter().any(|(trace, owners)| {
                    owners.iter().any(|(driver, _)| *driver == driver_id)
                        && trace.iter().any(|hit| hit.hits(required))
                })
            })
            .unwrap_or(false)
    }

    pub fn hit_by_other_driver(&self, dynamic: &DynamicInfoForAnalysis, driver: usize) -> bool {
        dynamic
            .traces_for_function
            .get(&self.function.func_index)
            .into_iter()
            .flat_map(|t| t.inner_map.values().flatten())
            .any(|(other, _)| *other != driver && self.is_covered_by_driver(dynamic, *other))
    }

    pub fn has_uncovered_branches(&self) -> bool {
        is_branch_bottleneck(self.number_of_uncover_jumps_along_the_path)
    }
}

/// we should first cmp by the distance_to_main_entry,
/// then by number_of_uncover_jumps_along_the_path,
/// and then by number_of_lines_this_func_contains.
impl BottleneckFunction {
    pub(crate) fn cmp_with_gain(&self, other: &Self, self_gain: u64, other_gain: u64) -> Ordering {
        self.distance_to_main_entry
            .cmp(&other.distance_to_main_entry)
            .then_with(|| {
                self.number_of_uncover_jumps_along_the_path
                    .cmp(&other.number_of_uncover_jumps_along_the_path)
            })
            .then_with(|| {
                let score = |b: &Self, gain: u64| {
                    u128::from(gain) * u128::from(b.branch_value.weight_percent())
                };
                score(other, other_gain).cmp(&score(self, self_gain))
            })
            .then_with(|| self.function.func_index.cmp(&other.function.func_index))
            .then_with(|| {
                self.most_relevant_path
                    .iter()
                    .map(|j| (j.jump_id, j.arm_id, j.jump_direction))
                    .cmp(
                        other
                            .most_relevant_path
                            .iter()
                            .map(|j| (j.jump_id, j.arm_id, j.jump_direction)),
                    )
            })
            .then_with(|| {
                self.most_relevant_caller_id
                    .cmp(&other.most_relevant_caller_id)
            })
            .then_with(|| {
                self.most_relevant_driver_id
                    .cmp(&other.most_relevant_driver_id)
            })
            .then_with(|| self.most_relevant_api_id.cmp(&other.most_relevant_api_id))
    }
}

/// we should first cmp by the distance_to_main_entry,
/// then by number_of_uncover_jumps_along_the_path,
/// and then by number_of_lines_this_func_contains.
impl Ord for BottleneckFunction {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_with_gain(
            other,
            self.number_of_lines_this_func_will_increase,
            other.number_of_lines_this_func_will_increase,
        )
    }
}

impl PartialOrd for BottleneckFunction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    include!("dynamic_analysis_helper/batch4_tests.rs");
    include!("dynamic_analysis_helper/batch3_tests.rs");
    include!("dynamic_analysis_helper/batch2_tests.rs");
    use super::*;
    #[test]
    fn protocol_defaults_and_deterministic_compatible_baseline_merge() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("out/custom_fuzzer");
        std::fs::create_dir_all(&directory).unwrap();
        let first = fixture();
        assert!(first.is_legacy_protocol());
        let mut second = first.clone();
        let mut additional = second.funcs[1].clone();
        additional.func_index = second.funcs.len();
        additional.signature = "void z_unique()".into();
        second.funcs.push(additional);
        let mut incompatible = first.clone();
        incompatible.jumps[1].line = 500;
        // Deliberately create files in the opposite order from their names.
        for (name, info) in [
            ("z.staticinfo.json", &incompatible),
            ("b.staticinfo.json", &second),
            ("a.staticinfo.json", &first),
        ] {
            std::fs::write(directory.join(name), serde_json::to_vec(info).unwrap()).unwrap();
        }
        let selected = MyInstrumentationMonitor::get_static_info(root.path().into()).unwrap();
        let again = MyInstrumentationMonitor::get_static_info(root.path().into()).unwrap();
        assert_eq!(selected.funcs.len(), first.funcs.len() + 1);
        assert_eq!(selected.jumps[1].line, first.jumps[1].line);
        assert_eq!(selected.funcs, again.funcs);
        assert_eq!(
            serde_json::to_value(&selected).unwrap(),
            serde_json::to_value(&again).unwrap()
        );
        let mut unsupported = first.clone();
        unsupported.schema_version = 99;
        assert!(unsupported.validate_protocol().is_err());
        assert!(first.validate_protocol_compatibility(&unsupported).is_err());
        let legacy: StaticInfoFromInstrumentation = serde_json::from_value(serde_json::json!({
            "Funcs": [{}], "Jumps": [{}], "CallGraph": {}, "APIs": []
        }))
        .unwrap();
        assert!(legacy.is_legacy_protocol());
        legacy.validate_protocol().unwrap();
    }

    #[test]
    fn target_feedback_without_measured_observations_remains_unknown() {
        let (static_info, dynamic) = cjson_frontier_fixture();
        let target = find_intraprocedural_branch_bottlenecks(&static_info, &dynamic)
            .pop_min()
            .unwrap();
        let feedback =
            TargetFeedback::from_dynamic(&target, &DynamicInfoForAnalysis::default(), 111);
        assert_eq!(feedback.inputs_measured, 0);
        assert_eq!(feedback.function_hit, None);
        assert_eq!(feedback.direction_hit, None);
        assert!(!feedback.measurement_complete);
        let legacy: TargetFeedback = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, TargetFeedback::default());
    }

    #[test]
    fn p1_branch_value_requires_calibrated_missing_failure_edge() {
        let source = "void *f(void *item, int mode) {\nif (!item) return NULL;\nvoid *newitem = malloc(32);\nif (!newitem) goto fail;\nif (mode == 2) return newitem;\nif (mode == 0) return 0;\nif (done) return;\nfail: return NULL;\n}";
        let function = InstrumentedFunction {
            parameters: vec!["void *item".into(), "int mode".into()],
            return_type: "void *".into(),
            start_line: 1,
            end_line: 9,
            ..Default::default()
        };
        let classify = |line, polarity, raw| {
            classify_branch_value(
                &InstrumentedJump {
                    line,
                    source_true_direction: polarity,
                    ..Default::default()
                },
                raw,
                &function,
                source,
            )
        };
        assert_eq!(classify(2, None, 1), BranchValue::Functional);
        assert_eq!(classify(2, Some(true), 1), BranchValue::DefensiveArgument);
        assert_eq!(classify(2, Some(true), 0), BranchValue::Functional);
        assert_eq!(classify(2, Some(false), 0), BranchValue::DefensiveArgument);
        assert_eq!(classify(4, Some(true), 1), BranchValue::AllocationFailure);
        assert_eq!(classify(4, Some(true), 0), BranchValue::Functional);
        assert_eq!(classify(5, Some(true), 1), BranchValue::Functional);
        assert_eq!(classify(7, Some(true), 1), BranchValue::EarlyReturn);
        let mut numeric = function.clone();
        numeric.return_type = "int".into();
        assert_eq!(
            classify_branch_value(
                &InstrumentedJump {
                    line: 6,
                    source_true_direction: Some(true),
                    ..Default::default()
                },
                1,
                &numeric,
                source
            ),
            BranchValue::Functional
        );
        // A normal state/mode branch and an externally supplied pointer are
        // never mistaken for an uncontrollable allocator failure by name alone.
        assert_eq!(
            classify_branch_value(
                &InstrumentedJump {
                    line: 1,
                    source_true_direction: Some(true),
                    ..Default::default()
                },
                1,
                &function,
                "if (!newitem) return NULL;"
            ),
            BranchValue::EarlyReturn
        );
        assert_eq!(
            classify_branch_value(
                &InstrumentedJump {
                    line: 1,
                    source_true_direction: Some(true),
                    ..Default::default()
                },
                1,
                &function,
                "if (mode < 0) return -1;"
            ),
            BranchValue::DefensiveArgument
        );
        assert_eq!(
            classify_branch_value(
                &InstrumentedJump {
                    line: 1,
                    source_true_direction: Some(true),
                    ..Default::default()
                },
                1,
                &function,
                "if (!item) return NULL; if (mode) return item;"
            ),
            BranchValue::Functional
        );
        assert_eq!(
            [
                BranchValue::Functional,
                BranchValue::DefensiveArgument,
                BranchValue::EarlyReturn,
                BranchValue::AllocationFailure
            ]
            .map(BranchValue::weight),
            [1.0, 0.3, 0.2, 0.05]
        );
    }

    #[test]
    fn p1_weighted_gain_and_final_order_are_deterministic() {
        let mut functional = make_bottleneck(3, 1, 1, 100);
        functional.most_relevant_caller_id = 3;
        functional.most_relevant_path = vec![ConditionalJump {
            arm_id: None,
            jump_id: 8,
            jump_direction: 1,
            jump_type: "br".into(),
        }];
        let mut allocation = functional.clone();
        allocation.branch_value = BranchValue::AllocationFailure;
        allocation.most_relevant_path[0].jump_id = 1;
        assert!(functional < allocation);
        let mut values = vec![functional.clone(), allocation];
        let mut earlier_function = functional.clone();
        earlier_function.function.func_index = 2;
        values.push(earlier_function);
        let mut earlier_jump = functional.clone();
        earlier_jump.most_relevant_path[0].jump_id = 7;
        values.push(earlier_jump);
        let mut earlier_direction = functional;
        earlier_direction.most_relevant_path[0].jump_direction = 0;
        values.push(earlier_direction);
        let order = |values: Vec<BottleneckFunction>| {
            let mut heap = MinBinaryHeap::new();
            for b in values {
                heap.push(b);
            }
            let mut result = Vec::new();
            while let Some(b) = heap.pop_min() {
                result.push((
                    b.function.func_index,
                    b.most_relevant_path[0].jump_id,
                    b.most_relevant_path[0].jump_direction,
                ));
            }
            result
        };
        let expected = vec![(2, 8, 1), (3, 7, 1), (3, 8, 0), (3, 8, 1), (3, 1, 1)];
        assert_eq!(order(values.clone()), expected);
        values.reverse();
        assert_eq!(order(values), expected);
    }

    #[test]
    fn p1_inter_and_intra_reserve_slots_and_try_alternative_callers() {
        let (s, d) = cjson_frontier_fixture();
        let mut first = make_bottleneck(100, 0, 1, 999);
        first.most_relevant_caller_id = 1;
        let mut alternative = first.clone();
        alternative.most_relevant_caller_id = 2;
        let mut candidates = MinBinaryHeap::new();
        candidates.push(first);
        candidates.push(alternative);
        candidates.push(make_bottleneck(101, 0, 1, 999));
        let mut assessed = Vec::new();
        let mut selected = select_bottleneck_candidates(
            candidates,
            || find_intraprocedural_branch_bottlenecks(&s, &d),
            &d,
            &HashSet::new(),
            2,
            1,
            |target| {
                assessed.push((target.function.func_index, target.most_relevant_caller_id));
                (target.most_relevant_caller_id != 1).then(|| "feasible".into())
            },
        );
        assert_eq!(selected.len(), 2);
        assert!(assessed.contains(&(100, 1)) && assessed.contains(&(100, 2)));
        let a = selected.pop_min().unwrap();
        let b = selected.pop_min().unwrap();
        assert!(!a.is_intraprocedural() && b.is_intraprocedural());
        assert_eq!(a.most_relevant_caller_id, 2);
    }

    #[test]
    fn p1_owner_path_uses_selected_driver_and_api_even_if_global_is_shorter() {
        let mut s = fixture();
        s.apis = vec![1, 2];
        s.funcs
            .push(make_instrumented_function(4, "void intermediate()"));
        s.call_graph = HashMap::from([
            (1, HashMap::from([(3, HashSet::new())])),
            (2, HashMap::from([(4, HashSet::new())])),
            (4, HashMap::from([(3, HashSet::new())])),
        ]);
        let mut d = DynamicInfoForAnalysis::default();
        for (func, owner) in [
            (1, (7, 1)),
            (3, (7, 1)),
            (2, (9, 2)),
            (4, (9, 2)),
            (3, (9, 2)),
        ] {
            d.traces_for_function
                .entry(func)
                .or_default()
                .insert(&vec![], owner.0, owner.1);
        }
        assert_eq!(get_distance_from_main_entry(3, &s, &d, None).0, 2);
        let (distance, path, _) = get_distance_from_main_entry(3, &s, &d, Some((9, 2)));
        assert_eq!(distance, 3);
        let path = path.unwrap();
        assert_eq!(path[1], s.funcs[2].signature);
        assert!(!path.contains(&s.funcs[1].signature));
        let (_, fallback, _) = get_distance_from_main_entry(3, &s, &d, Some((999, 2)));
        assert!(fallback.unwrap()[0].contains("global shortest path estimate"));
    }

    #[test]
    fn p1_owner_selection_minimizes_remaining_then_driver_and_api() {
        let mut s = fixture();
        let path = vec![
            ConditionalJump {
                arm_id: None,
                jump_id: 1,
                jump_direction: 1,
                jump_type: "br".into(),
            },
            ConditionalJump {
                arm_id: None,
                jump_id: 2,
                jump_direction: 1,
                jump_type: "br".into(),
            },
        ];
        s.call_graph
            .get_mut(&1)
            .unwrap()
            .insert(3, HashSet::from([path]));
        s.jumps.push(InstrumentedJump {
            jump_id: 2,
            func_index: 1,
            ..Default::default()
        });
        let owners = [(1, 1, false), (10, 2, true), (8, 4, true), (8, 1, true)];
        for reverse in [false, true] {
            let mut owners = owners.to_vec();
            if reverse {
                owners.reverse();
            }
            let mut d = DynamicInfoForAnalysis::default();
            for (driver, api, hit) in owners {
                d.traces_for_function.entry(1).or_default().insert(
                    &vec![DynamicJumpInfo {
                        jump_id: 1,
                        jump_true_count: u64::from(hit),
                        jump_false_count: u64::from(!hit),
                        ..Default::default()
                    }],
                    driver,
                    api,
                );
            }
            let candidate = collect_branch_bottlenecks(&[3], &s, &d, &[2])
                .pop_min()
                .unwrap();
            assert_eq!(candidate.number_of_uncover_jumps_along_the_path, 1);
            assert_eq!(
                (
                    candidate.most_relevant_driver_id,
                    candidate.most_relevant_api_id
                ),
                (8, 1)
            );
        }
    }

    #[test]
    fn target_source_scope_rejects_driver_helpers_before_triage_and_keeps_graph_paths() {
        let mut s = fixture();
        let build = Path::new("/target/build/project");
        s.source_scope = TargetSourceScope::from_build_dir(build);
        for f in s.funcs.iter_mut().skip(1) {
            f.file_path = "/target/build/project/src/library.c".into();
        }
        s.funcs[2].file_path = "/target/build/project/work/driver.cc".into();
        s.funcs[2].name = "exercise_corpus".into();
        s.funcs[2].end_line = 9999;
        s.jumps.push(InstrumentedJump {
            func_index: 2,
            jump_id: 2,
            jump_type: "br".into(),
            ..Default::default()
        });
        let required = vec![ConditionalJump {
            arm_id: None,
            jump_id: 1,
            jump_direction: 1,
            jump_type: "br".into(),
        }];
        s.call_graph
            .entry(1)
            .or_default()
            .insert(2, HashSet::from([required]));
        s.call_graph.entry(2).or_default().insert(
            3,
            HashSet::from([vec![ConditionalJump {
                arm_id: None,
                jump_id: 2,
                jump_direction: 0,
                jump_type: "br".into(),
            }]]),
        );
        let mut d = DynamicInfoForAnalysis::default();
        d.traces_for_function.entry(1).or_default().insert(
            &vec![DynamicJumpInfo {
                jump_id: 1,
                jump_false_count: 1,
                ..Default::default()
            }],
            7,
            1,
        );
        d.traces_for_function.entry(2).or_default().insert(
            &vec![DynamicJumpInfo {
                jump_id: 2,
                jump_true_count: 1,
                ..Default::default()
            }],
            7,
            1,
        );
        let mut intra = find_intraprocedural_branch_bottlenecks(&s, &d);
        while let Some(b) = intra.pop_min() {
            assert_ne!(b.function.func_index, 2);
        }
        // A driver helper cannot be a target or a caller candidate.
        let mut caller_only = d.clone();
        caller_only.traces_for_function.remove(&2);
        assert!(collect_branch_bottlenecks(&[2], &s, &caller_only, &[6]).is_empty());
        s.call_graph.get_mut(&1).unwrap().remove(&3);
        assert!(collect_branch_bottlenecks(&[3], &s, &d, &[6]).is_empty());
        let mut library_control = s.clone();
        library_control.funcs[2].file_path = "/target/build/project/src/library.c".into();
        assert!(!collect_branch_bottlenecks(&[2], &library_control, &caller_only, &[6]).is_empty());
        assert!(!collect_branch_bottlenecks(&[3], &library_control, &d, &[6]).is_empty());
        for helper in [
            "exercise_corpus",
            "arbitrary_helper",
            "looks_like_library_api",
        ] {
            s.funcs[2].name = helper.into();
            let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
            while let Some(candidate) = heap.pop_min() {
                assert_ne!(candidate.function.func_index, 2);
            }
        }
        let mut fake = make_bottleneck(2, 1, 1, 9999);
        fake.function = s.funcs[2].clone();
        fake.most_relevant_caller_id = 1;
        assert!(
            crate::agentgen::analysis::rank_bottleneck_candidates(&[fake], &s, None, 10).is_empty()
        );
        d.traces_for_function
            .entry(3)
            .or_default()
            .insert(&vec![], 7, 1);
        assert_eq!(get_distance_from_main_entry(3, &s, &d, None).0, 3);
        assert!(s.call_graph[&1].contains_key(&2));
        assert!(s.call_graph[&2].contains_key(&3));
        assert_eq!(
            get_potential_lines_to_newly_cover(&s.funcs[1], &s, &DynamicInfoForAnalysis::default()),
            20
        );
    }

    #[test]
    fn target_source_scope_uses_path_components_canonicalization_and_exclusions() {
        let scope = TargetSourceScope::from_build_dir(Path::new("/target/project"));
        for path in ["src/lib.c", "src/core/internal.h", "include/api.h"] {
            assert!(
                scope.contains(Path::new("/target/project").join(path)),
                "{path}"
            );
        }
        for path in [
            "src2/lib.c",
            "src/../work/helper.cc",
            "src/examples/example.c",
            "src/tests/unit.c",
            "src/tools/tool.c",
            "src/vendor/dep.c",
            "src/FDSan.h",
            "include/FuzzedDataProvider.h",
            "work/arbitrary.cc",
            "misc/helper.cc",
        ] {
            assert!(
                !scope.contains(Path::new("/target/project").join(path)),
                "{path}"
            );
        }
        assert!(!scope.contains("/usr/include/stdio.h"));
        assert!(!scope.contains("/tmp/driver.cc"));
        assert!(!scope.contains(""));
        assert!(!TargetSourceScope::default().contains("/unknown/lib.c"));
        let files = TargetSourceScope {
            allowed_files: HashSet::from([
                PathBuf::from("/target/library.h"),
                PathBuf::from("/target/tests/helper.h"),
            ]),
            ..Default::default()
        };
        assert!(files.contains("/target/library.h"));
        assert!(!files.contains("/target/tests/helper.h"));
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("src");
        std::fs::create_dir(&lib).unwrap();
        let outside = dir.path().join("driver.cc");
        std::fs::write(&outside, "").unwrap();
        std::os::unix::fs::symlink(&outside, lib.join("escape.cc")).unwrap();
        let explicit = TargetSourceScope {
            source_roots: vec![lib.clone()],
            ..Default::default()
        };
        assert!(!explicit.contains(lib.join("escape.cc")));
        assert!(!explicit.contains(lib.join("../driver.cc")));
        let foreign = dir.path().join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        std::os::unix::fs::symlink(&foreign, lib.join("foreign")).unwrap();
        assert!(!explicit.contains(lib.join("foreign/not_yet_created.c")));
    }

    #[test]
    fn inter_target_hits_belong_to_the_driver_including_branchless_functions() {
        let s = fixture();
        for branchless in [false, true] {
            let mut d = DynamicInfoForAnalysis::default();
            let trace = if branchless {
                vec![]
            } else {
                vec![DynamicJumpInfo {
                    jump_id: 1,
                    jump_true_count: 1,
                    ..Default::default()
                }]
            };
            d.traces_for_function
                .entry(3)
                .or_default()
                .insert(&trace, 10, 1);
            let mut target = make_bottleneck(3, 2, 1, 10);
            target.most_relevant_caller_id = 1;
            assert!(d.is_function_covered_by_driver(3, 10));
            assert!(!d.is_function_covered_by_driver(3, 20));
            assert!(target.is_covered(&d));
            assert!(target.is_covered_by_driver(&d, 10));
            assert!(!target.is_covered_by_driver(&d, 20));
            assert!(target.hit_by_other_driver(&d, 20));
            assert!(!target.hit_by_other_driver(&d, 10));
            let feedback = TargetFeedback::from_dynamic(&target, &d, 20);
            // Driver 20 has no observation; driver 10's evidence cannot prove a miss.
            assert_eq!(feedback.inputs_measured, 0);
            assert_eq!(feedback.function_hit, None);
            assert_eq!(feedback.direction_hit, None);
            let item = BottleneckAndDriver {
                bottleneck_function: target,
                driver_id: 20,
                thought: String::new(),
                target_feedback: feedback,
            };
            let summary = item.summary(&s, &d);
            assert_eq!(summary["covered"], false);
            assert_eq!(summary["target_hit_by_driver"], false);
            assert_eq!(summary["target_hit_globally"], true);
            assert_eq!(summary["target_hit_by_other_driver"], true);
        }
    }

    #[test]
    fn feedback_prefix_keeps_input_and_driver_boundaries() {
        let mut target = make_bottleneck(3, 1, 2, 1);
        target.most_relevant_caller_id = 1;
        target.most_relevant_path = [1, 2]
            .into_iter()
            .map(|jump_id| ConditionalJump {
                arm_id: None,
                jump_id,
                jump_direction: 1,
                jump_type: "br".into(),
            })
            .collect();
        let mut dynamic = DynamicInfoForAnalysis::default();
        for jump_id in [1, 2] {
            dynamic.traces_for_function.entry(1).or_default().insert(
                &vec![DynamicJumpInfo {
                    jump_id,
                    jump_true_count: 1,
                    ..Default::default()
                }],
                10,
                1,
            );
        }
        let split = TargetFeedback::from_dynamic(&target, &dynamic, 10);
        assert_eq!(split.matched_prefix, Some(1));
        assert_eq!(split.direction_hit, Some(false));
        let trace = vec![
            DynamicJumpInfo {
                jump_id: 1,
                jump_true_count: 1,
                ..Default::default()
            },
            DynamicJumpInfo {
                jump_id: 2,
                jump_true_count: 1,
                ..Default::default()
            },
        ];
        dynamic
            .traces_for_function
            .entry(1)
            .or_default()
            .insert(&trace, 20, 1);
        assert_eq!(
            TargetFeedback::from_dynamic(&target, &dynamic, 10).matched_prefix,
            Some(1)
        );
        assert_eq!(
            TargetFeedback::from_dynamic(&target, &dynamic, 20).matched_prefix,
            Some(2)
        );
        dynamic
            .traces_for_function
            .entry(3)
            .or_default()
            .insert(&vec![], 20, 1);
        let solved = TargetFeedback::from_dynamic(&target, &dynamic, 20);
        assert_eq!(solved.target_hit(&target), Some(true));
        assert_eq!(solved.new_branch_count, 0);
    }

    #[test]
    fn target_feedback_distinguishes_global_gain_target_miss_and_unknown() {
        let (s, d) = cjson_frontier_fixture();
        let target = find_intraprocedural_branch_bottlenecks(&s, &d)
            .pop_min()
            .unwrap();
        let mut feedback =
            TargetFeedback::from_dynamic(&target, &d, target.most_relevant_driver_id);
        feedback.new_branch_count = 12;
        assert_eq!(feedback.function_hit, Some(true));
        assert_eq!(feedback.direction_hit, Some(false));
        assert_eq!(feedback.matched_prefix, Some(0));
        assert_eq!(feedback.observed_directions.len(), 1);
        assert_eq!(feedback.target_hit(&target), Some(false));
        let unknown = TargetFeedback {
            measurement_error: Some("observer unavailable".into()),
            ..Default::default()
        };
        assert_eq!(unknown.target_hit(&target), None);
        assert!(unknown.prompt_text().contains("null means unknown"));
        let json = serde_json::to_value(&feedback).unwrap();
        assert_eq!(json["new_branch_count"], 12);
        assert_eq!(json["direction_hit"], false);
    }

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
            file_path: "/fixture/dummy.c".to_string(),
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
            branch_value: BranchValue::Functional,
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
            source_scope: TargetSourceScope {
                source_roots: vec!["/fixture".into()],
                ..Default::default()
            },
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
                    ..Default::default()
                },
            ],
            apis: vec![1],
            call_graph: HashMap::from([(
                1,
                HashMap::from([(
                    3,
                    HashSet::from([vec![ConditionalJump {
                        arm_id: None,
                        jump_id: 1,
                        jump_direction: 1,
                        jump_type: "br".into(),
                    }]]),
                )]),
            )]),
            ..Default::default()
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
            switch_measurement_complete: None,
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
                arm_id: None,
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
            switch_measurement_complete: None,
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
            ..Default::default()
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
                arm_id: None,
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
            arm_id: None,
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
        let f: Frontier =
            serde_json::from_str(include_str!("../tests/fixtures/zlib_crc32_frontier.json"))
                .unwrap();
        assert_eq!(f.caller.name, "inflate");
        assert_eq!(f.target.name, "crc32");
        assert_eq!(f.traces.find_the_most_feasible_path(&f.paths, 3).3, 0);
        let (_, path, origins, remaining) =
            f.traces.find_the_most_feasible_branch_path(&f.paths, 3);
        assert_eq!(remaining, 1);
        assert_eq!(
            path.iter().map(|j| j.jump_id).collect::<Vec<_>>(),
            [464, 465, 647, 648, 649]
        );
        assert!(!origins.is_empty());
        assert!(origins
            .iter()
            .all(|&(driver, api)| [3, 4].contains(&driver) && api == 134));
        let fully_matched = f.paths.iter().find(|p| p.len() == 2).unwrap().clone();
        assert_eq!(
            f.traces
                .find_the_most_feasible_branch_path(&[fully_matched], 6)
                .3,
            u64::MAX
        );
    }

    #[test]
    fn branch_distance_fallback_and_rejection_diagnostics() {
        assert_eq!(branch_distance_thresholds(3, 6), [3, 5, 6]);
        assert_eq!(branch_distance_thresholds(3, 3), [3]);
        assert_eq!(branch_distance_thresholds(8, 6), [8]);
        let mut traces = JumpSetMappingToDriver::default();
        traces.insert(&vec![], 7, 9);
        let paths = vec![(1..=6)
            .map(|jump_id| ConditionalJump {
                arm_id: None,
                jump_id,
                jump_direction: 1,
                jump_type: "br".into(),
            })
            .collect::<Vec<_>>()];
        let remaining: Vec<_> = branch_distance_thresholds(3, 6)
            .iter()
            .map(|&t| traces.find_the_most_feasible_branch_path(&paths, t).3)
            .collect();
        assert_eq!(remaining, [u64::MAX, u64::MAX, 6]);
        let diagnostic = traces.rejection_diagnostic(
            &make_instrumented_function(22, "crc32"),
            &make_instrumented_function(59, "inflate"),
            &paths,
            3,
        );
        for field in [
            "target=func_22(22)",
            "caller=func_59(59)",
            "reason=distance_exceeds_threshold",
            "min_remaining_jumps=6",
            "threshold=3",
        ] {
            assert!(diagnostic.contains(field), "{diagnostic}");
        }
        assert!(traces
            .rejection_diagnostic(
                &InstrumentedFunction::default(),
                &InstrumentedFunction::default(),
                &[vec![]],
                3
            )
            .contains("all_paths_fully_matched"));
        assert!(JumpSetMappingToDriver::default()
            .rejection_diagnostic(
                &InstrumentedFunction::default(),
                &InstrumentedFunction::default(),
                &paths,
                3
            )
            .contains("missing_dynamic_trace_provenance"));
    }

    #[test]
    fn discovery_relaxes_only_when_no_candidate_exists() {
        let mut s = fixture();
        let path: Vec<_> = (1..=6)
            .map(|jump_id| ConditionalJump {
                arm_id: None,
                jump_id,
                jump_direction: 1,
                jump_type: "br".into(),
            })
            .collect();
        s.call_graph
            .get_mut(&1)
            .unwrap()
            .insert(3, HashSet::from([path]));
        s.jumps = (0..=6)
            .map(|jump_id| InstrumentedJump {
                jump_id,
                func_index: 1,
                line: 1,
                ..Default::default()
            })
            .collect();
        let mut d = DynamicInfoForAnalysis::default();
        d.traces_for_function
            .entry(1)
            .or_default()
            .insert(&vec![], 7, 1);
        assert!(collect_branch_bottlenecks(&[3], &s, &d, &[3]).is_empty());
        let mut found = collect_branch_bottlenecks(&[3], &s, &d, &[3, 5, 6]);
        let target = found.pop_min().unwrap();
        assert_eq!(target.function.func_index, 3);
        assert_eq!(target.most_relevant_driver_id, 7);
        assert_eq!(target.number_of_uncover_jumps_along_the_path, 6);

        // An already feasible sibling prevents admission of the distant target.
        let longer = s.call_graph[&1][&3].clone();
        s.call_graph.get_mut(&1).unwrap().insert(2, longer);
        s.call_graph.get_mut(&1).unwrap().insert(
            3,
            HashSet::from([vec![ConditionalJump {
                arm_id: None,
                jump_id: 1,
                jump_direction: 1,
                jump_type: "br".into(),
            }]]),
        );
        let mut found = collect_branch_bottlenecks(&[2, 3], &s, &d, &[3, 5, 6]);
        assert_eq!(found.len(), 1);
        assert_eq!(found.pop_min().unwrap().function.func_index, 3);
        assert!(
            collect_branch_bottlenecks(&[2, 3], &s, &Default::default(), &[3, 5, 6]).is_empty()
        );
    }

    #[test]
    fn switch_case_values_are_matched_without_boolean_aliases() {
        let mut traces = JumpSetMappingToDriver::default();
        traces.insert(
            &vec![DynamicJumpInfo {
                jump_id: 469,
                switch_jump_count: HashMap::from([(16180, 1)]),
                ..Default::default()
            }],
            4,
            134,
        );
        let path = |direction| {
            vec![ConditionalJump {
                arm_id: None,
                jump_id: 469,
                jump_direction: direction,
                jump_type: "switch".into(),
            }]
        };
        assert_eq!(traces.find_the_most_feasible_path(&[path(16180)], 3).3, 0);
        assert_eq!(
            traces
                .find_the_most_feasible_branch_path(&[path(16181)], 3)
                .3,
            1
        );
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
        let (distance, path, _) = get_distance_from_main_entry(2, &s, &d, None);
        assert_eq!(distance, 2);
        assert_eq!(path.unwrap().len(), 3);
        // An explicit driver helper without an active API context is not observed
        // by the runtime; covered library nodes still remain reachable via APIs.
        assert_eq!(get_distance_from_main_entry(1, &s, &d, None).0, 1);
        s.apis.clear();
        assert_eq!(get_distance_from_main_entry(2, &s, &d, None).0, u64::MAX);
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
        assert_eq!(
            get_distance_from_main_entry(809, &global, &dynamic, None).0,
            1
        );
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
        let (distance, path, _) = get_distance_from_main_entry(2, &s, &d, None);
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
                arm_id: None,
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
        s.source_scope.source_roots.push("/fixture".into());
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
                    ..Default::default()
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

#[cfg(test)]
#[path = "dynamic_analysis_helper/direction_tests.rs"]
mod tests_direction;
