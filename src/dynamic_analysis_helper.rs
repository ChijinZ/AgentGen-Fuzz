use std::{
    cmp::{Ordering, Reverse},
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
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
use wait_timeout::ChildExt;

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
use std::sync::OnceLock;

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

pub fn get_useful_bottleneck_threshold() -> u64 {
    env_u64_or("AGENTGEN_USEFUL_BOTTLENECK_THRESHOLD", USEFUL_BOTTLENECK_THRESHOLD)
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

impl std::error::Error for RefineError {}

impl From<io::Error> for RefineError {
    fn from(e: io::Error) -> Self {
        RefineError::Io(e)
    }
}

// A light-weight min-heap wrapper backed by BinaryHeap<Reverse<T>>
#[derive(Clone, Default, Debug)]
pub struct MinBinaryHeap<T: Ord>(BinaryHeap<Reverse<T>>);

impl<T: Ord> MinBinaryHeap<T> {
    pub fn new() -> Self {
        Self(BinaryHeap::new())
    }

    pub fn push(&mut self, item: T) {
        self.0.push(Reverse(item));
    }

    pub fn pop_min(&mut self) -> Option<T> {
        self.0.pop().map(|Reverse(x)| x)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl<T> Serialize for MinBinaryHeap<T>
where
    T: Serialize + Ord,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for item in self.0.iter() {
            seq.serialize_element(&item.0)?;
        }
        seq.end()
    }
}

impl<'de, T> Deserialize<'de> for MinBinaryHeap<T>
where
    T: Deserialize<'de> + Ord,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec: Vec<T> = Vec::deserialize(deserializer)?;
        let mut heap: BinaryHeap<Reverse<T>> = BinaryHeap::new();
        for v in vec {
            heap.push(Reverse(v));
        }
        Ok(MinBinaryHeap(heap))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckAndDriver {
    pub bottleneck_function: BottleneckFunction,
    pub driver_id: usize,
    pub thought: String,
}

static GLOBAL_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn get_shared_runtime() -> &'static tokio::runtime::Runtime {
    GLOBAL_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|_| panic!("Unable to build the shared openai runtime."))
    })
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
    if config::is_provider_opencode() {
        return crate::agentgen::refiner_bridge::generate_driver_for_bottleneck_with_opencode(
            bottleneck_function,
            static_info,
            driver_path_cc,
            driver_path_c,
            prompt_record_file,
            last_error_msg,
            last_error_program,
            last_thought,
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

    let _ = writeln!(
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
    )
    .map_err(|e| {
        error!(
            "fail to write the prompt to file: {:?}, error: {:?}",
            prompt_record_file, e
        )
    });

    let llm_result = request::get_chat_response(req)
        .await
        .map_err(|e| RefineError::OpenAI(format!("failed to get chat response: {:?}", e)))?;
    let response: String = llm_result.choices[0]
        .message
        .content
        .clone()
        .unwrap_or_default();

    let _ = writeln!(
        prompt_record_file,
        "[{}]generating driver response:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        response
    )
    .map_err(|e| {
        error!(
            "fail to write the response to file: {:?}, error: {:?}",
            prompt_record_file, e
        )
    });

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

pub fn save_bottleneck_functions(
    bottleneck_functions: &MinBinaryHeap<BottleneckFunction>,
    misc_dir_path: &PathBuf,
) {
    let file_path = misc_dir_path.join(config::BOTTLENECK_FUNCTIONS.to_string() + ".json");
    let file = std::fs::File::create(file_path).unwrap();
    let writer = std::io::BufWriter::new(file);
    serde_json::to_writer(writer, bottleneck_functions).unwrap();
}

pub fn load_bottleneck_functions(misc_dir_path: &PathBuf) -> MinBinaryHeap<BottleneckFunction> {
    let file_path = misc_dir_path.join(config::BOTTLENECK_FUNCTIONS.to_string() + ".json");
    let file = std::fs::File::open(file_path).unwrap();
    let reader = std::io::BufReader::new(file);
    let bottleneck_functions: MinBinaryHeap<BottleneckFunction> =
        serde_json::from_reader(reader).unwrap();
    bottleneck_functions
}

pub fn save_driver_vec(
    driver_vec_path: &str,
    driver_vec: &Vec<BottleneckAndDriver>,
    misc_dir_path: &PathBuf,
) {
    let file_path = misc_dir_path.join(driver_vec_path.to_string() + ".json");
    let file = std::fs::File::create(file_path).unwrap();
    let writer = std::io::BufWriter::new(file);
    serde_json::to_writer(writer, driver_vec).unwrap();
}

pub fn load_driver_vec(driver_vec_path: &str, misc_dir_path: &PathBuf) -> Vec<BottleneckAndDriver> {
    let file_path = misc_dir_path.join(driver_vec_path.to_string() + ".json");
    let file = std::fs::File::open(file_path).unwrap();
    let reader = std::io::BufReader::new(file);
    let driver_vec: Vec<BottleneckAndDriver> = serde_json::from_reader(reader).unwrap();
    driver_vec
}

pub fn get_new_driver_vec_file_path(misc_dir_path: &PathBuf) -> PathBuf {
    let file_path = misc_dir_path.join(config::NEW_DRIVERS_VEC.to_string() + ".json");
    return file_path;
}

pub fn get_api_based_new_driver_vec_file_path(misc_dir_path: &PathBuf) -> PathBuf {
    let file_path = misc_dir_path.join(config::API_BASED_NEW_DRIVERS_VEC.to_string() + ".json");
    return file_path;
}

pub fn get_api_coverage_file_path(misc_dir_path: &PathBuf) -> PathBuf {
    let file_path = misc_dir_path.join(config::API_COVERAGE_PATH.to_string() + ".json");
    return file_path;
}

pub fn get_bottleneck_file_path(misc_dir_path: &PathBuf) -> PathBuf {
    let file_path = misc_dir_path.join(config::BOTTLENECK_FUNCTIONS.to_string() + ".json");
    return file_path;
}

pub fn get_llm_record_file_path(misc_dir_path: &PathBuf) -> PathBuf {
    let file_path = misc_dir_path.join("llm_record.txt");
    return file_path;
}

// A small helper to unify reading/writing intermediate files under the misc directory.
#[derive(Clone, Debug)]
pub struct MiscStorage {
    pub base: PathBuf,
}

impl MiscStorage {
    pub fn new(base: PathBuf) -> Self {
        Self { base }
    }

    pub fn bottleneck_path(&self) -> PathBuf {
        get_bottleneck_file_path(&self.base)
    }

    pub fn api_based_driver_vec_path(&self) -> PathBuf {
        get_api_based_new_driver_vec_file_path(&self.base)
    }

    pub fn driver_vec_path(&self) -> PathBuf {
        get_new_driver_vec_file_path(&self.base)
    }

    pub fn api_coverage_path(&self) -> PathBuf {
        get_api_coverage_file_path(&self.base)
    }

    pub fn llm_record_path(&self) -> PathBuf {
        get_llm_record_file_path(&self.base)
    }

    pub fn open_llm_record_append(&self) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.llm_record_path())
    }

    pub fn save_bottleneck_functions(
        &self,
        bottleneck_functions: &MinBinaryHeap<BottleneckFunction>,
    ) {
        save_bottleneck_functions(bottleneck_functions, &self.base)
    }

    pub fn load_bottleneck_functions(&self) -> MinBinaryHeap<BottleneckFunction> {
        load_bottleneck_functions(&self.base)
    }

    pub fn save_driver_vec(&self, driver_vec: &Vec<BottleneckAndDriver>) {
        save_driver_vec(config::NEW_DRIVERS_VEC, driver_vec, &self.base)
    }

    pub fn load_driver_vec(&self) -> Vec<BottleneckAndDriver> {
        load_driver_vec(config::NEW_DRIVERS_VEC, &self.base)
    }

    pub fn save_api_based_driver_vec(&self, driver_vec: &Vec<BottleneckAndDriver>) {
        save_driver_vec(config::API_BASED_NEW_DRIVERS_VEC, driver_vec, &self.base)
    }

    pub fn load_api_based_driver_vec(&self) -> Vec<BottleneckAndDriver> {
        load_driver_vec(config::API_BASED_NEW_DRIVERS_VEC, &self.base)
    }
}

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
        let rt = get_shared_runtime();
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

    let rt = get_shared_runtime();
    let llm_result = rt
        .block_on(request::get_chat_response(req))
        .map_err(|e| RefineError::OpenAI(format!("failed to get chat response: {:?}", e)))?;
    let response: String = llm_result.choices[0]
        .message
        .content
        .clone()
        .unwrap_or_default();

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

    let mut best_distance: u64 = u64::MAX;
    let mut best_path: Option<Vec<String>> = None;
    let mut best_source_code: Option<Vec<(String, Vec<String>)>> = None; // Added for source code

    // iterate the static info.funcs and find all the functions that have the name "LLVMFuzzerTestOneInput"
    // this is because we have observed that in the merged static_info, there are several functions that have
    // the name "LLVMFuzzerTestOneInput". This is not a bug, because out merge strategy is based on the name,
    // and the file path etc. The file paths of different binaries are different, so the entry functions are
    // not the same.
    for func in static_info.funcs.iter() {
        if func.name != "LLVMFuzzerTestOneInput" {
            continue;
        }
        // Find the entry function index
        let entry_function_index: usize = func.func_index;
        // Use BFS to find the shortest **covered** path from the entry function to the given function
        let mut visited: HashSet<usize> = HashSet::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        let mut distance_map: HashMap<usize, u64> = HashMap::new();
        let mut predecessor: HashMap<usize, usize> = HashMap::new();

        queue.push_back(entry_function_index);
        distance_map.insert(entry_function_index, 0);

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
                    let path_signatures: Vec<String> = path_rev
                        .iter()
                        .map(|idx| static_info.funcs.get(*idx).unwrap().signature.clone())
                        .collect();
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
                            let start_idx = (func.start_line - 1) as usize;
                            let end_idx = func.end_line as usize;

                            if start_idx < all_lines.len() && end_idx <= all_lines.len() {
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
        let lines: u64 = function.end_line - function.start_line + 1; // inclusive
        potential_lines += lines;
    }

    return potential_lines;
}

/// return a prior queue of bottleneck functions
pub fn find_bottleneck_functions(
    inspector: &OSSFuzzIntrospector,
    instrumentor: &MyInstrumentationMonitor,
    branch_distance_threshold: u64,
    useful_bottleneck_theshold: u64,
    prompt_record_file: &mut std::fs::File,
) -> MinBinaryHeap<BottleneckFunction> {
    let mut result: MinBinaryHeap<BottleneckFunction> = MinBinaryHeap::new();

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
        warn!(
            "no uncovered functions remain after union of introspector and instrumentation; return empty bottleneck set"
        );
    }
    info!("number of all functions: {}", static_info.funcs.len());

    // for each uncovered function, we need to check if it is covered in the dynamic info
    let initial_uncovered_len: usize = uncovered_functions.len();
    let mut cnt_skip_target_by_is_skip: u64 = 0;
    let mut cnt_skip_caller_by_is_skip: u64 = 0;
    let mut cnt_caller_never_covered: u64 = 0;
    let mut cnt_no_feasible_path: u64 = 0;

    for current_func_index in uncovered_functions.into_iter() {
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
            ) = dynamic_jump_set_map
                .find_the_most_feasible_path(&static_paths_list, branch_distance_threshold);
            if least_uncvoered_jump_count == u64::MAX {
                // no feasible path for this caller
                info!("no feasible path");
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
            let line_of_code: u64 =
                get_potential_lines_to_newly_cover(&bottleneck_func, &static_info, &dynamic_info);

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
            "no bottleneck candidates found: initial_uncovered={}, skipped_target_by_is_skip={}, skipped_caller_by_is_skip={}, callers_never_covered={}, no_feasible_path={}",
            initial_uncovered_len,
            cnt_skip_target_by_is_skip,
            cnt_skip_caller_by_is_skip,
            cnt_caller_never_covered,
            cnt_no_feasible_path
        );
    }

    let mut filter_result: MinBinaryHeap<BottleneckFunction> = MinBinaryHeap::new();
    let initial_candidate_count: usize = result.len();
    let mut seen_func_indices: HashSet<usize> = HashSet::new();
    let mut cnt_seen_duplicates: u64 = 0;
    let mut cnt_easy_check_err: u64 = 0;
    let mut cnt_easy_check_false: u64 = 0;

    while filter_result.len() < useful_bottleneck_theshold as usize && !result.is_empty() {
        let mut bottleneck: BottleneckFunction = result.pop_min().unwrap();
        if seen_func_indices.contains(&bottleneck.function.func_index) {
            cnt_seen_duplicates += 1;
            continue;
        }
        let easy_check =
            is_easy_to_cover_via_llm(&bottleneck, &static_info, instrumentor, prompt_record_file);
        let (is_easy, thought) = match easy_check {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "LLM easy-check failed for func {}: {}",
                    bottleneck.function.signature, e
                );
                cnt_easy_check_err += 1;
                continue;
            }
        };
        if !is_easy {
            cnt_easy_check_false += 1;
            continue;
        }
        bottleneck.thought_of_cover_it = Some(thought);
        seen_func_indices.insert(bottleneck.function.func_index);
        filter_result.push(bottleneck);
    }
    info!("find {} bottleneck functions", filter_result.len());
    if filter_result.len() == 0 && initial_candidate_count > 0 {
        warn!(
            "all bottleneck candidates filtered out: initial_candidates={}, duplicates_filtered={}, easy_check_errors={}, easy_check_not_easy={}",
            initial_candidate_count,
            cnt_seen_duplicates,
            cnt_easy_check_err,
            cnt_easy_check_false
        );
    }

    return filter_result;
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

// ================== from OSS FuzzIntrospector ================

#[derive(Debug, Clone)]
pub struct FuzzIntrospectorFunction {
    pub source_file: String,
    pub source_line: u64,
    pub function_name: String,
    pub raw_function_name: String,
    pub function_signature: String,
    pub runtime_coverage_percent: f64,
    pub accummulated_complexity: u64,
    pub para_len: usize,
    pub is_public: u64,
    pub is_private: u64,
}

// https://introspector.oss-fuzz.com/api-doc v1
pub struct OSSFuzzIntrospector {
    project_name: String,
    misc_dir: PathBuf,
}

impl OSSFuzzIntrospector {
    pub fn new(project_name: String, misc_dir: PathBuf) -> Self {
        let inspector = Self {
            project_name,
            misc_dir,
        };

        inspector.save_project_all_functions_info();
        return inspector;
    }

    pub fn get_uncovered_function_info(&self) -> Vec<FuzzIntrospectorFunction> {
        let all_functions: Vec<FuzzIntrospectorFunction> = self.get_all_functions_info();
        let mut uncovered_functions: Vec<FuzzIntrospectorFunction> = Vec::new();
        for function in all_functions {
            if function.runtime_coverage_percent < 0.1 {
                uncovered_functions.push(function);
            }
        }
        uncovered_functions
    }

    pub fn get_all_functions_info(&self) -> Vec<FuzzIntrospectorFunction> {
        let file_path = self.get_all_functions_info_path();
        let file = match std::fs::File::open(file_path) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        let reader = std::io::BufReader::new(file);
        let json: serde_json::Value = match serde_json::from_reader(reader) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let functions = match json.get("functions").and_then(|v| v.as_array()) {
            Some(arr) => arr,
            None => return Vec::new(),
        };
        let mut result = Vec::new();
        for function in functions {
            let item = (|| -> Option<FuzzIntrospectorFunction> {
                let debug_summary = function.get("debug_summary")?;
                let source = debug_summary.get("source")?;
                let func_signature_elems = debug_summary.get("func_signature_elems")?;
                let params = func_signature_elems.get("params")?.as_array()?;

                let source_file = source.get("source_file")?.as_str()?.to_string();
                let source_line = source.get("source_line")?.as_str()?.parse::<u64>().ok()?;
                let function_name = function.get("function_name")?.as_str()?.to_string();
                let raw_function_name = function.get("raw_function_name")?.as_str()?.to_string();
                let function_signature = function.get("function_signature")?.as_str()?.to_string();
                let runtime_coverage_percent =
                    function.get("runtime_coverage_percent")?.as_f64()?;
                let accummulated_complexity = function.get("accummulated_complexity")?.as_u64()?;
                let is_public = debug_summary.get("is_public")?.as_u64()?;
                let is_private = debug_summary.get("is_private")?.as_u64()?;
                let para_len = params.len();

                Some(FuzzIntrospectorFunction {
                    source_file,
                    source_line,
                    function_name,
                    raw_function_name,
                    function_signature,
                    runtime_coverage_percent,
                    accummulated_complexity,
                    para_len,
                    is_public,
                    is_private,
                })
            })();

            if let Some(f) = item {
                result.push(f);
            } else {
                continue;
            }
        }
        result
    }

    fn get_all_functions_info_path(&self) -> PathBuf {
        self.misc_dir.join("introspector_all_functions.json")
    }

    // get json file from
    // https://introspector.oss-fuzz.com/api/all-functions?project=
    fn save_project_all_functions_info(&self) {
        let file_path = self.get_all_functions_info_path();

        if file_path.exists() {
            info!("all functions info already exists");
            return;
        }
        let start_time = std::time::Instant::now();

        let url = format!(
            "https://introspector.oss-fuzz.com/api/all-functions?project={}",
            self.project_name
        );
        let client = reqwest::blocking::Client::new();
        let resp = client.get(url).send().unwrap();
        let json: serde_json::Value = resp.json().unwrap();
        let mut file = std::fs::File::create(file_path).unwrap();
        file.write_all(serde_json::to_string_pretty(&json).unwrap().as_bytes())
            .unwrap();

        info!(
            "all functions info is saved, time: {:?}",
            start_time.elapsed()
        );
    }
}

// ================== from my LLVM instrumentation ===============

#[derive(Debug, Serialize, Deserialize)]
pub struct MyInstrumentationMonitor {
    pub project_name: String,
    pub misc_dir: PathBuf,
    pub shm_tmp_dir: PathBuf,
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
        let file: std::fs::File = std::fs::File::create(file_path).unwrap();
        let writer = std::io::BufWriter::new(file);
        serde_json::to_writer(writer, self).unwrap();
    }

    pub fn load_from_file(file_path: &PathBuf) -> Self {
        let file: std::fs::File = std::fs::File::open(file_path).unwrap();
        let reader = std::io::BufReader::new(file);
        let instrumention_monitor: MyInstrumentationMonitor =
            serde_json::from_reader(reader).unwrap();

        instrumention_monitor
    }

    pub fn new(project_name: String, misc_dir: PathBuf, project_build_dir: PathBuf) -> Self {
        let static_info = Mutex::new(Self::get_static_info(project_build_dir).unwrap());
        let dynamic_info = Mutex::new(DynamicInfoForAnalysis::default());
        let shm_tmp_dir = PathBuf::from("/dev/shm/my_instrumentation");
        if shm_tmp_dir.exists() {
            std::fs::remove_dir_all(&shm_tmp_dir).unwrap();
        }
        std::fs::create_dir_all(&shm_tmp_dir).unwrap();
        Self {
            project_name,
            misc_dir,
            shm_tmp_dir,
            known_driver_fingerprints: HashSet::new(),
            static_info,
            dynamic_info,
        }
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
                if !is_covered {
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
        if !dir_path.exists() {
            std::fs::create_dir_all(&dir_path).unwrap();
        }
        return dir_path;
    }

    fn get_program_dir_for_monitor(&self, program_id: usize) -> PathBuf {
        let dir_path = self.get_dir_for_monitor().join(program_id.to_string());
        if !dir_path.exists() {
            std::fs::create_dir_all(&dir_path).unwrap();
        }
        return dir_path;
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

    fn get_normal_run_corpus_dir(&self, program_id: usize) -> PathBuf {
        let corpus_dir = self.get_program_dir_for_monitor(program_id).join("corpus");
        if !corpus_dir.exists() {
            std::fs::create_dir_all(&corpus_dir).unwrap();
        }
        return corpus_dir;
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
    ) {
        // parallel processing of driver file preparation
        let driver_paths: Vec<PathBuf> = drivers
            .par_iter()
            .map(|program| {
                let temp_path: PathBuf =
                    self.get_driver_file_path_for_monitor(program.id, &program.ext);

                let mut content: String = String::new();
                content.push_str(crate::deopt::utils::format_library_header_strings(&deopt));
                content.push_str(&program.serialize());
                std::fs::write(&temp_path, content).unwrap();

                if let Ok(mut transformer) = Transformer::new(&temp_path, &deopt) {
                    match transformer.add_fd_sanitizer() {
                        Ok(_) => {}
                        Err(err) => {
                            error!("failed to add fd sanitizer: {:?}", err);
                        }
                    }
                    match transformer.preprocess() {
                        Ok(_) => {}
                        Err(err) => {
                            error!("failed to preprocess: {:?}", err);
                        }
                    }
                }

                temp_path
            })
            .collect();

        // normal execution for all drivers **in parallel**
        let normal_execution_tasks: Vec<(&Program, &PathBuf)> =
            drivers.iter().zip(driver_paths.iter()).collect::<Vec<_>>();
        normal_execution_tasks
            .par_iter()
            .for_each(|(driver, driver_path)| {
                let fuzzer_binary_path: PathBuf = self.get_driver_normal_binary_path(driver.id);
                let cov_fuzzer_binary_path: PathBuf = self.get_driver_cov_binary_path(driver.id);
                let corpus_dir: PathBuf = self.get_normal_run_corpus_dir(driver.id);

                executor
                    .compile(
                        vec![driver_path],
                        &fuzzer_binary_path,
                        crate::execution::Compile::FUZZER,
                    )
                    .unwrap();

                executor
                    .compile(
                        vec![driver_path],
                        &cov_fuzzer_binary_path,
                        crate::execution::Compile::COVERAGE,
                    )
                    .unwrap();

                // execute fuzzer for duration timeout.
                // let res = executor.execute_fuzzer_until_timeout(
                //     &fuzzer_binary_path,
                //     vec![&corpus_dir, &deopt.get_library_shared_corpus_dir().unwrap()],
                //     fuzz_time_out,
                // );
                let res = executor.execute_fuzzer_long_term_with_fork(
                    &fuzzer_binary_path,
                    vec![&corpus_dir, &deopt.get_library_shared_corpus_dir().unwrap()],
                    fuzz_time_out,
                );
                if let Err(err) = res {
                    info!("id: {}, error: {:?}", driver.id, err);
                } else {
                    info!("id: {}, normal run success", driver.id);
                }
                // collect coverage for this driver, store it in the profdata file
                info!("collecting coverage for driver: {:?}", driver.id);
                let start_time = std::time::Instant::now();
                let cov_res = executor.collect_code_coverage(
                    Some(driver_path),
                    &cov_fuzzer_binary_path,
                    vec![&corpus_dir, &deopt.get_library_shared_corpus_dir().unwrap()],
                );
                // the coverage profile data is stored in the "misc/monitor_normal_fuzz/program_id/default.profdata"
                // we need to move it to the "work/idxxx/default.profdata", so that deopt.get_seed_coverage can find it,
                // and update_observer_and_queue_and_its_quality works.
                let current_cov_profdata_path: PathBuf =
                    self.get_driver_cov_profdata_path(driver.id);
                if current_cov_profdata_path.exists() {
                    let old_cov_profdata_path: PathBuf =
                        deopt.get_seed_coverage_file(driver.id).unwrap();
                    if old_cov_profdata_path.exists() {
                        info!(
                            "update old coverage profile data from {:?} to {:?}",
                            old_cov_profdata_path, current_cov_profdata_path
                        );
                        std::fs::remove_file(&old_cov_profdata_path).unwrap();
                    } else {
                        info!(
                            "old coverage profile data not found, copy from {:?} to {:?}",
                            current_cov_profdata_path, old_cov_profdata_path
                        );
                    }
                    std::fs::copy(&current_cov_profdata_path, &old_cov_profdata_path).unwrap();
                    std::fs::remove_file(&current_cov_profdata_path).unwrap();
                } else {
                    warn!(
                        "coverage profile data not found after running driver over a while: {:?}",
                        current_cov_profdata_path
                    );
                }

                if let Err(err) = cov_res {
                    info!(
                        "id: {}, error: {:?}, time: {:?}",
                        driver.id,
                        err,
                        start_time.elapsed()
                    );
                } else {
                    info!("id: {}, time: {:?}", driver.id, start_time.elapsed());
                }
            });
        info!("normal execution has done for all drivers");

        // setup the inputs for dynamic analysis
        let dynamic_info_tasks: Vec<(&Program, PathBuf, PathBuf)> = normal_execution_tasks
            .iter()
            .map(|(driver, driver_path)| {
                let corpus_path = self.get_normal_run_corpus_dir(driver.id);
                let driver_path_cloned = (*driver_path).clone();
                (*driver, driver_path_cloned, corpus_path)
            })
            .collect();

        // collect dynamic info for all drivers **in parallel**.
        // it will update self.static_info and self.dynamic_info.
        // I try best to make sure the lock of them is as short as possible.
        dynamic_info_tasks
            .iter()
            .for_each(|(driver, driver_path, corpus_path)| {
                // set ENABLE_MY_INSTRUMENTATION=true, ENABLE_DEBUG_INFO=true
                let env_vars: HashMap<String, String> = vec![
                    ("ENABLE_MY_INSTRUMENTATION".to_string(), "true".to_string()),
                    ("ENABLE_DEBUG_INFO".to_string(), "true".to_string()),
                ]
                .into_iter()
                .collect();

                let instrumented_binary_path: PathBuf =
                    self.get_driver_instrumented_binary_path(driver.id);

                // compile the driver with LTO and custom instrumentation
                // assume the compilation is successful
                executor
                    .compile_with_envs(
                        vec![driver_path],
                        &instrumented_binary_path,
                        crate::execution::Compile::CUSTOM,
                        env_vars,
                    )
                    .unwrap();
                debug!("successfully compiled the driver: {:?}", driver_path);
                let static_info_path: PathBuf = self.get_driver_static_info_path(driver.id);
                let static_info_of_this_driver: StaticInfoFromInstrumentation =
                    Self::read_static_info_from_file(&static_info_path);

                let mut accumulated_dynamic_info: DynamicInfoFromInstrumentation =
                    DynamicInfoFromInstrumentation::default();

                // iterate over the corpus, run the binary with each input
                let input_paths: Vec<PathBuf> = std::fs::read_dir(corpus_path)
                    .unwrap()
                    .filter_map(|entry| {
                        let entry = entry.unwrap();
                        if entry.path().is_file() {
                            Some(entry.path())
                        } else {
                            None
                        }
                    })
                    .collect();
                let dynamic_info_collection: Vec<Option<DynamicInfoFromInstrumentation>> =
                    input_paths
                        .into_par_iter()
                        .map(|input_path| {
                            let dynamic_info: Option<DynamicInfoFromInstrumentation> =
                                Self::run_an_input_to_collect_dynamic_info(
                                    driver.id,
                                    executor,
                                    &instrumented_binary_path,
                                    &input_path,
                                    self.get_shm_dir(),
                                );
                            // accumulated_dynamic_info.merge(&dynamic_info);
                            // debug!("dynamic info: {:?}", dynamic_info);
                            dynamic_info
                        })
                        .collect();
                for dynamic_info in dynamic_info_collection.into_iter() {
                    if dynamic_info.is_some() {
                        let dynamic_info = dynamic_info.unwrap();
                        accumulated_dynamic_info.merge(&dynamic_info);
                    }
                }

                // for entry in std::fs::read_dir(corpus_path).unwrap() {
                //     let entry = entry.unwrap();
                //     if !entry.path().is_file() {
                //         continue;
                //     }
                //     let input_path: PathBuf = entry.path();
                //     let dynamic_info: DynamicInfoFromInstrumentation =
                //         Self::run_an_input_to_collect_dynamic_info(
                //             driver.id,
                //             executor,
                //             &instrumented_binary_path,
                //             &input_path,
                //             self.get_shm_dir(),
                //         );
                //     accumulated_dynamic_info.merge(&dynamic_info);
                // }

                let mut global_static_info = self.static_info.lock().unwrap(); // lock it
                let mut global_dynamic_info = self.dynamic_info.lock().unwrap(); // lock it

                let (old_new_func_id_map, old_new_jump_id_map) =
                    global_static_info.calibrate_and_update_from(&static_info_of_this_driver);

                global_dynamic_info.update_from_dynamic_info(
                    accumulated_dynamic_info,
                    &global_static_info,
                    &old_new_func_id_map,
                    &old_new_jump_id_map,
                    driver.id,
                );

                drop(global_static_info); // unlock it
                drop(global_dynamic_info); // unlock it
            });
    }

    fn run_an_input_to_collect_dynamic_info(
        id: usize,
        executor: &Executor,
        instrumented_binary_path: &PathBuf,
        input_path: &PathBuf,
        tmp_shm_dir_for_dynamic_info: PathBuf,
    ) -> Option<DynamicInfoFromInstrumentation> {
        assert!(
            instrumented_binary_path.exists(),
            "instrumented binary not found"
        );

        match get_available_space(&tmp_shm_dir_for_dynamic_info) {
            Ok(available_space) => {
                if available_space < (SHM_SIZE * 2) as u64 {
                    error!("not enough space for dynamic info: {}", available_space);
                }
            }
            Err(err) => {
                error!("failed to get available space: {:?}", err);
            }
        }

        let random_suffix: u128 = random();
        let dynamic_info_path_buf: PathBuf =
            tmp_shm_dir_for_dynamic_info.join(id.to_string() + "-" + &random_suffix.to_string());
        let mut child: std::process::Child = executor.spawn(
            &instrumented_binary_path,
            vec!["-runs=1", &input_path.to_str().unwrap()],
            vec![(
                "MY_DYNAMIC_INFO_FILE",
                &dynamic_info_path_buf.to_str().unwrap(),
            )],
            None,
            None,
            false,
        );
        match child.wait_timeout(Duration::from_secs(60)) {
            Ok(Some(_status)) => {}
            Ok(None) => {
                child.kill().unwrap();
            }
            Err(err) => {
                info!("id: {}, input_path: {:?}, error: {:?}", id, input_path, err);
            }
        }
        if !dynamic_info_path_buf.exists() {
            warn!(
                "id: {}, input_path: {:?}, dynamic info not found",
                id, input_path
            );
            return None;
        }
        // assert!(dynamic_info_path_buf.exists(), "dynamic info not found");

        let start_time = std::time::Instant::now();
        let dynamic_info: DynamicInfoFromInstrumentation =
            Self::read_dynamic_info_from_file(&dynamic_info_path_buf);
        debug!(
            "id: {}, input path: {}, dynamic info read time: {:?}",
            id,
            input_path.to_str().unwrap(),
            start_time.elapsed()
        );

        // remove the dynamic info file
        std::fs::remove_file(&dynamic_info_path_buf).unwrap();

        return Some(dynamic_info);
    }

    fn get_static_info(project_build_dir: PathBuf) -> Option<StaticInfoFromInstrumentation> {
        let custom_fuzzer_dir = project_build_dir.join("out").join("custom_fuzzer");
        for entry in std::fs::read_dir(custom_fuzzer_dir).unwrap() {
            let entry = entry.unwrap();
            let path: PathBuf = entry.path();
            if path.is_file() {
                let file_name = path.file_name().unwrap().to_str().unwrap();
                if file_name.ends_with(".staticinfo.json") {
                    let static_info: StaticInfoFromInstrumentation =
                        Self::read_static_info_from_file(&path);
                    return Some(static_info);
                }
            }
        }
        return Some(StaticInfoFromInstrumentation::default());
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
        let file: std::fs::File = std::fs::File::open(file_path).unwrap();
        // let mmap: Mmap = unsafe { MmapOptions::new().map(&file).unwrap() }; // this might trigger SIGBUS if the mmap's backing file is not large enough

        // we just use normal read instead of mmap
        let mut mmap: Vec<u8> = Vec::new();
        let mut reader = std::io::BufReader::new(file);
        reader
            .read_to_end(&mut mmap)
            .expect("failed to read dynamic info file");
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
                .or_insert_with(DynamicJumpInfo::default);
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

        return dynamic_info;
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
    pub fn merge(&mut self, other: &DynamicInfoFromInstrumentation) {
        for (api_id, jump_map) in other.jumps_within_api_execution.iter() {
            let self_jump_map: &mut HashMap<usize, DynamicJumpInfo> = self
                .jumps_within_api_execution
                .entry(*api_id)
                .or_insert(HashMap::new());

            for (jump_id, jump_info) in jump_map.iter() {
                let self_jump_info: &mut DynamicJumpInfo = self_jump_map
                    .entry(*jump_id)
                    .or_insert_with(Default::default);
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
        for (_api_id, func_map) in calibrated_dynamic_info.funcs_within_api_execution.iter() {
            // this function is covered but there is no jumps in this function
            for func_index in func_map.keys() {
                if !self.traces_for_function.contains_key(func_index) {
                    self.traces_for_function
                        .insert(*func_index, JumpSetMappingToDriver::default());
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
                new_jump_info.switch_jump_count = Default::default(); // ignore switch jump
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
                if uncovered_jump_count <= branch_distance_threshold
                    && uncovered_jump_count < min_uncovered_jump_hit_count
                {
                    min_uncovered_jump_hit_count = uncovered_jump_count;
                    min_dynamic_path = dynamic_path.clone();
                    min_driver_id_set = self.inner_map.get(dynamic_path).unwrap().clone();
                }
            }
            if min_uncovered_jump_hit_count < least_uncvoered_jump_count {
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
            for (new_func_id, new_func) in self.funcs.iter().enumerate() {
                if new_func.signature == old_func.signature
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
                new_callee_map.insert(new_callee_id, new_paths);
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
                self.number_of_lines_this_func_will_increase
                    .cmp(&other.number_of_lines_this_func_will_increase)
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
    use super::{BottleneckFunction, ConditionalJump, InstrumentedFunction, MinBinaryHeap};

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
                (1, 2, 50),  // d
                (1, 2, 100), // c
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
        // y and z tie on distance/jumps; z has fewer lines -> z first
        assert_eq!(popped, vec![(2, 1, 10), (2, 1, 100), (5, 4, 30)]);
    }
}
