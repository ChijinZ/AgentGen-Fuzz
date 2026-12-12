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
    MiscStorage, MyInstrumentationMonitor,
    NEW_DRIVER_FUZZ_TIME_OUT, BottleneckAndDriver,
};
use prompt_fuzz::execution::logger::{
    get_driver_check_history, init_driver_check_history,
    ProgramError,
};
use prompt_fuzz::execution::{logger::init_gtl, Executor};
use prompt_fuzz::feedback::observer::Observer;
use prompt_fuzz::refiner::coverage::compute_library_coverage_from_seeds;
use prompt_fuzz::init_logger;
use prompt_fuzz::program::gadget::{dump_func_gadgets_tostr_with_limit, get_func_gadgets};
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

fn generate_drivers_from_uncovered_apis(apis: Vec<&String>, deopt: &mut Deopt, monitor: &MyInstrumentationMonitor, executor: &Executor, observer: &mut Observer, log: &mut File) -> Result<Vec<BottleneckAndDriver>> {
    let picks = apis.into_iter().map(|api| prompt_fuzz::refiner::generation::ApiPick { api_signature: api.clone(), reason: "Randomly selected API for naive driver generation".into() }).collect();
    prompt_fuzz::refiner::generation::generate_drivers_for_api_picks(picks, false, deopt, monitor, executor, observer, log)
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
    config::init_llm_env()?;
    config::parse_config()?;
    init_logger()?;
    init_gtl();
    init_driver_check_history();

    let target_library = get_library_name();
    info!("target_library: {:?}", target_library);

    let mut deopt: Deopt = Deopt::new(target_library.clone())?;
    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let _output_lock = prompt_fuzz::refiner::state::lock_output(&misc_path)?;
    deopt.seed_id = prompt_fuzz::refiner::state::scan_next_seed_id(&deopt.get_library_output_dir()?, deopt.seed_id)?;
    let storage: MiscStorage = MiscStorage::new(misc_path.clone());
    let llm_record_file: File = storage.open_llm_record_append()?;

    let executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    let mut instrumention_monitor: MyInstrumentationMonitor = MyInstrumentationMonitor::try_new(
        target_library.clone(),
        deopt.get_library_misc_dir().unwrap(),
        deopt.get_library_build_dir().unwrap(),
    )?;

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
            &mut llm_record_file.try_clone()?,
        )?;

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
    )?;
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


