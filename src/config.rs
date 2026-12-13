use std::{
    path::PathBuf,
    sync::{RwLock, RwLockReadGuard},
};

use once_cell::sync::{Lazy, OnceCell};

pub const CONNECT_TIMEOUT: u64 = 1;

// LLM Service Interface configure options
pub static OPENAI_MODEL_NAME: OnceCell<String> = OnceCell::new();

pub static OPENAI_INPUT_PRICE: OnceCell<Option<f32>> = OnceCell::new();

pub static OPENAI_OUTPUT_PRICE: OnceCell<Option<f32>> = OnceCell::new();

pub static OPENAI_CONTEXT_LIMIT: OnceCell<Option<u32>> = OnceCell::new();

pub static OPENAI_PROXY_BASE: OnceCell<Option<String>> = OnceCell::new();

// Optional model override for API generation only
pub static MODEL_FOR_API_GEN: OnceCell<String> = OnceCell::new();

// DMX API configure options
pub static DMX_MODEL_NAME: OnceCell<String> = OnceCell::new();

pub static DMX_INPUT_PRICE: OnceCell<Option<f32>> = OnceCell::new();

pub static DMX_OUTPUT_PRICE: OnceCell<Option<f32>> = OnceCell::new();

pub static DMX_CONTEXT_LIMIT: OnceCell<Option<u32>> = OnceCell::new();

// LLM Provider selection
pub static LLM_PROVIDER: OnceCell<String> = OnceCell::new();

// OpenCode Agent configure options
pub static OPENCODE_BIN: OnceCell<String> = OnceCell::new();
pub static OPENCODE_MODEL: OnceCell<Option<String>> = OnceCell::new();
pub static OPENCODE_TIMEOUT_SECS: OnceCell<u64> = OnceCell::new();
pub static OPENCODE_MAX_STEPS: OnceCell<u32> = OnceCell::new();
pub static OPENCODE_PERMISSION_MODE: OnceCell<String> = OnceCell::new();
pub static OPENCODE_MCP_BIN: OnceCell<Option<String>> = OnceCell::new();
pub static OPENCODE_ALLOW_MCP_VERIFY: OnceCell<bool> = OnceCell::new();

// Incoder configure options

pub const INCODER_PATH: &str = "src/extern/incoder.py";

pub const INCODER_MODEL: i32 = 0;

// General model configure options.
pub const NEW_DRIVERS_DIR_NAME: &str = "new_drivers";

pub const API_BASED_NEW_DRIVERS_DIR_NAME: &str = "api_based_new_drivers";

pub const API_BASED_NEW_DRIVERS_VEC: &str = "api_based_new_drivers_vec";

pub const NEW_DRIVERS_VEC: &str = "new_drivers_vec";

pub const BOTTLENECK_FUNCTIONS: &str = "bottleneck_functions";

pub const API_COVERAGE_PATH: &str = "api_based_driver_coverage";

pub const REFINE_MAX_ITERS: usize = 3; // first time : api-coverage, afterall : bottleneck-fun

pub const MUTATE_LINE: usize = 3;

pub const MAX_TOKENS: u16 = 2048_u16;

pub const MAX_INST_TOKENS: u16 = 256_u16;

pub const MUTATE_SEED_ROUND: u8 = 0;

pub const RETRY_N: u8 = 5;

pub const MAX_SAMPLE_LEN: usize = 20;

pub const DEFAULT_COMB_LEN: usize = 5;

pub static CONFIG_INSTANCE: OnceCell<RwLock<Config>> = OnceCell::new();

pub const FDP_PATH: &str = "src/extern";

// Program check options
pub const EXECUTION_TIMEOUT: u64 = 180;

pub const SANITIZATION_TIMEOUT: u64 = 1200;

// interval for checking coverage no increasing, then the fuzzing loop is considered as converged.
pub const TIME_FOR_COVERAGE_NO_INCREASING: u64 = 60 * 8;

pub const TIME_FOR_CHECKING_PROGRAM_FUZZING_CORRECT: u64 = 60;

pub const MAX_CONTEXT_APIS: usize = 100;

// recover the report of UBSan, or we can use UBSAN_OPTIONS=symbolize=1:print_stacktrace=1:halt_on_error=1 instead.
pub const SANITIZER_FLAGS: [&str; 7] = [
    "-fsanitize=fuzzer",
    "-g",
    "-O1",
    "-fsanitize=address,undefined",
    "-ftrivial-auto-var-init=zero",
    "-fsanitize-trap=undefined",
    "-fno-sanitize-recover=undefined",
];

pub const FUZZER_FLAGS: [&str; 5] = [
    "-fsanitize=fuzzer",
    "-O1",
    "-g",
    "-fsanitize=address,undefined",
    "-ftrivial-auto-var-init=zero",
];

// -fno-exceptions is added per compilation in execution, after checking the
// sources. A global flag would break drivers that explicitly handle exceptions.
pub const CUSTOM_FLAGS: [&str; 6] = [
    "-fsanitize=fuzzer",
    "-Wno-unused-command-line-argument",
    "-g",
    "-ftrivial-auto-var-init=zero",
    "-flto",
    "-fuse-ld=lld",
];

pub fn instrumentation_runtime_path() -> eyre::Result<PathBuf> {
    const LIBRARY: &str = "libinstrument_runtime.so";
    if let Some(path) = std::env::var_os("INSTRUMENTATION_RUNTIME_LIB_PATH")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        eyre::ensure!(
            path.is_file(),
            "INSTRUMENTATION_RUNTIME_LIB_PATH does not point to a file: {}",
            path.display()
        );
        return Ok(std::path::absolute(path)?);
    }

    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or_else(|| eyre::eyre!("current executable has no parent directory"))?;
    let profile_directory = if directory.ends_with("deps") {
        directory.parent()
    } else {
        None
    };
    std::iter::once(directory)
        .chain(profile_directory)
        .map(|dir| dir.join(LIBRARY))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            eyre::eyre!(
                "{LIBRARY} is missing beside {}. Build AgentGen-Fuzz with `cargo build --release` or set INSTRUMENTATION_RUNTIME_LIB_PATH.",
                executable.display()
            )
        })
}

/// CUSTOM instrumentation is selected independently of the LLM provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstrumentationMode {
    LtoPlugin,
    LegacyBuiltin,
    ExplicitOpt,
}

#[derive(Debug, Clone)]
pub struct InstrumentationConfig {
    pub mode: InstrumentationMode,
    pub plugin_path: Option<PathBuf>,
}

impl InstrumentationConfig {
    pub fn from_env() -> eyre::Result<Self> {
        let configured = std::env::var_os("AGENTGEN_LLVM_PLUGIN_PATH")
            .or_else(|| std::env::var_os("AGENTGEN_PASS_PLUGIN"));
        let plugin = configured.map(PathBuf::from).or_else(|| {
            [
                "llvm-plugin/build/libAgentGenInstrumentation.so",
                "build/llvm-plugin/libAgentGenInstrumentation.so",
            ]
            .into_iter()
            .map(|p| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(p))
            .find(|p| p.is_file())
        });
        let mode = match std::env::var("AGENTGEN_INSTRUMENTATION_MODE").as_deref() {
            Ok("lto_plugin") => InstrumentationMode::LtoPlugin,
            Ok("legacy_builtin") => InstrumentationMode::LegacyBuiltin,
            Ok("explicit_opt") => InstrumentationMode::ExplicitOpt,
            Err(std::env::VarError::NotPresent) => {
                if plugin.is_some() {
                    InstrumentationMode::LtoPlugin
                } else {
                    InstrumentationMode::LegacyBuiltin
                }
            }
            _ => eyre::bail!(
                "AGENTGEN_INSTRUMENTATION_MODE must be lto_plugin, legacy_builtin or explicit_opt"
            ),
        };
        let plugin_path = if mode != InstrumentationMode::LegacyBuiltin {
            let path = plugin.ok_or_else(|| {
                eyre::eyre!("set AGENTGEN_LLVM_PLUGIN_PATH to libAgentGenInstrumentation.so")
            })?;
            eyre::ensure!(
                path.is_file(),
                "instrumentation plugin is not a file: {}",
                path.display()
            );
            Some(std::fs::canonicalize(&path).map_err(|err| {
                eyre::eyre!(
                    "cannot load instrumentation plugin {}: {err}",
                    path.display()
                )
            })?)
        } else {
            None
        };
        Ok(Self { mode, plugin_path })
    }
}

/// Both global collection and isolated target checks use the binary as the
/// metadata prefix. Executor also supplies this default for other CUSTOM users.
pub fn instrumentation_envs(binary: &std::path::Path) -> std::collections::HashMap<String, String> {
    [
        ("ENABLE_MY_INSTRUMENTATION".into(), "true".into()),
        ("ENABLE_DEBUG_INFO".into(), "true".into()),
        (
            "MY_OUTPUT_FILE_NAME".into(),
            binary.to_string_lossy().into_owned(),
        ),
    ]
    .into()
}

/// Compatibility with installed passes that only instrument CallInst. Be
/// conservative about unreadable sources and explicit exception syntax; headers
/// needing exceptions are handled by the compiler diagnostic fallback.
pub fn custom_can_disable_exceptions(programs: &[&std::path::Path]) -> bool {
    static EXCEPTION_SYNTAX: Lazy<regex::Regex> =
        Lazy::new(|| regex::Regex::new(r"\b(try|catch|throw)\b").unwrap());
    !programs.is_empty()
        && programs.iter().all(|path| {
            std::fs::read_to_string(path)
                .map(|source| !EXCEPTION_SYNTAX.is_match(&source))
                .unwrap_or(false)
        })
}

pub const COVERAGE_FLAGS: [&str; 9] = [
    "-g",
    "-fsanitize=fuzzer",
    "-fprofile-instr-generate",
    "-fcoverage-mapping",
    "-Wl,--no-as-needed",
    "-Wl,-ldl",
    "-Wl,-lm",
    "-Wno-unused-command-line-argument",
    "-ftrivial-auto-var-init=zero",
];

pub const ASAN_OPTIONS: [&str; 3] = ["exitcode=168", "alloc_dealloc_mismatch=0", "detect_leaks=0"];

pub fn get_openai_model_name() -> String {
    OPENAI_MODEL_NAME.get().unwrap().to_string()
}

pub fn get_openai_input_price() -> &'static Option<f32> {
    OPENAI_INPUT_PRICE.get().unwrap()
}

pub fn get_openai_output_price() -> &'static Option<f32> {
    OPENAI_OUTPUT_PRICE.get().unwrap()
}

pub fn get_openai_context_limit() -> &'static Option<u32> {
    OPENAI_CONTEXT_LIMIT.get().unwrap()
}

pub fn get_openai_proxy() -> &'static Option<String> {
    OPENAI_PROXY_BASE.get().unwrap()
}

pub fn get_model_for_api_gen() -> String {
    MODEL_FOR_API_GEN.get().unwrap().to_string()
}

pub fn get_dmx_model_name() -> String {
    DMX_MODEL_NAME.get().unwrap().to_string()
}

pub fn get_dmx_input_price() -> &'static Option<f32> {
    DMX_INPUT_PRICE.get().unwrap()
}

pub fn get_dmx_output_price() -> &'static Option<f32> {
    DMX_OUTPUT_PRICE.get().unwrap()
}

pub fn get_dmx_context_limit() -> &'static Option<u32> {
    DMX_CONTEXT_LIMIT.get().unwrap()
}

pub fn get_llm_provider() -> String {
    LLM_PROVIDER.get().unwrap().to_string()
}

pub fn is_provider_dmx() -> bool {
    let provider = get_llm_provider();
    provider.eq_ignore_ascii_case("dmx")
}

pub fn is_provider_openai() -> bool {
    let provider = get_llm_provider();
    provider.eq_ignore_ascii_case("openai")
}

pub fn is_provider_opencode() -> bool {
    let provider = get_llm_provider();
    provider.eq_ignore_ascii_case("opencode")
}

pub fn get_opencode_bin() -> String {
    OPENCODE_BIN
        .get()
        .cloned()
        .unwrap_or_else(|| std::env::var("OPENCODE_BIN").unwrap_or_else(|_| "opencode".to_string()))
}

pub fn get_opencode_model() -> Option<String> {
    OPENCODE_MODEL.get().cloned().unwrap_or_else(|| {
        std::env::var("OPENCODE_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
    })
}

pub fn get_opencode_timeout_secs() -> u64 {
    OPENCODE_TIMEOUT_SECS.get().copied().unwrap_or_else(|| {
        std::env::var("OPENCODE_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(300)
    })
}

pub fn get_opencode_max_steps() -> u32 {
    OPENCODE_MAX_STEPS.get().copied().unwrap_or_else(|| {
        std::env::var("OPENCODE_MAX_STEPS")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(16)
    })
}

pub fn get_opencode_permission_mode() -> String {
    OPENCODE_PERMISSION_MODE.get().cloned().unwrap_or_else(|| {
        std::env::var("OPENCODE_PERMISSION_MODE").unwrap_or_else(|_| "readonly_mcp".to_string())
    })
}

pub fn get_opencode_mcp_bin() -> Option<String> {
    OPENCODE_MCP_BIN.get().cloned().unwrap_or_else(|| {
        std::env::var("OPENCODE_MCP_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
    })
}

pub fn get_opencode_allow_mcp_verify() -> bool {
    OPENCODE_ALLOW_MCP_VERIFY.get().copied().unwrap_or_else(|| {
        std::env::var("OPENCODE_ALLOW_MCP_VERIFY")
            .ok()
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true)
    })
}

pub fn init_opencode_env() {
    let bin = std::env::var("OPENCODE_BIN").unwrap_or_else(|_| "opencode".to_string());
    let model = std::env::var("OPENCODE_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let timeout_secs = std::env::var("OPENCODE_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(300);
    let max_steps = std::env::var("OPENCODE_MAX_STEPS")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(12);
    let permission_mode =
        std::env::var("OPENCODE_PERMISSION_MODE").unwrap_or_else(|_| "readonly_mcp".to_string());
    let mcp_bin = std::env::var("OPENCODE_MCP_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let allow_mcp_verify = std::env::var("OPENCODE_ALLOW_MCP_VERIFY")
        .ok()
        .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(true);

    let _ = OPENCODE_BIN.set(bin);
    let _ = OPENCODE_MODEL.set(model.clone());
    let _ = OPENCODE_TIMEOUT_SECS.set(timeout_secs);
    let _ = OPENCODE_MAX_STEPS.set(max_steps);
    let _ = OPENCODE_PERMISSION_MODE.set(permission_mode);
    let _ = OPENCODE_MCP_BIN.set(mcp_bin);
    let _ = OPENCODE_ALLOW_MCP_VERIFY.set(allow_mcp_verify);

    let model_for_api_gen = std::env::var("MODEL_FOR_API_GEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(model)
        .unwrap_or_else(|| "opencode-default".to_string());
    let _ = MODEL_FOR_API_GEN.set(model_for_api_gen);
}

pub fn init_openai_env() -> eyre::Result<()> {
    // Support both the current and historical env var names
    // - OPENAI_MODEL_NAME (preferred)
    // - OPENAI_MODEL (legacy)
    let model = std::env::var("OPENAI_MODEL_NAME")
        .or_else(|_| std::env::var("OPENAI_MODEL"))
        .map_err(|_| eyre::eyre!("set OPENAI_MODEL_NAME or OPENAI_MODEL"))?;

    // If not explicitly provided, default API-generation model to the main model.
    let model_for_api_gen = std::env::var("MODEL_FOR_API_GEN").unwrap_or_else(|_| model.clone());

    let input_price = std::env::var("OPENAI_INPUT_PRICE")
        .ok()
        .and_then(|s| s.parse::<f32>().ok());

    let output_price = std::env::var("OPENAI_OUTPUT_PRICE")
        .ok()
        .and_then(|s| s.parse::<f32>().ok());

    let context_limit = std::env::var("OPENAI_CONTEXT_LIMIT")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());

    let proxy_base = std::env::var("OPENAI_PROXY_BASE")
        .ok()
        .and_then(|s| s.parse::<String>().ok());

    OPENAI_MODEL_NAME
        .set(model)
        .map_err(|_| eyre::eyre!("OPENAI_MODEL_NAME already initialized"))?;
    OPENAI_INPUT_PRICE
        .set(input_price)
        .map_err(|_| eyre::eyre!("OPENAI_INPUT_PRICE already initialized"))?;
    OPENAI_OUTPUT_PRICE
        .set(output_price)
        .map_err(|_| eyre::eyre!("OPENAI_OUTPUT_PRICE already initialized"))?;
    OPENAI_CONTEXT_LIMIT
        .set(context_limit)
        .map_err(|_| eyre::eyre!("OPENAI_CONTEXT_LIMIT already initialized"))?;
    OPENAI_PROXY_BASE
        .set(proxy_base)
        .map_err(|_| eyre::eyre!("OPENAI_PROXY_BASE already initialized"))?;
    MODEL_FOR_API_GEN
        .set(model_for_api_gen)
        .map_err(|_| eyre::eyre!("MODEL_FOR_API_GEN already initialized"))?;
    Ok(())
}

pub fn init_dmx_env() -> eyre::Result<()> {
    let model = std::env::var("DMX_MODEL_NAME").map_err(|_| eyre::eyre!("set DMX_MODEL_NAME"))?;

    let input_price = std::env::var("DMX_INPUT_PRICE")
        .ok()
        .and_then(|s| s.parse::<f32>().ok());

    let output_price = std::env::var("DMX_OUTPUT_PRICE")
        .ok()
        .and_then(|s| s.parse::<f32>().ok());

    let context_limit = std::env::var("DMX_CONTEXT_LIMIT")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());

    DMX_MODEL_NAME
        .set(model)
        .map_err(|_| eyre::eyre!("DMX_MODEL_NAME already initialized"))?;
    DMX_INPUT_PRICE
        .set(input_price)
        .map_err(|_| eyre::eyre!("DMX_INPUT_PRICE already initialized"))?;
    DMX_OUTPUT_PRICE
        .set(output_price)
        .map_err(|_| eyre::eyre!("DMX_OUTPUT_PRICE already initialized"))?;
    DMX_CONTEXT_LIMIT
        .set(context_limit)
        .map_err(|_| eyre::eyre!("DMX_CONTEXT_LIMIT already initialized"))?;

    // DMX runs also use MODEL_FOR_API_GEN; default it to the DMX model unless provided.
    let model_for_api_gen =
        std::env::var("MODEL_FOR_API_GEN").unwrap_or_else(|_| get_dmx_model_name());
    MODEL_FOR_API_GEN
        .set(model_for_api_gen)
        .map_err(|_| eyre::eyre!("MODEL_FOR_API_GEN already initialized"))?;
    Ok(())
}

/// Initialize LLM provider environment based on PROVIDER environment variable
/// Defaults to "openai" if PROVIDER is not set
pub fn init_llm_env() -> eyre::Result<()> {
    // Read provider selection from environment.
    //
    // If PROVIDER is not set, prefer DMX when its env is present; otherwise fall back to OpenAI.
    // This avoids surprising panics when the user intended to use DMX but didn't export PROVIDER.
    let provider = match std::env::var("PROVIDER") {
        Ok(p) => p,
        Err(_) => {
            if std::env::var("DMX_MODEL_NAME").is_ok() {
                log::warn!("PROVIDER not set; DMX_MODEL_NAME found, defaulting to 'dmx'");
                "dmx".to_string()
            } else {
                log::warn!("PROVIDER not set; defaulting to 'openai'");
                "openai".to_string()
            }
        }
    };

    log::info!("Initializing LLM provider: {}", provider);
    LLM_PROVIDER
        .set(provider.clone())
        .map_err(|_| eyre::eyre!("LLM_PROVIDER already initialized"))?;

    // Initialize the selected provider
    match provider.to_lowercase().as_str() {
        "dmx" => {
            init_dmx_env()?;
            log::info!("DMX provider initialized");
        }
        "openai" => {
            init_openai_env()?;
            log::info!("OpenAI provider initialized");
        }
        "opencode" => {
            init_opencode_env();
            log::info!("OpenCode provider initialized");
        }
        _ => {
            eyre::bail!(
                "Unknown provider: {provider}. Supported providers are openai, dmx and opencode"
            );
        }
    }
    Ok(())
}

pub fn get_config() -> RwLockReadGuard<'static, Config> {
    CONFIG_INSTANCE.get().unwrap().read().unwrap()
}

pub fn get_library_name() -> String {
    let config = CONFIG_INSTANCE.get().unwrap().read().unwrap();
    let target = config.target.clone();
    target
}

pub fn get_sample_num() -> u8 {
    let config = CONFIG_INSTANCE.get().unwrap().read().unwrap();
    config.n_sample
}

pub fn get_minimize_compile_flag() -> &'static str {
    static MIN_FLAG: OnceCell<String> = OnceCell::new();
    MIN_FLAG.get_or_init(|| {
        let mut minimize_flag: String = "-fsanitize-coverage-ignorelist=".into();
        let bl_file = Deopt::get_coverage_bl_file_name().unwrap();
        minimize_flag.push_str(&bl_file);
        minimize_flag
    })
}
pub fn parse_config() -> eyre::Result<()> {
    install_config(Config::parse())
}

pub(crate) fn parse_refiner_config() -> eyre::Result<()> {
    use clap::{CommandFactory, FromArgMatches};
    let matches = Config::command()
        .name("refiner")
        .about("Refine existing C/C++ drivers and resume committed stages")
        .mut_arg("refine_drivers_dir", |arg| arg.required(true))
        .get_matches();
    install_config(Config::from_arg_matches(&matches)?)
}

fn install_config(config: Config) -> eyre::Result<()> {
    CONFIG_INSTANCE
        .set(RwLock::new(config))
        .map_err(|_| eyre::eyre!("configuration already initialized"))?;
    let deopt = Deopt::new(get_library_name())?;
    let data = deopt.get_library_data_dir()?;
    if !data.exists() {
        eyre::bail!("Missing data directory for {}.", deopt.config.project_name);
    }
    let lib = deopt.get_library_build_lib_path()?;
    if !lib.exists() {
        eyre::bail!(
            "Missing build library for {}. Run build.sh first.",
            deopt.config.project_name
        );
    }
    Ok(())
}

use clap::Parser;

use crate::Deopt;
/// Simple program to greet a person
#[derive(Parser, Debug, serde::Serialize)]
#[command(author="Anonymous", name = "LLMFuzzer", version, about="A LLM based Fuzer", long_about = None)]
pub struct Config {
    /// The target project you decide to fuzz. Available: ["cJSON", "c-ares", "libvpx", "libaom", "libpng", "cre2", "curl", "lcms", "libjpeg-turbo", "libmagic", "libtiff", "sqlite3", "zlib", "libpcap"]
    pub target: String,
    /// Sample N outputs per LLM's request, max: 128
    #[arg(short, long, default_value = "1")]
    pub n_sample: u8,
    /// Sampling temperature. Higher values means the model will take more risks. Try 0.9 for more creative applications, and 0 (argmax sampling) for ones with a well-defined answer.
    #[arg(short, long, default_value = "0.9")]
    pub temperature: f32,
    /// whether use the power schedule to mutate prompt. true for purly random mutation of prompt.
    #[arg(short, long, default_value = "false")]
    pub disable_power_schedule: bool,
    /// The number of successful programs should be generated for a prompt. Once satisfy, a round is finished.
    #[arg(long = "fr", default_value = "1")]
    pub fuzz_round_succ: usize,
    /// How number of round without new coverage is considered as converge.
    #[arg(long = "fc", default_value = "10")]
    pub fuzz_converge_round: usize,
    /// Fuzzer token quota budget in USD (default $5). Refiner uses AGENTGEN stage/iteration limits; this flag does not cap Refiner provider spending.
    #[arg(short, long, default_value = "5.00")]
    pub query_budget: f32,
    /// number of cores used to parallely run the fuzzers.
    #[arg(short, long, default_value = "1")]
    pub cores: usize,
    /// The maximum of cpu cores used in the sanitization phase.
    #[arg(short, long, default_value = "0")]
    pub max_cores: usize,
    #[arg(short, long, default_value = "false")]
    pub exponent_branch: bool,
    /// Whether to recheck the seeds during the fuzz loop is a decision that is strongly recommended. Enabling this option can help reduce false positives, but it may come at the cost of increased execution time.
    #[arg(short, long, default_value = "false")]
    pub recheck: bool,
    /// Run condensed fuzzers after the fuzz loop
    #[arg(long, default_value = "false")]
    pub fuzzer_run: bool,
    /// Input directory, required by refiner.
    #[arg(long)]
    pub refine_drivers_dir: Option<PathBuf>,
}

impl Config {
    pub fn init_test(target: &str) {
        let config = Config {
            target: target.to_string(),
            n_sample: 10,
            temperature: 0.9,
            cores: 10,
            max_cores: 0,
            fuzz_round_succ: 1,
            fuzz_converge_round: 10,
            exponent_branch: false,
            recheck: false,
            fuzzer_run: false,
            disable_power_schedule: false,
            query_budget: 5.00,
            refine_drivers_dir: None,
        };
        let _ = CONFIG_INSTANCE.set(RwLock::new(config));
        crate::init_debug_logger().unwrap();
    }
}

/// custom configuration of each project
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LibConfig {
    ///the project name that used in build.sh
    pub project_name: String,
    /// the name of the static linked library.
    pub static_lib_name: String,
    /// the name of the static linked library.
    pub dyn_lib_name: String,
    /// vec of functions that are banned.
    pub ban: Option<Vec<String>>,
    /// if the fuzzer input should be terminated with null.
    pub null_term: Option<bool>,
    /// The extra c flags passed to compiler
    pub extra_c_flags: Option<Vec<String>>,
    /// The landmark corpus prompt as example of input.
    pub landmark: Option<bool>,
    /// The types need to be forced added into prompt
    pub force_types: Option<Vec<String>>,
    /// Whether this library should be fuzzed in fork mode.
    pub fuzz_fork: Option<bool>,
    /// The short description of this library to let LLM know what the library is.
    pub desc: Option<String>,
    /// The statements used to initialize the library.
    pub spec: Option<String>,
    /// The additional initialization file used in setup.
    pub init_file: Option<String>,
    /// The extra ASAN options used for libraries.
    pub asan_option: Option<String>,
    /// Whether disable fmemopen.
    pub disable_fmemopen: Option<bool>,
    /// Memory limit passed to libfuzzer
    pub rss_limit_mb: Option<usize>,
}

impl LibConfig {
    pub fn should_terminate_with_null(&self) -> bool {
        if let Some(term) = &self.null_term {
            return *term;
        }
        false
    }
}

/// Template of generative prompt in system role.
pub const SYSTEM_GEN_TEMPLATE: &str = "Act as a C++ langauge Developer, write a fuzz driver that follow user's instructions.
The prototype of fuzz dirver is: `extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t data, size_t size)`.
\n";

pub const SYSTEM_INFILL_TEMPLATE: &str = "As a C++ language developer, you need to fill in the missing part of program provided by the user. The code that needs to be filled in is denoted as [INSERT]. Please ouput the text you filled in the location of [INSERT] and do no explain.";

/// Template of providing the context of library's structures.
pub const SYSTEM_CONTEXT_TEMPLATE: &str = "
The fuzz dirver should focus on the usage of the {project} library, and several essential aspects of the library are provided below.
Here are the system headers included in {project}. You can utilize the public elements of these headers:
----------------------
{headers}
----------------------

Here are the APIs exported from {project}. You are encouraged to use any of the following APIs once you need to create, initialize or destory variables:
----------------------
{APIs}
----------------------

Here are the custom types declared in {project}. Ensure that the variables you use do not violate declarations:
----------------------
{context}
----------------------
";

pub const SYSTEM_EXTRACT_GADGET_TEMPLATE: &str = "You are a C++ expert. Please help me identify the invoked function gadgets in this fuzz driver for the {project} library. I will provide a list of function gadgets (each line is an API signature) and the fuzz driver source code.

Your task: Return ONLY the list of API signatures that are actually invoked in the driver.

STRICT REQUIREMENTS:
1. The returned signatures MUST exactly match one of the signatures provided in the list. Any mismatch means we cannot parse your answer.
2. Output ONE signature per line. Do NOT add numbering, bullets, commas, quotes, code fences, or any extra text.
3. If none match, return an empty response.

Here are the function gadgets (signatures):
----------------------
{gadgets}
----------------------

Here is the fuzz driver:
----------------------
{driver}
----------------------
Remember: output EXACT signatures from the list above, one per line, and nothing else.";

/// Template of infill prompt in user role.
pub const USER_GEN_TEMPLATE: &str = "Create a C++ fuzz driver step by step by using {project} library APIs and following the instructions below:
1. Here are several APIs in {project}. Specific an event that those APIs could achieve together, if the input is a byte stream of {project}' output data.
----------------------
{combinations};
----------------------
2. Complete the LLVMFuzzerTestOneInput function to achieve this event by using those APIs. Each API should be called at least once, if possible.
3. The input data and its size are passed as parameters of LLVMFuzzerTestOneInput: `const uint8_t *data` and `size_t size`. They must be consumed by the {project} APIs.
4. Once you need a `FILE *` variable to read the input data, using `FILE * in_file = fmemopen((void *)data, size, \"rb\")` to produce a `FILE *` variable.
   Once you need a `FILE *` variable to write output data, using `FILE * out_file = fopen(\"output_file\", \"wb\")` to produce a `FILE *` variable.
5. Once you need a `int` type file descriptor, using `fileno(in_file)` or `fileno(out_file)` to produce a file descriptor for reading or writing. 
6. Once you just need a string of file name, directly using \"input_file\" or \"output_file\" as the file name.
7. Release all allocated resources before return.
8. Do not use ``using namspace`` to include any namespace in the fuzz driver.
";

pub const SYSTEM_LIGHTWEIGHT_TEMPLATE: &str ="You are a C++ expert and know how to write a fuzz driver for a ``{project}`` project. Here are the APIs exported from {project}. You can use the APIs in this list to write the fuzz driver.
----------------------
{APIs}
----------------------
";

pub const CHECK_IF_FUNCTION_IS_EASY_TO_COVER_TEMPLATE: &str = "Please help me to evaluate if the function is easy to cover by modifying a fuzz driver in the ``{project}`` project. The function you are supposed to cover is ``{bottleneck_function_signature}``. We have a driver that almost covers this function, but just {branch_count} branch to go. I will provide the driver, tthe call site context of this target function, and the branch condition that we want to bypass in the context. Please be honest and offer me a true or false answer about whether the function is easy to cover by modifying the driver.
Here is the driver:
----------------------
{driver}
----------------------

the API whose execution almost fully reaches the target function:
----------------------
{certain_api}
----------------------

Here is the call site of the function:
----------------------
{call_site}
----------------------

Here is the branch condition that we want to bypass:
----------------------
{branch_condition}
----------------------

Please answer me if the function ``{bottleneck_function_signature}`` is easy to cover by modifying the driver. Answer me with true only if you are confident. The driver should use the exported APIs in the list I provided, and should not use internal functions of the project.
Please note that the answer should be a JSON format, including the true or false answer, and the detailed thought process about why you think so. The JSON format should be like this:
{\"is_easy\": true,\"thought\": \"The function is easy to cover because ...\"} or {\"is_easy\": false,\"thought\": \"The function is not easy to cover because ...\"}. Please do not add any other information in the response. 
";

pub const SYSTEM_LIGHTWEIGHT_TEMPLATE2: &str =" 
You are a C++ expert and know how to write a fuzz driver for a ``{project}`` project. Your task is to write a fuzz driver. When writing a fuzz driver, note below rules:
1. Once you need a `FILE *` variable to read the input data, using `FILE * in_file = fmemopen((void *)data, size, \"rb\")` to produce a `FILE *` variable.
   Once you need a `FILE *` variable to write output data, using `FILE * out_file = fopen(\"output_file\", \"wb\")` to produce a `FILE *` variable.
2. Once you need a `int` type file descriptor, using `fileno(in_file)` or `fileno(out_file)` to produce a file descriptor for reading or writing. 
3. Once you just need a string of file name, directly using \"input_file\" or \"output_file\" as the file name.
4. Release all allocated resources before return.
5. Do not use any namespace in the fuzz driver.
6. The driver should use the exported APIs in the list I provided, and should not use internal functions of the project.
7. Here are the APIs exported from {project}. You can use the APIs in this list to write the fuzz driver. 
----------------------
{APIs}
----------------------
";

pub const SYSTEM_LIGHTWEIGHT_TEMPLATE_FOR_UNCOVERED_APIS: &str =" 
You are a C++ expert and know how to write a fuzz driver for a ``{project}`` project. Your task is to write a fuzz driver. When writing a fuzz driver, note below rules:
1. Once you need a `FILE *` variable to read the input data, using `FILE * in_file = fmemopen((void *)data, size, \"rb\")` to produce a `FILE *` variable.
   Once you need a `FILE *` variable to write output data, using `FILE * out_file = fopen(\"output_file\", \"wb\")` to produce a `FILE *` variable.
2. Once you need a `int` type file descriptor, using `fileno(in_file)` or `fileno(out_file)` to produce a file descriptor for reading or writing. 
3. Once you just need a string of file name, directly using \"input_file\" or \"output_file\" as the file name.
4. Release all allocated resources before return.
5. Do not use any namespace in the fuzz driver.
6. The driver should use the exported APIs in the list I provided, and should not use internal functions of the project.
";

pub const PER_API_DRIVER_USER_TEMPLATE: &str = "Generate a complete fuzz driver function `LLVMFuzzerTestOneInput` to exercise this single API from `{project}`:\n\n{api}\n\nReason this API is easy to cover: {reason}.\nReturn JSON only as {\"driver\":\"...\",\"thought\":\"...\"}.";

pub const REFINED_DRIVER_GENERATION_TEMPLATE2: &str = "Please help me to Refine or Generate a fuzz driver `LLVMFuzzerTestOneInput` of the `{project}` library that can definitely cover ``{bottleneck_function_signature}`` function. 
To cover ``{bottleneck_function_signature}``, 
you can follow below steps : 
1. Understand the given branch condition:
----------------------
{branch_condition}
----------------------

2. Analyze given driver, call stack to explore where to add or modify to cover the given branch condition.
----------------------
{source_code}
----------------------

3. Generate a fuzz driver that can cover the given branch condition. You can generate fuzz driver from the scratch, or modify the given driver function above `LLVMFuzzerTestOneInput`.

### NOTE
1. The generated driver should be as different as possible from the reference driver.
2. The answer should be a JSON format, including the generated driver that can cover the ``{bottleneck_function_signature}`` function, and the detailed thought process about why you think so. The JSON format should be like this:
{\"driver\": \"...\", \"thought\": \"The function can be covered by this driver because ...\"}.

";
pub const ADJUST_ERROR_GENERATION_TEMPLATE2: &str = "Last time you generate a fuzz driver for me, but it has some errors during fuzzing. I will provide you the error message and the driver you generated. You can adjust the driver or generate a new one that can cover the function ``{bottleneck_function_signature}``. 

The error program is:
----------------------
{error_program}
----------------------

The error message is:
----------------------
{error_message}
----------------------

### NOTE
1. The answer should be a JSON format, including the generated driver program that can cover the ``{bottleneck_function_signature}`` function, and the detailed thought process. The JSON format should be like this:
{\"driver\": \"...\", \"thought\": \"The function can be covered by this driver because ...\"}.

";
pub const REFINED_DRIVER_GENERATION_TEMPLATE: &str = "Please help me to generate a fuzz driver of the {project} library that can definitely cover ``{bottleneck_function_signature}`` function. I will provide a reference driver that almost covers this function, but just {branch_count} branch to go. I will provide the call site context of this target function, and the branch condition that we want to bypass in the context. I will also provide the API in which the target function is almost covered. 
Please help me to generate a fuzz driver that can definitely cover this function by modifying the driver. The instruction is provided below:
1. The reference driver
----------------------
{reference_driver}
----------------------

2. call site context
----------------------
{call_site}
----------------------

3. branch condition we want to bypass
----------------------
{branch_condition}
----------------------

4. the API whose execution almost fully reaches the target function:
----------------------
{certain_api}
----------------------

5. Once you need a `FILE *` variable to read the input data, using `FILE * in_file = fmemopen((void *)data, size, \"rb\")` to produce a `FILE *` variable.
   Once you need a `FILE *` variable to write output data, using `FILE * out_file = fopen(\"output_file\", \"wb\")` to produce a `FILE *` variable.
6. Once you need a `int` type file descriptor, using `fileno(in_file)` or `fileno(out_file)` to produce a file descriptor for reading or writing. 
7. Once you just need a string of file name, directly using \"input_file\" or \"output_file\" as the file name.
8. Release all allocated resources before return.
9. Do not use any namespace in the fuzz driver.
10. The driver should use the exported APIs in the list I provided, and should not use internal functions of the project.
11. some thoughts that may help you to generate the driver:
----------------------
{thoughts}
----------------------
12. The generated driver should be as different as possible from the reference driver.
13. Please note that the answer should be a JSON format, including the generated driver that can cover the ``{bottleneck_function_signature}`` function, and the detailed thought process about why you think so. The JSON format should be like this:
{\"driver\": \"...\", \"thought\": \"The function can be covered by this driver because ...\"}.
";

pub const ADJUST_ERROR_GENERATION_TEMPLATE: &str = "Last time you generate a fuzz driver for me, but it has some errors during fuzzing. I will provide you the error message and the driver you generated. You can adjust the driver or generate a new one that can cover the function ``{bottleneck_function_signature}``. 
The error program is:
----------------------
{error_program}
----------------------

The error message is:
----------------------
{error_message}
----------------------
";

pub const EXAMPLES_OF_GEN_DRIVER: &str = "
1. Given branch condition:
----------------------
if (iField < 0) {// this branch need to be false
----------------------

2. Given Context:
----------------------
// Create lcms context
cmsContext context = cmsCreateContext(NULL, NULL);

// Open the profile from memory
cmsHPROFILE profile = cmsOpenProfileFromMem(data, size);

if (profile == NULL) {
    // Error handling
    cmsCloseProfile(profile);
    cmsDeleteContext(context);
    return 0;
}

// Detect TAC
cmsFloat64Number tac = cmsDetectTAC(profile);

// Create an IT8 handle
cmsHANDLE it8Handle = cmsIT8Alloc(context);

// Set a property for the IT8 handle
cmsIT8SetPropertyStr(it8Handle, \"PropName\", \"PropValue\");

// Set the profile ID
cmsUInt8Number profileID[16];
memset(profileID, 0, sizeof(profileID));
cmsSetHeaderProfileID(profile, profileID);

// Get data from the IT8 handle
const char *it8Data = cmsIT8GetData(it8Handle, \"Patch\", \"Sample\");

// Duplicate profile sequence description
cmsSEQ *seq = cmsDupProfileSequenceDescription(NULL);

// Clean up
cmsCloseProfile(profile);
cmsDeleteContext(context);
cmsIT8Free(it8Handle);
cmsFreeProfileSequenceDescription(seq);

return 0;
}

const char* CMSEXPORT cmsIT8GetData(cmsHANDLE hIT8, const char* cPatch, const char* cSample)
{
cmsIT8* it8 = (cmsIT8*) hIT8;
int iField, iSet;
_cmsAssert(hIT8 != NULL);

iField = LocateSample(it8, cSample);
if (iField < 0) {
    return NULL;
}

iSet = LocatePatch(it8, cPatch);
if (iSet < 0) {
        return NULL;
}

return GetData(it8, iSet, iField);
}
----------------------
{\"thought\": \"
### Generate Driver that can cover the given branch condition
#### Analysis of the branch condition and call stack
- Target Function: int LocatePatch(cmsIT8* it8, const char* cPatch)
- Call Stack: The provided code shows that LocatePatch is called from within cmsIT8GetData.
- Controlling Branch: To execute the line iSet = LocatePatch(it8, cPatch), the preceding condition if (iField < 0) must evaluate to false.
- Root Cause: iField is the return value of LocateSample(it8, cSample). This function searches for a sample (a column) named cSample within the IT8 data structure. The original fuzzer creates an empty IT8 handle using cmsIT8Alloc but never populates it with any tables, columns, or data. As a result, LocateSample will never find the requested sample, will always return -1, and the if (iField < 0) branch will always be true, preventing LocatePatch from ever being called.
#### Strategy to Cover the Target Function
To ensure LocatePatch is called, we must construct the input in a way that satisfies the prerequisite condition:
1. Create an IT8 handle.
2. Populate it with valid IT8 data that defines at least one data column (a 'Sample') and one data row (a 'Patch'). A robust way to do this is to parse a memory buffer containing a valid IT8 file structure.
3. Call cmsIT8GetData with the names of the 'Sample' and 'Patch' that we know exist in the data.
4. This will cause LocateSample to succeed (returning iField >= 0), which in turn allows the program to proceed to call LocatePatch.
#### Output Result following the format:
\",
\"driver\": \"
#include <lcms2.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

// Fuzz driver for lcms that targets the LocatePatch function.
extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need a minimum amount of data to form a patch value.
    if (size == 0) {
        return 0;
    }

    // --- Step 1: Construct a valid in-memory IT8 file ---
    // This header defines the necessary structure: one column (sample) named \"MySample\"
    // and one row (patch) which we will name \"MyPatch\".
    const char* header = \"NUMBER_OF_FIELDS 1\n\"
                         \"BEGIN_DATA_FORMAT\n\"
                         \"MySample\n\"
                         \"END_DATA_FORMAT\n\"
                         \"NUMBER_OF_SETS 1\n\"
                         \"BEGIN_DATA\n\"
                         \"MyPatch\t\"; // The patch name, followed by a tab.

    // The fuzzer data will be used as the value for our single patch and sample.
    const char* footer = \"\nEND_DATA\n\";

    // --- Step 2: Allocate memory and combine the parts ---
    size_t header_len = strlen(header);
    size_t footer_len = strlen(footer);
    size_t total_size = header_len + size + footer_len;

    // Use a dynamically allocated buffer to hold the IT8 content.
    char* it8_content = (char*)malloc(total_size + 1);
    if (!it8_content) {
        return 0; // Out of memory
    }

    // Build the full IT8 string.
    memcpy(it8_content, header, header_len);
    memcpy(it8_content + header_len, data, size);
    memcpy(it8_content + header_len + size, footer, footer_len);
    it8_content[total_size] = '\0';

    // --- Step 3: Parse the IT8 data and call the target function ---
    cmsHANDLE it8Handle = cmsIT8Alloc(NULL);
    if (!it8Handle) {
        free(it8_content);
        return 0;
    }

    // Parse the IT8 data from our constructed memory buffer.
    // This function populates the internal tables of the IT8 handle.
    if (cmsIT8LoadFromMem(it8Handle, (const uint8_t*)it8_content, total_size)) {
        
        // With the handle now populated, call cmsIT8GetData.
        // 1. We look for the sample \"MySample\", which we defined in the header.
        //    This causes LocateSample() to return a valid index (iField >= 0).
        // 2. The branch condition `if (iField < 0)` is now FALSE.
        // 3. Execution proceeds, and LocatePatch() is called with \"MyPatch\".
        //    This successfully covers the target function.
        cmsIT8GetData(it8Handle, \"MyPatch\", \"MySample\");
    }

    // --- Step 4: Cleanup ---
    cmsIT8Free(it8Handle);
    free(it8_content);

    return 0;
}\"
}
";

pub fn get_sys_gen_template() -> &'static str {
    pub static TEMPLATE: OnceCell<String> = OnceCell::new();
    TEMPLATE.get_or_init(|| SYSTEM_GEN_TEMPLATE.to_string())
}

pub fn get_user_gen_template() -> &'static str {
    pub static GTEMPLATE: OnceCell<String> = OnceCell::new();
    GTEMPLATE.get_or_init(|| {
        let config = get_config();
        let template = USER_GEN_TEMPLATE.to_string();
        template.replace("{project}", &config.target)
    })
}

pub fn get_user_chat_template() -> String {
    let library_name = get_library_name();
    let deopt = Deopt::new(library_name).unwrap();
    let mut template = get_user_gen_template().to_string();
    if let Some(landmark) = deopt.get_library_landmark_corpus() {
        template.insert_str(0, &format!("The input data is: {landmark}\n\n\n."));
    }
    if let Some(init) = &deopt.config.spec {
        template.push_str(&format!("\nThe begining of the fuzz driver is: \n{init}"))
    }
    if let Some(disable_fmemopen) = &deopt.config.disable_fmemopen {
        if *disable_fmemopen {
            template = template.replace(
                "fmemopen((void *)data, size, \"rb\")",
                "fopen(\"input_file\", \"rb\")",
            );
        }
    }
    template
}
