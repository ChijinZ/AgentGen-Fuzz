use eyre::Result;
use prompt_fuzz::{
    config::{self},
    execution::logger::{get_driver_check_history, init_driver_check_history},
    fuzzer::Fuzzer,
    init_logger,
};

fn main() -> Result<()> {
    // Initialize config and logger
    config::init_llm_env()?; // Initialize based on PROVIDER env var
    config::parse_config()?;
    init_logger()?;

    // Disable callgraph usage for this statistics run to avoid requiring callgraph.dot
    std::env::set_var("PROMPTFUZZ_DISABLE_CALLGRAPH", "1");

    // Initialize global driver check history for tracking
    init_driver_check_history();

    // Require env var to limit total number of generated/checked drivers:
    // PROMPTFUZZ_DRIVER_MAX_CHECKS=<usize>
    let max_checks_raw = std::env::var("PROMPTFUZZ_DRIVER_MAX_CHECKS").map_err(|_| {
        eyre::eyre!("PROMPTFUZZ_DRIVER_MAX_CHECKS is not set; please set it to a positive integer")
    })?;
    let max_checks: usize = max_checks_raw.parse().map_err(|_| {
        eyre::eyre!(
            "PROMPTFUZZ_DRIVER_MAX_CHECKS must be a positive integer, got: {}",
            max_checks_raw
        )
    })?;
    if max_checks == 0 {
        return Err(eyre::eyre!(
            "PROMPTFUZZ_DRIVER_MAX_CHECKS must be > 0, got 0"
        ));
    }

    // Run the fuzzing loop to let PromptFuzz generate drivers with limit
    let mut fuzzer = Fuzzer::new()?;
    log::info!(
        "Using PROMPTFUZZ_DRIVER_MAX_CHECKS = {}, limiting total driver checks",
        max_checks
    );
    fuzzer.fuzz_loop_with_driver_limit(max_checks)?;

    // Summarize driver generation/check results using DriverCheckCategory statistics.
    // Note: CoverageNotIncreasedError is intentionally omitted as requested.
    let history = get_driver_check_history();
    let stats = history.statistics;

    log::info!("========== Fuzzer Driver Generation Summary ==========");
    log::info!("Total checks: {}", stats.total);
    log::info!("Success: {}", stats.success);
    log::info!("Syntax errors: {}", stats.syntax_error);
    log::info!("Link errors: {}", stats.link_error);
    log::info!("Execution errors: {}", stats.execution_error);
    log::info!("Fuzz errors: {}", stats.fuzz_error);
    log::info!(
        "Coverage collection errors: {}",
        stats.coverage_collection_error
    );
    log::info!("======================================================");

    Ok(())
}
