use std::{
    io::{self, BufReader},
    path::PathBuf,
};

use clap::{Parser, Subcommand};
use eyre::Result;
use prompt_fuzz::agentgen::{
    analysis::{CoverageEvidenceQuery, LoadedTargetState},
    mcp::{serve_stdio_loop, TargetMcpBackend},
    verify::{verify_driver_source_with_mode, VerificationMode},
};

#[derive(Parser, Debug)]
#[command(
    name = "agentgen_tool",
    version,
    about = "AgentGen path-aware analysis & verification CLI and OpenCode MCP server"
)]
struct Cli {
    /// Repository root containing `data/` and `output/` (defaults to current working directory).
    #[arg(long, global = true)]
    project_root: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start a local stdio MCP server exposing AgentGen's path-aware analysis & verification tools to OpenCode.
    Mcp {
        /// Target library name (must match an entry under `data/` and `output/`).
        #[arg(long)]
        target: String,
        /// Enable the `verify_driver_usability` tool (compiles and runs candidate drivers in an isolated scratch dir).
        #[arg(long, default_value_t = false)]
        allow_verify: bool,
    },
    /// Paper Action: IdentifyBottleneckBranches — list ranked bottleneck candidates.
    IdentifyBottlenecks {
        /// Include historical covered and unknown targets.
        #[arg(long, default_value_t = false)]
        include_covered: bool,
        #[arg(long)]
        target: String,
        #[arg(long)]
        max_remaining_jumps: Option<u64>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Paper Action: FindNearestPath — retrieve pi_ref, Delta(d_ref, pi_b), and d_ref for a bottleneck.
    FindNearestPath {
        #[arg(long)]
        target: String,
        #[arg(long)]
        func_index: Option<usize>,
        #[arg(long)]
        query: Option<String>,
        /// Select the exact branch within a function with multiple frontiers.
        #[arg(long)]
        jump_id: Option<usize>,
        /// Select a typed switch arm (case/default) within the jump.
        #[arg(long)]
        arm_id: Option<u32>,
    },
    /// Inspect static callers, callees, dynamic coverage, and source snippet of an instrumented function.
    QueryCallContext {
        #[arg(long)]
        target: String,
        #[arg(long)]
        func_index: Option<usize>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = 15)]
        max_neighbors: usize,
    },
    /// List exported API gadgets with optional substring filter and coverage status.
    QueryApiGadgets {
        #[arg(long)]
        target: String,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = false)]
        only_uncovered: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Print overall coverage and bottleneck summary for the target.
    CoverageSummary {
        #[arg(long)]
        target: String,
    },
    /// Read static and dynamic evidence at a function, jump or source location.
    GetCoverageEvidence {
        #[arg(long)]
        target: String,
        #[arg(long)]
        func_index: Option<usize>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        jump_id: Option<usize>,
        /// Select a typed switch arm (case/default) within the jump.
        #[arg(long)]
        arm_id: Option<u32>,
        #[arg(long)]
        file_path: Option<String>,
        #[arg(long)]
        line: Option<u64>,
        #[arg(long)]
        col: Option<u64>,
        #[arg(long, allow_hyphen_values = true)]
        direction: Option<i64>,
    },
    /// Report protocol versions, capabilities and snapshot diagnostics.
    GetInstrumentationStatus {
        #[arg(long)]
        target: String,
    },
    /// Paper Action: VerifyDriverUsability — run staged compile/execute/fuzz/coverage verification on a driver file.
    VerifyDriver {
        #[arg(long)]
        target: String,
        /// Path to the candidate C/C++ fuzz driver file.
        #[arg(long)]
        driver_file: PathBuf,
        /// Verification depth; compile-only checks syntax/types and linking without execution.
        #[arg(long, value_enum, default_value = "full")]
        mode: VerificationMode,
        #[arg(long, default_value_t = false)]
        check_new_coverage: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(root) = &cli.project_root {
        std::env::set_current_dir(root)?;
    }

    match cli.command {
        Commands::Mcp {
            target,
            allow_verify,
        } => {
            let backend = TargetMcpBackend::new(target, allow_verify);
            let stdin = io::stdin();
            let stdout = io::stdout();
            serve_stdio_loop(BufReader::new(stdin.lock()), stdout.lock(), &backend)?;
        }
        Commands::IdentifyBottlenecks {
            include_covered,
            target,
            max_remaining_jumps,
            limit,
        } => {
            let state = LoadedTargetState::load(&target)?;
            let items = state.identify_bottlenecks_with_options(
                max_remaining_jumps,
                limit,
                include_covered,
            )?;
            println!("{}", serde_json::to_string_pretty(&items)?);
        }
        Commands::FindNearestPath {
            target,
            func_index,
            query,
            jump_id,
            arm_id,
        } => {
            let state = LoadedTargetState::load(&target)?;
            let ctx =
                state.find_nearest_path_for_arm(func_index, query.as_deref(), jump_id, arm_id)?;
            println!("{}", serde_json::to_string_pretty(&ctx)?);
        }
        Commands::QueryCallContext {
            target,
            func_index,
            query,
            max_neighbors,
        } => {
            let state = LoadedTargetState::load(&target)?;
            let ctx = state.query_call_context(func_index, query.as_deref(), max_neighbors)?;
            println!("{}", serde_json::to_string_pretty(&ctx)?);
        }
        Commands::QueryApiGadgets {
            target,
            filter,
            only_uncovered,
            limit,
        } => {
            let state = LoadedTargetState::load(&target)?;
            let apis = state.query_api_gadgets(filter.as_deref(), only_uncovered, limit);
            println!("{}", serde_json::to_string_pretty(&apis)?);
        }
        Commands::CoverageSummary { target } => {
            let state = LoadedTargetState::load(&target)?;
            let summary = state.coverage_summary();
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::GetCoverageEvidence {
            target,
            func_index,
            query,
            jump_id,
            arm_id,
            file_path,
            line,
            col,
            direction,
        } => {
            let state = LoadedTargetState::load(&target)?;
            let evidence = state.get_coverage_evidence(&CoverageEvidenceQuery {
                func_index,
                query,
                jump_id,
                arm_id,
                file_path,
                line,
                col,
                direction,
            })?;
            println!("{}", serde_json::to_string_pretty(&evidence)?);
        }
        Commands::GetInstrumentationStatus { target } => {
            let state = LoadedTargetState::load(&target)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&state.get_instrumentation_status())?
            );
        }
        Commands::VerifyDriver {
            target,
            driver_file,
            check_new_coverage,
            mode,
        } => {
            let code = std::fs::read_to_string(&driver_file)?;
            let report = verify_driver_source_with_mode(&target, &code, check_new_coverage, mode)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli_keeps_full_default_and_accepts_compile_only() {
        for (extra, expected) in [
            (vec![], VerificationMode::Full),
            (
                vec!["--mode", "compile-only"],
                VerificationMode::CompileOnly,
            ),
            (vec!["--mode", "full"], VerificationMode::Full),
        ] {
            let mut args = vec![
                "agentgen_tool",
                "verify-driver",
                "--target",
                "fixture",
                "--driver-file",
                "candidate.cc",
            ];
            args.extend(extra);
            let cli = Cli::try_parse_from(args).unwrap();
            let Commands::VerifyDriver { mode, .. } = cli.command else {
                panic!("wrong command")
            };
            assert_eq!(mode, expected);
        }
    }
}
