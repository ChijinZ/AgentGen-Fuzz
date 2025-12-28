use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::Parser;
use eyre::Result;
use serde::Serialize;

use prompt_fuzz::deopt::{self, Deopt};
use prompt_fuzz::execution::Executor;

/// Command-line configuration for exporting merged coverage info
#[derive(Parser, Debug)]
#[command(
    author = "Anonymous",
    name = "profdata_coverage_export",
    version,
    about = "Merge .profdata files under a directory and export covered lines & functions as JSON",
    long_about = None
)]
struct Config {
    /// The target project you decide to analyze. Same as other binaries, e.g. \"cJSON\"
    #[arg(short, long)]
    pub project: String,

    /// Root directory to recursively search for .profdata files
    #[arg(short, long)]
    pub input_dir: PathBuf,

    /// Path to save JSON coverage report
    #[arg(short, long)]
    pub output: PathBuf,
}

#[derive(Debug, Serialize)]
struct LineCoverage {
    file: String,
    line: u64,
    count: u64,
}

#[derive(Debug, Serialize)]
struct FunctionCoverage {
    name: String,
    count: u64,
}

#[derive(Debug, Serialize)]
struct CoverageReport {
    /// Number of individual .profdata files merged
    total_profdata_files: usize,
    /// Path of the merged .profdata file used for analysis
    merged_profdata: String,
    /// Number of covered source lines (LH in LCOV)
    covered_lines_count: u64,
    /// Total number of instrumented source lines (LF in LCOV)
    total_lines_count: u64,
    /// Number of covered functions (FNH in LCOV)
    covered_functions_count: u64,
    /// Total number of functions (FNF in LCOV)
    total_functions_count: u64,
    /// All covered source lines (file + line + execution count > 0)
    covered_lines: Vec<LineCoverage>,
    /// All covered functions (signature + execution count > 0)
    covered_functions: Vec<FunctionCoverage>,
}

fn main() -> Result<()> {
    let cfg = Config::parse();

    // Initialize Deopt / Executor similar to other binaries
    let deopt = Deopt::new(cfg.project)?;
    let executor = Executor::new(&deopt)?;

    // 1) Collect all .profdata files under input_dir (recursively)
    let prof_files = collect_profdata_files(&cfg.input_dir)?;
    if prof_files.is_empty() {
        eprintln!(
            "No .profdata files found under {:?}, nothing to export.",
            cfg.input_dir
        );
        return Ok(());
    }

    // 2) Merge them into a single profdata, similar to `compute_library_coverage_from_seeds`
    //    All intermediate artifacts are written under /tmp to avoid touching existing
    //    project directories.
    let mut merged_profdata: PathBuf = std::env::temp_dir();
    merged_profdata.push("profdata_coverage_export");
    merged_profdata.push(&deopt.project_name);
    fs::create_dir_all(&merged_profdata)?;
    merged_profdata.push("merged_from_dir.profdata");
    Executor::merge_profdata(&prof_files, &merged_profdata)?;

    // 3) Use llvm-cov to export lcov-style coverage for the library under test
    let cov_lib = deopt::utils::get_cov_lib_path(&executor.deopt, true);
    let lcov_output = export_lcov(&merged_profdata, &cov_lib)?;

    // 4) Parse lcov to get covered lines (file:line) and covered functions (signature),
    //    as well as global coverage statistics.
    let (line_counts, func_counts) = parse_lcov_lines_and_functions(&lcov_output);
    let (covered_lines_count, total_lines_count, covered_functions_count, total_functions_count) =
        extract_coverage_totals(&lcov_output);

    // 5) Build JSON report
    let mut covered_lines: Vec<LineCoverage> = line_counts
        .into_iter()
        .map(|((file, line), count)| LineCoverage { file, line, count })
        .collect();
    covered_lines.sort_by(|a, b| match a.file.cmp(&b.file) {
        std::cmp::Ordering::Equal => a.line.cmp(&b.line),
        other => other,
    });

    let mut covered_functions: Vec<FunctionCoverage> = func_counts
        .into_iter()
        .map(|(name, count)| FunctionCoverage { name, count })
        .collect();
    covered_functions.sort_by(|a, b| a.name.cmp(&b.name));

    let report = CoverageReport {
        total_profdata_files: prof_files.len(),
        merged_profdata: merged_profdata.to_string_lossy().to_string(),
        covered_lines_count,
        total_lines_count,
        covered_functions_count,
        total_functions_count,
        covered_lines,
        covered_functions,
    };

    // Ensure parent dir exists
    if let Some(parent) = cfg.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let json = serde_json::to_string_pretty(&report)?;
    fs::write(&cfg.output, json)?;
    println!(
        "Coverage report with merged .profdata ({} files) written to {:?}",
        report.total_profdata_files, cfg.output
    );

    Ok(())
}

/// Recursively collect all `.profdata` files under the given directory.
fn collect_profdata_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext == "profdata")
                .unwrap_or(false)
            {
                result.push(path);
            }
        }
    }

    Ok(result)
}

/// Run `llvm-cov export` in lcov format for the given merged profdata file.
fn export_lcov(merged_profdata: &Path, cov_lib: &Path) -> Result<String> {
    let output = Command::new("llvm-cov")
        .arg("export")
        .arg(cov_lib)
        .arg("--skip-expansions")
        .arg(format!(
            "--instr-profile={}",
            merged_profdata.to_string_lossy()
        ))
        .arg("-format=lcov")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;

    if !output.status.success() {
        eyre::bail!(
            "failed to collect lcov coverage from {:?}: {}",
            merged_profdata,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Parse lcov text to:
///   - per-line execution counts for each `SF:` file (DA records with count > 0)
///   - per-function execution counts (FNDA records with count > 0)
fn parse_lcov_lines_and_functions(
    lcov: &str,
) -> (
    HashMap<(String, u64), u64>,
    HashMap<String, u64>,
) {
    let mut current_file: Option<String> = None;
    let mut line_counts: HashMap<(String, u64), u64> = HashMap::new();
    let mut func_counts: HashMap<String, u64> = HashMap::new();

    for raw_line in lcov.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("SF:") {
            current_file = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("DA:") {
            // DA:<line>,<count>[,checksum]
            if let Some(ref file) = current_file {
                let mut parts = rest.split(',');
                let line_no_str = parts.next().unwrap_or_default().trim();
                let count_str = parts.next().unwrap_or_default().trim();

                if let (Ok(line_no), Ok(count)) =
                    (line_no_str.parse::<u64>(), count_str.parse::<u64>())
                {
                    if count > 0 {
                        let key = (file.clone(), line_no);
                        *line_counts.entry(key).or_insert(0) += count;
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("FNDA:") {
            // FNDA:<count>,<name>
            let mut parts = rest.split(',');
            let count_str = parts.next().unwrap_or_default().trim();
            let name = parts.next().unwrap_or_default().trim();

            if let Ok(count) = count_str.parse::<u64>() {
                if count > 0 && !name.is_empty() {
                    *func_counts.entry(name.to_string()).or_insert(0) += count;
                }
            }
        }
    }

    (line_counts, func_counts)
}

/// Extract global coverage totals from LCOV:
///   - LH / LF: covered / total lines
///   - FNH / FNF: covered / total functions
fn extract_coverage_totals(lcov: &str) -> (u64, u64, u64, u64) {
    let mut covered_lines: u64 = 0;
    let mut total_lines: u64 = 0;
    let mut covered_funcs: u64 = 0;
    let mut total_funcs: u64 = 0;

    for raw_line in lcov.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("LH:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                covered_lines += v;
            }
        } else if let Some(rest) = line.strip_prefix("LF:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                total_lines += v;
            }
        } else if let Some(rest) = line.strip_prefix("FNH:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                covered_funcs += v;
            }
        } else if let Some(rest) = line.strip_prefix("FNF:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                total_funcs += v;
            }
        }
    }

    (covered_lines, total_lines, covered_funcs, total_funcs)
}


