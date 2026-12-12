use prompt_fuzz::dynamic_analysis_helper::{DynamicInfoForAnalysis, StaticInfoFromInstrumentation};
use prompt_fuzz::execution::logger::{DriverCheckCategory, DriverCheckRecord};
use prompt_fuzz::execution::{logger::DriverCheckHistory, process::wait_with_output_timeout};
use prompt_fuzz::feedback::clang_coverage::CodeCoverage;
use prompt_fuzz::refiner::state::LockAccess;
use prompt_fuzz::{
    config,
    deopt::Deopt,
    dynamic_analysis_helper::{MinBinaryHeap, MyInstrumentationMonitor},
    execution::Executor,
    feedback::observer::Observer,
    refiner::{
        error::{read_records, TaskBatch, TASKS},
        generation::*,
        reporting::*,
        state::{atomic_write, scan_next_seed_id, Checkpoint},
    },
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::{
    process::{Command, Stdio},
    time::Duration,
};

fn monitor_fixture(root: &Path) -> MyInstrumentationMonitor {
    serde_json::from_value(serde_json::json!({
        "project_name": "fixture", "misc_dir": root, "shm_tmp_dir": root.join("legacy_foreign_shm"),
        "static_info": StaticInfoFromInstrumentation::default(), "dynamic_info": DynamicInfoForAnalysis::default()
    })).unwrap()
}

fn fixture_files(misc: &Path, stage: &str) {
    let mut progress = Progress {
        baseline_kind: "fresh_cumulative".into(),
        ..Default::default()
    };
    for (name, count) in [("before_refine", 3), ("after_api", 6), ("after_refine", 9)] {
        progress.record(
            name,
            CoverageSnapshot::from_result(&Ok(Some(coverage_fixture()))),
            count,
            20,
        );
    }
    progress.timings.insert("initial_driver_read".into(), 17);
    for name in Checkpoint::required_files(stage) {
        let path = misc.join(name);
        let bytes = match name {
            "introspector_all_functions.json" => br#"{"functions":[]}"#.to_vec(),
            PROGRESS => serde_json::to_vec(&progress).unwrap(),
            HISTORY | API_HISTORY => serde_json::to_vec(&DriverCheckHistory::new()).unwrap(),
            SUMMARY => {
                serde_json::to_vec(&progress.summary("same_run", None, vec![]).unwrap()).unwrap()
            }
            "observer_final.json" => serde_json::to_vec(&Observer::new(&Deopt::default())).unwrap(),
            _ => b"[]".to_vec(),
        };
        atomic_write(&path, &bytes).unwrap();
    }
}

fn coverage_fixture() -> CodeCoverage {
    let zero = serde_json::json!({"count": 0, "covered": 0, "percent": 0.0});
    serde_json::from_value(serde_json::json!({"data": [{"functions": [], "totals": {"branches": zero, "functions": zero, "lines": zero, "regions": zero}}]})).unwrap()
}

#[test]
fn test_generate_drivers_empty_input() {
    // No target build, provider, logger, or runtime is required for empty inputs.
    let root = tempfile::tempdir().unwrap();
    let mut deopt = Deopt::default();
    let executor = Executor::default();
    let mut observer = Observer::new(&deopt);
    let monitor = monitor_fixture(root.path());
    let mut log_file = tempfile::tempfile().unwrap();
    assert!(generate_drivers_from_uncovered_apis(
        Vec::new(),
        &mut deopt,
        &monitor,
        &executor,
        &mut observer,
        &mut log_file
    )
    .unwrap()
    .is_empty());
    assert!(generate_drivers_from_bottlenecks(
        &mut MinBinaryHeap::new(),
        &mut deopt,
        &monitor,
        &executor,
        &mut observer,
        &mut log_file
    )
    .unwrap()
    .is_empty());
}

#[test]
fn test_safe_shared_state_atomic_updates() {
    let state = Arc::new(RwLock::new((0usize, Vec::new())));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                for _ in 0..100 {
                    state.with_mut(|(next, queue)| {
                        queue.push(*next);
                        *next += 1;
                    });
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    state.with_read(|(next, queue)| {
        assert_eq!(*next, 1600);
        assert_eq!(queue, &(0..1600).collect::<Vec<_>>());
    });
}

#[tokio::test]
async fn test_each_task_has_one_terminal_state() {
    let root = tempfile::tempdir().unwrap();
    let mut tasks = TaskBatch::open(root.path(), "test", "fixture").unwrap();
    tasks
        .spawn("produced".into(), async { Ok(Some(42)) })
        .unwrap();
    tasks.spawn("empty".into(), async { Ok(None) }).unwrap();
    tasks
        .spawn("failed".into(), async {
            Err(eyre::eyre!("original IO cause"))
        })
        .unwrap();
    tasks
        .spawn("panicked".into(), async {
            panic!("original panic cause");
            #[allow(unreachable_code)]
            Ok(None)
        })
        .unwrap();
    let task = tasks
        .spawn("cancelled".into(), async {
            std::future::pending::<()>().await;
            Ok(None)
        })
        .unwrap();
    task.abort();
    let values = tasks.finish().await.unwrap();
    let records = read_records(&root.path().join(TASKS)).unwrap();
    assert_eq!(values, vec![42]);
    assert_eq!(records.len(), 5);
    assert_eq!(records.iter().filter(|r| r.state == "Failed").count(), 2);
    assert_eq!(records.iter().filter(|r| r.state == "Cancelled").count(), 1);
    assert!(records.iter().any(|r| r
        .error
        .as_deref()
        .is_some_and(|e| e.contains("original IO cause"))));
    assert!(records.iter().any(|r| r
        .error
        .as_deref()
        .is_some_and(|e| e.contains("original panic cause"))));
}

#[test]
fn test_check_events_do_not_double_count_checks() {
    let mut history = DriverCheckHistory::new();
    for category in [
        DriverCheckCategory::Success,
        DriverCheckCategory::CoverageNotIncreasedError,
    ] {
        history.add_record(DriverCheckRecord {
            program_id: 9,
            category,
            error_message: None,
            timestamp: "fixture".into(),
        });
    }
    assert_eq!(history.records.len(), 2);
    assert_eq!(history.terminal_checks.len(), 1);
    assert_eq!(history.statistics.total, 1);
    assert_eq!(history.statistics.success, 0);
    assert_eq!(history.statistics.coverage_not_increased_error, 1);
}

#[test]
fn test_coverage_missing_failure_and_measured_zero_are_distinct() {
    let zero = CoverageSnapshot::from_result(&Ok(Some(coverage_fixture())));
    assert_eq!(zero.status, "measured");
    assert_eq!(zero.lines, Some(0));
    let missing = CoverageSnapshot::from_result(&Ok(None));
    assert_eq!(missing.status, "missing");
    assert_eq!(missing.lines, None);
    let failed = CoverageSnapshot::from_result(&Err(eyre::eyre!("llvm-profdata failed")));
    assert_eq!(failed.status, "failed");
    assert!(failed.reason.unwrap().contains("llvm-profdata failed"));
    assert_eq!(failed.lines, None);
}

#[test]
fn test_checkpoint_is_atomic_and_resume_reserves_orphaned_ids() {
    let root = tempfile::tempdir().unwrap();
    let misc = root.path().join("misc");
    std::fs::create_dir_all(&misc).unwrap();
    let deopt = Deopt {
        seed_id: 100,
        ..Deopt::default()
    };
    let monitor = monitor_fixture(&misc);
    let observer = Observer::new(&deopt);
    let config = serde_json::json!({"target": "fixture"});
    fixture_files(&misc, "initial");
    Checkpoint::publish(
        &misc,
        "fixture_run",
        "initial",
        &config,
        &deopt,
        &monitor,
        &observer,
    )
    .unwrap();
    let manifest_bytes = std::fs::read(misc.join("refiner_checkpoint.json")).unwrap();
    // Simulate interruption after a program write but before publishing a stage.
    let seeds = root.path().join("succ_seeds");
    std::fs::create_dir(&seeds).unwrap();
    let orphan = seeds.join("id_000129.cc");
    std::fs::write(&orphan, "historical program").unwrap();
    assert!(Checkpoint::publish(
        &misc,
        "fixture_run",
        "api_generated",
        &config,
        &deopt,
        &monitor,
        &observer,
    )
    .is_err());
    assert_eq!(
        std::fs::read(misc.join("refiner_checkpoint.json")).unwrap(),
        manifest_bytes
    );
    let checkpoint = Checkpoint::load(&misc, &config).unwrap().unwrap();
    assert_eq!(checkpoint.stage, "initial");
    let (mut resumed, _, _) = checkpoint.restore(&misc).unwrap();
    resumed.seed_id = scan_next_seed_id(root.path(), resumed.seed_id).unwrap();
    assert_eq!(resumed.inc_seed_id(), 130);
    assert_eq!(
        std::fs::read_to_string(orphan).unwrap(),
        "historical program"
    );
    assert!(Checkpoint::load(&misc, &serde_json::json!({"target": "changed"})).is_err());
    std::fs::write(misc.join(&checkpoint.artifacts["observer"].path), "corrupt").unwrap();
    assert!(Checkpoint::load(&misc, &config)
        .unwrap_err()
        .to_string()
        .contains("corrupt"));
}

#[test]
fn test_disk_scanning_reserves_work_and_error_programs() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work/id_000500");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(root.path().join("error/syntax")).unwrap();
    std::fs::write(root.path().join("error/syntax/id_000700.c"), "bad program").unwrap();
    assert_eq!(scan_next_seed_id(root.path(), 2).unwrap(), 701);
    assert_eq!(scan_next_seed_id(root.path(), 900).unwrap(), 900);
}

#[test]
fn test_instrumentation_directory_ownership_and_legacy_loading() {
    let root = tempfile::tempdir().unwrap();
    let mut first = monitor_fixture(root.path());
    let mut second = monitor_fixture(root.path());
    first.isolate_shm_in(root.path()).unwrap();
    second.isolate_shm_in(root.path()).unwrap();
    let first_dir = first.shm_tmp_dir.clone();
    let second_dir = second.shm_tmp_dir.clone();
    assert_ne!(first_dir, second_dir);
    std::fs::write(second_dir.join("keep"), "owned by second").unwrap();
    let snapshot = root.path().join("monitor.json");
    first.try_save_to_file(&snapshot).unwrap();
    let loaded = MyInstrumentationMonitor::try_load_from_file(&snapshot).unwrap();
    drop(loaded); // Deserialization must never claim ownership of the saved path.
    assert!(first_dir.exists());
    drop(first);
    assert!(!first_dir.exists());
    assert_eq!(
        std::fs::read_to_string(second_dir.join("keep")).unwrap(),
        "owned by second"
    );
    drop(second);
    assert!(!second_dir.exists());
}

#[test]
fn test_observer_json_yaml_and_legacy_snapshot_paths() {
    let root = tempfile::tempdir().unwrap();
    let observer = Observer::new(&Deopt::default());
    let json_path = root.path().join("observer_final.json");
    observer.save_to_path(&json_path).unwrap();
    serde_json::from_slice::<serde_json::Value>(&std::fs::read(&json_path).unwrap()).unwrap();
    assert!(Observer::load_from_path(&json_path)
        .unwrap()
        .get_global_branches()
        .is_empty());
    std::fs::write(&json_path, serde_yaml::to_string(&observer).unwrap()).unwrap();
    Observer::load_from_path(&json_path).unwrap();
    assert_eq!(Observer::find_snapshot(root.path()).unwrap(), json_path);
    std::fs::write(&json_path, "").unwrap();
    assert!(Observer::load_from_path(&json_path)
        .err()
        .unwrap()
        .to_string()
        .contains("empty"));
    std::fs::write(&json_path, "invalid: [").unwrap();
    assert!(Observer::load_from_path(&json_path)
        .err()
        .unwrap()
        .to_string()
        .contains("parse"));
    std::fs::remove_file(&json_path).unwrap();
    assert!(Observer::find_snapshot(root.path()).is_none());
    let yaml_path = root.path().join("observer.yaml");
    observer.save_to_path(&yaml_path).unwrap();
    assert_eq!(Observer::find_snapshot(root.path()).unwrap(), yaml_path);
}

#[test]
fn test_unique_branch_query_preserves_both_configuration_values() {
    use clap::Parser;
    let config = config::CONFIG_INSTANCE.get_or_init(|| {
        RwLock::new(config::Config::try_parse_from(["refiner", "fixture"]).unwrap())
    });
    let mut observer = Observer::new(&Deopt::default());
    for value in [false, true] {
        config.write().unwrap().exponent_branch = value;
        observer.has_unique_branch(&coverage_fixture());
        assert_eq!(config.read().unwrap().exponent_branch, value);
    }
}

#[test]
fn test_process_drains_large_output_and_preserves_nonzero_exit() {
    let child = Command::new("/bin/sh").arg("-c").arg("head -c 2097152 /dev/zero; head -c 2097152 /dev/zero >&2; echo original_failure >&2; exit 7").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let result = wait_with_output_timeout(child, Duration::from_secs(10)).unwrap();
    assert!(!result.timed_out);
    assert_eq!(result.output.status.code(), Some(7));
    assert!(!result.output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.output.stderr).contains("original_failure"));
}

#[test]
fn test_process_timeout_reaps_child() {
    let child = Command::new("/bin/sleep")
        .arg("30")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let result = wait_with_output_timeout(child, Duration::from_millis(50)).unwrap();
    assert!(result.timed_out);
    let mut status = 0;
    // ECHILD proves that wait() already reaped this exact PID.
    assert_eq!(
        unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[test]
fn test_atomic_write_propagates_failure() {
    let root = tempfile::tempdir().unwrap();
    let blocked = root.path().join("file");
    std::fs::write(&blocked, "original").unwrap();
    assert!(atomic_write(&blocked.join("child"), b"new").is_err());
    assert_eq!(std::fs::read_to_string(blocked).unwrap(), "original");
}

#[test]
fn test_process_output_reader_handles_inherited_pipe() {
    let root = tempfile::tempdir().unwrap();
    let pid_file = root.path().join("descendant.pid");
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("sleep 30 & echo $! > \"$1\"; echo finished; exit 0")
        .arg("fixture")
        .arg(&pid_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
    let start = std::time::Instant::now();
    let result = wait_with_output_timeout(cmd.spawn().unwrap(), Duration::from_secs(3)).unwrap();
    assert!(result.output.status.success());
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&result.output.stdout).contains("finished"));
}

#[test]
fn test_output_lock_excludes_another_writer_and_releases_on_drop() {
    let root = tempfile::tempdir().unwrap();
    let first = prompt_fuzz::refiner::state::lock_output(root.path()).unwrap();
    assert!(prompt_fuzz::refiner::state::lock_output(root.path()).is_err());
    drop(first);
    prompt_fuzz::refiner::state::lock_output(root.path()).unwrap();
}

#[test]
fn test_resume_preserves_completed_stage_when_republishing() {
    let root = tempfile::tempdir().unwrap();
    let deopt = Deopt::default();
    let monitor = monitor_fixture(root.path());
    let observer = Observer::new(&deopt);
    let config = serde_json::json!({});
    fixture_files(root.path(), "api_collected");
    Checkpoint::publish(
        root.path(),
        "same_run",
        "api_collected",
        &config,
        &deopt,
        &monitor,
        &observer,
    )
    .unwrap();
    let checkpoint = Checkpoint::publish(
        root.path(),
        "same_run",
        "api_generated",
        &config,
        &deopt,
        &monitor,
        &observer,
    )
    .unwrap();
    assert_eq!(checkpoint.stage, "api_collected");
    assert!(checkpoint.has_completed("api_collected"));
    assert!(!checkpoint.has_completed("refined_collected"));
}

#[test]
fn test_agentgen_coverage_summary_marks_missing_snapshots() {
    let state = prompt_fuzz::agentgen::analysis::LoadedTargetState {
        deopt: Deopt::default(),
        misc_dir: PathBuf::new(),
        monitor: None,
        bottlenecks: Vec::new(),
        observer: None,
    };
    let summary = state.coverage_summary();
    assert_eq!(summary.observer_snapshot_status, "missing");
    assert_eq!(summary.monitor_snapshot_status, "missing");
    assert_eq!(summary.observer_covered_branches, 0); // Legacy key stays readable.
}

#[tokio::test]
async fn abandoned_submissions_survive_restore_and_retry() -> eyre::Result<()> {
    use prompt_fuzz::refiner::error::recover_pending;
    let dir = tempfile::tempdir()?;
    let misc = dir.path();
    fixture_files(misc, "initial");
    let deopt = Deopt::default();
    let cp = Checkpoint::publish(
        misc,
        "same_run",
        "initial",
        &serde_json::json!({}),
        &deopt,
        &monitor_fixture(misc),
        &Observer::new(&deopt),
    )?;
    let path = misc.join(TASKS);
    let mut batch = TaskBatch::<usize>::open(misc, "same_run", "first")?;
    batch.spawn("request".into(), std::future::pending())?;
    drop(batch);
    cp.restore_outputs(misc)?;
    assert_eq!(read_records(&path)?[0].state, "Pending");
    recover_pending(&path, "same_run")?;
    recover_pending(&path, "same_run")?;
    let mut retry = TaskBatch::open(misc, "same_run", "retry")?;
    retry.spawn("request".into(), async { Ok(Some(1)) })?;
    assert_eq!(retry.finish().await?, [1]);
    let mut records = read_records(&path)?;
    assert_eq!(records[0].state, "Cancelled");
    assert_eq!(records[1].submission, 2);
    let progress: Progress = serde_json::from_slice(&std::fs::read(misc.join(PROGRESS))?)?;
    let summary = progress.summary("same_run", Some("initial"), records.clone())?;
    assert_eq!(summary["tasks"]["submitted"], 2);
    assert_eq!(summary["run_status"], "partial");
    records.remove(0);
    assert!(progress.summary("same_run", None, records).is_err());
    Ok(())
}

#[test]
fn resume_matches_uninterrupted_progress_and_preserves_nonempty_state() -> eyre::Result<()> {
    use prompt_fuzz::program::{serde::Serialize, Program};
    use std::fs;
    let root = tempfile::tempdir()?;
    let misc = root.path().join("misc");
    let config = serde_json::json!({"fixture":true});
    let mut deopt = Deopt {
        seed_id: 8,
        ..Default::default()
    };
    let mut program = Program::new("int example() { return 42; }");
    program.id = 7;
    let source = root.path().join("succ_seeds/id_000007.cc");
    let profile = root.path().join("work/id_000007/default.profdata");
    atomic_write(&source, program.serialize().as_bytes())?;
    atomic_write(&profile, b"original profile")?;
    deopt.seed_queue.push_back(program);
    let mut mon = monitor_fixture(&misc);
    mon.known_driver_fingerprints.insert(1234);
    mon.dynamic_info
        .lock()
        .unwrap()
        .traces_for_function
        .insert(2, Default::default());
    let mut obs = serde_json::to_value(Observer::new(&deopt))?;
    obs["branches"]["branches"]["demo"] =
        serde_json::json!({"branches":[{"branch":[1,2,3,4,0,0,0,0],"bucket":1}]});
    let obs: Observer = serde_json::from_value(obs)?;
    fixture_files(&misc, "api_collected");
    let mut progress: Progress = serde_json::from_slice(&fs::read(misc.join(PROGRESS))?)?;
    progress.program_ids.insert(7);
    progress.snapshots.remove("after_refine");
    progress.observer_counts.remove("after_refine");
    atomic_write(&misc.join(PROGRESS), &serde_json::to_vec(&progress)?)?;
    let mut history = DriverCheckHistory::new();
    history.add_record(DriverCheckRecord {
        program_id: 7,
        category: DriverCheckCategory::Success,
        error_message: None,
        timestamp: "original".into(),
    });
    for file in [HISTORY, API_HISTORY] {
        atomic_write(&misc.join(file), &serde_json::to_vec(&history)?)?;
    }
    Checkpoint::publish(
        &misc,
        "same_run",
        "api_collected",
        &config,
        &deopt,
        &mon,
        &obs,
    )?;
    for file in [PROGRESS, HISTORY, API_HISTORY] {
        fs::write(misc.join(file), "interrupted write")?;
    }
    fs::remove_file(&source)?;
    fs::write(&profile, b"overwritten")?;
    let saved = Checkpoint::load(&misc, &config)?.unwrap();
    saved.restore_outputs(&misc)?;
    let (restored, mon, obs) = saved.restore(&misc)?;
    assert_eq!(restored.seed_queue[0].id, 7);
    assert!(mon.known_driver_fingerprints.contains(&1234));
    assert!(mon
        .dynamic_info
        .lock()
        .unwrap()
        .traces_for_function
        .contains_key(&2));
    assert_eq!(obs.get_global_branches().compute_branch_coverage(), (1, 1));
    assert_eq!(fs::read(&profile)?, b"original profile");
    assert_eq!(Program::load_from_path(&source)?.id, 7);
    for file in [HISTORY, API_HISTORY] {
        let history: DriverCheckHistory = serde_json::from_slice(&fs::read(misc.join(file))?)?;
        assert_eq!(history.statistics.total, 1);
    }
    let mut resumed: Progress = serde_json::from_slice(&fs::read(misc.join(PROGRESS))?)?;
    for run in [&mut resumed, &mut progress] {
        run.record(
            "after_refine",
            CoverageSnapshot::from_result(&Ok(Some(coverage_fixture()))),
            11,
            20,
        );
    }
    let expected = progress.summary("same_run", None, vec![])?;
    let summary = resumed.summary("same_run", Some(&saved.stage), vec![])?;
    for key in [
        "coverage",
        "coverage_snapshots",
        "timings_secs",
        "CodeCoverage",
    ] {
        assert_eq!(summary[key], expected[key]);
    }
    assert_eq!(summary["coverage"]["covered_before_refine"], 3);
    assert_eq!(summary["timings_secs"]["initial_driver_read"], 17);
    fixture_files(&misc, "complete");
    atomic_write(&misc.join(PROGRESS), &serde_json::to_vec(&resumed)?)?;
    atomic_write(&misc.join(SUMMARY), &serde_json::to_vec_pretty(&summary)?)?;
    Checkpoint::publish(
        &misc, "same_run", "complete", &config, &restored, &mon, &obs,
    )?;
    let original = fs::read(misc.join(SUMMARY))?;
    let manifest = fs::read(misc.join("refiner_checkpoint.json"))?;
    fs::remove_file(misc.join(SUMMARY))?;
    for _ in 0..2 {
        let saved = Checkpoint::load(&misc, &config)?.unwrap();
        saved.restore_outputs(&misc)?;
        assert_eq!(fs::read(misc.join(SUMMARY))?, original);
        assert_eq!(fs::read(misc.join("refiner_checkpoint.json"))?, manifest);
    }
    let blob = fs::read_dir(misc.join("checkpoints/blobs"))?
        .next()
        .unwrap()?
        .path();
    fs::write(blob, b"broken")?;
    assert!(Checkpoint::load(&misc, &config).is_err());
    Ok(())
}

#[test]
fn missing_stage_files_and_unknown_stages_are_rejected() -> eyre::Result<()> {
    let root = tempfile::tempdir()?;
    let misc = root.path();
    fixture_files(misc, "complete");
    let deopt = Deopt::default();
    let mon = monitor_fixture(misc);
    let obs = Observer::new(&deopt);
    let config = serde_json::json!({});
    Checkpoint::publish(misc, "same_run", "complete", &config, &deopt, &mon, &obs)?;
    let manifest = misc.join("refiner_checkpoint.json");
    let valid: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest)?)?;
    for file in Checkpoint::required_files("complete").chain(["program_files.json"]) {
        let mut broken = valid.clone();
        broken["artifacts"].as_object_mut().unwrap().remove(file);
        atomic_write(&manifest, &serde_json::to_vec(&broken)?)?;
        assert!(Checkpoint::load(misc, &config).is_err(), "missing {file}");
    }
    let mut broken = valid;
    broken["stage"] = "unknown".into();
    atomic_write(&manifest, &serde_json::to_vec(&broken)?)?;
    assert!(Checkpoint::load(misc, &config).is_err());
    Ok(())
}

#[test]
fn failure_status_preserves_error_and_panic() -> eyre::Result<()> {
    use prompt_fuzz::refiner::pipeline::run_with_status;
    let root = tempfile::tempdir()?;
    for panic in [false, true] {
        let result = run_with_status(root.path(), "fixture", false, || {
            if panic {
                panic!("fixture error");
            }
            eyre::bail!("fixture error")
        });
        assert!(result.is_err());
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.path().join(SUMMARY))?)?;
        assert_eq!(report["run_status"], "failed");
        assert!(report["error"].as_str().unwrap().contains("fixture error"));
    }
    Ok(())
}

#[test]
fn malformed_cached_input_is_distinct_from_empty() -> eyre::Result<()> {
    use prompt_fuzz::dynamic_analysis_helper::OSSFuzzIntrospector;
    let root = tempfile::tempdir()?;
    let cache = root.path().join("introspector_all_functions.json");
    let open = || OSSFuzzIntrospector::new("fixture".into(), root.path().into());
    for bad in ["bad", "{}", r#"{"functions":{}}"#, r#"{"functions":[{}]}"#] {
        std::fs::write(&cache, bad)?;
        assert!(open().is_err());
    }
    std::fs::write(&cache, r#"{"functions":[]}"#)?;
    assert!(open()?.get_all_functions_info().is_empty());
    Ok(())
}

#[test]
fn cli_help_and_missing_input_do_not_require_provider_settings() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_refiner"))
            .env_remove("OPENAI_MODEL_NAME")
            .env_remove("OPENAI_MODEL")
            .env_remove("DMX_MODEL_NAME")
            .env_remove("PROVIDER")
            .args(args)
            .output()
            .unwrap()
    };
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--refine-drivers-dir"));
    let invalid = run(&["fixture"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--refine-drivers-dir"));
}

#[test]
fn iterative_frontier_deduplicates_targets_and_exposes_new_directions() -> eyre::Result<()> {
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, select_bottleneck_candidates, BottleneckFunction,
        DynamicJumpInfo, InstrumentedJump,
    };
    use std::collections::HashSet;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json"))?;
    let mut static_info: StaticInfoFromInstrumentation =
        serde_json::from_value(fixture["static_info"].clone())?;
    let mut dynamic: DynamicInfoForAnalysis =
        serde_json::from_value(fixture["dynamic_info"].clone())?;
    let mut progress = Progress {
        refinement: Some(RefinementProgress::default()),
        ..Default::default()
    };
    let mut discovered = Vec::new();
    for round in 1..=2 {
        assert_eq!(progress.next_refinement_round(10), Some(round));
        let state = progress.refinement.as_mut().unwrap();
        let mut assessments = 0;
        let mut queue = select_bottleneck_candidates(
            MinBinaryHeap::new(),
            || find_intraprocedural_branch_bottlenecks(&static_info, &dynamic),
            &dynamic,
            &state.attempted_targets,
            10,
            2,
            |_| {
                assessments += 1;
                Some("feasible".into())
            },
        );
        let count = queue.len();
        assert_eq!(assessments, count);
        let mut targets = Vec::new();
        while let Some(target) = queue.pop_min() {
            assert!(state.attempted_targets.insert(target.target_key()));
            targets.push(target);
        }
        discovered.push(count);
        if round == 1 {
            // One accepted driver covers one old target and exposes a previously
            // unexecuted branch. Other attempted targets must stay excluded too.
            let target = &targets[0];
            let jump = &target.most_relevant_path[0];
            dynamic
                .traces_for_function
                .get_mut(&target.function.func_index)
                .unwrap()
                .insert(
                    &vec![DynamicJumpInfo {
                        jump_id: jump.jump_id,
                        jump_true_count: u64::from(jump.jump_direction == 1),
                        jump_false_count: u64::from(jump.jump_direction == 0),
                        ..Default::default()
                    }],
                    90,
                    2,
                );
            static_info.jumps.push(InstrumentedJump {
                func_index: 1,
                jump_id: 100,
                jump_type: "br".into(),
                ..Default::default()
            });
            dynamic.traces_for_function.get_mut(&1).unwrap().insert(
                &vec![DynamicJumpInfo {
                    jump_id: 100,
                    jump_true_count: 1,
                    ..Default::default()
                }],
                90,
                1,
            );
            // A stale already-covered candidate is also filtered without assessment.
            let mut stale = MinBinaryHeap::new();
            stale.push(target.clone());
            let filtered = select_bottleneck_candidates(
                stale,
                MinBinaryHeap::<BottleneckFunction>::new,
                &dynamic,
                &HashSet::new(),
                10,
                2,
                |_| panic!("covered target reassessed"),
            );
            assert!(filtered.is_empty());
        } else {
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].most_relevant_path[0].jump_id, 100);
        }
        state.phase = RefinementPhase::Discover;
        progress.rounds.push(RoundSummary {
            duration_secs: 0.0,
            new_branches: None,
            roi_branches_per_min: None,
            round,
            discovered_bottlenecks: count,
            accepted_drivers: usize::from(round == 1),
            covered_branches_after: Some(10),
            covered_lines_after: Some(20),
            covered_functions_after: Some(2),
        });
        // Round state and attempted target identities survive a checkpoint round trip.
        progress = serde_json::from_slice(&serde_json::to_vec(&progress)?)?;
    }
    assert_eq!(discovered, [3, 1]);
    assert_eq!(progress.next_refinement_round(10), None); // no accepted drivers
    for name in ["before_refine", "after_api", "after_refine"] {
        progress.record(
            name,
            CoverageSnapshot::from_result(&Ok(Some(coverage_fixture()))),
            10,
            20,
        );
    }
    let summary = progress.summary("same_run", None, vec![])?;
    assert_eq!(summary["rounds"], serde_json::to_value(&progress.rounds)?);
    for key in [
        "CodeCoverage",
        "coverage",
        "timings_secs",
        "tasks",
        "coverage_snapshots",
    ] {
        assert!(!summary[key].is_null(), "missing compatibility key {key}");
    }
    let mut old = serde_json::to_value(&progress)?;
    old.as_object_mut().unwrap().remove("rounds");
    old.as_object_mut().unwrap().remove("refinement");
    let old: Progress = serde_json::from_value(old)?;
    assert!(old.rounds.is_empty() && old.refinement.is_none());
    Ok(())
}

#[test]
fn refinement_stops_on_empty_discovery_or_round_limit() {
    let mut progress = Progress::default();
    assert_eq!(progress.next_refinement_round(1), Some(1));
    progress.rounds.push(RoundSummary {
        duration_secs: 0.0,
        new_branches: None,
        roi_branches_per_min: None,
        round: 1,
        discovered_bottlenecks: 2,
        accepted_drivers: 1,
        covered_branches_after: None,
        covered_lines_after: None,
        covered_functions_after: None,
    });
    assert_eq!(progress.next_refinement_round(1), None);
    assert_eq!(progress.next_refinement_round(10), Some(2));
    progress.rounds.push(RoundSummary {
        duration_secs: 0.0,
        new_branches: None,
        roi_branches_per_min: None,
        round: 2,
        discovered_bottlenecks: 0,
        accepted_drivers: 0,
        covered_branches_after: None,
        covered_lines_after: None,
        covered_functions_after: None,
    });
    assert_eq!(progress.next_refinement_round(10), None);
    assert!(progress.rounds[1].should_stop());
}

#[test]
fn later_round_checkpoint_restores_phase_attempts_and_summaries() -> eyre::Result<()> {
    let root = tempfile::tempdir()?;
    let misc = root.path();
    fixture_files(misc, "refined_collected");
    let mut progress: Progress = serde_json::from_slice(&std::fs::read(misc.join(PROGRESS))?)?;
    progress.rounds.push(RoundSummary {
        duration_secs: 0.0,
        new_branches: None,
        roi_branches_per_min: None,
        round: 1,
        discovered_bottlenecks: 3,
        accepted_drivers: 1,
        covered_branches_after: Some(9),
        covered_lines_after: Some(12),
        covered_functions_after: Some(2),
    });
    progress.refinement = Some(RefinementProgress {
        duration_secs: 0.0,
        phase: RefinementPhase::Discovered,
        attempted_targets: [(1, None), (2, None)].into_iter().collect(),
        driver_start: 1,
        discovered_bottlenecks: 1,
    });
    atomic_write(&misc.join(PROGRESS), &serde_json::to_vec(&progress)?)?;
    let deopt = Deopt::default();
    let monitor = monitor_fixture(misc);
    let observer = Observer::new(&deopt);
    Checkpoint::publish(
        misc,
        "same_run",
        "refined_collected",
        &serde_json::json!({}),
        &deopt,
        &monitor,
        &observer,
    )?;
    std::fs::write(misc.join(PROGRESS), "interrupted")?;
    let saved = Checkpoint::load_validated(misc)?.unwrap();
    saved.restore_outputs(misc)?;
    let resumed: Progress = serde_json::from_slice(&std::fs::read(misc.join(PROGRESS))?)?;
    assert_eq!(resumed.next_refinement_round(10), Some(2));
    assert_eq!(resumed.rounds, progress.rounds);
    let state = resumed.refinement.unwrap();
    assert_eq!(state.phase, RefinementPhase::Discovered);
    assert_eq!(
        state.attempted_targets,
        progress.refinement.unwrap().attempted_targets
    );
    assert_eq!(state.driver_start, 1);
    Ok(())
}

#[test]
fn interprocedural_targets_deduplicate_across_reference_callers() -> eyre::Result<()> {
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, select_bottleneck_candidates, BottleneckFunction,
    };
    use std::collections::HashSet;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json"))?;
    let static_info: StaticInfoFromInstrumentation =
        serde_json::from_value(fixture["static_info"].clone())?;
    let dynamic: DynamicInfoForAnalysis = serde_json::from_value(fixture["dynamic_info"].clone())?;
    let mut first = find_intraprocedural_branch_bottlenecks(&static_info, &dynamic)
        .pop_min()
        .unwrap();
    first.function = static_info.funcs[3].clone();
    first.most_relevant_caller_id = 1;
    let mut second = first.clone();
    second.most_relevant_caller_id = 2;
    second.most_relevant_driver_id = 99;
    assert_eq!(first.target_key(), (3, None));
    assert_eq!(first.target_key(), second.target_key());
    let mut candidates = MinBinaryHeap::new();
    candidates.push(first.clone());
    candidates.push(second);
    let mut checks = 0;
    let chosen = select_bottleneck_candidates(
        candidates.clone(),
        MinBinaryHeap::<BottleneckFunction>::new,
        &dynamic,
        &HashSet::new(),
        2,
        2,
        |_| {
            checks += 1;
            Some("feasible".into())
        },
    );
    assert_eq!(chosen.len(), 1);
    assert_eq!(checks, 1);
    let attempted = [first.target_key()].into_iter().collect();
    let next = select_bottleneck_candidates(
        candidates,
        MinBinaryHeap::<BottleneckFunction>::new,
        &dynamic,
        &attempted,
        2,
        2,
        |_| panic!("attempted function was selected again"),
    );
    assert!(next.is_empty());
    Ok(())
}

#[test]
fn p1_round_and_api_roi_serialization_and_two_zero_round_stop() -> eyre::Result<()> {
    let mut progress = Progress {
        api_duration_secs: 120.0,
        ..Default::default()
    };
    for (name, branches) in [
        ("before_refine", 10),
        ("after_api", 16),
        ("after_refine", 20),
    ] {
        let mut snapshot = CoverageSnapshot::from_result(&Ok(Some(coverage_fixture())));
        snapshot.branches = Some(branches);
        progress.record(name, snapshot, 999, 2000); // ROI must use measured profiles, not Observer.
    }
    progress.rounds.push(RoundSummary {
        round: 1,
        discovered_bottlenecks: 2,
        accepted_drivers: 1,
        covered_branches_after: Some(20),
        new_branches: Some(4),
        duration_secs: 30.0,
        roi_branches_per_min: branch_roi(Some(4), 30.0),
        ..Default::default()
    });
    let value = progress.summary("same_run", None, vec![])?;
    assert_eq!(value["rounds"][0]["duration_secs"], 30.0);
    assert_eq!(value["rounds"][0]["roi_branches_per_min"], 8.0);
    assert_eq!(value["api_stage"]["new_branches"], 6);
    assert_eq!(value["api_stage"]["duration_secs"], 120.0);
    assert_eq!(value["api_stage"]["roi_branches_per_min"], 3.0);
    for round in [2, 3] {
        progress.rounds.push(RoundSummary {
            round,
            discovered_bottlenecks: 2,
            accepted_drivers: 0,
            new_branches: Some(0),
            duration_secs: 10.0,
            roi_branches_per_min: branch_roi(Some(0), 10.0),
            ..Default::default()
        });
        assert_eq!(
            progress.next_refinement_round(10),
            if round == 2 { Some(3) } else { None }
        );
    }
    assert_eq!(branch_roi(Some(0), 0.0), None);
    assert_eq!(branch_roi(None, 60.0), None);
    let old: RoundSummary = serde_json::from_value(serde_json::json!({
        "round":1,"discovered_bottlenecks":1,"accepted_drivers":1,
        "covered_branches_after":null,"covered_lines_after":null,"covered_functions_after":null
    }))?;
    assert_eq!(old.duration_secs, 0.0);
    assert_eq!(old.roi_branches_per_min, None);
    assert_eq!(old.new_branches, None);
    Ok(())
}

#[tokio::test]
async fn p1_target_deadline_is_shared_across_requests_and_reports_retry_failures(
) -> eyre::Result<()> {
    use prompt_fuzz::refiner::{
        budget::*,
        error::{record_failure, FailureKind},
    };
    assert_eq!(target_budget(None), Duration::from_secs(240));
    for invalid in ["0", "bad", "-1"] {
        assert_eq!(target_budget(Some(invalid)), Duration::from_secs(240));
    }
    assert_eq!(target_budget(Some("12")), Duration::from_secs(12));
    let dir = tempfile::tempdir()?;
    let mut batch = TaskBatch::<usize>::open(dir.path(), "same_run", "bottlenecks")?;
    batch.spawn("target".into(), async {
        let deadline = TargetDeadline::after(Duration::from_millis(250));
        let result: eyre::Result<()> = with_deadline(deadline, async {
            let before = TargetDeadline::current().remaining()?;
            request_with_deadline(async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(())
            })
            .await?;
            let after = TargetDeadline::current().remaining()?;
            assert!(after < before);
            record_failure(FailureKind::JsonError);
            record_failure(FailureKind::CompileError);
            record_failure(FailureKind::TargetMiss);
            request_with_deadline(std::future::pending::<eyre::Result<()>>()).await
        })
        .await;
        let error = result.unwrap_err();
        assert!(error.to_string().contains("timed out"));
        prompt_fuzz::refiner::error::record_request_failure(&error.to_string());
        // Intermediate failures survive even if a task eventually produces a driver.
        Ok(Some(7))
    })?;
    assert_eq!(batch.finish().await?, [7]);
    let records = read_records(&dir.path().join(TASKS))?;
    let counts = &records[0].failure_counts;
    assert_eq!(
        (
            counts.timeout,
            counts.json_error,
            counts.compile_error,
            counts.target_miss
        ),
        (1, 1, 1, 1)
    );
    fixture_files(dir.path(), "complete");
    let progress: Progress = serde_json::from_slice(&std::fs::read(dir.path().join(PROGRESS))?)?;
    let value = progress.summary("same_run", None, records)?;
    assert_eq!(value["failure_counts"]["json_error"], 1);
    assert_eq!(value["failure_counts"]["timeout"], 1);
    Ok(())
}

#[test]
fn p1_bottleneck_round_snapshots_keep_latest_and_survive_checkpoint() -> eyre::Result<()> {
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, BottleneckFunction,
    };
    use prompt_fuzz::refiner::pipeline::save_bottleneck_snapshot;
    let root = tempfile::tempdir()?;
    let misc = root.path();
    fixture_files(misc, "bottlenecks");
    let value: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json"))?;
    let s: StaticInfoFromInstrumentation = serde_json::from_value(value["static_info"].clone())?;
    let d: DynamicInfoForAnalysis = serde_json::from_value(value["dynamic_info"].clone())?;
    let mut queue = find_intraprocedural_branch_bottlenecks(&s, &d);
    let latest = misc.join("bottleneck_functions.json");
    save_bottleneck_snapshot(misc, &latest, 1, &queue)?;
    let first = std::fs::read(&latest)?;
    queue.pop_min();
    save_bottleneck_snapshot(misc, &latest, 2, &queue)?;
    let second = std::fs::read(&latest)?;
    assert_ne!(first, second);
    assert_eq!(
        std::fs::read(misc.join("bottleneck_functions_round_1.json"))?,
        first
    );
    assert_eq!(
        std::fs::read(misc.join("bottleneck_functions_round_2.json"))?,
        second
    );
    let deopt = Deopt::default();
    let cp = Checkpoint::publish(
        misc,
        "same_run",
        "bottlenecks",
        &serde_json::json!({}),
        &deopt,
        &monitor_fixture(misc),
        &Observer::new(&deopt),
    )?;
    std::fs::remove_file(misc.join("bottleneck_functions_round_1.json"))?;
    std::fs::write(&latest, "corrupt")?;
    cp.restore_outputs(misc)?;
    assert_eq!(std::fs::read(&latest)?, second);
    assert_eq!(
        std::fs::read(misc.join("bottleneck_functions_round_1.json"))?,
        first
    );
    // Newly serialized metadata is optional when reading a legacy artifact.
    let mut legacy: serde_json::Value = serde_json::from_slice(&first)?;
    for b in legacy.as_array_mut().unwrap() {
        b.as_object_mut().unwrap().remove("branch_value");
    }
    let loaded: MinBinaryHeap<BottleneckFunction> = serde_json::from_value(legacy)?;
    assert_eq!(loaded.len(), 3);
    Ok(())
}

#[test]
fn batch4_stage_ledgers_deduplicate_against_one_wave_baseline() {
    use prompt_fuzz::refiner::error::TaskRecord;
    use std::collections::BTreeSet;
    fn set(names: &[&str]) -> CoverageSet {
        let values: BTreeSet<String> = names.iter().map(|n| (*n).into()).collect();
        CoverageSet {
            branches: values.clone(),
            lines: values.clone(),
            functions: values,
        }
    }
    let mut progress = Progress {
        coverage_baseline_set: set(&["baseline"]),
        ..Default::default()
    };
    let records: Vec<_> = [
        (WorkStage::API, vec!["baseline", "api"]),
        (WorkStage::Inter, vec!["baseline", "shared", "inter"]),
        (WorkStage::Inter, vec!["shared", "inter"]),
        (WorkStage::Intra, vec!["baseline", "shared", "intra"]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (stage, names))| TaskRecord {
        run_id: "test".into(),
        submission: i + 1,
        stage: "work".into(),
        task_id: format!("{i}"),
        state: "Produced".into(),
        error: None,
        failure_counts: Default::default(),
        telemetry: Some(TaskTelemetry {
            work_stage: Some(stage),
            wall_secs: 60.0,
            verify_secs: 10.0,
            measure_secs: 20.0,
            measurement_attempts: 1,
            coverage: set(&names),
            ..Default::default()
        }),
    })
    .collect();
    progress.account_tasks(&records);
    assert_eq!(progress.stage_ledgers[&WorkStage::API].new_branches, 1);
    let inter = &progress.stage_ledgers[&WorkStage::Inter];
    assert_eq!(
        (
            inter.submitted,
            inter.completed,
            inter.new_branches,
            inter.new_lines,
            inter.new_functions
        ),
        (2, 2, 2, 2, 2)
    );
    assert_eq!(
        (
            inter.verify_secs,
            inter.measure_secs,
            inter.roi_branches_per_min
        ),
        (20.0, 40.0, Some(1.0))
    );
    assert_eq!(inter.overlapping_new_branches, 1);
    assert_eq!(progress.stage_ledgers[&WorkStage::Intra].new_branches, 2);
    assert_eq!(progress.coverage_baseline_set.branches.len(), 5);
    progress.account_tasks(&records);
    assert_eq!(progress.stage_ledgers[&WorkStage::Inter].submitted, 2);
    let mut failed = records[0].clone();
    failed.submission = 5;
    let t = failed.telemetry.as_mut().unwrap();
    t.work_stage = Some(WorkStage::Intra);
    t.measurement_failures = 1;
    t.coverage = set(&["api", "inter"]); // old coverage is not credited again
    progress.account_tasks(&[failed]);
    let intra = &progress.stage_ledgers[&WorkStage::Intra];
    assert_eq!(intra.new_branches, 2);
    assert_eq!(intra.measurement_failure_rate, Some(0.5));
    let saved: Progress = serde_json::from_slice(&serde_json::to_vec(&progress).unwrap()).unwrap();
    assert_eq!(
        saved.stage_ledgers[&WorkStage::Inter].credited,
        inter_set(&records)
    );
    fn inter_set(records: &[TaskRecord]) -> CoverageSet {
        let mut set = records[1].telemetry.as_ref().unwrap().coverage.clone();
        set.branches.remove("baseline");
        set.lines.remove("baseline");
        set.functions.remove("baseline");
        set
    }
}

#[test]
fn batch4_lifecycle_only_measured_outcomes_exclude_targets() {
    use TargetState::*;
    assert!(Discovered.transition(Covered).is_none());
    assert_eq!(Discovered.transition(Selected), Some(Selected));
    assert_eq!(Selected.transition(Started), Some(Started));
    assert_eq!(Started.transition(Measured), Some(Measured));
    assert_eq!(Measured.transition(MeasuredMiss), Some(MeasuredMiss));
    assert_eq!(MeasurementUnknown.transition(Selected), Some(Selected));
    assert_eq!(Cancelled.transition(Selected), Some(Selected));
    assert_eq!(Covered.transition(MeasurementUnknown), Some(Covered));
    let mut progress = Progress::default();
    for (i, state) in [
        Discovered,
        Selected,
        Started,
        Measured,
        Covered,
        MeasuredMiss,
        MeasurementUnknown,
        Cancelled,
    ]
    .into_iter()
    .enumerate()
    {
        progress.target_lifecycles.push(TargetLifecycle {
            key: (i, None),
            state,
            history: vec![state],
        });
    }
    assert_eq!(
        progress.excluded_targets(),
        [(4, None), (5, None)].into_iter().collect()
    );
    let old: Progress = serde_json::from_value(serde_json::json!({
        "baseline_kind":"legacy", "timings":{},"snapshots":{},"observer_counts":{},"program_ids":[],
        "refinement":{"phase":"Discovered","attempted_targets":[[123,null]],"driver_start":0,"discovered_bottlenecks":1}
    })).unwrap();
    assert!(old.excluded_targets().is_empty()); // discovery-only legacy attempts are retriable
}

#[test]
fn batch4_budget_fixed_is_reproducible_and_adaptive_favors_measured_roi() {
    use std::collections::BTreeMap;
    let available: BTreeMap<_, _> = WorkStage::ALL.into_iter().map(|s| (s, 20)).collect();
    let mut ledgers = BTreeMap::new();
    for (stage, roi) in [
        (WorkStage::API, 1.0),
        (WorkStage::Inter, 9.0),
        (WorkStage::Intra, 2.0),
    ] {
        ledgers.insert(
            stage,
            StageLedger {
                submitted: 2,
                roi_branches_per_min: Some(roi),
                ..Default::default()
            },
        );
    }
    let fixed = allocate_budget(
        BudgetPolicy::Fixed,
        2,
        available.clone(),
        &ledgers,
        1,
        9,
        100,
    );
    assert!(fixed.allocations.values().all(|n| *n == 3));
    let adaptive = allocate_budget(
        BudgetPolicy::RoiAdaptive,
        2,
        available.clone(),
        &ledgers,
        1,
        9,
        100,
    );
    assert_eq!(
        adaptive.allocations,
        [
            (WorkStage::API, 1),
            (WorkStage::Inter, 7),
            (WorkStage::Intra, 1)
        ]
        .into_iter()
        .collect()
    );
    let no_measurement = allocate_budget(
        BudgetPolicy::RoiAdaptive,
        1,
        available.clone(),
        &BTreeMap::new(),
        1,
        9,
        100,
    );
    assert_eq!(no_measurement.allocations, fixed.allocations);
    let cap = allocate_budget(BudgetPolicy::RoiAdaptive, 3, available, &ledgers, 1, 9, 2);
    assert_eq!(cap.allocations.values().sum::<usize>(), 2);
    ledgers.get_mut(&WorkStage::Inter).unwrap().submitted += 3;
    assert_eq!(adaptive.remaining_for(WorkStage::Inter, &ledgers), 4);
    let restored: BudgetDecision =
        serde_json::from_slice(&serde_json::to_vec(&adaptive).unwrap()).unwrap();
    assert_eq!(restored.allocations, adaptive.allocations);
    assert_eq!(BudgetConfig::default().policy, BudgetPolicy::Fixed);
}

#[test]
fn batch4_task_journal_persists_measurements_and_unknowns_without_burning() -> eyre::Result<()> {
    use prompt_fuzz::refiner::error::TaskBatch;
    let root = tempfile::tempdir()?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let mut tasks = TaskBatch::<usize>::open(root.path(), "test", "bottlenecks")?;
        tasks.spawn_work(
            "hit".into(),
            Some(WorkStage::Inter),
            Some((1, None)),
            async {
                record_target_measurement(Some(true), 1.0);
                Ok(Some(1))
            },
        )?;
        tasks.spawn_work(
            "unknown".into(),
            Some(WorkStage::Intra),
            Some((2, None)),
            async {
                record_target_measurement(None, 1.0);
                Ok(None)
            },
        )?;
        tasks.finish().await?;
        Ok::<(), eyre::Report>(())
    })?;
    let records = read_records(&root.path().join(TASKS))?;
    assert_eq!(
        records[0].telemetry.as_ref().unwrap().lifecycle,
        vec![
            TargetState::Discovered,
            TargetState::Selected,
            TargetState::Started,
            TargetState::Measured,
            TargetState::Covered
        ]
    );
    let mut progress = Progress::default();
    progress.account_tasks(&records);
    assert_eq!(
        progress.excluded_targets(),
        [(1, None)].into_iter().collect()
    );
    assert_eq!(
        progress.stage_ledgers[&WorkStage::Intra].measurement_failure_rate,
        Some(1.0)
    );
    assert_eq!(
        progress.stage_ledgers[&WorkStage::Intra].roi_branches_per_min,
        None
    );
    Ok(())
}

#[test]
fn batch4_adaptive_tight_total_budget_preserves_unevaluated_stage_floors() {
    use std::collections::BTreeMap;
    let ledgers = [(
        WorkStage::API,
        StageLedger {
            submitted: 2,
            roi_branches_per_min: Some(100.0),
            ..Default::default()
        },
    )]
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    let decision = allocate_budget(
        BudgetPolicy::RoiAdaptive,
        1,
        WorkStage::ALL.into_iter().map(|s| (s, 10)).collect(),
        &ledgers,
        2,
        10,
        4,
    );
    assert_eq!(
        decision.allocations,
        [
            (WorkStage::API, 0),
            (WorkStage::Inter, 2),
            (WorkStage::Intra, 2)
        ]
        .into_iter()
        .collect()
    );
}
