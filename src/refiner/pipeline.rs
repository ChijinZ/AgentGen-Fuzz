use crate::dynamic_analysis_helper::{
    find_bottleneck_functions_excluding_with_cap, get_branch_distance_threshold,
    get_max_intra_per_func, get_max_new_driver_for_uncovered_apis, get_max_refine_iteration,
    get_new_driver_fuzz_timeout_secs, get_normal_fuzz_timeout_secs, get_refine_rounds,
    get_useful_bottleneck_threshold, BottleneckAndDriver, BottleneckFunction, MinBinaryHeap,
    MiscStorage, MyInstrumentationMonitor, OSSFuzzIntrospector,
};
use crate::execution::logger::{get_driver_check_history, init_driver_check_history};
use crate::refiner::coverage::*;
use crate::refiner::generation::*;
use crate::refiner::state::{
    atomic_write, check_and_save_and_update_for_programs, new_run_id, scan_next_seed_id,
    update_observer_and_queue_and_its_quality, Checkpoint,
};
use crate::{
    config::{self, get_library_name},
    deopt::Deopt,
    execution::{logger::init_gtl, Executor},
    feedback::observer::Observer,
    init_logger,
    program::Program,
};
use eyre::Result;
use log::{error, info};
use std::collections::HashSet;
use std::fs::File;
use std::path::Path;

use super::{
    drivers::*,
    error::{read_records, recover_pending, TASKS},
    persistence::*,
    providers::*,
    reporting::*,
    state::{input_fingerprint, lock_output},
};
use crate::execution::logger::restore_driver_check_history;
use eyre::{ensure, WrapErr};
use serde_json::{json, Value};
use std::{fs, time::Instant};

fn stage_begin(label: &str) -> std::time::Instant {
    info!("✅ [{label}] START");
    std::time::Instant::now()
}

fn stage_end(label: &str, start: std::time::Instant) {
    info!("✅ [{}] END ({}s)", label, start.elapsed().as_secs());
}

pub fn run() -> Result<()> {
    config::parse_refiner_config()?;
    let input = config::get_config()
        .refine_drivers_dir
        .clone()
        .ok_or_else(|| eyre::eyre!("missing --refine-drivers-dir"))?;
    ensure!(
        input.is_dir(),
        "driver directory does not exist: {}",
        input.display()
    );
    init_logger()?;
    let deopt = Deopt::new(get_library_name())?;
    let misc = deopt.get_library_misc_dir()?;
    let _lock = lock_output(&misc)?;
    let mut settings = json!({
        "input_fingerprint":input_fingerprint(&input)?,
        "input":fs::canonicalize(&input)?,
        "target":get_library_name(),
        "library_config":deopt.config,
        "cli":serde_json::to_value(&*config::get_config())?,
        "useful_bottleneck_threshold":get_useful_bottleneck_threshold(),
        "max_refine_iterations":get_max_refine_iteration(),
        "refine_rounds":get_refine_rounds(),
        "max_intra_per_func":get_max_intra_per_func(),
        "max_new_api_drivers":get_max_new_driver_for_uncovered_apis(),
        "normal_fuzz_timeout_secs":get_normal_fuzz_timeout_secs(),
        "new_driver_fuzz_timeout_secs":get_new_driver_fuzz_timeout_secs()
    });
    settings["budget"] = serde_json::to_value(BudgetConfig::configured()?)?;
    let mut checkpoint = Checkpoint::load_validated(&misc)?;
    if let Some(saved) = &mut checkpoint {
        saved
            .config
            .as_object_mut()
            .ok_or_else(|| eyre::eyre!("invalid checkpoint config"))?
            .entry("budget")
            .or_insert(serde_json::to_value(BudgetConfig::default())?);
        if [
            "AGENTGEN_BUDGET_POLICY",
            "AGENTGEN_MIN_STAGE_TASKS",
            "AGENTGEN_ROUND_TASK_BUDGET",
            "AGENTGEN_MAX_TOTAL_TASKS",
        ]
        .iter()
        .all(|key| std::env::var_os(key).is_none())
        {
            settings["budget"] = saved.config["budget"].clone();
        }
    }
    if std::env::var_os("AGENTGEN_MAX_INTRA_PER_FUNC").is_none() {
        if let Some(saved) = &checkpoint {
            settings["max_intra_per_func"] = saved
                .config
                .get("max_intra_per_func")
                .cloned()
                .unwrap_or(json!(2));
        }
    }
    // Legacy manifests omit Pass 2 settings; their semantics match the defaults.
    if let Some(saved) = &mut checkpoint {
        saved
            .config
            .as_object_mut()
            .ok_or_else(|| eyre::eyre!("invalid checkpoint config"))?
            .entry("refine_rounds")
            .or_insert(json!(1));
        saved
            .config
            .as_object_mut()
            .unwrap()
            .entry("max_intra_per_func")
            .or_insert(json!(2));
    }
    if let Some(saved) = &checkpoint {
        ensure!(
            saved.version == 2,
            "old checkpoint lacks stage history; use a new output directory"
        );
        ensure!(
            settings
                .as_object()
                .is_some_and(|fields| fields.iter().all(|(k, v)| saved.config.get(k) == Some(v))),
            "checkpoint configuration does not match this run"
        );
        if saved.has_completed("complete") {
            saved.restore_outputs(&misc)?;
            info!(
                "Run {} already finished. Summary at {}",
                saved.run_id,
                misc.join(SUMMARY).display()
            );
            return Ok(());
        }
    } else {
        ensure!(
            !misc.join("monitor.json").try_exists()?,
            "found output without a checkpoint; use a new output directory"
        );
    }
    let run_id = checkpoint
        .as_ref()
        .map(|c| c.run_id.clone())
        .unwrap_or_else(new_run_id);
    run_with_status(&misc, &run_id, checkpoint.is_some(), || {
        config::init_llm_env()?;
        settings["provider"] = json!(config::get_llm_provider());
        settings["api_generation_model"] = json!(config::get_model_for_api_gen());
        settings["opencode_model"] = json!(config::get_opencode_model());
        settings["model"] = if config::is_provider_openai() {
            json!(config::OPENAI_MODEL_NAME.get())
        } else if config::is_provider_dmx() {
            json!(config::DMX_MODEL_NAME.get())
        } else {
            json!(config::get_opencode_model())
        };
        if let Some(saved) = &checkpoint {
            ensure!(
                settings == saved.config,
                "provider settings differ from checkpoint"
            );
        }
        init_gtl();
        init_driver_check_history();
        rayon::ThreadPoolBuilder::new()
            .num_threads(config::get_config().cores)
            .build_global()?;
        let mut run = Run::open(deopt, &misc, &run_id, settings, checkpoint.as_ref())?;
        connect()?;
        run.execute(&input)
    })
}

pub fn run_with_status(
    misc: &Path,
    run_id: &str,
    resumed: bool,
    work: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let path = misc.join(SUMMARY);
    let mut status =
        json!({"schema_version":2,"run_id":run_id,"resumed":resumed,"run_status":"running"});
    atomic_write(&path, &serde_json::to_vec_pretty(&status)?)?;
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|panic| {
            let detail = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            Err(eyre::eyre!("refiner panicked: {detail}"))
        });
    if let Err(err) = &result {
        if let Err(e) = recover_pending(&misc.join(TASKS), run_id) {
            error!("recover task journal: {e:#}");
        }
        status["run_status"] = "failed".into();
        status["error"] = format!("{err:#}").into();
        if let Err(e) = atomic_write(&path, &serde_json::to_vec_pretty(&status)?) {
            error!("save failed status: {e:#}");
        }
    }
    result
}

struct Run<'a> {
    misc: &'a Path,
    run_id: &'a str,
    settings: Value,
    resume: Option<&'a Checkpoint>,
    deopt: Deopt,
    observer: Observer,
    monitor: MyInstrumentationMonitor,
    executor: Executor,
    storage: MiscStorage,
    log: File,
    inspector: OSSFuzzIntrospector,
    progress: Progress,
}

impl<'a> Run<'a> {
    fn open(
        deopt: Deopt,
        misc: &'a Path,
        run_id: &'a str,
        settings: Value,
        resume: Option<&'a Checkpoint>,
    ) -> Result<Self> {
        crate::deopt::utils::get_library_headers(&deopt)?;
        let storage = MiscStorage::new(misc.to_owned());
        let (mut deopt, monitor, observer, mut progress) = if let Some(saved) = resume {
            saved.restore_outputs(misc)?;
            recover_pending(&misc.join(TASKS), run_id)?;
            restore_driver_check_history(serde_json::from_slice(&fs::read(misc.join(HISTORY))?)?)?;
            let (deopt, monitor, observer) = saved.restore(misc)?;
            (
                deopt,
                monitor,
                observer,
                serde_json::from_slice(&fs::read(misc.join(PROGRESS))?)?,
            )
        } else {
            let monitor = MyInstrumentationMonitor::try_new(
                get_library_name(),
                misc.to_owned(),
                deopt.get_library_build_dir()?,
            )?;
            let observer = Observer::new(&deopt);
            atomic_write(&misc.join(TASKS), b"[]")?;
            (deopt, monitor, observer, Progress::default())
        };
        deopt.seed_id = scan_next_seed_id(&deopt.get_library_output_dir()?, deopt.seed_id)?;
        if let Some(saved) = resume {
            if deopt.seed_id > saved.next_seed_id {
                progress
                    .interrupted_ids
                    .push(saved.next_seed_id..deopt.seed_id);
            }
        } else {
            progress.baseline_kind = if deopt.seed_id > 0 {
                "fresh_with_historical_artifacts_cumulative"
            } else {
                "fresh_cumulative"
            }
            .into();
        }
        let records: Vec<_> = read_records(&misc.join(TASKS))?
            .into_iter()
            .filter(|r| r.run_id == run_id)
            .collect();
        progress.account_tasks(&records);
        let executor = Executor::new(&deopt)?;
        let inspector = OSSFuzzIntrospector::new(get_library_name(), misc.to_owned())?;
        let log = storage.open_llm_record_append()?;
        Ok(Self {
            misc,
            run_id,
            settings,
            resume,
            deopt,
            observer,
            monitor,
            executor,
            storage,
            log,
            inspector,
            progress,
        })
    }

    fn done(&self, stage: &str) -> bool {
        self.resume.is_some_and(|c| c.has_completed(stage))
    }

    fn execute(&mut self, input: &Path) -> Result<()> {
        if !self.done("initial") {
            self.prepare(input)?;
        }
        if !self.done("api_generated")
            && !self.progress.budget_decisions.iter().any(|d| d.round == 0)
        {
            let cfg: BudgetConfig = serde_json::from_value(self.settings["budget"].clone())?;
            let initial_api_limit = if cfg.policy == BudgetPolicy::RoiAdaptive {
                cfg.minimum_tasks_per_stage
                    .min(get_max_new_driver_for_uncovered_apis() as usize)
            } else {
                get_max_new_driver_for_uncovered_apis() as usize
            };
            let available = [(WorkStage::API, initial_api_limit)].into_iter().collect();
            self.progress.budget_decisions.push(allocate_budget(
                cfg.policy,
                0,
                available,
                &self.progress.stage_ledgers,
                cfg.minimum_tasks_per_stage,
                cfg.round_tasks,
                cfg.max_total_tasks.saturating_sub(
                    self.progress
                        .stage_ledgers
                        .values()
                        .map(|l| l.submitted as usize)
                        .sum(),
                ),
            ));
            // Commit the allocation before any task dispatch so retries consume
            // the same remaining budget after interruption.
            self.checkpoint("initial")?;
        }
        let api = self.drivers(None)?;
        if !self.done("api_collected") {
            self.collect_generated(&api, true)?;
        }
        // Old checkpoints have only the legacy stage marker. Hydrate additive round
        // state once; subsequent resumes use the committed phase inside Progress.
        if self.progress.refinement.is_none() {
            let phase = if self.done("refined_collected") {
                RefinementPhase::Collected
            } else if self.done("refined_generated") {
                RefinementPhase::Generated
            } else if self.done("bottlenecks") {
                RefinementPhase::Discovered
            } else {
                RefinementPhase::Discover
            };
            let mut state = RefinementProgress {
                phase,
                ..Default::default()
            };
            if phase != RefinementPhase::Discover {
                let queue: MinBinaryHeap<BottleneckFunction> =
                    serde_json::from_slice(&fs::read(self.storage.bottleneck_path())?)?;
                state.discovered_bottlenecks = queue.len();
            }
            self.progress.refinement = Some(state);
        }
        let mut refined: Vec<BottleneckAndDriver> = if self.done("refined_generated") {
            serde_json::from_slice(&fs::read(self.storage.driver_vec_path())?)?
        } else {
            Vec::new()
        };
        while let Some(round) = self.progress.next_refinement_round(get_refine_rounds()) {
            info!("Refinement round {round}/{}", get_refine_rounds());
            if self.progress.refinement.as_ref().unwrap().phase == RefinementPhase::Discover {
                self.progress.refinement.as_mut().unwrap().driver_start = refined.len();
                self.bottlenecks()?;
            }
            if self.progress.refinement.as_ref().unwrap().phase == RefinementPhase::Discovered {
                self.plan_round_budget(round)?;
            }
            if self.progress.refinement.as_ref().unwrap().phase == RefinementPhase::Discovered
                && self
                    .progress
                    .refinement
                    .as_ref()
                    .unwrap()
                    .discovered_bottlenecks
                    == 0
            {
                // No new targets: retain the last measurement and skip both
                // synthesis and execution, while publishing legacy final artifacts.
                let measurement = self
                    .progress
                    .snapshots
                    .get("after_refine")
                    .unwrap_or(&self.progress.snapshots["after_api"])
                    .clone();
                let (covered, total) = self
                    .observer
                    .get_global_branches()
                    .compute_branch_coverage();
                self.progress
                    .record("after_refine", measurement, covered as u64, total as u64);
                atomic_write(
                    &self.storage.driver_vec_path(),
                    &serde_json::to_vec(&refined)?,
                )?;
                self.progress.refinement.as_mut().unwrap().phase = RefinementPhase::Collected;
            }
            if self.progress.refinement.as_ref().unwrap().phase == RefinementPhase::Discovered {
                let mut queue = serde_json::from_slice(&fs::read(self.storage.bottleneck_path())?)?;
                let drivers = self.drivers(Some(&mut queue))?;
                refined.extend(drivers);
            }
            let start = self.progress.refinement.as_ref().unwrap().driver_start;
            if self.progress.refinement.as_ref().unwrap().phase == RefinementPhase::Generated {
                self.collect_generated(&refined[start..], false)?;
            }
            let before = self
                .progress
                .rounds
                .last()
                .map(|r| r.covered_branches_after)
                .unwrap_or_else(|| {
                    self.progress
                        .snapshots
                        .get("after_api")
                        .and_then(|s| s.branches)
                });
            let state = self.progress.refinement.as_mut().unwrap();
            let cov = &self.progress.snapshots["after_refine"];
            let new_branches = branch_delta(before, cov.branches);
            self.progress.rounds.push(RoundSummary {
                duration_secs: state.duration_secs,
                new_branches,
                roi_branches_per_min: branch_roi(new_branches, state.duration_secs),
                round,
                discovered_bottlenecks: state.discovered_bottlenecks,
                accepted_drivers: refined.len() - start,
                covered_branches_after: cov.branches,
                covered_lines_after: cov.lines,
                covered_functions_after: cov.functions,
            });
            state.phase = RefinementPhase::Discover;
            state.duration_secs = 0.0;
            self.checkpoint("refined_collected")?;
        }
        self.finish(&refined, api.len())
    }

    fn plan_round_budget(&mut self, round: usize) -> Result<()> {
        if self
            .progress
            .budget_decisions
            .iter()
            .any(|d| d.round == round)
        {
            return Ok(());
        }
        let cfg: BudgetConfig = serde_json::from_value(self.settings["budget"].clone())?;
        let mut queue: MinBinaryHeap<BottleneckFunction> =
            serde_json::from_slice(&fs::read(self.storage.bottleneck_path())?)?;
        let mut available = std::collections::BTreeMap::<WorkStage, usize>::new();
        while let Some(target) = queue.pop_min() {
            let stage = if target.is_intraprocedural() {
                WorkStage::Intra
            } else {
                WorkStage::Inter
            };
            *available.entry(stage).or_default() += 1;
        }
        if cfg.policy == BudgetPolicy::RoiAdaptive {
            available.insert(
                WorkStage::API,
                self.observer
                    .get_api_covered_status()
                    .values()
                    .filter(|covered| !**covered)
                    .count()
                    .min(get_max_new_driver_for_uncovered_apis() as usize),
            );
        }
        let submitted: usize = self
            .progress
            .stage_ledgers
            .values()
            .map(|l| l.submitted as usize)
            .sum();
        let decision = allocate_budget(
            cfg.policy,
            round,
            available,
            &self.progress.stage_ledgers,
            cfg.minimum_tasks_per_stage,
            cfg.round_tasks,
            cfg.max_total_tasks.saturating_sub(submitted),
        );
        self.progress
            .refinement
            .as_mut()
            .unwrap()
            .discovered_bottlenecks = decision.allocations.values().sum();
        self.progress.budget_decisions.push(decision);
        self.checkpoint("bottlenecks")
    }

    fn checkpoint(&self, stage: &str) -> Result<()> {
        atomic_write(
            &self.misc.join(PROGRESS),
            &serde_json::to_vec(&self.progress)?,
        )?;
        let history = get_driver_check_history().export_to_json_string()?;
        atomic_write(&self.misc.join(HISTORY), history.as_bytes())?;
        if stage == "api_collected" {
            atomic_write(&self.misc.join(API_HISTORY), history.as_bytes())?;
        }
        // Later rounds retain the legacy high-water stage. Their exact phase is
        // persisted above, so existing checkpoint readers still understand stages.
        let checkpoint_stage = if !self.progress.rounds.is_empty() && stage != "complete" {
            "refined_collected"
        } else {
            stage
        };
        commit_checkpoint(
            checkpoint_stage,
            self.run_id,
            &self.settings,
            &self.deopt,
            &self.monitor,
            &self.observer,
        )
        .wrap_err_with(|| format!("save {stage} checkpoint"))
    }

    fn timed(&mut self, name: &str, start: Instant) {
        stage_end(name, start);
        let elapsed = start.elapsed();
        *self.progress.timings.entry(name.into()).or_default() += elapsed.as_secs();
        if matches!(
            name,
            "api_based_driver_generation" | "api_based_dynamic_collection"
        ) {
            self.progress.api_duration_secs += elapsed.as_secs_f64();
        } else if matches!(
            name,
            "bottleneck_discovery" | "driver_generation" | "refined_driver_run"
        ) {
            if let Some(state) = &mut self.progress.refinement {
                state.duration_secs += elapsed.as_secs_f64();
            }
        }
    }

    fn prepare(&mut self, input: &Path) -> Result<()> {
        let start = stage_begin("initial_driver_read");
        let drivers = extract_drivers_from_dir(input, &mut self.deopt)?;
        self.timed("initial_driver_read", start);
        let mut programs = check_and_save_and_update_for_programs(
            &drivers,
            &mut self.deopt,
            &mut self.observer,
            &self.executor,
        )?;
        ensure!(
            !programs.is_empty(),
            "no usable drivers in {}",
            input.display()
        );
        self.collect(
            &mut programs,
            get_normal_fuzz_timeout_secs(),
            "initial_dynamic_collection",
            "before_refine",
            None,
            &CoverageSet::default(),
        )?;
        self.checkpoint("initial")
    }

    fn collect(
        &mut self,
        programs: &mut [Program],
        timeout: u64,
        timing: &str,
        measurement: &str,
        work_stage: Option<WorkStage>,
        baseline: &CoverageSet,
    ) -> Result<()> {
        let start = stage_begin(timing);
        let had_programs = !programs.is_empty();
        self.monitor.run_drivers_and_collect_dynamic_info(
            programs,
            &self.executor,
            &self.deopt,
            timeout,
        )?;
        let mut measured = CoverageSet::default();
        for driver in programs {
            measured.merge(&CoverageSet::from_coverage(
                &self.deopt.get_seed_coverage(driver.id)?,
            ));
            update_observer_and_queue_and_its_quality(driver, &mut self.deopt, &mut self.observer)?;
            self.progress.program_ids.insert(driver.id);
        }
        let (covered, total) = self
            .observer
            .get_global_branches()
            .compute_branch_coverage();
        let ids = self
            .progress
            .program_ids
            .iter()
            .copied()
            .collect::<Vec<_>>();
        let result = compute_stage_coverage(
            &self.deopt,
            &self.executor,
            &ids,
            &self.progress.interrupted_ids,
        );
        if let Ok(Some(cov)) = &result {
            self.progress
                .coverage_baseline_set
                .merge(&CoverageSet::from_coverage(cov));
        }
        if let Some(stage) = work_stage.filter(|_| had_programs) {
            let ledger = self.progress.stage_ledgers.entry(stage).or_default();
            ledger.collection_wall_secs += start.elapsed().as_secs_f64();
            ledger.measure_secs += start.elapsed().as_secs_f64();
            ledger.measurement_attempts += 1;
            if result.as_ref().is_ok_and(|c| c.is_some()) {
                ledger.credited.merge(&measured.difference(baseline));
            } else {
                ledger.measurement_failures += 1;
            }
            self.progress.account_tasks(&[]);
        }
        self.progress.record(
            measurement,
            CoverageSnapshot::from_result(&result),
            covered as u64,
            total as u64,
        );
        self.timed(timing, start);
        Ok(())
    }

    fn collect_generated(&mut self, drivers: &[BottleneckAndDriver], api: bool) -> Result<()> {
        let mut groups = std::collections::BTreeMap::<WorkStage, Vec<Program>>::new();
        let records = read_records(&self.misc.join(TASKS))?;
        for driver in drivers {
            let stage = if api {
                WorkStage::API
            } else {
                records
                    .iter()
                    .filter_map(|r| r.telemetry.as_ref())
                    .find(|t| t.driver_ids.contains(&driver.driver_id))
                    .and_then(|t| t.work_stage)
                    .unwrap_or_else(|| {
                        if driver.bottleneck_function.is_intraprocedural() {
                            WorkStage::Intra
                        } else {
                            WorkStage::Inter
                        }
                    })
            };
            groups
                .entry(stage)
                .or_default()
                .push(Program::load_from_path(
                    &self.deopt.get_succ_seed_path_by_id(driver.driver_id)?,
                )?);
        }
        if groups.is_empty() {
            groups.insert(
                if api {
                    WorkStage::API
                } else {
                    WorkStage::Inter
                },
                Vec::new(),
            );
        }
        let baseline = self.progress.coverage_baseline_set.clone();
        for (stage, mut programs) in groups {
            self.collect(
                &mut programs,
                if api {
                    get_normal_fuzz_timeout_secs()
                } else {
                    get_new_driver_fuzz_timeout_secs()
                },
                if api {
                    "api_based_dynamic_collection"
                } else {
                    "refined_driver_run"
                },
                if api { "after_api" } else { "after_refine" },
                Some(stage),
                &baseline,
            )?;
        }
        if api {
            self.checkpoint("api_collected")
        } else {
            self.progress.refinement.as_mut().unwrap().phase = RefinementPhase::Collected;
            self.checkpoint("refined_collected")
        }
    }

    fn drivers(
        &mut self,
        queue: Option<&mut MinBinaryHeap<BottleneckFunction>>,
    ) -> Result<Vec<BottleneckAndDriver>> {
        let (stage, timing, path, dir) = if queue.is_none() {
            (
                "api_generated",
                "api_based_driver_generation",
                self.storage.api_based_driver_vec_path(),
                config::API_BASED_NEW_DRIVERS_DIR_NAME,
            )
        } else {
            (
                "refined_generated",
                "driver_generation",
                self.storage.driver_vec_path(),
                config::NEW_DRIVERS_DIR_NAME,
            )
        };
        let api = queue.is_none();
        if api && self.done(stage) {
            return Ok(serde_json::from_slice(&fs::read(path)?)?);
        }
        let start = stage_begin(timing);
        let drivers = if let Some(queue) = queue {
            let decision = self.progress.budget_decisions.last().cloned();
            if let Some(decision) = &decision {
                let mut selected = MinBinaryHeap::new();
                let mut used = std::collections::BTreeMap::<WorkStage, usize>::new();
                while let Some(target) = queue.pop_min() {
                    let stage = if target.is_intraprocedural() {
                        WorkStage::Intra
                    } else {
                        WorkStage::Inter
                    };
                    let count = used.entry(stage).or_default();
                    if *count < decision.remaining_for(stage, &self.progress.stage_ledgers) {
                        *count += 1;
                        selected.push(target);
                    }
                }
                *queue = selected;
            }
            let mut generated = generate_drivers_from_bottlenecks(
                queue,
                &mut self.deopt,
                &self.monitor,
                &self.executor,
                &mut self.observer,
                &mut self.log,
            )?;
            let api_limit = decision.as_ref().map_or(0, |d| {
                d.remaining_for(WorkStage::API, &self.progress.stage_ledgers)
            });
            if api_limit > 0 {
                let status = self.observer.get_api_covered_status();
                let apis = status
                    .iter()
                    .filter(|(_, covered)| !**covered)
                    .map(|(api, _)| api)
                    .collect();
                generated.extend(generate_drivers_from_uncovered_apis_with_limit(
                    apis,
                    &mut self.deopt,
                    &self.monitor,
                    &self.executor,
                    &mut self.observer,
                    &mut self.log,
                    api_limit,
                )?);
            }
            generated
        } else {
            let status = self.observer.get_api_covered_status();
            let apis = status
                .iter()
                .filter(|(_, covered)| !**covered)
                .map(|(api, _)| api)
                .collect();
            generate_drivers_from_uncovered_apis_with_limit(
                apis,
                &mut self.deopt,
                &self.monitor,
                &self.executor,
                &mut self.observer,
                &mut self.log,
                self.progress
                    .budget_decisions
                    .iter()
                    .find(|d| d.round == 0)
                    .map_or(usize::MAX, |d| {
                        d.remaining_for(WorkStage::API, &self.progress.stage_ledgers)
                    }),
            )?
        };
        let records = read_records(&self.misc.join(TASKS))?;
        let records: Vec<_> = records
            .into_iter()
            .filter(|r| r.run_id == self.run_id)
            .collect();
        self.progress.account_tasks(&records);
        if api {
            atomic_write(&path, &serde_json::to_vec(&drivers)?)?;
        } else {
            let state = self.progress.refinement.as_mut().unwrap();
            let mut all: Vec<BottleneckAndDriver> = if state.driver_start > 0 {
                serde_json::from_slice(&fs::read(&path)?)?
            } else {
                Vec::new()
            };
            all.extend(drivers.clone());
            atomic_write(&path, &serde_json::to_vec(&all)?)?;
            state.phase = RefinementPhase::Generated;
        }
        persist_new_drivers(dir, &drivers, &self.deopt, self.misc)?;
        self.timed(timing, start);
        self.checkpoint(stage)?;
        Ok(drivers)
    }

    fn bottlenecks(&mut self) -> Result<MinBinaryHeap<BottleneckFunction>> {
        let path = self.storage.bottleneck_path();
        let start = stage_begin("bottleneck_discovery");
        self.monitor
            .static_info
            .lock()
            .unwrap()
            .refresh_arm_gains(Some(&self.observer.source_coverage));
        let excluded = self.progress.excluded_targets();
        let queue = find_bottleneck_functions_excluding_with_cap(
            &self.inspector,
            &self.monitor,
            get_branch_distance_threshold(),
            get_useful_bottleneck_threshold(),
            &mut self.log,
            &excluded,
            self.settings["max_intra_per_func"].as_u64().unwrap_or(1) as usize,
        );
        let mut targets = queue.clone();
        let state = self.progress.refinement.as_mut().unwrap();
        state.discovered_bottlenecks = targets.len();
        while let Some(target) = targets.pop_min() {
            let key = target.target_key();
            if !self.progress.target_lifecycles.iter().any(|l| l.key == key) {
                self.progress.target_lifecycles.push(TargetLifecycle {
                    key,
                    state: TargetState::Discovered,
                    history: vec![TargetState::Discovered],
                });
            }
        }
        state.phase = RefinementPhase::Discovered;
        save_bottleneck_snapshot(self.misc, &path, self.progress.rounds.len() + 1, &queue)?;
        self.timed("bottleneck_discovery", start);
        self.checkpoint("bottlenecks")?;
        Ok(queue)
    }

    fn finish(&mut self, new_drivers: &[BottleneckAndDriver], api_count: usize) -> Result<()> {
        let instrumentation_monitor = &self.monitor;
        let introspector = &self.inspector;
        // check if the bottleneck functions are covered by the new drivers
        let mut covered_func_num: u64 = 0;
        let mut unique_covered_func: HashSet<usize> = HashSet::new();
        let mut target_results = Vec::new();
        let mut unique_covered_targets = HashSet::new();
        {
            let static_info = instrumentation_monitor
                .static_info
                .lock()
                .map_err(|_| eyre::eyre!("monitor lock poisoned"))?;
            let dynamic = instrumentation_monitor
                .dynamic_info
                .lock()
                .map_err(|_| eyre::eyre!("monitor lock poisoned"))?;
            for item in new_drivers {
                let target = &item.bottleneck_function;
                let covered = target.is_covered_by_driver(&dynamic, item.driver_id);
                if covered {
                    covered_func_num += 1;
                    unique_covered_func.insert(target.function.func_index);
                    unique_covered_targets.insert(target.target_key());
                }
                target_results.push(item.summary(&static_info, &dynamic));
            }
        }
        // compute introspector uncovered coverage after refine
        let oss_uncovered_functions = introspector.get_uncovered_function_info();
        let total_oss_uncovered: u64 = oss_uncovered_functions.len() as u64;
        let mut covered_oss_uncovered: u64 = 0;
        {
            let static_info = instrumentation_monitor
                .static_info
                .lock()
                .map_err(|_| eyre::eyre!("monitor lock poisoned"))?;
            for oss_func in oss_uncovered_functions.iter() {
                for instr_func in static_info.funcs.iter() {
                    if crate::dynamic_analysis_helper::is_same_function(instr_func, oss_func) {
                        if instrumentation_monitor
                            .check_if_a_function_covered(instr_func.func_index)
                        {
                            covered_oss_uncovered += 1;
                        }
                        break;
                    }
                }
            }
        }

        let mut summary = self.progress.summary(
            self.run_id,
            self.resume.map(|c| c.stage.as_str()),
            read_records(&self.misc.join(TASKS))?,
        )?;
        summary["bottlenecks"] = json!({
            "covered_count": covered_func_num,
            "targets": target_results,
            "unique_covered_targets_count": unique_covered_targets.len(),
            "unique_covered_count": unique_covered_func.len(),
            "new_drivers_count": new_drivers.len(),
            "api_based_new_drivers_count": api_count,
            "useful_bottleneck_threshold": get_useful_bottleneck_threshold()

        });
        summary["introspector_uncovered"] = json!({
            "covered_count": covered_oss_uncovered,
            "total_count": total_oss_uncovered

        });
        self.observer
            .save_to_path(&Observer::final_snapshot_path(self.misc))?;
        atomic_write(
            &self.misc.join(SUMMARY),
            &serde_json::to_vec_pretty(&summary)?,
        )?;
        self.checkpoint("complete")?;
        get_driver_check_history().print_summary();
        Ok(())
    }
}

/// Keep the historical filename as the latest view, with an immutable round copy.
pub fn save_bottleneck_snapshot(
    misc: &Path,
    latest: &Path,
    round: usize,
    queue: &MinBinaryHeap<BottleneckFunction>,
) -> Result<()> {
    let bytes = serde_json::to_vec(queue)?;
    atomic_write(
        &misc.join(format!("bottleneck_functions_round_{round}.json")),
        &bytes,
    )?;
    atomic_write(latest, &bytes)
}
