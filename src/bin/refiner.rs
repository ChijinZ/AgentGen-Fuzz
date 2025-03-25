use std::collections::binary_heap::BinaryHeap;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::vec;

use eyre::Result;
use log::info;

use prompt_fuzz::dynamic_analysis_helper::{
    find_bottleneck_functions, BottleneckFunction, FuzzIntrospectorFunction, InstrumentedFunction,
    MyInstrumentationMonitor, OSSFuzzIntrospector,
};
use prompt_fuzz::program::gadget::FuncGadget;
use prompt_fuzz::request::prompt::Prompt;
use prompt_fuzz::{
    config::{self, get_library_name},
    deopt::Deopt,
    execution::{logger::init_gtl, Executor},
    feedback::{
        clang_coverage::{CodeCoverage, CovFunction},
        observer::Observer,
    },
    init_logger,
    program::Program,
};
use prompt_fuzz::{execution, program};
use rayon::prelude::*;

fn extract_drivers_from_dir(dir_path: &Path) -> Result<Vec<Program>> {
    let mut programs: Vec<Program> = Vec::new();
    for entry in std::fs::read_dir(dir_path)? {
        let entry: std::fs::DirEntry = entry?;
        let path: PathBuf = entry.path();
        if path.is_file() {
            // todo: the program may not be laoded correctly
            if let Ok(program) = Program::load_from_path(&path) {
                programs.push(program);
            } else {
                info!("failed to load program from {:?}", path);
            }
        }
    }
    Ok(programs)
}

// find the most reachable APIs that can cover the bottleneck function.
// the number of APIs to find is `num`
fn find_the_most_reachable_apis(
    bottleneck: &BottleneckFunction,
    observer: &Observer,
    deopt: &Deopt,
    num: u64,
) -> Vec<&'static FuncGadget> {
    unimplemented!()
}

fn synthesize_one_success_program_for_bottleneck(
    apis: Vec<&'static FuncGadget>,
    bottleneck: &BottleneckFunction,
    observer: &Observer,
    deopt: &Deopt,
) -> Result<Program> {
    unimplemented!()
}

fn init_some_configurations() {
    let cores = config::CONFIG_INSTANCE.get().unwrap().read().unwrap().cores;
    rayon::ThreadPoolBuilder::new()
        .num_threads(cores)
        .build_global()
        .unwrap();
}

fn main() -> Result<()> {
    config::init_openai_env();
    config::parse_config()?;
    init_logger()?;
    init_gtl();

    let dir_path = config::CONFIG_INSTANCE
        .get()
        .unwrap()
        .read()
        .unwrap()
        .refine_drivers_dir
        .clone();
    assert!(dir_path.is_some());
    let dir_path: PathBuf = dir_path.unwrap();
    let target_library: String = get_library_name();

    let mut deopt: Deopt = Deopt::new(target_library.clone())?;

    let mut executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    let introspector: OSSFuzzIntrospector = OSSFuzzIntrospector::new(
        target_library.clone(),
        deopt.get_library_misc_dir().unwrap(),
    );
    let mut instrumention_monitor: MyInstrumentationMonitor = MyInstrumentationMonitor::new(
        target_library,
        deopt.get_library_misc_dir().unwrap(),
        deopt.get_library_build_dir().unwrap(),
    );

    let drivers: Vec<Program> = extract_drivers_from_dir(&dir_path)?;
    info!("extracted {} drivers from {:?}", drivers.len(), dir_path);

    // compile and run each driver to make sure they are correct, and collect their coverage
    let mut usable_drivers: Vec<Program> = Vec::new();
    let check_res = executor.check_programs_are_correct(&drivers, &deopt)?;
    for (i, program) in drivers.iter().enumerate() {
        let has_err = check_res
            .get(i)
            .unwrap_or_else(|| panic!("cannot obtain check_res at `{i}`"));

        if let Some(err_msg) = has_err {
            deopt.save_err_program(program, err_msg)?;
        } else {
            usable_drivers.push(program.clone());
        }
    }
    info!("usable drivers: {}/{}", usable_drivers.len(), drivers.len());

    // collect coverage of each driver, and put them into the seed queue
    for driver in usable_drivers.iter_mut() {
        deopt.save_succ_program(&driver)?;
        let coverage = deopt.get_seed_coverage(driver.id)?;

        // check if the driver has unique branches, update its quality score, put it
        // into the seed queue, and update the covered branches the observer maintains
        let unique_branches = observer.has_unique_branch(&coverage);
        let has_new = !unique_branches.is_empty();
        driver.update_quality(unique_branches, &deopt)?;
        deopt.update_seed_queue(driver.clone(), &coverage, has_new)?;
        observer.merge_coverage(&coverage);
    }

    // run each driver for a while to collect their corpus,
    // and then use the corpus to collect dynamic information.
    // In this way, for each driver, we can collect the dynamic information
    instrumention_monitor.run_drivers_and_collect_dynamic_info(&usable_drivers, &executor, &deopt);

    let mut find_something_new: bool = false;

    // find the uncovered *bottleneck functions* that can largely increase
    // coverage while likely covered by existing APIs
    let mut bottleneck_queue: BinaryHeap<BottleneckFunction> =
        find_bottleneck_functions(&introspector, &instrumention_monitor);

    assert!(
        !bottleneck_queue.is_empty(),
        "no bottleneck functions found"
    );

    loop {
        if find_something_new {
            // rethink the bottleneck functions
            info!("find something new, rethink the bottleneck functions");
            bottleneck_queue = find_bottleneck_functions(&introspector, &instrumention_monitor);
        }

        if bottleneck_queue.is_empty() {
            break;
        }

        info!("bottleneck queue size: {}", bottleneck_queue.len());

        let max_exploit_each_round: u64 = 2;
        let max_relevant_apis: u64 = config::CONFIG_INSTANCE.get().unwrap().read().unwrap().cores
            as u64
            / max_exploit_each_round;

        let mut tasks: Vec<(BottleneckFunction, &FuncGadget)> = vec![];
        for _ in 0..max_exploit_each_round {
            if let Some(bottleneck) = bottleneck_queue.pop() {
                // find the most relevant API to the bottleneck function
                let apis =
                    find_the_most_reachable_apis(&bottleneck, &observer, &deopt, max_relevant_apis);
                for api in apis {
                    tasks.push((bottleneck.clone(), api));
                }
            }
        }

        // try bottlenecks in parallel
        let new_programs: Vec<Option<Program>> = tasks.into_par_iter().map(|(bottleneck, api )| {
            let start_time = std::time::Instant::now();
            let program = synthesize_one_success_program_for_bottleneck(
                vec![api],
                &bottleneck,
                &observer,
                &deopt,
            );
            let time_consumed_for_synthesis = start_time.elapsed().as_secs_f64();
            let res = if program.is_err() {
                info!(
                    "failed to synthesize a program for bottleneck function, error: {:?}, time consumed: {}",
                    program.err(),
                    time_consumed_for_synthesis
                );
                None
            } else {
                Some(program.unwrap())
            };
            res
        }).collect();

        for program in new_programs {
            if program.is_none() {
                continue;
            }
            let mut program = program.unwrap();

            // todo: we should ensure the coverage of the program is collected
            let coverage: CodeCoverage = deopt.get_seed_coverage(program.id).unwrap();
            let unique_branches: HashMap<String, Vec<[usize; 8]>> =
                observer.has_unique_branch(&coverage);
            let has_new: bool = !unique_branches.is_empty();
            if has_new {
                program.update_quality(unique_branches, &deopt).unwrap();
                deopt
                    .update_seed_queue(program, &coverage, has_new)
                    .unwrap();
                observer.merge_coverage(&coverage);
                find_something_new = true;
            }
        }
    }

    Ok(())
}
