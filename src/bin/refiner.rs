use std::collections::binary_heap::BinaryHeap;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::vec;

use async_openai::types::{
    ChatCompletionRequestMessage, ChatCompletionRequestMessageArgs, CreateChatCompletionRequest,
    Role,
};
use eyre::Result;
use log::info;

use prompt_fuzz::deopt::utils::get_library_headers;
use prompt_fuzz::dynamic_analysis_helper::{
    find_bottleneck_functions, generate_driver_for_bottleneck, get_bottleneck_file_path,
    get_llm_record_file_path, load_bottleneck_functions, save_bottleneck_functions,
    BottleneckFunction, FuzzIntrospectorFunction, InstrumentedFunction, MyInstrumentationMonitor,
    OSSFuzzIntrospector, BRANCH_DISTANCE_THRESHOLD, USEFUL_BOTTLENECK_THRESHOLD,
};
use prompt_fuzz::program::gadget::{func_gadget, FuncGadget};
use prompt_fuzz::program::Quality;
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
use prompt_fuzz::{execution, program, request};
use rayon::prelude::*;
use regex::Regex;

fn extract_drivers_from_dir(dir_path: &Path) -> Result<Vec<Program>> {
    let func_gadgets: &Vec<FuncGadget> = program::gadget::get_func_gadgets();
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| panic!("Unable to build the openai runtime."));

    let mut programs: Vec<Program> = Vec::new();
    for entry in std::fs::read_dir(dir_path)? {
        let entry: std::fs::DirEntry = entry?;
        let path: PathBuf = entry.path();
        if path.is_file() {
            let ext: Option<&std::ffi::OsStr> = path.extension();
            if let Ok(mut program) = Program::load_from_path(&path) {
                info!("load program from {:?} with promptfuzz builtin", path);
                program.set_ext(ext);
                programs.push(program);
            } else {
                // we need to use LLM to extract its funcgadgets combination
                let driver_content: String = std::fs::read_to_string(&path).unwrap();
                let re = Regex::new(r"(LLVMFuzzerTestOneInput)_\d+").unwrap();
                let driver_content = re.replace_all(&driver_content, "$1");

                let gadget_signature_with_index: String = func_gadgets
                    .iter()
                    .enumerate()
                    .map(|(index, gadget)| (index, gadget.gen_signature()))
                    .map(|(index, signature)| format!("{}: {}", index, signature))
                    .collect::<Vec<String>>()
                    .join("\n");

                let prompt_str: String = config::SYSTEM_EXTRACT_GADGET_TEMPLATE
                    .replace("{project}", &get_library_name())
                    .replace("{gadgets}", &gadget_signature_with_index)
                    .replace("{driver}", &driver_content);
                let msg: ChatCompletionRequestMessage = ChatCompletionRequestMessageArgs::default()
                    .role(Role::System)
                    .content(prompt_str)
                    .build()
                    .unwrap();
                let req: CreateChatCompletionRequest =
                    request::openai::create_chat_request(vec![msg], None).unwrap();

                let llm_result = rt
                    .block_on(request::openai::get_chat_response(req))
                    .unwrap();

                assert_eq!(llm_result.choices.len(), 1);
                // it will answer with a list of func_gadgets' index, separated by comma. e.g., "1,3,5"
                let content: &String = &llm_result.choices[0].message.content;
                info!("content: {:?}", content);
                let func_gadget_indices: Vec<usize> = content
                    .split(",")
                    .map(|x| {
                        if let Ok(index) = x.parse::<usize>() {
                            index
                        } else {
                            usize::MAX
                        }
                    })
                    .collect();
                info!(
                    "LLM extracted func_gadget_indices: {:?}",
                    func_gadget_indices
                );
                // info!("func_gadgets length: {:?}", func_gadgets.len());

                let mut program = Program::new(&driver_content);
                program.combination = func_gadget_indices
                    .iter()
                    .filter_map(|&index| {
                        if index < func_gadgets.len() {
                            let func_gadget = func_gadgets.get(index).unwrap();
                            if driver_content.contains(&func_gadget.name) {
                                Some(func_gadget)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                    .collect();
                program.set_ext(ext);
                info!(
                    "LLM  extracted func_gadgets length: {:?},
                    verified func_gadgets length: {:?}",
                    func_gadget_indices.len(),
                    program.combination.len()
                );
                // info!("program combination: {:?}", program.combination);
                info!("load program from {:?} with LLM", path);
                programs.push(program);
            }
        }
    }

    for (_index, program) in programs.iter_mut().enumerate() {
        program.set_quality(Quality::default());
        // program.id = deopt.inc_seed_id();
        program.id = _index;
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
    init_some_configurations();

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
    let all_headers = get_library_headers(&deopt)?;
    info!("all headers: {:?}", all_headers);

    let executor: Executor = Executor::new(&deopt)?;
    let mut observer: Observer = Observer::new(&deopt);
    // let llm_handler: Box<dyn request::Handler> = Box::<request::openai::OpenAIHanler>::default();

    let introspector: OSSFuzzIntrospector = OSSFuzzIntrospector::new(
        target_library.clone(),
        deopt.get_library_misc_dir().unwrap(),
    );
    let mut instrumention_monitor: MyInstrumentationMonitor = MyInstrumentationMonitor::new(
        target_library,
        deopt.get_library_misc_dir().unwrap(),
        deopt.get_library_build_dir().unwrap(),
    );

    if !instrumention_monitor.get_monitor_file_path().exists() {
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
        instrumention_monitor.run_drivers_and_collect_dynamic_info(
            &usable_drivers,
            &executor,
            &deopt,
        );
        instrumention_monitor.save_to_file(&instrumention_monitor.get_monitor_file_path());
        deopt
            .save_to_path(&deopt.get_deopt_serialize_path().unwrap())
            .unwrap();
        observer
            .save_to_path(&observer.get_observer_path().unwrap())
            .unwrap();
    } else {
        instrumention_monitor = MyInstrumentationMonitor::load_from_file(
            &instrumention_monitor.get_monitor_file_path(),
        );
        info!(
            "load monitor file from {:?}",
            instrumention_monitor.get_monitor_file_path()
        );
        deopt = Deopt::load_from_path(&deopt.get_deopt_serialize_path().unwrap())?;
        info!(
            "load deopt file from {:?}",
            deopt.get_deopt_serialize_path().unwrap()
        );
        observer = Observer::load_from_path(&observer.get_observer_path().unwrap())?;
        info!(
            "load observer file from {:?}",
            observer.get_observer_path().unwrap()
        );
    }

    let misc_path: PathBuf = deopt.get_library_misc_dir().unwrap();
    let bottleneck_path: PathBuf = get_bottleneck_file_path(&misc_path);
    let llm_record_file_path: PathBuf = get_llm_record_file_path(&misc_path);

    let mut llm_record_file: File = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&llm_record_file_path)?;

    // find the uncovered *bottleneck functions* that can largely increase
    // coverage while likely covered by existing APIs
    let mut bottleneck_prior_queue: BinaryHeap<BottleneckFunction> = if bottleneck_path.exists() {
        let bottleneck_prior_queue: BinaryHeap<BottleneckFunction> =
            load_bottleneck_functions(&misc_path);
        info!("load bottleneck functions from {:?}", bottleneck_path);
        bottleneck_prior_queue
    } else {
        let bottleneck_prior_queue = find_bottleneck_functions(
            &introspector,
            &instrumention_monitor,
            BRANCH_DISTANCE_THRESHOLD,
            USEFUL_BOTTLENECK_THRESHOLD,
            &mut llm_record_file,
        );
        save_bottleneck_functions(&bottleneck_prior_queue, &misc_path);
        info!("save bottleneck functions to {:?}", bottleneck_path);
        bottleneck_prior_queue
    };

    assert!(
        !bottleneck_prior_queue.is_empty(),
        "no bottleneck functions found"
    );

    while !bottleneck_prior_queue.is_empty() {
        let bottleneck: BottleneckFunction = bottleneck_prior_queue.pop().unwrap();
        let static_info = instrumention_monitor.static_info.lock().unwrap();
        let new_driver = generate_driver_for_bottleneck(
            &bottleneck,
            &static_info,
            &instrumention_monitor,
            &mut llm_record_file,
        );
    }

    // loop {
    //     if find_something_new {
    //         // rethink the bottleneck functions
    //         info!("find something new, rethink the bottleneck functions");
    //         bottleneck_queue = find_bottleneck_functions(&introspector, &instrumention_monitor);
    //     }

    //     if bottleneck_queue.is_empty() {
    //         break;
    //     }

    //     info!("bottleneck queue size: {}", bottleneck_queue.len());

    //     let max_exploit_each_round: u64 = 2;
    //     let max_relevant_apis: u64 = config::CONFIG_INSTANCE.get().unwrap().read().unwrap().cores
    //         as u64
    //         / max_exploit_each_round;

    //     let mut tasks: Vec<(BottleneckFunction, &FuncGadget)> = vec![];
    //     for _ in 0..max_exploit_each_round {
    //         if let Some(bottleneck) = bottleneck_queue.pop() {
    //             // find the most relevant API to the bottleneck function
    //             let apis =
    //                 find_the_most_reachable_apis(&bottleneck, &observer, &deopt, max_relevant_apis);
    //             for api in apis {
    //                 tasks.push((bottleneck.clone(), api));
    //             }
    //         }
    //     }

    //     // try bottlenecks in parallel
    //     let new_programs: Vec<Option<Program>> = tasks.into_par_iter().map(|(bottleneck, api )| {
    //         let start_time = std::time::Instant::now();
    //         let program = synthesize_one_success_program_for_bottleneck(
    //             vec![api],
    //             &bottleneck,
    //             &observer,
    //             &deopt,
    //         );
    //         let time_consumed_for_synthesis = start_time.elapsed().as_secs_f64();
    //         let res = if program.is_err() {
    //             info!(
    //                 "failed to synthesize a program for bottleneck function, error: {:?}, time consumed: {}",
    //                 program.err(),
    //                 time_consumed_for_synthesis
    //             );
    //             None
    //         } else {
    //             Some(program.unwrap())
    //         };
    //         res
    //     }).collect();

    //     for program in new_programs {
    //         if program.is_none() {
    //             continue;
    //         }
    //         let mut program = program.unwrap();

    //         // todo: we should ensure the coverage of the program is collected
    //         let coverage: CodeCoverage = deopt.get_seed_coverage(program.id).unwrap();
    //         let unique_branches: HashMap<String, Vec<[usize; 8]>> =
    //             observer.has_unique_branch(&coverage);
    //         let has_new: bool = !unique_branches.is_empty();
    //         if has_new {
    //             program.update_quality(unique_branches, &deopt).unwrap();
    //             deopt
    //                 .update_seed_queue(program, &coverage, has_new)
    //                 .unwrap();
    //             observer.merge_coverage(&coverage);
    //             find_something_new = true;
    //         }
    //     }
    // }

    Ok(())
}
