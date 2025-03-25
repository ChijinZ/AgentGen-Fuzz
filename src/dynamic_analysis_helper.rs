use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, HashSet},
    hash::{Hash, Hasher},
    path::PathBuf,
    time::Duration,
};

use log::info;
use serde::{Deserialize, Serialize};
use std::io::Write;
use strsim::normalized_levenshtein;
use wait_timeout::ChildExt;

use crate::{
    deopt::Deopt,
    execution::Executor,
    program::{serde::Serialize as PSerialize, Program},
};
use rand::random;
use rayon::prelude::*;

pub fn find_bottleneck_functions(
    inspector: &OSSFuzzIntrospector,
    instrumentor: &MyInstrumentationMonitor,
) -> BinaryHeap<BottleneckFunction> {
    let mut result: BinaryHeap<BottleneckFunction> = BinaryHeap::new();

    let uncovered_functions: Vec<FuzzIntrospectorFunction> =
        inspector.get_uncovered_function_info();
    let static_info_lock = instrumentor.static_info.lock().unwrap(); // lock it
    let all_instrumented_functions: &[InstrumentedFunction] = &static_info_lock.funcs.as_slice();
    let mut function_index_map: HashMap<usize, usize> = HashMap::new();
    for (oss_func_index, oss_function) in uncovered_functions.iter().enumerate() {
        for (instrumented_func_index, instrumented_function) in
            all_instrumented_functions.iter().enumerate()
        {
            if is_same_function(instrumented_function, oss_function) {
                function_index_map.insert(oss_func_index, instrumented_func_index);
                break;
            }
        }
        info!("cannot find function: {:?}", oss_function);
    }
    drop(static_info_lock); // unlock it

    unimplemented!();

    return result;
}

pub fn is_same_function(
    function1: &InstrumentedFunction,
    function2: &FuzzIntrospectorFunction,
) -> bool {
    if function1.signature == function2.function_signature {
        return true;
    }

    if function1.name != function2.raw_function_name {
        return false;
    }

    let signature_similarity = calculate_edit_distance_rate_of_two_names(
        &function1.signature,
        &function2.function_signature,
    );
    if signature_similarity > 0.9 {
        return true;
    }
    return false;
}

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
        let file = std::fs::File::open(file_path).unwrap();
        let reader = std::io::BufReader::new(file);
        let json: serde_json::Value = serde_json::from_reader(reader).unwrap();
        let functions = json.as_array().unwrap();
        let mut result = Vec::new();
        for function in functions {
            let source_file = function["source_file"].as_str().unwrap().to_string();
            let source_line = function["source_line"].as_u64().unwrap();
            let function_name = function["function_name"].as_str().unwrap().to_string();
            let raw_function_name = function["raw_function_name"].as_str().unwrap().to_string();
            let function_signature = function["function_signature"].as_str().unwrap().to_string();
            let runtime_coverage_percent = function["runtime_coverage_percent"].as_f64().unwrap();
            let accummulated_complexity = function["accummulated_complexity"].as_u64().unwrap();
            let is_public = function["is_public"].as_u64().unwrap();
            let is_private = function["is_private"].as_u64().unwrap();
            result.push(FuzzIntrospectorFunction {
                source_file,
                source_line,
                function_name,
                raw_function_name,
                function_signature,
                runtime_coverage_percent,
                accummulated_complexity,
                is_public,
                is_private,
            });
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

use std::sync::Mutex;

#[derive(Debug, Serialize, Deserialize)]
pub struct MyInstrumentationMonitor {
    pub project_name: String,
    pub misc_dir: PathBuf,
    /// global static information. Initially, it is from the default driver's
    /// binary. Then, it will be updated by other drivers' binaries.
    pub static_info: Mutex<StaticInfoFromInstrumentation>,
    /// global dynamic information collected from each driver's binary. Updated
    /// as we try more and more drivers.
    pub dynamic_info: Mutex<DynamicInfoForAnalysis>,
}

impl MyInstrumentationMonitor {
    pub fn new(project_name: String, misc_dir: PathBuf, project_build_dir: PathBuf) -> Self {
        let static_info = Mutex::new(Self::get_static_info(project_build_dir).unwrap());
        let dynamic_info = Mutex::new(DynamicInfoForAnalysis::default());
        Self {
            project_name,
            misc_dir,
            static_info,
            dynamic_info,
        }
    }

    fn get_dir_for_monitor(&self) -> PathBuf {
        let dir_path = self.misc_dir.join("monitor_normal_fuzz");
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

    fn get_driver_file_path_for_monitor(&self, program_id: usize) -> PathBuf {
        let file_name = format!("id_{number:>0width$}.cc", number = program_id, width = 6);
        let file_path: PathBuf = self
            .get_program_dir_for_monitor(program_id)
            .join(&file_name);
        return file_path;
    }

    fn get_driver_normal_binary_path(&self, program_id: usize) -> PathBuf {
        let driver_path: PathBuf = self.get_driver_file_path_for_monitor(program_id);
        let normal_binary_path: PathBuf = driver_path.with_extension("out");
        return normal_binary_path;
    }

    fn get_normal_run_corpus_dir(&self, program_id: usize) -> PathBuf {
        let corpus_dir = self.get_program_dir_for_monitor(program_id).join("corpus");
        if !corpus_dir.exists() {
            std::fs::create_dir_all(&corpus_dir).unwrap();
        }
        return corpus_dir;
    }

    fn get_driver_instrumented_binary_path(&self, program_id: usize) -> PathBuf {
        let driver_path: PathBuf = self.get_driver_file_path_for_monitor(program_id);
        let instrumented_binary_path: PathBuf = driver_path.with_extension("instr_out");
        return instrumented_binary_path;
    }

    fn get_driver_static_info_path(&self, program_id: usize) -> PathBuf {
        let instrumented_binary_path: PathBuf =
            self.get_driver_instrumented_binary_path(program_id);
        let static_info_path: PathBuf =
            PathBuf::from(instrumented_binary_path.to_str().unwrap().to_string() + ".staticinfo");
        return static_info_path;
    }

    /// run each driver for a while to collect their corpus,
    /// and then use the corpus to collect dynamic information.
    /// In this way, for each driver, we can collect the dynamic information
    pub fn run_drivers_and_collect_dynamic_info(
        &mut self,
        drivers: &[Program],
        executor: &Executor,
        deopt: &Deopt,
    ) {
        let mut driver_paths: Vec<PathBuf> = Vec::new();
        for program in drivers.iter() {
            let temp_path: PathBuf = self.get_driver_file_path_for_monitor(program.id);

            let mut content: String = String::new();
            content.push_str(crate::deopt::utils::format_library_header_strings(&deopt));
            content.push_str(&program.serialize());
            std::fs::write(&temp_path, content).unwrap();
            driver_paths.push(temp_path);
        }

        // normal execution for all drivers **in parallel**
        let normal_execution_tasks: Vec<(&Program, &PathBuf)> =
            drivers.iter().zip(driver_paths.iter()).collect::<Vec<_>>();
        normal_execution_tasks
            .par_iter()
            .for_each(|(driver, driver_path)| {
                let fuzzer_binary_path: PathBuf = self.get_driver_normal_binary_path(driver.id);
                let corpus_dir: PathBuf = self.get_normal_run_corpus_dir(driver.id);

                executor
                    .compile(
                        vec![driver_path],
                        &fuzzer_binary_path,
                        crate::execution::Compile::FUZZER,
                    )
                    .unwrap();

                // execute fuzzer for duration timeout.
                let res = executor.execute_fuzzer(
                    &fuzzer_binary_path,
                    vec![&corpus_dir, &deopt.get_library_shared_corpus_dir().unwrap()],
                );
                if let Err(err) = res {
                    info!("id: {}, error: {:?}", driver.id, err);
                } else {
                    info!("id: {}, normal run success", driver.id);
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
            .par_iter()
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
                let static_info_path: PathBuf = self.get_driver_static_info_path(driver.id);
                let static_info_of_this_driver: StaticInfoFromInstrumentation =
                    Self::read_static_info_from_file(&static_info_path);

                let mut accumulated_dynamic_info: DynamicInfoFromInstrumentation =
                    DynamicInfoFromInstrumentation::default();

                // iterate over the corpus, run the binary with each input
                for entry in std::fs::read_dir(corpus_path).unwrap() {
                    let entry = entry.unwrap();
                    if !entry.path().is_file() {
                        continue;
                    }
                    let input_path: PathBuf = entry.path();
                    let dynamic_info: DynamicInfoFromInstrumentation =
                        Self::run_an_input_to_collect_dynamic_info(
                            driver.id,
                            executor,
                            &instrumented_binary_path,
                            &input_path,
                        );
                    accumulated_dynamic_info.merge(&dynamic_info);
                }

                let mut global_static_info = self.static_info.lock().unwrap(); // lock it
                let mut global_dynamic_info = self.dynamic_info.lock().unwrap(); // lock it

                let (old_new_func_id_map, old_new_jump_id_map) =
                    global_static_info.collibrate_and_update_from(&static_info_of_this_driver);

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
    ) -> DynamicInfoFromInstrumentation {
        assert!(
            instrumented_binary_path.exists(),
            "instrumented binary not found"
        );

        let random_suffix: usize = random();
        let dynamic_info_path: String = input_path.to_str().unwrap().to_string()
            + random_suffix.to_string().as_str()
            + ".dynamicinfo.json";
        let mut child: std::process::Child = executor.spawn(
            &instrumented_binary_path,
            vec!["-runs=1", &input_path.to_str().unwrap()],
            vec![("MY_DYNAMIC_INFO_FILE", &dynamic_info_path)],
            None,
            None,
            false,
        );
        match child.wait_timeout(Duration::from_secs(20)) {
            Ok(Some(_status)) => {}
            Ok(None) => {
                child.kill().unwrap();
            }
            Err(err) => {
                info!("id: {}, input_path: {:?}, error: {:?}", id, input_path, err);
            }
        }
        let dynamic_info_path: PathBuf = PathBuf::from(dynamic_info_path);
        assert!(dynamic_info_path.exists(), "dynamic info not found");

        let dynamic_info: DynamicInfoFromInstrumentation =
            Self::read_dynamic_info_from_file(&dynamic_info_path);

        // remove the dynamic info file
        std::fs::remove_file(&dynamic_info_path).unwrap();

        return dynamic_info;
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
        return None;
    }

    fn read_static_info_from_file(file_path: &PathBuf) -> StaticInfoFromInstrumentation {
        let file =
            std::fs::File::open(file_path).expect(&format!("file not found: {:?}", file_path));
        let reader = std::io::BufReader::new(file);
        let static_info: StaticInfoFromInstrumentation = serde_json::from_reader(reader).unwrap();
        return static_info;
    }

    fn read_dynamic_info_from_file(file_path: &PathBuf) -> DynamicInfoFromInstrumentation {
        let file = std::fs::File::open(file_path).unwrap();
        let reader = std::io::BufReader::new(file);
        let dynamic_info: DynamicInfoFromInstrumentation = serde_json::from_reader(reader).unwrap();
        return dynamic_info;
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
            let self_jump_map = self
                .jumps_within_api_execution
                .entry(*api_id)
                .or_insert(HashMap::new());

            for (jump_id, jump_info) in jump_map.iter() {
                let self_jump_info = self_jump_map
                    .entry(*jump_id)
                    .or_insert_with(Default::default);
                self_jump_info.merge(jump_info);
            }
        }

        for (api_id, func_map) in other.funcs_within_api_execution.iter() {
            let self_func_map = self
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
    /// is generated from the collibrate_and_update_from() function. It garantees that all the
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
    pub traces_for_function: HashMap<usize, JumpSetMappingToDriver>,
}

impl DynamicInfoForAnalysis {
    pub fn update_from_dynamic_info(
        &mut self,
        dynamic_info: DynamicInfoFromInstrumentation,
        static_info: &StaticInfoFromInstrumentation,
        old_new_func_id_map: &HashMap<usize, usize>,
        old_new_jump_id_map: &HashMap<usize, usize>,
        driver_id: usize,
    ) {
        let callibrated_dynamic_info: DynamicInfoFromInstrumentation =
            dynamic_info.transform_func_id_and_jump_id(old_new_func_id_map, old_new_jump_id_map);

        for (api_id, jump_map) in callibrated_dynamic_info.jumps_within_api_execution.iter() {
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
    }
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct JumpSetMappingToDriver {
    // a vec of sorted jump ids -> a set of (driver id, api id)
    // it tells us for this jump set, which driver has executed this jump set,
    // and which api function in this driver visited this jump set.
    // all the jump true/false counts are become 0 or 1.
    inner_map: HashMap<Vec<DynamicJumpInfo>, HashSet<(usize, usize)>>,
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
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct ConditionalJump {
    pub jump_direction: usize,
    pub jump_id: usize,
    pub jump_type: String,
}

type ConditionalJumpPath = Vec<ConditionalJump>;

// caller -> {callee -> paths}
type PathSensitiveCallGraph = HashMap<usize, HashMap<usize, Vec<ConditionalJumpPath>>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticInfoFromInstrumentation {
    #[serde(rename = "APIs")]
    pub apis: Vec<usize>,
    #[serde(rename = "CallGraph")]
    pub call_graph: PathSensitiveCallGraph,
    #[serde(rename = "Funcs")]
    pub funcs: Vec<InstrumentedFunction>,
    #[serde(rename = "Jumps")]
    pub jumps: Vec<InstrumentedJump>,
}

impl StaticInfoFromInstrumentation {
    /// collibrate the static information from other source, and merge them into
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
    pub fn collibrate_and_update_from(
        &mut self,
        other: &StaticInfoFromInstrumentation,
    ) -> (HashMap<usize, usize>, HashMap<usize, usize>) {
        // we refer to "old" as the "other", and "new" as the updated "self"
        let mut old_new_func_id_map: HashMap<usize, usize> = HashMap::new();
        let mut old_new_jump_id_map: HashMap<usize, usize> = HashMap::new();

        // record its new function id in the updated "self"
        let mut functions_in_other_but_not_in_current_self: HashSet<usize> = HashSet::new();

        // first, we need to match the functions
        for (old_func_id, old_func) in other.funcs.iter().enumerate() {
            let mut matched = false;
            for (new_func_id, new_func) in self.funcs.iter().enumerate() {
                if new_func.signature == old_func.signature {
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
                assert_eq!(
                    old_jump_ids.len(),
                    new_jump_ids.len(),
                    "old: {:?}, new: {:?}",
                    old_jump_ids,
                    new_jump_ids
                );
                for (old_jump_id, new_jump_id) in old_jump_ids.iter().zip(new_jump_ids.iter()) {
                    old_new_jump_id_map.insert(*old_jump_id, *new_jump_id);
                }
            }
        }

        // Third, we need to update the call graph.
        // Basically, we only need to append the paths to the current self's call graph.
        // Be careful that the function id and jump id in the paths should be updated.
        for (old_caller_id, old_callee_map) in other.call_graph.iter() {
            let new_caller_id: usize = *old_new_func_id_map.get(old_caller_id).unwrap();
            let new_callee_map: &mut HashMap<usize, Vec<Vec<ConditionalJump>>> = self
                .call_graph
                .entry(new_caller_id)
                .or_insert(HashMap::new());

            for (old_callee_id, old_paths) in old_callee_map.iter() {
                let new_callee_id = *old_new_func_id_map.get(old_callee_id).unwrap();
                let new_paths: Vec<ConditionalJumpPath> = old_paths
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstrumentedJump {
    pub col: u64,
    pub func_index: usize,
    pub jump_id: usize,
    pub line: u64,
    #[serde(rename = "type")]
    pub jump_type: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstrumentedFunction {
    pub name: String,
    pub signature: String,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub start_line: u64,
    pub start_scope_line: u64,
    pub end_line: u64,
    pub file_path: String,
    pub func_index: usize,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BottleneckFunction {
    pub function: InstrumentedFunction,
    pub most_relevant_driver_id: usize,
    pub most_relevant_caller_id: usize,
    pub most_relevant_path: ConditionalJumpPath,
    pub score: u64,
}

impl Ord for BottleneckFunction {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score.cmp(&other.score)
    }
}

impl PartialOrd for BottleneckFunction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.score.cmp(&other.score))
    }
}
