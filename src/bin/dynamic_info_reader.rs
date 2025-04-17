use std::path::PathBuf;

use clap::Parser;
use prompt_fuzz::dynamic_analysis_helper::{
    DynamicInfoFromInstrumentation, InstrumentedFunction, InstrumentedJump,
    MyInstrumentationMonitor, StaticInfoFromInstrumentation,
};

#[derive(Parser, Debug)]
#[command(author = "Anonymous", name = "dynamic_info_reader")]
pub struct DynamicInfoCollectConfig {
    #[arg(short, long)]
    shm_file_path: PathBuf,
    #[arg(short, long)]
    static_info_file_path: PathBuf,
}

fn main() {
    let shm_file_path = DynamicInfoCollectConfig::parse().shm_file_path;
    let static_file_path = DynamicInfoCollectConfig::parse().static_info_file_path;
    let dynamic_info: DynamicInfoFromInstrumentation =
        MyInstrumentationMonitor::read_dynamic_info_from_file(&shm_file_path);
    let static_info: StaticInfoFromInstrumentation =
        MyInstrumentationMonitor::read_static_info_from_file(&static_file_path);
    for (api_id, jump_id_info) in dynamic_info.jumps_within_api_execution.iter() {
        let api_func_info = static_info
            .funcs
            .get(*api_id)
            .expect("API function info not found");
        for (jump_id, jump_dynamic_info) in jump_id_info.iter() {
            let jump_static_info: &InstrumentedJump = &static_info.jumps[*jump_id];
            let func_info: &InstrumentedFunction = &static_info.funcs[jump_static_info.func_index];
            println!(
                "API function: {}, jump location: {}:{}, jump true count: {}, jump false count: {}",
                api_func_info.signature,
                func_info.file_path,
                jump_static_info.line,
                jump_dynamic_info.jump_true_count,
                jump_dynamic_info.jump_false_count
            );
        }
    }
}
