use crate::{
    config::{self, get_library_name},
    program::{self, gadget::FuncGadget, Program, Quality},
    request, Deopt,
};
use async_openai::types::{ChatCompletionRequestMessage, CreateChatCompletionRequest};
use eyre::Result;
use log::info;
use regex::Regex;
use std::path::{Path, PathBuf};

pub(super) fn extract_drivers_from_dir(dir_path: &Path, deopt: &mut Deopt) -> Result<Vec<Program>> {
    let func_gadgets: &Vec<FuncGadget> = program::gadget::get_func_gadgets();
    info!("func_gadgets: {func_gadgets:?}");
    let rt = super::runtime()?;

    let mut programs: Vec<Program> = Vec::new();

    // Helper to scan one directory
    let re = Regex::new(r"(LLVMFuzzerTestOneInput)_\d+")?;
    let mut scan_dir = |path: &Path| -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(path)? {
            let entry: std::fs::DirEntry = entry?;
            let p: PathBuf = entry.path();
            if !p.is_file() {
                continue;
            }
            let content: String = std::fs::read_to_string(&p)?;
            let ext: Option<&std::ffi::OsStr> = p.extension();

            if content.contains("//<Prompt>")
                && content.contains("/*<Combination>:")
                && content.contains("<Quality>")
            {
                match Program::load_from_path(&p) {
                    Ok(mut program) => {
                        info!("load program from {p:?} with promptfuzz builtin");
                        program.set_ext(ext);
                        programs.push(program);
                    }
                    Err(e) => {
                        return Err(e.wrap_err(format!("load initial driver {}", p.display())));
                    }
                }
            } else {
                // Manually generated program: infer gadgets via LLM
                let driver_content = content;
                let driver_content = re.replace_all(&driver_content, "$1");

                let gadget_signatures: String = func_gadgets
                    .iter()
                    .map(|gadget| gadget.gen_signature())
                    .collect::<Vec<String>>()
                    .join("\n");

                let prompt_str: String = config::SYSTEM_EXTRACT_GADGET_TEMPLATE
                    .replace("{project}", &get_library_name())
                    .replace("{gadgets}", &gadget_signatures)
                    .replace("{driver}", &driver_content);
                let msg: ChatCompletionRequestMessage =
                    ChatCompletionRequestMessage::System(prompt_str.into());
                let req: CreateChatCompletionRequest =
                    request::create_chat_request(vec![msg], None, None)?;

                let llm_result = rt.block_on(request::get_chat_response(req))?;

                eyre::ensure!(
                    llm_result.choices.len() == 1,
                    "expected one API extraction response"
                );
                let content: String = llm_result.choices[0]
                    .message
                    .content
                    .clone()
                    .filter(|text| !text.trim().is_empty())
                    .ok_or_else(|| eyre::eyre!("missing response content"))?;
                info!("content: {content:?}");
                let returned_signatures: Vec<String> = content
                    .lines()
                    .map(|line| line.trim())
                    .filter(|line| !line.is_empty())
                    .map(|line| line.trim_matches('`'))
                    .map(|line| line.trim_matches('"'))
                    .map(|line| line.to_string())
                    .collect();

                info!("LLM returned signatures (raw): {returned_signatures:?}");

                use std::collections::HashMap;
                let sig_to_gadget: HashMap<String, &FuncGadget> = func_gadgets
                    .iter()
                    .map(|g| (g.gen_signature(), g))
                    .collect();

                let mut program = Program::new(&driver_content);
                program.combination = returned_signatures
                    .iter()
                    .filter_map(|sig| sig_to_gadget.get(sig))
                    .copied()
                    .filter(|func_gadget| driver_content.contains(&func_gadget.name))
                    .collect();
                program.set_ext(ext);
                info!(
                    "LLM extracted signatures count: {:?}, verified func_gadgets length: {:?}",
                    returned_signatures.len(),
                    program.combination.len()
                );
                info!("load program from {p:?} with LLM");
                programs.push(program);
            }
        }
        Ok(())
    };

    // 1) Original dir
    scan_dir(dir_path)?;

    // Also accept previously generated drivers in the legacy presentation directory.
    let misc_new = deopt
        .get_library_misc_dir()?
        .join(config::NEW_DRIVERS_DIR_NAME);
    info!("also scanning new drivers dir: {misc_new:?}");
    scan_dir(&misc_new)?;

    for program in &mut programs {
        program.set_quality(Quality::default());
        program.id = deopt.inc_seed_id();
    }

    Ok(programs)
}
