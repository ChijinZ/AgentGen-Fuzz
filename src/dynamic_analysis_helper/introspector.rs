use eyre::{Result, WrapErr};
use std::path::PathBuf;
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
    pub para_len: usize,
    pub is_public: u64,
    pub is_private: u64,
}

pub struct OSSFuzzIntrospector {
    functions: Vec<FuzzIntrospectorFunction>,
}

impl OSSFuzzIntrospector {
    pub fn new(project_name: String, misc_dir: PathBuf) -> Result<Self> {
        let path = misc_dir.join("introspector_all_functions.json");
        let cached = path.try_exists()?;
        let bytes = if cached {
            std::fs::read(&path).wrap_err_with(|| format!("read {}", path.display()))?
        } else {
            reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()?
                .get("https://introspector.oss-fuzz.com/api/all-functions")
                .query(&[("project", project_name)])
                .send()
                .and_then(|r| r.error_for_status())
                .wrap_err("fetch Introspector data")?
                .bytes()?
                .to_vec()
        };
        let functions = Self::parse(&bytes)
            .wrap_err_with(|| format!("invalid Introspector data for {}", path.display()))?;
        if !cached {
            crate::refiner::state::atomic_write(&path, &bytes)?;
        }
        Ok(Self { functions })
    }

    pub fn get_uncovered_function_info(&self) -> Vec<FuzzIntrospectorFunction> {
        self.functions
            .iter()
            .filter(|f| f.runtime_coverage_percent < 0.1)
            .cloned()
            .collect()
    }

    pub fn get_all_functions_info(&self) -> &[FuzzIntrospectorFunction] {
        &self.functions
    }

    fn parse(bytes: &[u8]) -> Result<Vec<FuzzIntrospectorFunction>> {
        let json: serde_json::Value = serde_json::from_slice(bytes)?;
        let functions = json
            .get("functions")
            .and_then(|v| v.as_array())
            .ok_or_else(|| eyre::eyre!("missing functions array"))?;
        let mut result = Vec::new();
        for function in functions {
            let item = (|| -> Option<FuzzIntrospectorFunction> {
                let debug_summary = function.get("debug_summary")?;
                let source = debug_summary.get("source")?;
                let func_signature_elems = debug_summary.get("func_signature_elems")?;
                let params = func_signature_elems.get("params")?.as_array()?;

                let source_file = source.get("source_file")?.as_str()?.to_string();
                let source_line = source.get("source_line")?.as_str()?.parse::<u64>().ok()?;
                let function_name = function.get("function_name")?.as_str()?.to_string();
                let raw_function_name = function.get("raw_function_name")?.as_str()?.to_string();
                let function_signature = function.get("function_signature")?.as_str()?.to_string();
                let runtime_coverage_percent =
                    function.get("runtime_coverage_percent")?.as_f64()?;
                let accummulated_complexity = function.get("accummulated_complexity")?.as_u64()?;
                let is_public = debug_summary.get("is_public")?.as_u64()?;
                let is_private = debug_summary.get("is_private")?.as_u64()?;
                let para_len = params.len();

                Some(FuzzIntrospectorFunction {
                    source_file,
                    source_line,
                    function_name,
                    raw_function_name,
                    function_signature,
                    runtime_coverage_percent,
                    accummulated_complexity,
                    para_len,
                    is_public,
                    is_private,
                })
            })();

            if let Some(f) = item {
                result.push(f);
            } else {
                continue;
            }
        }
        eyre::ensure!(
            functions.is_empty() || !result.is_empty(),
            "no valid function records"
        );
        if result.len() != functions.len() {
            log::warn!(
                "ignored {} malformed function records",
                functions.len() - result.len()
            );
        }
        Ok(result)
    }
}
