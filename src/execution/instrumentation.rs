//! CUSTOM compilation owns plugin activation, output identity and protocol checks.
use super::*;
use crate::config::{InstrumentationConfig, InstrumentationMode};
use crate::dynamic_analysis_helper::StaticInfoFromInstrumentation;

pub(super) struct CustomBuild {
    config: InstrumentationConfig,
    metadata: PathBuf,
    build_id: String,
    output: PathBuf,
    compiler: OsString,
    runtime: PathBuf,
    opt_scratch: Option<tempfile::TempDir>,
}

impl CustomBuild {
    pub fn prepare(cmd: &mut Command, out: &Path) -> Result<Self> {
        Self::prepare_with_config(
            cmd,
            out,
            InstrumentationConfig::from_env()?,
            config::instrumentation_runtime_path()?,
        )
    }

    fn prepare_with_config(
        cmd: &mut Command,
        out: &Path,
        config: InstrumentationConfig,
        runtime: PathBuf,
    ) -> Result<Self> {
        cmd.arg("-Xlinker").arg(&runtime);
        let prefix = cmd
            .get_envs()
            .find_map(|(key, value)| {
                (key == "MY_OUTPUT_FILE_NAME")
                    .then(|| value.map(PathBuf::from))
                    .flatten()
            })
            .or_else(|| std::env::var_os("MY_OUTPUT_FILE_NAME").map(PathBuf::from))
            .unwrap_or_else(|| out.to_path_buf());
        let prefix = if prefix.is_absolute() {
            prefix
        } else {
            std::env::current_dir()?.join(prefix)
        };
        cmd.env("MY_OUTPUT_FILE_NAME", &prefix);
        let metadata = PathBuf::from(format!("{}.staticinfo.json", prefix.display()));
        let build_id = crate::refiner::state::new_run_id();
        let mut opt_scratch = None;
        match config.mode {
            InstrumentationMode::LegacyBuiltin => {
                // Preserve explicit legacy false/true settings, including inherited env.
                cmd.env("AGENTGEN_PLUGIN_ENABLE", "0");
                if !cmd
                    .get_envs()
                    .any(|(k, _)| k == "ENABLE_MY_INSTRUMENTATION")
                    && std::env::var_os("ENABLE_MY_INSTRUMENTATION").is_none()
                {
                    cmd.env("ENABLE_MY_INSTRUMENTATION", "true");
                }
            }
            mode => {
                // The customized LLVM-17 also has a builtin pass, enabled only
                // by the literal "true". Never enable both implementations.
                cmd.env("ENABLE_MY_INSTRUMENTATION", "false")
                    .env(
                        "AGENTGEN_PLUGIN_ENABLE",
                        if mode == InstrumentationMode::LtoPlugin {
                            "1"
                        } else {
                            "0"
                        },
                    )
                    .env("AGENTGEN_INSTRUMENTATION_BUILD_ID", &build_id)
                    .arg("-flto=full")
                    .arg("-fuse-ld=lld");
                if mode == InstrumentationMode::LtoPlugin {
                    cmd.arg(format!(
                        "-Wl,--load-pass-plugin={}",
                        config.plugin_path.as_ref().unwrap().display()
                    ));
                } else {
                    let scratch = tempfile::tempdir()?;
                    cmd.arg("-Wl,--plugin-opt=emit-llvm")
                        .arg("-o")
                        .arg(scratch.path().join("linked.bc"));
                    opt_scratch = Some(scratch);
                }
                // LLD can report a plugin loading error but still succeed. A
                // stale metadata file must never satisfy the post-link check.
                match std::fs::remove_file(&metadata) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(Self {
            config,
            metadata,
            build_id,
            output: out.to_path_buf(),
            compiler: cmd.get_program().to_owned(),
            runtime,
            opt_scratch,
        })
    }

    pub fn finish(&self, executor: &Executor, timeout: Option<Duration>) -> Result<()> {
        let deadline = timeout.map(|t| std::time::Instant::now() + t);
        let run = |cmd: &mut Command| -> Result<()> {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let output = if let Some(deadline) = deadline {
                let left = deadline
                    .checked_duration_since(std::time::Instant::now())
                    .ok_or_else(|| eyre::eyre!("explicit_opt compilation timed out"))?;
                compiler_output_timeout(cmd, false, left)?
            } else {
                compiler_output(cmd, false)?
            };
            eyre::ensure!(
                output.status.success(),
                "explicit_opt stage failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(())
        };
        if let Some(scratch) = &self.opt_scratch {
            let after = scratch.path().join("instrumented.bc");
            let opt_program = Path::new(&self.compiler)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join("opt"))
                .unwrap_or_else(|| PathBuf::from("opt"));
            let mut opt = Command::new(opt_program);
            opt.arg(format!(
                "-load-pass-plugin={}",
                self.config.plugin_path.as_ref().unwrap().display()
            ))
            .args(["-passes=agentgen-instrumentation,verify", "-verify-each"])
            .arg(scratch.path().join("linked.bc"))
            .arg("-o")
            .arg(&after)
            .env("ENABLE_MY_INSTRUMENTATION", "false")
            .env("AGENTGEN_PLUGIN_ENABLE", "1")
            .env("AGENTGEN_INSTRUMENTATION_BUILD_ID", &self.build_id)
            .env(
                "MY_OUTPUT_FILE_NAME",
                self.metadata
                    .to_string_lossy()
                    .trim_end_matches(".staticinfo.json"),
            );
            run(&mut opt)?;
            let mut link = Command::new(&self.compiler);
            link.arg(after)
                .args(config::CUSTOM_FLAGS)
                .arg("-Xlinker")
                .arg(&self.runtime)
                .arg("-o")
                .arg(&self.output)
                .env("ENABLE_MY_INSTRUMENTATION", "false")
                .env("AGENTGEN_PLUGIN_ENABLE", "0");
            executor.deopt.add_extra_c_flags(&mut link)?;
            run(&mut link)?;
        }
        if self.config.mode != InstrumentationMode::LegacyBuiltin {
            let bytes = std::fs::read(&self.metadata).map_err(|e| {
                eyre::eyre!(
                    "instrumentation did not emit {}: {e}",
                    self.metadata.display()
                )
            })?;
            let info: StaticInfoFromInstrumentation = serde_json::from_slice(&bytes)?;
            info.validate_protocol()?;
            eyre::ensure!(
                !info.is_legacy_protocol() && info.build_id == self.build_id,
                "missing or stale plugin metadata in {}",
                self.metadata.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_plugin_path() -> PathBuf {
        std::env::var_os("AGENTGEN_TEST_PASS_PLUGIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("llvm-plugin/build/libAgentGenInstrumentation.so")
            })
    }

    #[test]
    fn plugin_activation_rejects_stale_missing_and_wrong_protocol_outputs() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("fixture");
        let metadata = root.path().join("fixture.staticinfo.json");
        std::fs::write(&metadata, "stale").unwrap();
        let mut cmd = Command::new("clang++");
        cmd.env("ENABLE_MY_INSTRUMENTATION", "true");
        let config = InstrumentationConfig {
            mode: InstrumentationMode::LtoPlugin,
            plugin_path: Some(PathBuf::from("/absolute/plugin.so")),
        };
        let runtime = root.path().join("libinstrument_runtime.so");
        let build =
            CustomBuild::prepare_with_config(&mut cmd, &out, config, runtime.clone()).unwrap();
        assert!(cmd.get_args().any(|arg| arg == runtime.as_os_str()));
        assert!(!metadata.exists());
        let env: HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            env[OsStr::new("ENABLE_MY_INSTRUMENTATION")],
            Some(OsStr::new("false"))
        );
        assert_eq!(
            env[OsStr::new("AGENTGEN_PLUGIN_ENABLE")],
            Some(OsStr::new("1"))
        );
        assert!(cmd
            .get_args()
            .any(|a| a == "-Wl,--load-pass-plugin=/absolute/plugin.so"));
        assert!(build.finish(&Executor::default(), None).is_err());
        let legacy = StaticInfoFromInstrumentation::default();
        std::fs::write(&metadata, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(build.finish(&Executor::default(), None).is_err());
        let mut info = StaticInfoFromInstrumentation {
            schema_version: 1,
            runtime_abi_version: 1,
            pass_version: "1.0.0".into(),
            llvm_version: "17.0.6".into(),
            build_id: "stale".into(),
            capabilities: [
                "function_hits",
                "branch_directions",
                "api_slots",
                "invoke_apis",
                "ir_condition",
            ]
            .map(String::from)
            .to_vec(),
            ..Default::default()
        };
        std::fs::write(&metadata, serde_json::to_vec(&info).unwrap()).unwrap();
        assert!(build.finish(&Executor::default(), None).is_err());
        info.build_id = build.build_id.clone();
        for version in ["17.0.6", "20.1.2"] {
            info.llvm_version = version.into();
            std::fs::write(&metadata, serde_json::to_vec(&info).unwrap()).unwrap();
            build.finish(&Executor::default(), None).unwrap();
        }
        info.llvm_version = "19.1.7".into();
        std::fs::write(&metadata, serde_json::to_vec(&info).unwrap()).unwrap();
        assert!(build.finish(&Executor::default(), None).is_err());
        info.llvm_version = "20.1.2".into();
        info.runtime_abi_version = 99;
        std::fs::write(&metadata, serde_json::to_vec(&info).unwrap()).unwrap();
        assert!(build.finish(&Executor::default(), None).is_err());
    }

    #[test]
    fn executor_lto_plugin_has_one_entry_callback() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let llvm = std::env::var_os("AGENTGEN_TEST_LLVM_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("llvm/llvm-17/release/INSTALL/bin"));
        let Ok(runtime) = config::instrumentation_runtime_path() else {
            eprintln!("SKIP Executor LTO regression: build the instrumentation runtime");
            return;
        };
        let plugin = test_plugin_path();
        if !llvm.join("clang++").is_file() || !runtime.is_file() || !plugin.is_file() {
            eprintln!("SKIP Executor LTO regression: LLVM, runtime and built plugin required");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("fixture.cc");
        std::fs::write(&source, r#"
#include <stddef.h>
extern "C" __attribute__((noinline)) int api(int x) { return x == 7 ? 1 : 0; }
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) { return size ? api(*data) : 0; }
int main() { unsigned char data = 7; LLVMFuzzerTestOneInput(&data, 1); return 0; }
"#).unwrap();
        let out = root.path().join("fixture");
        let mut cmd = Command::new(llvm.join("clang++"));
        cmd.args(["-O0", "-g", "-flto", "-fuse-ld=lld"])
            .arg(&source)
            .arg("-o")
            .arg(&out)
            .env("ENABLE_MY_INSTRUMENTATION", "true");
        let build = CustomBuild::prepare_with_config(
            &mut cmd,
            &out,
            InstrumentationConfig {
                mode: InstrumentationMode::LtoPlugin,
                plugin_path: Some(plugin.canonicalize().unwrap()),
            },
            runtime,
        )
        .unwrap();
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        build.finish(&Executor::default(), None).unwrap();
        let info: StaticInfoFromInstrumentation =
            serde_json::from_slice(&std::fs::read(&build.metadata).unwrap()).unwrap();
        assert!(info
            .funcs
            .iter()
            .any(|f| f.name == "LLVMFuzzerTestOneInput"));
        let ir = Command::new(llvm.join("llvm-dis"))
            .arg(out.with_extension("after_instr.bc"))
            .args(["-o", "-"])
            .output()
            .unwrap();
        let text = String::from_utf8(ir.stdout).unwrap();
        let body = text
            .split("@api(")
            .nth(1)
            .unwrap()
            .split("\n}")
            .next()
            .unwrap();
        assert_eq!(
            body.matches("call void @__my_instr_function_enter").count(),
            1
        );
        let bitmap = root.path().join("bitmap");
        assert!(Command::new(&out)
            .env("MY_DYNAMIC_INFO_FILE", &bitmap)
            .status()
            .unwrap()
            .success());
        let api = info
            .funcs
            .iter()
            .find(|f| f.name == "api")
            .unwrap()
            .func_index;
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(bitmap).unwrap();
        file.seek(SeekFrom::Start(
            128 * (1 << 19) * 2 + (1 << 20) + api as u64,
        ))
        .unwrap();
        let mut count = [0];
        file.read_exact(&mut count).unwrap();
        assert_eq!(count, [1]);
    }
    #[test]
    fn explicit_opt_links_and_validates_versioned_metadata() {
        let Ok(runtime) = config::instrumentation_runtime_path() else {
            eprintln!("SKIP explicit_opt regression: build the instrumentation runtime");
            return;
        };
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let llvm = std::env::var_os("AGENTGEN_TEST_LLVM_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("llvm/llvm-17/release/INSTALL/bin"));
        let plugin = test_plugin_path();
        if !llvm.join("clang++").is_file() || !plugin.is_file() || !runtime.is_file() {
            eprintln!("SKIP explicit_opt regression: LLVM, runtime and built plugin required");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("fixture.cc");
        std::fs::write(
            &source,
            r#"
#include <stddef.h>
extern "C" __attribute__((noinline)) int api(int x) { return x == 7; }
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) { return n ? api(*d) : 0; }
"#,
        )
        .unwrap();
        let out = root.path().join("fixture");
        let mut cmd = Command::new(llvm.join("clang++"));
        cmd.arg(&source)
            .args(config::CUSTOM_FLAGS.iter().copied())
            .arg("-o")
            .arg(&out)
            .env("ENABLE_MY_INSTRUMENTATION", "true");
        let build = CustomBuild::prepare_with_config(
            &mut cmd,
            &out,
            InstrumentationConfig {
                mode: InstrumentationMode::ExplicitOpt,
                plugin_path: Some(plugin.canonicalize().unwrap()),
            },
            runtime,
        )
        .unwrap();
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        build
            .finish(&Executor::default(), Some(Duration::from_secs(15)))
            .unwrap();
        assert!(out.is_file());
        let input = root.path().join("input");
        std::fs::write(&input, [7u8]).unwrap();
        let bitmap = root.path().join("bitmap");
        let output = Command::new(out)
            .arg("-runs=1")
            .arg(input)
            .env("MY_DYNAMIC_INFO_FILE", &bitmap)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(bitmap.is_file());
    }

    #[test]
    fn llvm_profile_and_coverage_roundtrip() -> Result<()> {
        let Some(llvm) = std::env::var_os("AGENTGEN_TEST_LLVM_BIN").map(PathBuf::from) else {
            return Ok(());
        };
        let root = tempfile::tempdir()?;
        let source = root.path().join("coverage.cc");
        let binary = root.path().join("coverage");
        let profile = root.path().join("coverage.profraw");
        let merged = root.path().join("coverage.profdata");
        std::fs::write(
            &source,
            r#"
#include <stddef.h>
volatile int result;
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    if (size && data[0] == 7) result = 1;
    else result = 0;
    return 0;
}
"#,
        )?;
        let compiled = Command::new(llvm.join("clang++"))
            .args(config::COVERAGE_FLAGS)
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()?;
        eyre::ensure!(
            compiled.status.success(),
            "coverage compilation failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let input = root.path().join("input");
        std::fs::write(&input, [7u8])?;
        let executed = Command::new(&binary)
            .arg("-runs=1")
            .arg(input)
            .env("LLVM_PROFILE_FILE", &profile)
            .output()?;
        eyre::ensure!(
            executed.status.success(),
            "coverage fixture failed: {}",
            String::from_utf8_lossy(&executed.stderr)
        );
        Executor::merge_profdata(&vec![profile], &merged)?;
        let exported = Command::new(llvm.join("llvm-cov"))
            .arg("export")
            .arg(&binary)
            .arg("-instr-profile")
            .arg(merged)
            .output()?;
        eyre::ensure!(
            exported.status.success(),
            "coverage export failed: {}",
            String::from_utf8_lossy(&exported.stderr)
        );
        let coverage = crate::feedback::clang_coverage::CodeCoverage::from_slice(&exported.stdout)?;
        assert!(coverage.get_total_summary().count_covered_branches() > 0);
        Ok(())
    }
}
