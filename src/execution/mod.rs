pub mod ast;
pub mod logger;
pub mod pch;
pub mod process;
pub mod sanitize;

use self::logger::ProgramError;
use crate::config::{get_config, get_minimize_compile_flag};
use crate::program::libfuzzer::respawn_libfuzzer_process;
use crate::program::transform::Transformer;
use crate::{
    config::{self, get_library_name},
    deopt::utils::get_file_dirname,
    feedback::clang_coverage::CodeCoverage,
    program::shim::FuzzerShim,
    Deopt,
};
use eyre::Result;
use log::debug;
use rayon::ThreadPoolBuilder;
use regex::Regex;
use std::collections::HashMap;
use std::ffi::OsString;
use std::process::ChildStderr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::{
    ffi::OsStr,
    fmt::Debug,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use sysinfo::System;

use std::fmt::Write;

mod instrumentation;

#[derive(Debug, Clone, clap::ValueEnum)]
pub enum Compile {
    SANITIZE,
    FUZZER,
    COVERAGE,
    Minimize,
    CUSTOM,
}

#[derive(Default, Clone)]
pub struct Executor {
    pub header_cmd: String,
    /// lib could be dynamic or static library. static library ends with "_static.a"
    pub deopt: Deopt,
}

impl Executor {
    pub fn new(deopt: &Deopt) -> Result<Self> {
        let include_path = &deopt.get_library_build_header_path()?;

        let header_cmd = "-I".to_owned() + include_path.to_str().unwrap();
        check_clang()?;
        Ok(Self {
            header_cmd,
            deopt: deopt.clone(),
        })
    }

    fn get_compile_flags(&self, kind: Compile) -> (Vec<&'static str>, &'static PathBuf) {
        let (cflags, lib) = match kind {
            Compile::SANITIZE => {
                let flags = crate::config::SANITIZER_FLAGS.to_vec();
                let san_lib = crate::deopt::utils::get_san_lib_path(&self.deopt);
                (flags, san_lib)
            }
            Compile::FUZZER => {
                let flags = crate::config::FUZZER_FLAGS.to_vec();
                let fuzz_lib = crate::deopt::utils::get_fuzzer_lib_path(&self.deopt);
                (flags, fuzz_lib)
            }
            Compile::COVERAGE => {
                let flags = crate::config::COVERAGE_FLAGS.to_vec();
                let cov_lib = crate::deopt::utils::get_cov_lib_path(&self.deopt, false);
                (flags, cov_lib)
            }
            Compile::Minimize => {
                let mut flags = crate::config::FUZZER_FLAGS.to_vec();
                let min_flag = get_minimize_compile_flag();
                flags.push(&min_flag);
                let fuzz_lib = crate::deopt::utils::get_fuzzer_lib_path(&self.deopt);
                (flags, fuzz_lib)
            }
            Compile::CUSTOM => {
                let flags = crate::config::CUSTOM_FLAGS.to_vec();
                let fuzz_lib = crate::deopt::utils::get_custom_lib_path(&self.deopt);
                (flags, fuzz_lib)
            }
        };
        (cflags, lib)
    }

    /// compile programs into binary.
    pub fn compile(&self, programs: Vec<&Path>, out: &Path, kind: Compile) -> Result<()> {
        let disable_exceptions =
            matches!(kind, Compile::CUSTOM) && config::custom_can_disable_exceptions(&programs);
        let is_custom = matches!(kind, Compile::CUSTOM);
        let (cflags, lib) = self.get_compile_flags(kind);

        let mut use_cpp = false;
        for program in &programs {
            if program.extension().is_some() {
                let ext = program.extension().unwrap().to_string_lossy();
                if ext == "cpp" || ext == "cxx" || ext == "cc" {
                    use_cpp = true;
                    break;
                }
            }
        }

        let mut cmd = if use_cpp {
            Command::new("clang++")
        } else {
            Command::new("clang")
        };
        for program in &programs {
            cmd.arg(*program);
        }
        let include_fdp = "-I".to_owned() + Deopt::get_fdp_path()?.to_str().unwrap();

        let cmd = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .args(cflags.as_slice())
            .arg(&self.header_cmd)
            .arg(include_fdp)
            .arg("-g")
            .arg("-o")
            .arg(out)
            .arg(lib);
        self.deopt.add_extra_c_flags(cmd)?;
        let custom = if is_custom {
            Some(instrumentation::CustomBuild::prepare(cmd, out)?)
        } else {
            None
        };

        let output = compiler_output(cmd, disable_exceptions)
            .map_err(|err| eyre::eyre!("cannot launch compiler {:?}: {err}", cmd.get_program()))?;
        let success = output.status.success();
        if !success {
            eyre::bail!(
                "fail to compile {programs:?}\n, {}, \n{}",
                String::from_utf8_lossy(&output.stderr),
                pretty_command(&cmd)
            );
        }
        if let Some(custom) = custom {
            custom.finish(self, None)?;
        }
        Ok(())
    }

    /// compile programs into binary.
    pub fn compile_with_envs(
        &self,
        programs: Vec<&Path>,
        out: &Path,
        kind: Compile,
        env_vars: HashMap<String, String>,
    ) -> Result<()> {
        self.compile_with_envs_impl(programs, out, kind, env_vars, None)
    }

    pub fn compile_with_envs_timeout(
        &self,
        programs: Vec<&Path>,
        out: &Path,
        kind: Compile,
        env_vars: HashMap<String, String>,
        timeout: Duration,
    ) -> Result<()> {
        self.compile_with_envs_impl(programs, out, kind, env_vars, Some(timeout))
    }

    fn compile_with_envs_impl(
        &self,
        programs: Vec<&Path>,
        out: &Path,
        kind: Compile,
        env_vars: HashMap<String, String>,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let disable_exceptions =
            matches!(kind, Compile::CUSTOM) && config::custom_can_disable_exceptions(&programs);
        let is_custom = matches!(kind, Compile::CUSTOM);
        let (cflags, lib) = self.get_compile_flags(kind);

        let mut cmd = Command::new("clang++");
        for program in &programs {
            cmd.arg(*program);
        }
        let include_fdp = "-I".to_owned() + Deopt::get_fdp_path()?.to_str().unwrap();

        let cmd = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .args(cflags.as_slice())
            .arg(&self.header_cmd)
            .arg(include_fdp)
            .arg("-g")
            .arg("-o")
            .arg(out)
            .arg(lib)
            .envs(env_vars);
        self.deopt.add_extra_c_flags(cmd)?;
        let custom = if is_custom {
            Some(instrumentation::CustomBuild::prepare(cmd, out)?)
        } else {
            None
        };
        let started = std::time::Instant::now();

        let output = match timeout {
            Some(timeout) => compiler_output_timeout(cmd, disable_exceptions, timeout),
            None => compiler_output(cmd, disable_exceptions),
        }
        .map_err(|err| eyre::eyre!("cannot launch compiler {:?}: {err}", cmd.get_program()))?;
        let success = output.status.success();
        if !success {
            eyre::bail!(
                "fail to compile {programs:?}\n, {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if let Some(custom) = custom {
            let remaining = timeout.map(|t| t.saturating_sub(started.elapsed()));
            custom.finish(self, remaining)?;
        }
        Ok(())
    }

    pub fn spawn<S: AsRef<OsStr> + Debug>(
        &self,
        binary: &Path,
        extra_args: Vec<S>,
        extra_envs: Vec<(S, S)>,
        current_dir: Option<PathBuf>,
        stderr: Option<Stdio>,
        enough_timeout: bool,
    ) -> Child {
        self.try_spawn(
            binary,
            extra_args,
            extra_envs,
            current_dir,
            stderr,
            enough_timeout,
        )
        .expect("unable to spawn the fuzzer")
    }

    pub fn try_spawn<S: AsRef<OsStr> + Debug>(
        &self,
        binary: &Path,
        extra_args: Vec<S>,
        extra_envs: Vec<(S, S)>,
        current_dir: Option<PathBuf>,
        stderr: Option<Stdio>,
        enough_timeout: bool,
    ) -> Result<Child> {
        let mut exec = Command::new(binary);
        use std::os::unix::process::CommandExt;
        exec.process_group(0);
        for arg in &extra_args {
            exec.arg(arg);
        }

        for (key, val) in &extra_envs {
            exec.env(key, val);
        }

        let asan_options = self.deopt.get_asan_options();
        let rss_limit = format!(
            "-rss_limit_mb={}",
            self.deopt.config.rss_limit_mb.unwrap_or_default()
        );
        let current_dir = current_dir.unwrap_or(get_file_dirname(binary));
        let stderr = stderr.unwrap_or(Stdio::piped());
        let timeout = if enough_timeout {
            crate::config::SANITIZATION_TIMEOUT
        } else {
            crate::config::EXECUTION_TIMEOUT
        };

        let child = exec
            .current_dir(current_dir)
            .env("ASAN_OPTIONS", asan_options)
            .arg(rss_limit)
            .arg(format!("-timeout={}", timeout))
            .arg("-close_fd_mask=3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()?;
        Ok(child)
    }

    pub fn execute<S: AsRef<OsStr> + Debug>(
        &self,
        binary: &Path,
        extra_args: Vec<S>,
        extra_envs: Vec<(S, S)>,
        current_dir: Option<PathBuf>,
        stderr: Option<Stdio>,
        enough_timeout: bool,
    ) -> Result<Option<ProgramError>> {
        let child = self.try_spawn(
            binary,
            extra_args,
            extra_envs,
            current_dir,
            stderr,
            enough_timeout,
        )?;
        let timeout = if enough_timeout {
            crate::config::SANITIZATION_TIMEOUT
        } else {
            crate::config::EXECUTION_TIMEOUT
        };
        let result = process::wait_with_output_timeout(child, Duration::from_secs(timeout + 4))?;
        let err_msg = String::from_utf8_lossy(&result.output.stderr).into_owned();
        if result.timed_out || err_msg.contains("libFuzzer: timeout") {
            return Ok(Some(ProgramError::Hang(format!(
                "Execute hang: {}\n{}",
                binary.display(),
                err_msg
            ))));
        }
        if is_exit_normally(result.output.status.code()) {
            return Ok(None);
        }
        Ok(Some(ProgramError::Execute(err_msg)))
    }

    pub fn execute_pool(&self, binary: &Path, corpus: &Path) -> Result<Option<ProgramError>> {
        use rayon::prelude::*;
        let corpus_files = crate::deopt::utils::read_all_files_in_dir(corpus)?;
        let first_err = Mutex::new(None);
        let stop = AtomicBool::new(false);
        corpus_files
            .par_iter()
            .try_for_each(|corpus_file| -> Result<()> {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                if let Some(err) = self.execute(
                    binary,
                    vec![corpus_file.as_os_str()],
                    vec![],
                    None,
                    None,
                    false,
                )? {
                    if !stop.swap(true, Ordering::SeqCst) {
                        *first_err.lock().unwrap() = Some(err);
                    }
                }
                Ok(())
            })?;
        Ok(first_err.into_inner().unwrap())
    }

    pub fn execute_fuzzer(&self, fuzzer: &Path, corpus: Vec<&Path>, timeout: u64) -> Result<()> {
        // make up corpus for each standalone fuzzer.
        let dict = self.deopt.get_library_build_dict_path()?;

        let work_dir = fuzzer.parent().unwrap();
        let log_file: PathBuf = [PathBuf::from(work_dir), "fuzz.log".into()]
            .iter()
            .collect();

        let mut extra_args: Vec<OsString> = corpus
            .iter()
            .map(|x| x.as_os_str().to_os_string())
            .collect();
        if dict.exists() {
            let dict_arg = format!("-dict={}", dict.to_string_lossy());
            extra_args.push(OsString::from(dict_arg));
        }

        // disable leak detection
        // extra_args.push(OsString::from(format!("-detect_leaks=0")));
        // let extra_env = vec![(OsString::from("ASAN_OPTIONS"), OsString::from("detect_leaks=0"))];

        let mut child = process::ReapedChild::new(self.try_spawn(
            fuzzer,
            extra_args,
            vec![],
            None,
            Some(std::fs::File::create(&log_file)?.into()),
            false,
        )?);

        // let mut cost_time: u64 = 0;

        let mut next_cov_check = config::TIME_FOR_COVERAGE_NO_INCREASING;
        let mut previous_cov = None;
        let mut should_break = false;
        let start_time = std::time::Instant::now();
        loop {
            let cost_time = start_time.elapsed().as_secs();

            if cost_time >= timeout {
                should_break = true;
            }

            // no coverage gained during config::MIN_FUZZ_TIME, break
            if cost_time >= next_cov_check {
                let cov = parse_cov_from_log(&log_file)?;
                if let Some(cov) = cov {
                    if let Some(p_cov) = previous_cov {
                        if cov == p_cov {
                            should_break = true;
                        }
                    } else {
                        previous_cov = Some(cov)
                    }
                }
                // update next check time
                next_cov_check += config::TIME_FOR_COVERAGE_NO_INCREASING;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        log::debug!("fuzzer {fuzzer:?} exited with code: {:?}", status.code());
                        if let Some(childerr) = child.stderr.take() {
                            let err_msg = get_child_err(childerr);
                            log::debug!("Error: {err_msg}");
                        }
                    }

                    let err_msg = std::fs::read_to_string(log_file)?;
                    eyre::bail!("cost time: {cost_time} \n{err_msg}")
                }
                Ok(None) => {
                    log::trace!("{fuzzer:?} running.");
                    if should_break {
                        child.kill()?;
                        child.wait()?;
                        let real_cost_time = start_time.elapsed().as_secs();
                        log::debug!("fuzzer {fuzzer:?} normally break after {cost_time} seconds; the real cost time is {real_cost_time} seconds");
                        return Ok(());
                    }
                }
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    pub fn execute_fuzzer_long_term_with_fork(
        &self,
        fuzzer: &Path,
        corpus: Vec<&Path>,
        timeout: u64,
    ) -> Result<()> {
        // make up corpus for each standalone fuzzer.
        let dict = self.deopt.get_library_build_dict_path()?;

        let work_dir = fuzzer.parent().unwrap();
        let log_file: PathBuf = [PathBuf::from(work_dir), "fuzz.log".into()]
            .iter()
            .collect();

        let mut extra_args: Vec<OsString> = corpus
            .iter()
            .map(|x| x.as_os_str().to_os_string())
            .collect();
        if dict.exists() {
            let dict_arg = format!("-dict={}", dict.to_string_lossy());
            extra_args.push(OsString::from(dict_arg));
        }

        // enable fork mode and ignore crash
        extra_args.push(OsString::from(format!("-fork=1")));
        extra_args.push(OsString::from(format!("-ignore_crashes=1")));

        // disable leak detection
        // extra_args.push(OsString::from(format!("-detect_leaks=0")));
        // let extra_env = vec![(OsString::from("ASAN_OPTIONS"), OsString::from("detect_leaks=0"))];

        let mut child = process::ReapedChild::new(self.try_spawn(
            fuzzer,
            extra_args,
            vec![],
            None,
            Some(std::fs::File::create(&log_file)?.into()),
            false,
        )?);

        // let mut cost_time: u64 = 0;

        let mut next_cov_check = config::TIME_FOR_COVERAGE_NO_INCREASING;
        let mut previous_cov = None;
        let mut should_break = false;
        let start_time = std::time::Instant::now();
        loop {
            let cost_time = start_time.elapsed().as_secs();

            if cost_time >= timeout {
                should_break = true;
            }

            // no coverage gained during config::MIN_FUZZ_TIME, break
            if cost_time >= next_cov_check {
                let cov = parse_cov_from_log(&log_file)?;
                if let Some(cov) = cov {
                    if let Some(p_cov) = previous_cov {
                        if cov == p_cov {
                            should_break = true;
                        }
                    } else {
                        previous_cov = Some(cov)
                    }
                }
                // update next check time
                next_cov_check += config::TIME_FOR_COVERAGE_NO_INCREASING;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        log::debug!("fuzzer {fuzzer:?} exited with code: {:?}", status.code());
                        if let Some(childerr) = child.stderr.take() {
                            let err_msg = get_child_err(childerr);
                            log::debug!("Error: {err_msg}");
                        }
                    }

                    let err_msg = std::fs::read_to_string(log_file)?;
                    eyre::bail!("cost time: {cost_time} \n{err_msg}")
                }
                Ok(None) => {
                    log::trace!("{fuzzer:?} running.");
                    if should_break {
                        child.kill()?;
                        child.wait()?;
                        let real_cost_time = start_time.elapsed().as_secs();
                        log::debug!("fuzzer {fuzzer:?} normally break after {cost_time} seconds; the real cost time is {real_cost_time} seconds");
                        return Ok(());
                    }
                }
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    /// Run libFuzzer continuously until `timeout` seconds.
    /// If the fuzzer exits before the timeout, automatically restart it and continue.
    /// Unlike `execute_fuzzer`, this version does not use MIN_FUZZ_TIME coverage checks.
    pub fn execute_fuzzer_until_timeout(
        &self,
        fuzzer: &Path,
        corpus: Vec<&Path>,
        timeout: u64,
    ) -> Result<()> {
        let dict = self.deopt.get_library_build_dict_path()?;

        let work_dir = fuzzer.parent().unwrap();
        let log_file: PathBuf = [PathBuf::from(work_dir), "fuzz.log".into()]
            .iter()
            .collect();

        let mut base_args: Vec<OsString> = corpus
            .iter()
            .map(|x| x.as_os_str().to_os_string())
            .collect();
        if dict.exists() {
            let dict_arg = format!("-dict={}", dict.to_string_lossy());
            base_args.push(OsString::from(dict_arg));
        }
        // disable leak detection
        // base_args.push(OsString::from(format!("-detect_leaks=0")));
        // let extra_env = vec![(OsString::from("ASAN_OPTIONS"), OsString::from("detect_leaks=0"))];

        let start_time = std::time::Instant::now();
        loop {
            let elapsed = start_time.elapsed().as_secs();
            if elapsed >= timeout {
                return Ok(());
            }

            // open log in append mode to preserve history across restarts
            let stderr_file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_file)?;

            let mut child = process::ReapedChild::new(self.try_spawn(
                fuzzer,
                base_args.clone(),
                vec![],
                None,
                Some(stderr_file.into()),
                false,
            )?);

            // monitor this run until it exits or global timeout is reached
            loop {
                let cost_time = start_time.elapsed().as_secs();
                if cost_time >= timeout {
                    // time's up; stop this run and return
                    let _ = child.kill();
                    child.wait()?;
                    return Ok(());
                }

                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            log::debug!(
                                "fuzzer {:?} exited with code: {:?}",
                                fuzzer,
                                status.code()
                            );
                            eyre::bail!(
                                "fuzzer {} exited with {} (see {})",
                                fuzzer.display(),
                                status,
                                log_file.display()
                            );
                        }
                        // break inner loop to restart if time remains
                        break;
                    }
                    Ok(None) => {
                        log::trace!("{:?} running.", fuzzer);
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(e.into());
                    }
                }

                std::thread::sleep(std::time::Duration::from_secs(1));
            }

            // small delay before restart to avoid tight loop
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    pub fn execute_cov_fuzzer(
        &self,
        fuzzer_binary: &Path,
        corpus_dir: &Path,
        profraw: &Path,
    ) -> Result<()> {
        let extra_envs = vec![(OsStr::new("LLVM_PROFILE_FILE"), profraw.as_os_str())];
        let extra_args = vec![OsStr::new("-runs=0"), corpus_dir.as_os_str()];
        let child = self.try_spawn(fuzzer_binary, extra_args, extra_envs, None, None, false)?;
        let result = process::wait_with_output_timeout(
            child,
            Duration::from_secs(crate::config::EXECUTION_TIMEOUT),
        )?;
        eyre::ensure!(
            !result.timed_out && is_exit_normally(result.output.status.code()),
            "coverage execution failed: {} (status {}, timeout {}): {}",
            fuzzer_binary.display(),
            result.output.status,
            result.timed_out,
            String::from_utf8_lossy(&result.output.stderr)
        );
        Ok(())
    }

    pub fn execute_cov_fuzzer_pool(
        &self,
        fuzzer_binary: &Path,
        corpus_dirs: Vec<&Path>,
        profdata: &Path,
    ) -> Result<()> {
        let fuzzer_dir = get_file_dirname(fuzzer_binary);
        let profraw_dir: PathBuf = [fuzzer_dir.clone(), "profraw".into()].iter().collect();
        if profraw_dir.exists() {
            std::fs::remove_dir_all(&profraw_dir)?;
        }
        crate::deopt::utils::create_dir_if_nonexist(&profraw_dir)?;
        let corpus_files: Vec<Vec<PathBuf>> = corpus_dirs
            .iter()
            .map(|dir| crate::deopt::utils::read_sort_dir(dir))
            .collect::<Result<_>>()?;
        let corpus_files: Vec<PathBuf> = corpus_files.concat();
        use rayon::prelude::*;
        corpus_files
            .par_iter()
            .enumerate()
            .try_for_each(|(index, corpus_file)| -> Result<()> {
                let corpus_name = corpus_file
                    .file_name()
                    .ok_or_else(|| eyre::eyre!("corpus has no file name"))?
                    .to_string_lossy();
                let profraw_file = profraw_dir.join(format!("{index}-{corpus_name}.profraw"));
                self.execute_cov_fuzzer(fuzzer_binary, corpus_file, &profraw_file)
            })?;

        let profraws = crate::deopt::utils::read_all_files_in_dir(&profraw_dir)?;
        Self::merge_profdata(&profraws, profdata)?;
        std::fs::remove_dir_all(profraw_dir)?;
        Ok(())
    }

    pub fn collect_code_coverage(
        &self,
        fuzzer_code: Option<&Path>,
        fuzzer_binary: &Path,
        corpus_dir: Vec<&Path>,
    ) -> Result<CodeCoverage> {
        let work_dir = get_file_dirname(fuzzer_binary);
        let profdata: PathBuf = crate::deopt::Deopt::get_coverage_file_by_dir(&work_dir);
        if profdata.exists() {
            std::fs::remove_file(&profdata)?;
        }

        self.execute_cov_fuzzer_pool(fuzzer_binary, corpus_dir, &profdata)?;

        let cov = self.obtain_cov_from_profdata(&profdata)?;
        if let Some(fuzzer_code) = fuzzer_code {
            let lcov =
                self.obtain_fuzzer_cov_from_profdata(&profdata, fuzzer_code, fuzzer_binary)?;
            let cov = cov.set_fuzzer_lines(lcov);
            return Ok(cov);
        }
        Ok(cov)
    }

    pub fn minimize_corpus(
        &self,
        fuzzer_binary: &Path,
        minimize: &Path,
        corpus: &Path,
    ) -> Result<()> {
        log::trace!("merge corpus {corpus:?} to {minimize:?}");
        crate::deopt::utils::create_dir_if_nonexist(minimize)?;
        let extra_args = vec![
            OsStr::new("-merge=1"),
            minimize.as_os_str(),
            corpus.as_os_str(),
        ];
        let child = self.spawn(fuzzer_binary, extra_args, vec![], None, None, false);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            eyre::bail!("Fail to merge corpus in {fuzzer_binary:?}")
        }
        Ok(())
    }

    pub fn minimize_by_control_file(
        &self,
        fuzzer_binary: &Path,
        corpus: &Path,
        control_file: &Path,
    ) -> Result<()> {
        let work_dir = get_file_dirname(fuzzer_binary);
        let minimize_dir: PathBuf = [work_dir, "temp_minimize".into()].iter().collect();
        crate::deopt::utils::create_dir_if_nonexist(&minimize_dir)?;
        let mcf_arg = format!(
            "-merge_control_file={}",
            control_file.to_string_lossy().to_string()
        );
        let extra_args = vec![
            OsStr::new("-merge=1"),
            OsStr::new(&mcf_arg),
            minimize_dir.as_os_str(),
            corpus.as_os_str(),
        ];
        debug!("fuzz binary: {fuzzer_binary:?}, extra_args: {extra_args:?}");
        let child = self.spawn(fuzzer_binary, extra_args, vec![], None, None, true);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            eyre::bail!("Fail to merge corpus in {fuzzer_binary:?}")
        }
        if !control_file.exists() {
            log::error!("control file {control_file:?} does not exist!");
            // look at the corpus directory, if it's empty, print a error message
            let corpus_files = crate::deopt::utils::read_all_files_in_dir(corpus)?;
            if corpus_files.is_empty() {
                log::error!("Corpus directory {corpus:?} is empty!");
            } else {
                log::debug!("The length of corpus files is {}", corpus_files.len());
            }
        } else {
            log::debug!("control file {control_file:?} exists!");
        }
        std::fs::remove_dir_all(minimize_dir)?;
        Ok(())
    }

    /// concurrently transform programs to fuzzers.
    pub fn concurrent_transform(
        &self,
        programs: &Vec<PathBuf>,
        core: usize,
        use_cons: bool,
        corpora: Option<&Path>,
    ) -> Result<()> {
        let corpora_path = corpora.map(|p| p.to_path_buf());
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        ThreadPoolBuilder::new()
            .num_threads(core)
            .build()
            .unwrap()
            .install(|| {
                let stop = AtomicBool::new(false);
                let stop_ref = &stop;
                let first_err_ref = &first_err;
                rayon::scope(|s| {
                    for program in programs {
                        let program = program.clone();
                        let corpora_path = corpora_path.clone();
                        s.spawn(move |_| {
                            if stop_ref.load(Ordering::SeqCst) {
                                return;
                            }
                            let mut cmd = Command::new("cargo");
                            let cmd = cmd
                                .arg("run")
                                .arg("--bin")
                                .arg("harness")
                                .arg("--")
                                .arg(get_library_name())
                                .arg("transform")
                                .arg(&program);
                            if use_cons {
                                let c = corpora_path
                                    .as_ref()
                                    .expect("corpora must be passed when use constraint");
                                cmd.arg("-u");
                                cmd.arg("-p");
                                cmd.arg(c);
                            }
                            let output = cmd
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::piped())
                                .output()
                                .expect("failed to execute the concurrent transform process");
                            if !output.status.success() {
                                if !stop_ref.swap(true, Ordering::SeqCst) {
                                    let mut guard = first_err_ref.lock().unwrap();
                                    *guard = Some(format!(
                                        "Transform {:?} to fuzzer error!\n{}",
                                        program,
                                        String::from_utf8_lossy(&output.stderr)
                                    ));
                                }
                            }
                        });
                    }
                });
            });
        if let Some(err) = first_err.into_inner().unwrap() {
            eyre::bail!("Concurrent transform failed!\n{err}");
        }
        Ok(())
    }

    pub fn compile_lib_fuzzers(
        &self,
        fuzzer_dir: &Path,
        fuzzer_binary: &Path,
        kind: Compile,
    ) -> Result<()> {
        let mut drivers = Vec::new();
        for entry in std::fs::read_dir(fuzzer_dir)? {
            let path = entry?.path();
            if path.is_file()
                && path.extension().is_some()
                && path.extension().unwrap().to_string_lossy() == "cc"
            {
                drivers.push(path);
            }
        }
        // compile all the fuzzers into one binary.
        let programs: Vec<&Path> = drivers.iter().map(|x| x.as_path()).collect();
        self.compile(programs, fuzzer_binary, kind)
    }

    pub fn spawn_libfuzzer(&self, fuzzer_binary: &Path, corpus: &Path) -> Result<Child> {
        let fuzzer_dir = crate::deopt::utils::get_file_dirname(fuzzer_binary);
        if !fuzzer_binary.exists() {
            eyre::bail!("fuzzer {fuzzer_binary:?} does not exist!")
        }

        // run fuzzer in an another dir to avoid fuzzer write or read garbage files.
        let fuzzer_work_dir: PathBuf = [fuzzer_dir.clone(), "work".into()].iter().collect();
        crate::deopt::utils::create_dir_if_nonexist(&fuzzer_work_dir)?;
        self.deopt.copy_library_init_file(&fuzzer_work_dir)?;

        if !corpus.exists() {
            eyre::bail!("fuzzer corpus {corpus:?} does not exist!")
        }

        let log_file: PathBuf = [fuzzer_dir.clone(), "fuzz.log".into()].iter().collect();
        let mut extra_args = Vec::new();

        let dict = self.deopt.get_library_build_dict_path()?;
        if dict.exists() {
            let dict_arg = format!("-dict={}", dict.to_string_lossy());
            extra_args.push(OsString::from(dict_arg));
        }

        if let Some(fork) = &self.deopt.config.fuzz_fork {
            if *fork {
                extra_args.push(OsString::from("-fork=1"));
            }
        }

        let child = self.spawn(
            fuzzer_binary,
            extra_args,
            vec![],
            Some(fuzzer_work_dir),
            Some(std::fs::File::create(log_file)?.into()),
            false,
        );
        Ok(child)
    }

    pub fn run_libfuzzer(
        &self,
        run_exploit: bool,
        time_limit: Option<u64>,
        min_corpus: Option<bool>,
    ) -> Result<()> {
        let fuzzer_dir = if run_exploit {
            self.deopt.get_library_fuzzer_dir(true)?
        } else {
            self.deopt.get_library_fuzzer_dir(false)?
        };
        let time_limit = if let Some(limit) = time_limit {
            if limit == 0 {
                u64::MAX
            } else {
                limit
            }
        } else {
            60 * 60 * 24
        };
        let should_minimize = if let Some(min) = min_corpus {
            min
        } else {
            true
        };

        if !fuzzer_dir.is_dir() {
            eyre::bail!("Fuzzer_dir {fuzzer_dir:?} should be a dir")
        }

        let mut childs = Vec::new();
        for path in crate::deopt::utils::read_sort_dir(&fuzzer_dir)? {
            if !path.is_dir() {
                continue;
            }
            let fuzzer_binary: PathBuf = [path.clone(), "fuzzer".into()].iter().collect();
            let corpus: PathBuf = [path.clone(), "corpus".into()].iter().collect();
            let minimize: PathBuf = [path.clone(), "minimized".into()].iter().collect();
            let final_corpus: PathBuf = [path.clone(), "minimized_corpus".into()].iter().collect();
            if final_corpus.exists() {
                std::fs::rename(final_corpus, &corpus)?;
            }
            if should_minimize {
                self.minimize_corpus(&fuzzer_binary, &minimize, &corpus)?;
                std::fs::remove_dir_all(&corpus)?;
                std::fs::rename(minimize, &corpus)?;
            }

            let child = self.spawn_libfuzzer(&fuzzer_binary, &corpus)?;
            childs.push((child, path));
        }
        let start = std::time::Instant::now();

        loop {
            for (child, path) in childs.iter_mut() {
                match child.try_wait() {
                    Ok(Some(_status)) => {
                        let new_child = respawn_libfuzzer_process(path, self)?;
                        _ = std::mem::replace(child, new_child);
                    }
                    Ok(None) => {
                        log::trace!("{path:?} running.");
                    }
                    Err(e) => log::error!("error attempting to wait: {e}"),
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
            let elapsed = std::time::Instant::elapsed(&start);
            log::info!("fuzzing time: {}s\n\n", elapsed.as_secs());
            // reach time limit, kill all the running process and exit.
            if elapsed.as_secs() >= time_limit {
                for (child, path) in childs.iter_mut() {
                    match child.try_wait() {
                        Ok(Some(_status)) => log::warn!("{path:?} exited!"),
                        Ok(None) => {
                            log::debug!("{path:?} running.");
                            child.kill()?;
                            child.wait()?;
                        }
                        Err(e) => log::error!("error attempting to wait: {e}"),
                    }
                }
                break;
            }
        }
        log::info!("Libfuzzer run completed.");
        Ok(())
    }

    pub fn compile_seed(&self, seed_id: usize) -> Result<()> {
        let work_seed = self.deopt.get_work_seed_by_id(seed_id)?;
        if !work_seed.exists() {
            let seed_path = self.deopt.get_succ_seed_path_by_id(seed_id)?;
            std::fs::copy(seed_path, &work_seed)?;
        }

        let binary_out = work_seed.with_extension("out");
        if !binary_out.exists() {
            let mut transformer = Transformer::new(&work_seed, &self.deopt)?;
            transformer.add_fd_sanitizer()?;
            transformer.preprocess()?;
            self.compile(
                vec![&work_seed],
                &binary_out,
                crate::execution::Compile::FUZZER,
            )?;
        }
        let fuzzer_binary = work_seed.with_extension("cov.out");
        if !fuzzer_binary.exists() {
            self.compile(
                vec![&work_seed],
                &fuzzer_binary,
                crate::execution::Compile::COVERAGE,
            )?;
        }
        self.deopt
            .copy_library_init_file(&get_file_dirname(&work_seed))?;
        Ok(())
    }

    pub fn eval_seed_coverage(&self, seed_id: usize) -> Result<()> {
        let work_seed = self.deopt.get_work_seed_by_id(seed_id)?;
        let fuzzer_binary = work_seed.with_extension("cov.out");
        let corpus_dir = self.deopt.get_library_shared_corpus_dir()?;
        let profdata: PathBuf = self.deopt.get_seed_coverage_file(seed_id)?;
        self.compile_seed(seed_id)?;

        self.execute_cov_fuzzer_pool(&fuzzer_binary, vec![&corpus_dir], &profdata)?;
        Ok(())
    }
}

fn compiler_output_timeout(
    cmd: &mut Command,
    disable_exceptions: bool,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    use std::os::unix::process::CommandExt;
    let deadline = std::time::Instant::now() + timeout;
    let run = |cmd: &mut Command| -> std::io::Result<std::process::Output> {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "target compiler budget exhausted",
                )
            })?;
        cmd.process_group(0);
        let result = process::wait_with_output_timeout(cmd.spawn()?, remaining)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if result.timed_out {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "target compiler budget exhausted",
            ));
        }
        Ok(result.output)
    };
    let disable = disable_exceptions
        && !cmd
            .get_args()
            .any(|arg| arg == "-fexceptions" || arg == "-fcxx-exceptions");
    if disable {
        cmd.arg("-fno-exceptions");
    }
    let output = run(cmd)?;
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    if disable
        && !output.status.success()
        && (diagnostic.contains("exceptions disabled")
            || diagnostic.contains("exception handling disabled")
            || diagnostic.contains("exception support disabled"))
    {
        cmd.arg("-fexceptions");
        run(cmd)
    } else {
        Ok(output)
    }
}

fn compiler_output(
    cmd: &mut Command,
    disable_exceptions: bool,
) -> std::io::Result<std::process::Output> {
    let disable_exceptions = disable_exceptions
        && !cmd
            .get_args()
            .any(|arg| arg == "-fexceptions" || arg == "-fcxx-exceptions");
    if disable_exceptions {
        cmd.arg("-fno-exceptions");
    }
    let output = cmd.output()?;
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    if disable_exceptions
        && !output.status.success()
        && (diagnostic.contains("exceptions disabled")
            || diagnostic.contains("exception handling disabled")
            || diagnostic.contains("exception support disabled"))
    {
        log::warn!("CUSTOM headers require exceptions; retrying with -fexceptions. Installed CallInst-only passes may miss APIs; rebuild the LLVM plugin for InvokeInst support.");
        // Clang honors the last option. Preserve all arguments, envs and stdio.
        cmd.arg("-fexceptions").output()
    } else {
        Ok(output)
    }
}

fn check_clang() -> Result<()> {
    let output = Command::new("clang++")
        .arg("-v")
        .output()
        .map_err(|err| eyre::eyre!("cannot launch clang++: {err}"))?;
    if !output.status.success() {
        eyre::bail!("clang does not exist in your environment!");
    }
    Ok(())
}

/// if the exit code represent program executed normally.
fn is_exit_normally(code: Option<i32>) -> bool {
    if let Some(exit_code) = code {
        exit_code == 0
    } else {
        false
    }
}

pub fn get_child_err(mut err: ChildStderr) -> String {
    let mut err_buf = Vec::new();
    err.read_to_end(&mut err_buf).unwrap();
    let err_msg = String::from_utf8_lossy(&err_buf).to_string();
    err_msg
}

// mkdir the directory "corpus" under the same directory of fuzzer.
fn mkdir_fuzzer_corpus(fuzzer_path: &Path) -> PathBuf {
    let mut corpus_dir = PathBuf::from(fuzzer_path);
    if !fuzzer_path.is_dir() {
        corpus_dir.pop();
    }
    corpus_dir.push("corpus");
    crate::deopt::utils::create_dir_if_nonexist(&corpus_dir).unwrap();
    corpus_dir
}

/// create new corpus based on the literal extracted from program.
pub fn create_corpus_for_fuzzer(fuzzer_path: &Path, deopt: &Deopt) -> Result<PathBuf> {
    let corpus_dir = mkdir_fuzzer_corpus(fuzzer_path);
    let literal_corpus = fuzzer_path.with_extension("seed");
    let fuzzer_name = fuzzer_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    if !literal_corpus.exists() {
        eyre::bail!("fuzzer corpus {literal_corpus:?} not existed")
    }
    let lib_corpus_files = crate::deopt::utils::get_library_corpus_files(deopt);
    // make up new corpus which concatenated with lib corpus and program's literal corpus.
    for file in lib_corpus_files {
        let lib_corpus = std::fs::read(file)?;
        let literal_corpus = std::fs::read(&literal_corpus)?;
        let content = [lib_corpus, FuzzerShim::get_magic_bytes(), literal_corpus].concat();
        let to_file: PathBuf = [
            corpus_dir.clone(),
            format!(
                "{}_{fuzzer_name}",
                file.file_name().unwrap().to_string_lossy()
            )
            .into(),
        ]
        .iter()
        .collect();
        std::fs::write(to_file, content)?;
    }
    Ok(corpus_dir)
}

fn parse_cov_from_log(log_file: &Path) -> eyre::Result<Option<usize>> {
    let msg = std::fs::read_to_string(log_file)?;
    let last_line = msg.lines().last().ok_or_else(|| eyre::eyre!("{msg}"))?;
    let re = Regex::new(r"cov: (\d+)")?;
    if let Some(captures) = re.captures(last_line) {
        if let Some(cov) = captures.get(1) {
            let cov = cov.as_str();
            let cov: usize = cov.parse()?;
            return Ok(Some(cov));
        }
    }
    Ok(None)
}

pub fn max_cpu_count() -> usize {
    let max_cores = get_config().max_cores;
    let cpu_count = num_cpus::get() - 1;
    if max_cores >= cpu_count || max_cores == 0 {
        cpu_count
    } else {
        max_cores
    }
}

#[allow(unused)]
fn get_idle_cpu_count() -> usize {
    let mut sys = System::new_all();
    sys.refresh_cpu();

    let cpus = sys.cpus();
    cpus.iter()
        .filter(|cpu| cpu.cpu_usage() < 10.0) // consider CPU usage less than 10% as idle
        .count()
        .max(1) // ensure at least one CPU is used
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_exception_guard_checks_every_source_and_keyword_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let safe = dir.path().join("vector.cc");
        let other = dir.path().join("other.cc");
        std::fs::write(
            &safe,
            "#include <vector>\nvoid entry() { std::vector<int> retry(1); }",
        )
        .unwrap();
        assert!(config::custom_can_disable_exceptions(&[&safe]));
        for syntax in [
            "try {} catch (...) {}",
            "throw 1;",
            "void f() try {} catch (...) {}",
        ] {
            std::fs::write(&other, syntax).unwrap();
            assert!(!config::custom_can_disable_exceptions(&[&safe, &other]));
        }
        assert!(!config::custom_can_disable_exceptions(&[&dir
            .path()
            .join("missing.cc")]));
        assert!(!config::custom_can_disable_exceptions(&[]));
    }

    #[test]
    fn custom_exception_header_fallback_preserves_command_and_other_errors() {
        let mut cmd = Command::new("bash");
        cmd.args([
            "-c",
            r#"
            mode=enabled
            for arg in "$@"; do
                case "$arg" in
                    -fno-exceptions) mode=disabled ;;
                    -fexceptions) mode=enabled ;;
                esac
            done
            if [ "$mode" = disabled ]; then
                echo "header.h: cannot use 'throw' with exceptions disabled" >&2
                exit 1
            fi
            test "$CUSTOM_TEST_ENV" = preserved
        "#,
            "compiler",
        ])
        .env("CUSTOM_TEST_ENV", "preserved");
        assert!(compiler_output(&mut cmd, true).unwrap().status.success());
        assert_eq!(cmd.get_args().last().unwrap(), "-fexceptions");

        let mut cmd = Command::new("bash");
        cmd.args([
            "-c",
            "echo 'unrelated syntax error' >&2; exit 1",
            "compiler",
        ]);
        assert!(!compiler_output(&mut cmd, true).unwrap().status.success());
        assert_eq!(cmd.get_args().last().unwrap(), "-fno-exceptions");

        let mut cmd = Command::new("true");
        cmd.arg("-fexceptions");
        assert!(compiler_output(&mut cmd, true).unwrap().status.success());
        assert!(!cmd.get_args().any(|arg| arg == "-fno-exceptions"));
        let mut cmd = Command::new("true");
        assert!(compiler_output(&mut cmd, false).unwrap().status.success());
        assert_eq!(cmd.get_args().count(), 0);
    }
    #[test]
    fn test_concurrent_checking() -> Result<()> {
        crate::config::Config::init_test("cJSON");
        let deopt = Deopt::new("cJSON".to_string())?;
        let executor = Executor::new(&deopt)?;

        let test_dir: PathBuf = [deopt.get_library_output_dir()?, "tests".into()]
            .iter()
            .collect();
        let mut programs = Vec::new();
        for entry in std::fs::read_dir(test_dir)? {
            let entry = entry?.path();
            programs.push(entry);
        }
        let res = executor.concurrent_check(&programs, 2)?;
        assert_eq!(programs.len(), res.len());
        println!("{res:#?}");
        Ok(())
    }
}

fn escape_arg(arg: &str) -> String {
    if arg.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '\\') {
        format!("{:?}", arg)
    } else {
        arg.to_string()
    }
}

fn format_one_line(cmd: &Command) -> String {
    let program = escape_arg(&cmd.get_program().to_string_lossy());
    let args = cmd
        .get_args()
        .map(|a| escape_arg(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{} {}", program, args)
}

pub fn pretty_command(cmd: &Command) -> String {
    let mut output = String::new();

    writeln!(&mut output, "Command:").unwrap();
    writeln!(&mut output, "  Program: {:?}", cmd.get_program()).unwrap();

    let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
    if args.is_empty() {
        writeln!(&mut output, "  Args: (none)").unwrap();
    } else {
        writeln!(&mut output, "  Args:").unwrap();
        for (i, arg) in args.iter().enumerate() {
            writeln!(&mut output, "    [{}] {:?}", i, arg).unwrap();
        }
    }

    let envs: Vec<_> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    if !envs.is_empty() {
        writeln!(&mut output, "  ExtraEnv:").unwrap();
        for (k, v) in envs {
            match v {
                Some(val) => writeln!(&mut output, "    {} = {:?}", k, val).unwrap(),
                None => writeln!(&mut output, "    {} = (removed)", k).unwrap(),
            }
        }
    }

    if let Some(dir) = cmd.get_current_dir() {
        writeln!(&mut output, "  CurrentDir: {:?}", dir).unwrap();
    }

    writeln!(
        &mut output,
        "  OneLineReproduciableCommand: {}",
        format_one_line(cmd)
    )
    .unwrap();

    output
}
