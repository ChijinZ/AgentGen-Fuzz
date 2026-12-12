//! Drain child pipes while waiting, and reap on every timeout/error path.
use eyre::Result;
use std::{
    io::Read,
    process::{Child, Output},
    time::Duration,
};
use wait_timeout::ChildExt;

pub struct ProcessOutput {
    pub output: Output,
    pub timed_out: bool,
}
fn drain(
    mut pipe: impl Read + std::os::fd::AsRawFd,
    finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let mut fd = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // A descendant may inherit a pipe after the direct child exits. Polling
        // lets the reader finish after draining available data without waiting
        // forever for that descendant to close its copy.
        let ready = unsafe { libc::poll(&mut fd, 1, 100) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            if finished.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            continue;
        }
        let n = match pipe.read(&mut buf) {
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        output.extend_from_slice(&buf[..n]);
        if output.len() > 1024 * 1024 {
            output.drain(..output.len() - 1024 * 1024);
        }
    }
    Ok(output)
}
pub fn wait_with_output_timeout(child: Child, timeout: Duration) -> Result<ProcessOutput> {
    let mut child = ReapedChild::new(child);
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stdout_done = std::sync::Arc::clone(&finished);
    let stderr_done = std::sync::Arc::clone(&finished);
    let stdout = child
        .stdout
        .take()
        .map(|pipe| std::thread::spawn(move || drain(pipe, stdout_done)));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || drain(pipe, stderr_done)));
    let mut timed_out = false;
    let waited = match child.wait_timeout(timeout) {
        Ok(Some(status)) => Ok(status),
        Ok(None) => {
            timed_out = true;
            let _ = child.kill(); // May already have exited; still always reap.
            child.wait()
        }
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(err)
        }
    };
    child.terminate_descendants();
    finished.store(true, std::sync::atomic::Ordering::Release);
    let join =
        |thread: Option<std::thread::JoinHandle<std::io::Result<Vec<u8>>>>| -> Result<Vec<u8>> {
            match thread {
                Some(thread) => Ok(thread
                    .join()
                    .map_err(|_| eyre::eyre!("child output reader panicked"))??),
                None => Ok(Vec::new()),
            }
        };
    // Join both readers even if one fails.
    let out = join(stdout);
    let err = join(stderr);
    Ok(ProcessOutput {
        output: Output {
            status: waited?,
            stdout: out?,
            stderr: err?,
        },
        timed_out,
    })
}

/// Guard for polling loops: early returns and unwinding still terminate and reap.
pub struct ReapedChild {
    child: Child,
    owned_group: Option<i32>,
}
impl ReapedChild {
    pub fn new(child: Child) -> Self {
        let pid = child.id() as i32;
        // Kill a group only when this child is its leader; never the caller's group.
        let owned_group = if unsafe { libc::getpgid(pid) } == pid {
            Some(pid)
        } else {
            None
        };
        Self { child, owned_group }
    }
    fn terminate_descendants(&self) {
        if let Some(group) = self.owned_group {
            unsafe {
                libc::kill(-group, libc::SIGKILL);
            }
        }
    }
}
impl std::ops::Deref for ReapedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}
impl std::ops::DerefMut for ReapedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}
impl Drop for ReapedChild {
    fn drop(&mut self) {
        self.terminate_descendants();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}
