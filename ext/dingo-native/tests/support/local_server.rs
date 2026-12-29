//! Runs the real `dingo-server` binary on loopback. Also included by
//! `platform/android/runtime/src/engine_e2e.rs`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub struct ChildGuard {
    pub child: Child,
    pub cleanup_dir: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.cleanup_dir);
    }
}

pub fn run_server_cli(
    bin: &Path,
    data_dir: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> String {
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir").arg(data_dir).args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin.display()));
    if let Some(input) = stdin_data {
        child
            .stdin
            .as_mut()
            .expect("stdin piped")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait cli");
    assert!(
        out.status.success(),
        "dingo-server {:?} failed (status={}):\nstdout: {}\nstderr: {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// `DINGO_SERVER_BIN`, or the build in this repository's `server/target`.
pub fn find_server_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("DINGO_SERVER_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("server/Cargo.toml").is_file())
        .expect("crate under the repo root");
    let debug_bin = repo_root.join("server/target/debug/dingo-server");
    if debug_bin.is_file() {
        return debug_bin;
    }
    repo_root.join("server/target/release/dingo-server")
}

pub fn wait_for_healthz(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let url = format!("http://{addr}/healthz");
    while Instant::now() < deadline {
        if let Ok(resp) = ureq::get(&url).call()
            && resp.status().as_u16() == 200
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for dingo-server /healthz at {url}");
}
