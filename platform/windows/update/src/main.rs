//! Standalone elevated Windows update helper (`DingoUpdate.exe`).
//!
//! Installed alongside `Dingo.exe` under protected `Program Files\Dingo`.
//! Invoked by `Dingo.exe` via `ShellExecuteExW("runas")` with the single fixed literal argument
//! `--install-update` after explicit user confirmation.
//!
//! This binary has no network code. It takes the signed `latest.json`, `latest.json.sig` and
//! package that the unelevated `Dingo.exe` staged in the caller's `%LOCALAPPDATA%\Dingo\updates`,
//! copies them into a freshly created admin-only directory under `%ProgramData%\Dingo\updates\`,
//! and itself verifies them against the protected `nsh\assets\nsh-updater.json` (pinned public
//! key, signature, newer version, SHA-256, package structure). Only then does it extract (or move)
//! the sole `Dingo-<version>-windows-x64-setup.exe` there, launch it directly, and exit
//! immediately so Inno Setup can replace all installed binaries.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod cli;

#[cfg(any(target_os = "windows", test))]
#[path = "../../../../ext/dingo-native/src/windows_update.rs"]
#[allow(dead_code, unused_imports)]
mod shared_update;

#[cfg(target_os = "windows")]
mod win;

#[cfg(any(target_os = "windows", test))]
mod workflow;

fn main() {
    #[cfg(target_os = "windows")]
    {
        win::harden_process_dll_search();
        let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        if let Err(err) = cli::validate_args(&args) {
            eprintln!("{err}");
            std::process::exit(2);
        }
        if let Err(err) = win::verify_elevated_interactive_admin() {
            eprintln!("{err}");
            std::process::exit(1);
        }
        if let Err(err) = run_elevated() {
            win::record_last_error(&err);
            win::show_error_dialog(&err);
            eprintln!("{err}");
            std::process::exit(1);
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let _ = cli::validate_args(&args);
        eprintln!("DingoUpdate is only supported on Windows.");
        std::process::exit(1);
    }
}

#[cfg(target_os = "windows")]
fn run_elevated() -> Result<(), String> {
    let install_dir = win::resolve_protected_install_dir()?;
    let config_bytes = win::read_protected_config(&install_dir)?;
    let config = shared_update::parse_config(&config_bytes, false)?;
    let env = win::WindowsUpdateEnv;
    workflow::run_install(&config, &env).map(|_| ())
}
