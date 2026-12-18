//! `DingoService.exe` — Windows SCM host service for Dingo.
//!
//! Modes:
//! - (no args): Run as the registered Windows SCM service `DingoService`.
//! - `--repair`: Elevated one-shot cleanup calling `dingo_recovery::restore()`.
//! - `--self-test`: Offline self-test verifying protocol, framing, lifecycle, expiry,
//!   last-good reload rollback, security invariants, and (on Windows) SDDL/pipe primitives
//!   with zero network or TUN side effects.

mod logging;
mod manager;
mod pipe;
mod protocol;
mod scm;
mod security;
mod selftest;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let exit_code = match args.as_slice() {
        [] => scm::run_scm_service(),
        [flag] if flag == "--repair" => run_repair(),
        [flag] if flag == "--self-test" => run_self_test(),
        [flag] if flag == "--help" || flag == "-h" => {
            print_usage();
            0
        }
        _ => {
            eprintln!("Invalid arguments.");
            print_usage();
            2
        }
    };

    ExitCode::from((exit_code & 0xff) as u8)
}

fn print_usage() {
    eprintln!("Usage: DingoService [--repair | --self-test | --help]");
    eprintln!("  (no args)    Run under the Windows Service Control Manager (DingoService)");
    eprintln!("  --repair     Elevated idempotent recovery of Dingo-owned DNS/route state");
    eprintln!("  --self-test  Offline self-test with zero network or TUN side effects");
}

fn run_repair() -> i32 {
    #[cfg(windows)]
    match security::is_current_process_elevated() {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("Error: DingoService --repair requires Administrator elevation.");
            return 1;
        }
        Err(err) => {
            eprintln!(
                "Error: failed to verify Administrator elevation: {}",
                logging::sanitize_message(&err)
            );
            return 1;
        }
    }

    match dingo_recovery::restore() {
        Ok(()) => {
            println!("Dingo network recovery completed.");
            0
        }
        Err(err) => {
            eprintln!(
                "Dingo network recovery failed: {}",
                logging::sanitize_message(&err)
            );
            1
        }
    }
}

fn run_self_test() -> i32 {
    match selftest::run_self_test() {
        Ok(checks) => {
            let summary = serde_json::json!({
                "ok": true,
                "checks": checks,
            });
            println!("{summary}");
            0
        }
        Err(err) => {
            eprintln!(
                "DingoService self-test failed: {}",
                logging::sanitize_message(&err)
            );
            1
        }
    }
}
