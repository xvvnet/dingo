//! Strict CLI validation for `DingoUpdate.exe`.
//!
//! `DingoUpdate.exe` is launched by `Dingo.exe` via `ShellExecuteExW("runas")` with the single
//! fixed literal flag `--install-update`. It intentionally refuses any other flag, extra argument,
//! path, config override, URL, version, hash, or key.

use std::ffi::OsStr;

/// The sole accepted command-line argument.
pub const INSTALL_UPDATE_ARG: &str = "--install-update";

/// Validate the exact `argv` slice (including `argv[0]`).
///
/// `argv[0]` is ignored for path resolution (callers must use `std::env::current_exe()`),
/// while `argv[1..]` must be strictly `["--install-update"]`.
pub fn validate_args<S: AsRef<OsStr>>(args: &[S]) -> Result<(), String> {
    if args.len() != 2 {
        return Err(
            "Invalid arguments. DingoUpdate.exe accepts only the fixed --install-update flag."
                .to_owned(),
        );
    }
    let Some(flag) = args[1].as_ref().to_str() else {
        return Err(
            "Invalid arguments. DingoUpdate.exe accepts only the fixed --install-update flag."
                .to_owned(),
        );
    };
    if flag != INSTALL_UPDATE_ARG {
        return Err(
            "Invalid arguments. DingoUpdate.exe accepts only the fixed --install-update flag."
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exact_install_update_flag() {
        assert!(validate_args(&["DingoUpdate.exe", "--install-update"]).is_ok());
        assert!(
            validate_args(&[r"C:\Program Files\Dingo\DingoUpdate.exe", "--install-update"]).is_ok()
        );
    }

    #[test]
    fn rejects_missing_extra_or_modified_args() {
        let cases: &[&[&str]] = &[
            &[],
            &["DingoUpdate.exe"],
            &["DingoUpdate.exe", "--install-update", "extra"],
            &["DingoUpdate.exe", "--install-update=1"],
            &["DingoUpdate.exe", "--config", "C:\\evil.json"],
            &["DingoUpdate.exe", "--url", "https://evil.example/a.zip"],
            &["DingoUpdate.exe", "--key", "AAAA"],
            &["DingoUpdate.exe", "--INSTALL-UPDATE"],
            &["DingoUpdate.exe", "--help"],
            &["DingoUpdate.exe", ""],
            &["DingoUpdate.exe", "--install-update\0"],
        ];
        for case in cases {
            assert!(validate_args(case).is_err(), "expected error for {case:?}");
        }
    }
}
