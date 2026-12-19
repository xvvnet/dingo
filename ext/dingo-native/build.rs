use std::env;
use std::path::{Path, PathBuf};

fn find_repo_root(manifest_dir: &Path) -> Option<PathBuf> {
    // Normal layout: <repo>/ext/dingo-native -> <repo>.
    if let Some(root) = manifest_dir.parent().and_then(Path::parent)
        && root.join("platform/macos/DingoHost.m").is_file()
    {
        return Some(root.to_path_buf());
    }

    // Fallback: walk ancestors to locate repo root regardless of build directory depth.
    for ancestor in manifest_dir.ancestors() {
        if ancestor.join("platform/macos/DingoHost.m").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }

    None
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn main() {
    println!("cargo:rerun-if-env-changed=DINGO_API_URL");
    println!("cargo:rerun-if-env-changed=DINGO_CONFIG_KEY");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo"),
    );
    let manifest_dir = canonical_or_owned(&manifest_dir);

    let repo_root = find_repo_root(&manifest_dir).unwrap_or_else(|| {
        manifest_dir
            .parent()
            .and_then(Path::parent)
            .unwrap_or(&manifest_dir)
            .to_path_buf()
    });
    let repo_root = canonical_or_owned(&repo_root);

    let macos_dir = repo_root.join("platform").join("macos");
    let host_m = macos_dir.join("DingoHost.m");
    let host_h = macos_dir.join("DingoHost.h");
    let ipc_h = macos_dir.join("DingoIPC.h");
    let shared_ipc_h = repo_root.join("platform").join("apple").join("DingoIPC.h");

    println!("cargo:rerun-if-changed={}", host_m.display());
    println!("cargo:rerun-if-changed={}", host_h.display());
    println!("cargo:rerun-if-changed={}", ipc_h.display());
    if shared_ipc_h.is_file() {
        println!("cargo:rerun-if-changed={}", shared_ipc_h.display());
    }

    assert!(
        host_m.is_file(),
        "Required macOS host bridge source not found at {} (manifest_dir={})",
        host_m.display(),
        manifest_dir.display()
    );

    // Use absolute canonical paths so `cc` computes object outputs cleanly under OUT_DIR
    // for both standalone crate builds (`ext/dingo-native`) and NSH's generated runner
    // workspace (`.nsh/rust`).
    let host_m = canonical_or_owned(&host_m);
    let macos_dir = canonical_or_owned(&macos_dir);

    cc::Build::new()
        .include(&macos_dir)
        .file(&host_m)
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("dingo_host");

    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=IOKit");
    println!("cargo:rustc-link-lib=framework=NetworkExtension");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=framework=SystemExtensions");
}
