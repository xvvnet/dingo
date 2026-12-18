use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn find_repo_root(manifest_dir: &Path) -> Option<PathBuf> {
    // Normal layout: <repo>/ext/dingo-native -> <repo>.
    if let Some(root) = manifest_dir.parent().and_then(Path::parent)
        && (root.join("nsh.json").is_file() || root.join("platform/macos/DingoHost.m").is_file())
    {
        return Some(root.to_path_buf());
    }

    // Fallback: walk ancestors to locate repo root regardless of build directory depth.
    for ancestor in manifest_dir.ancestors() {
        if ancestor.join("nsh.json").is_file()
            || ancestor.join("platform/macos/DingoHost.m").is_file()
        {
            return Some(ancestor.to_path_buf());
        }
    }

    None
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn read_nsh_version(nsh_json_path: &Path) -> String {
    let raw = fs::read_to_string(nsh_json_path).unwrap_or_else(|err| {
        panic!(
            "Failed to read {} for Dingo User-Agent version: {err}",
            nsh_json_path.display()
        )
    });
    let manifest: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "Failed to parse {} as JSON: {err}",
            nsh_json_path.display()
        )
    });
    let version = manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "Missing or empty string \"version\" field in {}",
                nsh_json_path.display()
            )
        });
    assert!(
        version.bytes().all(|b| b.is_ascii_graphic()),
        "Invalid \"version\" value {version:?} in {}: must contain only printable ASCII without whitespace",
        nsh_json_path.display()
    );
    version.to_owned()
}

fn main() {
    println!("cargo:rerun-if-env-changed=DINGO_API_URL");
    println!("cargo:rerun-if-env-changed=DINGO_CONFIG_KEY");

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

    let nsh_json = repo_root.join("nsh.json");
    println!("cargo:rerun-if-changed={}", nsh_json.display());
    let app_version = read_nsh_version(&nsh_json);
    println!("cargo:rustc-env=DINGO_APP_VERSION={app_version}");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let macos_dir = repo_root.join("platform").join("macos");
    let host_m = macos_dir.join("DingoHost.m");
    let host_h = macos_dir.join("DingoHost.h");
    let ipc_h = macos_dir.join("DingoIPC.h");

    println!("cargo:rerun-if-changed={}", host_m.display());
    println!("cargo:rerun-if-changed={}", host_h.display());
    println!("cargo:rerun-if-changed={}", ipc_h.display());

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
    println!("cargo:rustc-link-lib=framework=NetworkExtension");
    println!("cargo:rustc-link-lib=framework=SystemExtensions");
}
