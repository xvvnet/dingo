//! Build the Admin SPA locally, or consume the Vite artifact in Docker and CI.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

const PREBUILT_ENV: &str = "DINGO_ADMIN_PREBUILT";
const ASSET_URL_PREFIX: &str = "/admin/assets/";
/// Rollup/Rolldown default `[hash]` length: `<name>-<8 chars of [A-Za-z0-9_-]>.<ext>`.
const HASH_LEN: usize = 8;

/// Inputs of `pnpm build`, relative to `admin-ui/`. Directories are scanned recursively
/// by Cargo, so added/removed/edited files are noticed. Missing entries are skipped
/// (Cargo would treat a missing path as "always dirty").
const UI_SOURCES: &[&str] = &[
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "index.html",
    "vite.config.ts",
    "tsconfig.json",
    "scripts",
    "src",
    "public",
];

const CONTENT_TYPES: &[(&str, &str)] = &[
    ("js", "application/javascript; charset=utf-8"),
    ("mjs", "application/javascript; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("avif", "image/avif"),
    ("ico", "image/x-icon"),
    ("woff2", "font/woff2"),
    ("woff", "font/woff"),
    ("ttf", "font/ttf"),
    ("otf", "font/otf"),
    ("json", "application/json; charset=utf-8"),
];

fn main() {
    if let Err(err) = run() {
        eprintln!("error: admin UI embedding failed: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed={PREBUILT_ENV}");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR is not set")?);
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    let ui_dir = manifest_dir
        .parent()
        .ok_or("server crate has no parent directory")?
        .join("admin-ui");
    let dist = ui_dir.join("dist");

    if env::var(PREBUILT_ENV).as_deref() != Ok("1") {
        for name in UI_SOURCES {
            let path = ui_dir.join(name);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
        pnpm(&ui_dir, &["install", "--frozen-lockfile"])?;
        pnpm(&ui_dir, &["build"])?;
    } else {
        // A directory is scanned recursively, so added/removed/edited dist files are noticed.
        println!("cargo:rerun-if-changed={}", dist.display());
    }

    let assets = collect_assets(&dist.join("assets"))?;
    let index = dist.join("index.html");
    let html = fs::read_to_string(&index).map_err(|e| format!("read {}: {e}", index.display()))?;
    check_index(&html, &assets)?;

    // Include a private snapshot so a concurrent Vite rebuild cannot invalidate rustc inputs.
    let staged = out_dir.join("admin-dist");
    fs::create_dir_all(&staged).map_err(|e| e.to_string())?;
    fs::write(staged.join("index.html"), html).map_err(|e| e.to_string())?;
    let mut generated = String::from("&[\n");
    // BTreeMap iteration keeps the server's binary search ordered by URL path.
    for (name, mime) in assets {
        let path = staged.join(&name);
        fs::copy(dist.join("assets").join(&name), &path)
            .map_err(|e| format!("copy {name}: {e}"))?;
        writeln!(generated,
            "    EmbeddedAdminAsset {{ path: {:?}, content_type: {mime:?}, bytes: include_bytes!({path:?}) }},",
            format!("assets/{name}")
        ).unwrap();
    }
    generated.push(']');
    fs::write(out_dir.join("admin_assets.rs"), generated).map_err(|e| e.to_string())
}

fn pnpm(dir: &Path, args: &[&str]) -> Result<(), String> {
    let program = if cfg!(windows) { "pnpm.cmd" } else { "pnpm" };
    let cmd = format!("{program} {}", args.join(" "));
    // Captured, not inherited: Cargo parses a build script's stdout for `cargo:` directives.
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            format!(
                "cannot run `{cmd}` in {}: {e}\n\
                 Install Node and pnpm, or set {PREBUILT_ENV}=1 to embed an existing admin-ui/dist.",
                dir.display()
            )
        })?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "`{cmd}` failed in {} ({})\n--- stdout ---\n{}\n--- stderr ---\n{}",
        dir.display(),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    ))
}

type Assets = BTreeMap<String, &'static str>;

fn collect_assets(dir: &Path) -> Result<Assets, String> {
    let mut assets = Assets::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid asset name")?;
        if name.starts_with('.') {
            continue;
        }
        let metadata = entry.metadata().map_err(|e| format!("stat {name}: {e}"))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(format!("expected a non-empty asset file: {name}"));
        }
        let mime = check_asset_name(&name).map_err(|e| format!("{name}: {e}"))?;
        assets.insert(name, mime);
    }
    Ok(assets)
}

/// Accepts `<name>-<hash8>.<ext>` with a known extension; returns the content type.
fn check_asset_name(name: &str) -> Result<&'static str, String> {
    let is_name_byte = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if !name.bytes().all(|b| is_name_byte(&b)) {
        return Err("name must only contain [A-Za-z0-9._-]".into());
    }
    let (stem, ext) = name.rsplit_once('.').ok_or("missing file extension")?;
    let content_type = CONTENT_TYPES
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, ct)| *ct)
        .ok_or_else(|| {
            format!("unsupported extension '.{ext}' (add it to CONTENT_TYPES if intended)")
        })?;
    // Hash may itself contain '-' or '_', so anchor on its fixed length, not the last '-'.
    let b = stem.as_bytes();
    let hashed = b.len() > HASH_LEN + 1 && b[b.len() - HASH_LEN - 1] == b'-';
    if !hashed {
        return Err(format!(
            "expected a content-hashed name '<name>-<{HASH_LEN} char hash>.{ext}'"
        ));
    }
    Ok(content_type)
}

fn check_index(html: &str, assets: &Assets) -> Result<(), String> {
    let mut has_script = false;
    let mut has_style = false;
    for url in html
        .split('"')
        .filter(|part| part.starts_with(ASSET_URL_PREFIX))
    {
        let name = &url[ASSET_URL_PREFIX.len()..];
        if !assets.contains_key(name) {
            return Err(format!(
                "missing Admin asset referenced by index.html: {url}"
            ));
        }
        has_script |= name.ends_with(".js");
        has_style |= name.ends_with(".css");
    }
    if !has_script || !has_style {
        return Err("expected Vite JS and CSS references in admin-ui/dist/index.html".into());
    }
    Ok(())
}
