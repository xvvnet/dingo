use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task;
use tokio::time::{self, MissedTickBehavior};
use zeroize::Zeroizing;

use crate::api::{build_router, validate_public_url, AppState, DEFAULT_CONFIG_TTL_SECS};
use crate::connection;
use crate::crypto::{hash_password, sha256_hex, AdminTokenVerifier, ProfileSigner};
use crate::store::{now_ms, Store, SIGNING_KEY_FILENAME};

pub const DEFAULT_BIND: &str = "127.0.0.1:8787";
pub const ADMIN_TOKEN_ENV: &str = "DINGO_ADMIN_TOKEN";
pub const PUBLIC_URL_ENV: &str = "DINGO_PUBLIC_URL";
const MAX_YAML_BYTES: usize = 4 * 1024 * 1024;
const DIAGNOSTICS_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Parser)]
#[command(
    name = "dingo-server",
    version,
    about = "Dingo companion cloud control-plane server and local operator CLI"
)]
pub struct Cli {
    /// Directory storing SQLite database, Ed25519 signing key, and runtime state.
    #[arg(
        long,
        global = true,
        env = "DINGO_SERVER_DATA_DIR",
        default_value = "./data"
    )]
    pub data_dir: PathBuf,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize data directory, SQLite database, and Ed25519 signing key.
    Init,
    /// Manage the Ed25519 profile signing key (private key is never printed).
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },
    /// Manage user accounts.
    User {
        #[command(subcommand)]
        command: UserCommands,
    },
    /// Manage per-account raw meow-rs YAML profiles and revisions.
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// List and revoke device-bound sessions.
    Device {
        #[command(subcommand)]
        command: DeviceCommands,
    },
    /// Inspect deduplicated aggregate traffic reports and opt-in connection diagnostics.
    Report {
        #[command(subcommand)]
        command: ReportCommands,
    },
    /// Run the HTTP control-plane server in the foreground.
    Serve(ServeArgs),
}

#[derive(Debug, Subcommand)]
pub enum KeyCommands {
    /// Print the standard base64 raw 32-byte Ed25519 public key (for DINGO_CONFIG_KEY).
    Show,
    /// Replace the Ed25519 signing keypair (invalidates previous DINGO_CONFIG_KEY).
    Rotate {
        /// Required confirmation flag before replacing the active signing key.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Args)]
pub struct PasswordSourceArgs {
    /// Read password from stdin (first line, trailing newline stripped).
    #[arg(long, conflicts_with = "password_env")]
    pub password_stdin: bool,

    /// Read password from the named environment variable.
    #[arg(long, value_name = "VAR", conflicts_with = "password_stdin")]
    pub password_env: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum UserCommands {
    /// Create a new user account with an Argon2id-hashed password.
    Create {
        #[arg(long)]
        email: String,
        #[command(flatten)]
        password: PasswordSourceArgs,
    },
    /// Reset an existing user's password (revokes active sessions unless --keep-sessions).
    SetPassword {
        #[arg(long)]
        email: String,
        #[command(flatten)]
        password: PasswordSourceArgs,
        /// Do not revoke existing device sessions when changing password.
        #[arg(long)]
        keep_sessions: bool,
    },
    /// Disable a user account and revoke all active device sessions.
    Disable {
        #[arg(long)]
        email: String,
    },
    /// Re-enable a previously disabled user account.
    Enable {
        #[arg(long)]
        email: String,
    },
    /// List all user accounts.
    List,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommands {
    /// Upload/replace verbatim meow-rs YAML for an account and bump revision (+1).
    Set {
        #[arg(long)]
        email: String,
        /// Path to a raw meow-rs YAML file.
        #[arg(long, conflicts_with = "stdin")]
        file: Option<PathBuf>,
        /// Read raw meow-rs YAML verbatim from stdin.
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
    },
    /// Increment the profile revision (+1) without changing the stored YAML.
    Bump {
        #[arg(long)]
        email: String,
    },
    /// Inspect an account's profile metadata (or verbatim YAML with --raw).
    Show {
        #[arg(long)]
        email: String,
        /// Print the verbatim YAML content to stdout.
        #[arg(long)]
        raw: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommands {
    /// List active (or all with --all) device-bound sessions.
    List {
        #[arg(long)]
        email: Option<String>,
        /// Include revoked sessions.
        #[arg(long)]
        all: bool,
    },
    /// Revoke device session(s) immediately.
    Revoke {
        /// Specific deviceId to revoke.
        #[arg(long)]
        device_id: Option<String>,
        /// Scope revocation to a specific account email.
        #[arg(long)]
        email: Option<String>,
        /// Revoke all active devices for --email.
        #[arg(long)]
        all: bool,
        /// Specific numeric session ID to revoke.
        #[arg(long)]
        session_id: Option<i64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ReportCommands {
    /// Show aggregated traffic totals grouped by account and device.
    Summary {
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
    },
    /// List recent deduplicated interval reports.
    List {
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List recent opt-in TCP connection diagnostics (7-day retention).
    Connections {
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// TCP bind address (loopback recommended for local HTTP; use TLS proxy for non-loopback).
    #[arg(long, env = "DINGO_SERVER_BIND", default_value = DEFAULT_BIND)]
    pub bind: SocketAddr,

    /// Signed profile validity window in seconds.
    #[arg(
        long,
        env = "DINGO_CONFIG_TTL_SECS",
        default_value_t = DEFAULT_CONFIG_TTL_SECS
    )]
    pub config_ttl_secs: i64,

    /// Optional public base URL for shared client setup links (HTTPS required except loopback HTTP).
    #[arg(long, env = PUBLIC_URL_ENV)]
    pub public_url: Option<String>,
}

pub async fn run(cli: Cli) -> Result<()> {
    let data_dir = cli.data_dir;
    match cli.command {
        Commands::Init => cmd_init(&data_dir),
        Commands::Key { command } => cmd_key(&data_dir, command),
        Commands::User { command } => cmd_user(&data_dir, command),
        Commands::Profile { command } => cmd_profile(&data_dir, command),
        Commands::Device { command } => cmd_device(&data_dir, command),
        Commands::Report { command } => cmd_report(&data_dir, command),
        Commands::Serve(args) => {
            cmd_serve(&data_dir, args.bind, args.config_ttl_secs, args.public_url).await
        }
    }
}

fn cmd_init(data_dir: &Path) -> Result<()> {
    let store = Store::open_in_dir(data_dir)?;
    let key_path = data_dir.join(SIGNING_KEY_FILENAME);
    let (signer, created) = ProfileSigner::load_or_create(&key_path)?;
    println!("data_dir:   {}", data_dir.display());
    println!("database:   {}", store.db_path().display());
    println!(
        "signing_key: {} ({})",
        key_path.display(),
        if created { "created" } else { "existing" }
    );
    println!("DINGO_CONFIG_KEY={}", signer.public_key_base64());
    Ok(())
}

fn cmd_key(data_dir: &Path, command: KeyCommands) -> Result<()> {
    let key_path = data_dir.join(SIGNING_KEY_FILENAME);
    match command {
        KeyCommands::Show => {
            let signer = ProfileSigner::load(&key_path).with_context(|| {
                format!(
                    "signing key not found in {} (run `dingo-server init` first)",
                    data_dir.display()
                )
            })?;
            println!("{}", signer.public_key_base64());
            Ok(())
        }
        KeyCommands::Rotate { confirm } => {
            if !confirm {
                bail!("refusing to rotate signing key without --confirm (clients must update DINGO_CONFIG_KEY)");
            }
            let signer = ProfileSigner::rotate(&key_path)?;
            println!("Rotated Ed25519 signing key at {}", key_path.display());
            println!("DINGO_CONFIG_KEY={}", signer.public_key_base64());
            Ok(())
        }
    }
}

fn cmd_user(data_dir: &Path, command: UserCommands) -> Result<()> {
    let store = Store::open_in_dir(data_dir)?;
    match command {
        UserCommands::Create { email, password } => {
            let pw = read_password(&password, true)?;
            if pw.len() < 8 {
                eprintln!("warning: password is shorter than 8 characters");
            }
            let hash = hash_password(&pw)?;
            let user = store.create_user(&email, &hash)?;
            println!("Created user {} (id={})", user.email, user.id);
            Ok(())
        }
        UserCommands::SetPassword {
            email,
            password,
            keep_sessions,
        } => {
            let pw = read_password(&password, true)?;
            if pw.len() < 8 {
                eprintln!("warning: password is shorter than 8 characters");
            }
            let hash = hash_password(&pw)?;
            let revoked = store.set_user_password(&email, &hash, !keep_sessions)?;
            println!(
                "Updated password for {} (revoked_sessions={})",
                email.trim().to_ascii_lowercase(),
                revoked
            );
            Ok(())
        }
        UserCommands::Disable { email } => {
            let revoked = store.set_user_disabled(&email, true)?;
            println!(
                "Disabled user {} (revoked_sessions={})",
                email.trim().to_ascii_lowercase(),
                revoked
            );
            Ok(())
        }
        UserCommands::Enable { email } => {
            let _ = store.set_user_disabled(&email, false)?;
            println!("Enabled user {}", email.trim().to_ascii_lowercase());
            Ok(())
        }
        UserCommands::List => {
            let users = store.list_users()?;
            if users.is_empty() {
                println!("No users found.");
                return Ok(());
            }
            println!(
                "{:<32} {:<10} {:<10} {:<15} CREATED_AT",
                "EMAIL", "STATUS", "REVISION", "ACTIVE_DEVICES"
            );
            for u in users {
                let status = if u.disabled { "disabled" } else { "active" };
                let rev = u
                    .profile_revision
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<32} {:<10} {:<10} {:<15} {}",
                    u.email,
                    status,
                    rev,
                    u.active_devices,
                    format_ms(u.created_at_ms)
                );
            }
            Ok(())
        }
    }
}

fn cmd_profile(data_dir: &Path, command: ProfileCommands) -> Result<()> {
    let store = Store::open_in_dir(data_dir)?;
    match command {
        ProfileCommands::Set { email, file, stdin } => {
            let yaml = if let Some(path) = file {
                let meta = fs::metadata(&path)
                    .with_context(|| format!("failed to stat {}", path.display()))?;
                if meta.len() as usize > MAX_YAML_BYTES {
                    bail!("YAML file exceeds maximum size ({MAX_YAML_BYTES} bytes)");
                }
                fs::read_to_string(&path)
                    .with_context(|| format!("failed to read UTF-8 YAML from {}", path.display()))?
            } else if stdin {
                let mut buf = Vec::new();
                io::stdin()
                    .take((MAX_YAML_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .context("failed to read YAML from stdin")?;
                if buf.len() > MAX_YAML_BYTES {
                    bail!("stdin YAML exceeds maximum size ({MAX_YAML_BYTES} bytes)");
                }
                String::from_utf8(buf).context("stdin YAML must be valid UTF-8")?
            } else {
                bail!("provide either --file <path> or --stdin");
            };

            let profile = store.set_profile(&email, &yaml)?;
            let digest = sha256_hex(profile.yaml.as_bytes());
            println!(
                "Updated profile for {} -> revision={} bytes={} sha256={}",
                profile.email,
                profile.revision,
                profile.yaml.len(),
                &digest[..16]
            );
            Ok(())
        }
        ProfileCommands::Bump { email } => {
            let profile = store.bump_profile_revision(&email)?;
            println!(
                "Bumped profile revision for {} -> revision={}",
                profile.email, profile.revision
            );
            Ok(())
        }
        ProfileCommands::Show { email, raw } => {
            let Some(profile) = store.get_profile_by_email(&email)? else {
                bail!("no profile configured for {}", email.trim().to_ascii_lowercase());
            };
            if raw {
                print!("{}", profile.yaml);
            } else {
                let digest = sha256_hex(profile.yaml.as_bytes());
                println!("email:      {}", profile.email);
                println!("revision:   {}", profile.revision);
                println!("bytes:      {}", profile.yaml.len());
                println!("sha256:     {}", digest);
                println!("updated_at: {}", format_ms(profile.updated_at_ms));
            }
            Ok(())
        }
    }
}

fn cmd_device(data_dir: &Path, command: DeviceCommands) -> Result<()> {
    let store = Store::open_in_dir(data_dir)?;
    match command {
        DeviceCommands::List { email, all } => {
            let devices = store.list_devices(email.as_deref(), all)?;
            if devices.is_empty() {
                println!("No device sessions found.");
                return Ok(());
            }
            println!(
                "{:<6} {:<28} {:<38} {:<9} {:<22} REVOKED_AT",
                "ID", "EMAIL", "DEVICE_ID", "STATUS", "LAST_SEEN"
            );
            for d in devices {
                let status = if d.revoked_at_ms.is_some() {
                    "revoked"
                } else {
                    "active"
                };
                let revoked = d
                    .revoked_at_ms
                    .map(format_ms)
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<6} {:<28} {:<38} {:<9} {:<22} {}",
                    d.session_id,
                    d.email,
                    d.device_id,
                    status,
                    format_ms(d.last_seen_at_ms),
                    revoked
                );
            }
            Ok(())
        }
        DeviceCommands::Revoke {
            device_id,
            email,
            all,
            session_id,
        } => {
            let revoked = if let Some(sid) = session_id {
                store.revoke_session_by_id(sid)?
            } else if all {
                let Some(email) = email else {
                    bail!("--all requires --email <email>");
                };
                store.revoke_all_devices_for_email(&email)?
            } else if let Some(dev) = device_id {
                store.revoke_device(&dev, email.as_deref())?
            } else {
                bail!("specify --device-id <id>, --session-id <id>, or --email <email> --all");
            };
            println!("Revoked {revoked} session(s).");
            Ok(())
        }
    }
}

fn cmd_report(data_dir: &Path, command: ReportCommands) -> Result<()> {
    let store = Store::open_in_dir(data_dir)?;
    match command {
        ReportCommands::Summary { email, device_id } => {
            let rows = store.summarize_reports(email.as_deref(), device_id.as_deref())?;
            if rows.is_empty() {
                println!("No reports recorded.");
                return Ok(());
            }
            println!(
                "{:<28} {:<38} {:<8} {:<14} {:<14} LAST_ENDED",
                "EMAIL", "DEVICE_ID", "REPORTS", "UPLOADED_B", "DOWNLOADED_B"
            );
            let mut total_reports = 0i64;
            let mut total_up = 0u128;
            let mut total_down = 0u128;
            for r in rows {
                total_reports += r.report_count;
                total_up += r.total_uploaded_bytes as u128;
                total_down += r.total_downloaded_bytes as u128;
                println!(
                    "{:<28} {:<38} {:<8} {:<14} {:<14} {}",
                    r.email,
                    r.device_id,
                    r.report_count,
                    r.total_uploaded_bytes,
                    r.total_downloaded_bytes,
                    format_ms(r.last_ended_at_ms)
                );
            }
            println!(
                "TOTAL: reports={} uploaded_bytes={} downloaded_bytes={}",
                total_reports, total_up, total_down
            );
            Ok(())
        }
        ReportCommands::List {
            email,
            device_id,
            limit,
        } => {
            let rows = store.list_reports(email.as_deref(), device_id.as_deref(), limit)?;
            if rows.is_empty() {
                println!("No reports recorded.");
                return Ok(());
            }
            println!(
                "{:<38} {:<24} {:<38} {:<5} {:<12} {:<12} ENDED_AT",
                "REPORT_ID", "EMAIL", "DEVICE_ID", "REV", "UPLOADED_B", "DOWNLOADED_B"
            );
            for r in rows {
                println!(
                    "{:<38} {:<24} {:<38} {:<5} {:<12} {:<12} {}",
                    r.report_id,
                    r.email,
                    r.device_id,
                    r.revision,
                    r.uploaded_bytes,
                    r.downloaded_bytes,
                    format_ms(r.ended_at_ms)
                );
            }
            Ok(())
        }
        ReportCommands::Connections {
            email,
            device_id,
            domain,
            limit,
        } => {
            let rows = store.list_diagnostic_connections(
                email.as_deref(),
                device_id.as_deref(),
                domain.as_deref(),
                limit,
            )?;
            if rows.is_empty() {
                println!("No connection diagnostics recorded.");
                return Ok(());
            }
            println!(
                "{:<20} {:<8} {:<24} {:<12} {:<28} {:<10} {:<10} ROUTE",
                "STARTED_AT", "DUR_MS", "EMAIL", "DEVICE", "DOMAIN", "UP_B", "DOWN_B"
            );
            for r in rows {
                let dur_ms = r.ended_at_ms.saturating_sub(r.started_at_ms);
                let short_dev = short_device_id(&r.device_id);
                let route = if r.route.is_empty() {
                    "-".to_string()
                } else {
                    r.route.join(">")
                };
                println!(
                    "{:<20} {:<8} {:<24} {:<12} {:<28} {:<10} {:<10} {}",
                    format_ms(r.started_at_ms),
                    dur_ms,
                    r.email,
                    short_dev,
                    r.domain,
                    r.uploaded_bytes,
                    r.downloaded_bytes,
                    route
                );
            }
            Ok(())
        }
    }
}

fn short_device_id(id: &str) -> &str {
    if id.len() <= 12 {
        id
    } else {
        &id[..12]
    }
}

async fn prune_diagnostics_blocking(store: Store) -> Result<usize> {
    let pruned = task::spawn_blocking(move || {
        store.prune_expired_runtime_logs(now_ms())?;
        store.prune_expired_diagnostics(now_ms())
    })
    .await
        .context("diagnostics prune worker panicked")??;
    Ok(pruned)
}

fn spawn_diagnostics_pruner(
    store: Store,
    interval_duration: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = time::interval_at(
            time::Instant::now() + interval_duration,
            interval_duration,
        );
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if let Err(err) = prune_diagnostics_blocking(store.clone()).await {
                        eprintln!("warning: periodic diagnostics prune failed: {err:#}");
                    }
                }
            }
        }
    })
}

fn load_admin_token_from_env() -> Result<Option<Arc<AdminTokenVerifier>>> {
    match std::env::var(ADMIN_TOKEN_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{ADMIN_TOKEN_ENV} must be valid UTF-8 text")
        }
        Ok(raw) => {
            let secret = Zeroizing::new(raw);
            let verifier = AdminTokenVerifier::from_token(&secret)?;
            Ok(Some(Arc::new(verifier)))
        }
    }
}

async fn cmd_serve(
    data_dir: &Path,
    bind: SocketAddr,
    config_ttl_secs: i64,
    raw_public_url: Option<String>,
) -> Result<()> {
    if config_ttl_secs <= 0 {
        bail!("--config-ttl-secs must be a positive integer");
    }

    let public_url = match raw_public_url {
        Some(raw) if !raw.trim().is_empty() => {
            Some(validate_public_url(&raw).map_err(|msg| anyhow::anyhow!("{msg}"))?)
        }
        _ => None,
    };

    let admin_token = load_admin_token_from_env()?;

    let store = Store::open_in_dir(data_dir)?;
    let key_path = data_dir.join(SIGNING_KEY_FILENAME);
    let (signer, _) = ProfileSigner::load_or_create(&key_path)?;
    let signer = Arc::new(signer);

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind}"))?;
    let local_addr = listener.local_addr()?;

    if let Err(err) = prune_diagnostics_blocking(store.clone()).await {
        eprintln!("warning: startup diagnostics prune failed: {err:#}");
    }

    if !local_addr.ip().is_loopback() {
        eprintln!(
            "warning: listening on non-loopback address {local_addr} over plain HTTP; put a TLS reverse proxy in front because clients require HTTPS for non-loopback endpoints"
        );
    }

    let mut banner = format!(
        "dingo-server listening on http://{local_addr}\ndata_dir: {}\nDINGO_CONFIG_KEY={}\n",
        data_dir.display(),
        signer.public_key_base64()
    );
    if let Some(ref url) = public_url {
        banner.push_str(&format!("DINGO_PUBLIC_URL={url}\n"));
    }
    if admin_token.is_some() {
        banner.push_str(&format!("admin: http://{local_addr}/admin/ (enabled)\n"));
    }
    let _ = io::stdout().write_all(banner.as_bytes());
    let _ = io::stdout().flush();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pruner_handle =
        spawn_diagnostics_pruner(store.clone(), DIAGNOSTICS_PRUNE_INTERVAL, shutdown_rx);

    let app = build_router(
        AppState::new(store, signer, config_ttl_secs, admin_token).with_public_url(public_url),
    );

    let serve_result = connection::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server error");

    let _ = shutdown_tx.send(true);
    if let Err(err) = pruner_handle.await {
        eprintln!("warning: diagnostics pruner task join error: {err}");
    }

    serve_result?;

    let _ = writeln!(io::stdout(), "dingo-server stopped cleanly.");
    Ok(())
}

fn read_password(src: &PasswordSourceArgs, confirm_on_tty: bool) -> Result<Zeroizing<String>> {
    if src.password_stdin {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("failed to read password from stdin")?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            bail!("password from stdin cannot be empty");
        }
        return Ok(Zeroizing::new(trimmed));
    }

    if let Some(ref var) = src.password_env {
        let val = std::env::var(var)
            .with_context(|| format!("environment variable {var} is not set"))?;
        if val.is_empty() {
            bail!("password in environment variable {var} cannot be empty");
        }
        return Ok(Zeroizing::new(val));
    }

    if !io::stdin().is_terminal() {
        bail!("non-interactive stdin detected; pass --password-stdin or --password-env <VAR>");
    }

    let pw = Zeroizing::new(
        rpassword::prompt_password("Password: ").context("failed to read password from tty")?,
    );
    if pw.is_empty() {
        bail!("password cannot be empty");
    }
    if confirm_on_tty {
        let pw2 = Zeroizing::new(
            rpassword::prompt_password("Confirm password: ")
                .context("failed to read confirmation password from tty")?,
        );
        if *pw != *pw2 {
            bail!("passwords do not match");
        }
    }
    Ok(pw)
}

fn format_ms(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| ms.to_string())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

pub fn format_cli_error(err: &anyhow::Error) -> String {
    format!("error: {err:#}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        DiagnosticConnectionInput, ReportInput, DIAGNOSTICS_RETENTION_MS,
    };
    use tempfile::TempDir;
    use uuid::Uuid;

    fn sample_diagnostic(domain: &str, started_at_ms: i64, ended_at_ms: i64) -> DiagnosticConnectionInput {
        DiagnosticConnectionInput {
            sample_id: Uuid::new_v4().to_string(),
            started_at_ms,
            ended_at_ms,
            domain: domain.to_string(),
            uploaded_bytes: 128,
            downloaded_bytes: 512,
            route: vec!["DIRECT".to_string()],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn startup_and_periodic_pruner_deletes_expired_diagnostics_and_exits_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open_in_dir(tmp.path()).expect("open store");
        let user = store
            .create_user("prune@example.com", "$argon2id$stub")
            .expect("create user");
        let device_id = Uuid::new_v4().to_string();

        // Record an aggregate traffic report to ensure diagnostics pruning never affects reports.
        store
            .record_report(&ReportInput {
                report_id: Uuid::new_v4().to_string(),
                user_id: user.id,
                device_id: device_id.clone(),
                revision: 1,
                started_at_ms: 1_000,
                ended_at_ms: 2_000,
                uploaded_bytes: 1000,
                downloaded_bytes: 2000,
            })
            .expect("record report");

        let now = now_ms();
        let expired_ts = now - DIAGNOSTICS_RETENTION_MS - 60_000;
        let fresh_ts = now - 60_000;

        // Seed an expired diagnostic sample and verify startup prune removes it without any HTTP requests.
        store
            .record_diagnostics_at(
                user.id,
                &device_id,
                &[sample_diagnostic("expired-startup.example.com", 10, 20)],
                expired_ts,
            )
            .expect("insert expired startup sample");
        store
            .record_diagnostics_at(
                user.id,
                &device_id,
                &[sample_diagnostic("fresh.example.com", 30, 40)],
                fresh_ts,
            )
            .expect("insert fresh sample");

        let pruned = prune_diagnostics_blocking(store.clone())
            .await
            .expect("startup prune");
        assert_eq!(pruned, 1);

        // Start periodic pruner with a short interval and insert another expired row while idle.
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = spawn_diagnostics_pruner(
            store.clone(),
            Duration::from_millis(25),
            shutdown_rx,
        );

        store
            .record_diagnostics_at(
                user.id,
                &device_id,
                &[sample_diagnostic("expired-periodic.example.com", 50, 60)],
                expired_ts,
            )
            .expect("insert expired periodic sample");

        let deadline = time::Instant::now() + Duration::from_secs(2);
        loop {
            let conn_rows = store
                .list_diagnostic_connections_at(None, None, None, 50, 0)
                .expect("inspect raw remaining diagnostics");
            if conn_rows.len() == 1 && conn_rows[0].domain == "fresh.example.com" {
                break;
            }
            assert!(
                time::Instant::now() < deadline,
                "periodic pruner did not remove expired sample in time; remaining={:?}",
                conn_rows.iter().map(|r| &r.domain).collect::<Vec<_>>()
            );
            time::sleep(Duration::from_millis(15)).await;
        }

        // Shutdown signal must terminate the pruner task promptly without leaking.
        let _ = shutdown_tx.send(true);
        time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("pruner task did not exit on shutdown")
            .expect("pruner task panicked");

        // Aggregate traffic report data remains intact.
        let summary = store
            .summarize_reports(None, None)
            .expect("summarize reports");
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].total_uploaded_bytes, 1000);
        assert_eq!(summary[0].total_downloaded_bytes, 2000);
    }
}
