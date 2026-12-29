mod autostart;
mod db;
mod platform;
mod retention;
mod security;
mod sensor;
mod totp;
// The kernel virtual device and its StatusNotifier tray item are Linux/Android features;
// macOS and Windows run a lightweight daemon-side tray in `tray_desktop.rs` and spawn the prompt
// window (`vrtfido-gui-gpui` / `vrtfido-gui`) strictly on demand when a verification arrives.
mod passkey;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tray;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod tray_desktop;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod uhid;
mod web;
use db::Db;
use security::SecurityEngine;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use web::AppState;

// `tray.rs` is compiled into both this binary and the library (`vrtfido_core::tray`) and reaches the
// udev helpers through the crate root, so the root has to offer the same two names here.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use uhid::{ensure_permanent_uhid_permission, has_permanent_uhid_rule};

/// `true` on the hosts that can carry a kernel virtual-HID device. Windows and macOS have no
/// user-space equivalent of `/dev/uhid`, so `--uhid` is refused there instead of silently
/// starting a daemon that pretends to be a security key.
const UHID_SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// Default offline files share a private per-user runtime directory, but not a queue:
/// different primary databases get different filenames.
fn default_resilient_paths(spec: &str, db_type: Option<&str>) -> (String, String) {
    let spec = spec.trim();
    let local = match db_type.map(|kind| kind.to_ascii_lowercase()) {
        Some(kind) if kind == "sqlite" => true,
        Some(kind) if kind == "libsql" || kind == "turso" => {
            !spec.starts_with("libsql://")
                && !spec.starts_with("http://")
                && !spec.starts_with("https://")
        }
        Some(_) => false,
        None => !spec.contains("://") && !spec.starts_with("file:"),
    };
    let identity_spec = if local {
        let path = spec
            .strip_prefix("sqlite:")
            .or_else(|| spec.strip_prefix("libsql:"))
            .unwrap_or(spec);
        let path = if path.is_empty() {
            "authenticator.db"
        } else {
            path
        };
        if Path::new(path).is_absolute() {
            path.to_string()
        } else {
            std::env::current_dir()
                .unwrap_or_default()
                .join(path)
                .to_string_lossy()
                .into_owned()
        }
    } else {
        spec.to_string()
    };
    let hash = hex::encode(Sha256::digest(
        format!(
            "{}\n{}",
            db_type.unwrap_or("").to_ascii_lowercase(),
            identity_spec
        )
        .as_bytes(),
    ));
    let dir = platform::runtime_dir();
    let dir = dir.display();
    (
        format!("{dir}/{}.shadow.db", &hash[..24]),
        format!("{dir}/{}.queue.db", &hash[..24]),
    )
}

const DEFAULT_BIND_HOST: &str = "127.0.0.1";

/// IPv6 literals need brackets before a port can be appended (`[::]:10209`).
fn bind_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

/// Returns true when the configured bind address listens on all interfaces.
fn is_wildcard_host(host: &str) -> bool {
    matches!(host, "0.0.0.0" | "::" | "[::]" | "*")
}

/// Validates and normalizes an explicit bind host to a concrete IP address string.
fn validate_bind_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Invalid --host value: host must not be empty (examples: 127.0.0.1, 0.0.0.0, ::, ::1, or a fixed interface IP)"
                .to_string(),
        );
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(DEFAULT_BIND_HOST.to_string());
    }
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    candidate
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| {
            format!(
                "Invalid --host value '{trimmed}': expected an IP address (examples: 127.0.0.1, 0.0.0.0, ::, ::1, or a fixed interface IP)"
            )
        })
}

/// Resolves the bind address from CLI flag, then `HOST` env var, defaulting to loopback (`127.0.0.1`).
fn resolve_bind_host(cli_host: Option<&str>, env_host: Option<&str>) -> Result<String, String> {
    if let Some(cli) = cli_host {
        return validate_bind_host(cli);
    }
    if let Some(env) = env_host {
        if !env.trim().is_empty() {
            return validate_bind_host(env);
        }
    }
    Ok(DEFAULT_BIND_HOST.to_string())
}

/// Host to print in the dashboard URLs: a wildcard bind is opened as `localhost`, while a
/// concrete configured address is worth showing exactly as it was set.
fn display_host(host: &str) -> &str {
    match host {
        "0.0.0.0" | "::" | "[::]" | "*" => "localhost",
        other => other,
    }
}

/// Formats a user-facing HTTP URL for the given bind host and port.
fn format_http_url(host: &str, port: u16) -> String {
    format!("http://{}:{}", bind_host(display_host(host)), port)
}

/// Extracts `--host` / `-H` from CLI arguments, failing if the flag is missing its value.
fn extract_host_flag(args: &[String]) -> Result<Option<String>, String> {
    for (i, a) in args.iter().enumerate() {
        if a == "--host" || a == "-H" {
            return match args.get(i + 1) {
                Some(val) => Ok(Some(val.clone())),
                None => Err(
                    "Missing value for --host (expected an IP address such as 127.0.0.1, 0.0.0.0, or a fixed IP)"
                        .to_string(),
                ),
            };
        }
        if let Some(val) = a.strip_prefix("--host=").or_else(|| a.strip_prefix("-H=")) {
            return Ok(Some(val.to_string()));
        }
    }
    Ok(None)
}

/// Extracts `--port` / `-p` or `PORT`, defaulting to `10209`.
fn extract_port(args: &[String]) -> u16 {
    args.windows(2)
        .find(|v| v[0] == "--port" || v[0] == "-p")
        .and_then(|v| v[1].parse::<u16>().ok())
        .or_else(|| {
            args.iter().find_map(|a| {
                a.strip_prefix("--port=")
                    .or_else(|| a.strip_prefix("-p="))
                    .and_then(|v| v.parse::<u16>().ok())
            })
        })
        .or_else(|| {
            std::env::var("PORT")
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
        })
        .unwrap_or(10209)
}

/// Host the GUI client connects to. It runs on the same machine, so a wildcard bind is
/// reached over the loopback interface rather than at the wildcard address itself.
fn gui_client_host(host: &str) -> &str {
    match host {
        "0.0.0.0" | "*" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other,
    }
}

fn gui_client_candidates(
    env_override: Option<std::path::PathBuf>,
    exe_dir: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(configured) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(configured);
    }
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("vrtfido-gui-gpui"));
        candidates.push(dir.join("vrtfido-gui"));
    }
    // Last resort: whatever the package manager put on PATH.
    candidates.push(std::path::PathBuf::from("vrtfido-gui-gpui"));
    candidates.push(std::path::PathBuf::from("vrtfido-gui"));
    candidates
}

/// Starts the prompt window on demand (`--no-tray --once`) from the sibling `vrtfido-gui-gpui`
/// binary, falling back to `vrtfido-gui` (`eframe`) if the GPUI binary is missing or exits
/// non-zero (e.g. cannot initialize a GPU surface).
///
/// The window is a separate process so the daemon links no windowing stack and incurs zero GPU/GUI
/// overhead while idle. If the prompt already settled before the client finished probing (exit
/// status 0), returns `None` without trying the fallback.
fn spawn_gui_client_on_demand(
    host: &str,
    port: u16,
    internal_api_token: &str,
) -> Option<std::process::Child> {
    let env_override = std::env::var("VRTFIDO_GUI_BIN")
        .ok()
        .map(std::path::PathBuf::from);
    let current_exe = std::env::current_exe().ok();
    let exe_dir = current_exe.as_deref().and_then(|exe| exe.parent());
    let candidates = gui_client_candidates(env_override, exe_dir);

    for candidate in candidates {
        let mut command = Command::new(&candidate);
        command
            .arg("--host")
            .arg(host)
            .arg("--port")
            .arg(port.to_string())
            .arg("--no-tray")
            .arg("--once")
            .env("VRTFIDO_API_TOKEN", internal_api_token)
            .stdin(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = match command.spawn() {
            Ok(child) => {
                #[cfg(windows)]
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(
                        child.id(),
                    );
                }
                child
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("[GUI] Could not start {}: {}", candidate.display(), e);
                }
                continue;
            }
        };

        // A client that finds no display (or no usable GPU/GL surface) exits non-zero immediately:
        // log and try the next candidate (e.g. eframe fallback). An exit status of 0 means the
        // pending prompt was already settled before the window opened, so no fallback is needed.
        std::thread::sleep(std::time::Duration::from_millis(500));
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return None;
            }
            Ok(Some(status)) => {
                println!(
                    "[GUI] Prompt window candidate {} exited early ({}); trying fallback.",
                    candidate.display(),
                    status
                );
            }
            _ => {
                println!(
                    "[GUI] Native GUI prompt window started via {} (pid {}).",
                    candidate.display(),
                    child.id()
                );
                return Some(child);
            }
        }
    }

    println!(
        "[GUI] Prompt window unavailable (checked vrtfido-gui-gpui and vrtfido-gui); continuing headless on port {}.",
        port
    );
    None
}

/// Watches `SecurityEngine` prompt notifications and spawns the GUI prompt window only while a
/// verification request is pending, reaping the child as soon as it closes.
fn spawn_prompt_gui_watcher(
    security: SecurityEngine,
    gui_host: String,
    port: u16,
    internal_api_token: String,
    active_gui: Arc<parking_lot::Mutex<Option<std::process::Child>>>,
) {
    tokio::spawn(async move {
        let mut prompt_rx = security.subscribe_prompts();
        let mut handled_headless_req: Option<u64> = None;

        loop {
            let has_active = {
                let mut guard = active_gui.lock();
                if let Some(child) = guard.as_mut() {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => {
                            *guard = None;
                            false
                        }
                        Ok(None) => true,
                    }
                } else {
                    false
                }
            };

            if !has_active {
                if let Some(pending) = security.get_pending_prompt() {
                    if handled_headless_req != Some(pending.request_id) {
                        let host_clone = gui_host.clone();
                        let token_clone = internal_api_token.clone();
                        let spawned = tokio::task::spawn_blocking(move || {
                            spawn_gui_client_on_demand(&host_clone, port, &token_clone)
                        })
                        .await
                        .ok()
                        .flatten();

                        if let Some(child) = spawned {
                            *active_gui.lock() = Some(child);
                            handled_headless_req = None;
                            continue;
                        } else if security
                            .get_pending_prompt()
                            .is_some_and(|p| p.request_id == pending.request_id)
                        {
                            // Do not tight-loop respawning on a headless host for the same prompt.
                            handled_headless_req = Some(pending.request_id);
                        }
                    }
                } else {
                    handled_headless_req = None;
                }
            }

            if has_active {
                tokio::select! {
                    res = prompt_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                }
            } else if prompt_rx.changed().await.is_err() {
                break;
            }
        }
    });
}

/// Bring an enabled startup entry in step with the binary that is running now.
///
/// An upgrade can move that binary - a mise version directory, a Homebrew Cellar, a reinstall into
/// another prefix - and the entry would otherwise start the release the user has already replaced,
/// or nothing at all once the old path is pruned. Only the executable is replaced: the arguments
/// the entry carries are the ones the user configured, never the ones this process was started
/// with.
///
/// The daemon links its own copy of the module on Linux, where `tray.rs` and `uhid.rs` reach it
/// through the crate root, and the library's copy elsewhere, where the prompt window's tray menu
/// already links it.
fn refresh_autostart_entry() {
    if let Err(e) = autostart::refresh_entry_path() {
        eprintln!(
            "[AUTOSTART] Could not bring the startup entry up to date: {}",
            e
        );
    }
}

/// Asks the prompt window to quit, then reaps it. A window that ignores the stop signal is killed
/// after a short grace period: shutting the daemon down must never hang on an optional UI.
fn stop_gui_client(child: &mut std::process::Child) {
    platform::terminate(child.id());
    for _ in 0..30 {
        match child.try_wait() {
            Ok(Some(status)) => {
                println!("[GUI] Prompt window exited ({})", status);
                return;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(e) => {
                eprintln!("[GUI] Could not check the prompt window: {}", e);
                return;
            }
        }
    }
    println!("[GUI] Prompt window ignored the stop signal; terminating it.");
    let _ = child.kill();
    let _ = child.wait();
}

fn extract_cli_value(args: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for (i, a) in args.iter().enumerate() {
        if a == name {
            return args.get(i + 1).cloned();
        }
        if let Some(val) = a.strip_prefix(&prefix) {
            return Some(val.to_string());
        }
    }
    None
}

/// Toggle/query the already-running local daemon without stopping its services.
fn authenticator_cli_http(
    host: &str,
    port: u16,
    enabled: Option<bool>,
    api_token: Option<&str>,
) -> Result<bool, String> {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;
    let connect_host = gui_client_host(host);
    let addr = (connect_host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("Cannot resolve address {connect_host}"))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let body = enabled
        .map(|v| format!("{{\"enabled\":{v}}}"))
        .unwrap_or_default();
    let method = if enabled.is_some() { "POST" } else { "GET" };
    let host_header = bind_host(connect_host);
    let auth_header = api_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let request = format!("{method} /api/authenticator HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    let payload = response
        .split("\r\n\r\n")
        .nth(1)
        .ok_or("Invalid daemon response")?;
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
    value
        .get("data")
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .ok_or_else(|| format!("Daemon error: {payload}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Parse CLI arguments & environment variables
    let args: Vec<String> = std::env::args().collect();
    if let Some(command) = args
        .get(1)
        .map(String::as_str)
        .filter(|v| matches!(*v, "enable" | "disable" | "status"))
    {
        let host = resolve_bind_host(
            extract_host_flag(&args)?.as_deref(),
            std::env::var("HOST").ok().as_deref(),
        )?;
        let port = extract_port(&args);
        let api_token =
            extract_cli_value(&args, "--api-token").or_else(|| std::env::var("VRTFIDO_API_TOKEN").ok());
        let requested = match command {
            "enable" => Some(true),
            "disable" => Some(false),
            _ => None,
        };
        match authenticator_cli_http(&host, port, requested, api_token.as_deref()) {
            Ok(enabled) => {
                println!(
                    "VrtFido authenticator: {} (daemon running)",
                    if enabled { "enabled" } else { "disabled" }
                );
                return Ok(());
            }
            Err(e) => {
                return Err(format!(
                    "Cannot contact daemon on {}:{port}: {e}",
                    bind_host(gui_client_host(&host))
                )
                .into())
            }
        }
    }
    let show_help = args.iter().any(|a| a == "--help" || a == "-h");
    let check_quit = args
        .iter()
        .any(|a| a == "--quit" || a == "-q" || a == "--stop");
    let check_daemon = args.iter().any(|a| a == "--daemon" || a == "-b");
    let debug_mode = args.iter().any(|a| a == "--debug" || a == "-d");
    let unlimited_fps = args
        .iter()
        .any(|a| a == "--unlimited-fps" || a == "--unlimited-fingerprints" || a == "-u");
    let uhid_enabled = args.iter().any(|a| a == "--uhid");
    let exit_after_import = args.iter().any(|a| a == "--exit-after-import");
    let no_tray = args.iter().any(|a| a == "--no-tray");
    let enable_autostart = args
        .iter()
        .any(|a| a == "--autostart" || a == "--enable-autostart");
    let disable_autostart = args
        .iter()
        .any(|a| a == "--no-autostart" || a == "--disable-autostart");
    // Internal autostart marker: all database connection settings live in the OS credential store.
    let secure_database = args.iter().any(|a| a == "--secure-database");
    // The identity is process-wide and a credential records it at creation time, so fix it before
    // anything can serve a WebAuthn request - including the daemon child, which inherits the flags.
    let profile_arg = args
        .windows(2)
        .find(|pair| pair[0] == "--aaguid-profile")
        .map(|pair| pair[1].as_str())
        .or_else(|| {
            args.iter()
                .find_map(|a| a.strip_prefix("--aaguid-profile="))
        });
    let explicit_profile = match profile_arg {
        Some(value) => Some(passkey::AaguidProfile::parse(value).ok_or_else(|| {
            format!("Invalid --aaguid-profile: {value} (expected vrtfido or custom:<uuid>)")
        })?),
        None => None,
    };
    if let Some(profile) = explicit_profile {
        passkey::set_aaguid_profile(profile);
    } else {
        passkey::set_aaguid_profile(passkey::AaguidProfile::Vrtfido);
    }
    let check_clean_logs: Option<String> = {
        let mut target = None;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "--clean-logs" || a == "clean-logs" || a == "--clear-logs" || a == "clear-logs"
            {
                let next_val = args.get(i + 1).and_then(|s| {
                    if s.starts_with('-') {
                        None
                    } else {
                        Some(s.clone())
                    }
                });
                target = Some(next_val.unwrap_or_else(|| "all".to_string()));
                break;
            } else if a.starts_with("--clean-logs=") || a.starts_with("--clear-logs=") {
                let val = a
                    .split_once('=')
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default();
                target = Some(if val.is_empty() {
                    "all".to_string()
                } else {
                    val
                });
                break;
            }
            i += 1;
        }
        target
    };
    let pid_file = std::env::temp_dir().join("vrtfido.pid");

    // /dev/uhid is a Linux kernel interface: Windows and macOS have no user-space API that
    // could publish a virtual USB HID authenticator, so the flag is refused up front rather
    // than starting a daemon that advertises a security key no browser would ever see.
    if uhid_enabled && !UHID_SUPPORTED {
        eprintln!(
            "[UHID] [!] --uhid is not available on {}.",
            std::env::consts::OS
        );
        eprintln!(
            "[UHID]     The virtual FIDO2 device is built on /dev/uhid, which exists in the Linux"
        );
        eprintln!(
            "[UHID]     kernel only; publishing a virtual USB HID authenticator elsewhere needs a"
        );
        eprintln!("[UHID]     signed kernel driver and is not part of this build.");
        eprintln!(
            "[UHID]     Everything else works without the flag: run 'vrtfido --daemon' and manage"
        );
        eprintln!("[UHID]     passkeys from the Web CMS on http://127.0.0.1:10209 or the browser extension.");
        std::process::exit(1);
    }

    // Handle --quit: Stop running vrtfido process
    if check_quit {
        let running_pid: Option<u32> = if pid_file.exists() {
            std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .filter(|&pid| platform::process_alive(pid))
        } else {
            None
        };

        let target_pid = running_pid.or_else(|| platform::find_process_by_name("vrtfido"));

        if let Some(pid) = target_pid {
            println!(
                "[DAEMON] Sending stop signal to VrtFido process (PID: {})...",
                pid
            );
            platform::terminate(pid);

            let mut stopped = false;
            for _ in 0..50 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if !platform::process_alive(pid) {
                    stopped = true;
                    break;
                }
            }

            if !stopped {
                println!("[DAEMON] Process not responding, forcing stop...");
                platform::hard_terminate(pid);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }

            let _ = std::fs::remove_file(&pid_file);
            println!(
                "[DAEMON] [+] Stopped VrtFido process (PID: {}) successfully.",
                pid
            );
            return Ok(());
        } else {
            let _ = std::fs::remove_file(&pid_file);
            println!("[DAEMON] [-] No running VrtFido process found.");
            return Ok(());
        }
    }

    // Handle --daemon: Run in background
    if check_daemon {
        let daemon_host = resolve_bind_host(
            extract_host_flag(&args)?.as_deref(),
            std::env::var("HOST").ok().as_deref(),
        )?;
        let daemon_port = extract_port(&args);

        if let Ok(content) = std::fs::read_to_string(&pid_file) {
            if let Ok(existing_pid) = content.trim().parse::<u32>() {
                if platform::process_alive(existing_pid) {
                    eprintln!("[DAEMON] [!] VrtFido is already running with PID: {}. Use 'vrtfido --quit' to stop first.", existing_pid);
                    std::process::exit(1);
                }
            }
        }

        let mut child_args: Vec<String> = args
            .iter()
            .skip(1)
            .filter(|a| *a != "--daemon" && *a != "-b")
            .cloned()
            .collect();
        let mut remove_database_environment =
            child_args.iter().any(|arg| arg == "--secure-database");
        if remove_database_environment {
            // Even if a legacy entry has both marker and a raw token, never pass the raw
            // credential to the long-lived process. The secure marker wins on startup.
            child_args = autostart::replace_database_args_with_secure_marker(&child_args);
        }
        if !remove_database_environment {
            if let Some(config) = autostart::database_config_from_process_args(&child_args) {
                // The foreground first-run command is unchanged. Save the database URL and any
                // separate authentication token before spawning the long-lived daemon child.
                autostart::store_database_config(&config).map_err(|error| {
                    format!("[SECURITY] Cannot securely start daemon with database credentials: {error}")
                })?;
                child_args = autostart::replace_database_args_with_secure_marker(&child_args);
                remove_database_environment = true;
            }
        }
        if uhid_enabled {
            println!("[UHID] Checking /dev/uhid access permission...");
            #[cfg(any(target_os = "linux", target_os = "android"))]
            uhid::ensure_uhid_permission();
        } else {
            println!(
                "[UHID] Virtual FIDO2 device disabled: pass --uhid to create it on /dev/uhid."
            );
        }

        let current_exe = std::env::current_exe()?;
        let log_file_path = std::env::temp_dir().join("vrtfido.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_file_path)?;

        let err_file = log_file.try_clone()?;

        let mut command = std::process::Command::new(current_exe);
        command
            .args(&child_args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(log_file))
            .stderr(std::process::Stdio::from(err_file));
        if remove_database_environment {
            command
                .env_remove("DATABASE_URL")
                .env_remove("DB_URL")
                .env_remove("LIBSQL_AUTH_TOKEN")
                .env_remove("DATABASE_AUTH_TOKEN");
        }
        // Windows: a child that keeps the parent's console is torn down with it, so closing the
        // terminal would stop the daemon. `DETACHED_PROCESS` gives it no console at all (the
        // output already goes to the log file) and `CREATE_NEW_PROCESS_GROUP` keeps Ctrl+C in the
        // shell from reaching it. `--quit` still stops it through `TerminateProcess`.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        }
        let child = command.spawn()?;

        let child_pid = child.id();
        let _ = std::fs::write(&pid_file, child_pid.to_string());

        std::thread::sleep(std::time::Duration::from_millis(300));
        if !platform::process_alive(child_pid) {
            let _ = std::fs::remove_file(&pid_file);
            eprintln!(
                "[DAEMON] [!] Background daemon failed to start. Check log file at: {}",
                log_file_path.display()
            );
            std::process::exit(1);
        }

        println!("============================================================");
        println!("             VrtFido - Virtual FIDO2 / WebAuthn CMS         ");
        println!("============================================================");
        println!("[DAEMON] [+] Started VrtFido daemon successfully!");
        println!("[DAEMON]     - Process (PID): {}", child_pid);
        println!("[DAEMON]     - Log file: {}", log_file_path.display());
        println!(
            "[DAEMON]     - Bind address: {}:{}",
            bind_host(&daemon_host),
            daemon_port
        );
        println!(
            "[DAEMON]     - Web CMS: {}",
            format_http_url(&daemon_host, daemon_port)
        );
        println!("[DAEMON] Use 'vrtfido --quit' to stop the process.\n");
        return Ok(());
    }

    if show_help {
        println!("============================================================");
        println!("             VrtFido - Virtual FIDO2 / WebAuthn CMS         ");
        println!("============================================================");
        println!("Usage: vrtfido [OPTIONS]\n");
        println!("Options:");
        println!(
            "  enable | disable | status      Toggle/query authenticator without stopping daemon"
        );
        println!("      --daemon, -b              Run application in background (daemon mode)");
        println!(
            "  -q, --quit, --stop            Stop running vrtfido process (foreground or daemon)"
        );
        println!("  -d, --debug                   Enable packet debug mode");
        println!("  -u, --unlimited-fps           Unlimited fingerprint slots (default: 10)");
        println!("      --aaguid-profile PROFILE  Identity: vrtfido or custom:<uuid>");
        if UHID_SUPPORTED {
            println!("      --uhid                    Create the virtual FIDO2 device on /dev/uhid and request elevated access (default: off)");
        } else {
            println!("      --uhid                    Unsupported on {}: the virtual FIDO2 device needs the Linux /dev/uhid interface", std::env::consts::OS);
        }
        println!("      --no-tray                 Disable the system tray / menu-bar icon");
        println!("      --autostart               Enable start with system (runs daemon at login with current configuration)");
        println!("      --no-autostart            Disable start with system");
        println!("  -H, --host <HOST>             Bind address for the Web CMS and API (default: 127.0.0.1, loopback only; pass 0.0.0.0 for all interfaces or a fixed IP)");
        println!("  -p, --port <PORT>             Port for the Web CMS and API (default: 10209)");
        println!("  -D, --database, --db <SPEC>   Database path or connection URL (default: authenticator.db)");
        println!("                                Supported:");
        println!(
            "                                  - SQLite:     authenticator.db or sqlite:my.db"
        );
        println!("                                  - PostgreSQL: postgresql://user:pass@host:port/dbname");
        println!("                                  - LibSQL:     libsql://... or https://... (Turso) or file");
        println!(
            "                                  - MySQL:      mysql://user:pass@host:port/dbname"
        );
        println!(
            "                                  - MariaDB:    mariadb://user:pass@host:port/dbname"
        );
        println!("                                  - MongoDB:    mongodb://user:pass@host:port/dbname (or mongodb+srv://...)");
        println!("      --db-type <TYPE>          Specify DB type (sqlite, postgres, libsql, mysql, mariadb, mongodb)");
        println!("      --auth-token <TOKEN>      Authentication token (used by LibSQL / Turso; embed MongoDB creds in the URL)");
        println!("      --api-token <TOKEN>       Set API Bearer token in DB and protect HTTP API requests");
        println!("      --set-api-token <TOKEN>   Update API Bearer token in DB and exit");
        println!("      --reset-password, --reset-api-token");
        println!("                                Generate a new random API Bearer token, save to DB, and exit");
        println!("      --clear-api-token         Remove API Bearer token from DB and exit");
        println!("      --shadow-db <FILE>        Override SQLite read fallback (default: <runtime dir>/...)");
        println!("      --queue-db <FILE>         Override separate pending-write queue (default: <runtime dir>/...)");
        println!("      --export <FILE.json>      Export 100% database data to JSON file and exit");
        println!(
            "      --import <FILE.json>      Import data from JSON file into current database"
        );
        println!(
            "      --exit-after-import       Exit immediately after import (do not start server)"
        );
        println!("      --clean-logs, clean-logs [TYPE]");
        println!("                                Clear logs (all, auth, debug) and exit");
        println!("  -h, --help                    Show this help message\n");
        println!("Environment variables:");
        println!("  DATABASE_URL / DB_URL         Connection string or database file path");
        println!("  HOST / PORT                   Bind address (default: 127.0.0.1) and port (default: 10209) for the Web CMS and API");
        println!("  DB_TYPE                       Database type");
        println!("  LIBSQL_AUTH_TOKEN             LibSQL authentication token");
        println!("  VRTFIDO_API_TOKEN             API Bearer token (sets DB token on daemon start, or authenticates CLI commands)");
        println!("  SHADOW_DB / QUEUE_DB          Override shadow and queue file paths (flags take precedence)");
        println!("Offline startup uses the local shadow; writes queue in order until the primary reconnects.");
        println!(
            "Default runtime directory: {}",
            platform::runtime_dir().display()
        );
        println!("A temporary directory can be cleared at reboot: use --shadow-db/--queue-db for durable storage.");
        println!(
            "One-off --export, --import and --clean-logs require the primary database online."
        );
        println!("Logs older than {} days are deleted automatically: 30 seconds after the daemon starts, then once a day.", retention::RETENTION_DAYS);
        return Ok(());
    }

    let get_opt = |name: &str, short: Option<&str>| -> Option<String> {
        let prefix = format!("{}=", name);
        for (i, a) in args.iter().enumerate() {
            if a == name || short.map_or(false, |s| a == s) {
                if i + 1 < args.len() {
                    return Some(args[i + 1].clone());
                }
            } else if a.starts_with(&prefix) {
                return Some(a[prefix.len()..].to_string());
            } else if let Some(short) = short {
                if let Some(value) = a.strip_prefix(&format!("{short}=")) {
                    return Some(value.to_string());
                }
            }
        }
        None
    };

    // A previous autostart (or a daemon fork) uses the secure marker and never needs the
    // original URL/token on the process command line. The first manual invocation still
    // accepts every database scheme, a local SQLite path and LibSQL authentication tokens.
    let saved_database = if secure_database {
        Some(autostart::load_database_config()?.ok_or(
            "Autostart requested database credentials but none were found in the OS credential store. Run VrtFido with --database <SPEC> first.",
        )?)
    } else {
        None
    };
    let explicit_db_spec = get_opt("--database", Some("-D"))
        .or_else(|| get_opt("--db", None))
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .or_else(|| std::env::var("DB_URL").ok());
    let db_spec = saved_database
        .as_ref()
        .map(|config| config.spec.clone())
        .or(explicit_db_spec)
        .unwrap_or_else(|| "authenticator.db".to_string());
    let db_type = saved_database
        .as_ref()
        .and_then(|config| config.db_type.clone())
        .or_else(|| get_opt("--db-type", None))
        .or_else(|| std::env::var("DB_TYPE").ok())
        .or_else(|| std::env::var("DATABASE_TYPE").ok());
    let auth_token = saved_database
        .as_ref()
        .and_then(|config| config.auth_token.clone())
        .or_else(|| get_opt("--auth-token", None))
        .or_else(|| get_opt("--db-token", None))
        .or_else(|| std::env::var("LIBSQL_AUTH_TOKEN").ok())
        .or_else(|| std::env::var("DATABASE_AUTH_TOKEN").ok());

    // Save an explicitly supplied connection at first use, even in foreground mode: a later
    // tray/Web CMS toggle may enable autostart from a GUI process without the original CLI.
    // A foreground run may continue if the keyring is unavailable; a service rewrite may not.
    let mut database_credential_ready = true;
    if !secure_database {
        if let Some(config) = autostart::database_config_from_process_args(&args[1..]) {
            if let Err(error) = autostart::store_database_config(&config) {
                database_credential_ready = false;
                eprintln!(
                    "[SECURITY] Unable to save database connection in the OS credential store: {}",
                    error
                );
                eprintln!("[SECURITY] Autostart cannot use these credentials until secure storage is available.");
            }
        }
    }

    let (default_shadow, default_queue) = default_resilient_paths(&db_spec, db_type.as_deref());
    let shadow_override = get_opt("--shadow-db", None).or_else(|| std::env::var("SHADOW_DB").ok());
    let queue_override = get_opt("--queue-db", None).or_else(|| std::env::var("QUEUE_DB").ok());
    let uses_default_sidecars = shadow_override.is_none() || queue_override.is_none();
    let shadow_path = shadow_override.unwrap_or(default_shadow);
    let queue_path = queue_override.unwrap_or(default_queue);

    let export_file = get_opt("--export", None);
    let import_file = get_opt("--import", None);
    let set_api_token_opt = get_opt("--set-api-token", None);
    let clear_api_token = args.iter().any(|a| a == "--clear-api-token");
    let reset_api_token = args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--reset-password" | "--reset-api-token" | "reset-password" | "reset-api-token"
        )
    });
    let startup_api_token = get_opt("--api-token", None)
        .or_else(|| std::env::var("VRTFIDO_API_TOKEN").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Do not print URL query strings or URI paths: some providers embed connection tokens in
    // either location, not only in the username/password pair of the authority component.
    let mask_db_url = |spec: &str| -> String {
        if let Ok(parsed) = url::Url::parse(spec) {
            if spec.contains("://") {
                return format!("{}://[redacted]", parsed.scheme());
            }
        }
        if db_type.as_deref().is_some_and(|kind| {
            matches!(
                kind.to_ascii_lowercase().as_str(),
                "postgres" | "postgresql" | "mysql" | "mariadb" | "mongodb" | "mongo"
            )
        }) {
            return "[database connection redacted]".to_string();
        }
        spec.to_string()
    };

    println!("============================================================");
    println!("             VrtFido - Virtual FIDO2 / WebAuthn CMS         ");
    println!("============================================================");
    if debug_mode {
        println!("[CLI] DEBUG mode: ON (--debug)");
    } else {
        println!("[CLI] DEBUG mode: OFF (Use '--debug' to view raw packets)");
    }
    if unlimited_fps {
        println!("[CLI] FINGERPRINT mode: UNLIMITED (--unlimited-fps)");
    } else {
        println!("[CLI] FINGERPRINT mode: LIMITED TO 10 (Use '--unlimited-fps' to remove limit)");
    }
    if uhid_enabled {
        println!("[CLI] UHID device: ENABLED (--uhid)");
    } else if UHID_SUPPORTED {
        println!("[CLI] UHID device: DISABLED (Use '--uhid' to create the virtual FIDO2 device on /dev/uhid)");
    } else {
        println!(
            "[CLI] UHID device: NOT AVAILABLE on {} (Linux kernel /dev/uhid only)",
            std::env::consts::OS
        );
    }

    // One-off migration/maintenance must operate directly on the primary, never on stale data
    // or on a pending queue. Normal serving is resilient even if the primary is offline.
    println!("[DB] Connecting to database: {}", mask_db_url(&db_spec));
    let direct_operation = check_clean_logs.is_some()
        || export_file.is_some()
        || import_file.is_some()
        || set_api_token_opt.is_some()
        || clear_api_token
        || reset_api_token;
    let continue_after_import = import_file.is_some();
    if uses_default_sidecars && (!direct_operation || (continue_after_import && !exit_after_import))
    {
        platform::ensure_runtime_dir()?;
    }
    let db = if direct_operation {
        Db::open_with_options(&db_spec, db_type.as_deref(), auth_token.as_deref())?
    } else {
        Db::open_resilient(
            &db_spec,
            db_type.as_deref(),
            auth_token.as_deref(),
            &shadow_path,
            &queue_path,
        )?
    };
    println!("[DB] [+] Database backend: {}", db.backend_name());
    // Database selection wins over CLI flags. The flag is only a fallback
    // for an uninitialized database; do not silently overwrite a saved choice.
    let active_profile = if check_clean_logs.is_none() && export_file.is_none() {
        match db.get_app_setting(passkey::SETTING_AAGUID_ACTIVE) {
            Ok(Some(_)) => {
                let saved = passkey::try_load_active_profile_from_db(&db)
                    .map_err(|err| format!("Cannot restore AAGUID selection: {err}"))?
                    .expect("saved profile exists");
                passkey::set_aaguid_profile(saved);
                saved
            }
            Ok(None) => {
                if let Some(profile) = explicit_profile {
                    passkey::set_aaguid_profile(profile);
                }
                passkey::active_aaguid_profile()
            }
            Err(err) => return Err(format!("Cannot read saved AAGUID profile: {err}").into()),
        }
    } else {
        passkey::active_aaguid_profile()
    };
    match active_profile {
        passkey::AaguidProfile::Custom(_) => println!(
            "[CLI] AAGUID: CUSTOM {} (profile: {})",
            passkey::aaguid_string(),
            active_profile.name()
        ),
        passkey::AaguidProfile::Vrtfido => println!(
            "[CLI] AAGUID: PROJECT {} (profile: {})",
            passkey::aaguid_string(),
            active_profile.name()
        ),
    }
    if check_clean_logs.is_none() && export_file.is_none() && !reset_api_token {
        db.log_debug(
            "INFO",
            "SYSTEM",
            &format!(
                "Virtual FIDO2 Manager started with {} backend",
                db.backend_name()
            ),
        );
    }

    // One-off API Bearer token management commands
    if reset_api_token {
        let new_token = security::reset_api_bearer_token(&db)
            .map_err(|e| format!("[SECURITY] Failed to reset API Bearer token: {e}"))?;
        println!("[SECURITY] [+] API Bearer token reset successfully!");
        println!("[SECURITY]     New Bearer Token: {new_token}");
        println!("[SECURITY]     Save this token now (only its hash is stored in the database).");
        return Ok(());
    }
    if clear_api_token {
        security::clear_api_bearer_token(&db)
            .map_err(|e| format!("[SECURITY] Failed to clear API Bearer token: {e}"))?;
        println!("[SECURITY] [+] API Bearer token removed from database.");
        return Ok(());
    }
    if let Some(ref token_value) = set_api_token_opt {
        security::set_api_bearer_token(&db, token_value)
            .map_err(|e| format!("[SECURITY] Failed to set API Bearer token: {e}"))?;
        println!("[SECURITY] [+] API Bearer token updated in database.");
        return Ok(());
    }

    // Apply --api-token / VRTFIDO_API_TOKEN on normal daemon startup
    if let Some(ref token_value) = startup_api_token {
        security::set_api_bearer_token(&db, token_value)
            .map_err(|e| format!("[SECURITY] Failed to configure API Bearer token: {e}"))?;
        println!("[SECURITY] [+] API Bearer token configured in database.");
    }

    // Handle Clean Logs if requested
    if let Some(target) = check_clean_logs {
        let target_norm = target.trim().to_lowercase();
        println!("[CLEAN] Starting log cleanup (mode: {})...", target_norm);

        let clean_auth = target_norm == "all" || target_norm == "auth" || target_norm == "audit";
        let clean_debug = target_norm == "all" || target_norm == "debug";

        if !clean_auth && !clean_debug {
            eprintln!(
                "[CLEAN] [!] Invalid log type: '{}'. Supported: all, auth, debug",
                target
            );
            std::process::exit(1);
        }

        let mut auth_deleted = 0;
        let mut debug_deleted = 0;

        if clean_auth {
            match db.clear_auth_logs() {
                Ok(count) => {
                    auth_deleted = count;
                    println!(
                        "[CLEAN] [+] Deleted {} authentication log records (auth_logs).",
                        count
                    );
                }
                Err(e) => {
                    eprintln!("[CLEAN] [!] Error deleting auth_logs: {}", e);
                    return Err(e.into());
                }
            }
        }

        if clean_debug {
            match db.clear_debug_logs() {
                Ok(count) => {
                    debug_deleted = count;
                    println!(
                        "[CLEAN] [+] Deleted {} debug log records (debug_logs).",
                        count
                    );
                }
                Err(e) => {
                    eprintln!("[CLEAN] [!] Error deleting debug_logs: {}", e);
                    return Err(e.into());
                }
            }

            // Clean daemon log file if exists
            let daemon_log_path = std::env::temp_dir().join("vrtfido.log");
            if daemon_log_path.exists() {
                match std::fs::write(&daemon_log_path, "") {
                    Ok(_) => println!(
                        "[CLEAN] [+] Cleaned daemon log file: {}",
                        daemon_log_path.display()
                    ),
                    Err(e) => eprintln!("[CLEAN] [!] Could not clean daemon log file: {}", e),
                }
            }
        }

        println!("============================================================");
        println!(
            "[CLEAN] [+] Log cleanup complete! Deleted: {} auth logs, {} debug logs.",
            auth_deleted, debug_deleted
        );
        return Ok(());
    }

    // Handle data import if requested
    if let Some(import_path) = import_file {
        println!("[MIGRATION] Importing data from file: {}", import_path);
        match db.import_from_file(&import_path) {
            Ok(stats) => {
                println!("[MIGRATION] [+] Data imported successfully!");
                println!("            - Credentials: {}", stats.credentials_imported);
                println!(
                    "            - Fingerprints: {}",
                    stats.fingerprints_imported
                );
                println!("            - Auth logs: {}", stats.auth_logs_imported);
                println!("            - Debug logs: {}", stats.debug_logs_imported);
                println!(
                    "            - Security settings: {}",
                    if stats.security_settings_updated {
                        "Updated (PIN, UV)"
                    } else {
                        "Unchanged"
                    }
                );
            }
            Err(e) => {
                eprintln!("[MIGRATION] [!] Import error: {}", e);
                return Err(e.into());
            }
        }
        if exit_after_import {
            println!("[MIGRATION] Completed import and exiting (--exit-after-import).");
            return Ok(());
        }
    }

    // Handle data export if requested
    if let Some(export_path) = export_file {
        println!(
            "[MIGRATION] Exporting 100% database data to file: {}",
            export_path
        );
        match db.export_to_file(&export_path) {
            Ok(_) => {
                let creds = db.get_credentials().map(|c| c.len()).unwrap_or(0);
                println!(
                    "[MIGRATION] [+] Successfully exported data to: {}",
                    export_path
                );
                println!("            - Total credentials saved: {}", creds);
                return Ok(());
            }
            Err(e) => {
                eprintln!("[MIGRATION] [!] Export error: {}", e);
                return Err(e.into());
            }
        }
    }

    // --import without --exit-after-import proceeds as a daemon, with a fresh resilient handle.
    let db = if continue_after_import {
        drop(db);
        Db::open_resilient(
            &db_spec,
            db_type.as_deref(),
            auth_token.as_deref(),
            &shadow_path,
            &queue_path,
        )?
    } else {
        db
    };

    // Handle startup entry registration or refresh
    if enable_autostart {
        match autostart::set_autostart_enabled(true) {
            Ok(()) => println!("[AUTOSTART] Autostart with system enabled."),
            Err(e) => eprintln!("[AUTOSTART] Failed to enable autostart: {}", e),
        }
    } else if disable_autostart {
        match autostart::set_autostart_enabled(false) {
            Ok(()) => println!("[AUTOSTART] Autostart with system disabled."),
            Err(e) => eprintln!("[AUTOSTART] Failed to disable autostart: {}", e),
        }
    } else if database_credential_ready {
        refresh_autostart_entry();
    } else {
        // Never update a legacy entry until its credentials have been saved successfully.
        eprintln!("[AUTOSTART] Skipping startup-entry rewrite because database credentials were not saved securely.");
    }

    // 3. Check and grant /dev/uhid access via sudo if needed - only when the virtual device is
    // requested, so a Web-CMS-only run never prompts for a password. The unsupported platforms
    // have already exited above, so there is nothing to check off Linux.
    if uhid_enabled {
        println!("[UHID] Checking /dev/uhid access permission...");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        uhid::ensure_uhid_permission();
    }
    // 4. Resolve network binding and hand off to the async daemon runtime.
    // Loopback-only by default: the Web CMS/API has no built-in authentication, so binding
    // to all interfaces (`0.0.0.0` / `::`) or another fixed IP requires an explicit `--host`
    // flag or `HOST` environment variable.
    let port = extract_port(&args);
    let host = resolve_bind_host(
        extract_host_flag(&args)?.as_deref(),
        std::env::var("HOST").ok().as_deref(),
    )?;

    let cfg = DaemonConfig {
        db: db.clone(),
        pid_file,
        host,
        port,
        no_tray,
        uhid_enabled,
        debug_mode,
        unlimited_fps,
    };
    let shutdown = Arc::new(tokio::sync::Notify::new());

    #[cfg(target_os = "macos")]
    if !no_tray {
        struct SetTrueOnDrop(Arc<AtomicBool>);
        impl Drop for SetTrueOnDrop {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        let tray_host = gui_client_host(&cfg.host).to_string();
        let tray_stop = Arc::new(AtomicBool::new(false));
        let daemon_stop = tray_stop.clone();
        let daemon_shutdown = shutdown.clone();
        let (startup_tx, startup_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let daemon_thread = std::thread::Builder::new()
            .name("vrtfido-daemon".into())
            .spawn(move || -> Result<(), String> {
                let _stop_guard = SetTrueOnDrop(daemon_stop);
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        let msg = format!("Failed to start Tokio runtime: {e}");
                        let _ = startup_tx.send(Err(msg.clone()));
                        msg
                    })?;
                rt.block_on(run_daemon_async(cfg, Some(startup_tx), daemon_shutdown))
                    .map_err(|e| e.to_string())
            })?;

        match startup_rx.recv() {
            Ok(Ok(())) => {
                tray_desktop::run_macos_tray(db, tray_host, port, tray_stop, shutdown);
            }
            Ok(Err(err)) => {
                let _ = daemon_thread.join();
                return Err(err.into());
            }
            Err(_) => {}
        }

        match daemon_thread.join() {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Err("Daemon thread panicked".into()),
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_daemon_async(cfg, None, shutdown))
        .map_err(|e| e as Box<dyn std::error::Error>)
}

struct DaemonConfig {
    db: Db,
    pid_file: std::path::PathBuf,
    host: String,
    port: u16,
    no_tray: bool,
    uhid_enabled: bool,
    debug_mode: bool,
    unlimited_fps: bool,
}

async fn run_daemon_async(
    cfg: DaemonConfig,
    startup_tx: Option<std::sync::mpsc::SyncSender<Result<(), String>>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let DaemonConfig {
        db,
        pid_file,
        host,
        port,
        no_tray,
        uhid_enabled,
        debug_mode,
        unlimited_fps,
    } = cfg;

    let sensor = sensor::UsbSensor::new();
    let security = SecurityEngine::new(db.clone(), sensor.clone(), unlimited_fps);
    let debug_mode_arc = Arc::new(AtomicBool::new(debug_mode));
    let uhid_connected = Arc::new(AtomicBool::new(false));
    let internal_api_token = security::generate_random_token_hex(32);
    let app_state = AppState {
        db: db.clone(),
        security: security.clone(),
        debug_mode: debug_mode_arc.clone(),
        uhid_connected: uhid_connected.clone(),
        unlimited_fps,
        port,
        internal_api_token: Some(internal_api_token.clone()),
    };

    // Keep the log tables bounded: entries older than seven days are removed 30 seconds after
    // the daemon starts, then once a day. The handle lives as long as this process, so the worker
    // stops when the daemon does.
    let _log_retention = retention::LogRetention::start(db.clone());

    // 5. Start Web CMS Server on the configured address
    let app = web::create_router(app_state);
    let addr = format!("{}:{}", bind_host(&host), port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(e) => {
            if let Some(tx) = startup_tx {
                let _ = tx.send(Err(e.to_string()));
            }
            return Err(e.into());
        }
    };
    let cms_url = format_http_url(&host, port);
    let api_token_enabled = security::is_api_bearer_token_configured(&db).unwrap_or(false);
    println!("[CMS] Listening on: {}", addr);
    if api_token_enabled {
        println!("[CMS] API Bearer token authentication: ENABLED");
    } else if is_wildcard_host(&host) {
        eprintln!(
            "[CMS] [!] Warning: listening on all network interfaces ({}) with NO API Bearer token configured.",
            addr
        );
    }
    println!("[CMS] Web Management CMS is running at: {}", cms_url);
    println!(
        "[CMS] Open browser at {} to manage and approve verification requests\n",
        cms_url
    );

    // Run Web Server in background task
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("[CMS] Web Server error: {}", e);
        }
    });

    // 6. Start the virtual FIDO2 device on its own thread (Linux kernel UHID only).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    uhid::spawn_device_thread(
        db.clone(),
        security.clone(),
        tokio::runtime::Handle::current(),
        uhid_enabled,
        debug_mode,
        uhid_connected.clone(),
    );

    // 7. Watch for verification prompts and launch the native prompt window strictly on demand.
    let active_gui = Arc::new(parking_lot::Mutex::new(None));
    spawn_prompt_gui_watcher(
        security.clone(),
        gui_client_host(&host).to_string(),
        port,
        internal_api_token,
        active_gui.clone(),
    );

    // 8. Start the daemon-side system tray (StatusNotifier on Linux, lightweight Win32 thread on
    // Windows; macOS runs its tray on the OS main thread outside this Tokio task).
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
    let tray_host = gui_client_host(&host).to_string();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _tray_handle = if !no_tray {
        tray::spawn_tray(db.clone(), tray_host, port, uhid_enabled).await
    } else {
        println!("[TRAY] System tray disabled (--no-tray)");
        None
    };

    #[cfg(target_os = "windows")]
    let _tray_handle = if !no_tray {
        tray_desktop::spawn_windows_tray(db.clone(), tray_host, port, shutdown.clone())
    } else {
        println!("[TRAY] System tray disabled (--no-tray)");
        None
    };

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = uhid_enabled;

    #[cfg(target_os = "macos")]
    if no_tray {
        println!("[TRAY] System tray disabled (--no-tray)");
    }

    #[cfg(target_os = "windows")]
    platform::spawn_shutdown_event_listener(shutdown.clone());

    // Write PID file for --quit command
    let _ = std::fs::write(&pid_file, std::process::id().to_string());
    if let Some(tx) = startup_tx {
        let _ = tx.send(Ok(()));
    }
    wait_for_stop_signal(shutdown).await?;

    let mut running_gui = active_gui.lock().take();
    if let Some(mut child) = running_gui.take() {
        stop_gui_client(&mut child);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(handle) = _tray_handle {
        println!("[TRAY] Shutting down system tray service...");
        handle.shutdown().await;
    }

    #[cfg(target_os = "windows")]
    if let Some(handle) = _tray_handle {
        println!("[TRAY] Shutting down system tray service...");
        handle.shutdown();
    }

    let _ = std::fs::remove_file(&pid_file);
    Ok(())
}

/// Blocks until the operator stops the daemon: Ctrl+C everywhere, SIGTERM on Unix, or the tray's
/// Quit menu item.
async fn wait_for_stop_signal(
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[!] Received stop signal (Ctrl+C). Shutting down...");
            }
            _ = sigterm.recv() => {
                println!("\n[!] Received stop signal (SIGTERM). Shutting down...");
            }
            _ = shutdown.notified() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[!] Received stop signal (Ctrl+C). Shutting down...");
            }
            _ = shutdown.notified() => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_and_display_hosts_handle_wildcards_and_ipv6() {
        // An IPv6 literal needs brackets before the port can be appended.
        assert_eq!(bind_host("0.0.0.0"), "0.0.0.0");
        assert_eq!(bind_host("::"), "[::]");
        assert_eq!(bind_host("[::1]"), "[::1]");
        assert_eq!(bind_host("192.168.1.5"), "192.168.1.5");
        // Wildcards are shown as localhost, explicit addresses as configured.
        assert_eq!(display_host("0.0.0.0"), "localhost");
        assert_eq!(display_host("::"), "localhost");
        assert_eq!(display_host("192.168.1.5"), "192.168.1.5");
        // The GUI client runs on the same machine, so it dials the loopback address.
        assert_eq!(gui_client_host("0.0.0.0"), "127.0.0.1");
        assert_eq!(gui_client_host("::"), "::1");
        assert_eq!(gui_client_host("192.168.1.5"), "192.168.1.5");
    }

    #[test]
    fn gui_client_candidates_prefer_gpui_with_eframe_fallback() {
        let dir = std::path::Path::new("/opt/vrtfido/bin");
        assert_eq!(
            gui_client_candidates(None, Some(dir)),
            vec![
                dir.join("vrtfido-gui-gpui"),
                dir.join("vrtfido-gui"),
                std::path::PathBuf::from("vrtfido-gui-gpui"),
                std::path::PathBuf::from("vrtfido-gui"),
            ]
        );
        assert_eq!(
            gui_client_candidates(Some(std::path::PathBuf::from("/custom/gui")), Some(dir))[0],
            std::path::PathBuf::from("/custom/gui")
        );
    }

    #[test]
    fn resolve_bind_host_defaults_to_loopback_and_accepts_explicit_ips() {
        assert_eq!(resolve_bind_host(None, None).unwrap(), "127.0.0.1");
        assert_eq!(resolve_bind_host(None, Some("")).unwrap(), "127.0.0.1");
        assert_eq!(resolve_bind_host(None, Some("   ")).unwrap(), "127.0.0.1");

        assert_eq!(
            resolve_bind_host(Some("0.0.0.0"), None).unwrap(),
            "0.0.0.0"
        );
        assert_eq!(resolve_bind_host(Some("::"), None).unwrap(), "::");
        assert_eq!(resolve_bind_host(Some("[::]"), None).unwrap(), "::");
        assert_eq!(
            resolve_bind_host(Some("192.168.1.50"), None).unwrap(),
            "192.168.1.50"
        );
        assert_eq!(
            resolve_bind_host(Some("10.0.0.5"), None).unwrap(),
            "10.0.0.5"
        );
        assert_eq!(resolve_bind_host(Some("::1"), None).unwrap(), "::1");
        assert_eq!(resolve_bind_host(Some("[::1]"), None).unwrap(), "::1");
        assert_eq!(
            resolve_bind_host(Some("localhost"), None).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            resolve_bind_host(Some("LOCALHOST"), None).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            resolve_bind_host(Some("192.168.1.50"), Some("0.0.0.0")).unwrap(),
            "192.168.1.50"
        );
        assert_eq!(
            resolve_bind_host(None, Some("0.0.0.0")).unwrap(),
            "0.0.0.0"
        );

        assert!(resolve_bind_host(Some(""), Some("0.0.0.0")).is_err());
        assert!(resolve_bind_host(Some("   "), Some("0.0.0.0")).is_err());
        assert!(resolve_bind_host(Some("example.com"), None).is_err());
        assert!(resolve_bind_host(Some("0.0.0.0:10209"), None).is_err());
    }

    #[test]
    fn extract_host_flag_supports_forms_and_rejects_missing_value() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(extract_host_flag(&s(&["vrtfido"])).unwrap(), None);
        assert_eq!(
            extract_host_flag(&s(&["vrtfido", "--host", "0.0.0.0"])).unwrap(),
            Some("0.0.0.0".to_string())
        );
        assert_eq!(
            extract_host_flag(&s(&["vrtfido", "-H", "192.168.1.10"])).unwrap(),
            Some("192.168.1.10".to_string())
        );
        assert_eq!(
            extract_host_flag(&s(&["vrtfido", "--host=0.0.0.0"])).unwrap(),
            Some("0.0.0.0".to_string())
        );
        assert_eq!(
            extract_host_flag(&s(&["vrtfido", "-H=127.0.0.1"])).unwrap(),
            Some("127.0.0.1".to_string())
        );
        assert!(extract_host_flag(&s(&["vrtfido", "--host"])).is_err());
        assert!(extract_host_flag(&s(&["vrtfido", "-H"])).is_err());
    }

    #[tokio::test]
    async fn tcp_listener_binds_loopback_by_default_and_wildcard_when_requested() {
        use std::net::{IpAddr, Ipv4Addr};

        let default_host = resolve_bind_host(None, None).unwrap();
        let default_listener =
            tokio::net::TcpListener::bind(format!("{}:0", bind_host(&default_host)))
                .await
                .unwrap();
        assert_eq!(
            default_listener.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        drop(default_listener);

        let wildcard_host = resolve_bind_host(Some("0.0.0.0"), None).unwrap();
        let wildcard_listener =
            tokio::net::TcpListener::bind(format!("{}:0", bind_host(&wildcard_host)))
                .await
                .unwrap();
        assert_eq!(
            wildcard_listener.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
    }
}
