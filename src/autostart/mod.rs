//! "Start with the system" for the daemon, one backend per operating system.
//!
//! * Linux/Android: a FreeDesktop autostart entry, `$XDG_CONFIG_HOME/autostart/vrtfido.desktop`
//! * macOS: a per-user LaunchAgent, `~/Library/LaunchAgents/dev.vrtfido.daemon.plist`
//! * Windows: the `VrtFido` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
//!
//! Each backend owns its own format, so only "is it on?" and "turn it on/off" are shared,
//! together with the decision of which command-line arguments survive into the startup
//! command.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
const CREDENTIAL_SERVICE: &str = "dev.vrtfido";
#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
const DATABASE_CREDENTIAL_USER: &str = "primary-database-config-v1";
// Read-only compatibility with the credential written by earlier VrtFido releases.
#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
const LEGACY_MONGODB_CREDENTIAL_USER: &str = "primary-mongodb-uri";
const SECURE_DATABASE_ARG: &str = "--secure-database";

/// Complete connection settings saved as one credential so that a database URL and its
/// separate LibSQL/Turso auth token are updated together. The database kind is also saved,
/// since a schemeless MongoDB address or a local LibSQL path needs the original --db-type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    any(test, feature = "secure-keyring"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct SecureDatabaseConfig {
    pub spec: String,
    pub db_type: Option<String>,
    pub auth_token: Option<String>,
}

#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
fn credential_entry(user: &str) -> io::Result<keyring::Entry> {
    keyring::Entry::new(CREDENTIAL_SERVICE, user)
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))
}

#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
pub fn store_database_config(config: &SecureDatabaseConfig) -> io::Result<()> {
    if config.spec.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Database specification cannot be empty",
        ));
    }
    let json = serde_json::to_string(config)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    credential_entry(DATABASE_CREDENTIAL_USER)?
        .set_password(&json)
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))
}

#[cfg(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
))]
pub fn load_database_config() -> io::Result<Option<SecureDatabaseConfig>> {
    match credential_entry(DATABASE_CREDENTIAL_USER)?.get_password() {
        Ok(json) => {
            let config: SecureDatabaseConfig = serde_json::from_str(&json)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if config.spec.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Stored database specification is empty",
                ));
            }
            Ok(Some(config))
        }
        Err(keyring::Error::NoEntry) => {
            // Existing --secure-database entries from the MongoDB-only implementation continue
            // working. Migrate them to the generic credential format on the first successful read.
            match credential_entry(LEGACY_MONGODB_CREDENTIAL_USER)?.get_password() {
                Ok(uri) if uri.starts_with("mongodb://") || uri.starts_with("mongodb+srv://") => {
                    let config = SecureDatabaseConfig {
                        spec: uri,
                        db_type: None,
                        auth_token: None,
                    };
                    store_database_config(&config)?;
                    Ok(Some(config))
                }
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Legacy credential is not a MongoDB URI",
                )),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
            }
        }
        Err(error) => Err(io::Error::new(io::ErrorKind::Other, error.to_string())),
    }
}

// Non-desktop builds must never write plaintext as an insecure fallback.
#[cfg(not(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
)))]
pub fn store_database_config(_config: &SecureDatabaseConfig) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native credential storage is unavailable in this build",
    ))
}

#[cfg(not(all(
    feature = "secure-keyring",
    any(
        target_os = "macos",
        windows,
        all(target_os = "linux", target_env = "gnu")
    )
)))]
pub fn load_database_config() -> io::Result<Option<SecureDatabaseConfig>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native credential storage is unavailable in this build",
    ))
}

fn option_value(raw_args: &[String], option: &str, short: Option<&str>) -> Option<String> {
    for (index, arg) in raw_args.iter().enumerate() {
        if arg == option || short.is_some_and(|short| arg == short) {
            return raw_args.get(index + 1).cloned();
        }
        if let Some(value) = arg.strip_prefix(&format!("{option}=")) {
            return Some(value.to_string());
        }
        if let Some(short) = short {
            if let Some(value) = arg.strip_prefix(&format!("{short}=")) {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn database_arg_value(raw_args: &[String]) -> Option<String> {
    option_value(raw_args, "--database", Some("-D"))
        .or_else(|| option_value(raw_args, "--db", None))
}

fn auth_token_arg_value(raw_args: &[String]) -> Option<String> {
    option_value(raw_args, "--auth-token", None)
        .or_else(|| option_value(raw_args, "--db-token", None))
}

/// Resolve a relative *local* database file against the original working directory. Autostart
/// runs with a different working directory; without this conversion it could create a second
/// SQLite/LibSQL database instead of opening the one the operator selected on the first run.
fn stable_database_spec(spec: String, db_type: Option<&str>) -> String {
    let backend = db_type.map(|value| value.to_ascii_lowercase());
    if backend
        .as_deref()
        .is_some_and(|value| !matches!(value, "sqlite" | "libsql" | "turso"))
    {
        return spec;
    }
    if spec.contains("://") || spec.starts_with("file:") || spec == ":memory:" {
        return spec;
    }
    let (prefix, file) = if let Some(file) = spec.strip_prefix("sqlite:") {
        ("sqlite:", file)
    } else if let Some(file) = spec.strip_prefix("libsql:") {
        ("libsql:", file)
    } else {
        ("", spec.as_str())
    };
    if file.is_empty() || Path::new(file).is_absolute() {
        return spec;
    }
    match std::env::current_dir() {
        Ok(directory) => format!("{}{}", prefix, directory.join(file).display()),
        Err(_) => spec,
    }
}

/// Build a credential from CLI input, optionally falling back to the normal process env vars.
/// No credential is required for a plain implicit SQLite default with no auth token.
fn database_config_from_args(
    raw_args: &[String],
    include_environment: bool,
) -> Option<SecureDatabaseConfig> {
    let env_var = |name| {
        if include_environment {
            std::env::var(name).ok()
        } else {
            None
        }
    };
    let spec = database_arg_value(raw_args)
        .or_else(|| env_var("DATABASE_URL"))
        .or_else(|| env_var("DB_URL"));
    let auth_token = auth_token_arg_value(raw_args)
        .or_else(|| env_var("LIBSQL_AUTH_TOKEN"))
        .or_else(|| env_var("DATABASE_AUTH_TOKEN"));
    if spec.is_none() && auth_token.is_none() {
        return None;
    }
    let db_type = option_value(raw_args, "--db-type", None)
        .or_else(|| env_var("DB_TYPE"))
        .or_else(|| env_var("DATABASE_TYPE"));
    Some(SecureDatabaseConfig {
        spec: stable_database_spec(
            spec.unwrap_or_else(|| "authenticator.db".to_string()),
            db_type.as_deref(),
        ),
        db_type,
        auth_token,
    })
}

pub fn database_config_from_process_args(raw_args: &[String]) -> Option<SecureDatabaseConfig> {
    database_config_from_args(raw_args, true)
}

fn is_secret_option(option: &str) -> bool {
    matches!(
        option,
        "--database" | "--db" | "-D" | "--auth-token" | "--db-token"
    )
}

/// Strip DB connection flags (any backend) and authentication tokens. Does not access the
/// keyring; callers must persist the credential before they register these arguments anywhere.
fn strip_database_args(raw_args: &[String]) -> (Vec<String>, bool) {
    let mut safe = Vec::with_capacity(raw_args.len());
    let mut i = 0;
    let mut stripped = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if is_secret_option(arg) {
            stripped = true;
            i += if i + 1 < raw_args.len() { 2 } else { 1 };
            continue;
        }
        if let Some((option, _)) = arg.split_once('=') {
            if is_secret_option(option) {
                stripped = true;
                i += 1;
                continue;
            }
        }
        safe.push(arg.clone());
        i += 1;
    }
    (safe, stripped)
}

/// Final safety check at the OS-specific writer boundary: a future caller must not be
/// able to bypass the sanitizer and accidentally persist a plaintext database URL/token.
pub(crate) fn reject_insecure_startup_args(args: &[String]) -> io::Result<()> {
    if strip_database_args(args).1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to write database specifications or authentication tokens to autostart",
        ));
    }
    Ok(())
}

/// The original first-run command still accepts --database / --auth-token. The long-lived
/// daemon child receives only --secure-database after the connection is stored successfully.
pub fn replace_database_args_with_secure_marker(raw_args: &[String]) -> Vec<String> {
    let (mut safe, stripped) = strip_database_args(raw_args);
    if (stripped || database_config_from_process_args(raw_args).is_some())
        && !safe.iter().any(|arg| arg == SECURE_DATABASE_ARG)
    {
        safe.push(SECURE_DATABASE_ARG.to_string());
    }
    safe
}

/// Parse the simple quoted command lines emitted by the Linux and Windows autostart backends.
/// VrtFido's writer quotes words containing spaces and does not use shell expansion.
#[allow(dead_code)]
pub(crate) fn split_command_args(command: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quoted = false;

    for ch in command.chars() {
        match ch {
            '"' => quoted = !quoted,
            ch if ch.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }

    if !current.is_empty() {
        args.push(current);
    }
    args
}

#[allow(dead_code)]
pub(crate) fn render_command_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Rewrite a legacy startup entry containing any --database / --db or authentication token.
/// Store the complete settings first; failures leave the original entry untouched so it can be
/// migrated on a later run instead of silently losing the database configuration.
pub(crate) fn migrate_stored_database_args(args: &[String]) -> io::Result<Option<Vec<String>>> {
    let (mut safe_args, stripped) = strip_database_args(args);
    if !stripped {
        return Ok(None);
    }
    let mut config = database_config_from_args(args, false).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid stored database arguments",
        )
    })?;
    // A token-only legacy command may rely on a previous saved DB spec. If one is absent,
    // the normal implicit SQLite default remains the fallback.
    if database_arg_value(args).is_none() {
        if let Some(existing) = load_database_config()? {
            config.spec = existing.spec;
            if config.db_type.is_none() {
                config.db_type = existing.db_type;
            }
        }
    }
    store_database_config(&config)?;
    if !safe_args.iter().any(|arg| arg == SECURE_DATABASE_ARG) {
        safe_args.push(SECURE_DATABASE_ARG.to_string());
    }
    Ok(Some(safe_args))
}

pub(crate) fn has_database_selection(args: &[String]) -> bool {
    database_arg_value(args).is_some()
        || auth_token_arg_value(args).is_some()
        || args.iter().any(|arg| arg == SECURE_DATABASE_ARG)
}

/// Preserve the existing secure selection when a refresh only changes unrelated flags.
/// Also upgrades legacy MongoDB-only / SQL / LibSQL entries to the same generic mechanism.
pub(crate) fn preserve_legacy_database_selection(
    retained_args: &mut Vec<String>,
    existing_args: &[String],
) -> io::Result<()> {
    if has_database_selection(retained_args) {
        return Ok(());
    }
    let migrated = migrate_stored_database_args(existing_args)?;
    if migrated.is_some() || existing_args.iter().any(|arg| arg == SECURE_DATABASE_ARG) {
        retained_args.push(SECURE_DATABASE_ARG.to_string());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as backend;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as backend;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as backend;

/// Check if autostart is currently enabled for vrtfido.
pub fn is_autostart_enabled() -> bool {
    backend::is_enabled()
}

/// Enable or disable autostart for the current user.
pub fn set_autostart_enabled(enabled: bool) -> std::io::Result<()> {
    set_autostart_enabled_with_args(enabled, None)
}

/// Enable or disable autostart for the current user with optional custom retained arguments.
pub fn set_autostart_enabled_with_args(
    enabled: bool,
    custom_args: Option<&[String]>,
) -> std::io::Result<()> {
    let safe_custom_args = custom_args.map(filter_retained_args);
    if enabled {
        let current_args: Vec<String> = std::env::args().skip(1).collect();
        let source_args = custom_args.unwrap_or(&current_args);
        let mut safe_args = safe_custom_args.unwrap_or_else(|| filter_retained_args(source_args));
        if !source_args.iter().any(|arg| arg == SECURE_DATABASE_ARG) {
            if let Some(config) = database_config_from_process_args(source_args) {
                // Fail closed: the persistent startup entry never contains raw DB settings.
                store_database_config(&config)?;
            }
        }
        // An older startup entry may still contain PostgreSQL, MySQL, MariaDB, MongoDB or
        // LibSQL credentials. Upgrade that entry before a tray/Web CMS toggle replaces it.
        if !has_database_selection(&safe_args)
            && backend::is_enabled()
            && load_database_config().ok().flatten().is_none()
        {
            backend::refresh()?;
        }
        if safe_args.iter().any(|arg| arg == SECURE_DATABASE_ARG) {
            if load_database_config()?.is_none() {
                return Err(io::Error::new(io::ErrorKind::NotFound,
                    "The secure database credential is missing; run VrtFido with --database <SPEC> first"));
            }
        } else {
            match load_database_config() {
                Ok(Some(_)) => {
                    // A tray/Web CMS toggle may carry no CLI args; keep the existing connection.
                    safe_args.push(SECURE_DATABASE_ARG.to_string());
                }
                Ok(None) => {}
                Err(error) if backend::is_enabled() => return Err(error),
                Err(_) => {} // New implicit SQLite default requires no credential store.
            }
        }
        backend::set_enabled_with_args(true, Some(&safe_args))
    } else {
        backend::set_enabled_with_args(false, None)
    }
}

/// The executable to register. Every backend needs an absolute path: the startup entry runs
/// outside a shell, so a bare `vrtfido` would depend on a login `PATH` that may not hold the
/// directory the running binary came from (a `mise` shim, for instance).
///
/// A `mise` install is the one case that needs more than the running binary's own path: mise
/// keeps the version in that path, so recording it would pin the entry to the release that was
/// current when the toggle was flipped. The shim is recorded instead.
///
/// The prompt window is mapped to the daemon it belongs to first: on macOS and Windows the tray
/// menu that flips the toggle runs in that client, not in the daemon.
pub(crate) fn startup_exe() -> std::io::Result<PathBuf> {
    let current = daemon_binary(std::env::current_exe()?);
    if let Some(data_dir) = mise_data_dir() {
        // Both sides resolved: `$HOME` is itself a symlink on some setups, and the running
        // binary's path comes from `/proc/self/exe`, which is already canonical.
        let data_dir = std::fs::canonicalize(&data_dir).unwrap_or(data_dir);
        if let Some(shim) = mise_shim(&current, &data_dir) {
            return Ok(shim);
        }
    }
    Ok(std::fs::canonicalize(&current).unwrap_or(current))
}

/// The binary a startup entry has to launch, given the one that is running.
///
/// `vrtfido-gui` is a client of the daemon - it talks to it over the local API and gives up when
/// no daemon answers, never starting one itself. On macOS and Windows the tray icon that owns
/// the toggle lives in that process, so without this mapping the entry would name the prompt
/// window, and the login that ran it would start nothing. The reverse of the sibling lookup
/// `spawn_gui_client` does in the daemon.
fn daemon_binary(exe: PathBuf) -> PathBuf {
    let Some(stem) = exe.file_stem().and_then(|stem| stem.to_str()) else {
        return exe;
    };
    let Some(daemon_stem) = stem
        .strip_suffix("-gui-gpui")
        .or_else(|| stem.strip_suffix("-gui"))
    else {
        return exe;
    };

    // Keep the extension: `vrtfido-gui.exe` and `vrtfido.exe` are the two names on Windows.
    let mut name = daemon_stem.to_string();
    if let Some(extension) = exe.extension().and_then(|extension| extension.to_str()) {
        name.push('.');
        name.push_str(extension);
    }

    let daemon = exe.with_file_name(name);
    // A client shipped on its own keeps its own path rather than gaining one that is not there.
    if daemon.is_file() {
        daemon
    } else {
        exe
    }
}

/// The `mise` shim that would launch this executable again, when it came out of a mise install.
///
/// mise stores a tool under `installs/<tool>/<version>/<binary>` and puts a symlink to the mise
/// binary itself at `shims/<binary>`. That shim - unlike the version directory - names the same
/// file across upgrades: it resolves the configured version again on every launch, so a new
/// release is picked up without touching the entry, and `mise prune` cannot leave it dangling.
/// `None` for anything that is not an installed copy of the tool.
fn mise_shim(exe: &Path, data_dir: &Path) -> Option<PathBuf> {
    let canon_exe = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let canon_data_dir = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let relative = canon_exe
        .strip_prefix(canon_data_dir.join("installs"))
        .ok()?;
    // `installs/<tool>/<version>/<binary>`: one level less and this is not an install path, so a
    // shim of that name would be a guess rather than the shim that launched this binary.
    if relative.components().count() < 3 {
        return None;
    }
    let shim = data_dir.join("shims").join(exe.file_name()?);
    shim.is_file().then_some(shim)
}

/// Where mise keeps its data, following the order mise itself uses: the environment override,
/// then the platform data directory. A wrong guess is harmless - the install path it is compared
/// against simply does not match, and the running binary's own path is recorded as before.
fn mise_data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("MISE_DATA_DIR").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir));
    }

    #[cfg(target_os = "macos")]
    let fallback = std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("mise")
    });

    // Windows has neither `HOME` nor `XDG_DATA_HOME` pointing where mise keeps its data.
    #[cfg(windows)]
    let fallback = std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("mise"));

    #[cfg(not(any(target_os = "macos", windows)))]
    let fallback = std::env::var_os("XDG_DATA_HOME")
        .filter(|dir| !dir.is_empty())
        .map(|dir| PathBuf::from(dir).join("mise"))
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share/mise"))
        });

    fallback
}

/// Rewrite an enabled startup entry that names a different executable than the one running now.
///
/// Every backend records the absolute path of the binary at the moment the toggle is flipped, and
/// an upgrade can move that binary - a mise version directory, a Homebrew Cellar, an install into
/// a new prefix. The entry would then start the superseded copy, or nothing at all once the old
/// path is pruned. Running this at daemon start keeps the entry in step and migrates legacy
/// database credentials out of the command into the native credential store.
pub fn refresh_entry_path() -> std::io::Result<()> {
    backend::refresh()
}

/// Quotes one command-line word for the backends that keep their whole command in a single
/// string: the FreeDesktop `Exec=` line and the Windows `Run` value. The LaunchAgent stores one
/// array element per word and needs no quoting.
#[allow(dead_code)]
pub(crate) fn quote_arg(arg: &str) -> String {
    if arg.contains(' ') {
        format!("\"{}\"", arg)
    } else {
        arg.to_string()
    }
}

/// The inverse of `quote_arg` for the first word of a command: the executable and everything
/// after it, which is the part a rewrite has to leave alone. Used by the two backends that keep
/// their command in one string.
#[allow(dead_code)]
pub(crate) fn split_exec(command: &str) -> (String, String) {
    if let Some(rest) = command.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].to_string());
        }
    }

    match command.find(' ') {
        Some(space) => (command[..space].to_string(), command[space..].to_string()),
        None => (command.to_string(), String::new()),
    }
}

/// Filter autostart arguments, replacing all database specs and auth tokens with a marker.
pub fn get_retained_startup_args() -> Vec<String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    filter_retained_args(&raw_args)
}

/// Filter autostart arguments, replacing all database specs and auth tokens with a marker.
pub fn filter_retained_args(raw_args: &[String]) -> Vec<String> {
    let (clean, stripped) = strip_database_args(raw_args);
    let mut retained = Vec::new();
    let mut i = 0;

    while i < clean.len() {
        let arg = &clean[i];
        if matches!(
            arg.as_str(),
            "--daemon"
                | "-b"
                | "--quit"
                | "-q"
                | "--stop"
                | "--help"
                | "-h"
                | "--autostart"
                | "--enable-autostart"
                | "--no-autostart"
                | "--disable-autostart"
                | "--exit-after-import"
                | "clean-logs"
                | "--clean-logs"
                | "--clear-logs"
        ) || arg.starts_with("--clean-logs=")
            || arg.starts_with("--clear-logs=")
        {
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--export" | "--import" | "--api-token" | "--set-api-token") {
            i += 1;
            if i < clean.len() && !clean[i].starts_with('-') {
                i += 1;
            }
            continue;
        }
        if arg == "--clear-api-token"
            || matches!(
                arg.as_str(),
                "--reset-password" | "--reset-api-token" | "reset-password" | "reset-api-token"
            )
            || arg.starts_with("--export=")
            || arg.starts_with("--import=")
            || arg.starts_with("--api-token=")
            || arg.starts_with("--set-api-token=")
        {
            i += 1;
            continue;
        }
        // Only one marker, even if the input contained both CLI secrets and a marker.
        if arg == SECURE_DATABASE_ARG && retained.iter().any(|v| v == SECURE_DATABASE_ARG) {
            i += 1;
            continue;
        }
        retained.push(arg.clone());
        i += 1;
    }
    if (stripped || database_config_from_process_args(raw_args).is_some())
        && !retained.iter().any(|arg| arg == SECURE_DATABASE_ARG)
    {
        retained.push(SECURE_DATABASE_ARG.to_string());
    }
    retained
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `mise` data directory shaped like the real one: an installed copy of the binary and the
    /// shim that `mise use`/`mise install` leaves next to it.
    fn mise_tree(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("vrtfido_mise_{}_{}", std::process::id(), name));
        let install = root
            .join("installs")
            .join("github-manhavn-vrtfido")
            .join("0.3.7");
        std::fs::create_dir_all(&install).expect("create install dir");
        std::fs::write(install.join("vrtfido"), b"").expect("write install");
        let shims = root.join("shims");
        std::fs::create_dir_all(&shims).expect("create shim dir");
        std::fs::write(shims.join("vrtfido"), b"").expect("write shim");
        root
    }

    #[test]
    fn test_mise_shim_is_used_for_an_installed_copy() {
        let root = mise_tree("installed");
        let exe = root.join("installs/github-manhavn-vrtfido/0.3.7/vrtfido");

        assert_eq!(mise_shim(&exe, &root), Some(root.join("shims/vrtfido")));

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn test_mise_shim_ignores_foreign_paths_and_missing_shims() {
        let root = mise_tree("foreign");

        // A binary somewhere else is left exactly as it is: only an install path can be mapped to
        // a shim.
        assert_eq!(mise_shim(Path::new("/usr/local/bin/vrtfido"), &root), None);

        // A version directory with no shim next to it keeps its own path rather than gaining one
        // that cannot launch anything.
        std::fs::remove_file(root.join("shims/vrtfido")).expect("remove shim");
        let exe = root.join("installs/github-manhavn-vrtfido/0.3.7/vrtfido");
        assert_eq!(mise_shim(&exe, &root), None);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn test_daemon_binary_maps_the_prompt_window_to_the_daemon() {
        let root = std::env::temp_dir().join(format!("vrtfido_bin_pair_{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create dir");
        std::fs::write(root.join("vrtfido"), b"").expect("write daemon");
        std::fs::write(root.join("vrtfido-gui"), b"").expect("write client");
        std::fs::write(root.join("vrtfido-gui-gpui"), b"").expect("write gpui client");

        assert_eq!(
            daemon_binary(root.join("vrtfido-gui")),
            root.join("vrtfido")
        );
        assert_eq!(
            daemon_binary(root.join("vrtfido-gui-gpui")),
            root.join("vrtfido")
        );
        // The daemon's own path is not rewritten, and neither is a name that only looks similar.
        assert_eq!(daemon_binary(root.join("vrtfido")), root.join("vrtfido"));
        assert_eq!(
            daemon_binary(root.join("vrtfido-gui-helper")),
            root.join("vrtfido-gui-helper")
        );

        // A client shipped without its daemon keeps its own path instead of guessing one.
        std::fs::remove_file(root.join("vrtfido")).expect("remove daemon");
        assert_eq!(
            daemon_binary(root.join("vrtfido-gui")),
            root.join("vrtfido-gui")
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn test_split_exec_separates_the_executable_from_its_arguments() {
        assert_eq!(
            split_exec("/usr/bin/vrtfido --port 10209 --daemon"),
            (
                "/usr/bin/vrtfido".to_string(),
                " --port 10209 --daemon".to_string()
            )
        );
        assert_eq!(
            split_exec("\"/opt/my tools/vrtfido\" --uhid"),
            ("/opt/my tools/vrtfido".to_string(), " --uhid".to_string())
        );
        assert_eq!(
            split_exec("/usr/bin/vrtfido"),
            ("/usr/bin/vrtfido".to_string(), String::new())
        );
    }

    #[test]
    fn test_filter_retained_args_moves_database_spec_to_secure_store_marker() {
        let args = vec![
            "--db-type".to_string(),
            "mongodb".to_string(),
            "--database".to_string(),
            "mongodb://admin:secret@localhost:27017/test".to_string(),
            "--daemon".to_string(),
            "--unlimited-fps".to_string(),
            "--aaguid-profile".to_string(),
            "vrtfido".to_string(),
            "--autostart".to_string(),
            "--quit".to_string(),
        ];
        let retained = filter_retained_args(&args);
        assert_eq!(
            retained,
            vec![
                "--db-type".to_string(),
                "mongodb".to_string(),
                "--unlimited-fps".to_string(),
                "--aaguid-profile".to_string(),
                "vrtfido".to_string(),
                SECURE_DATABASE_ARG.to_string(),
            ]
        );
        assert!(!retained.iter().any(|arg| arg.contains("secret")));
    }

    #[test]
    fn test_filter_retained_args_removes_inline_database_uri() {
        let args = vec![
            "--db=mongodb+srv://admin:secret@example.net/app".to_string(),
            "--daemon".to_string(),
        ];
        assert_eq!(
            filter_retained_args(&args),
            vec![SECURE_DATABASE_ARG.to_string()]
        );
    }

    #[test]
    fn test_filter_retained_args_secures_local_database_path() {
        let args = vec![
            "--database".to_string(),
            "./data/authenticator.db".to_string(),
            "--daemon".to_string(),
        ];
        assert_eq!(
            filter_retained_args(&args),
            vec![SECURE_DATABASE_ARG.to_string()]
        );
    }

    #[test]
    fn test_daemon_child_args_replace_mongodb_uri_and_keep_other_flags() {
        let args = vec![
            "--database".to_string(),
            "mongodb://admin:secret@localhost:27017/vrtfido".to_string(),
            "--autostart".to_string(),
            "--db-type".to_string(),
            "mongodb".to_string(),
        ];
        assert_eq!(
            replace_database_args_with_secure_marker(&args),
            vec![
                "--autostart".to_string(),
                "--db-type".to_string(),
                "mongodb".to_string(),
                SECURE_DATABASE_ARG.to_string(),
            ]
        );
    }

    #[test]
    fn test_os_writer_boundary_refuses_plaintext_database_flags() {
        assert!(reject_insecure_startup_args(&[
            "--db=postgresql://alice:password@db/app".to_string()
        ])
        .is_err());
        assert!(
            reject_insecure_startup_args(&["--auth-token".to_string(), "secret".to_string()])
                .is_err()
        );
        assert!(reject_insecure_startup_args(&[
            SECURE_DATABASE_ARG.to_string(),
            "--db-type".to_string(),
            "mysql".to_string()
        ])
        .is_ok());
    }

    #[test]
    fn test_every_database_type_removes_connection_and_token_from_autostart() {
        for (db_type, spec) in [
            (
                "postgres",
                "postgresql://alice:postgres-secret@db.example/app",
            ),
            ("mysql", "mysql://alice:mysql-secret@db.example/app"),
            ("mariadb", "mariadb://alice:mariadb-secret@db.example/app"),
            (
                "mongodb",
                "mongodb+srv://alice:mongo-secret@cluster.example/app",
            ),
            ("libsql", "libsql://cluster.example/app"),
            ("sqlite", "sqlite:local.db"),
        ] {
            let args = vec![
                "--db-type".to_string(),
                db_type.to_string(),
                "--database".to_string(),
                spec.to_string(),
                "--auth-token".to_string(),
                "very-secret-token".to_string(),
                "--port".to_string(),
                "10209".to_string(),
                "--daemon".to_string(),
            ];
            let filtered = filter_retained_args(&args);
            assert_eq!(
                filtered,
                vec![
                    "--db-type".to_string(),
                    db_type.to_string(),
                    "--port".to_string(),
                    "10209".to_string(),
                    SECURE_DATABASE_ARG.to_string(),
                ],
                "failed to secure {db_type}"
            );
            let child = replace_database_args_with_secure_marker(&args);
            assert!(!child.join(" ").contains(spec));
            assert!(!child.join(" ").contains("very-secret-token"));
            assert!(child.contains(&SECURE_DATABASE_ARG.to_string()));
            let config = database_config_from_args(&args, false).unwrap();
            assert_eq!(config.db_type.as_deref(), Some(db_type));
            assert_eq!(config.auth_token.as_deref(), Some("very-secret-token"));
            assert_eq!(
                config.spec,
                stable_database_spec(spec.to_string(), Some(db_type))
            );
            let json = serde_json::to_string(&config).unwrap();
            let roundtrip: SecureDatabaseConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip, config);
        }
    }

    #[test]
    fn test_inline_and_short_form_flags_remove_all_secrets() {
        let args = vec![
            "-D=postgresql://user:secret@server/app".to_string(),
            "--db-token=token-secret".to_string(),
            "--auth-token".to_string(),
            "another-secret".to_string(),
            "--unlimited-fps".to_string(),
        ];
        assert_eq!(
            filter_retained_args(&args),
            vec![
                "--unlimited-fps".to_string(),
                SECURE_DATABASE_ARG.to_string(),
            ]
        );
        assert_eq!(
            database_config_from_args(&args, false).unwrap().spec,
            "postgresql://user:secret@server/app"
        );
    }

    #[test]
    fn test_token_only_is_removed_and_stored_with_default_database() {
        let args = vec!["--db-token".to_string(), "hidden-token".to_string()];
        assert_eq!(
            filter_retained_args(&args),
            vec![SECURE_DATABASE_ARG.to_string()]
        );
        let config = database_config_from_args(&args, false).unwrap();
        assert!(config.spec.ends_with("authenticator.db"));
        assert_eq!(config.auth_token.as_deref(), Some("hidden-token"));
    }

    #[test]
    fn test_sqlite_relative_path_is_stable_across_autostart_working_directories() {
        let actual = stable_database_spec("sqlite:./data/app.db".to_string(), Some("sqlite"));
        assert!(actual.starts_with("sqlite:"));
        assert!(Path::new(actual.trim_start_matches("sqlite:")).is_absolute());
        assert_eq!(
            stable_database_spec("mongodb://host/db".to_string(), Some("mongodb")),
            "mongodb://host/db"
        );
    }

    #[test]
    fn test_split_command_args_handles_quoted_uri_and_paths() {
        assert_eq!(
            split_command_args(
                r#"--database "mongodb://user:pass@host/db" --config "C:\Program Files\VrtFido\settings.json" --daemon"#
            ),
            vec![
                "--database".to_string(),
                "mongodb://user:pass@host/db".to_string(),
                "--config".to_string(),
                r#"C:\Program Files\VrtFido\settings.json"#.to_string(),
                "--daemon".to_string(),
            ]
        );
    }

    #[test]
    fn test_filter_retained_args_strips_api_bearer_token_flags() {
        let args = vec![
            "--port".to_string(),
            "10209".to_string(),
            "--api-token".to_string(),
            "secret-1".to_string(),
            "--set-api-token=secret-2".to_string(),
            "--clear-api-token".to_string(),
            "--reset-password".to_string(),
            "--reset-api-token".to_string(),
            "reset-password".to_string(),
            "reset-api-token".to_string(),
            "--debug".to_string(),
        ];
        assert_eq!(
            filter_retained_args(&args),
            vec!["--port".to_string(), "10209".to_string(), "--debug".to_string()]
        );
    }
}
