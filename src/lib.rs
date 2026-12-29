pub mod autostart;
pub mod db;
pub mod passkey;
pub mod platform;
pub mod retention;
pub mod security;
pub mod sensor;
pub mod totp;
// Linux/Android only: the StatusNotifier item needs D-Bus, and the two udev helpers below
// configure `/dev/uhid`. The macOS and Windows tray icon is owned by the prompt window.
#[cfg(feature = "gui")]
pub mod gui;
#[cfg(any(feature = "gui", feature = "gui-gpui"))]
pub(crate) mod gui_api;
#[cfg(feature = "gui-gpui")]
pub mod gui_gpui;
#[cfg(all(
    any(feature = "gui", feature = "gui-gpui"),
    any(target_os = "macos", target_os = "windows")
))]
pub(crate) mod gui_tray;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod tray;
pub mod web;

// Re-export common types
pub use db::Db;
pub use security::SecurityEngine;
pub use web::AppState;

#[cfg(feature = "jni-bridge")]
use std::sync::atomic::AtomicBool;
#[cfg(feature = "jni-bridge")]
use std::sync::Arc;

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

/// Startup parameters for the embedded server, mirroring the desktop CLI flags.
#[derive(serde::Deserialize, Debug, Clone)]
pub struct DaemonOptions {
    /// Database path or URL, same formats as `--database` / `DATABASE_URL`.
    pub database: String,
    #[serde(default = "default_bind_host")]
    pub host: String,
    pub port: u16,
    /// `--db-type` / `DB_TYPE` override, auto-detected from the spec when absent.
    #[serde(default)]
    pub db_type: Option<String>,
    /// `--auth-token` for LibSQL / Turso.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// Persistent private SQLite copy used for reads when the primary is unavailable.
    pub shadow_db: String,
    /// Separate persistent SQLite queue for writes awaiting ordered replay.
    pub queue_db: String,
    /// `--debug`
    #[serde(default)]
    pub debug_mode: bool,
    /// `--unlimited-fps` / `--unlimited-fingerprints`
    #[serde(default)]
    pub unlimited_fingerprints: bool,
    /// One-time native picker override; absent restores the active profile saved in the database.
    #[serde(default)]
    pub aaguid_profile: Option<String>,
    /// Legacy Android native selection, consulted only when the database has no aaguid.active.
    #[serde(default)]
    pub aaguid_profile_fallback: Option<String>,
    /// Optional API Bearer token to apply to the database (`Some("")` clears it; `None` preserves existing).
    #[serde(default)]
    pub api_bearer_token: Option<String>,
}

/// Builds the embedded server's router from CLI-equivalent options. Only the JNI bridge starts a
/// daemon this way; the desktop binary builds its own `AppState` because it shares the debug/UHID
/// flags with the UHID thread and the tray.
#[cfg(feature = "jni-bridge")]
fn server_router(options: &DaemonOptions) -> Result<(axum::Router, Db), db::DbError> {
    let explicit_profile = options
        .aaguid_profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|value| {
            passkey::AaguidProfile::parse(value)
                .ok_or_else(|| db::DbError::Config(format!("Unsupported AAGUID profile: {value}")))
        })
        .transpose()?;
    let db = Db::open_resilient(
        &options.database,
        options.db_type.as_deref(),
        options.auth_token.as_deref(),
        &options.shadow_db,
        &options.queue_db,
    )?;
    let fallback_profile = options
        .aaguid_profile_fallback
        .as_deref()
        .and_then(passkey::AaguidProfile::parse);
    configure_android_aaguid_profile(&db, explicit_profile, fallback_profile)?;
    if let Some(raw_token) = options.api_bearer_token.as_deref() {
        if raw_token.trim().is_empty() {
            security::clear_api_bearer_token(&db).map_err(db::DbError::Config)?;
        } else {
            security::set_api_bearer_token(&db, raw_token).map_err(db::DbError::Config)?;
        }
    }
    let sensor = sensor::UsbSensor::new();
    let security = SecurityEngine::new(db.clone(), sensor, options.unlimited_fingerprints);
    Ok((
        web::create_router(AppState {
            db: db.clone(),
            security,
            debug_mode: Arc::new(AtomicBool::new(options.debug_mode)),
            uhid_connected: Arc::new(AtomicBool::new(false)),
            unlimited_fps: options.unlimited_fingerprints,
            port: options.port,
            internal_api_token: None,
        }),
        db,
    ))
}

#[cfg(feature = "jni-bridge")]
fn resolve_android_aaguid_profile(
    db: &Db,
    explicit_profile: Option<passkey::AaguidProfile>,
    legacy_fallback: Option<passkey::AaguidProfile>,
) -> Result<passkey::AaguidProfile, db::DbError> {
    // On upgrade, preserve a profile previously chosen in Android's native picker when
    // there is no DB selection. Never let that old local preference replace a Web CMS choice.
    // A persisted DB choice is authoritative, including over a pending Android
    // picker value. Native values are only migration defaults for a new DB.
    let selected = if matches!(
        db.get_app_setting(passkey::SETTING_AAGUID_ACTIVE),
        Ok(Some(_))
    ) {
        None
    } else {
        explicit_profile.or(legacy_fallback)
    };
    if let Some(profile) = selected {
        // Persist before updating process state: an unsuccessful DB write must not appear
        // to activate an identity that will be silently lost at the next restart.
        db.set_app_setting(
            passkey::SETTING_AAGUID_ACTIVE,
            &passkey::aaguid_profile_id(profile),
        )?;
        Ok(profile)
    } else {
        Ok(passkey::load_active_profile_from_db(db))
    }
}

/// The database owns the selected identity across Web CMS and Android process restarts.
/// The native Android picker supplies an override only when the user has just changed it.
#[cfg(feature = "jni-bridge")]
fn configure_android_aaguid_profile(
    db: &Db,
    explicit_profile: Option<passkey::AaguidProfile>,
    legacy_fallback: Option<passkey::AaguidProfile>,
) -> Result<passkey::AaguidProfile, db::DbError> {
    let profile = resolve_android_aaguid_profile(db, explicit_profile, legacy_fallback)?;
    passkey::set_aaguid_profile(profile);
    Ok(profile)
}

#[cfg(feature = "jni-bridge")]
pub mod jni_bridge {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::{jboolean, jstring};
    use jni::JNIEnv;
    use parking_lot::Mutex;
    use std::sync::{mpsc, LazyLock};
    use std::time::Duration;
    use tokio::sync::oneshot;

    struct Daemon {
        stop: oneshot::Sender<()>,
        thread: std::thread::JoinHandle<()>,
        db: Db,
    }

    static DAEMON: LazyLock<Mutex<Option<Daemon>>> = LazyLock::new(|| Mutex::new(None));

    fn start(options: DaemonOptions) -> Result<(), String> {
        let ip: std::net::Ipv4Addr = options
            .host
            .parse()
            .map_err(|_| "Host must be an IPv4 address".to_string())?;
        if options.port == 0 {
            return Err("Port must be between 1 and 65535".into());
        }
        if options.database.trim().is_empty() {
            return Err("Database must not be empty".into());
        }
        if options.shadow_db.trim().is_empty() || options.queue_db.trim().is_empty() {
            return Err("Shadow and queue database paths must not be empty".into());
        }
        let port = options.port;
        let mut current = DAEMON.lock();
        if let Some(old) = current.take() {
            if !old.thread.is_finished() {
                *current = Some(old);
                return Err("VrtFido is already running".into());
            }
            let _ = old.thread.join();
        }

        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (stop_tx, stop_rx) = oneshot::channel();
        let panic_report = ready_tx.clone();
        let thread = std::thread::spawn(move || {
            let options = options;
            let running = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("Tokio runtime: {err}")));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let result = async {
                        let (router, db) = server_router(&options).map_err(|e| e.to_string())?;
                        let listener = tokio::net::TcpListener::bind((ip, port))
                            .await
                            .map_err(|e| format!("Cannot listen on {ip}:{port}: {e}"))?;
                        Ok::<_, String>((router, listener, db))
                    }
                    .await;
                    match result {
                        Ok((router, listener, db)) => {
                            // Retention belongs to the running service, not to the process: the
                            // first sweep lands 30 seconds after the app's switch went ON, then
                            // once a day, and stopping the service stops the sweeps with it.
                            let db_handle = db.clone();
                            let _retention = retention::LogRetention::start(db);
                            let _ = ready_tx.send(Ok(db_handle));
                            tokio::select! {
                                result = axum::serve(listener, router) => {
                                    if let Err(err) = result {
                                        eprintln!("[HTTP] VrtFido server stopped: {err}");
                                    }
                                }
                                _ = stop_rx => {}
                            }
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                        }
                    }
                });
            }));
            if let Err(panic) = running {
                let message = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "unknown panic".into());
                let _ = panic_report.send(Err(format!("Native server panicked: {message}")));
            }
        });
        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(db)) => {
                *current = Some(Daemon {
                    stop: stop_tx,
                    thread,
                    db,
                });
                Ok(())
            }
            other => {
                let _ = stop_tx.send(());
                Err(match other {
                    Ok(Err(err)) => err,
                    Err(err) => format!("Server startup failed: {err}"),
                    Ok(Ok(_)) => unreachable!(),
                })
            }
        }
    }

    fn reset_api_token() -> Result<String, String> {
        let current = DAEMON.lock();
        let Some(daemon) = current.as_ref() else {
            return Err("VrtFido daemon is not running".into());
        };
        if daemon.thread.is_finished() {
            return Err("VrtFido daemon is not running".into());
        }
        security::reset_api_bearer_token(&daemon.db)
    }

    fn stop() {
        if let Some(daemon) = DAEMON.lock().take() {
            let _ = daemon.stop.send(());
            let _ = daemon.thread.join();
        }
    }
    fn is_running() -> bool {
        let current = DAEMON.lock();
        current.as_ref().map_or(false, |d| !d.thread.is_finished())
    }

    #[no_mangle]
    pub extern "C" fn Java_com_vrtfido_VrtfidoService_startVrtfidoDaemon(
        mut env: JNIEnv,
        _class: JClass,
        options_json: JString,
    ) -> jstring {
        let result = (|| {
            let raw: String = env
                .get_string(&options_json)
                .map_err(|e| format!("Invalid daemon options: {e}"))?
                .into();
            let options: DaemonOptions =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid daemon options: {e}"))?;
            start(options)
        })();
        match result {
            Ok(()) => std::ptr::null_mut(),
            Err(err) => env
                .new_string(err)
                .map_or(std::ptr::null_mut(), |s| s.into_raw()),
        }
    }

    #[no_mangle]
    pub extern "C" fn Java_com_vrtfido_VrtfidoService_stopVrtfidoDaemon(
        _env: JNIEnv,
        _class: JClass,
    ) {
        stop();
    }
    #[no_mangle]
    pub extern "C" fn Java_com_vrtfido_VrtfidoService_isDaemonRunning(
        _env: JNIEnv,
        _class: JClass,
    ) -> jboolean {
        if is_running() {
            jni::sys::JNI_TRUE
        } else {
            jni::sys::JNI_FALSE
        }
    }

    #[no_mangle]
    pub extern "C" fn Java_com_vrtfido_VrtfidoService_resetApiBearerTokenNative(
        env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        let payload = match reset_api_token() {
            Ok(token) => serde_json::json!({ "token": token }).to_string(),
            Err(err) => serde_json::json!({ "error": err }).to_string(),
        };
        env.new_string(payload)
            .map_or(std::ptr::null_mut(), |s| s.into_raw())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};

        static TEST_DAEMON_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

        fn options(database: &str, host: &str, port: u16) -> DaemonOptions {
            DaemonOptions {
                database: database.to_string(),
                host: host.to_string(),
                port,
                db_type: None,
                shadow_db: format!("{database}.shadow.db"),
                queue_db: format!("{database}.queue.db"),
                auth_token: None,
                debug_mode: false,
                unlimited_fingerprints: false,
                aaguid_profile: None,
                aaguid_profile_fallback: None,
                api_bearer_token: None,
            }
        }

        /// When omitted, the daemon restores aaguid.active (or defaults to vrtfido for a new DB).
        #[test]
        fn android_options_default_to_project_aaguid() {
            let parsed: DaemonOptions = serde_json::from_str(
                r#"{"database":"authenticator.db","host":"0.0.0.0","port":10209,"shadow_db":"a.shadow.db","queue_db":"a.queue.db"}"#,
            )
            .expect("Kotlin-style options must deserialize");
            assert!(
                parsed.aaguid_profile.is_none(),
                "omitted profile defaults to vrtfido"
            );
        }

        #[test]
        fn android_options_default_host_to_loopback() {
            let parsed: DaemonOptions = serde_json::from_str(
                r#"{"database":"authenticator.db","port":10209,"shadow_db":"a.shadow.db","queue_db":"a.queue.db"}"#,
            )
            .expect("options without host must deserialize");
            assert_eq!(parsed.host, "127.0.0.1");
            assert!(parsed.api_bearer_token.is_none());
        }

        #[test]
        fn android_options_apply_clear_and_preserve_api_bearer_token() {
            let base = std::env::temp_dir()
                .join(format!("vrtfido-tok-{}.db", std::process::id()));
            let db_path = base.to_string_lossy().to_string();
            let mut opts = options(&db_path, "127.0.0.1", 10209);
            opts.api_bearer_token = Some("android-secret-1".to_string());
            let (_, db) = server_router(&opts).unwrap();
            assert!(security::is_api_bearer_token_configured(&db).unwrap());
            assert_eq!(
                security::check_api_bearer_token(&db, Some("android-secret-1"), None).unwrap(),
                security::ApiAuthCheck::Valid
            );
            drop(db);

            // None preserves existing DB token.
            opts.api_bearer_token = None;
            let (_, db) = server_router(&opts).unwrap();
            assert!(security::is_api_bearer_token_configured(&db).unwrap());
            drop(db);

            // Some("") clears DB token.
            opts.api_bearer_token = Some("".to_string());
            let (_, db) = server_router(&opts).unwrap();
            assert!(!security::is_api_bearer_token_configured(&db).unwrap());
            drop(db);

            for file in [db_path, opts.shadow_db, opts.queue_db] {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_file(format!("{file}-wal"));
                let _ = std::fs::remove_file(format!("{file}-shm"));
            }
        }

        #[test]
        fn android_running_daemon_can_reset_api_bearer_token_directly() {
            let _guard = TEST_DAEMON_LOCK.lock();
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let base = std::env::temp_dir()
                .join(format!("vrtfido-reset-{}-{port}.db", std::process::id()));
            let db_path = base.to_string_lossy().to_string();
            let mut opts = options(&db_path, "127.0.0.1", port);
            opts.api_bearer_token = Some("old-secret-token".to_string());
            let shadow = opts.shadow_db.clone();
            let queue = opts.queue_db.clone();

            let request_status = |token: &str| {
                let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let req = format!(
                    "GET /api/status HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).unwrap();
                let mut resp = String::new();
                stream.read_to_string(&mut resp).unwrap();
                resp
            };

            start(opts).unwrap();
            let old_resp = request_status("old-secret-token");
            assert!(
                old_resp.starts_with("HTTP/1.0 200") || old_resp.starts_with("HTTP/1.1 200"),
                "{old_resp}"
            );

            let new_token = reset_api_token().unwrap();
            assert!(!new_token.is_empty());
            assert_ne!(new_token, "old-secret-token");

            let old_after = request_status("old-secret-token");
            assert!(
                old_after.starts_with("HTTP/1.0 401") || old_after.starts_with("HTTP/1.1 401"),
                "{old_after}"
            );
            let new_after = request_status(&new_token);
            assert!(
                new_after.starts_with("HTTP/1.0 200") || new_after.starts_with("HTTP/1.1 200"),
                "{new_after}"
            );

            stop();
            for file in [db_path, shadow, queue] {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_file(format!("{file}-wal"));
                let _ = std::fs::remove_file(format!("{file}-shm"));
            }
        }

        #[test]
        fn android_restarts_always_prioritize_database_selection() {
            let db = Db::open(":memory:").unwrap();
            let custom_id = "custom:123e4567-e89b-42d3-a456-426614174000";
            let custom = passkey::AaguidProfile::parse(custom_id).unwrap();

            // The Web CMS saves its choice; ordinary Android service restarts must restore it.
            db.set_app_setting(passkey::SETTING_AAGUID_ACTIVE, custom_id)
                .unwrap();
            assert_eq!(
                resolve_android_aaguid_profile(&db, None, Some(passkey::AaguidProfile::Vrtfido))
                    .unwrap(),
                custom
            );
            assert_eq!(
                resolve_android_aaguid_profile(&db, None, Some(passkey::AaguidProfile::Vrtfido))
                    .unwrap(),
                custom
            );
            assert_eq!(
                db.get_app_setting(passkey::SETTING_AAGUID_ACTIVE)
                    .unwrap()
                    .as_deref(),
                Some(custom_id)
            );

            // Even a pending native selection cannot override an existing DB choice.
            assert_eq!(
                resolve_android_aaguid_profile(&db, Some(passkey::AaguidProfile::Vrtfido), None)
                    .unwrap(),
                custom
            );
            assert_eq!(
                db.get_app_setting(passkey::SETTING_AAGUID_ACTIVE)
                    .unwrap()
                    .as_deref(),
                Some(custom_id)
            );
            assert_eq!(
                resolve_android_aaguid_profile(&db, None, Some(passkey::AaguidProfile::Vrtfido))
                    .unwrap(),
                custom
            );

            // Pre-upgrade Android native identity is a fallback only for an uninitialized DB.
            let fresh = Db::open(":memory:").unwrap();
            assert_eq!(
                resolve_android_aaguid_profile(&fresh, None, Some(custom)).unwrap(),
                custom
            );
            assert_eq!(
                fresh
                    .get_app_setting(passkey::SETTING_AAGUID_ACTIVE)
                    .unwrap()
                    .as_deref(),
                Some(custom_id)
            );
        }

        #[test]
        fn serves_status_then_releases_port() {
            let _guard = TEST_DAEMON_LOCK.lock();
            assert!(!is_running());
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let path =
                std::env::temp_dir().join(format!("vrtfido-{}-{port}.db", std::process::id()));
            let db = path.to_str().unwrap().to_string();
            start(options(&db, "0.0.0.0", port)).unwrap();
            assert!(is_running());
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .write_all(b"GET /api/status HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200"),
                "{response}"
            );
            assert!(response.contains("\"app_name\":\"VrtFido\""), "{response}");
            assert!(response.contains(&format!("\"port\":{port}")), "{response}");
            drop(socket);
            stop();
            assert!(!is_running());
            let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
            assert!(start(options(&db, "0.0.0.0", port)).is_err());
            drop(listener);
            start(options(&db, "127.0.0.1", port)).unwrap();
            assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
            stop();
            // JNI daemon must accept and retain settings while the configured
            // primary cannot be opened, then replay them once it returns.
            let offline_dir = format!("{db}.offline");
            let offline_primary = format!("{offline_dir}/primary.db");
            let mut offline_options = options(&offline_primary, "127.0.0.1", port);
            offline_options.shadow_db = format!("{db}.offline-shadow.db");
            offline_options.queue_db = format!("{db}.offline-queue.db");
            start(offline_options).unwrap();
            let body = br#"{"language":"vi"}"#;
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(format!(
                "POST /api/settings HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ).as_bytes()).unwrap();
            socket.write_all(body).unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.contains("\"language\":\"vi\""), "{response}");
            std::fs::create_dir(&offline_dir).unwrap();
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .write_all(b"GET /api/settings HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .unwrap();
            response.clear();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.contains("\"language\":\"vi\""), "{response}");
            let deadline = std::time::Instant::now() + Duration::from_secs(12);
            loop {
                if Db::open(&offline_primary)
                    .ok()
                    .and_then(|primary| primary.get_app_setting("language").ok().flatten())
                    .as_deref()
                    == Some("vi")
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "offline write was not replayed"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            stop();
            // An open but locked primary must not bring down the Android daemon.
            // The two private SQLite sidecars still accept requests until it unlocks.
            let locked_primary = format!("{db}.locked.db");
            let lock = rusqlite::Connection::open(&locked_primary).unwrap();
            lock.execute_batch("BEGIN EXCLUSIVE; CREATE TABLE blocker (id INTEGER);")
                .unwrap();
            let mut locked_options = options(&locked_primary, "127.0.0.1", port);
            locked_options.shadow_db = format!("{db}.locked-shadow.db");
            locked_options.queue_db = format!("{db}.locked-queue.db");
            start(locked_options).unwrap();
            let mut health = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            health
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            health
                .write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut health_response = String::new();
            health.read_to_string(&mut health_response).unwrap();
            assert!(
                health_response.starts_with("HTTP/1.0 200")
                    || health_response.starts_with("HTTP/1.1 200"),
                "{health_response}"
            );
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(format!(
                "POST /api/settings HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ).as_bytes()).unwrap();
            socket.write_all(body).unwrap();
            response.clear();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.contains("\"language\":\"vi\""), "{response}");
            lock.execute_batch("ROLLBACK").unwrap();
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .write_all(b"GET /api/settings HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .unwrap();
            response.clear();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.contains("\"language\":\"vi\""), "{response}");
            let deadline = std::time::Instant::now() + Duration::from_secs(12);
            loop {
                if Db::open(&locked_primary)
                    .ok()
                    .and_then(|primary| primary.get_app_setting("language").ok().flatten())
                    .as_deref()
                    == Some("vi")
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "locked primary did not receive queued write"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            stop();
            for file in [
                locked_primary,
                format!("{db}.locked-shadow.db"),
                format!("{db}.locked-queue.db"),
            ] {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_file(format!("{file}-wal"));
                let _ = std::fs::remove_file(format!("{file}-shm"));
            }
            std::fs::remove_dir_all(&offline_dir).unwrap();
            for file in [
                format!("{db}.offline-shadow.db"),
                format!("{db}.offline-queue.db"),
            ] {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_file(format!("{file}-wal"));
                let _ = std::fs::remove_file(format!("{file}-shm"));
            }
            for file in [
                db.clone(),
                format!("{db}.shadow.db"),
                format!("{db}.queue.db"),
            ] {
                let _ = std::fs::remove_file(&file);
                let _ = std::fs::remove_file(format!("{file}-wal"));
                let _ = std::fs::remove_file(format!("{file}-shm"));
            }
        }

        #[test]
        fn startup_rejects_user_visible_option_errors() {
            assert!(start(options("   ", "127.0.0.1", 12345))
                .unwrap_err()
                .contains("Database"));

            let good = std::env::temp_dir().join(format!("vrtfido-opt-{}.db", std::process::id()));
            let db = good.to_str().unwrap().to_string();
            start(options(&db, "not-an-ip", 0)).unwrap_err();
            assert!(start(options(&db, "127.0.0.1", 0))
                .unwrap_err()
                .contains("Port"));
            assert!(start(options(&db, "not-an-ip", 12345))
                .unwrap_err()
                .contains("IPv4"));
            let _ = std::fs::remove_file(&good);
        }
    }
}

/// The two udev helpers the tray uses when "Start with the system" is turned on. Both are
/// meaningless off Linux: there is no /dev/uhid node, no module-load entry and no udev rule
/// to write, so the whole block disappears from a Windows or macOS build.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod uhid_udev {
    use std::fs::OpenOptions;
    use std::path::Path;
    use std::process::Command;

    /// Checks whether permanent udev and module-load configurations exist for /dev/uhid.
    pub fn has_permanent_uhid_rule() -> bool {
        Path::new("/etc/udev/rules.d/99-uhid.rules").exists()
            && Path::new("/etc/modules-load.d/uhid.conf").exists()
    }

    /// Execute elevated commands to permanently configure /dev/uhid udev rule,
    /// load kernel module at boot, and set permissions for the current session.
    pub fn ensure_permanent_uhid_permission() -> bool {
        println!("[UHID] [*] Requesting permission to configure permanent /dev/uhid udev rule...");

        let cmd_str = "mkdir -p /etc/modules-load.d /etc/udev/rules.d && \
                       echo 'uhid' > /etc/modules-load.d/uhid.conf && \
                       echo 'KERNEL==\"uhid\", MODE=\"0666\"' > /etc/udev/rules.d/99-uhid.rules && \
                       modprobe uhid 2>/dev/null || true; \
                       chmod 666 /dev/uhid 2>/dev/null || true; \
                       udevadm control --reload-rules 2>/dev/null || true; \
                       udevadm trigger 2>/dev/null || true";

        // 1. Try sudo (works well in terminal)
        let sudo_status = Command::new("sudo").args(["sh", "-c", cmd_str]).status();

        let mut success = match sudo_status {
            Ok(s) if s.success() => true,
            _ => false,
        };

        // 2. If sudo fails or running in GUI environment (no TTY), try graphical elevation
        if !success
            && (std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok())
        {
            if let Ok(pk_status) = Command::new("pkexec").args(["sh", "-c", cmd_str]).status() {
                if pk_status.success() {
                    success = true;
                }
            }

            if !success
                && Command::new("which")
                    .arg("zenity")
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            {
                let zenity_cmd = format!(
                    "zenity --password --title=\"vrtfido - Cấp quyền /dev/uhid vĩnh viễn\" | sudo -S sh -c '{}'",
                    cmd_str
                );
                if let Ok(z_status) = Command::new("sh").args(["-c", &zenity_cmd]).status() {
                    if z_status.success() {
                        success = true;
                    }
                }
            }
        }

        if success {
            if OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/uhid")
                .is_ok()
            {
                println!("[UHID] [+] Granted permanent /dev/uhid access permission successfully!");
                return true;
            }
        }

        eprintln!("[UHID] [-] Failed to automatically acquire permanent /dev/uhid permission.");
        false
    }
}
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use uhid_udev::{ensure_permanent_uhid_permission, has_permanent_uhid_rule};
