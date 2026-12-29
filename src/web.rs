use crate::db::Db;
use crate::security::SecurityEngine;
use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub security: SecurityEngine,
    pub debug_mode: Arc<AtomicBool>,
    pub uhid_connected: Arc<AtomicBool>,
    pub unlimited_fps: bool,
    pub port: u16,
    pub internal_api_token: Option<String>,
}
#[derive(Serialize)]
pub struct SystemStatus {
    pub app_name: &'static str,
    pub version: &'static str,
    pub port: u16,
    pub uhid_connected: bool,
    pub usb_sensor_connected: bool,
    pub debug_mode: bool,
    pub credentials_count: usize,
    pub pin_configured: bool,
    pub fp_count: usize,
    pub unlimited_fingerprints: bool,
    pub database_backend: &'static str,
    pub aaguid: String,
    pub authenticator_enabled: bool,
    pub api_token_configured: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AuthStatusResponse {
    pub token_required: bool,
    pub authenticated: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ApiTokenStatus {
    pub enabled: bool,
    pub updated_at: Option<String>,
}

#[derive(Deserialize)]
pub struct SetApiTokenRequest {
    pub token: String,
}

#[derive(Deserialize)]
pub struct UpdateCredentialRequest {
    pub user_name: String,
    pub user_display_name: String,
}

#[derive(Deserialize)]
pub struct SetPinRequest {
    pub pin: String,
    pub old_pin: Option<String>,
}

#[derive(Deserialize)]
pub struct RemovePinRequest {
    pub current_pin: String,
}

#[derive(Deserialize)]
pub struct AddFingerprintRequest {
    pub name: String,
}

#[derive(Serialize, Deserialize)]
pub struct ApproveVerifyRequest {
    pub request_id: u64,
    pub method: String,
    pub pin: Option<String>,
    pub credential_id: Option<String>,
    /// "Remember" checkbox of the modal: keep the verification for the rest of this app run.
    #[serde(default)]
    pub remember: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub struct RememberRequest {
    pub enabled: bool,
}
#[derive(Serialize, Deserialize)]
pub struct SelectAccountRequest {
    pub request_id: u64,
    pub credential_id: String,
}

#[derive(Serialize, Deserialize)]
pub struct RejectVerifyRequest {
    pub request_id: u64,
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AaguidProfileItem {
    pub id: String,
    pub name: String,
    pub aaguid: String,
    pub builtin: bool,
    pub active: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AaguidProfilesResponse {
    pub active_id: String,
    pub active_aaguid: String,
    pub profiles: Vec<AaguidProfileItem>,
}

#[derive(Deserialize)]
pub struct AddAaguidProfileRequest {
    pub name: String,
    pub uuid: String,
    #[serde(default)]
    pub activate: bool,
}

#[derive(Deserialize)]
pub struct SetActiveAaguidProfileRequest {
    pub id: String,
}

#[derive(Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(message.into()),
        }
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = raw.trim();
    if trimmed.len() <= 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(6);
    if !scheme.eq_ignore_ascii_case("bearer") || !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

async fn require_bearer_token(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let candidate = extract_bearer_token(req.headers());
    match crate::security::check_api_bearer_token(
        &state.db,
        candidate.as_deref(),
        state.internal_api_token.as_deref(),
    ) {
        Ok(crate::security::ApiAuthCheck::NotRequired | crate::security::ApiAuthCheck::Valid) => {
            next.run(req).await
        }
        Ok(crate::security::ApiAuthCheck::Invalid) => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"VrtFido\"")],
            Json(ApiResponse::<()>::err(
                "Unauthorized: valid Bearer token required",
            )),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<()>::err(format!(
                "Authentication check failed: {e}"
            ))),
        )
            .into_response(),
    }
}

async fn get_auth_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let candidate = extract_bearer_token(&headers);
    match crate::security::check_api_bearer_token(
        &state.db,
        candidate.as_deref(),
        state.internal_api_token.as_deref(),
    ) {
        Ok(crate::security::ApiAuthCheck::NotRequired) => Json(ApiResponse::ok(
            AuthStatusResponse {
                token_required: false,
                authenticated: true,
            },
        ))
        .into_response(),
        Ok(crate::security::ApiAuthCheck::Valid) => Json(ApiResponse::ok(AuthStatusResponse {
            token_required: true,
            authenticated: true,
        }))
        .into_response(),
        Ok(crate::security::ApiAuthCheck::Invalid) => Json(ApiResponse::ok(AuthStatusResponse {
            token_required: true,
            authenticated: false,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<()>::err(format!(
                "Authentication check failed: {e}"
            ))),
        )
            .into_response(),
    }
}

async fn get_api_token_status(State(state): State<AppState>) -> Json<ApiResponse<ApiTokenStatus>> {
    match crate::security::is_api_bearer_token_configured(&state.db) {
        Ok(enabled) => {
            let updated_at = if enabled {
                crate::security::api_bearer_token_updated_at(&state.db)
                    .ok()
                    .flatten()
            } else {
                None
            };
            Json(ApiResponse::ok(ApiTokenStatus {
                enabled,
                updated_at,
            }))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn set_api_token(
    State(state): State<AppState>,
    Json(payload): Json<SetApiTokenRequest>,
) -> Json<ApiResponse<ApiTokenStatus>> {
    if let Err(e) = crate::security::set_api_bearer_token(&state.db, &payload.token) {
        return Json(ApiResponse::err(e));
    }
    let updated_at = crate::security::api_bearer_token_updated_at(&state.db)
        .ok()
        .flatten();
    Json(ApiResponse::ok(ApiTokenStatus {
        enabled: true,
        updated_at,
    }))
}

async fn delete_api_token(State(state): State<AppState>) -> Json<ApiResponse<ApiTokenStatus>> {
    if let Err(e) = crate::security::clear_api_bearer_token(&state.db) {
        return Json(ApiResponse::err(e));
    }
    Json(ApiResponse::ok(ApiTokenStatus {
        enabled: false,
        updated_at: None,
    }))
}

pub fn create_router(state: AppState) -> Router {
    let protected_api = Router::new()
        .route("/api/status", get(get_status))
        .route(
            "/api/authenticator",
            get(get_authenticator).post(set_authenticator),
        )
        .route("/api/credentials", get(list_credentials))
        .route("/api/credentials/{id}", put(update_credential))
        .route("/api/credentials/{id}", delete(delete_credential))
        .route("/api/credentials/{id}/logs", get(get_credential_logs))
        .route("/api/logs", get(list_auth_logs).delete(clear_auth_logs))
        .route(
            "/api/debug-logs",
            get(list_debug_logs).delete(clear_debug_logs),
        )
        .route(
            "/api/logs/clean",
            post(clean_all_logs).delete(clean_all_logs),
        )
        .route("/api/security", get(get_security))
        .route("/api/security/pin", post(set_pin))
        .route("/api/security/pin", delete(remove_pin))
        .route(
            "/api/security/api-token",
            get(get_api_token_status)
                .post(set_api_token)
                .delete(delete_api_token),
        )
        .route("/api/security/fingerprints", post(add_fingerprint))
        .route(
            "/api/security/fingerprints/enroll/start",
            post(start_enroll_fingerprint),
        )
        .route(
            "/api/security/fingerprints/enroll/status",
            get(get_enroll_status),
        )
        .route(
            "/api/security/fingerprints/enroll/cancel",
            post(cancel_enroll),
        )
        .route(
            "/api/security/fingerprints/{id}",
            delete(delete_fingerprint),
        )
        .route("/api/verify/pending", get(get_pending_verify))
        .route("/api/verify/select", post(select_verify_account))
        .route("/api/verify/remember", post(set_remember))
        .route("/api/verify/approve", post(approve_verify))
        .route("/api/verify/reject", post(reject_verify))
        .route("/api/settings", get(get_settings))
        .route("/api/settings", post(update_settings))
        .route(
            "/api/aaguid/profiles",
            get(list_aaguid_profiles).post(add_aaguid_profile),
        )
        .route("/api/aaguid/profiles/{uuid}", delete(delete_aaguid_profile))
        .route("/api/aaguid/active", post(set_active_aaguid_profile))
        .route("/api/totp", get(list_totp_accounts).post(add_totp_account))
        .route("/api/totp/preview", post(preview_totp_code))
        .route("/api/totp/{id}/increment", post(increment_totp_counter))
        .route("/api/totp/{id}/export", get(export_totp_account))
        .route("/api/totp/{id}", delete(delete_totp_account))
        .route("/api/autostart", get(get_autostart).post(set_autostart))
        .route("/api/database/export", get(export_database))
        .route("/api/database/export/auth", post(export_database_auth))
        .route("/api/database/import", post(import_database))
        .route("/api/database/sync", post(sync_database))
        .route("/api/db/sync", post(sync_database))
        .route("/api/passkey/candidates", post(passkey_candidates))
        .route("/api/passkey/create", post(passkey_create))
        .route("/api/passkey/get", post(passkey_get))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_token,
        ));

    Router::new()
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon_ico))
        .route("/icon.svg", get(icon_svg))
        .route("/icon-192.png", get(icon_png))
        .route("/vendor/jsqr.js", get(vendor_jsqr_js))
        .route("/vendor/qrcode.js", get(vendor_qrcode_js))
        // Android must probe the listener without waiting on a stalled primary database.
        .route("/api/health", get(|| async { axum::http::StatusCode::OK }))
        .route("/api/auth/status", get(get_auth_status))
        .merge(protected_api)
        .with_state(state)
}

async fn get_status(State(state): State<AppState>) -> Json<ApiResponse<SystemStatus>> {
    let creds = state.db.get_credentials().unwrap_or_default();
    let sec = state
        .db
        .get_security_settings(state.unlimited_fps)
        .unwrap_or(crate::db::SecuritySettings {
            pin_enabled: false,
            fp_enabled: true,
            require_uv: true,
            fp_count: 0,
            max_fp_slots: if state.unlimited_fps { None } else { Some(10) },
            updated_at: "".into(),
        });

    Json(ApiResponse::ok(SystemStatus {
        app_name: "VrtFido",
        version: env!("CARGO_PKG_VERSION"),
        port: state.port,
        uhid_connected: state.uhid_connected.load(Ordering::SeqCst),
        usb_sensor_connected: crate::sensor::UsbSensor::is_hardware_plugged(),
        debug_mode: state.debug_mode.load(Ordering::SeqCst),
        credentials_count: creds.len(),
        pin_configured: sec.pin_enabled,
        fp_count: sec.fp_count,
        unlimited_fingerprints: state.unlimited_fps,
        database_backend: state.db.backend_name(),
        aaguid: crate::passkey::aaguid_string(),
        authenticator_enabled: authenticator_enabled(&state.db),
        api_token_configured: crate::security::is_api_bearer_token_configured(&state.db)
            .unwrap_or(false),
    }))
}

async fn list_credentials(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<crate::db::CredentialRow>>> {
    match state.db.get_credentials() {
        Ok(creds) => Json(ApiResponse::ok(creds)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn update_credential(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<UpdateCredentialRequest>,
) -> Json<ApiResponse<bool>> {
    match state
        .db
        .update_credential_name(&id, &payload.user_name, &payload.user_display_name)
    {
        Ok(ok) => {
            state.db.log_auth(
                Some(&id),
                "CMS",
                "CredentialUpdate",
                "SUCCESS",
                "CMS",
                Some(&format!("Update credential name: {}", payload.user_name)),
            );
            Json(ApiResponse::ok(ok))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn delete_credential(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<ApiResponse<bool>> {
    match state.db.delete_credential(&id) {
        Ok(ok) => {
            state.db.log_auth(
                Some(&id),
                "CMS",
                "CredentialDelete",
                "SUCCESS",
                "CMS",
                Some("Delete credential from store"),
            );
            Json(ApiResponse::ok(ok))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn get_credential_logs(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<ApiResponse<Vec<crate::db::AuthLogRow>>> {
    match state.db.get_auth_logs(Some(&id), 100) {
        Ok(logs) => Json(ApiResponse::ok(logs)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn list_auth_logs(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<crate::db::AuthLogRow>>> {
    match state.db.get_auth_logs(None, 200) {
        Ok(logs) => Json(ApiResponse::ok(logs)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn list_debug_logs(
    State(state): State<AppState>,
) -> Json<ApiResponse<Vec<crate::db::DebugLogRow>>> {
    match state.db.get_debug_logs(200) {
        Ok(logs) => Json(ApiResponse::ok(logs)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

#[derive(Serialize)]
pub struct CleanLogsResult {
    pub auth_logs_deleted: usize,
    pub debug_logs_deleted: usize,
}

async fn clear_auth_logs(State(state): State<AppState>) -> Json<ApiResponse<usize>> {
    match state.db.clear_auth_logs() {
        Ok(count) => Json(ApiResponse::ok(count)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn clear_debug_logs(State(state): State<AppState>) -> Json<ApiResponse<usize>> {
    match state.db.clear_debug_logs() {
        Ok(count) => Json(ApiResponse::ok(count)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn clean_all_logs(State(state): State<AppState>) -> Json<ApiResponse<CleanLogsResult>> {
    match state.db.clear_all_logs() {
        Ok((auth, debug)) => {
            let daemon_log_path = std::env::temp_dir().join("vrtfido.log");
            if daemon_log_path.exists() {
                let _ = std::fs::write(&daemon_log_path, "");
            }
            Json(ApiResponse::ok(CleanLogsResult {
                auth_logs_deleted: auth,
                debug_logs_deleted: debug,
            }))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

#[derive(Serialize)]
pub struct SecurityView {
    pub settings: crate::db::SecuritySettings,
    pub fingerprints: Vec<crate::db::FingerprintRow>,
}

async fn get_security(State(state): State<AppState>) -> Json<ApiResponse<SecurityView>> {
    let settings = match state.db.get_security_settings(state.unlimited_fps) {
        Ok(s) => s,
        Err(e) => return Json(ApiResponse::err(e.to_string())),
    };
    let fps = state.db.get_fingerprints().unwrap_or_default();
    Json(ApiResponse::ok(SecurityView {
        settings,
        fingerprints: fps,
    }))
}

async fn set_pin(
    State(state): State<AppState>,
    Json(payload): Json<SetPinRequest>,
) -> Json<ApiResponse<bool>> {
    let res = if let Some(old) = payload.old_pin {
        state.security.change_pin(&old, &payload.pin)
    } else {
        state.security.set_pin(&payload.pin)
    };

    match res {
        Ok(_) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn remove_pin(
    State(state): State<AppState>,
    Json(payload): Json<RemovePinRequest>,
) -> Json<ApiResponse<bool>> {
    match state.security.remove_pin(&payload.current_pin) {
        Ok(_) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn start_enroll_fingerprint(
    State(state): State<AppState>,
    Json(payload): Json<AddFingerprintRequest>,
) -> Json<ApiResponse<bool>> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Json(ApiResponse::err("Fingerprint label cannot be empty"));
    }
    // Answer with the real reason (sensor unplugged, slot limit, busy) so the modal cannot sit
    // on "connecting" forever while a background task waits for a sensor that is not there.
    if let Err(e) = state.security.can_enroll_fingerprint() {
        return Json(ApiResponse::err(e));
    }
    let sec = state.security.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = sec.enroll_fingerprint(&name) {
            // The 6-stage scan reports its own failure through the enroll progress the modal
            // polls; this line keeps the daemon log complete for a failed attempt.
            eprintln!("[CMS] Fingerprint enrollment failed: {}", e);
        }
    });
    Json(ApiResponse::ok(true))
}

async fn get_enroll_status(
    State(state): State<AppState>,
) -> Json<ApiResponse<crate::sensor::EnrollProgress>> {
    let p = state.security.sensor().get_enroll_progress();
    Json(ApiResponse::ok(p))
}

async fn cancel_enroll(State(state): State<AppState>) -> Json<ApiResponse<bool>> {
    state.security.sensor().cancel_current_op();
    Json(ApiResponse::ok(true))
}

async fn add_fingerprint(
    State(state): State<AppState>,
    Json(payload): Json<AddFingerprintRequest>,
) -> Json<ApiResponse<crate::db::FingerprintRow>> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Json(ApiResponse::err("Fingerprint label cannot be empty"));
    }
    let sec = state.security.clone();
    let res = tokio::task::spawn_blocking(move || sec.enroll_fingerprint(&name)).await;
    match res {
        Ok(Ok(row)) => Json(ApiResponse::ok(row)),
        Ok(Err(e)) => Json(ApiResponse::err(e)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn delete_fingerprint(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Json<ApiResponse<bool>> {
    match state.security.delete_fingerprint(id) {
        Ok(ok) => Json(ApiResponse::ok(ok)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn get_pending_verify(
    State(state): State<AppState>,
) -> Json<ApiResponse<Option<crate::security::PendingPrompt>>> {
    let p = state.security.get_pending_prompt();
    Json(ApiResponse::ok(p))
}

async fn approve_verify(
    State(state): State<AppState>,
    Json(payload): Json<ApproveVerifyRequest>,
) -> Json<ApiResponse<bool>> {
    match state.security.approve_pending(
        payload.request_id,
        &payload.method,
        payload.pin.as_deref(),
        payload.credential_id,
        payload.remember,
    ) {
        Ok(_) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

/// Live state of the modal's "Remember" checkbox. The USB sensor runs its own approval path in a
/// background thread, so the choice has to reach the engine before the finger is placed.
async fn set_remember(
    State(state): State<AppState>,
    Json(payload): Json<RememberRequest>,
) -> Json<ApiResponse<bool>> {
    state.security.set_remember_requested(payload.enabled);
    Json(ApiResponse::ok(payload.enabled))
}

async fn select_verify_account(
    State(state): State<AppState>,
    Json(payload): Json<SelectAccountRequest>,
) -> Json<ApiResponse<bool>> {
    match state
        .security
        .select_account(payload.request_id, &payload.credential_id)
    {
        Ok(_) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn reject_verify(
    State(state): State<AppState>,
    Json(payload): Json<RejectVerifyRequest>,
) -> Json<ApiResponse<bool>> {
    let reason = payload
        .reason
        .unwrap_or_else(|| "User rejected operation".into());
    match state.security.reject_pending(payload.request_id, &reason) {
        Ok(_) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

/// Supported UI languages; anything else is rejected so a bad client cannot brick the UI.
const SUPPORTED_LANGUAGES: [&str; 2] = ["en", "vi"];
const DEFAULT_LANGUAGE: &str = "en";
/// Port used when the app has no stored daemon configuration yet.
const DEFAULT_DAEMON_PORT: u16 = 10209;

#[derive(Deserialize, Default)]
pub struct DaemonSettingsUpdate {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub db_type: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub debug: Option<bool>,
    #[serde(default)]
    pub unlimited_fingerprints: Option<bool>,
    #[serde(default)]
    pub running: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct SettingsUpdate {
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub daemon: Option<DaemonSettingsUpdate>,
}

fn settings_map(db: &crate::db::Db) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    map.insert("language".to_string(), DEFAULT_LANGUAGE.to_string());
    map.insert("daemon.port".to_string(), DEFAULT_DAEMON_PORT.to_string());
    map.insert("daemon.debug".to_string(), "false".to_string());
    map.insert(
        "daemon.unlimited_fingerprints".to_string(),
        "false".to_string(),
    );
    map.insert("daemon.running".to_string(), "false".to_string());
    for (key, value) in db.get_app_settings().unwrap_or_default() {
        map.insert(key, value);
    }
    map
}

fn strip_internal_settings(map: &mut std::collections::BTreeMap<String, String>) {
    // Never expose raw TOTP secrets or API bearer token hashes/salts via generic settings.
    map.remove(crate::totp::APP_SETTING_TOTP_ACCOUNTS);
    map.remove(crate::security::SETTING_API_TOKEN_HASH);
    map.remove(crate::security::SETTING_API_TOKEN_SALT);
    map.remove(crate::security::SETTING_API_TOKEN_UPDATED_AT);
}

async fn get_settings(
    State(state): State<AppState>,
) -> Json<ApiResponse<std::collections::BTreeMap<String, String>>> {
    let stored = match state.db.get_app_settings() {
        Ok(values) => values,
        Err(e) => return Json(ApiResponse::err(e.to_string())),
    };
    let mut map = settings_map(&state.db);
    map.extend(stored);
    strip_internal_settings(&mut map);
    Json(ApiResponse::ok(map))
}

async fn list_totp_accounts(
    State(state): State<AppState>,
) -> Json<ApiResponse<crate::totp::TotpListResponse>> {
    match crate::totp::list_accounts(&state.db) {
        Ok(res) => Json(ApiResponse::ok(res)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn add_totp_account(
    State(state): State<AppState>,
    Json(payload): Json<crate::totp::AddTotpRequest>,
) -> Json<ApiResponse<crate::totp::TotpAccountView>> {
    match crate::totp::add_account(&state.db, payload) {
        Ok(account) => Json(ApiResponse::ok(account)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn delete_totp_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<ApiResponse<bool>> {
    match crate::totp::delete_account(&state.db, &id) {
        Ok(removed) => Json(ApiResponse::ok(removed)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn preview_totp_code(
    Json(payload): Json<crate::totp::PreviewOtpRequest>,
) -> Json<ApiResponse<crate::totp::PreviewOtpResponse>> {
    match crate::totp::preview_code(payload) {
        Ok(res) => Json(ApiResponse::ok(res)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn increment_totp_counter(
    State(state): State<AppState>,
    Path(id): Path<String>,
    payload: Option<Json<crate::totp::IncrementHotpRequest>>,
) -> Json<ApiResponse<crate::totp::TotpAccountView>> {
    let explicit = payload.and_then(|Json(p)| p.counter);
    match crate::totp::increment_account_counter(&state.db, &id, explicit) {
        Ok(account) => Json(ApiResponse::ok(account)),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn export_totp_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Json<ApiResponse<Option<crate::totp::TotpExportView>>> {
    match crate::totp::export_account(&state.db, &id) {
        Ok(Some(view)) => Json(ApiResponse::ok(Some(view))),
        Ok(None) => Json(ApiResponse::err("OTP account not found")),
        Err(e) => Json(ApiResponse::err(e)),
    }
}

async fn update_settings(
    State(state): State<AppState>,
    Json(payload): Json<SettingsUpdate>,
) -> Json<ApiResponse<std::collections::BTreeMap<String, String>>> {
    let mut writes: Vec<(&str, String)> = Vec::new();

    if let Some(language) = payload.language.as_deref() {
        let language = language.trim().to_lowercase();
        if !SUPPORTED_LANGUAGES.contains(&language.as_str()) {
            return Json(ApiResponse::err(format!(
                "Unsupported language '{language}', expected one of: {}",
                SUPPORTED_LANGUAGES.join(", ")
            )));
        }
        writes.push(("language", language));
    }

    if let Some(daemon) = payload.daemon.as_ref() {
        if let Some(host) = daemon.host.as_deref() {
            let host = host.trim();
            if host.is_empty() {
                return Json(ApiResponse::err("Daemon host must not be empty"));
            }
            writes.push(("daemon.host", host.to_string()));
        }
        if let Some(port) = daemon.port {
            if port == 0 {
                return Json(ApiResponse::err("Daemon port must be between 1 and 65535"));
            }
            writes.push(("daemon.port", port.to_string()));
        }
        if let Some(database) = daemon.database.as_deref() {
            let database = database.trim();
            if database.is_empty() {
                return Json(ApiResponse::err("Daemon database must not be empty"));
            }
            writes.push(("daemon.database", database.to_string()));
        }
        if let Some(db_type) = daemon.db_type.as_deref() {
            writes.push(("daemon.db_type", db_type.trim().to_string()));
        }
        if let Some(auth_token) = daemon.auth_token.as_deref() {
            writes.push(("daemon.auth_token", auth_token.trim().to_string()));
        }
        if let Some(debug) = daemon.debug {
            writes.push(("daemon.debug", debug.to_string()));
        }
        if let Some(unlimited) = daemon.unlimited_fingerprints {
            writes.push(("daemon.unlimited_fingerprints", unlimited.to_string()));
        }
        if let Some(running) = daemon.running {
            writes.push(("daemon.running", running.to_string()));
        }
    }

    for (key, value) in writes {
        if let Err(e) = state.db.set_app_setting(key, &value) {
            return Json(ApiResponse::err(e.to_string()));
        }
    }

    let mut map = settings_map(&state.db);
    map.extend(state.db.get_app_settings().unwrap_or_default());
    strip_internal_settings(&mut map);
    Json(ApiResponse::ok(map))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SetAutostartRequest {
    pub enabled: bool,
}

async fn get_autostart() -> Json<ApiResponse<bool>> {
    let enabled = crate::autostart::is_autostart_enabled();
    Json(ApiResponse::ok(enabled))
}

async fn set_autostart(
    Json(req): Json<SetAutostartRequest>,
) -> (StatusCode, Json<ApiResponse<bool>>) {
    match crate::autostart::set_autostart_enabled(req.enabled) {
        Ok(()) => (StatusCode::OK, Json(ApiResponse::ok(req.enabled))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::err(e.to_string())),
        ),
    }
}

fn build_aaguid_profiles_response(db: &crate::db::Db) -> AaguidProfilesResponse {
    // Restore the persisted selection before rendering Status.
    let active = match crate::passkey::try_load_active_profile_from_db(db) {
        Ok(Some(saved)) => {
            if saved != crate::passkey::active_aaguid_profile() {
                crate::passkey::set_aaguid_profile(saved);
            }
            saved
        }
        Ok(None) => crate::passkey::active_aaguid_profile(),
        Err(err) => {
            eprintln!("[AAGUID] {err}; keeping current profile");
            crate::passkey::active_aaguid_profile()
        }
    };
    let active_id = crate::passkey::aaguid_profile_id(active);
    let active_aaguid = crate::passkey::aaguid_string();
    let stored = crate::passkey::load_stored_profiles(db);

    let mut profiles = Vec::with_capacity(stored.len() + 2);
    profiles.push(AaguidProfileItem {
        id: "vrtfido".to_string(),
        name: "VrtFido".to_string(),
        aaguid: crate::passkey::project_aaguid_string(),
        builtin: true,
        active: active_id == "vrtfido",
    });

    for item in stored {
        let id = format!("custom:{}", item.uuid);
        let is_active = active_id == id;
        profiles.push(AaguidProfileItem {
            id,
            name: item.name,
            aaguid: item.uuid,
            builtin: false,
            active: is_active,
        });
    }

    if active_id != "vrtfido" && !profiles.iter().any(|p| p.id == active_id) {
        profiles.push(AaguidProfileItem {
            id: active_id.clone(),
            name: "CLI Custom".to_string(),
            aaguid: active_aaguid.clone(),
            builtin: false,
            active: true,
        });
    }

    AaguidProfilesResponse {
        active_id,
        active_aaguid,
        profiles,
    }
}

async fn list_aaguid_profiles(
    State(state): State<AppState>,
) -> Json<ApiResponse<AaguidProfilesResponse>> {
    Json(ApiResponse::ok(build_aaguid_profiles_response(&state.db)))
}

async fn add_aaguid_profile(
    State(state): State<AppState>,
    Json(payload): Json<AddAaguidProfileRequest>,
) -> Json<ApiResponse<AaguidProfilesResponse>> {
    let name = payload.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 60 {
        return Json(ApiResponse::err(
            "Profile name must be between 1 and 60 characters",
        ));
    }

    let uuid = payload.uuid.trim().to_lowercase();
    let profile_id = format!("custom:{uuid}");
    let parsed = match crate::passkey::AaguidProfile::parse(&profile_id) {
        Some(p) => p,
        None => {
            return Json(ApiResponse::err(
                "UUID must be a valid canonical UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)",
            ));
        }
    };

    let mut profiles = crate::passkey::load_stored_profiles(&state.db);
    if profiles.iter().any(|p| p.uuid == uuid) {
        return Json(ApiResponse::err("A profile with this UUID already exists"));
    }
    if profiles.len() >= crate::passkey::MAX_CUSTOM_AAGUID_PROFILES {
        return Json(ApiResponse::err(format!(
            "Maximum number of custom AAGUID profiles reached ({})",
            crate::passkey::MAX_CUSTOM_AAGUID_PROFILES
        )));
    }

    profiles.push(crate::passkey::StoredAaguidProfile {
        name: name.clone(),
        uuid: uuid.clone(),
    });
    if let Err(e) = crate::passkey::save_stored_profiles(&state.db, &profiles) {
        return Json(ApiResponse::err(e));
    }

    if payload.activate {
        if let Err(e) = state
            .db
            .set_app_setting(crate::passkey::SETTING_AAGUID_ACTIVE, &profile_id)
        {
            return Json(ApiResponse::err(e.to_string()));
        }
        crate::passkey::set_aaguid_profile(parsed);
    }

    state.db.log_debug(
        "INFO",
        "AAGUID",
        &format!(
            "Added custom AAGUID profile '{}' ({}){}",
            name,
            uuid,
            if payload.activate { " [activated]" } else { "" }
        ),
    );
    Json(ApiResponse::ok(build_aaguid_profiles_response(&state.db)))
}

async fn set_active_aaguid_profile(
    State(state): State<AppState>,
    Json(payload): Json<SetActiveAaguidProfileRequest>,
) -> Json<ApiResponse<AaguidProfilesResponse>> {
    let raw = payload.id.trim();
    let normalized = if raw == "vrtfido" {
        "vrtfido".to_string()
    } else if let Some(uuid) = raw.strip_prefix("custom:") {
        format!("custom:{}", uuid.trim().to_lowercase())
    } else {
        raw.to_string()
    };

    let parsed = match crate::passkey::AaguidProfile::parse(&normalized) {
        Some(p) => p,
        None => return Json(ApiResponse::err("Unsupported AAGUID profile")),
    };

    if normalized != "vrtfido" {
        let uuid = normalized.strip_prefix("custom:").unwrap_or("");
        let in_db = crate::passkey::load_stored_profiles(&state.db)
            .into_iter()
            .any(|p| p.uuid == uuid);
        let is_current = crate::passkey::aaguid_profile_id(crate::passkey::active_aaguid_profile())
            == normalized;
        if !in_db && !is_current {
            return Json(ApiResponse::err("AAGUID profile not found in database"));
        }
    }

    if let Err(e) = state
        .db
        .set_app_setting(crate::passkey::SETTING_AAGUID_ACTIVE, &normalized)
    {
        return Json(ApiResponse::err(e.to_string()));
    }
    crate::passkey::set_aaguid_profile(parsed);
    state.db.log_debug(
        "INFO",
        "AAGUID",
        &format!("Switched active AAGUID profile to {}", normalized),
    );
    Json(ApiResponse::ok(build_aaguid_profiles_response(&state.db)))
}

async fn delete_aaguid_profile(
    State(state): State<AppState>,
    Path(uuid): Path<String>,
) -> Json<ApiResponse<AaguidProfilesResponse>> {
    let uuid_norm = uuid
        .trim()
        .strip_prefix("custom:")
        .unwrap_or(uuid.trim())
        .to_lowercase();
    if uuid_norm == "vrtfido" {
        return Json(ApiResponse::err(
            "Built-in VrtFido profile cannot be deleted",
        ));
    }

    let mut profiles = crate::passkey::load_stored_profiles(&state.db);
    let before = profiles.len();
    profiles.retain(|p| p.uuid != uuid_norm);
    if profiles.len() == before {
        return Json(ApiResponse::err("AAGUID profile not found"));
    }

    if let Err(e) = crate::passkey::save_stored_profiles(&state.db, &profiles) {
        return Json(ApiResponse::err(e));
    }

    let target_id = format!("custom:{uuid_norm}");
    let active_in_mem =
        crate::passkey::aaguid_profile_id(crate::passkey::active_aaguid_profile()) == target_id;
    let active_in_db = state
        .db
        .get_app_setting(crate::passkey::SETTING_AAGUID_ACTIVE)
        .ok()
        .flatten()
        .as_deref()
        == Some(target_id.as_str());
    if active_in_mem || active_in_db {
        if let Err(e) = state
            .db
            .set_app_setting(crate::passkey::SETTING_AAGUID_ACTIVE, "vrtfido")
        {
            return Json(ApiResponse::err(e.to_string()));
        }
        crate::passkey::set_aaguid_profile(crate::passkey::AaguidProfile::Vrtfido);
    }

    state.db.log_debug(
        "INFO",
        "AAGUID",
        &format!("Deleted custom AAGUID profile {}", uuid_norm),
    );
    Json(ApiResponse::ok(build_aaguid_profiles_response(&state.db)))
}

async fn export_database(
    State(state): State<AppState>,
) -> Json<ApiResponse<crate::db::DatabaseExport>> {
    match state.db.export_data() {
        Ok(data) => Json(ApiResponse::ok(data)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

/// Body for the authenticated export endpoint. The CMS sends one of these after the user is
/// verified by PIN or by touching the USB fingerprint sensor (the sensor side is a blocking
/// 15-second wait that the Web CMS triggers from `Export → Touch sensor now`).
#[derive(serde::Deserialize)]
#[serde(tag = "method", rename_all = "UPPERCASE")]
enum ExportAuthRequest {
    PIN { pin: String },
    FINGERPRINT,
}

async fn export_database_auth(
    State(state): State<AppState>,
    Json(payload): Json<ExportAuthRequest>,
) -> Json<ApiResponse<crate::db::DatabaseExport>> {
    let sec = state.security.clone();
    let method = match &payload {
        ExportAuthRequest::PIN { .. } => "PIN",
        ExportAuthRequest::FINGERPRINT => "FINGERPRINT",
    };
    let auth_method_for_log = method.to_string();
    let verify_result = match payload {
        ExportAuthRequest::PIN { pin } => {
            let pin = pin.trim().to_string();
            if pin.len() != 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
                Err("PIN must be exactly 6 digits".to_string())
            } else {
                let sec = sec.clone();
                tokio::task::spawn_blocking(move || {
                    sec.verify_pin(&pin).map(|_| ()).map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|e| Err(format!("Auth task panicked: {e}")))
            }
        }
        ExportAuthRequest::FINGERPRINT => match state.db.get_fingerprints() {
            Ok(fps) if fps.is_empty() => Err("No fingerprints enrolled in the system".to_string()),
            Ok(fps) => {
                let slots: Vec<u32> = fps.iter().map(|f| f.slot_index).collect();
                let sec = sec.clone();
                tokio::task::spawn_blocking(move || sec.verify_fingerprint_blocking(&slots, 15))
                    .await
                    .unwrap_or_else(|e| Err(format!("Auth task panicked: {e}")))
            }
            Err(e) => Err(format!("Failed to read enrolled fingerprints: {e}")),
        },
    };

    if let Err(msg) = verify_result {
        state.db.log_auth(
            None,
            "CMS",
            "DatabaseExport",
            "FAILED",
            &auth_method_for_log,
            Some(&msg),
        );
        return Json(ApiResponse::err(msg));
    }

    match state.db.export_data() {
        Ok(data) => {
            state.db.log_auth(
                None,
                "CMS",
                "DatabaseExport",
                "SUCCESS",
                &auth_method_for_log,
                Some(&format!(
                    "Exported {} credentials, {} fingerprints",
                    data.credentials.len(),
                    data.fingerprints.len()
                )),
            );
            Json(ApiResponse::ok(data))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn import_database(
    State(state): State<AppState>,
    Json(payload): Json<crate::db::DatabaseExport>,
) -> Json<ApiResponse<crate::db::ImportStats>> {
    match state.db.import_data(&payload) {
        Ok(stats) => {
            state.db.log_auth(
                None,
                "CMS",
                "DatabaseImport",
                "SUCCESS",
                "NONE",
                Some(&format!(
                    "Imported {} credentials, {} fingerprints",
                    stats.credentials_imported, stats.fingerprints_imported
                )),
            );
            Json(ApiResponse::ok(stats))
        }
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn sync_database(State(state): State<AppState>) -> Json<ApiResponse<bool>> {
    match state.db.sync_now() {
        Ok(()) => Json(ApiResponse::ok(true)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

pub fn authenticator_enabled(db: &Db) -> bool {
    // Fail closed on database errors; missing setting defaults to enabled for upgrades.
    match db.get_app_setting("authenticator.enabled") {
        Ok(None) => true,
        Ok(Some(v)) => v != "false",
        Err(_) => false,
    }
}

#[derive(Serialize, Deserialize)]
struct AuthenticatorToggle {
    enabled: bool,
}

async fn get_authenticator(
    State(state): State<AppState>,
) -> Json<ApiResponse<AuthenticatorToggle>> {
    Json(ApiResponse::ok(AuthenticatorToggle {
        enabled: authenticator_enabled(&state.db),
    }))
}

async fn set_authenticator(
    State(state): State<AppState>,
    Json(payload): Json<AuthenticatorToggle>,
) -> Json<ApiResponse<AuthenticatorToggle>> {
    match state.db.set_app_setting(
        "authenticator.enabled",
        if payload.enabled { "true" } else { "false" },
    ) {
        Ok(()) => Json(ApiResponse::ok(payload)),
        Err(e) => Json(ApiResponse::err(e.to_string())),
    }
}

async fn passkey_candidates(
    State(state): State<AppState>,
    Json(payload): Json<crate::passkey::CandidatesRequest>,
) -> Json<ApiResponse<Vec<crate::passkey::CandidateItem>>> {
    if !authenticator_enabled(&state.db) {
        return Json(ApiResponse::ok(Vec::new()));
    }
    let items = crate::passkey::get_candidates(&state.db, &payload);
    Json(ApiResponse::ok(items))
}

async fn passkey_create(
    State(state): State<AppState>,
    Json(payload): Json<crate::passkey::PasskeyCreateRequest>,
) -> Json<ApiResponse<crate::passkey::PasskeyCreateResponseData>> {
    if !authenticator_enabled(&state.db) {
        return Json(ApiResponse::err("VrtFido authenticator is disabled"));
    }
    match crate::passkey::create_passkey(&state.db, &state.security, payload).await {
        Ok(res) => Json(ApiResponse::ok(res)),
        Err(err) => Json(ApiResponse::err(err)),
    }
}

async fn passkey_get(
    State(state): State<AppState>,
    Json(payload): Json<crate::passkey::PasskeyGetRequest>,
) -> Json<ApiResponse<crate::passkey::PasskeyGetResponseData>> {
    if !authenticator_enabled(&state.db) {
        return Json(ApiResponse::err("VrtFido authenticator is disabled"));
    }
    match crate::passkey::get_passkey(&state.db, &state.security, payload).await {
        Ok(res) => Json(ApiResponse::ok(res)),
        Err(err) => Json(ApiResponse::err(err)),
    }
}

async fn index_html() -> Html<&'static str> {
    Html(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VrtFido - Virtual FIDO2 & Passkey Manager</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg">
    <link rel="icon" type="image/x-icon" href="/favicon.ico">
    <link rel="apple-touch-icon" href="/icon-192.png">
    <style>
        :root {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #182234;
            --bg-hover: #334155;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --accent: #38bdf8;
            --accent-hover: #0ea5e9;
            --accent-glow: rgba(56, 189, 248, 0.2);
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --border: #334155;
            --radius: 10px;
            --gap: 1rem;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; }
        html { -webkit-text-size-adjust: 100%; }
        body { background-color: var(--bg-primary); color: var(--text-main); min-height: 100vh; display: flex; flex-direction: column; overflow-x: hidden; }
        img, svg, table { max-width: 100%; }

        /* ---------- Header ---------- */
        header { background: var(--bg-secondary); border-bottom: 1px solid var(--border); padding: 0.85rem 1.5rem; display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; position: sticky; top: 0; z-index: 50; }
        .logo { display: flex; align-items: center; gap: 0.75rem; font-size: 1.2rem; font-weight: 700; color: var(--accent); min-width: 0; }
        .logo-mark { width: 1.9rem; height: 1.9rem; border-radius: 0.5rem; flex: 0 0 auto; display: block; }
        .logo span:last-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .status-group { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; justify-content: flex-end; }
        .badge-status { display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.3rem 0.75rem; border-radius: 9999px; font-size: 0.8rem; font-weight: 600; white-space: nowrap; }
        .badge-online { background: rgba(16, 185, 129, 0.15); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.3); }
        .badge-offline { background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.3); }
        .badge-debug { background: rgba(245, 158, 11, 0.15); color: var(--warning); border: 1px solid rgba(245, 158, 11, 0.3); }
        .auth-switch-control { display: inline-flex; align-items: center; gap: 0.55rem; padding: 0.4rem 0.75rem; min-height: 40px; border-radius: 10px; background: var(--bg-primary); border: 1px solid var(--border); color: var(--text-main); font-family: inherit; font-size: 0.82rem; font-weight: 600; cursor: pointer; white-space: nowrap; transition: border-color 0.15s, background-color 0.15s, opacity 0.15s; }
        .auth-switch-control:hover:not(:disabled) { border-color: var(--accent); background: rgba(56, 189, 248, 0.08); }
        .auth-switch-control:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
        .auth-switch-control:disabled { opacity: 0.6; cursor: wait; }
        .auth-switch-track { position: relative; width: 38px; height: 22px; border-radius: 9999px; background: #475569; transition: background-color 0.2s; flex: 0 0 auto; box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.35); }
        .auth-switch-control.is-on .auth-switch-track { background: var(--success); }
        .auth-switch-control.is-off .auth-switch-track { background: #64748b; }
        .auth-switch-thumb { position: absolute; top: 3px; left: 3px; width: 16px; height: 16px; border-radius: 50%; background: #ffffff; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4); transition: transform 0.2s; }
        .auth-switch-control.is-on .auth-switch-thumb { transform: translateX(16px); }
        .auth-switch-state { min-width: 2.1rem; text-align: left; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; }
        .auth-switch-control.is-on .auth-switch-state { color: var(--success); }
        .auth-switch-control.is-off .auth-switch-state { color: var(--danger); }

        .lang-toggle { display: inline-flex; align-items: center; background: var(--bg-primary); border: 1px solid var(--border); border-radius: 9999px; padding: 2px; }
        .lang-btn { background: none; border: none; color: var(--text-muted); font-size: 0.75rem; font-weight: 700; letter-spacing: 0.05em; padding: 0.25rem 0.7rem; border-radius: 9999px; cursor: pointer; transition: background-color 0.15s, color 0.15s; min-height: 28px; }
        .lang-btn:hover { color: var(--text-main); }
        .lang-btn.active { background: var(--accent); color: #020617; }
        .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: 0 0 auto; }

        .container { max-width: 1280px; width: 100%; margin: 0 auto; padding: 1.75rem 1.5rem 3rem; flex: 1; }

        /* ---------- Security warning ---------- */
        /* Deliberately loud and never dismissible: this dashboard hands out every stored account,
             and the daemon ships without authentication, so the warning is part of the UI. */
        .security-warning { display: flex; gap: 0.6rem; align-items: flex-start; background: rgba(239, 68, 68, 0.15); border: 1px solid var(--danger); border-radius: var(--radius); padding: 0.85rem 1rem; margin-bottom: 1.5rem; color: #fecaca; font-size: 0.85rem; font-weight: 600; line-height: 1.5; }
        .security-warning.compact { margin: 0.5rem 0 1rem 0; font-size: 0.78rem; font-weight: 500; padding: 0.6rem 0.75rem; }

        /* ---------- Tabs ---------- */
        .tabs { display: flex; gap: 0.5rem; border-bottom: 1px solid var(--border); margin-bottom: 1.75rem; overflow-x: auto; scrollbar-width: none; }
        .tabs::-webkit-scrollbar { display: none; }
        .tab-btn { background: none; border: none; color: var(--text-muted); padding: 0.75rem 1.25rem; font-size: 0.95rem; font-weight: 600; cursor: pointer; border-bottom: 2px solid transparent; transition: color 0.2s, border-color 0.2s; display: flex; align-items: center; gap: 0.5rem; white-space: nowrap; flex: 0 0 auto; }
        .tab-btn:hover { color: var(--text-main); }
        .tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }

        .tab-content { display: none; }
        .tab-content.active { display: block; }

        /* ---------- Cards ---------- */
        .card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.5rem; margin-bottom: 1.5rem; }
        .card-header { display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; margin-bottom: 1rem; flex-wrap: wrap; }
        .card-title { font-size: 1.1rem; font-weight: 600; display: flex; align-items: center; gap: 0.5rem; min-width: 0; }
        .card-subtitle { font-size: 0.85rem; color: var(--text-muted); margin-bottom: 1rem; }

        /* ---------- Action bars ---------- */
        .action-bar, .form-actions { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; }
        .input-row { display: flex; gap: 0.5rem; align-items: stretch; flex-wrap: wrap; }
        .input-row .form-control { flex: 1 1 12rem; min-width: 0; }
        .search-input { flex: 1 1 16rem; max-width: 22rem; min-width: 0; }
        /* The search box and Refresh share the header row; the action bar claims the space the
           title leaves over so the input grows to 22rem instead of wrapping above the button. */
        #tab-creds .card-header .action-bar { flex: 1 1 auto; justify-content: flex-end; }

        /* ---------- Tables ---------- */
        .table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
        .table-wrap.scroll-y { max-height: 400px; overflow-y: auto; }
        /* Fixed layout plus per-column budgets keeps long domains, usernames and log messages
           inside the card instead of stretching the table; the value itself is clipped with an
           ellipsis by .cell-value and the full text is exposed through a title tooltip. */
        table { width: 100%; border-collapse: collapse; text-align: left; font-size: 0.9rem; table-layout: fixed; }
        th { padding: 0.75rem 1rem; color: var(--text-muted); font-weight: 600; border-bottom: 1px solid var(--border); background: var(--bg-secondary); white-space: nowrap; position: sticky; top: 0; z-index: 1; overflow: hidden; text-overflow: ellipsis; }
        td { padding: 0.85rem 1rem; border-bottom: 1px solid rgba(51, 65, 85, 0.5); vertical-align: middle; }
        tbody tr:last-child td { border-bottom: none; }
        tr:hover td { background: rgba(51, 65, 85, 0.2); }
        .cell-value { display: block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .actions-cell { white-space: normal; }
        .actions-cell .btn + .btn { margin-left: 0.4rem; }
        .empty-row td { text-align: center; color: var(--text-muted); padding: 2rem 1rem; }

        /* Column budgets. These percentages are only the pre-JS fallback: sizeTableColumns()
           measures the rigid columns (timestamps, badges, buttons) and hands the remaining width
           to the columns marked .col-flex, so long domains, usernames and log messages are the
           only values that ever get clipped. */
        .table-creds th:nth-child(1) { width: 16%; }
        .table-creds th:nth-child(2) { width: 11%; }
        .table-creds th:nth-child(3) { width: 11%; }
        .table-creds th:nth-child(4) { width: 12%; }
        .table-creds th:nth-child(5) { width: 15%; }
        .table-creds th:nth-child(6) { width: 15%; }
        .table-creds th:nth-child(7) { width: 20%; }
        .table-fp th:nth-child(1) { width: 18%; }
        .table-fp th:nth-child(2) { width: 21%; }
        .table-fp th:nth-child(3) { width: 34%; }
        .table-fp th:nth-child(4) { width: 27%; }
        .table-logs th:nth-child(1) { width: 18%; }
        .table-logs th:nth-child(2) { width: 19%; }
        .table-logs th:nth-child(3) { width: 14%; }
        .table-logs th:nth-child(4) { width: 13%; }
        .table-logs th:nth-child(5) { width: 14%; }
        .table-logs th:nth-child(6) { width: 22%; }
        .table-debug th:nth-child(1) { width: 18%; }
        .table-debug th:nth-child(2) { width: 13%; }
        .table-debug th:nth-child(3) { width: 21%; }
        .table-debug th:nth-child(4) { width: 48%; }
        .table-profiles th:nth-child(1) { width: 22%; }
        .table-profiles th:nth-child(2) { width: 38%; }
        .table-profiles th:nth-child(3) { width: 14%; }
        .table-profiles th:nth-child(4) { width: 26%; }
        .mono-code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.85em; }

        /* ---------- Buttons ---------- */
        .btn { padding: 0.55rem 1rem; border-radius: 8px; font-weight: 600; font-size: 0.85rem; cursor: pointer; border: 1px solid transparent; transition: background-color 0.15s, color 0.15s, border-color 0.15s; display: inline-flex; align-items: center; justify-content: center; gap: 0.4rem; min-height: 40px; line-height: 1.1; }
        .btn-primary { background: var(--accent); color: #020617; }
        .btn-primary:hover { background: var(--accent-hover); }
        .btn-danger { background: rgba(239, 68, 68, 0.15); color: var(--danger); border-color: rgba(239, 68, 68, 0.3); }
        .btn-danger:hover { background: var(--danger); color: white; }
        .btn-secondary { background: var(--bg-hover); color: var(--text-main); }
        .btn-secondary:hover { background: #475569; }
        .btn-sm { padding: 0.4rem 0.7rem; font-size: 0.8rem; min-height: 34px; }

        /* ---------- Forms ---------- */
        .form-group { margin-bottom: 1rem; }
        .form-label { display: block; font-size: 0.85rem; font-weight: 600; margin-bottom: 0.35rem; color: var(--text-muted); }
        .form-control { width: 100%; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 0.6rem 0.85rem; color: var(--text-main); font-size: 0.9rem; outline: none; min-height: 40px; }
        .form-control:focus { border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-glow); }
        .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(20rem, 1fr)); gap: 1.5rem; }
        .future-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr)); gap: 1rem; }
        .future-item { background: var(--bg-secondary); padding: 1rem; border-radius: 8px; border: 1px dashed var(--border); }
        .future-item .ico { font-size: 1.5rem; margin-bottom: 0.5rem; }
        .future-item .name { font-weight: 600; }
        .future-item .meta { font-size: 0.75rem; color: var(--accent); margin-top: 0.25rem; }

        /* ---------- Modals ---------- */
        .modal-overlay { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.85); backdrop-filter: blur(8px); display: none; justify-content: center; align-items: center; z-index: 100; padding: 1rem; animation: fadeIn 0.2s; }
        .modal-box { background: var(--bg-card); border: 2px solid var(--accent); border-radius: 12px; width: 100%; max-width: 500px; max-height: 90vh; overflow-y: auto; padding: 1.75rem; box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5), 0 0 50px var(--accent-glow); text-align: center; }
        .modal-icon { font-size: 3rem; margin-bottom: 1rem; }
        .modal-logo { width: 3rem; height: 3rem; border-radius: 0.75rem; display: block; margin: 0 auto; }
        .modal-title { font-size: 1.3rem; font-weight: 700; margin-bottom: 0.5rem; color: var(--accent); }
        .modal-rp { font-size: 1.05rem; font-weight: 600; color: var(--text-main); background: var(--bg-secondary); padding: 0.5rem 1rem; border-radius: 8px; display: inline-block; margin: 0.75rem 0; word-break: break-word; }
        .modal-box.modal-wide { max-width: 620px; }
        .modal-sep { border-top: 1px solid var(--border); margin-top: 1.25rem; padding-top: 1.25rem; }
        /* Action row for modals: buttons share a single line while each label still has room, and the
           row wraps instead of squashing a label once the viewport (or the box) gets narrow. */
        .modal-actions { display: flex; flex-wrap: wrap; gap: 0.6rem; }
        .modal-actions .btn { flex: 1 1 10rem; padding-left: 0.9rem; padding-right: 0.9rem; }
        /* Opt-in checkbox that spans the whole row: the text is the click target, not just the box. */
        .remember-row { display: flex; align-items: flex-start; gap: 0.55rem; margin-top: 1.1rem; padding: 0.6rem 0.75rem; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; font-size: 0.78rem; line-height: 1.35; color: var(--text-muted); text-align: left; cursor: pointer; }
        .remember-row:hover { border-color: var(--accent); }
        .remember-row input { flex: 0 0 auto; width: 1rem; height: 1rem; margin: 0.1rem 0 0 0; accent-color: var(--accent); cursor: pointer; }
        .remember-row span { flex: 1 1 auto; }

        .tag-op { display: inline-block; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
        .tag-make { background: rgba(56, 189, 248, 0.15); color: var(--accent); }
        .tag-get { background: rgba(16, 185, 129, 0.15); color: var(--success); }
        .tag-status-success { color: var(--success); font-weight: 600; }
        .tag-status-rejected { color: var(--danger); font-weight: 600; }

        @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }

        /* ---------- Desktop / mobile split ----------
           Layout is chosen from the viewport width, never from the user agent, so resizing a
           window, rotating a phone or using a tablet all behave consistently. */
        .totp-grid { margin-bottom: 1.5rem; }
        .totp-grid > .card,
        .totp-saved-card { margin-bottom: 0; }
        .totp-search-row { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.85rem; flex: 0 0 auto; }
        .totp-search-row .form-control { flex: 1 1 auto; min-width: 0; }
        .totp-search-count { font-size: 0.78rem; font-weight: 600; color: var(--text-muted); white-space: nowrap; padding: 0.2rem 0.55rem; border-radius: 9999px; background: var(--bg-secondary); border: 1px solid var(--border); }
        .totp-list {
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
            overflow-y: auto;
            padding: 0.1rem 0.35rem 0.1rem 0;
            scrollbar-width: thin;
            scrollbar-color: var(--bg-hover) transparent;
            overscroll-behavior: contain;
        }
        .totp-list::-webkit-scrollbar { width: 6px; }
        .totp-list::-webkit-scrollbar-track { background: rgba(15, 23, 42, 0.35); border-radius: 9999px; }
        .totp-list::-webkit-scrollbar-thumb { background: var(--bg-hover); border-radius: 9999px; }
        .totp-list::-webkit-scrollbar-thumb:hover { background: var(--accent); }
        .totp-item {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 0.85rem 1rem;
            display: flex;
            flex-direction: column;
            gap: 0.5rem;
            flex: 0 0 auto;
        }
        .totp-item-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; }
        .totp-issuer { font-weight: 700; font-size: 0.95rem; color: var(--text-main); }
        .totp-account { font-size: 0.82rem; color: var(--text-muted); word-break: break-all; }
        .totp-code-row { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap; }
        .totp-code {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 1.65rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: var(--accent);
        }
        .totp-meta { display: flex; align-items: center; gap: 0.5rem; font-size: 0.8rem; color: var(--text-muted); }
        .totp-progress-track { background: rgba(51, 65, 85, 0.55); border-radius: 9999px; height: 5px; width: 100%; overflow: hidden; }
        .totp-progress-fill { background: var(--accent); height: 100%; transition: width 0.35s linear; }
        .totp-progress-fill.expiring { background: var(--danger); }
        .otp-type-badge {
            font-size: 0.68rem;
            font-weight: 700;
            text-transform: uppercase;
            padding: 0.12rem 0.4rem;
            border-radius: 4px;
            background: rgba(56, 189, 248, 0.15);
            color: var(--accent);
            margin-left: 0.35rem;
            vertical-align: middle;
        }
        .otp-type-badge.hotp { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
        .otp-tools-row { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
        .otp-mode-group { display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem; }
        .otp-mode-option {
            display: flex;
            align-items: center;
            gap: 0.45rem;
            padding: 0.5rem 0.7rem;
            border: 1px solid var(--border);
            border-radius: 8px;
            background: var(--bg-secondary);
            cursor: pointer;
            font-size: 0.85rem;
            color: var(--text-main);
        }
        .otp-mode-option.active { border-color: var(--accent); background: rgba(56, 189, 248, 0.1); }
        .otp-mode-option input { accent-color: var(--accent); margin: 0; }
        .otp-qr-preview {
            margin-top: 0.6rem;
            max-width: 140px;
            max-height: 140px;
            border-radius: 8px;
            border: 1px solid var(--border);
            background: #fff;
            padding: 4px;
            display: block;
        }
        .otp-camera-wrap {
            margin-top: 0.6rem;
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
            background: #000;
            position: relative;
        }
        .otp-camera-wrap video { width: 100%; max-height: 220px; display: block; object-fit: cover; }
        .otp-camera-hint {
            font-size: 0.75rem;
            color: var(--text-muted);
            padding: 0.35rem 0.6rem;
            text-align: center;
            background: var(--bg-secondary);
        }
        .otp-preview-box {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            padding: 0.65rem 0.85rem;
            border: 1px solid var(--border);
            border-radius: 8px;
            background: var(--bg-secondary);
            margin-bottom: 0.65rem;
            flex-wrap: wrap;
        }
        .otp-extracted-key {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.85rem;
            color: var(--text-main);
            word-break: break-all;
        }
        .otp-divider { border-top: 1px solid var(--border); margin: 1rem 0; }
        .otp-sub-title { font-size: 0.88rem; font-weight: 700; color: var(--text-main); margin-bottom: 0.25rem; }
        .otp-params-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.6rem; }
        .otp-error-text { font-size: 0.82rem; color: var(--danger); margin: 0.35rem 0 0; }
        .otp-tag-box {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
            min-height: 2.6rem;
            padding: 0.55rem;
            border: 1px dashed var(--border);
            border-radius: 8px;
            background: var(--bg-secondary);
            margin: 0.5rem 0 0.75rem;
            align-items: center;
        }
        .otp-tag-chip {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.25rem 0.55rem;
            border-radius: 999px;
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.35);
            color: var(--text-main);
            font-size: 0.8rem;
            cursor: grab;
            user-select: none;
            max-width: 100%;
            word-break: break-all;
        }
        .otp-tag-chip.dragging { opacity: 0.45; }
        .otp-tag-remove {
            background: transparent;
            border: none;
            color: var(--text-muted);
            cursor: pointer;
            font-weight: 700;
            padding: 0 0.15rem;
            line-height: 1;
        }
        .otp-tag-remove:hover { color: var(--danger); }
        .otp-details {
            margin-top: 1rem;
            border: 1px solid var(--border);
            border-radius: 8px;
            background: rgba(15, 23, 42, 0.35);
            padding: 0.65rem 0.85rem;
        }
        .otp-details summary {
            cursor: pointer;
            font-weight: 600;
            font-size: 0.88rem;
            color: var(--text-main);
            list-style-position: inside;
        }
        .otp-details[open] summary { margin-bottom: 0.75rem; }
        .otp-section-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.5rem;
            flex-wrap: wrap;
            margin-bottom: 0.35rem;
        }
        .visually-hidden {
            position: absolute;
            width: 1px;
            height: 1px;
            padding: 0;
            margin: -1px;
            overflow: hidden;
            clip: rect(0, 0, 0, 0);
            white-space: nowrap;
            border: 0;
        }
        @media (max-width: 560px) {
            .otp-params-grid { grid-template-columns: 1fr 1fr; }
        }

        @media (min-width: 861px) {
            .mobile-only { display: none !important; }
            .totp-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .totp-saved-col { position: relative; min-height: 0; }
            .totp-saved-card {
                position: absolute;
                inset: 0;
                display: flex;
                flex-direction: column;
                overflow: hidden;
            }
            .totp-saved-card .card-header,
            .totp-saved-card .card-subtitle { flex: 0 0 auto; }
            .totp-saved-card .totp-list {
                flex: 1 1 0;
                min-height: 0;
            }
        }

        @media (max-width: 860px) {
            .desktop-only { display: none !important; }
            .totp-grid { margin-bottom: 1rem; }
            .totp-list { max-height: min(55vh, 28rem); }

            header { padding: 0.75rem 1rem; }
            .logo { font-size: 1.05rem; }
            .container { padding: 1rem 0.85rem 2.5rem; }
            .card { padding: 1.1rem 1rem; margin-bottom: 1rem; border-radius: 12px; }
            .card-header { align-items: flex-start; }
            .card-title { font-size: 1rem; }
            .grid-2 { grid-template-columns: 1fr; gap: 1rem; }
            .tabs { margin-bottom: 1.25rem; }

            /* Full-width actions read better than a cramped inline row on a phone. */
            .action-bar { width: 100%; }
            .action-bar .btn { flex: 1 1 auto; }
            .action-bar .search-input { flex: 1 1 100%; max-width: none; }
            .form-actions .btn, .input-row .btn { flex: 1 1 100%; }
            .modal-box { padding: 1.25rem 1rem; }
            /* Tablet / small window: the three actions still fit one line, so only shrink the basis. */
            .modal-actions .btn { flex: 1 1 8.5rem; }

            /* Tables become stacked cards; labels come from data-label, set by decorateTables(). */
            .table-wrap, .table-wrap.scroll-y { overflow: visible; max-height: none; }
            table { display: block; font-size: 0.88rem; }
            table thead { display: none; }
            table tbody { display: block; }
            table tr { display: block; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 0.75rem; padding: 0.25rem 0.25rem; }
            table tr:hover td { background: transparent; }
            table td { display: flex; align-items: flex-start; justify-content: space-between; gap: 0.85rem; border-bottom: 1px dashed rgba(51, 65, 85, 0.6); padding: 0.55rem 0.7rem; text-align: right; min-width: 0; }
            table tr td:last-child { border-bottom: none; }
            table td::before { content: attr(data-label); color: var(--text-muted); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; text-align: left; flex: 0 0 40%; }
            table td:not([data-label])::before, table td[colspan]::before { content: none; }
            /* The value must be allowed to shrink below its content width for the ellipsis to work.
               On a phone there is no hover, so a value is wrapped instead of being clipped after a
               single line: three lines are shown at most, which keeps the card compact while still
               revealing most of a long domain, username or log message. */
            table td > .cell-value { flex: 1 1 auto; min-width: 0; white-space: normal; overflow-wrap: anywhere; display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 3; }
            table td[colspan] { display: block; text-align: center; }
            table td.empty-row-cell { display: block; }
            .actions-cell { white-space: normal; }
            .actions-cell .btn { flex: 1 1 auto; }
            .actions-cell .btn + .btn { margin-left: 0; }
            .actions-cell .btn:first-of-type { margin-left: auto; }
        }

        /* Phone: the three actions no longer share a line - one tap target per line,
           ordered PIN -> sensor -> reject. */
        @media (max-width: 560px) {
            .modal-actions .btn { flex: 1 1 100%; }
        }
    </style>
    <script src="/vendor/jsqr.js"></script>
    <script src="/vendor/qrcode.js"></script>
</head>
<body>

    <header>
        <div class="logo">
            <img class="logo-mark" src="/icon.svg" alt="VrtFido">
            <span>VrtFido - WebAuthn CMS</span>
        </div>
        <div class="status-group">
            <div id="uhidStatus" class="badge-status badge-offline desktop-only">
                <span class="dot"></span>
                <span id="uhidText">UHID Connecting...</span>
            </div>
            <div id="usbSensorStatus" class="badge-status badge-offline desktop-only">
                <span class="dot"></span>
                <span id="usbSensorText">USB Sensor 3274:8012</span>
            </div>
            <div id="unlimitedFpStatus" class="badge-status" style="background: rgba(168, 85, 247, 0.15); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.3); display: none;">
                ♾️ Fingerprints: Unlimited
            </div>
            <div id="debugStatus" class="badge-status badge-debug" style="display: none;" data-i18n="status.debug">
                CLI DEBUG ACTIVE
            </div>
            <button id="authenticatorToggleBtn" type="button" class="auth-switch-control is-on" role="switch" aria-checked="true" onclick="toggleAuthenticator()" title="Click to enable or disable the VrtFido authenticator without stopping the daemon">
                <span class="auth-switch-label" id="authenticatorToggleLabel" data-i18n="status.authLabel">Authenticator</span>
                <span class="auth-switch-track" aria-hidden="true">
                    <span class="auth-switch-thumb"></span>
                </span>
                <span class="auth-switch-state" id="authenticatorToggleText">ON</span>
            </button>
            <button class="btn btn-secondary" onclick="openExportModal()" data-i18n="btn.export" style="margin-right: 0.25rem;">
                📤 Export Database
            </button>
            <button id="lockTokenBtn" class="btn btn-secondary" onclick="lockWebSession()" data-i18n="btn.lock" style="display: none;">
                🔒 Lock
            </button>
            <div class="lang-toggle" role="group" aria-label="Language / Ngôn ngữ">
                <button class="lang-btn" data-lang="en" onclick="setLanguage('en')">EN</button>
                <button class="lang-btn" data-lang="vi" onclick="setLanguage('vi')">VI</button>
            </div>
        </div>
    </header>

    <div class="container">
        <!-- Security warning: for security professionals only. Never hidden, never dismissed. -->
        <div class="security-warning" role="alert" data-i18n="warn.security">⚠️ SECURITY WARNING — THIS APP IS FOR SECURITY PROFESSIONALS ONLY AND IS NOT FOR GENERAL USE. Using it or granting it permissions can get every account it stores stolen, permanently and unrecoverably. Delete it now and move to a trusted password manager. We accept no responsibility if your accounts are stolen.</div>

        <!-- Navigation -->
        <div class="tabs">
            <button class="tab-btn active" onclick="switchTab('tab-creds')"><span data-i18n="tab.creds">🔑 Passkey Credentials</span> (<span id="credCount">0</span>)</button>
            <button class="tab-btn" onclick="switchTab('tab-totp')"><span data-i18n="tab.totp">⏱️ Authenticator (TOTP)</span> (<span id="totpCount">0</span>)</button>
            <button class="tab-btn" onclick="switchTab('tab-security')"><span data-i18n="tab.security">🛡️ Security & Biometrics</span></button>
            <button class="tab-btn" onclick="switchTab('tab-logs')"><span data-i18n="tab.logs">📜 Audit Trail</span></button>
            <button class="tab-btn" onclick="switchTab('tab-debug')"><span data-i18n="tab.debug">🐞 Debug Logs</span></button>
            <button class="tab-btn" onclick="switchTab('tab-profiles')"><span data-i18n="tab.profiles">🪪 AAGUID Profiles</span></button>
        </div>

        <!-- TAB 1: CREDENTIALS -->
        <div id="tab-creds" class="tab-content active">
            <div class="card">
                <div class="card-header">
                    <div class="card-title" data-i18n="creds.title">Registered WebAuthn Credentials</div>
                    <div class="action-bar">
                        <input type="search" id="credSearchInput" class="form-control search-input" autocomplete="off"
                               placeholder="Search domain, username, display name" data-i18n-placeholder="creds.searchPh"
                               oninput="onCredSearch()">
                        <button class="btn btn-secondary btn-sm" onclick="loadCredentials(true)" data-i18n="btn.refresh">🔄 Refresh</button>
                    </div>
                </div>
                <div class="table-wrap">
                    <table class="table-creds">
                        <thead>
                            <tr>
                                <th class="col-flex" data-i18n="creds.h.rp">Relying Party (Domain)</th>
                                <th class="col-flex" data-i18n="creds.h.user">Username</th>
                                <th class="col-flex" data-i18n="creds.h.display">Display Name</th>
                                <th data-i18n="creds.h.signCount">Sign Count</th>
                                <th data-i18n="creds.h.created">Created At</th>
                                <th data-i18n="creds.h.lastUsed">Last Used</th>
                                <th data-i18n="creds.h.actions">Actions</th>
                            </tr>
                        </thead>
                        <tbody id="credTableBody">
                            <tr><td colspan="7" class="empty-row-cell" style="text-align: center; color: var(--text-muted);" data-i18n="common.loading">Loading data...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 2: SECURITY & BIOMETRICS -->
        <div id="tab-security" class="tab-content">
            <!-- API BEARER TOKEN PROTECTION -->
            <div class="card">
                <div class="card-header">
                    <div class="card-title" data-i18n="sec.apiToken.title">🔐 API Bearer Token</div>
                    <span id="apiTokenBadge" class="badge-status badge-offline" data-i18n="sec.apiToken.notConfigured">Not Configured</span>
                </div>
                <p class="card-subtitle" data-i18n="sec.apiToken.desc">
                    Require Authorization: Bearer &lt;token&gt; on API requests. Stored securely as a salted SHA-256 hash in the database.
                </p>
                <div class="form-group">
                    <label class="form-label" for="apiTokenInput" data-i18n="sec.apiToken.label">Bearer Token:</label>
                    <div class="input-row">
                        <input type="password" id="apiTokenInput" class="form-control mono-code" autocomplete="new-password" placeholder="Enter or generate a Bearer token" data-i18n-placeholder="sec.apiToken.placeholder">
                        <button type="button" class="btn btn-secondary" id="apiTokenToggleVis" onclick="toggleTokenInputVisibility('apiTokenInput', this)" title="Show / Hide">👁️</button>
                    </div>
                </div>
                <div id="apiTokenUpdatedAt" style="font-size: 0.78rem; color: var(--text-muted); margin-bottom: 0.75rem; display: none;"></div>
                <div class="form-actions">
                    <button type="button" class="btn btn-secondary" onclick="generateApiToken()" data-i18n="sec.apiToken.generate">🎲 Generate</button>
                    <button type="button" class="btn btn-secondary" onclick="copyApiToken(this)" data-i18n="sec.apiToken.copy">📋 Copy</button>
                    <button type="button" class="btn btn-primary" onclick="submitApiToken()" data-i18n="sec.apiToken.save">💾 Save Token</button>
                    <button type="button" class="btn btn-danger" id="removeApiTokenBtn" style="display: none;" onclick="removeApiToken()" data-i18n="sec.apiToken.remove">🗑️ Remove Token</button>
                </div>
            </div>

            <div class="grid-2 desktop-only">
                <!-- 6-Digit PIN -->
                <div class="card">
                    <div class="card-header">
                        <div class="card-title" data-i18n="sec.pin.title">🔢 Passkey PIN (6 Digits)</div>
                        <span id="pinBadge" class="badge-status badge-offline" data-i18n="sec.pin.notConfigured">Not Configured</span>
                    </div>
                    <p class="card-subtitle" data-i18n="sec.pin.desc">
                        A single 6-digit numeric PIN (0-9) used for rapid user verification when accessing websites.
                    </p>
                    <div id="pinFormArea">
                        <div class="form-group" id="oldPinGroup" style="display: none;">
                            <label class="form-label" data-i18n="sec.pin.current">Current PIN:</label>
                            <input type="password" maxlength="6" id="oldPinInput" class="form-control" placeholder="Current 6 digits" data-i18n-placeholder="sec.pin.currentPh">
                        </div>
                        <div class="form-group">
                            <label class="form-label" id="newPinLabel" data-i18n="sec.pin.new">Enter New 6-Digit PIN:</label>
                            <input type="password" maxlength="6" id="newPinInput" class="form-control" placeholder="6 digits (e.g. 123456)" data-i18n-placeholder="sec.pin.newPh">
                        </div>
                        <div class="form-actions">
                            <button class="btn btn-primary" onclick="submitPin()" data-i18n="sec.pin.save">💾 Save PIN</button>
                            <button class="btn btn-danger" id="removePinBtn" style="display: none;" onclick="removePin()" data-i18n="sec.pin.remove">🗑️ Remove PIN</button>
                        </div>
                    </div>
                </div>

                <!-- Fingerprint Biometrics (Max 10) -->
                <div class="card">
                    <div class="card-header">
                        <div class="card-title"><span data-i18n="sec.fp.title">🖐️ Fingerprint Management</span> (<span id="fpCount">0</span><span id="fpLimitText">/10</span>)</div>
                    </div>
                    <p class="card-subtitle" data-i18n="sec.fp.desc">
                        Enroll up to 10 fingerprints. Click add and touch the USB sensor 6 times when prompted.
                    </p>
                    <div class="form-group input-row">
                        <input type="text" id="fpNameInput" class="form-control" placeholder="Label (e.g. Right Index, Left Thumb...)" data-i18n-placeholder="sec.fp.labelPh">
                        <button class="btn btn-primary" id="addFpBtn" onclick="addFingerprint()" data-i18n="sec.fp.add">➕ Add Fingerprint</button>
                    </div>
                    <div class="table-wrap scroll-y">
                        <table class="table-fp">
                            <thead>
                                <tr>
                                    <th data-i18n="sec.fp.h.slot">Slot</th>
                                    <th class="col-flex" data-i18n="sec.fp.h.name">Fingerprint Name</th>
                                    <th data-i18n="sec.fp.h.enrolled">Enrolled At</th>
                                    <th data-i18n="sec.fp.h.action">Action</th>
                                </tr>
                            </thead>
                            <tbody id="fpTableBody"></tbody>
                        </table>
                    </div>
                </div>
            </div>

            <div class="card desktop-only">
                <div class="card-header">
                    <div class="card-title" data-i18n="sec.future.title">🚀 Extended Biometrics (Future Technologies)</div>
                </div>
                <div class="future-grid">
                    <div class="future-item">
                        <div class="ico">👤</div>
                        <div class="name" data-i18n="sec.future.face">Facial Recognition (Face ID)</div>
                        <div class="meta" data-i18n="sec.future.ready">[Module Ready]</div>
                    </div>
                    <div class="future-item">
                        <div class="ico">👁️</div>
                        <div class="name" data-i18n="sec.future.iris">Iris Scanner</div>
                        <div class="meta">[Module Ready]</div>
                    </div>
                    <div class="future-item">
                        <div class="ico">🎙️</div>
                        <div class="name" data-i18n="sec.future.voice">Voiceprint Biometrics</div>
                        <div class="meta">[Module Ready]</div>
                    </div>
                </div>
            </div>
        </div>

        <!-- TAB 3: AUDIT LOGS -->
        <div id="tab-logs" class="tab-content">
            <div class="card">
                <div class="card-header">
                    <div class="card-title" data-i18n="logs.title">📜 Operational Audit Trail</div>
                    <div class="action-bar">
                        <button class="btn btn-danger btn-sm" onclick="cleanAuditLogs()" data-i18n="btn.clearLogs">🗑️ Clear Logs</button>
                        <button class="btn btn-secondary btn-sm" onclick="cleanAllLogs()" data-i18n="btn.clearAll">🧹 Clear All</button>
                        <button class="btn btn-secondary btn-sm" onclick="loadAuditLogs(true)" data-i18n="btn.refresh">🔄 Refresh</button>
                    </div>
                </div>
                <div class="table-wrap">
                    <table class="table-logs">
                        <thead>
                            <tr>
                                <th data-i18n="logs.h.time">Timestamp</th>
                                <th class="col-flex" data-i18n="logs.h.rp">Relying Party</th>
                                <th data-i18n="logs.h.op">Operation</th>
                                <th data-i18n="logs.h.method">Method</th>
                                <th data-i18n="logs.h.status">Status</th>
                                <th class="col-flex" data-i18n="logs.h.details">Details</th>
                            </tr>
                        </thead>
                        <tbody id="auditTableBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 4: DEBUG LOGS -->
        <div id="tab-debug" class="tab-content">
            <div class="card">
                <div class="card-header">
                    <div class="card-title" data-i18n="debug.title">🐞 System Debug Logs & Errors</div>
                    <div class="action-bar">
                        <button class="btn btn-danger btn-sm" onclick="cleanDebugLogs()" data-i18n="btn.clearLogs">🗑️ Clear Logs</button>
                        <button class="btn btn-secondary btn-sm" onclick="cleanAllLogs()" data-i18n="btn.clearAll">🧹 Clear All</button>
                        <button class="btn btn-secondary btn-sm" onclick="loadDebugLogs(true)" data-i18n="btn.refresh">🔄 Refresh</button>
                    </div>
                </div>
                <div class="table-wrap scroll-y">
                    <table class="table-debug">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th data-i18n="debug.h.level">Level</th>
                                <th data-i18n="debug.h.component">Component</th>
                                <th class="col-flex" data-i18n="debug.h.message">Message</th>
                            </tr>
                        </thead>
                        <tbody id="debugTableBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 5: AAGUID PROFILES -->
        <div id="tab-profiles" class="tab-content">
            <div class="grid-2">
                <div class="card">
                    <div class="card-header">
                        <div class="card-title" data-i18n="aaguid.title">🪪 Authenticator Identity Profiles</div>
                        <div class="action-bar">
                            <span id="activeAaguidBadge" class="badge-status badge-online mono-code">--</span>
                            <button class="btn btn-secondary btn-sm" onclick="loadAaguidProfiles()" data-i18n="btn.refresh">🔄 Refresh</button>
                        </div>
                    </div>
                    <p class="card-subtitle" data-i18n="aaguid.desc">
                        Manage AAGUID identities stored in the database. Switching takes effect immediately for new credentials and GetInfo; existing passkeys are unchanged.
                    </p>
                    <div class="table-wrap scroll-y">
                        <table class="table-profiles">
                            <thead>
                                <tr>
                                    <th class="col-flex" data-i18n="aaguid.h.name">Profile Name</th>
                                    <th class="col-flex" data-i18n="aaguid.h.uuid">AAGUID (UUID)</th>
                                    <th data-i18n="aaguid.h.status">Status</th>
                                    <th data-i18n="aaguid.h.actions">Actions</th>
                                </tr>
                            </thead>
                            <tbody id="aaguidTableBody"></tbody>
                        </table>
                    </div>
                </div>

                <div class="card">
                    <div class="card-header">
                        <div class="card-title" data-i18n="aaguid.addTitle">➕ Add Custom AAGUID Profile</div>
                    </div>
                    <p class="card-subtitle" data-i18n="aaguid.addDesc">
                        Add a custom 16-byte UUID identity stored in the database and restored automatically on daemon startup.
                    </p>
                    <div class="form-group">
                        <label class="form-label" data-i18n="aaguid.form.name">Profile Name:</label>
                        <input type="text" maxlength="60" id="aaguidNameInput" class="form-control" placeholder="e.g. Work Profile" data-i18n-placeholder="aaguid.form.namePh">
                    </div>
                    <div class="form-group">
                        <label class="form-label" data-i18n="aaguid.form.uuid">UUID:</label>
                        <div class="input-row">
                            <input type="text" maxlength="36" id="aaguidUuidInput" class="form-control mono-code" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx">
                            <button type="button" class="btn btn-secondary" onclick="generateAaguidUuid()" data-i18n="aaguid.form.generate">🎲 Generate UUIDv4</button>
                        </div>
                    </div>
                    <label class="remember-row" style="margin-top: 0; margin-bottom: 1rem;">
                        <input type="checkbox" id="aaguidActivateNow" checked>
                        <span data-i18n="aaguid.form.activateNow">Switch to this profile immediately after saving</span>
                    </label>
                    <div class="form-actions">
                        <button class="btn btn-primary" onclick="addAaguidProfile()" data-i18n="aaguid.form.save">💾 Save Profile</button>
                    </div>
                </div>
            </div>
        </div>

        <!-- TAB: TOTP / HOTP AUTHENTICATOR & OTP TOOLS -->
        <div id="tab-totp" class="tab-content">
            <div class="grid-2 totp-grid">
                <div class="totp-saved-col">
                    <div class="card totp-saved-card">
                        <div class="card-header">
                            <div class="card-title" data-i18n="totp.title">⏱️ Saved Authenticator Codes (TOTP / HOTP)</div>
                            <div class="action-bar">
                                <button class="btn btn-secondary btn-sm" onclick="loadTotpAccounts()" data-i18n="btn.refresh">🔄 Refresh</button>
                            </div>
                        </div>
                        <p class="card-subtitle" data-i18n="totp.desc">
                            RFC 6238 (TOTP) and RFC 4226 (HOTP) accounts stored in your VrtFido database (synced across backends and backups).
                        </p>
                        <div class="totp-search-row">
                            <input type="search" id="totpSearchInput" class="form-control" autocomplete="off"
                                   placeholder="Search issuer, account, or type (TOTP/HOTP)..."
                                   data-i18n-placeholder="totp.searchPh"
                                   oninput="onTotpSearch()">
                            <span id="totpSearchCount" class="totp-search-count" style="display: none;"></span>
                        </div>
                        <div id="totpList" class="totp-list"></div>
                    </div>
                </div>

                <div class="card">
                    <div class="card-header">
                        <div class="card-title" data-i18n="totp.addTitle">➕ Add Account &amp; OTP Tools</div>
                        <div class="action-bar">
                            <button type="button" class="btn btn-secondary btn-sm" onclick="resetOtpBuilder()" data-i18n="totp.reset">↺ Reset</button>
                        </div>
                    </div>
                    <p class="card-subtitle" data-i18n="totp.addDesc">
                        Paste a Base32 secret, otpauth:// URI, Issuer|Account|KEY text, upload a QR image, or scan with camera.
                    </p>

                    <div class="otp-tools-row" style="margin-bottom: 0.65rem;">
                        <label class="btn btn-secondary btn-sm" for="otpQrFileInput" data-i18n="totp.chooseQr">🖼️ Choose QR image</label>
                        <input id="otpQrFileInput" class="visually-hidden" type="file" accept="image/*,.svg,.jpg,.jpeg,.png,.bmp,.webp,.gif,.avif,.ico,.tif,.tiff" onchange="handleOtpQrFile(event)">
                        <button type="button" class="btn btn-secondary btn-sm" id="otpCameraBtn" onclick="toggleOtpCamera()" data-i18n="totp.camera">📷 Camera</button>
                        <label class="btn btn-secondary btn-sm" for="otpTextFileInput" data-i18n="totp.loadFile">📄 Load TXT</label>
                        <input id="otpTextFileInput" class="visually-hidden" type="file" accept=".txt,text/plain" onchange="handleOtpTextFile(event)">
                    </div>

                    <div id="otpCameraWrap" class="otp-camera-wrap" style="display:none;">
                        <video id="otpCameraVideo" playsinline muted></video>
                        <div class="otp-camera-hint" data-i18n="totp.cameraHint">Place the QR code inside the camera frame</div>
                    </div>
                    <img id="otpQrPreviewImg" class="otp-qr-preview" alt="QR preview" style="display:none;">
                    <p id="otpQrError" class="otp-error-text" style="display:none;"></p>

                    <div class="form-group" style="margin-top: 0.75rem;">
                        <label class="form-label" for="otpContentInput" data-i18n="totp.content">Content (Base32 / otpauth:// / tag|tag|key):</label>
                        <textarea id="otpContentInput" class="form-control mono-code" rows="2" autocomplete="off" spellcheck="false" oninput="handleOtpContentChange()" placeholder="otpauth://totp/Issuer:account?secret=... or JBSWY3DPEHPK3PXP"></textarea>
                    </div>
                    <p id="otpPreviewError" class="otp-error-text" style="display:none;"></p>

                    <div class="form-group">
                        <label class="form-label" data-i18n="totp.otpType">OTP type:</label>
                        <div class="otp-mode-group">
                            <label class="otp-mode-option active" id="otpModeTotpLabel">
                                <input type="radio" name="otpMode" value="totp" checked onchange="handleOtpModeChange()">
                                <span data-i18n="totp.timeBased">Time-based (TOTP)</span>
                            </label>
                            <label class="otp-mode-option" id="otpModeHotpLabel">
                                <input type="radio" name="otpMode" value="hotp" onchange="handleOtpModeChange()">
                                <span data-i18n="totp.counterBased">Counter-based (HOTP)</span>
                            </label>
                        </div>
                    </div>

                    <div id="otpHotpCounterGroup" class="form-group" style="display:none;">
                        <label class="form-label" for="otpCounterInput" data-i18n="totp.counter">Counter:</label>
                        <div class="input-row">
                            <input type="number" id="otpCounterInput" class="form-control" min="0" step="1" value="0" oninput="handleOtpCounterInput()">
                            <button type="button" class="btn btn-secondary" onclick="bumpPreviewHotpCounter()">+1</button>
                        </div>
                    </div>

                    <div class="otp-params-grid">
                        <div class="form-group">
                            <label class="form-label" for="totpAlgorithmInput" data-i18n="totp.form.algorithm">Algorithm:</label>
                            <select id="totpAlgorithmInput" class="form-control" onchange="refreshOtpPreview()">
                                <option value="SHA1" selected>SHA1</option>
                                <option value="SHA256">SHA256</option>
                                <option value="SHA512">SHA512</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="totpDigitsInput" data-i18n="totp.form.digits">Digits:</label>
                            <select id="totpDigitsInput" class="form-control" onchange="refreshOtpPreview()">
                                <option value="6" selected>6</option>
                                <option value="8">8</option>
                            </select>
                        </div>
                        <div class="form-group" id="otpPeriodGroup">
                            <label class="form-label" for="totpPeriodInput" data-i18n="totp.form.period">Period (s):</label>
                            <input type="number" id="totpPeriodInput" class="form-control" min="10" max="120" value="30" oninput="refreshOtpPreview()">
                        </div>
                    </div>

                    <div class="otp-preview-box">
                        <div style="min-width:0; flex:1 1 auto;">
                            <div class="form-label" style="margin-bottom:0.15rem;" data-i18n="totp.extractedKey">Extracted key</div>
                            <div id="otpExtractedKey" class="otp-extracted-key">--</div>
                        </div>
                        <button type="button" class="btn btn-secondary btn-sm" id="otpCopyKeyBtn" onclick="copyOtpExtractedKey(this)" disabled data-i18n="totp.copyKey">📋 Copy key</button>
                    </div>

                    <div class="otp-preview-box">
                        <div>
                            <div class="form-label" style="margin-bottom:0.15rem;">
                                <span data-i18n="totp.currentCode">Preview code</span>
                                <span id="otpPreviewMeta" style="color:var(--text-muted); font-weight:400;"></span>
                            </div>
                            <div id="otpPreviewCode" class="totp-code">--- ---</div>
                        </div>
                        <button type="button" class="btn btn-secondary btn-sm" id="otpCopyPreviewBtn" onclick="copyOtpPreviewCode(this)" disabled data-i18n="totp.copy">📋 Copy</button>
                        <div class="totp-progress-track" id="otpPreviewProgressTrack" style="flex-basis:100%;">
                            <div class="totp-progress-fill" id="otpPreviewProgressFill" style="width:0%;"></div>
                        </div>
                    </div>

                    <div class="otp-divider"></div>
                    <div class="otp-sub-title" data-i18n="totp.generatedOtpAuth">Generated otpauth:// URI &amp; Export</div>
                    <p class="card-subtitle" style="margin-bottom:0.6rem;" data-i18n="totp.generatedHint">
                        Edit Issuer and Account to customize the saved record and export URI/QR files.
                    </p>
                    <div class="grid-2" style="gap: 0.75rem;">
                        <div class="form-group">
                            <label class="form-label" for="totpIssuerInput" data-i18n="totp.form.issuer">Issuer / Service:</label>
                            <input type="text" maxlength="100" id="totpIssuerInput" class="form-control" oninput="updateGeneratedOtpAuth()" placeholder="e.g. Vultr">
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="totpAccountInput" data-i18n="totp.form.account">Account / Email:</label>
                            <input type="text" maxlength="160" id="totpAccountInput" class="form-control" oninput="updateGeneratedOtpAuth()" placeholder="e.g. user@example.com">
                        </div>
                    </div>
                    <div class="form-group">
                        <textarea id="otpGeneratedUri" class="form-control mono-code" rows="2" readonly placeholder="otpauth://..."></textarea>
                    </div>
                    <div class="otp-tools-row" style="margin-bottom:0.85rem;">
                        <button type="button" class="btn btn-primary" onclick="addTotpAccount()" id="otpSaveAccountBtn" disabled data-i18n="totp.form.save">💾 Save Account</button>
                        <button type="button" class="btn btn-secondary btn-sm" onclick="copyGeneratedOtpAuth(this)" id="otpCopyUriBtn" disabled data-i18n="totp.copyUri">Copy URI</button>
                        <button type="button" class="btn btn-secondary btn-sm" onclick="downloadOtpAuthTxt()" id="otpDlTxtBtn" disabled data-i18n="totp.dlTxt">TXT</button>
                        <button type="button" class="btn btn-secondary btn-sm" onclick="downloadOtpAuthQrSvg()" id="otpDlSvgBtn" disabled data-i18n="totp.dlSvg">QR SVG</button>
                        <button type="button" class="btn btn-secondary btn-sm" onclick="downloadOtpAuthQrPng()" id="otpDlPngBtn" disabled data-i18n="totp.dlPng">QR PNG</button>
                    </div>

                    <details class="otp-details" id="otpTagBuilderDetails">
                        <summary data-i18n="totp.fileBuilderTitle">🧰 Tag Backup File Builder (tag1|tag2|tag3)</summary>
                        <div class="otp-section-head">
                            <span class="card-subtitle" style="margin:0;" data-i18n="totp.fileBuilderDesc">Build a pipe-delimited backup file compatible with Load TXT.</span>
                            <button type="button" class="btn btn-secondary btn-sm" id="otpGenerateTagsBtn" onclick="generateOtpTags()" disabled data-i18n="totp.generateContent">Generate content</button>
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="otpTagInput" data-i18n="totp.addTag">Add tag:</label>
                            <div class="input-row">
                                <input type="text" id="otpTagInput" class="form-control" onkeydown="handleOtpTagKeydown(event)" placeholder="Tag (Enter to add)">
                                <button type="button" class="btn btn-secondary" onclick="addOtpTag()" data-i18n="totp.add">Add</button>
                            </div>
                        </div>
                        <div id="otpTagBox" class="otp-tag-box" role="list" ondragover="handleOtpTagDragOver(event)" ondrop="otpDraggedTagIndex = null"></div>
                        <div class="form-group">
                            <label class="form-label" for="otpTagPreview" data-i18n="totp.previewContent">Preview content:</label>
                            <textarea id="otpTagPreview" class="form-control mono-code" rows="2" readonly></textarea>
                        </div>
                        <div class="input-row">
                            <input type="text" id="otpTagFilename" class="form-control" value="otp-tags.txt" oninput="sanitizeOtpFilenameInput(event)" placeholder="otp-tags.txt">
                            <button type="button" class="btn btn-primary" id="otpTagDownloadBtn" onclick="downloadOtpTagFile()" disabled data-i18n="totp.download">Download</button>
                        </div>
                    </details>
                </div>
            </div>
        </div>
    </div>

    <!-- API BEARER TOKEN GATE MODAL -->
    <div id="tokenGateModal" class="modal-overlay" style="z-index: 200; display: none;">
        <div class="modal-box" style="max-width: 460px;">
            <div class="modal-icon"><img class="modal-logo" src="/icon.svg" alt="VrtFido"></div>
            <div class="modal-title" data-i18n="token.gate.title">API Bearer Token Required</div>
            <p style="font-size: 0.9rem; color: var(--text-muted); margin-bottom: 1rem;" data-i18n="token.gate.desc">
                This VrtFido server is protected by a Bearer token. Enter the token to access the Web CMS.
            </p>
            <div class="form-group" style="text-align: left;">
                <label class="form-label" for="tokenGateInput" data-i18n="token.gate.label">Bearer Token</label>
                <div class="input-row">
                    <input type="password" id="tokenGateInput" class="form-control mono-code" autocomplete="off"
                           placeholder="Enter API Bearer token" data-i18n-placeholder="token.gate.placeholder"
                           onkeydown="if(event.key === 'Enter') submitTokenGate()">
                    <button type="button" class="btn btn-secondary" id="tokenGateToggleVis" onclick="toggleTokenInputVisibility('tokenGateInput', this)" title="Show / Hide">👁️</button>
                </div>
            </div>
            <div id="tokenGateError" style="font-size: 0.82rem; color: var(--danger); margin-bottom: 0.75rem; display: none;"></div>
            <div class="modal-actions">
                <button type="button" class="btn btn-primary" id="tokenGateSubmitBtn" onclick="submitTokenGate()" data-i18n="token.gate.unlock">🔓 Unlock</button>
            </div>
        </div>
    </div>

    <!-- 6-STAGE USB FINGERPRINT ENROLLMENT MODAL -->
    <div id="enrollModal" class="modal-overlay">
        <div class="modal-box" style="max-width: 440px;">
            <div class="modal-icon" id="enrollIcon" style="font-size: 3.5rem;">🖐️</div>
            <div class="modal-title" id="enrollModalTitle" data-i18n="enroll.title">Scanning USB Fingerprint</div>
            <p id="enrollStepDesc" style="font-size: 1.25rem; font-weight: 700; color: var(--accent); margin: 0.5rem 0;">Stage 1 / 6</p>
            <p id="enrollActionPrompt" style="font-size: 0.95rem; color: var(--text-main); margin-bottom: 1.5rem;" data-i18n="enroll.prompt">Please place your finger on the USB sensor...</p>
            
            <div style="background: var(--bg-secondary); border-radius: 9999px; height: 12px; width: 100%; overflow: hidden; margin-bottom: 1.5rem; border: 1px solid var(--border);">
                <div id="enrollProgressBar" style="background: var(--accent); height: 100%; width: 16%; transition: width 0.3s;"></div>
            </div>

            <button class="btn btn-danger" onclick="cancelEnrollment()" data-i18n="common.cancel">❌ Cancel</button>
        </div>
    </div>

    <!-- REAL-TIME WEBAUTHN VERIFICATION PROMPT MODAL -->
    <div id="verifyModal" class="modal-overlay">
        <div class="modal-box modal-wide">
            <div class="modal-icon"><img class="modal-logo" src="/icon.svg" alt="VrtFido"></div>
            <div class="modal-title" id="modalTitle" data-i18n="verify.title">WebAuthn Verification Request</div>
            <p style="font-size: 0.9rem; color: var(--text-muted);" data-i18n="verify.desc">A website is requesting your security key:</p>
            <div class="security-warning compact" role="alert" data-i18n="warn.security">⚠️ SECURITY WARNING — THIS APP IS FOR SECURITY PROFESSIONALS ONLY AND IS NOT FOR GENERAL USE. Using it or granting it permissions can get every account it stores stolen, permanently and unrecoverably. Delete it now and move to a trusted password manager. We accept no responsibility if your accounts are stolen.</div>
            <div>
                <span class="modal-rp" id="modalRpId">webauthn.io</span>
            </div>
            <p id="modalUserDesc" style="font-size: 0.85rem; margin-bottom: 0.5rem; color: var(--text-muted);"></p>

            <!-- MULTI-ACCOUNT SELECTION (WHEN USER NOT PROVIDED BY RP) -->
            <div id="modalAccountSelectionArea" style="display: none; text-align: left; margin: 0.75rem 0 1rem 0; background: var(--bg-secondary); padding: 0.75rem 1rem; border-radius: 8px; border: 1px solid var(--border);">
                <label class="form-label" style="font-size: 0.8rem; margin-bottom: 0.35rem; color: var(--accent);" data-i18n="verify.select">👤 Select Account to Authenticate:</label>
                <select id="modalAccountSelect" class="form-control" style="font-weight: 600; cursor: pointer;">
                </select>
                <div id="modalAccountNote" style="font-size: 0.75rem; color: var(--text-muted); margin-top: 0.35rem;" data-i18n="verify.note">
                    Defaulted to latest used/added account.
                </div>
            </div>

            <!-- "REMEMBER" CHOICE: one verification covers the rest of this app run. Lives above
                 both views so the setup flow ("Activate & Approve") can remember as well. -->
            <label class="remember-row" id="rememberRow">
                <input type="checkbox" id="rememberToggle" onchange="onRememberToggle()">
                <span data-i18n="verify.remember">🔓 Remember for this app run — later requests skip the PIN / fingerprint (click Approve only). Resets when the app restarts.</span>
            </label>

            <div id="modalSetupView" style="display: none; margin-top: 1rem; border-top: 1px solid var(--border); padding-top: 1rem;">
                <p style="font-size: 0.9rem; color: var(--warning); margin-bottom: 0.75rem; font-weight: 600;">
                    <span data-i18n="verify.setup">⚠️ Security is not configured. Please create a 6-digit PIN to activate:</span>
                </p>
                <input type="password" maxlength="6" id="setupPinInput" class="form-control" data-i18n-placeholder="verify.setupPh" placeholder="Enter 6 digits" style="text-align: center; font-size: 1.25rem; letter-spacing: 0.5rem; margin-bottom: 1rem;">
                <div class="modal-actions">
                    <button class="btn btn-primary" onclick="submitModalApproval('SETUP')" data-i18n="verify.activate">Activate & Approve</button>
                    <button class="btn btn-danger" onclick="submitModalReject()" data-i18n="common.reject">Reject</button>
                </div>
            </div>

            <div id="modalVerifyView" style="display: none; margin-top: 1rem;">
                <p style="font-size: 0.85rem; color: var(--accent); margin-bottom: 0.5rem; font-weight: 600;">
                    <span data-i18n="verify.prompt">💡 Touch the USB fingerprint sensor now or enter your PIN:</span>
                </p>
                <input type="password" maxlength="6" id="verifyPinInput" class="form-control" data-i18n-placeholder="verify.pinPh" placeholder="Enter 6-digit PIN" style="text-align: center; font-size: 1.25rem; letter-spacing: 0.5rem; margin-bottom: 1rem;" autofocus>
                
                <div class="modal-actions modal-sep">
                    <button class="btn btn-primary" onclick="submitModalApproval('PIN')" data-i18n="verify.withPin">🔑 Verify with PIN</button>
                    <button class="btn btn-secondary" onclick="submitModalApproval('FINGERPRINT')" data-i18n="verify.withSensor">🖐️ Touch USB Sensor</button>
                    <button class="btn btn-danger" onclick="submitModalReject()" data-i18n="verify.reject">❌ Reject Request</button>
                </div>
            </div>

            <!-- ALREADY VERIFIED IN THIS APP RUN: approving stays an explicit click, it is never
                 automatic, but no PIN or finger is asked for again. -->
            <div id="modalRememberedView" style="display: none; margin-top: 1rem;">
                <p style="font-size: 0.85rem; color: var(--success); margin-bottom: 0.5rem; font-weight: 600;">
                    <span data-i18n="verify.remembered">🔓 This app run is already verified — press Approve to confirm, no PIN or fingerprint needed.</span>
                </p>
                <div class="modal-actions modal-sep">
                    <button class="btn btn-primary" onclick="submitModalApproval('REMEMBERED')" data-i18n="verify.approve">✔️ Approve</button>
                    <button class="btn btn-danger" onclick="submitModalReject()" data-i18n="verify.reject">❌ Reject Request</button>
                </div>
            </div>
        </div>
    </div>

    <!-- DATABASE EXPORT MODAL (PIN or USB fingerprint verification) -->
    <div id="exportModal" class="modal-overlay" style="display: none;">
        <div class="modal-box" style="max-width: 460px;">
            <div class="modal-icon" style="font-size: 3rem;">📤</div>
            <div class="modal-title" data-i18n="export.title">Authenticate to export database</div>
            <p style="font-size: 0.85rem; color: var(--text-muted); margin-bottom: 0.75rem;" data-i18n="export.desc">
                The export contains every credential, fingerprint, PIN hash and log. Verify yourself first.
            </p>

            <label class="form-label" data-i18n="export.method.label" style="margin-bottom: 0.35rem;">Verification method</label>
            <div style="display: flex; gap: 0.5rem; margin-bottom: 1rem; flex-wrap: wrap;">
                <button id="exportMethodPin" class="btn btn-secondary active" onclick="chooseExportMethod('PIN')" data-i18n="export.method.pin">🔑 6-digit PIN</button>
                <button id="exportMethodFp" class="btn btn-secondary" onclick="chooseExportMethod('FINGERPRINT')" data-i18n="export.method.fp">🖐️ USB fingerprint sensor</button>
            </div>

            <!-- PIN view -->
            <div id="exportPinView" style="margin-top: 0.5rem;">
                <label class="form-label" for="exportPinInput" data-i18n="export.pin.label">Enter your 6-digit PIN:</label>
                <input type="password" inputmode="numeric" maxlength="6" id="exportPinInput"
                       class="form-control" placeholder="••••••"
                       style="text-align: center; font-size: 1.25rem; letter-spacing: 0.5rem; margin-top: 0.35rem;"
                       onkeydown="if(event.key === 'Enter') submitExport('PIN')">
                <div id="exportPinStatus" style="font-size: 0.8rem; color: var(--danger); margin-top: 0.35rem;"></div>
            </div>

            <!-- Fingerprint view -->
            <div id="exportFpView" style="display: none; margin-top: 0.5rem;">
                <p style="font-size: 0.9rem; color: var(--accent); font-weight: 600; margin-bottom: 0.5rem;" data-i18n="export.fp.label">
                    Touch the USB fingerprint sensor now — release when prompted.
                </p>
                <div id="exportFpStatus" style="font-size: 0.85rem; color: var(--text-muted); margin-bottom: 0.5rem;" data-i18n="export.fp.waiting">
                    Waiting for finger…
                </div>
            </div>

            <div class="modal-actions modal-sep" style="margin-top: 1rem;">
                <button id="exportConfirmBtn" class="btn btn-primary" onclick="submitExport(currentExportMethod)" data-i18n="export.confirm">✔️ Verify & Export</button>
                <button class="btn btn-danger" onclick="closeExportModal()" data-i18n="export.cancel">❌ Cancel</button>
            </div>
        </div>
    </div>

    <!-- MAIN SCRIPT -->
    <script>
        let currentPromptId = null;
        let enrollInterval = null;

        // Layout breakpoint shared with the stylesheet: 860px and below is treated as mobile.
        const MOBILE_QUERY = window.matchMedia('(max-width: 860px)');
        const isMobile = () => MOBILE_QUERY.matches;

        // Desktop keeps the real table headers; mobile renders each row as a card, so every cell
        // needs its column name. Deriving it from <thead> keeps the render functions untouched.
        function decorateTables(root, force) {
            (root || document).querySelectorAll('table').forEach(table => {
                const headers = Array.from(table.querySelectorAll('thead th')).map(th => th.textContent.trim());
                if (!headers.length) return;
                table.querySelectorAll('tbody tr').forEach(row => {
                    Array.from(row.children).forEach((cell, index) => {
                        if (cell.tagName !== 'TD') return;
                        if (cell.hasAttribute('colspan')) return;
                        if (force) delete cell.dataset.label;
                        if (cell.dataset.label) return;
                        const label = headers[index];
                        if (label) cell.dataset.label = label;
                    });
                });
            });
        }

        // Long values must not widen the table: each value cell gets a .cell-value wrapper that
        // the stylesheet clips with an ellipsis. The wrapper is appended to the existing markup so
        // <strong>/<code>/badge styling inside the cell survives.
        function wrapCellValues(root) {
            (root || document).querySelectorAll('table tbody td').forEach(td => {
                if (td.hasAttribute('colspan')) return;
                if (td.classList.contains('actions-cell') || td.classList.contains('empty-row-cell')) return;
                if (td.childElementCount === 1 && td.firstElementChild.classList.contains('cell-value')) return;
                if (!td.textContent.trim()) return;
                const span = document.createElement('span');
                span.className = 'cell-value';
                while (td.firstChild) span.appendChild(td.firstChild);
                td.appendChild(span);
            });
        }

        // A title is only attached where something is actually hidden - horizontally through the
        // ellipsis, or vertically where the mobile line clamp cuts a wrapped value off - so short
        // cells do not get a pointless tooltip. Hidden tabs report no layout, so they are skipped
        // and picked up again once their panel becomes visible (switchTab -> refreshTableLayout).
        function syncCellTitles(root) {
            (root || document).querySelectorAll('table thead th, table tbody td > .cell-value').forEach(el => {
                const visible = el.offsetParent !== null;
                const clipped = visible && (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1);
                if (clipped) {
                    const text = el.textContent.trim();
                    if (text) el.title = text;
                } else {
                    el.removeAttribute('title');
                }
            });
        }

        function refreshTableLayout(root, force) {
            decorateTables(root, force);
            wrapCellValues(root);
            sizeTableColumns(root);
            syncCellTitles(root);
        }

        // Fixed table-layout needs explicit widths. The stylesheet percentages are only a first-paint
        // fallback and cannot work on their own: a timestamp or a pair of buttons needs its content
        // width while a domain or a debug message does not, and the labels change with the language.
        // So rigid columns are measured on their full content and the leftover width is shared out
        // between the .col-flex columns - the ones whose long values the ellipsis may clip.
        function sizeTableColumns(root) {
            const MIN_FLEX = 56;      // a flexible column never collapses below this
            const RIGID_SHARE = 0.75; // rigid columns may claim at most this much of the table
            (root || document).querySelectorAll('table').forEach(table => {
                const ths = Array.from(table.querySelectorAll('thead th'));
                if (!ths.length) return;
                if (isMobile() || table.offsetParent === null) {
                    ths.forEach(th => { th.style.width = ''; });
                    return;
                }
                const flex = ths.map(th => th.classList.contains('col-flex'));
                if (!flex.some(Boolean)) return;

                // A Range rect reports the natural width of the content even while the box clips it,
                // so each pass measures the value rather than the width the previous pass assigned.
                // Wrapping is suppressed while measuring: a wrapped cell (the action buttons, for
                // example) would otherwise report the width of its widest line and stay wrapped.
                const needed = ths.map(() => 0);
                const range = document.createRange();
                const cells = ths.slice();
                table.querySelectorAll('tbody tr').forEach(row => cells.push(...row.children));
                const restoreWrap = cells.map(cell => [cell, cell.style.whiteSpace]);
                cells.forEach(cell => { cell.style.whiteSpace = 'nowrap'; });
                const measure = (cell, index) => {
                    if (index >= needed.length) return;
                    if (cell.tagName !== 'TH' && cell.hasAttribute('colspan')) return;
                    const inner = (cell.childElementCount === 1 && cell.firstElementChild.classList.contains('cell-value'))
                        ? cell.firstElementChild : cell;
                    range.selectNodeContents(inner);
                    const cs = getComputedStyle(cell);
                    const width = Math.ceil(range.getBoundingClientRect().width + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight));
                    needed[index] = Math.max(needed[index], width);
                };
                ths.forEach(measure);
                table.querySelectorAll('tbody tr').forEach(row => Array.from(row.children).forEach(measure));
                restoreWrap.forEach(([cell, whiteSpace]) => { cell.style.whiteSpace = whiteSpace; });

                const avail = table.clientWidth;
                if (!avail) return;
                const rigidIndexes = flex.map((isFlex, i) => isFlex ? -1 : i).filter(i => i >= 0);
                const rigidNeeded = rigidIndexes.reduce((sum, i) => sum + needed[i], 0);
                const rigidBudget = Math.min(rigidNeeded, avail * RIGID_SHARE);
                const rigidScale = rigidNeeded > 0 ? rigidBudget / rigidNeeded : 1;

                const widths = ths.map(() => 0);
                rigidIndexes.forEach(i => { widths[i] = needed[i] * rigidScale; });

                // Water-fill the flexible columns proportionally to their content, capping each one at
                // what it actually needs so a short value does not steal space from a long one.
                let remaining = avail - rigidBudget;
                let pending = flex.map((isFlex, i) => isFlex ? i : -1).filter(i => i >= 0);
                while (pending.length) {
                    const weight = pending.reduce((sum, i) => sum + Math.max(needed[i], MIN_FLEX), 0);
                    const share = i => remaining * Math.max(needed[i], MIN_FLEX) / weight;
                    const satisfied = pending.filter(i => needed[i] > 0 && share(i) >= needed[i]);
                    if (satisfied.length) {
                        satisfied.forEach(i => { widths[i] = needed[i]; remaining -= needed[i]; });
                        pending = pending.filter(i => !satisfied.includes(i));
                        continue;
                    }
                    const starving = pending.filter(i => share(i) < MIN_FLEX);
                    if (starving.length && remaining >= MIN_FLEX * starving.length) {
                        starving.forEach(i => { widths[i] = MIN_FLEX; remaining -= MIN_FLEX; });
                        pending = pending.filter(i => !starving.includes(i));
                        continue;
                    }
                    pending.forEach(i => { widths[i] = share(i); });
                    pending = [];
                }
                ths.forEach((th, i) => { th.style.width = Math.max(0, Math.floor(widths[i])) + 'px'; });
            });
        }

        let decorateScheduled = false;
        const tableObserver = new MutationObserver(() => {
            if (decorateScheduled) return;
            decorateScheduled = true;
            requestAnimationFrame(() => {
                decorateScheduled = false;
                refreshTableLayout();
            });
        });
        tableObserver.observe(document.body, { childList: true, subtree: true });

        let resizeScheduled = false;
        window.addEventListener('resize', () => {
            if (resizeScheduled) return;
            resizeScheduled = true;
            requestAnimationFrame(() => {
                resizeScheduled = false;
                refreshTableLayout();
            });
        });

        // ---------------------------------------------------------------------------
        // i18n: English is the default; the choice is stored server-side in the database
        // (POST /api/settings) so the web CMS and the Android app share one language.
        // ---------------------------------------------------------------------------
        const I18N = {
            en: {
                'warn.security': '⚠️ SECURITY WARNING — THIS APP IS FOR SECURITY PROFESSIONALS ONLY AND IS NOT FOR GENERAL USE. Using it or granting it permissions can get every account it stores stolen, permanently and unrecoverably. Delete it now and move to a trusted password manager. We accept no responsibility if your accounts are stolen.',
                'tab.creds': '🔑 Passkey Credentials',
                'tab.security': '🛡️ Security & Biometrics',
                'tab.logs': '📜 Audit Trail',
                'tab.debug': '🐞 Debug Logs',
                'tab.profiles': '🪪 AAGUID Profiles',
                'creds.title': 'Registered WebAuthn Credentials',
                'creds.h.rp': 'Relying Party (Domain)',
                'creds.h.user': 'Username',
                'creds.h.display': 'Display Name',
                'creds.h.signCount': 'Sign Count',
                'creds.h.created': 'Created At',
                'creds.h.lastUsed': 'Last Used',
                'creds.h.actions': 'Actions',
                'creds.empty': 'No passkey credentials stored yet. Open webauthn.io to register!',
                'creds.searchPh': 'Search domain, username or display name...',
                'creds.noMatch': 'No credentials match your search.',
                'creds.promptUser': 'Enter new username:',
                'creds.promptDisplay': 'Enter new display name:',
                'creds.confirmDelete': "Are you sure you want to delete the credential for domain '{rp}'?",
                'sec.pin.title': '🔢 Passkey PIN (6 Digits)',
                'sec.pin.desc': 'A single 6-digit numeric PIN (0-9) used for rapid user verification when accessing websites.',
                'sec.pin.active': 'Active',
                'sec.pin.notConfigured': 'Not Configured',
                'sec.pin.current': 'Current PIN:',
                'sec.pin.new': 'Enter New 6-Digit PIN:',
                'sec.pin.replace': 'Enter replacement 6-digit PIN:',
                'sec.pin.currentPh': 'Current 6 digits',
                'sec.pin.newPh': '6 digits (e.g. 123456)',
                'sec.pin.save': '💾 Save PIN',
                'sec.pin.remove': '🗑️ Remove PIN',
                'sec.fp.title': '🖐️ Fingerprint Management',
                'sec.fp.desc': 'Enroll up to 10 fingerprints. Click add and touch the USB sensor 6 times when prompted.',
                'sec.fp.labelPh': 'Label (e.g. Right Index, Left Thumb...)',
                'sec.fp.add': '➕ Add Fingerprint',
                'sec.fp.h.slot': 'Slot',
                'sec.fp.h.name': 'Fingerprint Name',
                'sec.fp.h.enrolled': 'Enrolled At',
                'sec.fp.h.action': 'Action',
                'sec.fp.slot': 'Slot {n}',
                'sec.fp.empty': 'No fingerprints enrolled yet. Up to 10 fingerprints.',
                'sec.fp.limit': '/10',
                'sec.fp.unlimited': ' - Unlimited',
                'sec.future.title': '🚀 Extended Biometrics (Future Technologies)',
                'sec.future.face': 'Facial Recognition (Face ID)',
                'sec.future.iris': 'Iris Scanner',
                'sec.future.voice': 'Voiceprint Biometrics',
                'sec.future.ready': '[Module Ready]',
                'logs.title': '📜 Operational Audit Trail',
                'logs.h.time': 'Timestamp',
                'logs.h.rp': 'Relying Party',
                'logs.h.op': 'Operation',
                'logs.h.method': 'Method',
                'logs.h.status': 'Status',
                'logs.h.details': 'Details',
                'logs.empty': 'No audit logs yet.',
                'logs.confirmClear': 'Delete all audit logs?',
                'logs.confirmClearAll': 'Delete audit logs, debug logs and the audit trail? This cannot be undone.',
                'debug.title': '🐞 System Debug Logs & Errors',
                'debug.h.time': 'Timestamp',
                'debug.h.level': 'Level',
                'debug.h.component': 'Component',
                'debug.h.message': 'Message',
                'debug.empty': 'No debug logs yet (enable the --debug flag to capture packets).',
                'debug.confirmClear': 'Delete all debug logs?',
                'btn.refresh': '🔄 Refresh',
                'btn.clearLogs': '🗑️ Clear Logs',
                'btn.clearAll': '🧹 Clear All',
                'status.uhidOnline': 'UHID FIDO2 Online',
                'status.uhidOffline': 'UHID Offline',
                'status.usbReady': 'USB 3274:8012 Ready',
                'status.usbDisconnected': 'USB 3274:8012 Disconnected',
                'status.unlimited': '♾️ Fingerprints: Unlimited',
                'status.debug': 'CLI DEBUG ACTIVE',
                'status.authLabel': 'Authenticator',
                'status.authOn': 'ON',
                'status.authOff': 'OFF',
                'status.authToggleTitle': 'Click to enable or disable the VrtFido authenticator without stopping the daemon',
                'common.loading': 'Loading data...',
                'common.delete': '🗑️ Delete',
                'common.edit': '✏️ Edit',
                'common.cancel': '❌ Cancel',
                'common.reject': 'Reject',
                'common.error': 'Error',
                'common.errorLoading': 'Error loading data',
                'common.errorLoadingLogs': 'Error loading logs',
                'common.languageSaved': 'Language saved',
                'enroll.title': 'Scanning USB Fingerprint',
                'enroll.stage': 'Stage {n} / 6',
                'enroll.prompt': 'Please place your finger on the USB sensor...',
                'verify.title': 'WebAuthn Verification Request',
                'verify.desc': 'A website is requesting your security key:',
                'verify.select': '👤 Select Account to Authenticate:',
                'verify.note': 'Defaulted to the latest used/added account.',
                'verify.setup': '⚠️ Security is not configured. Please create a 6-digit PIN to activate:',
                'verify.setupPh': 'Enter 6 digits',
                'verify.activate': 'Activate & Approve',
                'verify.prompt': '💡 Touch the USB fingerprint sensor now or enter your PIN:',
                'verify.pinPh': 'Enter 6-digit PIN',
                'verify.withPin': '🔑 Verify with PIN',
                'verify.withSensor': '🖐️ Touch USB Sensor',
                'verify.reject': '❌ Reject Request',
                'verify.remember': '🔓 Remember for this app run — later requests skip the PIN / fingerprint (click Approve only). Resets when the app restarts.',
                'verify.remembered': '🔓 This app run is already verified — press Approve to confirm, no PIN or fingerprint needed.',
                'verify.approve': '✔️ Approve',
                'enroll.initializing': 'Initializing...',
                'enroll.connecting': 'Connecting to USB sensor...',
                'enroll.success': 'Success!',
                'enroll.captured': 'Captured 6 stages and saved to USB chip!',
                'enroll.failed': 'Failed',
                'enroll.error': 'An error occurred',
                'fp.deleteConfirm': 'Delete this fingerprint?',
                'fp.nameRequired': 'Please enter a name for the fingerprint!',
                'pin.invalid': 'PIN must be exactly 6 numeric digits (0-9)!',
                'pin.saved': 'PIN updated successfully!',
                'pin.removed': 'PIN removed successfully!',
                'pin.confirmRemoval': 'Please enter the current PIN to confirm removal:',
                'logs.cleared': 'Logs cleared',
                'debug.cleared': 'Debug logs cleared',
                'all.cleared': 'All logs cleared',
                'logs.clearConfirm': 'Clear all audit logs?',
                'debug.clearConfirm': 'Clear all debug logs?',
                'all.clearConfirm': 'Clear audit logs, debug logs and the audit trail? This cannot be undone.',
                'common.errorClearing': 'Error clearing logs',
                'common.confirm': 'Confirm',
                'btn.export': '📤 Export Database',
                'btn.lock': '🔒 Lock',
                'token.gate.title': 'API Bearer Token Required',
                'token.gate.desc': 'This VrtFido server is protected by a Bearer token. Enter the token to access the Web CMS.',
                'token.gate.label': 'Bearer Token',
                'token.gate.placeholder': 'Enter API Bearer token',
                'token.gate.unlock': '🔓 Unlock',
                'token.gate.invalid': 'Invalid or missing Bearer token.',
                'token.gate.empty': 'Please enter a Bearer token.',
                'token.gate.error': 'Could not verify token.',
                'sec.apiToken.title': '🔐 API Bearer Token',
                'sec.apiToken.desc': 'Require Authorization: Bearer <token> on API requests. Stored securely as a salted SHA-256 hash in the database.',
                'sec.apiToken.label': 'Bearer Token:',
                'sec.apiToken.placeholder': 'Enter or generate a Bearer token',
                'sec.apiToken.active': 'Active',
                'sec.apiToken.notConfigured': 'Not Configured',
                'sec.apiToken.generate': '🎲 Generate',
                'sec.apiToken.copy': '📋 Copy',
                'sec.apiToken.save': '💾 Save Token',
                'sec.apiToken.remove': '🗑️ Remove Token',
                'sec.apiToken.saved': 'API Bearer token saved! Keep a copy for your extension and Android app.',
                'sec.apiToken.removed': 'API Bearer token removed.',
                'sec.apiToken.confirmRemove': 'Remove the API Bearer token? API endpoints will become accessible without a token.',
                'sec.apiToken.empty': 'Please enter or generate a Bearer token first.',
                'sec.apiToken.updatedAt': 'Updated: {t}',
                'sec.apiToken.copied': '✅ Copied',
                'export.title': 'Authenticate to export database',
                'export.desc': 'The export contains every credential, fingerprint, PIN hash and log. Verify yourself first.',
                'export.method.label': 'Verification method',
                'export.method.pin': '🔑 6-digit PIN',
                'export.method.fp': '🖐️ USB fingerprint sensor',
                'export.pin.label': 'Enter your 6-digit PIN:',
                'export.fp.label': 'Touch the USB fingerprint sensor now — release when prompted.',
                'export.fp.waiting': 'Waiting for finger…',
                'export.fp.timedOut': 'Verification timed out (15s). Tap "Verify again" or use the PIN.',
                'export.confirm': '✔️ Verify & Export',
                'export.cancel': '❌ Cancel',
                'export.success': 'Export downloaded',
                'export.failed': 'Authentication failed',
                'export.badPin': 'PIN must be exactly 6 digits',
                'export.noFp': 'No fingerprints enrolled — set up the USB sensor first or use the PIN.',
                'aaguid.title': '🪪 Authenticator Identity Profiles',
                'aaguid.desc': 'Manage AAGUID identities stored in the database. Switching takes effect immediately for new credentials and GetInfo; existing passkeys are unchanged.',
                'aaguid.h.name': 'Profile Name',
                'aaguid.h.uuid': 'AAGUID (UUID)',
                'aaguid.h.status': 'Status',
                'aaguid.h.actions': 'Actions',
                'aaguid.active': 'Active',
                'aaguid.builtin': 'Built-in',
                'aaguid.use': '✔️ Use',
                'aaguid.addTitle': '➕ Add Custom AAGUID Profile',
                'aaguid.addDesc': 'Add a custom 16-byte UUID identity stored in the database and restored automatically on daemon startup.',
                'aaguid.form.name': 'Profile Name:',
                'aaguid.form.namePh': 'e.g. Work Profile',
                'aaguid.form.uuid': 'UUID:',
                'aaguid.form.generate': '🎲 Generate UUIDv4',
                'aaguid.form.activateNow': 'Switch to this profile immediately after saving',
                'aaguid.form.save': '💾 Save Profile',
                'aaguid.added': 'AAGUID profile saved!',
                'aaguid.activated': 'Active AAGUID profile updated!',
                'aaguid.deleted': 'AAGUID profile deleted!',
                'aaguid.confirmDelete': "Delete profile '{name}'? Existing passkeys will not be deleted.",
                'aaguid.nameRequired': 'Please enter a profile name (1-60 characters).',
                'aaguid.uuidRequired': 'Please enter a valid UUID.',
                'tab.totp': '⏱️ Authenticator (OTP)',
                'totp.title': '⏱️ Saved Authenticator Codes (TOTP / HOTP)',
                'totp.desc': 'RFC 6238 (TOTP) and RFC 4226 (HOTP) accounts stored in your VrtFido database (synced across backends and backups).',
                'totp.empty': 'No OTP accounts saved yet. Add one on the right.',
                'totp.searchPh': 'Search issuer, account, or type (TOTP/HOTP)...',
                'totp.noMatch': 'No authenticator codes match your search.',
                'totp.addTitle': '➕ Add Account & OTP Tools',
                'totp.addDesc': 'Paste a Base32 secret, otpauth:// URI, Issuer|Account|KEY text, upload a QR image, or scan with camera.',
                'totp.reset': '↺ Reset',
                'totp.chooseQr': '🖼️ Choose QR image',
                'totp.camera': '📷 Camera',
                'totp.stop': '⏹ Stop',
                'totp.cameraHint': 'Place the QR code inside the camera frame',
                'totp.loadFile': '📄 Load TXT',
                'totp.content': 'Content (Base32 / otpauth:// / tag|tag|key):',
                'totp.otpType': 'OTP type:',
                'totp.timeBased': 'Time-based (TOTP)',
                'totp.counterBased': 'Counter-based (HOTP)',
                'totp.counter': 'Counter:',
                'totp.extractedKey': 'Extracted key',
                'totp.copyKey': '📋 Copy key',
                'totp.currentCode': 'Preview code',
                'totp.generatedOtpAuth': 'Generated otpauth:// URI & Export',
                'totp.generatedHint': 'Edit Issuer and Account to customize the saved record and export URI/QR files.',
                'totp.copyUri': 'Copy URI',
                'totp.dlTxt': 'TXT',
                'totp.dlSvg': 'QR SVG',
                'totp.dlPng': 'QR PNG',
                'totp.loadExport': '📤 QR / Export',
                'totp.fileBuilderTitle': '🧰 Tag Backup File Builder (tag1|tag2|tag3)',
                'totp.fileBuilderDesc': 'Build a pipe-delimited backup file compatible with Load TXT.',
                'totp.generateContent': 'Generate content',
                'totp.addTag': 'Add tag:',
                'totp.add': 'Add',
                'totp.emptyTags': 'No tags yet. Add a tag or click Generate content.',
                'totp.previewContent': 'Preview content:',
                'totp.download': 'Download',
                'totp.form.issuer': 'Issuer / Service:',
                'totp.form.account': 'Account / Email:',
                'totp.form.algorithm': 'Algorithm:',
                'totp.form.digits': 'Digits:',
                'totp.form.period': 'Period (s):',
                'totp.form.save': '💾 Save Account',
                'totp.copy': '📋 Copy',
                'totp.copied': '✅ Copied',
                'totp.delete': '🗑️ Delete',
                'totp.added': 'OTP account saved!',
                'totp.deleted': 'OTP account deleted.',
                'totp.confirmDelete': "Delete OTP account '{name}'? You will no longer be able to generate codes for it here.",
                'totp.inputRequired': 'Provide a valid Base32 secret or otpauth:// URI.',
                'totp.qrUnsupported': 'This browser does not support QR decoding.',
                'totp.qrNotFound': 'No QR code found in this image.',
                'totp.qrReadError': 'Unable to read QR code from this image.',
                'totp.cameraUnsupported': 'This browser does not support camera scanning.',
                'totp.cameraError': 'Unable to open camera for QR scanning.'
            },
            vi: {
                'warn.security': '⚠️ CẢNH BÁO BẢO MẬT — ỨNG DỤNG NÀY CHỈ DÀNH RIÊNG CHO CHUYÊN GIA BẢO MẬT, KHÔNG DÀNH CHO NGƯỜI DÙNG PHỔ THÔNG. Cấp quyền hoặc sử dụng ứng dụng có thể khiến toàn bộ tài khoản bị đánh cắp vĩnh viễn, không thể phục hồi. Hãy xoá ứng dụng ngay và chuyển sang một trình quản lý mật khẩu đáng tin cậy hơn. Chúng tôi không chịu trách nhiệm nếu tài khoản của bạn bị đánh cắp.',
                'tab.creds': '🔑 Khoá Passkey',
                'tab.security': '🛡️ Bảo mật & Sinh trắc học',
                'tab.logs': '📜 Nhật ký hoạt động',
                'tab.debug': '🐞 Nhật ký gỡ lỗi',
                'tab.profiles': '🪪 Hồ sơ AAGUID',
                'creds.title': 'Khoá WebAuthn đã đăng ký',
                'creds.h.rp': 'Tên miền (Relying Party)',
                'creds.h.user': 'Tên tài khoản',
                'creds.h.display': 'Tên hiển thị',
                'creds.h.signCount': 'Số lần ký',
                'creds.h.created': 'Ngày tạo',
                'creds.h.lastUsed': 'Dùng lần cuối',
                'creds.h.actions': 'Thao tác',
                'creds.empty': 'Chưa có khoá passkey nào. Mở webauthn.io để đăng ký!',
                'creds.searchPh': 'Tìm tên miền, tên tài khoản hoặc tên hiển thị...',
                'creds.noMatch': 'Không có khoá nào khớp với tìm kiếm.',
                'creds.promptUser': 'Nhập tên tài khoản mới:',
                'creds.promptDisplay': 'Nhập tên hiển thị mới:',
                'creds.confirmDelete': "Xoá khoá của tên miền '{rp}'?",
                'sec.pin.title': '🔢 Mã PIN Passkey (6 số)',
                'sec.pin.desc': 'Một mã PIN 6 số (0-9) dùng để xác minh nhanh khi truy cập website.',
                'sec.pin.active': 'Đang bật',
                'sec.pin.notConfigured': 'Chưa thiết lập',
                'sec.pin.current': 'PIN hiện tại:',
                'sec.pin.new': 'Nhập PIN 6 số mới:',
                'sec.pin.replace': 'Nhập PIN 6 số thay thế:',
                'sec.pin.currentPh': '6 số hiện tại',
                'sec.pin.newPh': '6 số (ví dụ 123456)',
                'sec.pin.save': '💾 Lưu PIN',
                'sec.pin.remove': '🗑️ Xoá PIN',
                'sec.fp.title': '🖐️ Quản lý vân tay',
                'sec.fp.desc': 'Đăng ký tối đa 10 vân tay. Bấm thêm và chạm cảm biến USB 6 lần theo hướng dẫn.',
                'sec.fp.labelPh': 'Nhãn (ví dụ Ngón trỏ phải, Ngón cái trái...)',
                'sec.fp.add': '➕ Thêm vân tay',
                'sec.fp.h.slot': 'Khe',
                'sec.fp.h.name': 'Tên vân tay',
                'sec.fp.h.enrolled': 'Ngày đăng ký',
                'sec.fp.h.action': 'Thao tác',
                'sec.fp.slot': 'Khe {n}',
                'sec.fp.empty': 'Chưa đăng ký vân tay nào. Tối đa 10 vân tay.',
                'sec.fp.limit': '/10',
                'sec.fp.unlimited': ' - Không giới hạn',
                'sec.future.title': '🚀 Sinh trắc học mở rộng (công nghệ tương lai)',
                'sec.future.face': 'Nhận diện khuôn mặt (Face ID)',
                'sec.future.iris': 'Quét mống mắt',
                'sec.future.voice': 'Sinh trắc học giọng nói',
                'sec.future.ready': '[Sẵn sàng]',
                'logs.title': '📜 Nhật ký hoạt động',
                'logs.h.time': 'Thời gian',
                'logs.h.rp': 'Tên miền',
                'logs.h.op': 'Hành động',
                'logs.h.method': 'Phương thức',
                'logs.h.status': 'Trạng thái',
                'logs.h.details': 'Chi tiết',
                'logs.empty': 'Chưa có nhật ký hoạt động.',
                'logs.confirmClear': 'Xoá toàn bộ nhật ký hoạt động?',
                'logs.confirmClearAll': 'Xoá nhật ký hoạt động và nhật ký gỡ lỗi? Không thể hoàn tác.',
                'debug.title': '🐞 Nhật ký gỡ lỗi & lỗi hệ thống',
                'debug.h.time': 'Thời gian',
                'debug.h.level': 'Mức',
                'debug.h.component': 'Thành phần',
                'debug.h.message': 'Nội dung',
                'debug.empty': 'Chưa có nhật ký gỡ lỗi (bật cờ --debug để ghi gói tin).',
                'debug.confirmClear': 'Xoá toàn bộ nhật ký gỡ lỗi?',
                'btn.refresh': '🔄 Làm mới',
                'btn.clearLogs': '🗑️ Xoá nhật ký',
                'btn.clearAll': '🧹 Xoá tất cả',
                'status.uhidOnline': 'UHID FIDO2 trực tuyến',
                'status.uhidOffline': 'UHID ngoại tuyến',
                'status.usbReady': 'USB 3274:8012 sẵn sàng',
                'status.usbDisconnected': 'USB 3274:8012 chưa kết nối',
                'status.unlimited': '♾️ Vân tay: không giới hạn',
                'status.debug': 'ĐANG BẬT GỠ LỖI CLI',
                'status.authLabel': 'Xác thực',
                'status.authOn': 'BẬT',
                'status.authOff': 'TẮT',
                'status.authToggleTitle': 'Bấm để bật hoặc tắt trình xác thực VrtFido mà không dừng daemon',
                'common.loading': 'Đang tải dữ liệu...',
                'common.delete': '🗑️ Xoá',
                'common.edit': '✏️ Sửa',
                'common.cancel': '❌ Huỷ',
                'common.reject': 'Từ chối',
                'common.error': 'Lỗi',
                'common.errorLoading': 'Lỗi khi tải dữ liệu',
                'common.errorLoadingLogs': 'Lỗi khi tải nhật ký',
                'common.languageSaved': 'Đã lưu ngôn ngữ',
                'enroll.title': 'Đang quét vân tay USB',
                'enroll.stage': 'Bước {n} / 6',
                'enroll.prompt': 'Vui lòng đặt ngón tay lên cảm biến USB...',
                'verify.title': 'Yêu cầu xác thực WebAuthn',
                'verify.desc': 'Một website đang yêu cầu khoá bảo mật của bạn:',
                'verify.select': '👤 Chọn tài khoản để xác thực:',
                'verify.note': 'Mặc định dùng tài khoản dùng/thêm gần nhất.',
                'verify.setup': '⚠️ Chưa thiết lập bảo mật. Hãy tạo mã PIN 6 số để kích hoạt:',
                'verify.setupPh': 'Nhập 6 số',
                'verify.activate': 'Kích hoạt & Chấp nhận',
                'verify.prompt': '💡 Chạm cảm biến vân tay USB hoặc nhập mã PIN:',
                'verify.pinPh': 'Nhập PIN 6 số',
                'verify.withPin': '🔑 Xác thực bằng PIN',
                'verify.withSensor': '🖐️ Chạm cảm biến USB',
                'verify.reject': '❌ Từ chối yêu cầu',
                'verify.remember': '🔓 Ghi nhớ trong lần chạy này — các yêu cầu sau chỉ cần bấm Phê duyệt, không phải nhập PIN / vân tay. Sẽ reset khi khởi động lại app.',
                'verify.remembered': '🔓 Phiên chạy này đã xác thực — bấm Phê duyệt để xác nhận, không cần PIN hay vân tay.',
                'verify.approve': '✔️ Phê duyệt',
                'enroll.initializing': 'Đang khởi tạo...',
                'enroll.connecting': 'Đang kết nối cảm biến USB...',
                'enroll.success': 'Thành công!',
                'enroll.captured': 'Đã ghi 6 bước và lưu vào chip USB!',
                'enroll.failed': 'Thất bại',
                'enroll.error': 'Đã xảy ra lỗi',
                'fp.deleteConfirm': 'Xoá vân tay này?',
                'fp.nameRequired': 'Vui lòng nhập tên cho vân tay!',
                'pin.invalid': 'PIN phải gồm đúng 6 chữ số (0-9)!',
                'pin.saved': 'Đã cập nhật PIN!',
                'pin.removed': 'Đã xoá PIN!',
                'pin.confirmRemoval': 'Nhập PIN hiện tại để xác nhận xoá:',
                'logs.cleared': 'Đã xoá nhật ký',
                'debug.cleared': 'Đã xoá nhật ký gỡ lỗi',
                'all.cleared': 'Đã xoá toàn bộ nhật ký',
                'logs.clearConfirm': 'Xoá toàn bộ nhật ký hoạt động?',
                'debug.clearConfirm': 'Xoá toàn bộ nhật ký gỡ lỗi?',
                'all.clearConfirm': 'Xoá nhật ký hoạt động và nhật ký gỡ lỗi? Không thể hoàn tác.',
                'common.errorClearing': 'Lỗi khi xoá nhật ký',
                'common.confirm': 'Xác nhận',
                'btn.export': '📤 Xuất cơ sở dữ liệu',
                'btn.lock': '🔒 Khoá',
                'token.gate.title': 'Yêu cầu API Bearer Token',
                'token.gate.desc': 'Máy chủ VrtFido này được bảo vệ bằng Bearer token. Nhập token để truy cập Web CMS.',
                'token.gate.label': 'Bearer Token',
                'token.gate.placeholder': 'Nhập API Bearer token',
                'token.gate.unlock': '🔓 Mở khoá',
                'token.gate.invalid': 'Bearer token không đúng hoặc đã hết hạn.',
                'token.gate.empty': 'Vui lòng nhập Bearer token.',
                'token.gate.error': 'Không thể kiểm tra token.',
                'sec.apiToken.title': '🔐 API Bearer Token',
                'sec.apiToken.desc': 'Bắt buộc header Authorization: Bearer <token> cho các request API. Token được lưu an toàn trong database dưới dạng SHA-256 có salt.',
                'sec.apiToken.label': 'Bearer Token:',
                'sec.apiToken.placeholder': 'Nhập hoặc tạo ngẫu nhiên Bearer token',
                'sec.apiToken.active': 'Đang bật',
                'sec.apiToken.notConfigured': 'Chưa thiết lập',
                'sec.apiToken.generate': '🎲 Tạo ngẫu nhiên',
                'sec.apiToken.copy': '📋 Sao chép',
                'sec.apiToken.save': '💾 Lưu Token',
                'sec.apiToken.remove': '🗑️ Xoá Token',
                'sec.apiToken.saved': 'Đã lưu API Bearer token! Hãy sao lưu token để cấu hình cho extension và app Android.',
                'sec.apiToken.removed': 'Đã xoá API Bearer token.',
                'sec.apiToken.confirmRemove': 'Xoá API Bearer token? Các API sẽ không còn yêu cầu token.',
                'sec.apiToken.empty': 'Vui lòng nhập hoặc tạo Bearer token trước.',
                'sec.apiToken.updatedAt': 'Cập nhật: {t}',
                'sec.apiToken.copied': '✅ Đã chép',
                'export.title': 'Xác thực để xuất cơ sở dữ liệu',
                'export.desc': 'Xuất chứa toàn bộ khoá, vân tay, mã băm PIN và nhật ký. Hãy xác minh trước.',
                'export.method.label': 'Phương thức xác thực',
                'export.method.pin': '🔑 Mã PIN 6 số',
                'export.method.fp': '🖐️ Cảm biến vân tay USB',
                'export.pin.label': 'Nhập mã PIN 6 số của bạn:',
                'export.fp.label': 'Chạm cảm biến vân tay USB — nhả ra khi được nhắc.',
                'export.fp.waiting': 'Đang chờ vân tay…',
                'export.fp.timedOut': 'Quá thời gian xác minh (15s). Bấm "Xác minh lại" hoặc dùng PIN.',
                'export.confirm': '✔️ Xác minh & xuất',
                'export.cancel': '❌ Huỷ',
                'export.success': 'Đã tải xuống bản sao lưu',
                'export.failed': 'Xác thực thất bại',
                'export.badPin': 'PIN phải đúng 6 số',
                'export.noFp': 'Chưa có vân tay nào — cấu hình cảm biến USB trước hoặc dùng PIN.',
                'aaguid.title': '🪪 Hồ sơ định danh Authenticator (AAGUID)',
                'aaguid.desc': 'Quản lý các định danh AAGUID lưu trong cơ sở dữ liệu. Đổi hồ sơ có hiệu lực ngay với passkey tạo mới và GetInfo; passkey cũ không bị thay đổi.',
                'aaguid.h.name': 'Tên hồ sơ',
                'aaguid.h.uuid': 'AAGUID (UUID)',
                'aaguid.h.status': 'Trạng thái',
                'aaguid.h.actions': 'Thao tác',
                'aaguid.active': 'Đang dùng',
                'aaguid.builtin': 'Mặc định',
                'aaguid.use': '✔️ Dùng',
                'aaguid.addTitle': '➕ Thêm hồ sơ AAGUID tuỳ chỉnh',
                'aaguid.addDesc': 'Thêm định danh UUID 16-byte lưu trong cơ sở dữ liệu và tự động khôi phục khi khởi động lại daemon.',
                'aaguid.form.name': 'Tên hồ sơ:',
                'aaguid.form.namePh': 'Ví dụ: Hồ sơ công việc',
                'aaguid.form.uuid': 'UUID:',
                'aaguid.form.generate': '🎲 Tạo UUIDv4',
                'aaguid.form.activateNow': 'Chuyển sang hồ sơ này ngay sau khi lưu',
                'aaguid.form.save': '💾 Lưu hồ sơ',
                'aaguid.added': 'Đã lưu hồ sơ AAGUID!',
                'aaguid.activated': 'Đã đổi hồ sơ AAGUID đang dùng!',
                'aaguid.deleted': 'Đã xoá hồ sơ AAGUID!',
                'aaguid.confirmDelete': "Xoá hồ sơ '{name}'? Các passkey đã tạo trước đó vẫn được giữ nguyên.",
                'aaguid.nameRequired': 'Vui lòng nhập tên hồ sơ (1-60 ký tự).',
                'aaguid.uuidRequired': 'Vui lòng nhập UUID hợp lệ.',
                'tab.totp': '⏱️ Mã xác thực (OTP)',
                'totp.title': '⏱️ Tài khoản đã lưu (TOTP / HOTP)',
                'totp.desc': 'Tài khoản chuẩn RFC 6238 (TOTP) và RFC 4226 (HOTP) lưu trong cơ sở dữ liệu VrtFido (tự đồng bộ và sao lưu).',
                'totp.empty': 'Chưa có tài khoản OTP nào. Thêm tài khoản mới ở khung bên phải.',
                'totp.searchPh': 'Tìm dịch vụ, tài khoản hoặc loại (TOTP/HOTP)...',
                'totp.noMatch': 'Không có mã xác thực nào khớp với tìm kiếm.',
                'totp.addTitle': '➕ Thêm tài khoản & Công cụ OTP',
                'totp.addDesc': 'Dán khoá Base32, URI otpauth://, chuỗi Issuer|Account|KEY, tải ảnh QR hoặc quét bằng camera.',
                'totp.reset': '↺ Đặt lại',
                'totp.chooseQr': '🖼️ Chọn ảnh QR',
                'totp.camera': '📷 Camera',
                'totp.stop': '⏹ Dừng',
                'totp.cameraHint': 'Đưa mã QR vào trong khung camera',
                'totp.loadFile': '📄 Mở TXT',
                'totp.content': 'Nội dung (Base32 / otpauth:// / tag|tag|key):',
                'totp.otpType': 'Loại OTP:',
                'totp.timeBased': 'Theo thời gian (TOTP)',
                'totp.counterBased': 'Theo bộ đếm (HOTP)',
                'totp.counter': 'Bộ đếm:',
                'totp.extractedKey': 'Key trích xuất',
                'totp.copyKey': '📋 Copy key',
                'totp.currentCode': 'Mã xem trước',
                'totp.generatedOtpAuth': 'Nội dung otpauth:// mới & Xuất file',
                'totp.generatedHint': 'Sửa Dịch vụ và Tài khoản để tuỳ chỉnh bản ghi lưu và xuất URI/ảnh QR.',
                'totp.copyUri': 'Copy URI',
                'totp.dlTxt': 'TXT',
                'totp.dlSvg': 'QR SVG',
                'totp.dlPng': 'QR PNG',
                'totp.loadExport': '📤 QR / Xuất',
                'totp.fileBuilderTitle': '🧰 Tạo file backup theo tags (tag1|tag2|tag3)',
                'totp.fileBuilderDesc': 'Tạo file tag phân cách bằng | để dùng lại với nút Mở TXT.',
                'totp.generateContent': 'Generate content',
                'totp.addTag': 'Thêm tag:',
                'totp.add': 'Thêm',
                'totp.emptyTags': 'Chưa có tag nào. Nhập tag hoặc bấm Generate content.',
                'totp.previewContent': 'Nội dung xem trước:',
                'totp.download': 'Tải xuống',
                'totp.form.issuer': 'Dịch vụ / Issuer:',
                'totp.form.account': 'Tài khoản / Email:',
                'totp.form.algorithm': 'Thuật toán:',
                'totp.form.digits': 'Số chữ số:',
                'totp.form.period': 'Chu kỳ (giây):',
                'totp.form.save': '💾 Lưu tài khoản',
                'totp.copy': '📋 Sao chép',
                'totp.copied': '✅ Đã chép',
                'totp.delete': '🗑️ Xoá',
                'totp.added': 'Đã lưu tài khoản OTP!',
                'totp.deleted': 'Đã xoá tài khoản OTP.',
                'totp.confirmDelete': "Xoá tài khoản OTP '{name}'? Bạn sẽ không còn tạo được mã cho tài khoản này ở đây.",
                'totp.inputRequired': 'Vui lòng nhập khoá Base32 hoặc URI otpauth:// hợp lệ.',
                'totp.qrUnsupported': 'Trình duyệt không hỗ trợ đọc ảnh QR.',
                'totp.qrNotFound': 'Không tìm thấy mã QR trong ảnh này.',
                'totp.qrReadError': 'Không thể đọc mã QR từ ảnh này.',
                'totp.cameraUnsupported': 'Trình duyệt không hỗ trợ quét camera.',
                'totp.cameraError': 'Không thể mở camera để quét QR.'
            }
        };

        let currentLang = 'en';

        function t(key, vars) {
            const dict = I18N[currentLang] || I18N.en;
            let text = dict[key] || I18N.en[key] || key;
            if (vars) Object.keys(vars).forEach(k => { text = text.replace(`{${k}}`, vars[k]); });
            return text;
        }

        let authenticatorEnabledState = true;
        let apiTokenConfigured = false;
        let isTokenLocked = false;
        const API_TOKEN_STORAGE_KEY = 'vrtfido_api_token';

        function getStoredApiToken() {
            try { return (localStorage.getItem(API_TOKEN_STORAGE_KEY) || '').trim(); } catch (_) { return ''; }
        }

        function setStoredApiToken(token) {
            try {
                const clean = String(token || '').trim();
                if (clean) localStorage.setItem(API_TOKEN_STORAGE_KEY, clean);
                else localStorage.removeItem(API_TOKEN_STORAGE_KEY);
            } catch (_) {}
        }

        function clearStoredApiToken() {
            try { localStorage.removeItem(API_TOKEN_STORAGE_KEY); } catch (_) {}
        }

        function updateLockButtonVisibility() {
            const btn = document.getElementById('lockTokenBtn');
            if (btn) btn.style.display = (apiTokenConfigured && !isTokenLocked) ? 'inline-flex' : 'none';
        }

        function toggleTokenInputVisibility(inputId, btn) {
            const input = document.getElementById(inputId);
            if (!input) return;
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            if (btn) btn.textContent = show ? '🙈' : '👁️';
        }

        function showTokenGate(errorMsg) {
            isTokenLocked = true;
            stopStatusPolling();
            stopPendingPolling();
            stopTotpTimer();
            updateLockButtonVisibility();
            const errEl = document.getElementById('tokenGateError');
            if (errEl) {
                if (errorMsg) {
                    errEl.textContent = errorMsg;
                    errEl.style.display = 'block';
                } else {
                    errEl.textContent = '';
                    errEl.style.display = 'none';
                }
            }
            const modal = document.getElementById('tokenGateModal');
            if (modal) modal.style.display = 'flex';
            const input = document.getElementById('tokenGateInput');
            if (input) setTimeout(() => input.focus(), 50);
        }

        function hideTokenGate() {
            isTokenLocked = false;
            const modal = document.getElementById('tokenGateModal');
            if (modal) modal.style.display = 'none';
            const errEl = document.getElementById('tokenGateError');
            if (errEl) {
                errEl.textContent = '';
                errEl.style.display = 'none';
            }
            updateLockButtonVisibility();
        }

        async function apiFetch(url, options) {
            const opts = Object.assign({}, options || {});
            const headers = new Headers(opts.headers || {});
            const token = getStoredApiToken();
            if (token && !headers.has('Authorization')) {
                headers.set('Authorization', `Bearer ${token}`);
            }
            opts.headers = headers;
            const res = await fetch(url, opts);
            if (res.status === 401) {
                apiTokenConfigured = true;
                showTokenGate(t('token.gate.invalid'));
                throw new Error('HTTP 401: Unauthorized');
            }
            return res;
        }

        async function submitTokenGate() {
            const input = document.getElementById('tokenGateInput');
            const errEl = document.getElementById('tokenGateError');
            const btn = document.getElementById('tokenGateSubmitBtn');
            const candidate = (input ? input.value : '').trim();
            if (!candidate) {
                if (errEl) {
                    errEl.textContent = t('token.gate.empty');
                    errEl.style.display = 'block';
                }
                return;
            }
            if (btn) btn.disabled = true;
            try {
                const res = await fetch('/api/auth/status', {
                    headers: { 'Authorization': `Bearer ${candidate}` }
                });
                const json = await res.json();
                if (!json.success || !json.data) {
                    if (errEl) {
                        errEl.textContent = json.error || t('token.gate.error');
                        errEl.style.display = 'block';
                    }
                    return;
                }
                if (json.data.token_required && !json.data.authenticated) {
                    if (errEl) {
                        errEl.textContent = t('token.gate.invalid');
                        errEl.style.display = 'block';
                    }
                    return;
                }
                setStoredApiToken(candidate);
                if (input) input.value = '';
                apiTokenConfigured = !!json.data.token_required;
                hideTokenGate();
                await initDashboardAfterAuth();
            } catch (e) {
                if (errEl) {
                    errEl.textContent = t('token.gate.error') + ' ' + String(e.message || e);
                    errEl.style.display = 'block';
                }
            } finally {
                if (btn) btn.disabled = false;
            }
        }

        function lockWebSession() {
            clearStoredApiToken();
            credCache = [];
            totpAccountsCache = [];
            const credBody = document.getElementById('credTableBody');
            if (credBody) credBody.innerHTML = '';
            const totpList = document.getElementById('totpList');
            if (totpList) totpList.innerHTML = '';
            const verifyModal = document.getElementById('verifyModal');
            if (verifyModal) verifyModal.style.display = 'none';
            currentPromptId = null;
            showTokenGate('');
        }

        function generateApiToken() {
            const bytes = new Uint8Array(32);
            crypto.getRandomValues(bytes);
            let binary = '';
            bytes.forEach(b => { binary += String.fromCharCode(b); });
            const token = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            const input = document.getElementById('apiTokenInput');
            const toggleBtn = document.getElementById('apiTokenToggleVis');
            if (input) {
                input.value = token;
                input.type = 'text';
                if (toggleBtn) toggleBtn.textContent = '🙈';
            }
        }

        async function copyApiToken(btn) {
            const input = document.getElementById('apiTokenInput');
            const value = (input ? input.value : '').trim() || getStoredApiToken();
            if (!value) return;
            try {
                await navigator.clipboard.writeText(value);
                if (btn) {
                    const prev = btn.textContent;
                    btn.textContent = t('sec.apiToken.copied');
                    setTimeout(() => { btn.textContent = prev; }, 1200);
                }
            } catch (_) {
                prompt(t('sec.apiToken.copy'), value);
            }
        }

        function renderApiTokenStatus(status) {
            const enabled = !!(status && status.enabled);
            apiTokenConfigured = enabled;
            updateLockButtonVisibility();
            const badge = document.getElementById('apiTokenBadge');
            const removeBtn = document.getElementById('removeApiTokenBtn');
            const updatedEl = document.getElementById('apiTokenUpdatedAt');
            if (badge) {
                badge.classList.toggle('badge-online', enabled);
                badge.classList.toggle('badge-offline', !enabled);
                badge.textContent = t(enabled ? 'sec.apiToken.active' : 'sec.apiToken.notConfigured');
            }
            if (removeBtn) {
                removeBtn.style.display = enabled ? 'inline-flex' : 'none';
            }
            if (updatedEl) {
                if (enabled && status.updated_at) {
                    updatedEl.textContent = t('sec.apiToken.updatedAt', { t: status.updated_at });
                    updatedEl.style.display = 'block';
                } else {
                    updatedEl.textContent = '';
                    updatedEl.style.display = 'none';
                }
            }
        }

        async function loadApiTokenStatus() {
            try {
                const res = await apiFetch('/api/security/api-token');
                const json = await res.json();
                if (json.success && json.data) {
                    renderApiTokenStatus(json.data);
                }
            } catch (e) {
                console.error(e);
            }
        }

        async function submitApiToken() {
            const input = document.getElementById('apiTokenInput');
            const token = (input ? input.value : '').trim();
            if (!token) {
                alert(t('sec.apiToken.empty'));
                return;
            }
            try {
                const res = await apiFetch('/api/security/api-token', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token })
                });
                const json = await res.json();
                if (json.success && json.data) {
                    setStoredApiToken(token);
                    renderApiTokenStatus(json.data);
                    alert(t('sec.apiToken.saved'));
                    if (input) {
                        input.value = '';
                        input.type = 'password';
                        const toggleBtn = document.getElementById('apiTokenToggleVis');
                        if (toggleBtn) toggleBtn.textContent = '👁️';
                    }
                    fetchStatus();
                } else {
                    alert(t('common.error') + ': ' + (json.error || 'Failed to save token'));
                }
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        async function removeApiToken() {
            if (!confirm(t('sec.apiToken.confirmRemove'))) return;
            try {
                const res = await apiFetch('/api/security/api-token', { method: 'DELETE' });
                const json = await res.json();
                if (json.success && json.data) {
                    clearStoredApiToken();
                    renderApiTokenStatus(json.data);
                    alert(t('sec.apiToken.removed'));
                    fetchStatus();
                } else {
                    alert(t('common.error') + ': ' + (json.error || 'Failed to remove token'));
                }
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        function applyLanguage(lang) {
            currentLang = I18N[lang] ? lang : 'en';
            document.documentElement.lang = currentLang;
            document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
            document.querySelectorAll('[data-i18n-placeholder]').forEach(el => { el.placeholder = t(el.dataset.i18nPlaceholder); });
            document.querySelectorAll('.lang-btn').forEach(b => b.classList.toggle('active', b.dataset.lang === currentLang));
            renderAuthenticatorToggle(authenticatorEnabledState);
            refreshTableLayout(document, true);
        }

        async function loadSettings() {
            let language = 'en';
            try {
                const res = await apiFetch('/api/settings');
                const json = await res.json();
                if (json.success && json.data && json.data.language) language = json.data.language;
            } catch (e) {
                console.warn('settings unavailable, using default language', e);
            }
            applyLanguage(language);
            return language;
        }

        async function setLanguage(lang) {
            applyLanguage(lang);
            try {
                await apiFetch('/api/settings', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ language: currentLang })
                });
            } catch (e) {
                console.warn('could not persist language', e);
            }
            // Texts rendered by script (status, toggles, fingerprint suffix) refresh here.
            fetchStatus();
            loadCredentials();
            loadTotpAccounts();
            if (document.getElementById('tab-profiles')?.classList.contains('active')) loadAaguidProfiles();
        }

        function switchTab(tabId, btn) {
            const panel = document.getElementById(tabId);
            // A panel hidden for this viewport must never take over the screen.
            if (panel && panel.classList.contains('desktop-only') && isMobile()) {
                tabId = 'tab-creds';
                btn = null;
            }
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            const targetBtn = btn || (typeof event !== 'undefined' && event && event.target) || document.querySelector(`[onclick*="${tabId}"]`);
            if (targetBtn && targetBtn.classList) targetBtn.classList.add('active');
            const targetContent = document.getElementById(tabId);
            if (targetContent) targetContent.classList.add('active');
            // Cells clipped while the panel was hidden can only be measured now.
            requestAnimationFrame(() => refreshTableLayout(targetContent));
            if (tabId !== 'tab-totp') stopOtpCamera();
            if (tabId === 'tab-creds') loadCredentials();
            if (tabId === 'tab-totp') { loadTotpAccounts(); renderOtpTags(); }
            if (tabId === 'tab-security') { loadSecurity(); loadApiTokenStatus(); }
            if (tabId === 'tab-logs') loadAuditLogs();
            if (tabId === 'tab-debug') loadDebugLogs();
            if (tabId === 'tab-profiles') loadAaguidProfiles();
        }

        function renderAuthenticatorToggle(enabled) {
            authenticatorEnabledState = !!enabled;
            const btn = document.getElementById('authenticatorToggleBtn');
            const txt = document.getElementById('authenticatorToggleText');
            if (!btn || !txt) return;
            btn.classList.toggle('is-on', authenticatorEnabledState);
            btn.classList.toggle('is-off', !authenticatorEnabledState);
            btn.setAttribute('aria-checked', authenticatorEnabledState ? 'true' : 'false');
            btn.title = t('status.authToggleTitle');
            txt.innerText = t(authenticatorEnabledState ? 'status.authOn' : 'status.authOff');
        }

        async function toggleAuthenticator() {
            const btn = document.getElementById('authenticatorToggleBtn');
            if (btn) btn.disabled = true;
            try {
                const next = !authenticatorEnabledState;
                const res = await apiFetch('/api/authenticator', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ enabled: next })
                });
                const json = await res.json();
                if (json.success && json.data) {
                    renderAuthenticatorToggle(!!json.data.enabled);
                } else {
                    alert(t('common.error') + ': ' + (json.error || 'Toggle failed'));
                }
            } catch (e) {
                alert(t('common.error') + ': ' + e);
            } finally {
                if (btn) btn.disabled = false;
                fetchStatus();
            }
        }

        async function fetchStatus() {
            try {
                const res = await apiFetch('/api/status');
                const json = await res.json();
                if (json.success) {
                    const s = json.data;
                    renderAuthenticatorToggle(s.authenticator_enabled !== false);
                    // Toggle state classes instead of replacing className, so layout classes
                    // such as desktop-only survive the status refresh.
                    const uhidEl = document.getElementById('uhidStatus');
                    const uhidTxt = document.getElementById('uhidText');
                    uhidEl.classList.toggle('badge-online', !!s.uhid_connected);
                    uhidEl.classList.toggle('badge-offline', !s.uhid_connected);
                    uhidTxt.innerText = t(s.uhid_connected ? 'status.uhidOnline' : 'status.uhidOffline');

                    const usbEl = document.getElementById('usbSensorStatus');
                    const usbTxt = document.getElementById('usbSensorText');
                    usbEl.classList.toggle('badge-online', !!s.usb_sensor_connected);
                    usbEl.classList.toggle('badge-offline', !s.usb_sensor_connected);
                    usbTxt.innerText = t(s.usb_sensor_connected ? 'status.usbReady' : 'status.usbDisconnected');

                    if (document.getElementById('debugStatus')) {
                        document.getElementById('debugStatus').style.display = s.debug_mode ? 'inline-flex' : 'none';
                    }
                    if (document.getElementById('unlimitedFpStatus')) {
                        document.getElementById('unlimitedFpStatus').style.display = s.unlimited_fingerprints ? 'inline-flex' : 'none';
                    }
                    if (document.getElementById('fpLimitText')) {
                        document.getElementById('fpLimitText').innerText = t(s.unlimited_fingerprints ? 'sec.fp.limit' : 'sec.fp.limit');
                    }
                    if (document.getElementById('credCount')) {
                        document.getElementById('credCount').innerText = s.credentials_count;
                    }
                }
            } catch (e) {
                console.error(e);
            }
        }

        // Credentials are fetched in full, so filtering happens in the browser: typing in the
        // search box never hits the API and never loses the current result set ordering. The query
        // is read from the input at render time, so browser form-restore cannot desync the list.
        let credCache = [];

        function onCredSearch() {
            renderCredentials();
        }

        function renderCredentials() {
            const tbody = document.getElementById('credTableBody');
            const input = document.getElementById('credSearchInput');
            const q = (input ? input.value : '').trim().toLowerCase();
            const rows = q
                ? credCache.filter(c => [c.rp_id, c.user_name, c.user_display_name].some(v => (v || '').toLowerCase().includes(q)))
                : credCache;
            if (rows.length === 0) {
                const key = credCache.length === 0 ? 'creds.empty' : 'creds.noMatch';
                tbody.innerHTML = `<tr><td colspan="7" class="empty-row-cell" style="text-align: center; color: var(--text-muted); padding: 2rem;">${escapeHtml(t(key))}</td></tr>`;
                return;
            }
            tbody.innerHTML = rows.map(c => {
                const idAttr = escapeHtml(c.id);
                const uNameAttr = escapeHtml(c.user_name);
                const uDisplayAttr = escapeHtml(c.user_display_name);
                const rpIdAttr = escapeHtml(c.rp_id);
                return `
                    <tr>
                        <td><strong>${rpIdAttr}</strong></td>
                        <td>${uNameAttr}</td>
                        <td>${uDisplayAttr}</td>
                        <td><span style="font-weight:700; color:var(--accent);">${c.sign_count}</span></td>
                        <td style="color:var(--text-muted);">${c.created_at}</td>
                        <td style="color:var(--text-muted);">${c.last_used_at}</td>
                        <td class="actions-cell">
                            <button class="btn btn-secondary btn-sm btn-edit" data-id="${idAttr}" data-username="${uNameAttr}" data-displayname="${uDisplayAttr}">${escapeHtml(t('common.edit'))}</button>
                            <button class="btn btn-danger btn-sm btn-delete" data-id="${idAttr}" data-rpid="${rpIdAttr}">${escapeHtml(t('common.delete'))}</button>
                        </td>
                    </tr>
                `;
            }).join('');
            tbody.querySelectorAll('.btn-edit').forEach(btn => {
                btn.onclick = () => editCredential(btn.dataset.id, btn.dataset.username, btn.dataset.displayname);
            });
            tbody.querySelectorAll('.btn-delete').forEach(btn => {
                btn.onclick = () => deleteCredential(btn.dataset.id, btn.dataset.rpid);
            });
        }

        async function loadCredentials(sync) {
            if (sync) {
                try { await apiFetch('/api/database/sync', { method: 'POST' }); } catch (_) {}
            }
            const tbody = document.getElementById('credTableBody');
            try {
                const res = await apiFetch('/api/credentials');
                const json = await res.json();
                if (json.success && Array.isArray(json.data)) {
                    credCache = json.data;
                    renderCredentials();
                } else {
                    credCache = [];
                    tbody.innerHTML = `<tr><td colspan="7" class="empty-row-cell" style="color:var(--danger);">${escapeHtml(t('common.errorLoading'))}: ${escapeHtml(json.error || '')}</td></tr>`;
                }
            } catch (e) {
                tbody.innerHTML = `<tr><td colspan="7" class="empty-row-cell" style="color:var(--danger);">${escapeHtml(t('common.errorLoading'))}: ${e}</td></tr>`;
            }
        }

        async function editCredential(id, oldName, oldDisplay) {
            const newName = prompt(t('creds.promptUser'), oldName);
            if (newName === null) return;
            const newDisplay = prompt(t('creds.promptDisplay'), oldDisplay);
            if (newDisplay === null) return;

            const res = await apiFetch(`/api/credentials/${id}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ user_name: newName, user_display_name: newDisplay })
            });
            const json = await res.json();
            if (json.success) {
                loadCredentials();
            } else {
                alert(t('common.error') + ': ' + json.error);
            }
        }

        async function deleteCredential(id, rpId) {
            if (!confirm(t('creds.confirmDelete', { rp: rpId }))) return;
            const res = await apiFetch(`/api/credentials/${id}`, { method: 'DELETE' });
            const json = await res.json();
            if (json.success) {
                loadCredentials();
            } else {
                alert(t('common.error') + ': ' + json.error);
            }
        }

        async function loadSecurity() {
            try {
                const res = await apiFetch('/api/security');
                const json = await res.json();
                if (json.success) {
                    const sec = json.data.settings;
                    const fps = json.data.fingerprints;

                    const pinBadge = document.getElementById('pinBadge');
                    const oldGroup = document.getElementById('oldPinGroup');
                    const removeBtn = document.getElementById('removePinBtn');
                    const newPinLabel = document.getElementById('newPinLabel');

                    if (sec.pin_enabled) {
                        pinBadge.classList.remove('badge-offline');
                        pinBadge.classList.add('badge-online');
                        pinBadge.innerText = t('sec.pin.active');
                        oldGroup.style.display = 'block';
                        removeBtn.style.display = 'inline-flex';
                        newPinLabel.innerText = t('sec.pin.replace');
                    } else {
                        pinBadge.classList.remove('badge-online');
                        pinBadge.classList.add('badge-offline');
                        pinBadge.innerText = t('sec.pin.notConfigured');
                        oldGroup.style.display = 'none';
                        removeBtn.style.display = 'none';
                        newPinLabel.innerText = t('sec.pin.new');
                    }

                    document.getElementById('fpCount').innerText = fps.length;
                    const fpTbody = document.getElementById('fpTableBody');
                    if (fps.length > 0) {
                        fpTbody.innerHTML = fps.map(f => `
                            <tr>
                                <td>${escapeHtml(t('sec.fp.slot', { n: f.slot_index }))}</td>
                                <td><strong>${escapeHtml(f.name)}</strong></td>
                                <td style="color:var(--text-muted);">${f.enrolled_at}</td>
                                <td class="actions-cell"><button class="btn btn-danger btn-sm" onclick="deleteFp(${f.id})">${escapeHtml(t('common.delete'))}</button></td>
                            </tr>
                        `).join('');
                    } else {
                        fpTbody.innerHTML = `<tr><td colspan="4" class="empty-row-cell" style="text-align: center; color: var(--text-muted);">${escapeHtml(t('sec.fp.empty'))}</td></tr>`;
                    }
                }
            } catch (e) {
                console.error(e);
            }
        }

        async function submitPin() {
            const pin = document.getElementById('newPinInput').value.trim();
            const oldPin = document.getElementById('oldPinInput').value.trim();

            if (pin.length !== 6 || !/^\d+$/.test(pin)) {
                alert(t('pin.invalid'));
                return;
            }

            const payload = { pin };
            if (document.getElementById('oldPinGroup').style.display !== 'none') {
                payload.old_pin = oldPin;
            }

            const res = await apiFetch('/api/security/pin', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const json = await res.json();
            if (json.success) {
                alert(t('pin.saved'));
                document.getElementById('newPinInput').value = '';
                document.getElementById('oldPinInput').value = '';
                loadSecurity();
            } else {
                alert(t('common.error') + ': ' + json.error);
            }
        }

        async function removePin() {
            const current_pin = prompt(t('pin.confirmRemoval'));
            if (!current_pin) return;

            const res = await apiFetch('/api/security/pin', {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ current_pin })
            });
            const json = await res.json();
            if (json.success) {
                alert(t('pin.removed'));
                loadSecurity();
            } else {
                alert(t('common.error') + ': ' + json.error);
            }
        }

        async function loadAaguidProfiles() {
            try {
                const res = await apiFetch('/api/aaguid/profiles');
                const json = await res.json();
                if (json.success && json.data) {
                    renderAaguidProfiles(json.data);
                }
            } catch (e) {
                console.error(e);
            }
        }

        function renderAaguidProfiles(data) {
            const badge = document.getElementById('activeAaguidBadge');
            if (badge) badge.textContent = data.active_aaguid || '--';
            const tbody = document.getElementById('aaguidTableBody');
            if (!tbody) return;
            const rows = data.profiles || [];
            tbody.innerHTML = rows.map(p => {
                const statusBadge = p.active
                    ? `<span class="badge-status badge-online">${escapeHtml(t('aaguid.active'))}</span>`
                    : (p.builtin ? `<span style="color:var(--text-muted);font-size:0.8rem;">${escapeHtml(t('aaguid.builtin'))}</span>` : '<span style="color:var(--text-muted);">--</span>');
                const useBtn = p.active
                    ? ''
                    : `<button class="btn btn-primary btn-sm" onclick="activateAaguidProfile('${escapeHtml(p.id)}')">${escapeHtml(t('aaguid.use'))}</button>`;
                const delBtn = (p.builtin || p.name === 'CLI Custom')
                    ? ''
                    : `<button class="btn btn-danger btn-sm" onclick="deleteAaguidProfile('${escapeHtml(p.aaguid)}', '${escapeHtml(p.name)}')">${escapeHtml(t('common.delete'))}</button>`;
                return `
                    <tr>
                        <td><strong>${escapeHtml(p.name)}</strong></td>
                        <td class="mono-code" title="${escapeHtml(p.aaguid)}">${escapeHtml(p.aaguid)}</td>
                        <td>${statusBadge}</td>
                        <td class="actions-cell">${useBtn}${delBtn}</td>
                    </tr>
                `;
            }).join('');
            refreshTableLayout(document.getElementById('tab-profiles'), true);
        }

        function generateAaguidUuid() {
            let uuid = '';
            if (window.crypto && typeof window.crypto.randomUUID === 'function') {
                uuid = window.crypto.randomUUID();
            } else {
                const bytes = new Uint8Array(16);
                window.crypto.getRandomValues(bytes);
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
                uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
            }
            const input = document.getElementById('aaguidUuidInput');
            if (input) input.value = uuid.toLowerCase();
        }

        async function addAaguidProfile() {
            const nameEl = document.getElementById('aaguidNameInput');
            const uuidEl = document.getElementById('aaguidUuidInput');
            const activateEl = document.getElementById('aaguidActivateNow');
            const name = (nameEl ? nameEl.value : '').trim();
            const uuid = (uuidEl ? uuidEl.value : '').trim();
            if (!name || name.length > 60) {
                alert(t('aaguid.nameRequired'));
                return;
            }
            if (!uuid) {
                alert(t('aaguid.uuidRequired'));
                return;
            }
            const activate = !!(activateEl && activateEl.checked);
            try {
                const res = await apiFetch('/api/aaguid/profiles', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, uuid, activate })
                });
                const json = await res.json();
                if (json.success) {
                    if (nameEl) nameEl.value = '';
                    if (uuidEl) uuidEl.value = '';
                    renderAaguidProfiles(json.data);
                    fetchStatus();
                    alert(t('aaguid.added'));
                } else {
                    alert(t('common.error') + ': ' + json.error);
                }
            } catch (e) {
                alert(t('common.error') + ': ' + String(e));
            }
        }

        async function activateAaguidProfile(id) {
            try {
                const res = await apiFetch('/api/aaguid/active', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id })
                });
                const json = await res.json();
                if (json.success) {
                    renderAaguidProfiles(json.data);
                    fetchStatus();
                    alert(t('aaguid.activated'));
                } else {
                    alert(t('common.error') + ': ' + json.error);
                }
            } catch (e) {
                alert(t('common.error') + ': ' + String(e));
            }
        }

        async function deleteAaguidProfile(uuid, name) {
            if (!confirm(t('aaguid.confirmDelete', { name }))) return;
            try {
                const res = await apiFetch('/api/aaguid/profiles/' + encodeURIComponent(uuid), {
                    method: 'DELETE'
                });
                const json = await res.json();
                if (json.success) {
                    renderAaguidProfiles(json.data);
                    fetchStatus();
                    alert(t('aaguid.deleted'));
                } else {
                    alert(t('common.error') + ': ' + json.error);
                }
            } catch (e) {
                alert(t('common.error') + ': ' + String(e));
            }
        }

        // START 6-STAGE USB FINGERPRINT ENROLLMENT (NON-BLOCKING)
        async function addFingerprint() {
            const nameInput = document.getElementById('fpNameInput');
            const name = nameInput.value.trim();
            if (!name) {
                alert(t('fp.nameRequired'));
                return;
            }

            document.getElementById('enrollModal').style.display = 'flex';
            document.getElementById('enrollStepDesc').innerText = t('enroll.initializing');
            document.getElementById('enrollActionPrompt').innerText = t('enroll.connecting');
            document.getElementById('enrollProgressBar').style.width = '10%';
            document.getElementById('enrollIcon').innerText = '🖐️';

            const res = await apiFetch('/api/security/fingerprints/enroll/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name })
            });
            const json = await res.json();
            if (!json.success) {
                alert(t('common.error') + ': ' + json.error);
                document.getElementById('enrollModal').style.display = 'none';
                return;
            }

            if (enrollInterval) clearInterval(enrollInterval);
            enrollInterval = setInterval(pollEnrollProgress, 250);
        }

        async function pollEnrollProgress() {
            try {
                const res = await apiFetch('/api/security/fingerprints/enroll/status');
                const json = await res.json();
                if (json.success && json.data) {
                    const p = json.data;
                    if (p.active) {
                        const pct = Math.round((p.stage / p.total_stages) * 100);
                        document.getElementById('enrollProgressBar').style.width = pct + '%';
                        document.getElementById('enrollStepDesc').innerText = t('enroll.stage', { n: p.stage });
                        document.getElementById('enrollActionPrompt').innerText = p.message;
                        document.getElementById('enrollIcon').innerText = p.status === 'finger_lift' ? '👆' : '🖐️';
                    } else if (p.status === 'completed') {
                        clearInterval(enrollInterval);
                        enrollInterval = null;
                        document.getElementById('enrollProgressBar').style.width = '100%';
                        document.getElementById('enrollIcon').innerText = '✅';
                        document.getElementById('enrollStepDesc').innerText = t('enroll.success');
                        document.getElementById('enrollActionPrompt').innerText = t('enroll.captured');
                        setTimeout(() => {
                            document.getElementById('enrollModal').style.display = 'none';
                            document.getElementById('fpNameInput').value = '';
                            loadSecurity();
                        }, 1200);
                    } else if (p.status === 'error') {
                        clearInterval(enrollInterval);
                        enrollInterval = null;
                        document.getElementById('enrollIcon').innerText = '❌';
                        document.getElementById('enrollStepDesc').innerText = t('enroll.failed');
                        document.getElementById('enrollActionPrompt').innerText = p.error || t('enroll.error');
                        setTimeout(() => {
                            document.getElementById('enrollModal').style.display = 'none';
                        }, 2500);
                    }
                }
            } catch (e) {
                console.error(e);
            }
        }

        async function cancelEnrollment() {
            if (enrollInterval) {
                clearInterval(enrollInterval);
                enrollInterval = null;
            }
            await apiFetch('/api/security/fingerprints/enroll/cancel', { method: 'POST' });
            document.getElementById('enrollModal').style.display = 'none';
        }

        async function deleteFp(id) {
            if (!confirm(t('fp.deleteConfirm'))) return;
            const res = await apiFetch(`/api/security/fingerprints/${id}`, { method: 'DELETE' });
            const json = await res.json();
            if (json.success) {
                loadSecurity();
            } else {
                alert(t('common.error') + ': ' + json.error);
            }
        }

        async function loadAuditLogs(sync) {
            if (sync) {
                try { await apiFetch('/api/database/sync', { method: 'POST' }); } catch (_) {}
            }
            const tbody = document.getElementById('auditTableBody');
            try {
                const res = await apiFetch('/api/logs');
                const json = await res.json();
                if (json.success && json.data.length > 0) {
                    tbody.innerHTML = json.data.map(l => {
                        const statusClass = l.status === 'SUCCESS' ? 'tag-status-success' : 'tag-status-rejected';
                        const opClass = l.operation.includes('Make') ? 'tag-op tag-make' : 'tag-op tag-get';
                        return `
                            <tr>
                                <td style="color:var(--text-muted); font-size:0.8rem;">${l.created_at}</td>
                                <td><strong>${escapeHtml(l.rp_id)}</strong></td>
                                <td><span class="${opClass}">${escapeHtml(l.operation)}</span></td>
                                <td><code>${escapeHtml(l.auth_method)}</code></td>
                                <td><span class="${statusClass}">${l.status}</span></td>
                                <td style="color:var(--text-muted);">${escapeHtml(l.details || '')}</td>
                            </tr>
                        `;
                    }).join('');
                } else {
                    tbody.innerHTML = `<tr><td colspan="6" class="empty-row-cell" style="text-align:center; color:var(--text-muted);">${escapeHtml(t('logs.empty'))}</td></tr>`;
                }
            } catch (e) {
                tbody.innerHTML = `<tr><td colspan="6" class="empty-row-cell" style="color:var(--danger);">${escapeHtml(t('common.errorLoadingLogs'))}: ${e}</td></tr>`;
            }
        }

        async function loadDebugLogs(sync) {
            if (sync) {
                try { await apiFetch('/api/database/sync', { method: 'POST' }); } catch (_) {}
            }
            const tbody = document.getElementById('debugTableBody');
            try {
                const res = await apiFetch('/api/debug-logs');
                const json = await res.json();
                if (json.success && json.data.length > 0) {
                    tbody.innerHTML = json.data.map(d => `
                        <tr>
                            <td style="color:var(--text-muted); font-size:0.8rem;">${d.created_at}</td>
                            <td><span class="badge-status" style="background:rgba(56,189,248,0.15); color:var(--accent);">${d.level}</span></td>
                            <td><strong>${escapeHtml(d.component)}</strong></td>
                            <td><code style="word-break:break-all;">${escapeHtml(d.message)}</code></td>
                        </tr>
                    `).join('');
                } else {
                    tbody.innerHTML = `<tr><td colspan="4" class="empty-row-cell" style="text-align:center; color:var(--text-muted);">${escapeHtml(t('debug.empty'))}</td></tr>`;
                }
            } catch (e) {
                tbody.innerHTML = `<tr><td colspan="4" class="empty-row-cell" style="color:var(--danger);">${escapeHtml(t('common.error'))}: ${e}</td></tr>`;
            }
        }

        async function cleanAuditLogs() {
            if (!confirm(t('logs.clearConfirm'))) return;
            try {
                const res = await apiFetch('/api/logs', { method: 'DELETE' });
                const json = await res.json();
                if (json.success) {
                    loadAuditLogs();
                } else {
                    alert(t('common.errorClearing') + ': ' + json.error);
                }
            } catch (e) {
                alert("Error: " + e);
            }
        }

        async function cleanDebugLogs() {
            if (!confirm("Are you sure you want to clear all Debug Logs?")) return;
            try {
                const res = await apiFetch('/api/debug-logs', { method: 'DELETE' });
                const json = await res.json();
                if (json.success) {
                    loadDebugLogs();
                } else {
                    alert("Error clearing debug logs: " + json.error);
                }
            } catch (e) {
                alert("Error: " + e);
            }
        }

        async function cleanAllLogs() {
            if (!confirm("Are you sure you want to clear ALL logs (both Audit and Debug)?")) return;
            try {
                const res = await apiFetch('/api/logs/clean', { method: 'POST' });
                const json = await res.json();
                if (json.success) {
                    loadAuditLogs();
                    loadDebugLogs();
                } else {
                    alert(t('common.errorClearing') + ': ' + json.error);
                }
            } catch (e) {
                alert("Error: " + e);
            }
        }

        // --- POLLING REAL-TIME WEBAUTHN REQUEST MODAL ---
        async function pollPendingVerification() {
            try {
                const res = await apiFetch('/api/verify/pending');
                const json = await res.json();
                if (json.success && json.data) {
                    const p = json.data;
                    const isNewPrompt = (currentPromptId !== p.request_id);
                    currentPromptId = p.request_id;

                    document.getElementById('modalRpId').innerText = p.rp_id;
                    const opText = p.operation === 'MakeCredential' ? 'Register New Passkey' : 'Authenticate Sign-in';
                    document.getElementById('modalTitle').innerText = opText;

                    const accountSelectArea = document.getElementById('modalAccountSelectionArea');
                    const accountSelect = document.getElementById('modalAccountSelect');

                    if (p.accounts && p.accounts.length > 1) {
                        accountSelectArea.style.display = 'block';
                        document.getElementById('modalUserDesc').innerText = '';

                        if (isNewPrompt) {
                            accountSelect.innerHTML = '';
                            p.accounts.forEach(acc => {
                                const opt = document.createElement('option');
                                opt.value = acc.id;
                                const displayName = acc.user_display_name && acc.user_display_name !== acc.user_name 
                                    ? ` (${acc.user_display_name})` 
                                    : '';
                                opt.text = `${acc.user_name}${displayName}`;
                                accountSelect.appendChild(opt);
                            });
                            if (p.selected_credential_id) {
                                accountSelect.value = p.selected_credential_id;
                            } else if (p.accounts.length > 0) {
                                accountSelect.value = p.accounts[0].id;
                            }

                            accountSelect.onchange = async () => {
                                if (currentPromptId && accountSelect.value) {
                                    await apiFetch('/api/verify/select', {
                                        method: 'POST',
                                        headers: { 'Content-Type': 'application/json' },
                                        body: JSON.stringify({
                                            request_id: currentPromptId,
                                            credential_id: accountSelect.value
                                        })
                                    });
                                }
                            };
                        }
                    } else {
                        accountSelectArea.style.display = 'none';
                        accountSelect.innerHTML = '';
                        document.getElementById('modalUserDesc').innerText = p.user_name ? `Account: ${p.user_name}` : '';
                    }

                    // Three states: setup (no PIN yet), verify (PIN / sensor), and "remembered"
                    // (this app run already verified - only an explicit Approve is left to click).
                    const remembered = p.session_remembered === true;
                    const rememberToggle = document.getElementById('rememberToggle');
                    document.getElementById('modalRememberedView').style.display = remembered ? 'block' : 'none';
                    document.getElementById('modalSetupView').style.display = (!remembered && !p.is_security_setup) ? 'block' : 'none';
                    document.getElementById('modalVerifyView').style.display = (!remembered && p.is_security_setup) ? 'block' : 'none';
                    document.getElementById('rememberRow').style.display = remembered ? 'none' : 'flex';

                    if (isNewPrompt) {
                        rememberToggle.checked = p.remember_requested === true;
                    }

                    if (!remembered && p.is_security_setup && isNewPrompt) {
                        setTimeout(() => {
                            if (document.activeElement !== accountSelect) {
                                document.getElementById('verifyPinInput').focus();
                            }
                        }, 100);
                    }

                    if (isNewPrompt) {
                        document.getElementById('verifyModal').style.display = 'flex';
                    }
                } else {
                    if (currentPromptId !== null) {
                        document.getElementById('verifyModal').style.display = 'none';
                        currentPromptId = null;
                        loadCredentials();
                        loadAuditLogs();
                    }
                }
            } catch (e) {
                // Ignore network errors in poll
            }
        }

        // The USB sensor approves on its own background thread, so the checkbox has to reach the
        // server immediately instead of only travelling with the Approve click.
        async function onRememberToggle() {
            const enabled = document.getElementById('rememberToggle').checked;
            try {
                await apiFetch('/api/verify/remember', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ enabled })
                });
            } catch (e) {
                // A failed sync only costs the convenience: the next approval asks for the PIN again.
            }
        }

        async function submitModalApproval(method) {
            if (!currentPromptId) return;
            let pin = null;

            if (method === 'SETUP') {
                pin = document.getElementById('setupPinInput').value.trim();
                if (pin.length !== 6 || !/^\d+$/.test(pin)) {
                    alert("Activation PIN must be exactly 6 digits!");
                    return;
                }
            } else if (method === 'PIN') {
                pin = document.getElementById('verifyPinInput').value.trim();
                if (pin.length !== 6 || !/^\d+$/.test(pin)) {
                    alert("PIN must be exactly 6 digits!");
                    return;
                }
            }

            const accountSelect = document.getElementById('modalAccountSelect');
            const credential_id = (accountSelect && accountSelect.value) ? accountSelect.value : null;
            const remember = document.getElementById('rememberToggle').checked;

            const res = await apiFetch('/api/verify/approve', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ request_id: currentPromptId, method, pin, credential_id, remember })
            });
            const json = await res.json();
            if (json.success) {
                document.getElementById('verifyModal').style.display = 'none';
                document.getElementById('verifyPinInput').value = '';
                document.getElementById('setupPinInput').value = '';
                currentPromptId = null;
                setTimeout(() => { loadCredentials(); loadAuditLogs(); }, 500);
            } else {
                alert("Authentication error: " + json.error);
            }
        }
        async function submitModalReject() {
            if (!currentPromptId) return;
            await apiFetch('/api/verify/reject', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ request_id: currentPromptId, reason: "Rejected on Web CMS" })
            });
            document.getElementById('verifyModal').style.display = 'none';
            currentPromptId = null;
            loadAuditLogs();
        }

        // -------- DATABASE EXPORT (auth required) --------
        let currentExportMethod = 'PIN';

        function chooseExportMethod(method) {
            currentExportMethod = method;
            const pinBtn = document.getElementById('exportMethodPin');
            const fpBtn = document.getElementById('exportMethodFp');
            const pinView = document.getElementById('exportPinView');
            const fpView = document.getElementById('exportFpView');
            const pinInput = document.getElementById('exportPinInput');
            pinBtn.classList.toggle('active', method === 'PIN');
            fpBtn.classList.toggle('active', method === 'FINGERPRINT');
            pinView.style.display = method === 'PIN' ? '' : 'none';
            fpView.style.display = method === 'FINGERPRINT' ? '' : 'none';
            document.getElementById('exportPinStatus').textContent = '';
            document.getElementById('exportFpStatus').textContent = t('export.fp.waiting');
            if (method === 'PIN') {
                setTimeout(() => pinInput && pinInput.focus(), 0);
            }
        }

        async function openExportModal() {
            // Decide the default method based on what's actually configured.
            let pinOk = false;
            let fpCount = 0;
            try {
                const sec = await apiFetch('/api/security').then(r => r.json());
                if (sec && sec.success) {
                    pinOk = !!sec.data.settings.pin_enabled;
                    fpCount = sec.data.fingerprints ? sec.data.fingerprints.length : 0;
                    // Some responses put fingerprints under different keys; trust whichever list is populated.
                    if (!fpCount && Array.isArray(sec.data.fp)) fpCount = sec.data.fp.length;
                }
            } catch (e) {
                // Fall through; both buttons still show.
            }
            currentExportMethod = pinOk ? 'PIN' : (fpCount > 0 ? 'FINGERPRINT' : 'PIN');
            chooseExportMethod(currentExportMethod);
            if (!pinOk && fpCount === 0) {
                document.getElementById('exportPinStatus').textContent =
                    '\u26A0\uFE0F Set a PIN or enroll a fingerprint first.';
            }
            document.getElementById('exportModal').style.display = 'flex';
            if (currentExportMethod === 'PIN') {
                setTimeout(() => document.getElementById('exportPinInput').focus(), 50);
            }
        }

        function closeExportModal() {
            document.getElementById('exportModal').style.display = 'none';
            document.getElementById('exportPinInput').value = '';
            document.getElementById('exportPinStatus').textContent = '';
            document.getElementById('exportFpStatus').textContent = t('export.fp.waiting');
            const btn = document.getElementById('exportConfirmBtn');
            btn.disabled = false;
            btn.textContent = t('export.confirm');
        }

        async function submitExport(method) {
            const btn = document.getElementById('exportConfirmBtn');
            const statusPin = document.getElementById('exportPinStatus');
            const statusFp = document.getElementById('exportFpStatus');
            statusPin.textContent = '';
            statusFp.textContent = method === 'FINGERPRINT' ? t('export.fp.waiting') : statusFp.textContent;

            let payload;
            if (method === 'PIN') {
                const pin = document.getElementById('exportPinInput').value || '';
                if (!/^\d{6}$/.test(pin)) {
                    statusPin.textContent = t('export.badPin');
                    return;
                }
                payload = { method: 'PIN', pin };
            } else {
                payload = { method: 'FINGERPRINT' };
                btn.disabled = true;
                btn.textContent = t('export.fp.waiting');
            }

            try {
                const res = await apiFetch('/api/database/export/auth', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const json = await res.json();
                if (json.success) {
                    downloadExport(json.data);
                    alert(t('export.success'));
                    closeExportModal();
                    loadAuditLogs();
                } else {
                    const msg = json.message || t('export.failed');
                    if (method === 'PIN') statusPin.textContent = msg;
                    else statusFp.textContent = msg;
                }
            } catch (e) {
                const msg = String(e && e.message || e);
                if (method === 'PIN') statusPin.textContent = msg;
                else statusFp.textContent = msg;
            } finally {
                btn.disabled = false;
                btn.textContent = t('export.confirm');
            }
        }

        function downloadExport(payload) {
            const dt = new Date();
            const pad = n => String(n).padStart(2, '0');
            const stamp = dt.getFullYear() + pad(dt.getMonth() + 1) + pad(dt.getDate())
                + '-' + pad(dt.getHours()) + pad(dt.getMinutes()) + pad(dt.getSeconds());
            const filename = 'vrtfido-export-' + stamp + '.json';
            const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 0);
        }

        function escapeHtml(str) {
            if (!str) return '';
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        // --- TOTP / HOTP AUTHENTICATOR & OTP2FAWEB TOOLS ---
        const OTP_QR_QUIET_ZONE = 32;
        const OTP_BASE32_RE = /^[A-Z2-7]+=*$/;
        let totpAccountsCache = [];
        let totpTickTimer = null;
        let totpLoading = false;
        let otpExtractedSecret = '';
        let otpPreviewRawCode = '';
        let otpCameraStream = null;
        let otpCameraFrameId = 0;
        let otpCameraActive = false;
        let otpQrPreviewUrl = '';
        let otpTags = [];
        let otpDraggedTagIndex = null;

        function formatTotpCode(code) {
            const s = String(code || '');
            if (s.length === 6) return s.slice(0, 3) + ' ' + s.slice(3);
            if (s.length === 8) return s.slice(0, 4) + ' ' + s.slice(4);
            return s;
        }

        function sanitizeOtpFilename(val) {
            return String(val || '').trim().replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|^\.+|-+$/g, '');
        }

        function sanitizeOtpFilenameInput(ev) {
            ev.currentTarget.value = sanitizeOtpFilename(ev.currentTarget.value);
        }

        function getOtpMode() {
            const checked = document.querySelector('input[name="otpMode"]:checked');
            return checked && checked.value === 'hotp' ? 'hotp' : 'totp';
        }

        function setOtpMode(mode) {
            const target = mode === 'hotp' ? 'hotp' : 'totp';
            const radio = document.querySelector(`input[name="otpMode"][value="${target}"]`);
            if (radio) radio.checked = true;
            document.getElementById('otpModeTotpLabel')?.classList.toggle('active', target === 'totp');
            document.getElementById('otpModeHotpLabel')?.classList.toggle('active', target === 'hotp');
            const counterGroup = document.getElementById('otpHotpCounterGroup');
            const periodGroup = document.getElementById('otpPeriodGroup');
            if (counterGroup) counterGroup.style.display = target === 'hotp' ? '' : 'none';
            if (periodGroup) periodGroup.style.display = target === 'totp' ? '' : 'none';
        }

        function normalizeBase32Client(value) {
            return String(value || '').replace(/[\s-]/g, '').toUpperCase();
        }

        function extractBase32FromText(value) {
            const matches = String(value || '').match(/[A-Z2-7][A-Z2-7=-]{14,}[A-Z2-7=]/gi) || [];
            const valid = matches
                .map(normalizeBase32Client)
                .filter(s => s.replace(/=+$/g, '').length >= 16 && OTP_BASE32_RE.test(s));
            valid.sort((a, b) => b.length - a.length);
            return valid[0] || '';
        }

        function parseOtpContentClient(value) {
            const trimmed = String(value || '').trim();
            if (!trimmed) return { secret: '', issuer: '', account: '', mode: null, algorithm: null, digits: null, period: null, counter: null };
            const uriStart = trimmed.toLowerCase().indexOf('otpauth://');
            if (uriStart !== -1) {
                const uriText = trimmed.slice(uriStart).split(/\s+/)[0];
                try {
                    const uri = new URL(uriText);
                    const host = (uri.host || '').toLowerCase();
                    const mode = host === 'hotp' ? 'hotp' : (host === 'totp' ? 'totp' : null);
                    const label = decodeURIComponent(uri.pathname.replace(/^\//, ''));
                    const hasColon = label.includes(':');
                    const labelIssuer = hasColon ? label.split(':')[0].trim() : '';
                    const labelAccount = hasColon ? label.split(':').slice(1).join(':').trim() : label.trim();
                    const alg = (uri.searchParams.get('algorithm') || '').toUpperCase();
                    const digitsVal = Number(uri.searchParams.get('digits'));
                    const periodVal = Number(uri.searchParams.get('period'));
                    const counterVal = Number(uri.searchParams.get('counter'));
                    return {
                        secret: normalizeBase32Client(uri.searchParams.get('secret') || '').replace(/=+$/g, ''),
                        issuer: (uri.searchParams.get('issuer') || labelIssuer || '').trim(),
                        account: labelAccount,
                        mode,
                        algorithm: ['SHA1', 'SHA256', 'SHA512'].includes(alg) ? alg : null,
                        digits: digitsVal === 6 || digitsVal === 8 ? digitsVal : null,
                        period: Number.isFinite(periodVal) && periodVal >= 10 && periodVal <= 120 ? Math.floor(periodVal) : null,
                        counter: Number.isFinite(counterVal) && counterVal >= 0 ? Math.floor(counterVal) : null
                    };
                } catch {
                    return { secret: '', issuer: '', account: '', mode: null, algorithm: null, digits: null, period: null, counter: null };
                }
            }
            if (trimmed.includes('|')) {
                const parts = trimmed.split('|').map(p => p.trim()).filter(Boolean);
                const secret = [...parts].reverse().map(extractBase32FromText).find(Boolean) || '';
                if (secret) {
                    return {
                        secret: secret.replace(/=+$/g, ''),
                        issuer: parts.length > 1 ? parts[0] : '',
                        account: parts.length > 2 ? parts[1] : '',
                        mode: null, algorithm: null, digits: null, period: null, counter: null
                    };
                }
            }
            const direct = extractBase32FromText(trimmed);
            return { secret: direct.replace(/=+$/g, ''), issuer: '', account: '', mode: null, algorithm: null, digits: null, period: null, counter: null };
        }

        function base32ToBytesClient(base32) {
            const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
            const clean = String(base32 || '').replace(/=+$/g, '');
            const bytes = [];
            let bits = 0, value = 0;
            for (const ch of clean) {
                const idx = alphabet.indexOf(ch);
                if (idx === -1) throw new Error('Invalid Base32 character: ' + ch);
                value = (value << 5) | idx;
                bits += 5;
                if (bits >= 8) {
                    bytes.push((value >>> (bits - 8)) & 255);
                    bits -= 8;
                }
            }
            return new Uint8Array(bytes);
        }

        function buildGeneratedOtpAuthUri() {
            if (!otpExtractedSecret) return '';
            const mode = getOtpMode();
            const issuer = document.getElementById('totpIssuerInput').value.trim();
            const account = document.getElementById('totpAccountInput').value.trim();
            const alg = document.getElementById('totpAlgorithmInput').value || 'SHA1';
            const digits = Number(document.getElementById('totpDigitsInput').value || 6);
            const period = Math.max(10, Math.min(120, Number(document.getElementById('totpPeriodInput').value || 30)));
            const counter = Math.max(0, Math.floor(Number(document.getElementById('otpCounterInput').value || 0)));
            const labelParts = [issuer, account].filter(Boolean).map(encodeURIComponent);
            const params = new URLSearchParams({ secret: otpExtractedSecret, digits: String(digits) });
            if (issuer) params.set('issuer', issuer);
            if (alg !== 'SHA1') params.set('algorithm', alg);
            if (mode === 'totp') params.set('period', String(period));
            else params.set('counter', String(counter));
            return `otpauth://${mode}/${labelParts.join(':') || 'OTP'}?${params.toString()}`;
        }

        function getOtpExportBaseName() {
            const issuer = document.getElementById('totpIssuerInput').value.trim();
            const account = document.getElementById('totpAccountInput').value.trim();
            return sanitizeOtpFilename([issuer, account].filter(Boolean).join('-')) || 'otp-auth';
        }

        function updateGeneratedOtpAuth() {
            const uri = buildGeneratedOtpAuthUri();
            const uriEl = document.getElementById('otpGeneratedUri');
            if (uriEl) uriEl.value = uri;
            const hasSecret = !!otpExtractedSecret;
            for (const id of ['otpCopyKeyBtn', 'otpSaveAccountBtn', 'otpCopyUriBtn', 'otpDlTxtBtn', 'otpDlSvgBtn', 'otpDlPngBtn', 'otpGenerateTagsBtn']) {
                const el = document.getElementById(id);
                if (el) el.disabled = !hasSecret;
            }
            const keyEl = document.getElementById('otpExtractedKey');
            if (keyEl) keyEl.textContent = otpExtractedSecret || '--';
        }

        function handleOtpContentChange() {
            const raw = document.getElementById('otpContentInput').value;
            const parsed = parseOtpContentClient(raw);
            otpExtractedSecret = parsed.secret;
            if (parsed.issuer) document.getElementById('totpIssuerInput').value = parsed.issuer;
            if (parsed.account) document.getElementById('totpAccountInput').value = parsed.account;
            if (parsed.mode) setOtpMode(parsed.mode);
            if (parsed.algorithm) document.getElementById('totpAlgorithmInput').value = parsed.algorithm;
            if (parsed.digits) document.getElementById('totpDigitsInput').value = String(parsed.digits);
            if (parsed.period) document.getElementById('totpPeriodInput').value = String(parsed.period);
            if (parsed.counter !== null) document.getElementById('otpCounterInput').value = String(parsed.counter);
            updateGeneratedOtpAuth();
            refreshOtpPreview();
        }

        function handleOtpModeChange() {
            setOtpMode(getOtpMode());
            updateGeneratedOtpAuth();
            refreshOtpPreview();
        }

        function handleOtpCounterInput() {
            const el = document.getElementById('otpCounterInput');
            const val = Number(el.value);
            if (!Number.isFinite(val) || val < 0) el.value = '0';
            else el.value = String(Math.floor(val));
            updateGeneratedOtpAuth();
            refreshOtpPreview();
        }

        function bumpPreviewHotpCounter() {
            const el = document.getElementById('otpCounterInput');
            const next = Math.max(0, Math.floor(Number(el.value || 0)) + 1);
            el.value = String(next);
            updateGeneratedOtpAuth();
            refreshOtpPreview();
        }

        async function refreshOtpPreview() {
            const codeEl = document.getElementById('otpPreviewCode');
            const metaEl = document.getElementById('otpPreviewMeta');
            const errEl = document.getElementById('otpPreviewError');
            const copyBtn = document.getElementById('otpCopyPreviewBtn');
            const fillEl = document.getElementById('otpPreviewProgressFill');
            const trackEl = document.getElementById('otpPreviewProgressTrack');

            if (!otpExtractedSecret) {
                otpPreviewRawCode = '';
                if (codeEl) codeEl.textContent = '--- ---';
                if (metaEl) metaEl.textContent = '';
                if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
                if (copyBtn) copyBtn.disabled = true;
                if (fillEl) fillEl.style.width = '0%';
                return;
            }

            const mode = getOtpMode();
            const alg = document.getElementById('totpAlgorithmInput').value || 'SHA1';
            const digits = Number(document.getElementById('totpDigitsInput').value || 6);
            const period = Math.max(10, Math.min(120, Number(document.getElementById('totpPeriodInput').value || 30)));
            const counterVal = Math.max(0, Math.floor(Number(document.getElementById('otpCounterInput').value || 0)));

            try {
                let code = '';
                let remaining = 0;
                if (window.crypto && window.crypto.subtle) {
                    const keyBytes = base32ToBytesClient(otpExtractedSecret);
                    const hashName = alg === 'SHA256' ? 'SHA-256' : (alg === 'SHA512' ? 'SHA-512' : 'SHA-1');
                    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: hashName }, false, ['sign']);
                    const nowSec = Math.floor(Date.now() / 1000);
                    const stepCounter = mode === 'totp' ? Math.floor(nowSec / period) : counterVal;
                    remaining = mode === 'totp' ? period - (nowSec % period) : 0;
                    const buf = new ArrayBuffer(8);
                    const view = new DataView(buf);
                    view.setUint32(0, Math.floor(stepCounter / 0x100000000));
                    view.setUint32(4, stepCounter >>> 0);
                    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
                    const offset = mac[mac.length - 1] & 0x0f;
                    const binary =
                        ((mac[offset] & 0x7f) << 24) |
                        ((mac[offset + 1] & 0xff) << 16) |
                        ((mac[offset + 2] & 0xff) << 8) |
                        (mac[offset + 3] & 0xff);
                    code = String(binary % Math.pow(10, digits)).padStart(digits, '0');
                } else {
                    const res = await apiFetch('/api/totp/preview', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ secret: otpExtractedSecret, otp_type: mode, algorithm: alg, digits, period, counter: counterVal })
                    });
                    const json = await res.json();
                    if (!json.success || !json.data) throw new Error(json.error || 'Preview failed');
                    code = json.data.code;
                    remaining = json.data.remaining_seconds || 0;
                }

                otpPreviewRawCode = code;
                if (codeEl) codeEl.textContent = formatTotpCode(code);
                if (copyBtn) copyBtn.disabled = false;
                if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
                if (mode === 'totp') {
                    if (metaEl) metaEl.textContent = ` · ${remaining}s / ${period}s`;
                    if (trackEl) trackEl.style.display = '';
                    if (fillEl) {
                        fillEl.style.width = `${Math.max(0, Math.min(100, Math.round((remaining / period) * 100)))}%`;
                        fillEl.classList.toggle('expiring', remaining <= 5);
                    }
                } else {
                    if (metaEl) metaEl.textContent = ` · #${counterVal}`;
                    if (trackEl) trackEl.style.display = 'none';
                }
            } catch (e) {
                otpPreviewRawCode = '';
                if (codeEl) codeEl.textContent = '--- ---';
                if (copyBtn) copyBtn.disabled = true;
                if (errEl) { errEl.style.display = ''; errEl.textContent = String(e.message || e); }
            }
        }

        function resetOtpBuilder() {
            stopOtpCamera();
            if (otpQrPreviewUrl) { URL.revokeObjectURL(otpQrPreviewUrl); otpQrPreviewUrl = ''; }
            const img = document.getElementById('otpQrPreviewImg');
            if (img) { img.style.display = 'none'; img.removeAttribute('src'); }
            const qrErr = document.getElementById('otpQrError');
            if (qrErr) { qrErr.style.display = 'none'; qrErr.textContent = ''; }
            document.getElementById('otpContentInput').value = '';
            document.getElementById('totpIssuerInput').value = '';
            document.getElementById('totpAccountInput').value = '';
            document.getElementById('totpAlgorithmInput').value = 'SHA1';
            document.getElementById('totpDigitsInput').value = '6';
            document.getElementById('totpPeriodInput').value = '30';
            document.getElementById('otpCounterInput').value = '0';
            setOtpMode('totp');
            otpExtractedSecret = '';
            otpPreviewRawCode = '';
            otpTags = [];
            document.getElementById('otpTagInput').value = '';
            document.getElementById('otpTagFilename').value = 'otp-tags.txt';
            renderOtpTags();
            updateGeneratedOtpAuth();
            refreshOtpPreview();
        }

        function showOtpQrError(msg) {
            const el = document.getElementById('otpQrError');
            if (!el) return;
            if (msg) { el.textContent = msg; el.style.display = ''; }
            else { el.textContent = ''; el.style.display = 'none'; }
        }

        async function normalizeQrSvgFile(file) {
            const isSvg = file.type === 'image/svg+xml' || file.name.toLowerCase().endsWith('.svg');
            if (!isSvg) return { file, isSvg: false };
            const svgText = await file.text();
            const viewBox = svgText.match(/viewBox=["']\s*[-\d.]+\s+[-\d.]+\s+([\d.]+)\s+([\d.]+)\s*["']/i);
            if (!viewBox || /<svg\b[^>]*\swidth=/i.test(svgText) || /<svg\b[^>]*\sheight=/i.test(svgText)) {
                return { file, isSvg: true };
            }
            const size = Math.max(Number(viewBox[1]), Number(viewBox[2]));
            if (!Number.isFinite(size) || size <= 0) return { file, isSvg: true };
            const patched = svgText.replace(/<svg\b/i, `<svg width="${size}px" height="${size}px"`);
            return { file: new File([patched], file.name, { type: 'image/svg+xml' }), isSvg: true };
        }

        function loadHtmlImage(src) {
            return new Promise((resolve, reject) => {
                const img = new Image();
                img.onload = () => resolve(img);
                img.onerror = () => reject(new Error(t('totp.qrReadError')));
                img.src = src;
            });
        }

        async function handleOtpQrFile(event) {
            const input = event.currentTarget;
            const rawFile = input.files && input.files[0];
            showOtpQrError('');
            if (!rawFile) return;
            try {
                if (typeof window.jsQR !== 'function') throw new Error(t('totp.qrUnsupported'));
                if (otpQrPreviewUrl) URL.revokeObjectURL(otpQrPreviewUrl);
                const { file, isSvg } = await normalizeQrSvgFile(rawFile);
                otpQrPreviewUrl = URL.createObjectURL(file);
                const previewImg = document.getElementById('otpQrPreviewImg');
                if (previewImg) { previewImg.src = otpQrPreviewUrl; previewImg.style.display = 'block'; }

                const canvas = document.createElement('canvas');
                const ctx = canvas.getContext('2d', { willReadFrequently: true });
                if (!ctx) throw new Error(t('totp.qrUnsupported'));

                const draw = (src, w, h) => {
                    canvas.width = w + OTP_QR_QUIET_ZONE * 2;
                    canvas.height = h + OTP_QR_QUIET_ZONE * 2;
                    ctx.fillStyle = '#fff';
                    ctx.fillRect(0, 0, canvas.width, canvas.height);
                    ctx.drawImage(src, OTP_QR_QUIET_ZONE, OTP_QR_QUIET_ZONE, w, h);
                };

                try {
                    if (isSvg) throw new Error('use img element for svg');
                    const bitmap = await createImageBitmap(file);
                    draw(bitmap, bitmap.width, bitmap.height);
                    bitmap.close();
                } catch {
                    const img = await loadHtmlImage(otpQrPreviewUrl);
                    draw(img, img.naturalWidth, img.naturalHeight);
                }

                const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                const result = window.jsQR(imgData.data, imgData.width, imgData.height);
                if (!result || !result.data) throw new Error(t('totp.qrNotFound'));
                document.getElementById('otpContentInput').value = result.data;
                handleOtpContentChange();
            } catch (e) {
                showOtpQrError(String(e.message || e));
            } finally {
                input.value = '';
            }
        }

        async function handleOtpTextFile(event) {
            const input = event.currentTarget;
            const file = input.files && input.files[0];
            if (!file) return;
            try {
                document.getElementById('otpContentInput').value = await file.text();
                handleOtpContentChange();
            } catch (e) {
                showOtpQrError(String(e.message || e));
            } finally {
                input.value = '';
            }
        }

        async function toggleOtpCamera() {
            if (otpCameraActive) { stopOtpCamera(); return; }
            showOtpQrError('');
            try {
                if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof window.jsQR !== 'function') {
                    throw new Error(t('totp.cameraUnsupported'));
                }
                const video = document.getElementById('otpCameraVideo');
                const wrap = document.getElementById('otpCameraWrap');
                const btn = document.getElementById('otpCameraBtn');
                otpCameraActive = true;
                if (wrap) wrap.style.display = 'block';
                if (btn) btn.textContent = t('totp.stop');
                otpCameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
                video.srcObject = otpCameraStream;
                await video.play();
                scanOtpCameraFrame();
            } catch (e) {
                stopOtpCamera();
                showOtpQrError(String(e.message || e || t('totp.cameraError')));
            }
        }

        function stopOtpCamera() {
            if (otpCameraFrameId) { cancelAnimationFrame(otpCameraFrameId); otpCameraFrameId = 0; }
            if (otpCameraStream) { otpCameraStream.getTracks().forEach(tr => tr.stop()); otpCameraStream = null; }
            otpCameraActive = false;
            const video = document.getElementById('otpCameraVideo');
            if (video) video.srcObject = null;
            const wrap = document.getElementById('otpCameraWrap');
            if (wrap) wrap.style.display = 'none';
            const btn = document.getElementById('otpCameraBtn');
            if (btn) btn.textContent = t('totp.camera');
        }

        function scanOtpCameraFrame() {
            if (!otpCameraActive) return;
            const video = document.getElementById('otpCameraVideo');
            if (video && video.videoWidth > 0 && video.videoHeight > 0 && typeof window.jsQR === 'function') {
                const canvas = document.createElement('canvas');
                const ctx = canvas.getContext('2d', { willReadFrequently: true });
                if (ctx) {
                    canvas.width = video.videoWidth;
                    canvas.height = video.videoHeight;
                    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
                    const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                    const result = window.jsQR(imgData.data, imgData.width, imgData.height);
                    if (result && result.data) {
                        document.getElementById('otpContentInput').value = result.data;
                        stopOtpCamera();
                        handleOtpContentChange();
                        return;
                    }
                }
            }
            otpCameraFrameId = requestAnimationFrame(scanOtpCameraFrame);
        }

        function downloadOtpBlob(content, filename, mime) {
            const blob = new Blob([content], { type: mime });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 0);
        }

        function createQrInstanceForUri(uri) {
            if (typeof window.qrcode !== 'function') throw new Error('QR generator unavailable');
            const qr = window.qrcode(0, 'M');
            qr.addData(uri);
            qr.make();
            return qr;
        }

        async function copyOtpExtractedKey(btn) {
            if (!otpExtractedSecret) return;
            await copyTotpCode(otpExtractedSecret, btn);
        }

        async function copyOtpPreviewCode(btn) {
            if (!otpPreviewRawCode) return;
            await copyTotpCode(otpPreviewRawCode, btn);
        }

        async function copyGeneratedOtpAuth(btn) {
            const uri = buildGeneratedOtpAuthUri();
            if (!uri) return;
            await copyTotpCode(uri, btn);
        }

        function downloadOtpAuthTxt() {
            const uri = buildGeneratedOtpAuthUri();
            if (!uri) return;
            downloadOtpBlob(uri, `${getOtpExportBaseName()}.txt`, 'text/plain;charset=utf-8');
        }

        function downloadOtpAuthQrSvg() {
            const uri = buildGeneratedOtpAuthUri();
            if (!uri) return;
            const qr = createQrInstanceForUri(uri);
            downloadOtpBlob(qr.createSvgTag({ cellSize: 8, margin: 4 }), `${getOtpExportBaseName()}.svg`, 'image/svg+xml;charset=utf-8');
        }

        async function downloadOtpAuthQrPng() {
            const uri = buildGeneratedOtpAuthUri();
            if (!uri) return;
            const qr = createQrInstanceForUri(uri);
            const cellSize = 8, margin = cellSize * 4;
            const size = qr.getModuleCount() * cellSize + margin * 2;
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');
            if (!ctx) return;
            canvas.width = size;
            canvas.height = size;
            ctx.fillStyle = '#fff';
            ctx.fillRect(0, 0, size, size);
            ctx.translate(margin, margin);
            qr.renderTo2dContext(ctx, cellSize);
            const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
            if (blob) downloadOtpBlob(blob, `${getOtpExportBaseName()}.png`, 'image/png');
        }

        // --- TAG BACKUP FILE BUILDER ---
        function renderOtpTags() {
            const box = document.getElementById('otpTagBox');
            const previewEl = document.getElementById('otpTagPreview');
            const dlBtn = document.getElementById('otpTagDownloadBtn');
            const previewText = otpTags.join('|');
            if (previewEl) previewEl.value = previewText;
            if (dlBtn) dlBtn.disabled = !previewText;
            if (!box) return;
            if (!otpTags.length) {
                box.innerHTML = `<span class="card-subtitle" style="margin:0;">${escapeHtml(t('totp.emptyTags'))}</span>`;
                return;
            }
            box.innerHTML = otpTags.map((tag, i) => `
                <div class="otp-tag-chip" role="listitem" draggable="true" data-idx="${i}"
                     ondragstart="handleOtpTagDragStart(event, ${i})"
                     ondragend="otpDraggedTagIndex = null">
                    <span>${escapeHtml(tag)}</span>
                    <button type="button" class="otp-tag-remove" onclick="event.stopPropagation(); removeOtpTag(${i})">×</button>
                </div>
            `).join('');
        }

        function addOtpTag() {
            const input = document.getElementById('otpTagInput');
            const items = String(input.value || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
            if (!items.length) return;
            otpTags = otpTags.concat(items);
            input.value = '';
            renderOtpTags();
        }

        function handleOtpTagKeydown(ev) {
            if (ev.key !== 'Enter') return;
            ev.preventDefault();
            addOtpTag();
        }

        function removeOtpTag(index) {
            otpTags = otpTags.filter((_, i) => i !== index);
            renderOtpTags();
        }

        function handleOtpTagDragStart(ev, idx) {
            otpDraggedTagIndex = idx;
            ev.dataTransfer?.setData('text/plain', otpTags[idx]);
        }

        function handleOtpTagDragOver(ev) {
            ev.preventDefault();
            if (otpDraggedTagIndex === null) return;
            const box = ev.currentTarget;
            const hovered = ev.target.closest('.otp-tag-chip');
            let dropIdx = otpTags.length;
            if (hovered && box.contains(hovered)) {
                const els = Array.from(box.querySelectorAll('.otp-tag-chip'));
                const hIdx = els.indexOf(hovered);
                if (hIdx !== -1) {
                    const rect = hovered.getBoundingClientRect();
                    dropIdx = hIdx + (ev.clientY > rect.top + rect.height / 2 ? 1 : 0);
                }
            }
            const nextIdx = dropIdx > otpDraggedTagIndex ? dropIdx - 1 : dropIdx;
            if (nextIdx < 0 || nextIdx >= otpTags.length || nextIdx === otpDraggedTagIndex) return;
            const next = otpTags.slice();
            const [moved] = next.splice(otpDraggedTagIndex, 1);
            next.splice(nextIdx, 0, moved);
            otpTags = next;
            otpDraggedTagIndex = nextIdx;
            renderOtpTags();
        }

        function generateOtpTags() {
            const issuer = document.getElementById('totpIssuerInput').value.trim();
            const account = document.getElementById('totpAccountInput').value.trim();
            otpTags = [issuer, account, otpExtractedSecret].filter(Boolean);
            const nameParts = ['otp-tags', issuer, account].filter(Boolean).join('-');
            document.getElementById('otpTagFilename').value = `${sanitizeOtpFilename(nameParts) || 'otp-tags'}.txt`;
            renderOtpTags();
        }

        function downloadOtpTagFile() {
            const preview = otpTags.join('|');
            if (!preview) return;
            const safeName = sanitizeOtpFilename(document.getElementById('otpTagFilename').value) || 'otp-tags.txt';
            downloadOtpBlob(preview, safeName, 'text/plain;charset=utf-8');
        }

        // --- SAVED ACCOUNTS LIST (DB-BACKED) ---
        function onTotpSearch() {
            renderTotpAccounts(true);
        }

        function renderTotpAccounts(resetScroll = false) {
            const listEl = document.getElementById('totpList');
            const countEl = document.getElementById('totpCount');
            const searchInput = document.getElementById('totpSearchInput');
            const searchCountEl = document.getElementById('totpSearchCount');
            if (countEl) countEl.textContent = String(totpAccountsCache.length);
            if (!listEl) return;

            const q = (searchInput ? searchInput.value : '').trim().toLowerCase();
            const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
            const rows = tokens.length
                ? totpAccountsCache.filter(acc => {
                    const haystack = [acc.issuer, acc.account_name, acc.otp_type, acc.algorithm]
                        .map(v => String(v || ''))
                        .join(' ')
                        .toLowerCase();
                    return tokens.every(tok => haystack.includes(tok));
                })
                : totpAccountsCache;

            if (searchCountEl) {
                if (q && totpAccountsCache.length > 0) {
                    searchCountEl.textContent = `${rows.length}/${totpAccountsCache.length}`;
                    searchCountEl.style.display = '';
                } else {
                    searchCountEl.textContent = '';
                    searchCountEl.style.display = 'none';
                }
            }

            if (!rows.length) {
                const key = totpAccountsCache.length === 0 ? 'totp.empty' : 'totp.noMatch';
                listEl.innerHTML = `<p class="card-subtitle" style="margin: 0.5rem 0;">${escapeHtml(t(key))}</p>`;
                listEl.scrollTop = 0;
                return;
            }

            const prevScrollTop = resetScroll ? 0 : listEl.scrollTop;
            listEl.innerHTML = rows.map(acc => {
                const isHotp = acc.otp_type === 'hotp';
                const title = acc.issuer || acc.account_name || 'Account';
                const subtitle = acc.issuer && acc.account_name ? acc.account_name : '';
                const pct = isHotp ? 0 : Math.max(0, Math.min(100, Math.round((acc.remaining_seconds / Math.max(1, acc.period)) * 100)));
                const expiring = !isHotp && acc.remaining_seconds <= 5 ? ' expiring' : '';
                const deleteLabel = (acc.issuer ? acc.issuer + ' — ' : '') + acc.account_name;
                const badgeCls = isHotp ? 'otp-type-badge hotp' : 'otp-type-badge';
                const metaRight = isHotp
                    ? `<span data-totp-cnt="${escapeHtml(acc.id)}">#${Number(acc.counter || 0)}</span>`
                    : `<span data-totp-rem="${escapeHtml(acc.id)}">${acc.remaining_seconds}s</span>`;
                const hotpBtn = isHotp
                    ? `<button type="button" class="btn btn-secondary btn-sm" onclick="incrementSavedHotp('${escapeHtml(acc.id)}')">+1</button>`
                    : '';
                const track = isHotp
                    ? ''
                    : `<div class="totp-progress-track"><div class="totp-progress-fill${expiring}" data-totp-bar="${escapeHtml(acc.id)}" style="width: ${pct}%;"></div></div>`;
                return `
                    <div class="totp-item" data-totp-id="${escapeHtml(acc.id)}">
                        <div class="totp-item-header">
                            <div>
                                <div class="totp-issuer">${escapeHtml(title)}<span class="${badgeCls}">${isHotp ? 'HOTP' : 'TOTP'}</span></div>
                                ${subtitle ? `<div class="totp-account">${escapeHtml(subtitle)}</div>` : ''}
                            </div>
                            <div class="totp-meta">
                                <span>${escapeHtml(acc.algorithm)} · ${acc.digits}d</span>
                                ${metaRight}
                            </div>
                        </div>
                        <div class="totp-code-row">
                            <span class="totp-code">${escapeHtml(formatTotpCode(acc.code))}</span>
                            <div class="action-bar" style="gap: 0.35rem; flex-wrap: wrap;">
                                ${hotpBtn}
                                <button type="button" class="btn btn-secondary btn-sm" onclick="copyTotpCode('${escapeHtml(acc.code)}', this)">${escapeHtml(t('totp.copy'))}</button>
                                <button type="button" class="btn btn-secondary btn-sm" onclick="loadSavedOtpToBuilder('${escapeHtml(acc.id)}')">${escapeHtml(t('totp.loadExport'))}</button>
                                <button type="button" class="btn btn-danger btn-sm" onclick="deleteTotpAccount('${escapeHtml(acc.id)}', '${escapeHtml(deleteLabel).replace(/'/g, '&#39;')}')">${escapeHtml(t('totp.delete'))}</button>
                            </div>
                        </div>
                        ${track}
                    </div>
                `;
            }).join('');
            listEl.scrollTop = prevScrollTop;
        }

        async function loadTotpAccounts() {
            if (totpLoading) return;
            totpLoading = true;
            try {
                const res = await apiFetch('/api/totp');
                const json = await res.json();
                if (!json.success || !json.data) throw new Error(json.error || 'Failed to load OTP accounts');
                totpAccountsCache = Array.isArray(json.data.accounts) ? json.data.accounts : [];
                renderTotpAccounts();
            } catch (e) {
                const listEl = document.getElementById('totpList');
                if (listEl) listEl.innerHTML = `<p class="card-subtitle" style="color:var(--danger);">${escapeHtml(t('common.error'))}: ${escapeHtml(String(e.message || e))}</p>`;
            } finally {
                totpLoading = false;
            }
        }

        async function incrementSavedHotp(id) {
            try {
                const res = await apiFetch(`/api/totp/${encodeURIComponent(id)}/increment`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: '{}'
                });
                const json = await res.json();
                if (!json.success) throw new Error(json.error || 'Failed to increment counter');
                await loadTotpAccounts();
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        async function loadSavedOtpToBuilder(id) {
            try {
                const res = await apiFetch(`/api/totp/${encodeURIComponent(id)}/export`);
                const json = await res.json();
                if (!json.success || !json.data) throw new Error(json.error || 'Failed to load account');
                const d = json.data;
                document.getElementById('otpContentInput').value = d.otpauth_uri;
                otpExtractedSecret = d.secret_base32;
                document.getElementById('totpIssuerInput').value = d.issuer || '';
                document.getElementById('totpAccountInput').value = d.account_name || '';
                document.getElementById('totpAlgorithmInput').value = d.algorithm || 'SHA1';
                document.getElementById('totpDigitsInput').value = String(d.digits || 6);
                document.getElementById('totpPeriodInput').value = String(d.period || 30);
                document.getElementById('otpCounterInput').value = String(d.counter || 0);
                setOtpMode(d.otp_type || 'totp');
                updateGeneratedOtpAuth();
                refreshOtpPreview();
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        function tickTotpCountdowns() {
            const tabActive = document.getElementById('tab-totp')?.classList.contains('active');
            if (!tabActive) return;
            if (otpExtractedSecret && getOtpMode() === 'totp') refreshOtpPreview();
            if (!totpAccountsCache.length) return;
            let needReload = false;
            for (const acc of totpAccountsCache) {
                if (acc.otp_type === 'hotp') continue;
                acc.remaining_seconds = Math.max(0, Number(acc.remaining_seconds || 0) - 1);
                if (acc.remaining_seconds === 0) {
                    needReload = true;
                }
                const remEl = document.querySelector(`[data-totp-rem="${CSS.escape(acc.id)}"]`);
                if (remEl) remEl.textContent = `${acc.remaining_seconds}s`;
                const barEl = document.querySelector(`[data-totp-bar="${CSS.escape(acc.id)}"]`);
                if (barEl) {
                    const pct = Math.max(0, Math.min(100, Math.round((acc.remaining_seconds / Math.max(1, acc.period)) * 100)));
                    barEl.style.width = `${pct}%`;
                    barEl.classList.toggle('expiring', acc.remaining_seconds <= 5);
                }
            }
            if (needReload) loadTotpAccounts();
        }

        function startTotpTimer() {
            if (totpTickTimer) clearInterval(totpTickTimer);
            totpTickTimer = setInterval(tickTotpCountdowns, 1000);
        }

        function stopTotpTimer() {
            if (totpTickTimer) {
                clearInterval(totpTickTimer);
                totpTickTimer = null;
            }
        }

        async function addTotpAccount() {
            if (!otpExtractedSecret) {
                alert(t('totp.inputRequired'));
                return;
            }
            const otp_type = getOtpMode();
            const issuer = document.getElementById('totpIssuerInput').value.trim();
            const account_name = document.getElementById('totpAccountInput').value.trim();
            const algorithm = document.getElementById('totpAlgorithmInput').value;
            const digits = Number(document.getElementById('totpDigitsInput').value || 6);
            const period = Number(document.getElementById('totpPeriodInput').value || 30);
            const counter = Math.max(0, Math.floor(Number(document.getElementById('otpCounterInput').value || 0)));

            try {
                const res = await apiFetch('/api/totp', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        otp_type,
                        issuer: issuer || null,
                        account_name: account_name || null,
                        secret: otpExtractedSecret,
                        algorithm,
                        digits,
                        period,
                        counter
                    })
                });
                const json = await res.json();
                if (!json.success) throw new Error(json.error || 'Failed to save OTP account');
                alert(t('totp.added'));
                await loadTotpAccounts();
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        async function deleteTotpAccount(id, label) {
            if (!confirm(t('totp.confirmDelete', { name: label }))) return;
            try {
                const res = await apiFetch(`/api/totp/${encodeURIComponent(id)}`, { method: 'DELETE' });
                const json = await res.json();
                if (!json.success) throw new Error(json.error || 'Failed to delete TOTP account');
                await loadTotpAccounts();
            } catch (e) {
                alert(t('common.error') + ': ' + String(e.message || e));
            }
        }

        async function copyTotpCode(code, btn) {
            try {
                await navigator.clipboard.writeText(String(code));
                if (btn) {
                    const prev = btn.textContent;
                    btn.textContent = t('totp.copied');
                    setTimeout(() => { btn.textContent = prev; }, 1200);
                }
            } catch (e) {
                prompt(t('totp.copy'), String(code));
            }
        }

        // Init: check Bearer token auth first before fetching protected data or starting pollers.
        let statusPollInterval = null;
        function startStatusPolling() {
            if (statusPollInterval) clearInterval(statusPollInterval);
            statusPollInterval = setInterval(fetchStatus, 4000);
        }
        function stopStatusPolling() {
            if (statusPollInterval) {
                clearInterval(statusPollInterval);
                statusPollInterval = null;
            }
        }
        let pendingPollInterval = null;
        function startPendingPolling() {
            if (pendingPollInterval) clearInterval(pendingPollInterval);
            pendingPollInterval = setInterval(pollPendingVerification, 1000);
        }
        function stopPendingPolling() {
            if (pendingPollInterval) {
                clearInterval(pendingPollInterval);
                pendingPollInterval = null;
            }
        }

        async function initDashboardAfterAuth() {
            await loadSettings();
            refreshTableLayout();
            fetchStatus();
            loadCredentials();
            loadTotpAccounts();
            loadApiTokenStatus();
            startStatusPolling();
            startPendingPolling();
            startTotpTimer();
        }

        async function checkAuthAndInit() {
            try {
                const token = getStoredApiToken();
                const headers = token ? { 'Authorization': `Bearer ${token}` } : {};
                const res = await fetch('/api/auth/status', { headers });
                const json = await res.json();
                if (json.success && json.data && json.data.token_required) {
                    apiTokenConfigured = true;
                    if (!json.data.authenticated) {
                        applyLanguage(currentLang);
                        showTokenGate(token ? t('token.gate.invalid') : '');
                        return;
                    }
                } else {
                    apiTokenConfigured = false;
                }
            } catch (e) {
                console.warn('auth status check failed', e);
            }
            hideTokenGate();
            await initDashboardAfterAuth();
        }

        MOBILE_QUERY.addEventListener('change', () => requestAnimationFrame(() => refreshTableLayout()));
        document.addEventListener('visibilitychange', () => {
            if (document.hidden || isTokenLocked) {
                stopStatusPolling();
                stopPendingPolling();
                stopTotpTimer();
            } else {
                fetchStatus();
                pollPendingVerification();
                if (document.getElementById('tab-totp')?.classList.contains('active')) loadTotpAccounts();
                startStatusPolling();
                startPendingPolling();
                startTotpTimer();
            }
        });
        checkAuthAndInit();
    </script>
</body>
</html>
"#,
    )
}

async fn favicon_ico() -> impl IntoResponse {
    const FAVICON: &[u8] = include_bytes!("../assets/favicon.ico");
    ([(header::CONTENT_TYPE, "image/x-icon")], FAVICON)
}

/// The logo the dashboard header draws, and the one a browser uses for the tab
/// and for "add to home screen". Every one of them comes from the same artwork
/// as the tray, the extension and the Android launcher (`tools/gen-icons.py`).
async fn icon_svg() -> impl IntoResponse {
    const ICON: &[u8] = include_bytes!("../assets/vrtfido.svg");
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        ICON,
    )
}

async fn icon_png() -> impl IntoResponse {
    const ICON: &[u8] = include_bytes!("../assets/icon-192.png");
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        ICON,
    )
}

async fn vendor_jsqr_js() -> impl IntoResponse {
    const JS: &[u8] = include_bytes!("../assets/vendor/jsqr.js");
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        JS,
    )
}

async fn vendor_qrcode_js() -> impl IntoResponse {
    const JS: &[u8] = include_bytes!("../assets/vendor/qrcode.js");
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        JS,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::SecurityEngine;
    use crate::sensor::UsbSensor;

    fn create_test_state() -> AppState {
        let db = Db::open(":memory:").expect("Failed to open test db");
        let sensor = UsbSensor::new();
        let security = SecurityEngine::new(db.clone(), sensor, false);
        AppState {
            db,
            security,
            debug_mode: Arc::new(AtomicBool::new(false)),
            uhid_connected: Arc::new(AtomicBool::new(false)),
            unlimited_fps: false,
            port: 10209,
            internal_api_token: None,
        }
    }

    #[tokio::test]
    async fn test_settings_default_language_and_persistence() {
        let state = create_test_state();

        let initial = get_settings(State(state.clone())).await.0;
        assert!(initial.success);
        let defaults = initial.data.expect("settings payload");
        assert_eq!(defaults.get("language").map(String::as_str), Some("en"));
        assert_eq!(
            defaults.get("daemon.port").map(String::as_str),
            Some("10209")
        );

        let updated = update_settings(
            State(state.clone()),
            Json(SettingsUpdate {
                language: Some("vi".into()),
                ..Default::default()
            }),
        )
        .await
        .0;
        assert!(updated.success);
        assert_eq!(
            updated
                .data
                .as_ref()
                .and_then(|m| m.get("language"))
                .map(String::as_str),
            Some("vi")
        );
        assert_eq!(
            state.db.get_app_setting("language").unwrap().as_deref(),
            Some("vi")
        );

        // Unknown languages are rejected instead of being persisted.
        let rejected = update_settings(
            State(state.clone()),
            Json(SettingsUpdate {
                language: Some("fr".into()),
                ..Default::default()
            }),
        )
        .await
        .0;
        assert!(!rejected.success);
        assert_eq!(
            state.db.get_app_setting("language").unwrap().as_deref(),
            Some("vi")
        );
    }

    #[tokio::test]
    async fn test_settings_store_daemon_parameters() {
        let state = create_test_state();

        let stored = update_settings(
            State(state.clone()),
            Json(SettingsUpdate {
                language: None,
                daemon: Some(DaemonSettingsUpdate {
                    host: Some("127.0.0.1".into()),
                    port: Some(11223),
                    database: Some("vault.db".into()),
                    debug: Some(true),
                    unlimited_fingerprints: Some(true),
                    running: Some(true),
                    ..Default::default()
                }),
            }),
        )
        .await
        .0;
        assert!(stored.success, "{:?}", stored.error);
        let map = stored.data.expect("settings payload");
        assert_eq!(
            map.get("daemon.host").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(map.get("daemon.port").map(String::as_str), Some("11223"));
        assert_eq!(
            map.get("daemon.database").map(String::as_str),
            Some("vault.db")
        );
        assert_eq!(map.get("daemon.debug").map(String::as_str), Some("true"));
        assert_eq!(map.get("daemon.running").map(String::as_str), Some("true"));

        // Invalid values must not be written.
        let bad_port = update_settings(
            State(state.clone()),
            Json(SettingsUpdate {
                daemon: Some(DaemonSettingsUpdate {
                    port: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        )
        .await
        .0;
        assert!(!bad_port.success);
        let bad_host = update_settings(
            State(state.clone()),
            Json(SettingsUpdate {
                daemon: Some(DaemonSettingsUpdate {
                    host: Some("   ".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        )
        .await
        .0;
        assert!(!bad_host.success);
        assert_eq!(
            state.db.get_app_setting("daemon.port").unwrap().as_deref(),
            Some("11223")
        );
    }

    #[tokio::test]
    async fn test_web_clear_auth_logs() {
        let state = create_test_state();
        state.db.log_auth(
            None,
            "example.com",
            "MakeCredential",
            "SUCCESS",
            "PIN",
            None,
        );
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 1);

        let res = clear_auth_logs(State(state.clone())).await;
        assert!(res.0.success);
        assert_eq!(res.0.data, Some(1));
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_web_clear_debug_logs() {
        let state = create_test_state();
        state.db.log_debug("INFO", "TEST", "Debug message");
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 1);

        let res = clear_debug_logs(State(state.clone())).await;
        assert!(res.0.success);
        assert_eq!(res.0.data, Some(1));
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_web_clean_all_logs() {
        let state = create_test_state();
        state
            .db
            .log_auth(None, "example.com", "GetAssertion", "SUCCESS", "FP", None);
        state.db.log_debug("WARN", "TEST", "Debug warning");
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 1);
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 1);

        let res = clean_all_logs(State(state.clone())).await;
        assert!(res.0.success);
        let result = res.0.data.unwrap();
        assert_eq!(result.auth_logs_deleted, 1);
        assert_eq!(result.debug_logs_deleted, 1);
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 0);
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 0);
    }

    async fn send_http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
    ) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            addr,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut response_bytes = Vec::new();
        stream.read_to_end(&mut response_bytes).await.unwrap();
        let sep = b"\r\n\r\n";
        if let Some(pos) = response_bytes.windows(sep.len()).position(|w| w == sep) {
            let header = String::from_utf8_lossy(&response_bytes[..pos]).to_string();
            let body = String::from_utf8_lossy(&response_bytes[pos + sep.len()..]).to_string();
            (header, body)
        } else {
            (
                String::from_utf8_lossy(&response_bytes).to_string(),
                String::new(),
            )
        }
    }

    #[tokio::test]
    async fn test_web_routes_http_e2e() {
        let state = create_test_state();
        state
            .db
            .log_auth(None, "example.com", "GetAssertion", "SUCCESS", "FP", None);
        state.db.log_debug("WARN", "TEST", "Debug warning");

        let app = create_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Test GET /
        let (status, body) = send_http_request(addr, "GET", "/", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("cleanAuditLogs()"));
        assert!(body.contains("cleanDebugLogs()"));
        // The dashboard header draws the shared logo, never an emoji stand-in.
        assert!(body.contains(r#"<img class="logo-mark" src="/icon.svg""#));
        // Same for the verification modal, which the page JS never rewrites.
        assert!(body.contains(r#"<img class="modal-logo" src="/icon.svg""#));
        assert!(body.contains(r#"<link rel="icon" type="image/svg+xml" href="/icon.svg">"#));
        assert!(body.contains(r#"<link rel="apple-touch-icon" href="/icon-192.png">"#));
        assert!(body.contains("cleanAllLogs()"));
        assert!(body.contains("🗑️ Clear Logs"));
        assert!(body.contains("🧹 Clear All"));

        // Test DELETE /api/logs
        let (status, body) = send_http_request(addr, "DELETE", "/api/logs", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 0);

        // Seed auth log again
        state
            .db
            .log_auth(None, "example.com", "GetAssertion", "SUCCESS", "FP", None);

        // Test DELETE /api/debug-logs
        let (status, body) = send_http_request(addr, "DELETE", "/api/debug-logs", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 0);

        // Seed debug log again
        state.db.log_debug("ERROR", "TEST", "Another debug error");

        // Test POST /api/logs/clean
        let (status, body) = send_http_request(addr, "POST", "/api/logs/clean", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 0);
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 0);

        // Seed both again
        state
            .db
            .log_auth(None, "example.com", "GetAssertion", "SUCCESS", "FP", None);
        state.db.log_debug("ERROR", "TEST", "Another debug error");

        // Test DELETE /api/logs/clean
        let (status, body) = send_http_request(addr, "DELETE", "/api/logs/clean", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));
        assert_eq!(state.db.get_auth_logs(None, 10).unwrap().len(), 0);
        assert_eq!(state.db.get_debug_logs(10).unwrap().len(), 0);

        // Test POST /api/database/sync
        let (status, body) = send_http_request(addr, "POST", "/api/database/sync", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));

        // Test POST /api/db/sync
        let (status, body) = send_http_request(addr, "POST", "/api/db/sync", "").await;
        assert!(status.contains("200 OK"));
        assert!(body.contains("\"success\":true"));
        // Test GET /favicon.ico
        let (status, _body) = send_http_request(addr, "GET", "/favicon.ico", "").await;
        assert!(status.contains("200 OK"));
        assert!(status.contains("image/x-icon"));
        // Test GET /icon.svg and /icon-192.png - the same artwork, vector first.
        let (status, body) = send_http_request(addr, "GET", "/icon.svg", "").await;
        assert!(status.contains("200 OK"));
        assert!(status.contains("image/svg+xml"));
        assert!(body.contains(r#"viewBox="0 0 128 128""#));
        let (status, _body) = send_http_request(addr, "GET", "/icon-192.png", "").await;
        assert!(status.contains("200 OK"));
        assert!(status.contains("image/png"));
    }

    #[tokio::test]
    async fn test_verify_pending_with_accounts_selection() {
        let state = create_test_state();
        state.security.set_pin("123456").unwrap();

        let accounts = vec![
            crate::security::PendingAccountOption {
                id: "cred_1".into(),
                user_name: "alice".into(),
                user_display_name: "Alice A".into(),
                last_used_at: "2026-09-22 10:00:00".into(),
                created_at: "2026-09-20 10:00:00".into(),
            },
            crate::security::PendingAccountOption {
                id: "cred_2".into(),
                user_name: "bob".into(),
                user_display_name: "Bob B".into(),
                last_used_at: "2026-09-21 10:00:00".into(),
                created_at: "2026-09-20 11:00:00".into(),
            },
        ];

        let sec_clone = state.security.clone();
        let verify_task = tokio::spawn(async move {
            sec_clone
                .request_user_verification_with_accounts(
                    "example.com",
                    "GetAssertion",
                    "alice",
                    accounts,
                    Some("cred_1".into()),
                )
                .await
        });

        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        let pending_res = get_pending_verify(State(state.clone())).await;
        assert!(pending_res.0.success);
        let prompt = pending_res.0.data.unwrap().unwrap();
        assert_eq!(prompt.accounts.len(), 2);
        assert_eq!(prompt.selected_credential_id, Some("cred_1".into()));

        // Test POST /api/verify/select (change selected account)
        let select_req = SelectAccountRequest {
            request_id: prompt.request_id,
            credential_id: "cred_2".into(),
        };
        let select_res = select_verify_account(State(state.clone()), axum::Json(select_req)).await;
        assert!(select_res.0.success);

        // Verify prompt state updated
        let pending_res2 = get_pending_verify(State(state.clone())).await;
        let prompt2 = pending_res2.0.data.unwrap().unwrap();
        assert_eq!(prompt2.selected_credential_id, Some("cred_2".into()));

        // Approve choosing cred_2
        let approve_req = ApproveVerifyRequest {
            request_id: prompt.request_id,
            method: "PIN".into(),
            pin: Some("123456".into()),
            credential_id: Some("cred_2".into()),
            remember: None,
        };
        let approve_res = approve_verify(State(state.clone()), axum::Json(approve_req)).await;
        assert!(approve_res.0.success);

        let result = verify_task.await.unwrap().unwrap();
        assert_eq!(result.method, "PIN");
        assert_eq!(result.selected_credential_id, Some("cred_2".into()));
    }

    #[tokio::test]
    async fn test_web_passkey_endpoints() {
        let state = create_test_state();

        // 1. Create passkey via API
        let create_req = crate::passkey::PasskeyCreateRequest {
            rp: crate::passkey::RpEntity {
                id: "github.com".to_string(),
                name: Some("GitHub".to_string()),
            },
            user: crate::passkey::UserEntity {
                id: crate::passkey::b64url_encode(b"gh_user_42"),
                name: "dev@github.com".to_string(),
                display_name: Some("Dev User".to_string()),
            },
            challenge: Some(crate::passkey::b64url_encode(b"random_challenge")),
            client_data_json: None,
            client_data_hash: None,
            user_verification: Some("ANDROID_BIOMETRIC".to_string()),
            pin: None,
        };

        let create_res = passkey_create(State(state.clone()), axum::Json(create_req)).await;
        assert!(create_res.0.success);
        let cred_data = create_res.0.data.unwrap();
        assert_eq!(cred_data.cred_type, "public-key");

        // 2. Query candidates via API
        let cand_req = crate::passkey::CandidatesRequest {
            rp_id: "github.com".to_string(),
            allow_credentials: vec![],
        };
        let cand_res = passkey_candidates(State(state.clone()), axum::Json(cand_req)).await;
        assert!(cand_res.0.success);
        let cands = cand_res.0.data.unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].user_name, "dev@github.com");

        // 3. Get assertion via API
        let get_req = crate::passkey::PasskeyGetRequest {
            rp_id: "github.com".to_string(),
            credential_id: Some(cred_data.id.clone()),
            challenge: Some(crate::passkey::b64url_encode(b"gh_login_challenge")),
            client_data_json: None,
            client_data_hash: None,
            user_verification: Some("ANDROID_BIOMETRIC".to_string()),
            pin: None,
        };
        let get_res = passkey_get(State(state.clone()), axum::Json(get_req)).await;
        assert!(get_res.0.success);
        let get_data = get_res.0.data.unwrap();
        assert_eq!(get_data.id, cred_data.id);
    }

    /// Enrolling without the 3274:8012 sensor used to answer `success: true` and still write a
    /// slot row, so the dashboard listed a "fingerprint" that could never match — the chip holds
    /// no template for it. The pre-flight check must refuse and record nothing.
    #[tokio::test]
    async fn test_enrollment_without_sensor_is_refused_and_records_no_slot() {
        if crate::sensor::UsbSensor::is_hardware_plugged() {
            // Only reproducible where the dongle is absent; on a machine that has it attached the
            // enrollment would really run against the hardware.
            return;
        }

        let state = create_test_state();
        let res = start_enroll_fingerprint(
            State(state.clone()),
            Json(AddFingerprintRequest {
                name: "ghost".into(),
            }),
        )
        .await
        .0;

        assert!(!res.success, "enrolling without the sensor must fail");
        assert!(res.error.unwrap_or_default().contains("not connected"));
        assert!(
            state.db.get_fingerprints().unwrap().is_empty(),
            "no image was captured, so no slot may be recorded"
        );
    }

    /// Approving a request with the FINGERPRINT method while the sensor is unplugged must not
    /// fall through to success: the old code skipped the biometric check entirely, so clicking
    /// "Fingerprint" on the dashboard approved the WebAuthn request without any verification.
    #[tokio::test]
    async fn test_fingerprint_approval_requires_the_sensor() {
        if crate::sensor::UsbSensor::is_hardware_plugged() {
            return;
        }

        let state = create_test_state();
        state.db.add_fingerprint(0, "T1").unwrap();

        let sec = state.security.clone();
        let verify_task = tokio::spawn(async move {
            sec.request_user_verification("example.com", "GetAssertion", "alice")
                .await
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .expect("a verification request must be pending");

        let approved = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "FINGERPRINT".into(),
                pin: None,
                credential_id: None,
                remember: None,
            }),
        )
        .await
        .0;

        assert!(
            !approved.success,
            "fingerprint approval must fail without the sensor"
        );
        assert!(approved.error.unwrap_or_default().contains("not connected"));
        assert!(
            get_pending_verify(State(state.clone()))
                .await
                .0
                .data
                .unwrap()
                .is_some(),
            "the request must stay pending so the user can fall back to the PIN"
        );
        verify_task.abort();
    }

    /// The CMS "Touch USB Sensor" button used to answer "Fingerprint sensor error: USB sensor busy"
    /// no matter what the user did: the per-request touch listener kept the chip in ~2s `Verifying`
    /// windows and only slept 100ms between them, so a manual scan always lost the race for the
    /// single USB device. The button has to queue behind that window and scan for real.
    #[tokio::test]
    async fn test_manual_fingerprint_approval_takes_the_sensor_over_from_the_listener() {
        if !crate::sensor::UsbSensor::is_hardware_plugged() {
            // Without the dongle the listener never starts and the manual path stops at the
            // "not connected" pre-check, which is a different case (covered above).
            return;
        }

        let state = create_test_state();
        state.db.add_fingerprint(0, "T1").unwrap();

        let sec = state.security.clone();
        let verify_task = tokio::spawn(async move {
            sec.request_user_verification("example.com", "GetAssertion", "alice")
                .await
        });
        // Long enough for the background touch listener to be inside its scan window.
        tokio::time::sleep(tokio::time::Duration::from_millis(1200)).await;

        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .expect("a verification request must be pending");

        // Nobody touches the sensor: the scan must reach its own touch timeout. What matters is
        // that it ran at all instead of being refused because the listener held the chip.
        let approved = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "FINGERPRINT".into(),
                pin: None,
                credential_id: None,
                remember: None,
            }),
        )
        .await
        .0;

        let err = approved.error.unwrap_or_default();
        assert!(
            !err.contains("busy"),
            "the manual scan must queue for the chip instead of reporting it busy: {err}"
        );
        assert!(
            err.contains("timed out") || err.contains("not responding"),
            "the manual scan must really poll the sensor: {err}"
        );

        // Settle the request through the real reject path: aborting the task would leave the
        // pending entry behind, and the touch listener would keep the chip for its full 55s.
        state
            .security
            .reject_pending(prompt.request_id, "test done")
            .expect("the request must still be pending after a failed manual scan");
        assert!(verify_task.await.unwrap().is_err());
    }

    /// Ticking "Remember" and verifying once covers the rest of the process run: a later request
    /// with nothing left to choose is approved on the spot, without any prompt.
    #[tokio::test]
    async fn test_remembered_session_approves_later_requests_without_pin() {
        let state = create_test_state();
        state.security.set_pin("123456").unwrap();

        let first = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .unwrap();
        assert!(
            !prompt.session_remembered,
            "a fresh run must ask for the PIN"
        );
        assert!(
            !prompt.remember_requested,
            "the box starts unticked after a restart"
        );

        let approved = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "PIN".into(),
                pin: Some("123456".into()),
                credential_id: None,
                remember: Some(true),
            }),
        )
        .await
        .0;
        assert!(approved.success);
        assert_eq!(first.await.unwrap().unwrap(), "PIN");

        // Nothing to choose here, so the remembered session answers the next request by itself.
        let second = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        assert_eq!(second.await.unwrap().unwrap(), "REMEMBERED");
        assert!(
            get_pending_verify(State(state.clone()))
                .await
                .0
                .data
                .unwrap()
                .is_none(),
            "an auto-approved request must never show a modal"
        );
    }

    /// With several candidate accounts the remembered session is not enough: the prompt still goes
    /// up so the user chooses one, and only the explicit Approve finishes the request.
    #[tokio::test]
    async fn test_remembered_session_still_asks_when_several_accounts() {
        let state = create_test_state();
        state.security.set_pin("123456").unwrap();

        // Establish the remembered session with a plain PIN approval.
        let first = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .unwrap();
        approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "PIN".into(),
                pin: Some("123456".into()),
                credential_id: None,
                remember: Some(true),
            }),
        )
        .await
        .0;
        assert_eq!(first.await.unwrap().unwrap(), "PIN");

        let accounts = vec![
            crate::security::PendingAccountOption {
                id: "cred_1".into(),
                user_name: "alice".into(),
                user_display_name: "Alice A".into(),
                last_used_at: "2026-09-22 10:00:00".into(),
                created_at: "2026-09-20 10:00:00".into(),
            },
            crate::security::PendingAccountOption {
                id: "cred_2".into(),
                user_name: "bob".into(),
                user_display_name: "Bob B".into(),
                last_used_at: "2026-09-21 10:00:00".into(),
                created_at: "2026-09-20 11:00:00".into(),
            },
        ];

        let verify_task = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification_with_accounts(
                    "example.com",
                    "GetAssertion",
                    "alice",
                    accounts,
                    Some("cred_1".into()),
                )
                .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        // Still pending: the remembered session must not answer a request that needs a choice.
        let prompt2 = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .expect("a multi-account request must stay pending");
        assert!(prompt2.session_remembered);
        assert_eq!(prompt2.accounts.len(), 2);

        // Choosing an account does not approve anything on its own.
        select_verify_account(
            State(state.clone()),
            Json(SelectAccountRequest {
                request_id: prompt2.request_id,
                credential_id: "cred_2".into(),
            }),
        )
        .await
        .0;
        tokio::time::sleep(tokio::time::Duration::from_millis(30)).await;
        assert!(
            !verify_task.is_finished(),
            "selecting an account must not auto-approve the request"
        );

        let approved = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt2.request_id,
                method: "REMEMBERED".into(),
                pin: None,
                credential_id: Some("cred_2".into()),
                remember: None,
            }),
        )
        .await
        .0;
        assert!(approved.success);

        let result = verify_task.await.unwrap().unwrap();
        assert_eq!(result.method, "REMEMBERED");
        assert_eq!(result.selected_credential_id, Some("cred_2".into()));
    }

    /// The remembered path must not become a bypass: with no verification in this run it fails and
    /// leaves the request pending for the PIN / sensor.
    #[tokio::test]
    async fn test_remembered_method_is_rejected_without_a_session() {
        let state = create_test_state();
        state.security.set_pin("123456").unwrap();

        let verify_task = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .unwrap();
        let res = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "REMEMBERED".into(),
                pin: None,
                credential_id: None,
                remember: None,
            }),
        )
        .await
        .0;

        assert!(!res.success);
        assert!(res
            .error
            .unwrap_or_default()
            .contains("No verified session"));
        assert!(
            get_pending_verify(State(state.clone()))
                .await
                .0
                .data
                .unwrap()
                .is_some(),
            "the request must stay pending"
        );
        verify_task.abort();
    }

    /// Leaving the box unticked (or only ticking it) must not change the existing flow: the next
    /// request still asks for the PIN and the remembered shortcut stays unavailable.
    #[tokio::test]
    async fn test_unticked_remember_keeps_asking_for_the_pin() {
        let state = create_test_state();
        state.security.set_pin("123456").unwrap();

        // Ticking the box is only a preference - it verifies nothing on its own.
        let toggled = set_remember(
            State(state.clone()),
            Json(RememberRequest { enabled: true }),
        )
        .await
        .0;
        assert!(toggled.success);

        let first = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let prompt = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .unwrap();
        assert!(
            prompt.remember_requested,
            "the tick must reach the pending prompt"
        );
        assert!(
            !prompt.session_remembered,
            "ticking alone must not verify anything"
        );

        let approved = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt.request_id,
                method: "PIN".into(),
                pin: Some("123456".into()),
                credential_id: None,
                remember: Some(false),
            }),
        )
        .await
        .0;
        assert!(approved.success);
        assert_eq!(first.await.unwrap().unwrap(), "PIN");

        let second = tokio::spawn({
            let sec = state.security.clone();
            async move {
                sec.request_user_verification("example.com", "GetAssertion", "alice")
                    .await
            }
        });
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let prompt2 = get_pending_verify(State(state.clone()))
            .await
            .0
            .data
            .unwrap()
            .unwrap();
        assert!(
            !prompt2.session_remembered,
            "no session may be remembered when unticked"
        );
        assert!(!prompt2.remember_requested);

        let shortcut = approve_verify(
            State(state.clone()),
            Json(ApproveVerifyRequest {
                request_id: prompt2.request_id,
                method: "REMEMBERED".into(),
                pin: None,
                credential_id: None,
                remember: None,
            }),
        )
        .await
        .0;
        assert!(!shortcut.success, "the shortcut must stay closed");
        second.abort();
    }

    #[tokio::test]
    async fn test_autostart_api_endpoints() {
        let initial = get_autostart().await.0;
        assert!(initial.success);
    }

    #[tokio::test]
    async fn test_web_authenticator_toggle_ui_and_api() {
        let state = create_test_state();
        let html = index_html().await.0;
        assert!(html.contains("id=\"authenticatorToggleBtn\""));
        assert!(html.contains("role=\"switch\""));
        assert!(html.contains("auth-switch-track"));
        assert!(html.contains("toggleAuthenticator()"));

        let initial = get_authenticator(State(state.clone())).await.0;
        assert!(initial.success);
        assert!(initial.data.unwrap().enabled);

        let disabled = set_authenticator(
            State(state.clone()),
            Json(AuthenticatorToggle { enabled: false }),
        )
        .await
        .0;
        assert!(disabled.success);
        assert!(!disabled.data.unwrap().enabled);
        assert!(
            !get_status(State(state.clone()))
                .await
                .0
                .data
                .unwrap()
                .authenticator_enabled
        );

        let reenabled = set_authenticator(
            State(state.clone()),
            Json(AuthenticatorToggle { enabled: true }),
        )
        .await
        .0;
        assert!(reenabled.success);
        assert!(reenabled.data.unwrap().enabled);
        assert!(
            get_status(State(state))
                .await
                .0
                .data
                .unwrap()
                .authenticator_enabled
        );
    }

    #[tokio::test]
    async fn test_web_totp_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn send_json(
            addr: std::net::SocketAddr,
            method: &str,
            path: &str,
            body: &str,
        ) -> (String, String) {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            let (head, body_out) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
            (head.to_string(), body_out.to_string())
        }

        let state = create_test_state();
        let app = create_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let secret = "JBSWY3DPEHPK3PXP";
        let (head, body) = send_json(
            addr,
            "POST",
            "/api/totp",
            &format!(
                r#"{{"issuer":"Vultr","account_name":"test@example.com","secret":"{secret}"}}"#
            ),
        )
        .await;
        assert!(head.contains("200 OK"), "unexpected head: {head}");
        assert!(!body.contains(secret), "secret leaked in POST /api/totp");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["success"], true);
        let id = parsed["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(parsed["data"]["code"].as_str().unwrap().len(), 6);

        let (head, body) = send_json(addr, "GET", "/api/totp", "").await;
        assert!(head.contains("200 OK"));
        assert!(!body.contains(secret), "secret leaked in GET /api/totp");
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(listed["data"]["accounts"].as_array().unwrap().len(), 1);

        let (head, body) = send_json(addr, "GET", "/api/settings", "").await;
        assert!(head.contains("200 OK"));
        assert!(
            !body.contains(crate::totp::APP_SETTING_TOTP_ACCOUNTS),
            "totp.accounts leaked in GET /api/settings"
        );
        assert!(!body.contains(secret), "secret leaked in GET /api/settings");

        let (head, body) = send_json(addr, "DELETE", &format!("/api/totp/{id}"), "").await;
        assert!(head.contains("200 OK"));
        let deleted: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(deleted["data"], true);

        // HOTP create -> increment -> export
        let hotp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let (head, body) = send_json(
            addr,
            "POST",
            "/api/totp",
            &format!(
                r#"{{"otp_type":"hotp","issuer":"GitHub","account_name":"alice","secret":"{hotp_secret}","counter":0}}"#
            ),
        )
        .await;
        assert!(head.contains("200 OK"));
        assert!(!body.contains(hotp_secret));
        let h: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(h["data"]["otp_type"], "hotp");
        assert_eq!(h["data"]["code"], "755224");
        let hid = h["data"]["id"].as_str().unwrap().to_string();

        let (head, body) = send_json(addr, "POST", &format!("/api/totp/{hid}/increment"), "{}").await;
        assert!(head.contains("200 OK"));
        let inc: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(inc["data"]["counter"], 1);
        assert_eq!(inc["data"]["code"], "287082");

        let (head, body) = send_json(addr, "GET", &format!("/api/totp/{hid}/export"), "").await;
        assert!(head.contains("200 OK"));
        let exp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(exp["data"]["secret_base32"], hotp_secret);
        assert!(exp["data"]["otpauth_uri"].as_str().unwrap().contains("counter=1"));

        // Stateless preview endpoint
        let (head, body) = send_json(
            addr,
            "POST",
            "/api/totp/preview",
            &format!(r#"{{"secret":"{hotp_secret}","otp_type":"hotp","counter":2}}"#),
        )
        .await;
        assert!(head.contains("200 OK"));
        let pv: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pv["data"]["code"], "359152");

        // Vendored offline QR assets
        let (head, body) = send_json(addr, "GET", "/vendor/jsqr.js", "").await;
        assert!(head.contains("200 OK") && body.len() > 10000);
        let (head, body) = send_json(addr, "GET", "/vendor/qrcode.js", "").await;
        assert!(head.contains("200 OK") && body.len() > 10000);

        server.abort();
    }

    #[tokio::test]
    async fn test_web_totp_search_and_scroll_ui() {
        let html = index_html().await.0;
        assert!(html.contains("totp-grid"));
        assert!(html.contains("totp-saved-col"));
        assert!(html.contains("totp-saved-card"));
        assert!(html.contains(r#"id="totpSearchInput""#));
        assert!(html.contains(r#"oninput="onTotpSearch()""#));
        assert!(html.contains(r#"data-i18n-placeholder="totp.searchPh""#));
        assert!(html.contains(r#"id="totpSearchCount""#));
        assert!(html.contains("'totp.searchPh'"));
        assert!(html.contains("'totp.noMatch'"));
        assert!(html.contains("function onTotpSearch()"));
        assert!(html.contains("overflow-y: auto;"));
        assert!(html.contains(".totp-list::-webkit-scrollbar"));
        assert!(html.contains("position: absolute;"));
        assert!(html.contains("inset: 0;"));
    }

    async fn send_http_request_with_auth(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
        auth_header: Option<&str>,
    ) -> (String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth_line = auth_header
            .map(|h| format!("Authorization: {h}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut response_bytes = Vec::new();
        stream.read_to_end(&mut response_bytes).await.unwrap();
        let sep = b"\r\n\r\n";
        if let Some(pos) = response_bytes.windows(sep.len()).position(|w| w == sep) {
            (
                String::from_utf8_lossy(&response_bytes[..pos]).to_string(),
                String::from_utf8_lossy(&response_bytes[pos + sep.len()..]).to_string(),
            )
        } else {
            (
                String::from_utf8_lossy(&response_bytes).to_string(),
                String::new(),
            )
        }
    }

    #[tokio::test]
    async fn test_api_bearer_token_lifecycle_and_enforcement() {
        let mut state = create_test_state();
        let internal = "internal-desktop-gui-token-123".to_string();
        state.internal_api_token = Some(internal.clone());
        let app = create_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // 1. Open mode when no token is stored in DB.
        let (head, body) = send_http_request_with_auth(addr, "GET", "/api/auth/status", "", None).await;
        assert!(head.contains("200 OK"), "{head}");
        let st: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st["data"]["token_required"], false);
        assert_eq!(st["data"]["authenticated"], true);

        let (head, body) = send_http_request_with_auth(addr, "GET", "/api/status", "", None).await;
        assert!(head.contains("200 OK"), "{head}");
        assert!(body.contains("\"api_token_configured\":false"), "{body}");

        // 2. Configure bearer token in DB via API.
        let (head, body) = send_http_request_with_auth(
            addr,
            "POST",
            "/api/security/api-token",
            r#"{"token":"my-secret-token-1"}"#,
            None,
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["success"], true);
        assert_eq!(created["data"]["enabled"], true);

        // 3. Public routes remain accessible; protected routes require valid Bearer token.
        let (head, _) = send_http_request_with_auth(addr, "GET", "/api/health", "", None).await;
        assert!(head.contains("200 OK"), "{head}");

        let (head, body) = send_http_request_with_auth(addr, "GET", "/api/auth/status", "", None).await;
        assert!(head.contains("200 OK"), "{head}");
        let st: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st["data"]["token_required"], true);
        assert_eq!(st["data"]["authenticated"], false);

        let (head, _) = send_http_request_with_auth(addr, "GET", "/api/status", "", None).await;
        assert!(head.contains("401 Unauthorized"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("www-authenticate: bearer"),
            "{head}"
        );

        let (head, _) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/credentials",
            "",
            Some("Bearer wrong-token"),
        )
        .await;
        assert!(head.contains("401 Unauthorized"), "{head}");

        // Valid token (and case-insensitive Bearer scheme).
        let (head, body) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/status",
            "",
            Some("bearer my-secret-token-1"),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");
        assert!(body.contains("\"api_token_configured\":true"), "{body}");

        // Internal desktop GUI token is also accepted.
        let (head, _) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/verify/pending",
            "",
            Some(&format!("Bearer {internal}")),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");

        // Generic settings endpoint must never leak hash/salt/updated_at.
        let (head, body) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/settings",
            "",
            Some("Bearer my-secret-token-1"),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");
        assert!(!body.contains(crate::security::SETTING_API_TOKEN_HASH), "{body}");
        assert!(!body.contains(crate::security::SETTING_API_TOKEN_SALT), "{body}");
        assert!(
            !body.contains(crate::security::SETTING_API_TOKEN_UPDATED_AT),
            "{body}"
        );

        // 4. Token survives DB export/import.
        let exported = state.db.export_data().unwrap();
        let imported_db = Db::open(":memory:").unwrap();
        imported_db.import_data(&exported).unwrap();
        assert!(crate::security::is_api_bearer_token_configured(&imported_db).unwrap());
        assert_eq!(
            crate::security::check_api_bearer_token(
                &imported_db,
                Some("my-secret-token-1"),
                None
            )
            .unwrap(),
            crate::security::ApiAuthCheck::Valid
        );
        assert_eq!(
            crate::security::check_api_bearer_token(&imported_db, Some("wrong"), None).unwrap(),
            crate::security::ApiAuthCheck::Invalid
        );

        // 5. Rotate token -> old fails, new succeeds.
        let (head, _) = send_http_request_with_auth(
            addr,
            "POST",
            "/api/security/api-token",
            r#"{"token":"my-secret-token-2"}"#,
            Some("Bearer my-secret-token-1"),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");
        let (head, _) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/status",
            "",
            Some("Bearer my-secret-token-1"),
        )
        .await;
        assert!(head.contains("401 Unauthorized"), "{head}");
        let (head, _) = send_http_request_with_auth(
            addr,
            "GET",
            "/api/status",
            "",
            Some("Bearer my-secret-token-2"),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");

        // 6. Remove token -> back to open mode.
        let (head, _) = send_http_request_with_auth(
            addr,
            "DELETE",
            "/api/security/api-token",
            "",
            Some("Bearer my-secret-token-2"),
        )
        .await;
        assert!(head.contains("200 OK"), "{head}");
        let (head, body) = send_http_request_with_auth(addr, "GET", "/api/auth/status", "", None).await;
        assert!(head.contains("200 OK"), "{head}");
        let st: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st["data"]["token_required"], false);
        assert_eq!(st["data"]["authenticated"], true);

        // 7. Web UI contains token gate & management hooks.
        let html = index_html().await.0;
        assert!(html.contains(r#"id="tokenGateModal""#));
        assert!(html.contains("function apiFetch("));
        assert!(html.contains("function submitApiToken()"));
        assert!(html.contains("function removeApiToken()"));
        assert!(html.contains("function lockWebSession()"));

        server.abort();
    }
}
