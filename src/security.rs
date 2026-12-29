use crate::db::Db;
use crate::sensor::{SensorBusyMode, UsbSensor};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub const SETTING_API_TOKEN_HASH: &str = "api.bearer_token_hash";
pub const SETTING_API_TOKEN_SALT: &str = "api.bearer_token_salt";
pub const SETTING_API_TOKEN_UPDATED_AT: &str = "api.bearer_token_updated_at";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiAuthCheck {
    NotRequired,
    Valid,
    Invalid,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_random_token_hex(byte_len: usize) -> String {
    (0..byte_len)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

pub fn generate_api_bearer_token() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 32];
    for b in &mut bytes {
        *b = rand::random::<u8>();
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn reset_api_bearer_token(db: &Db) -> Result<String, String> {
    let new_token = generate_api_bearer_token();
    let salt = generate_random_token_hex(16);
    let hash = hash_api_bearer_token(&new_token, &salt);
    let now = crate::db::timestamp_at(chrono::Duration::zero());
    db.set_app_setting(SETTING_API_TOKEN_SALT, &salt)
        .map_err(|e| format!("Failed to save API token salt: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_HASH, &hash)
        .map_err(|e| format!("Failed to save API token hash: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_UPDATED_AT, &now)
        .map_err(|e| format!("Failed to save API token timestamp: {e}"))?;
    db.log_auth(
        None,
        "SYSTEM",
        "ApiTokenReset",
        "SUCCESS",
        "BEARER_TOKEN",
        Some("Reset API Bearer token to a new random token"),
    );
    Ok(new_token)
}

pub fn validate_api_bearer_token(token: &str) -> Result<String, &'static str> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("API Bearer token must not be empty");
    }
    if trimmed.len() > 512 {
        return Err("API Bearer token must not exceed 512 bytes");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("API Bearer token must not contain control characters");
    }
    Ok(trimmed.to_string())
}

pub fn hash_api_bearer_token(token: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_api_bearer_token_configured(db: &Db) -> crate::db::Result<bool> {
    let settings = db.get_app_settings()?;
    let hash = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_HASH)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    let salt = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_SALT)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    Ok(!hash.is_empty() && !salt.is_empty())
}

pub fn api_bearer_token_updated_at(db: &Db) -> crate::db::Result<Option<String>> {
    let settings = db.get_app_settings()?;
    let hash = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_HASH)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    let salt = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_SALT)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    if hash.is_empty() || salt.is_empty() {
        return Ok(None);
    }
    let updated = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_UPDATED_AT)
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty());
    Ok(updated)
}

pub fn set_api_bearer_token(db: &Db, raw_token: &str) -> Result<(), String> {
    let token = validate_api_bearer_token(raw_token)?;
    let salt = generate_random_token_hex(16);
    let hash = hash_api_bearer_token(&token, &salt);
    let now = crate::db::timestamp_at(chrono::Duration::zero());
    db.set_app_setting(SETTING_API_TOKEN_SALT, &salt)
        .map_err(|e| format!("Failed to save API token salt: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_HASH, &hash)
        .map_err(|e| format!("Failed to save API token hash: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_UPDATED_AT, &now)
        .map_err(|e| format!("Failed to save API token timestamp: {e}"))?;
    db.log_auth(
        None,
        "SYSTEM",
        "ApiTokenSet",
        "SUCCESS",
        "BEARER_TOKEN",
        Some("Configured API Bearer token"),
    );
    Ok(())
}

pub fn clear_api_bearer_token(db: &Db) -> Result<(), String> {
    let now = crate::db::timestamp_at(chrono::Duration::zero());
    db.set_app_setting(SETTING_API_TOKEN_HASH, "")
        .map_err(|e| format!("Failed to clear API token hash: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_SALT, "")
        .map_err(|e| format!("Failed to clear API token salt: {e}"))?;
    db.set_app_setting(SETTING_API_TOKEN_UPDATED_AT, &now)
        .map_err(|e| format!("Failed to update API token timestamp: {e}"))?;
    db.log_auth(
        None,
        "SYSTEM",
        "ApiTokenRemoved",
        "SUCCESS",
        "BEARER_TOKEN",
        Some("Removed API Bearer token"),
    );
    Ok(())
}

pub fn check_api_bearer_token(
    db: &Db,
    candidate: Option<&str>,
    internal_token: Option<&str>,
) -> crate::db::Result<ApiAuthCheck> {
    let settings = db.get_app_settings()?;
    let stored_hash = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_HASH)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    let stored_salt = settings
        .iter()
        .find(|(k, _)| k == SETTING_API_TOKEN_SALT)
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    if stored_hash.is_empty() || stored_salt.is_empty() {
        return Ok(ApiAuthCheck::NotRequired);
    }

    let Some(raw_candidate) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ApiAuthCheck::Invalid);
    };

    if let Some(internal) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        if constant_time_eq(raw_candidate.as_bytes(), internal.as_bytes()) {
            return Ok(ApiAuthCheck::Valid);
        }
    }

    let computed = hash_api_bearer_token(raw_candidate, stored_salt);
    if constant_time_eq(computed.as_bytes(), stored_hash.as_bytes()) {
        Ok(ApiAuthCheck::Valid)
    } else {
        Ok(ApiAuthCheck::Invalid)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiometricModality {
    Fingerprint,
    Face,
    Iris,
    Voice,
    Palm,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct PendingAccountOption {
    pub id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub last_used_at: String,
    pub created_at: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct PendingPrompt {
    pub request_id: u64,
    pub rp_id: String,
    pub operation: String,
    pub user_name: String,
    pub is_security_setup: bool,
    pub pin_configured: bool,
    pub fp_count: usize,
    pub hardware_sensor_available: bool,
    pub available_modalities: Vec<BiometricModality>,
    pub created_at_secs: u64,
    pub timeout_seconds: u64,
    pub accounts: Vec<PendingAccountOption>,
    pub selected_credential_id: Option<String>,
    /// True when this run already verified the user (checkbox "Remember" + one successful approval).
    /// Only requests that still need an account choice reach this point, so the modal shows the
    /// chooser plus a single Approve button instead of asking for the PIN / fingerprint again.
    pub session_remembered: bool,
    /// Current checkbox state, so a reloaded / second tab renders the same tick.
    pub remember_requested: bool,
}

#[derive(Clone, Debug)]
pub struct VerificationSuccess {
    pub method: String,
    /// Which account the operator picked, when the request needed a choice. Only the Linux
    /// virtual-device path reads it, to answer the CTAP2 request; the Windows and macOS builds
    /// carry the field for the shared API but have no kernel authenticator to answer with.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub selected_credential_id: Option<String>,
}

pub struct ActiveVerification {
    pub prompt: PendingPrompt,
    pub start_time: Instant,
    pub responder: Option<oneshot::Sender<Result<VerificationSuccess, String>>>,
}

#[derive(Clone)]
pub struct SecurityEngine {
    db: Db,
    sensor: UsbSensor,
    pending: Arc<Mutex<Option<ActiveVerification>>>,
    req_counter: Arc<AtomicU64>,
    unlimited_fps: bool,
    /// State of the "Remember" checkbox in the Web CMS modal, pushed by the browser. Only read when
    /// an approval succeeds, so it never influences whether a request needs confirmation.
    remember_requested: Arc<AtomicBool>,
    /// Set once an approval succeeds while `remember_requested` was on: later requests in the *same
    /// process run* are approved without touching the PIN or the sensor again. Never persisted, so
    /// restarting the app always falls back to a full verification.
    session_verified: Arc<AtomicBool>,
    /// Set while an on-screen "Touch USB Sensor" approval owns the chip. The background touch
    /// listener has to stop scanning then: both paths drive the same single USB device, and letting
    /// them overlap made every manual attempt fail with "Fingerprint sensor error: USB sensor busy".
    fp_listener_paused: Arc<AtomicBool>,
    /// One manual scan per request: a double click must not start a second scan on the same chip.
    fp_manual_active: Arc<AtomicBool>,
    /// Notifies on-demand GUI watchers whenever a new pending verification prompt is created.
    prompt_tx: Arc<tokio::sync::watch::Sender<u64>>,
}

impl SecurityEngine {
    pub fn new(db: Db, sensor: UsbSensor, unlimited_fps: bool) -> Self {
        let (prompt_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            db,
            sensor,
            pending: Arc::new(Mutex::new(None)),
            req_counter: Arc::new(AtomicU64::new(1)),
            unlimited_fps,
            remember_requested: Arc::new(AtomicBool::new(false)),
            session_verified: Arc::new(AtomicBool::new(false)),
            fp_listener_paused: Arc::new(AtomicBool::new(false)),
            fp_manual_active: Arc::new(AtomicBool::new(false)),
            prompt_tx: Arc::new(prompt_tx),
        }
    }

    pub fn sensor(&self) -> &UsbSensor {
        &self.sensor
    }

    /// Subscribes to prompt-creation notifications carrying the newly created `request_id`.
    pub fn subscribe_prompts(&self) -> tokio::sync::watch::Receiver<u64> {
        self.prompt_tx.subscribe()
    }

    /// Live state of the modal checkbox. Kept on the server so the USB sensor's background listener
    /// can honour the same choice as the on-screen buttons.
    pub fn set_remember_requested(&self, enabled: bool) {
        self.remember_requested.store(enabled, Ordering::SeqCst);
        let mut guard = self.pending.lock();
        if let Some(active) = guard.as_mut() {
            active.prompt.remember_requested = enabled;
            drop(guard);
        }
    }

    /// Extend the verification to the rest of this run - only ever on top of a verification that
    /// just succeeded, and only when the checkbox asked for it.
    fn remember_session(&self) {
        if self.remember_requested.load(Ordering::SeqCst) {
            self.session_verified.store(true, Ordering::SeqCst);
        }
    }

    pub fn is_pin_configured(&self) -> bool {
        self.db
            .get_security_settings(self.unlimited_fps)
            .map(|s| s.pin_enabled)
            .unwrap_or(false)
    }

    pub fn validate_pin_format(pin: &str) -> Result<(), &'static str> {
        if pin.len() != 6 {
            return Err("Passkey PIN must be exactly 6 digits");
        }
        if !pin.chars().all(|c| c.is_ascii_digit()) {
            return Err("Passkey PIN may only contain numeric digits (0-9)");
        }
        Ok(())
    }

    pub fn hash_pin(pin: &str, salt: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(salt.as_bytes());
        hasher.update(pin.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn set_pin(&self, pin: &str) -> Result<(), &'static str> {
        Self::validate_pin_format(pin)?;
        let salt: String = (0..16)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();
        let hash = Self::hash_pin(pin, &salt);
        self.db
            .set_pin(&hash, &salt)
            .map_err(|_| "Failed to save PIN to database")?;
        self.db.log_auth(
            None,
            "SYSTEM",
            "PinSet",
            "SUCCESS",
            "PIN",
            Some("Configured 6-digit PIN"),
        );
        Ok(())
    }

    pub fn change_pin(&self, old_pin: &str, new_pin: &str) -> Result<(), &'static str> {
        Self::validate_pin_format(new_pin)?;
        self.verify_pin(old_pin)?;
        let salt: String = (0..16)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();
        let hash = Self::hash_pin(new_pin, &salt);
        self.db
            .set_pin(&hash, &salt)
            .map_err(|_| "Failed to update PIN in database")?;
        self.db.log_auth(
            None,
            "SYSTEM",
            "PinChanged",
            "SUCCESS",
            "PIN",
            Some("Changed 6-digit PIN successfully"),
        );
        Ok(())
    }

    pub fn remove_pin(&self, current_pin: &str) -> Result<(), &'static str> {
        self.verify_pin(current_pin)?;
        self.db
            .remove_pin()
            .map_err(|_| "Failed to delete PIN from database")?;
        self.db.log_auth(
            None,
            "SYSTEM",
            "PinRemoved",
            "SUCCESS",
            "PIN",
            Some("Removed 6-digit PIN"),
        );
        Ok(())
    }

    pub fn verify_pin(&self, pin: &str) -> Result<bool, &'static str> {
        let (stored_hash, stored_salt) = self
            .db
            .get_pin_hash_and_salt()
            .map_err(|_| "Failed to read security settings")?;
        match (stored_hash, stored_salt) {
            (Some(hash), Some(salt)) => {
                let computed = Self::hash_pin(pin, &salt);
                if computed == hash {
                    Ok(true)
                } else {
                    Err("Incorrect PIN")
                }
            }
            _ => Err("Security PIN not configured"),
        }
    }

    /// Off-modal fingerprint verification used by the Web CMS export flow. Calls the same
    /// blocking `UsbSensor::verify_fingerprint` that backs the modal, so the user can prove
    /// presence by touching the chip without re-using the WebAuthn pending-prompt machinery.
    pub fn verify_fingerprint_blocking(
        &self,
        enrolled_slots: &[u32],
        timeout_secs: u64,
    ) -> Result<(), String> {
        match self.sensor.verify_fingerprint(enrolled_slots, timeout_secs) {
            Ok(true) => Ok(()),
            Ok(false) => Err("Fingerprint does not match any enrolled template".into()),
            Err(e) => Err(e),
        }
    }

    /// Pre-flight check for the Web CMS: rejects the request up front instead of showing a
    /// modal that can only wait, so the dashboard reports why enrollment cannot start.
    pub fn can_enroll_fingerprint(&self) -> Result<(), String> {
        let fps = self.db.get_fingerprints().map_err(|e| e.to_string())?;
        if !self.unlimited_fps && fps.len() >= 10 {
            return Err(
                "Maximum 10 fingerprints reached (Use --unlimited-fps to remove limit)".into(),
            );
        }
        if !UsbSensor::is_hardware_plugged() {
            return Err(
                "USB fingerprint sensor (3274:8012) is not connected — plug it in and retry".into(),
            );
        }
        // Only another *enrollment* is a real conflict: verify windows of the background touch
        // listener are seconds long and `enroll_fingerprint_pipeline` queues behind them, so
        // rejecting them here made the dashboard refuse to enroll while any prompt was up.
        if self.sensor.busy_mode() == SensorBusyMode::Enrolling {
            return Err("USB fingerprint sensor is busy with another operation".into());
        }
        Ok(())
    }

    /// Enroll fingerprint: Scan 6 times via USB Microarray MAFP sensor
    pub fn enroll_fingerprint(&self, name: &str) -> Result<crate::db::FingerprintRow, String> {
        let fps = self.db.get_fingerprints().map_err(|e| e.to_string())?;
        if !self.unlimited_fps && fps.len() >= 10 {
            return Err(
                "Maximum 10 fingerprints reached (Use --unlimited-fps to remove limit)".into(),
            );
        }

        let existing_slots: Vec<u32> = fps.iter().map(|f| f.slot_index).collect();
        let max_slots = if self.unlimited_fps { 30 } else { 10 };
        let mut target_slot = 0u32;
        for s in 0..max_slots {
            if !existing_slots.contains(&s) {
                target_slot = s;
                break;
            }
        }

        // Scan 6 stages on physical hardware. Without the sensor there is no template to store,
        // and recording a slot anyway used to produce a fingerprint that never matched.
        if !UsbSensor::is_hardware_plugged() {
            return Err(
                "USB fingerprint sensor (3274:8012) is not connected — plug it in and retry".into(),
            );
        }
        println!("[SECURITY] Starting 6-stage USB fingerprint enrollment...");
        let actual_fid = self.sensor.enroll_fingerprint_pipeline(target_slot)?;

        let row = self
            .db
            .add_fingerprint(actual_fid as u32, name)
            .map_err(|e| e.to_string())?;
        self.db.log_auth(
            None,
            "SYSTEM",
            "FingerprintEnrolled",
            "SUCCESS",
            "FINGERPRINT",
            Some(&format!(
                "Enrolled 6 stages for fingerprint '{}' saved to USB & DB slot {}",
                row.name, actual_fid
            )),
        );
        Ok(row)
    }

    pub fn delete_fingerprint(&self, id: i64) -> Result<bool, String> {
        if let Ok(Some(fp)) = self.db.get_fingerprint_by_id(id) {
            let slot = fp.slot_index;
            if UsbSensor::is_hardware_plugged() {
                println!(
                    "[SECURITY] Deleting template slot {} from USB chip...",
                    slot
                );
                let _ = self.sensor.delete_slot(slot);
            }
        }

        let ok = self.db.delete_fingerprint(id).map_err(|e| e.to_string())?;
        if ok {
            self.db.log_auth(
                None,
                "SYSTEM",
                "FingerprintDeleted",
                "SUCCESS",
                "FINGERPRINT",
                Some(&format!(
                    "Deleted fingerprint id {} and template from USB chip",
                    id
                )),
            );

            let remaining = self.db.get_fingerprints().map_err(|e| e.to_string())?;
            if remaining.is_empty() && UsbSensor::is_hardware_plugged() {
                let _ = self.sensor.clear_chip_templates();
            }
        }
        Ok(ok)
    }

    /// ID of the request the CMS is currently showing, or `None` when nothing waits for approval.
    /// Used by the manual sensor path to detect that another path already settled the request.
    fn pending_request_id(&self) -> Option<u64> {
        self.pending.lock().as_ref().map(|a| a.prompt.request_id)
    }

    pub fn get_pending_prompt(&self) -> Option<PendingPrompt> {
        let mut guard = self.pending.lock();
        if let Some(active) = guard.as_mut() {
            if active.start_time.elapsed() > Duration::from_secs(active.prompt.timeout_seconds) {
                // Timed out: dropping the request also ends the wait in the requester.
                *guard = None;
                None
            } else {
                // The flags are live state, not a snapshot: the checkbox is pushed by the browser and
                // the session can be extended while the prompt is up, so a reload or a second tab
                // must see the current values instead of the ones captured at creation time.
                let mut prompt = active.prompt.clone();
                prompt.session_remembered = self.session_verified.load(Ordering::SeqCst);
                prompt.remember_requested = self.remember_requested.load(Ordering::SeqCst);
                Some(prompt)
            }
        } else {
            None
        }
    }

    pub async fn request_user_verification(
        &self,
        rp_id: &str,
        operation: &str,
        user_name: &str,
    ) -> Result<String, String> {
        let res = self
            .request_user_verification_with_accounts(rp_id, operation, user_name, Vec::new(), None)
            .await?;
        Ok(res.method)
    }

    pub async fn request_user_verification_with_accounts(
        &self,
        rp_id: &str,
        operation: &str,
        user_name: &str,
        accounts: Vec<PendingAccountOption>,
        default_selected_cred_id: Option<String>,
    ) -> Result<VerificationSuccess, String> {
        // A remembered session skips the prompt entirely, but only while there is nothing left to
        // decide. With several candidate accounts the user still picks one in the CMS and presses
        // Approve, so the request has to be raised as a normal prompt.
        if self.session_verified.load(Ordering::SeqCst) && accounts.len() <= 1 {
            println!(
                "\n[SECURITY] >>> AUTO-APPROVED by the remembered session (RP: '{}', Operation: '{}', candidates: {}) <<<",
                rp_id,
                operation,
                accounts.len()
            );
            self.db.log_auth(
                default_selected_cred_id.as_deref(),
                rp_id,
                operation,
                "SUCCESS",
                "REMEMBERED",
                Some("Auto-approved with the remembered session of this app run (no PIN / fingerprint, no prompt)"),
            );
            return Ok(VerificationSuccess {
                method: "REMEMBERED".to_string(),
                selected_credential_id: default_selected_cred_id,
            });
        }

        let settings = self
            .db
            .get_security_settings(self.unlimited_fps)
            .map_err(|e| e.to_string())?;
        let is_security_setup = settings.pin_enabled || settings.fp_count > 0;
        let sensor_ok = UsbSensor::is_hardware_plugged();

        let req_id = self.req_counter.fetch_add(1, Ordering::SeqCst);
        let prompt = PendingPrompt {
            request_id: req_id,
            rp_id: rp_id.to_string(),
            operation: operation.to_string(),
            user_name: user_name.to_string(),
            is_security_setup,
            pin_configured: settings.pin_enabled,
            fp_count: settings.fp_count,
            hardware_sensor_available: sensor_ok,
            available_modalities: vec![BiometricModality::Fingerprint, BiometricModality::Face],
            created_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            timeout_seconds: 60,
            accounts,
            selected_credential_id: default_selected_cred_id,
            session_remembered: self.session_verified.load(Ordering::SeqCst),
            remember_requested: self.remember_requested.load(Ordering::SeqCst),
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock();
            *guard = Some(ActiveVerification {
                prompt: prompt.clone(),
                start_time: Instant::now(),
                responder: Some(tx),
            });
        }
        let _ = self.prompt_tx.send(req_id);

        println!(
            "\n[SECURITY] >>> NEW VERIFICATION REQUEST (Request #{} - RP: '{}', Operation: '{}') <<<",
            req_id, rp_id, operation
        );

        // Retrieve list of enrolled fingerprint slots
        let fps = self.db.get_fingerprints().unwrap_or_default();
        let enrolled_slots: Vec<u32> = fps.iter().map(|f| f.slot_index).collect();

        // Listen for finger touch on USB if fingerprints are enrolled
        let sensor_clone = self.sensor.clone();
        let pending_ref = self.pending.clone();
        let db_clone = self.db.clone();
        let rp_id_owned = rp_id.to_string();
        let op_owned = operation.to_string();
        // A finger pressed on the sensor is an approval too, so it must extend the session exactly
        // like the on-screen buttons when the checkbox is ticked.
        let remember_pref_clone = self.remember_requested.clone();
        let session_verified_clone = self.session_verified.clone();
        let fp_listener_paused_clone = self.fp_listener_paused.clone();

        let fp_listener = tokio::task::spawn_blocking(move || {
            if !UsbSensor::is_hardware_plugged() || enrolled_slots.is_empty() {
                return;
            }
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(55) {
                // The request was settled by another path (PIN, reject, the 60s timeout, or a
                // manual scan): stop scanning, otherwise the chip stays occupied by a listener that
                // has nothing left to approve.
                if pending_ref.lock().is_none() {
                    println!(
                        "[SECURITY] USB touch listener: request #{} already settled, stopping.",
                        req_id
                    );
                    return;
                }
                // A manual approval (click on "Touch USB Sensor") took the chip over: stay off it,
                // otherwise both scans fight for the single USB device.
                if fp_listener_paused_clone.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                if sensor_clone.busy_mode() == SensorBusyMode::Idle {
                    // Wait and verify real fingerprint
                    match sensor_clone.verify_fingerprint(&enrolled_slots, 2) {
                        Ok(true) => {
                            // MATCH FOUND
                            let mut guard = pending_ref.lock();
                            if let Some(mut active) = guard.take() {
                                if active.prompt.request_id == req_id {
                                    let chosen_id = active.prompt.selected_credential_id.clone();
                                    if let Some(responder) = active.responder.take() {
                                        let _ = responder.send(Ok(VerificationSuccess {
                                            method: "USB_FINGERPRINT_HARDWARE".to_string(),
                                            selected_credential_id: chosen_id,
                                        }));
                                    }
                                    if remember_pref_clone.load(Ordering::SeqCst) {
                                        session_verified_clone.store(true, Ordering::SeqCst);
                                    }
                                    db_clone.log_auth(
                                        None,
                                        &rp_id_owned,
                                        &op_owned,
                                        "SUCCESS",
                                        "FINGERPRINT_USB",
                                        Some("Authenticated successfully via USB fingerprint sensor (Template match)"),
                                    );
                                    return;
                                } else {
                                    *guard = Some(active);
                                }
                            }
                        }
                        Ok(false) => {
                            // MISMATCH
                            println!("[SECURITY] [REJECT] Fingerprint does not match any enrolled template! REJECTED!");
                            db_clone.log_auth(
                                None,
                                &rp_id_owned,
                                &op_owned,
                                "REJECTED",
                                "FINGERPRINT_USB",
                                Some("Fingerprint verification mismatch (Rejected)"),
                            );
                            std::thread::sleep(Duration::from_millis(500));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        });

        let result = match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(res)) => {
                let mut guard = self.pending.lock();
                *guard = None;
                res
            }
            Ok(Err(_)) => {
                let mut guard = self.pending.lock();
                *guard = None;
                Err("Verification session cancelled".to_string())
            }
            Err(_) => {
                let mut guard = self.pending.lock();
                *guard = None;
                Err("Verification timed out (Timeout 60s)".to_string())
            }
        };

        fp_listener.abort();
        result
    }

    pub fn approve_pending(
        &self,
        req_id: u64,
        method: &str,
        input_pin: Option<&str>,
        selected_credential_id: Option<String>,
        remember: Option<bool>,
    ) -> Result<(), String> {
        // The checkbox travels with the approval as well as through /api/verify/remember, so a click
        // that races the toggle still records the user's intent.
        if let Some(enabled) = remember {
            self.remember_requested.store(enabled, Ordering::SeqCst);
        }

        let mut guard = self.pending.lock();
        if let Some(mut active) = guard.take() {
            if active.prompt.request_id != req_id {
                *guard = Some(active);
                return Err("Request ID mismatch".to_string());
            }

            let chosen_cred_id =
                selected_credential_id.or_else(|| active.prompt.selected_credential_id.clone());

            match method {
                "PIN" => {
                    let pin = input_pin.ok_or_else(|| "PIN not provided".to_string())?;
                    self.verify_pin(pin)?;
                    if let Some(responder) = active.responder.take() {
                        let _ = responder.send(Ok(VerificationSuccess {
                            method: "PIN".to_string(),
                            selected_credential_id: chosen_cred_id,
                        }));
                    }
                    self.remember_session();
                    self.db.log_auth(
                        None,
                        &active.prompt.rp_id,
                        &active.prompt.operation,
                        "SUCCESS",
                        "PIN",
                        Some("Verified 6-digit PIN successfully via Web CMS"),
                    );
                    Ok(())
                }
                "FINGERPRINT" => {
                    let fps = self.db.get_fingerprints().map_err(|e| e.to_string())?;
                    let enrolled_slots: Vec<u32> = fps.iter().map(|f| f.slot_index).collect();
                    if enrolled_slots.is_empty() {
                        *guard = Some(active);
                        return Err("No fingerprints enrolled in the system".into());
                    }

                    if !UsbSensor::is_hardware_plugged() {
                        *guard = Some(active);
                        return Err(
                            "USB fingerprint sensor (3274:8012) is not connected — use the PIN or plug the sensor in".into(),
                        );
                    }

                    if self.fp_manual_active.swap(true, Ordering::SeqCst) {
                        *guard = Some(active);
                        return Err(
                            "A fingerprint scan is already running on the USB sensor".into()
                        );
                    }

                    // The request stays visible to the CMS while the chip is scanned: the PIN
                    // fallback and `/api/verify/pending` must not sit behind a 15s USB wait.
                    *guard = Some(active);
                    drop(guard);

                    // Stop the background touch listener before touching the chip — it runs its own
                    // scan windows on the same device, and overlapping the two is exactly what made
                    // the on-screen sensor button answer "USB sensor busy" every single time.
                    self.fp_listener_paused.store(true, Ordering::SeqCst);
                    let scan = match self
                        .sensor
                        .wait_until_idle(crate::sensor::OPERATION_TAKEOVER_WAIT)
                    {
                        // The listener's last window may have matched the finger while we waited;
                        // then the request is already answered and there is nothing left to scan.
                        Ok(()) if self.pending_request_id() != Some(req_id) => Ok(true),
                        Ok(()) => {
                            println!("[SECURITY] Waiting for finger press on USB sensor...");
                            self.sensor.verify_fingerprint(&enrolled_slots, 15)
                        }
                        Err(e) => Err(e),
                    };
                    self.fp_listener_paused.store(false, Ordering::SeqCst);
                    self.fp_manual_active.store(false, Ordering::SeqCst);

                    // Another path may have settled the request meanwhile (listener match, PIN,
                    // reject, or the 60s timeout); the WebAuthn result is already decided then.
                    let mut guard = self.pending.lock();
                    let mut active = match guard.take() {
                        Some(a) if a.prompt.request_id == req_id => a,
                        Some(a) => {
                            *guard = Some(a);
                            return Err("Request ID mismatch".to_string());
                        }
                        None => {
                            println!(
                                "[SECURITY] Manual fingerprint approval: request #{} was already settled while the sensor was busy.",
                                req_id
                            );
                            return Ok(());
                        }
                    };

                    match scan {
                        Ok(true) => {
                            println!("[SECURITY] Fingerprint verified successfully!");
                        }
                        Ok(false) => {
                            *guard = Some(active);
                            return Err("Fingerprint DOES NOT MATCH any enrolled template! Request rejected.".into());
                        }
                        Err(e) => {
                            *guard = Some(active);
                            return Err(format!("Fingerprint sensor error: {}", e));
                        }
                    }

                    if let Some(responder) = active.responder.take() {
                        let _ = responder.send(Ok(VerificationSuccess {
                            method: "FINGERPRINT".to_string(),
                            selected_credential_id: chosen_cred_id,
                        }));
                    }
                    self.remember_session();
                    self.db.log_auth(
                        None,
                        &active.prompt.rp_id,
                        &active.prompt.operation,
                        "SUCCESS",
                        "FINGERPRINT",
                        Some("Fingerprint sensor verified successfully (Template match)"),
                    );
                    Ok(())
                }
                "SETUP" => {
                    if let Some(pin) = input_pin {
                        self.set_pin(pin)?;
                    }
                    if let Some(responder) = active.responder.take() {
                        let _ = responder.send(Ok(VerificationSuccess {
                            method: "SETUP".to_string(),
                            selected_credential_id: chosen_cred_id,
                        }));
                    }
                    self.remember_session();
                    self.db.log_auth(
                        None,
                        &active.prompt.rp_id,
                        &active.prompt.operation,
                        "SUCCESS",
                        "SETUP",
                        Some("Initialized new security settings successfully"),
                    );
                    Ok(())
                }

                // Only usable on top of a verification that already happened in this run: pressing
                // Approve in the "remembered" modal sends no PIN and no fingerprint.
                "REMEMBERED" => {
                    if !self.session_verified.load(Ordering::SeqCst) {
                        *guard = Some(active);
                        return Err(
                            "No verified session in this app run — verify with the PIN or the sensor first".into(),
                        );
                    }

                    if let Some(responder) = active.responder.take() {
                        let _ = responder.send(Ok(VerificationSuccess {
                            method: "REMEMBERED".to_string(),
                            selected_credential_id: chosen_cred_id,
                        }));
                    }
                    self.db.log_auth(
                        None,
                        &active.prompt.rp_id,
                        &active.prompt.operation,
                        "SUCCESS",
                        "REMEMBERED",
                        Some("Approved with the remembered session of this app run (no PIN / fingerprint)"),
                    );
                    Ok(())
                }

                _ => {
                    *guard = Some(active);
                    Err("Invalid verification method".to_string())
                }
            }
        } else {
            Err("No pending verification request".to_string())
        }
    }

    pub fn select_account(&self, req_id: u64, credential_id: &str) -> Result<(), String> {
        let mut guard = self.pending.lock();
        if let Some(mut active) = guard.take() {
            if active.prompt.request_id != req_id {
                *guard = Some(active);
                return Err("Request ID mismatch".to_string());
            }

            active.prompt.selected_credential_id = Some(credential_id.to_string());
            *guard = Some(active);
            Ok(())
        } else {
            Err("No pending verification request".to_string())
        }
    }

    pub fn reject_pending(&self, req_id: u64, reason: &str) -> Result<(), String> {
        let mut guard = self.pending.lock();
        if let Some(mut active) = guard.take() {
            if active.prompt.request_id != req_id {
                *guard = Some(active);
                return Err("Request ID mismatch".to_string());
            }

            if let Some(responder) = active.responder.take() {
                let _ = responder.send(Err(format!("Rejected by user: {}", reason)));
            }
            self.db.log_auth(
                None,
                &active.prompt.rp_id,
                &active.prompt.operation,
                "REJECTED",
                "NONE",
                Some(reason),
            );
            Ok(())
        } else {
            Err("No pending verification request".to_string())
        }
    }
}

#[cfg(test)]
mod prompt_tests {
    use super::*;
    use crate::db::Db;
    use crate::sensor::UsbSensor;
    use std::time::Duration;

    fn setup_test_engine() -> SecurityEngine {
        let db = Db::open(":memory:").expect("In-memory SQLite DB failed");
        let sensor = UsbSensor::new();
        SecurityEngine::new(db, sensor, false)
    }

    /// Polls until the request is registered: the engine stores it before the requester starts
    /// waiting, and both UI surfaces (Web CMS and prompt window) read it through this query.
    async fn wait_for_prompt(security: &SecurityEngine) -> PendingPrompt {
        for _ in 0..100 {
            if let Some(prompt) = security.get_pending_prompt() {
                return prompt;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("Timeout waiting for the request to be registered");
    }

    /// One request end to end through the state both UI surfaces read: the pending query, the
    /// account choice, the "remember" flag and the approval.
    #[tokio::test]
    async fn test_prompt_lifecycle_through_pending_query() {
        let security = setup_test_engine();

        let sec_clone = security.clone();
        let handle = tokio::spawn(async move {
            let accounts = vec![
                PendingAccountOption {
                    id: "acc_1".into(),
                    user_name: "alice".into(),
                    user_display_name: "Alice A".into(),
                    last_used_at: "2026-09-25".into(),
                    created_at: "2026-09-01".into(),
                },
                PendingAccountOption {
                    id: "acc_2".into(),
                    user_name: "bob".into(),
                    user_display_name: "Bob B".into(),
                    last_used_at: "2026-09-24".into(),
                    created_at: "2026-09-02".into(),
                },
            ];
            sec_clone
                .request_user_verification_with_accounts(
                    "webauthn.io",
                    "GetAssertion",
                    "alice",
                    accounts,
                    Some("acc_1".into()),
                )
                .await
        });

        // 1. The request is visible with everything the modal renders.
        let prompt = wait_for_prompt(&security).await;
        assert_eq!(prompt.rp_id, "webauthn.io");
        assert_eq!(prompt.operation, "GetAssertion");
        assert_eq!(prompt.user_name, "alice");
        assert_eq!(prompt.accounts.len(), 2);
        assert_eq!(prompt.selected_credential_id, Some("acc_1".into()));
        let req_id = prompt.request_id;

        // 2. Choosing another account is reflected in the pending state.
        security
            .select_account(req_id, "acc_2")
            .expect("select_account failed");
        let prompt = security
            .get_pending_prompt()
            .expect("pending after select_account");
        assert_eq!(prompt.request_id, req_id);
        assert_eq!(prompt.selected_credential_id, Some("acc_2".into()));

        // 3. The "remember" checkbox is shared with the sensor path.
        security.set_remember_requested(true);
        let prompt = security
            .get_pending_prompt()
            .expect("pending after set_remember");
        assert!(prompt.remember_requested);

        // 4. Approving settles the request for the requester and clears the pending state.
        security
            .approve_pending(req_id, "SETUP", Some("123456"), None, None)
            .expect("approve_pending failed");
        assert!(security.get_pending_prompt().is_none());

        let success = handle.await.unwrap().expect("approval must succeed");
        assert_eq!(success.method, "SETUP");
    }

    #[tokio::test]
    async fn test_prompt_rejection_fails_the_requester() {
        let security = setup_test_engine();

        let sec_clone = security.clone();
        let handle = tokio::spawn(async move {
            sec_clone
                .request_user_verification("example.com", "GetAssertion", "charlie")
                .await
        });

        let req_id = wait_for_prompt(&security).await.request_id;
        security
            .reject_pending(req_id, "Dismissed by user")
            .expect("reject_pending failed");
        assert!(security.get_pending_prompt().is_none());

        let res = handle.await.unwrap();
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Dismissed by user"));
    }

    /// A request served while another surface (Web CMS or prompt window) follows it: the pending
    /// query, the "remember" toggle and the approval all have to agree.
    #[tokio::test]
    async fn test_parallel_web_and_gui_sync() {
        let security = setup_test_engine();

        // Initially no prompt
        assert!(security.get_pending_prompt().is_none());

        let sec_clone = security.clone();
        let handle = tokio::spawn(async move {
            sec_clone
                .request_user_verification("login.github.com", "GetAssertion", "dev")
                .await
        });

        // The query the Web CMS and the prompt window poll (/api/verify/pending).
        let prompt = wait_for_prompt(&security).await;
        let req_id = prompt.request_id;
        assert_eq!(prompt.rp_id, "login.github.com");

        // The "remember" toggle writes through to the shared pending state.
        security.set_remember_requested(true);
        assert!(
            security
                .get_pending_prompt()
                .expect("pending after set_remember")
                .remember_requested
        );

        // Approving from either surface settles it for both.
        security
            .approve_pending(req_id, "SETUP", Some("654321"), None, Some(true))
            .expect("Approval failed");
        assert!(security.get_pending_prompt().is_none());

        let res = handle.await.unwrap();
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_subscribe_prompts_notifies_on_request() {
        let security = setup_test_engine();
        let mut rx = security.subscribe_prompts();
        assert_eq!(*rx.borrow(), 0);

        let sec_clone = security.clone();
        let handle = tokio::spawn(async move {
            sec_clone
                .request_user_verification("example.org", "MakeCredential", "bob")
                .await
        });

        rx.changed().await.expect("prompt notification");
        let notified_id = *rx.borrow();
        let pending = security.get_pending_prompt().expect("pending prompt");
        assert_eq!(notified_id, pending.request_id);
        assert!(notified_id >= 1);

        security
            .reject_pending(notified_id, "test cleanup")
            .expect("reject_pending");
        let _ = handle.await.unwrap();
    }
}
