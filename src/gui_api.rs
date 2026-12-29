//! Renderer-independent client for the local VrtFido daemon.
//! Shared by the existing eframe UI and the future GPUI renderer.

use crate::security::PendingPrompt;
use crate::web::{
    ApiResponse, ApproveVerifyRequest, RejectVerifyRequest, RememberRequest, SelectAccountRequest,
};
use std::time::Duration;

/// Blocking client for the daemon's local verification API.
///
/// Method names and signatures mirror the engine's, which keeps the window code below the same
/// shape as the in-process modal it replaced. Every call runs on a worker thread (see
/// [`PromptApp::spawn`]): the fingerprint approval alone waits up to 60 s for a finger, and a
/// frozen window is exactly what this process exists to avoid.
#[derive(Clone)]
pub(crate) struct PromptApi {
    host: String,
    port: u16,
    api_token: Option<String>,
    /// One agent for the whole client: it keeps the loopback connection alive, so a poll does not
    /// open and tear down a TCP connection every tick.
    agent: ureq::Agent,
}

impl PromptApi {
    pub(crate) fn new(host: &str, port: u16) -> Self {
        let api_token = std::env::var("VRTFIDO_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            host: host.to_string(),
            port,
            api_token,
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(60))
                .build(),
        }
    }

    fn apply_auth(&self, req: ureq::Request) -> ureq::Request {
        if let Some(ref token) = self.api_token {
            req.set("Authorization", &format!("Bearer {token}"))
        } else {
            req
        }
    }

    fn url_host(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}:{}{}", self.url_host(), self.port, path)
    }

    /// The Web CMS address, used for the tray's "Dashboard" item.
    pub(crate) fn dashboard_url(&self) -> String {
        format!("http://{}:{}", self.url_host(), self.port)
    }

    /// Startup probe. `/api/health` answers as soon as the daemon's listener is bound - which it
    /// is before `main.rs` spawns this client - so a stale `--port` is detected before a window
    /// is opened instead of after ten failed polls.
    pub(crate) fn probe(&self) -> Result<(), String> {
        self.agent
            .get(&self.url("/api/health"))
            .timeout(Duration::from_secs(2))
            .call()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    // The autostart pair serves the tray's "Start with the system" item alone, and `TrayState` is
    // macOS/Windows only - on Linux the daemon owns the startup entry and its `ksni` tray - so both
    // carry the tray's own gate instead of being compiled as dead code into the Linux window.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn get_authenticator(&self) -> Result<bool, String> {
        let response = self
            .apply_auth(self.agent.get(&self.url("/api/authenticator")))
            .timeout(Duration::from_secs(2))
            .call()
            .map_err(|e| e.to_string())?;
        let json: serde_json::Value = response.into_json().map_err(|e| e.to_string())?;
        json.get("data")
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "Invalid authenticator response".to_string())
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_authenticator(&self, enabled: bool) -> Result<(), String> {
        let response = self
            .apply_auth(self.agent.post(&self.url("/api/authenticator")))
            .timeout(Duration::from_secs(5))
            .send_json(serde_json::json!({ "enabled": enabled }))
            .map_err(|e| e.to_string())?;
        let json: serde_json::Value = response.into_json().map_err(|e| e.to_string())?;
        if json.get("success").and_then(|v| v.as_bool()) == Some(false) {
            let err = json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("request failed");
            return Err(err.to_string());
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn get_autostart(&self) -> Result<bool, String> {
        let response = self
            .apply_auth(self.agent.get(&self.url("/api/autostart")))
            .timeout(Duration::from_secs(2))
            .call()
            .map_err(|e| e.to_string())?;
        let body: ApiResponse<bool> = response
            .into_json()
            .map_err(|e| format!("invalid daemon response: {}", e))?;
        if body.success {
            Ok(body.data.unwrap_or(false))
        } else {
            Err(body.error.unwrap_or_else(|| "request failed".into()))
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_autostart(&self, enabled: bool) -> Result<(), String> {
        self.post(
            "/api/autostart",
            &crate::web::SetAutostartRequest { enabled },
            Duration::from_secs(5),
        )
    }

    /// The request the daemon is waiting for, `None` when none is pending. An error means the
    /// daemon could not be reached at all.
    pub(crate) fn pending(&self) -> Result<Option<PendingPrompt>, String> {
        let response = self
            .apply_auth(self.agent.get(&self.url("/api/verify/pending")))
            .timeout(Duration::from_secs(2))
            .call()
            .map_err(|e| e.to_string())?;
        let body: ApiResponse<Option<PendingPrompt>> = response
            .into_json()
            .map_err(|e| format!("invalid daemon response: {}", e))?;
        if body.success {
            Ok(body.data.unwrap_or(None))
        } else {
            Err(body
                .error
                .unwrap_or_else(|| "daemon rejected the request".into()))
        }
    }

    /// The fingerprint path waits for the USB sensor inside the daemon, so this call needs a
    /// timeout well beyond that scan window.
    pub(crate) fn approve_pending(
        &self,
        request_id: u64,
        method: &str,
        pin: Option<&str>,
        credential_id: Option<String>,
        remember: Option<bool>,
    ) -> Result<(), String> {
        self.post(
            "/api/verify/approve",
            &ApproveVerifyRequest {
                request_id,
                method: method.to_string(),
                pin: pin.map(|value| value.to_string()),
                credential_id,
                remember,
            },
            Duration::from_secs(60),
        )
    }

    pub(crate) fn reject_pending(&self, request_id: u64, reason: &str) -> Result<(), String> {
        self.post(
            "/api/verify/reject",
            &RejectVerifyRequest {
                request_id,
                reason: Some(reason.to_string()),
            },
            Duration::from_secs(5),
        )
    }

    pub(crate) fn set_remember_requested(&self, enabled: bool) -> Result<(), String> {
        self.post(
            "/api/verify/remember",
            &RememberRequest { enabled },
            Duration::from_secs(5),
        )
    }

    pub(crate) fn select_account(
        &self,
        request_id: u64,
        credential_id: &str,
    ) -> Result<(), String> {
        self.post(
            "/api/verify/select",
            &SelectAccountRequest {
                request_id,
                credential_id: credential_id.to_string(),
            },
            Duration::from_secs(5),
        )
    }

    /// Starts the daemon's 6-stage enrollment; the stages themselves are followed through
    /// [`PromptApi::enrollment_status`].
    pub(crate) fn start_enrollment(&self, name: &str) -> Result<(), String> {
        // The daemon's own `AddFingerprintRequest` is `Deserialize` only (it is the server side
        // of the route), so the client sends its own view of the same body.
        self.post(
            "/api/security/fingerprints/enroll/start",
            &EnrollRequest { name },
            Duration::from_secs(5),
        )
    }

    pub(crate) fn enrollment_status(&self) -> Result<EnrollProgress, String> {
        let response = self
            .apply_auth(
                self.agent
                    .get(&self.url("/api/security/fingerprints/enroll/status")),
            )
            .timeout(Duration::from_secs(2))
            .call()
            .map_err(|e| e.to_string())?;
        let body: ApiResponse<EnrollProgress> = response
            .into_json()
            .map_err(|e| format!("invalid daemon response: {}", e))?;
        if body.success {
            body.data
                .ok_or_else(|| "daemon sent no progress".to_string())
        } else {
            Err(body
                .error
                .unwrap_or_else(|| "daemon rejected the request".into()))
        }
    }

    pub(crate) fn cancel_enrollment(&self) -> Result<(), String> {
        self.post_empty(
            "/api/security/fingerprints/enroll/cancel",
            Duration::from_secs(5),
        )
    }

    pub(crate) fn post<B: serde::Serialize>(
        &self,
        path: &str,
        payload: &B,
        timeout: Duration,
    ) -> Result<(), String> {
        match self
            .apply_auth(self.agent.post(&self.url(path)))
            .timeout(timeout)
            .send_json(payload)
        {
            Ok(response) => Self::read_result(response),
            // A 4xx/5xx answer still carries the daemon's explanation, so read that body instead
            // of reporting a bare status code.
            Err(ureq::Error::Status(_, response)) => Self::read_result(response),
            Err(other) => Err(other.to_string()),
        }
    }

    /// `POST` without a body, for the endpoints that take none.
    pub(crate) fn post_empty(&self, path: &str, timeout: Duration) -> Result<(), String> {
        match self
            .apply_auth(self.agent.post(&self.url(path)))
            .timeout(timeout)
            .call()
        {
            Ok(response) => Self::read_result(response),
            Err(ureq::Error::Status(_, response)) => Self::read_result(response),
            Err(other) => Err(other.to_string()),
        }
    }

    pub(crate) fn read_result(response: ureq::Response) -> Result<(), String> {
        let body: ApiResponse<bool> = response
            .into_json()
            .map_err(|e| format!("invalid daemon response: {}", e))?;
        if body.success {
            Ok(())
        } else {
            Err(body.error.unwrap_or_else(|| "request failed".into()))
        }
    }
}

/// The enrollment label, as `POST /api/security/fingerprints/enroll/start` expects it.
#[derive(serde::Serialize)]
struct EnrollRequest<'a> {
    name: &'a str,
}

/// The enrollment progress of `sensor::EnrollProgress`, read back from the API.
///
/// The daemon type is `Serialize` only, and this window has no business in the sensor module, so
/// the client keeps its own view of the same JSON.
#[derive(serde::Deserialize, Clone, Debug)]
pub(crate) struct EnrollProgress {
    pub(crate) active: bool,
    pub(crate) stage: u32,
    pub(crate) total_stages: u32,
    pub(crate) status: String,
    pub(crate) message: String,
    pub(crate) error: Option<String>,
}
