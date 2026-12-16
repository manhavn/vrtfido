use crate::db::Db;
use crate::security::SecurityEngine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ciborium::Value;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{OnceLock, RwLock};

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Authenticator Attestation GUID that every VrtFido surface reports - the CTAP2 GetInfo response
/// and the authData of every credential it creates. A non-zero value lets clients attribute the
/// credential instead of rendering "AAGUID: 00000000-0000-0000-0000-000000000000" with no provider
/// name, and lets relying parties allow-list the authenticator.
///
/// `PROJECT_AAGUID` is the default identity. Derivation:
/// `uuid5(NAMESPACE_URL, "https://vrtfido.local/webauthn-cms")`, so the value is stable across
/// releases but still globally unique. Regenerate it with your own domain if you fork this project.
pub const PROJECT_AAGUID: [u8; 16] = [
    0xe6, 0x72, 0xfb, 0xec, 0xba, 0xdd, 0x58, 0xf1, 0xa9, 0x51, 0xdc, 0xfa, 0x1a, 0x7f, 0x2b, 0x43,
];

static CUSTOM_AAGUID: OnceLock<RwLock<Option<[u8; 16]>>> = OnceLock::new();
fn custom_aaguid() -> &'static RwLock<Option<[u8; 16]>> {
    CUSTOM_AAGUID.get_or_init(|| RwLock::new(None))
}

/// AAGUID for the rest of this run: custom UUIDv4 when configured, the project's otherwise.
pub fn aaguid() -> [u8; 16] {
    custom_aaguid()
        .read()
        .expect("AAGUID lock poisoned")
        .unwrap_or(PROJECT_AAGUID)
}

/// `aaguid()` in canonical 8-4-4-4-12 form, for the CLI banner and logs.
pub fn aaguid_string() -> String {
    aaguid_string_of(aaguid())
}

fn aaguid_string_of(bytes: [u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Supported authenticator identity profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AaguidProfile {
    Vrtfido,
    Custom([u8; 16]),
}

impl AaguidProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "vrtfido" => Some(Self::Vrtfido),
            _ => value
                .strip_prefix("custom:")
                .and_then(parse_custom_uuid)
                .map(Self::Custom),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Vrtfido => "vrtfido",
            Self::Custom(_) => "custom",
        }
    }
}

/// Custom identities accept any canonical 16-byte UUID (`8-4-4-4-12` hex).
fn parse_custom_uuid(input: &str) -> Option<[u8; 16]> {
    let b = input.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let hex: String = input.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut result = [0u8; 16];
    for (i, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(result)
}

pub fn set_aaguid_profile(profile: AaguidProfile) {
    let custom = match profile {
        AaguidProfile::Vrtfido => None,
        AaguidProfile::Custom(bytes) => Some(bytes),
    };
    *custom_aaguid().write().expect("AAGUID lock poisoned") = custom;
}

pub const SETTING_AAGUID_PROFILES: &str = "aaguid.profiles";
pub const SETTING_AAGUID_ACTIVE: &str = "aaguid.active";
pub const MAX_CUSTOM_AAGUID_PROFILES: usize = 30;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StoredAaguidProfile {
    pub name: String,
    pub uuid: String,
}

pub fn project_aaguid_string() -> String {
    aaguid_string_of(PROJECT_AAGUID)
}

pub fn active_aaguid_profile() -> AaguidProfile {
    match *custom_aaguid().read().expect("AAGUID lock poisoned") {
        Some(bytes) => AaguidProfile::Custom(bytes),
        None => AaguidProfile::Vrtfido,
    }
}

pub fn aaguid_profile_id(profile: AaguidProfile) -> String {
    match profile {
        AaguidProfile::Vrtfido => "vrtfido".to_string(),
        AaguidProfile::Custom(bytes) => format!("custom:{}", aaguid_string_of(bytes)),
    }
}

pub fn load_stored_profiles(db: &Db) -> Vec<StoredAaguidProfile> {
    let raw = match db.get_app_setting(SETTING_AAGUID_PROFILES) {
        Ok(Some(v)) => v,
        _ => return Vec::new(),
    };
    let parsed: Vec<StoredAaguidProfile> = match serde_json::from_str(&raw) {
        Ok(list) => list,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in parsed {
        let name = item.name.trim().to_string();
        let uuid = item.uuid.trim().to_lowercase();
        if name.is_empty() || name.chars().count() > 60 {
            continue;
        }
        if AaguidProfile::parse(&format!("custom:{uuid}")).is_none() {
            continue;
        }
        if out.iter().any(|p: &StoredAaguidProfile| p.uuid == uuid) {
            continue;
        }
        out.push(StoredAaguidProfile { name, uuid });
        if out.len() >= MAX_CUSTOM_AAGUID_PROFILES {
            break;
        }
    }
    out
}

pub fn save_stored_profiles(db: &Db, profiles: &[StoredAaguidProfile]) -> Result<(), String> {
    let json = serde_json::to_string(profiles)
        .map_err(|e| format!("Failed to serialize AAGUID profiles: {e}"))?;
    db.set_app_setting(SETTING_AAGUID_PROFILES, &json)
        .map_err(|e| format!("Failed to save AAGUID profiles: {e}"))
}

pub fn try_load_active_profile_from_db(db: &Db) -> Result<Option<AaguidProfile>, String> {
    match db.get_app_setting(SETTING_AAGUID_ACTIVE) {
        Ok(Some(raw)) => AaguidProfile::parse(raw.trim())
            .map(Some)
            .ok_or_else(|| format!("Invalid saved AAGUID profile: {raw}")),
        Ok(None) => Ok(None),
        Err(err) => Err(format!("Cannot read saved AAGUID profile: {err}")),
    }
}

// Used by vrtfido_core (Android JNI) and integration tests; not called directly by the vrtfido binary.
#[allow(dead_code)]
pub fn load_active_profile_from_db(db: &Db) -> AaguidProfile {
    try_load_active_profile_from_db(db)
        .unwrap_or_else(|err| {
            eprintln!("[AAGUID] {err}; preserving in-memory selection");
            Some(active_aaguid_profile())
        })
        .unwrap_or(AaguidProfile::Vrtfido)
}

// Used by vrtfido_core integration tests; not called directly by the vrtfido binary.
#[allow(dead_code)]
pub fn apply_active_profile_from_db(db: &Db) -> AaguidProfile {
    let profile = load_active_profile_from_db(db);
    set_aaguid_profile(profile);
    profile
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    #[test]
    fn accepted_profiles() {
        assert_eq!(
            AaguidProfile::parse("vrtfido"),
            Some(AaguidProfile::Vrtfido)
        );
        assert_eq!(AaguidProfile::parse("invalid"), None);
        assert_eq!(AaguidProfile::parse("custom:not-a-uuid"), None);
        assert_eq!(AaguidProfile::parse("custom:1234"), None);
        assert!(matches!(
            AaguidProfile::parse("custom:123e4567-e89b-42d3-a456-426614174000"),
            Some(AaguidProfile::Custom(_))
        ));
        assert!(matches!(
            AaguidProfile::parse("custom:01900000-0000-1000-0000-000000000001"),
            Some(AaguidProfile::Custom(_))
        ));
        assert!(matches!(
            AaguidProfile::parse(&format!("custom:{}", aaguid_string_of(PROJECT_AAGUID))),
            Some(AaguidProfile::Custom(_))
        ));
        assert_eq!(AaguidProfile::Vrtfido.name(), "vrtfido");
        assert_eq!(AaguidProfile::Custom([0; 16]).name(), "custom");
    }
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim().trim_end_matches('=');
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(clean) {
        return Ok(bytes);
    }
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("Base64 decode error: {}", e))
}

#[derive(Deserialize, Debug)]
pub struct CandidatesRequest {
    pub rp_id: String,
    #[serde(default)]
    pub allow_credentials: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct CandidateItem {
    pub id: String, // hex
    pub id_b64url: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub user_id_b64url: String,
    pub sign_count: u32,
    pub created_at: String,
    pub last_used_at: String,
}

#[derive(Deserialize, Debug)]
pub struct RpEntity {
    pub id: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub name: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct UserEntity {
    pub id: String, // hex, b64url or plain string
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct PasskeyCreateRequest {
    pub rp: RpEntity,
    pub user: UserEntity,
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub client_data_json: Option<String>,
    #[serde(default)]
    pub client_data_hash: Option<String>,
    pub user_verification: Option<String>, // e.g. "ANDROID_BIOMETRIC", "DEVICE_CREDENTIAL"
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct PasskeyCreateResponseData {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: String,
    #[serde(rename = "type")]
    pub cred_type: &'static str,
    pub response: PasskeyCreateInnerResponse,
    #[serde(rename = "authenticatorAttachment")]
    pub authenticator_attachment: &'static str,
    #[serde(rename = "clientExtensionResults")]
    pub client_extension_results: serde_json::Value,
}

#[derive(Serialize, Debug)]
pub struct PasskeyCreateInnerResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "attestationObject")]
    pub attestation_object: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
}

#[derive(Deserialize, Debug)]
pub struct PasskeyGetRequest {
    pub rp_id: String,
    #[serde(default)]
    pub credential_id: Option<String>, // hex or b64url
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub client_data_json: Option<String>,
    #[serde(default)]
    pub client_data_hash: Option<String>,
    #[serde(default)]
    pub user_verification: Option<String>, // e.g. "ANDROID_BIOMETRIC", "DEVICE_CREDENTIAL"
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct PasskeyGetResponseData {
    pub id: String,
    #[serde(rename = "rawId")]
    pub raw_id: String,
    #[serde(rename = "type")]
    pub cred_type: &'static str,
    pub response: PasskeyGetInnerResponse,
    #[serde(rename = "authenticatorAttachment")]
    pub authenticator_attachment: &'static str,
    #[serde(rename = "clientExtensionResults")]
    pub client_extension_results: serde_json::Value,
}

#[derive(Serialize, Debug)]
pub struct PasskeyGetInnerResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    pub signature: String,
    #[serde(rename = "userHandle")]
    pub user_handle: String,
}

/// Query credentials matching the specified RP ID and optional allow_credentials list.
pub fn get_candidates(db: &Db, req: &CandidatesRequest) -> Vec<CandidateItem> {
    let all = db.get_credentials().unwrap_or_default();
    let allow_normalized: Vec<String> = req
        .allow_credentials
        .iter()
        .map(|c| {
            // Can be hex or b64url
            if let Ok(bytes) = b64url_decode(c) {
                hex::encode(&bytes)
            } else {
                c.to_lowercase()
            }
        })
        .collect();

    all.into_iter()
        .filter(|c| {
            if !c.rp_id.eq_ignore_ascii_case(&req.rp_id) {
                return false;
            }
            if allow_normalized.is_empty() {
                true
            } else {
                allow_normalized.contains(&c.id.to_lowercase())
            }
        })
        .map(|c| {
            let id_bytes = hex::decode(&c.id).unwrap_or_default();
            let user_id_bytes = hex::decode(&c.user_id_hex).unwrap_or_default();
            CandidateItem {
                id: c.id,
                id_b64url: b64url_encode(&id_bytes),
                rp_id: c.rp_id,
                user_name: c.user_name,
                user_display_name: c.user_display_name,
                user_id_b64url: b64url_encode(&user_id_bytes),
                sign_count: c.sign_count,
                created_at: c.created_at,
                last_used_at: c.last_used_at,
            }
        })
        .collect()
}

/// Create a new Passkey credential for the given Relying Party and user.
pub async fn create_passkey(
    db: &Db,
    security: &SecurityEngine,
    req: PasskeyCreateRequest,
) -> Result<PasskeyCreateResponseData, String> {
    let rp_id = req.rp.id.trim().to_lowercase();
    if rp_id.is_empty() {
        return Err("Relying Party ID (rp.id) cannot be empty".into());
    }

    let user_name = req.user.name.trim().to_string();
    let user_display = req
        .user
        .display_name
        .clone()
        .unwrap_or_else(|| user_name.clone());

    let user_id_bytes = if let Ok(b) = b64url_decode(&req.user.id) {
        b
    } else if let Ok(b) = hex::decode(&req.user.id) {
        b
    } else {
        req.user.id.as_bytes().to_vec()
    };

    // Determine auth verification method
    let auth_method = if let Some(uv) = &req.user_verification {
        let uv_upper = uv.to_uppercase();
        if uv_upper.contains("BIOMETRIC") || uv_upper.contains("DEVICE_CREDENTIAL") {
            // Android system biometrics / screen lock verified
            uv_upper
        } else {
            "USER_VERIFIED".to_string()
        }
    } else if security.is_pin_configured() {
        if let Some(pin) = &req.pin {
            match security.verify_pin(pin) {
                Ok(true) => "PIN_VERIFIED".to_string(),
                _ => return Err("Invalid 6-digit PIN".into()),
            }
        } else {
            // Request interactive verification from SecurityEngine
            match security
                .request_user_verification(&rp_id, "MakeCredential", &user_name)
                .await
            {
                Ok(method) => method,
                Err(err) => return Err(format!("Verification failed: {}", err)),
            }
        }
    } else {
        "NONE".to_string()
    };

    // Generate ECDSA P-256 key pair
    let signing_key = SigningKey::generate();
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_sec1_point(false);
    let x = point.x().ok_or("Failed to get point x")?.to_vec();
    let y = point.y().ok_or("Failed to get point y")?.to_vec();

    let cose_key = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(2.into())), // kty: EC2
        (Value::Integer(3.into()), Value::Integer((-7).into())), // alg: ES256
        (Value::Integer((-1).into()), Value::Integer(1.into())), // crv: P-256
        (Value::Integer((-2).into()), Value::Bytes(x)),
        (Value::Integer((-3).into()), Value::Bytes(y)),
    ]);
    let mut cose_bytes = Vec::new();
    ciborium::into_writer(&cose_key, &mut cose_bytes)
        .map_err(|e| format!("COSE serialization error: {}", e))?;

    // Generate random 32-byte credential ID
    let cred_id: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
    let cred_id_hex = hex::encode(&cred_id);

    // Save to Database
    let sec1_bytes = signing_key.to_bytes();
    let is_update = db
        .save_credential(
            &cred_id_hex,
            &rp_id,
            &user_id_bytes,
            &user_name,
            &user_display,
            sec1_bytes.as_slice(),
            &cose_bytes,
            1,
        )
        .map_err(|e| format!("Database error saving credential: {}", e))?;

    let log_msg = if is_update {
        format!(
            "Updated and overwrote credential for account '{}' on domain '{}'",
            user_name, rp_id
        )
    } else {
        format!(
            "Registered credential for account '{}' on domain '{}'",
            user_name, rp_id
        )
    };
    db.log_auth(
        Some(&cred_id_hex),
        &rp_id,
        "MakeCredential",
        "SUCCESS",
        &auth_method,
        Some(&log_msg),
    );

    // Build authenticatorData
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let flags = 0x01 | 0x04 | 0x40; // UP | UV | AT
    let sign_count = 1u32;

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&aaguid());
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_bytes);

    // Build attestationObject: {"fmt": "none", "attStmt": {}, "authData": <bytes>}.
    // Keys must be emitted in canonical CBOR order (shorter key first, then bytewise) because
    // strict decoders such as Android Credential Manager reject maps with unordered keys:
    // "fmt" (0x63) < "attStmt" (0x67) < "authData" (0x68).
    let attestation_map = Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text("none".into())),
        (Value::Text("attStmt".into()), Value::Map(vec![])),
        (
            Value::Text("authData".into()),
            Value::Bytes(auth_data.clone()),
        ),
    ]);
    let mut attestation_object_bytes = Vec::new();
    ciborium::into_writer(&attestation_map, &mut attestation_object_bytes)
        .map_err(|e| format!("Attestation object serialization error: {}", e))?;

    // Determine clientDataJSON. Browsers pass only the 32-byte clientDataHash so the provider
    // never learns the origin or challenge; the calling app substitutes its own clientDataJSON,
    // therefore the response carries an empty placeholder instead of a fabricated document.
    let client_data_json_str = if let Some(raw_json) = &req.client_data_json {
        if let Ok(decoded) = b64url_decode(raw_json) {
            String::from_utf8(decoded).unwrap_or_else(|_| raw_json.clone())
        } else {
            raw_json.clone()
        }
    } else if let Some(hash_str) = &req.client_data_hash {
        let hash = b64url_decode(hash_str)
            .or_else(|_| hex::decode(hash_str).map_err(|e| e.to_string()))
            .map_err(|e| format!("Invalid clientDataHash: {}", e))?;
        if hash.len() != 32 {
            return Err("clientDataHash must be a 32-byte SHA-256 digest".into());
        }
        String::new()
    } else {
        let challenge_str = req.challenge.unwrap_or_default();
        format!(
            "{{\"type\":\"webauthn.create\",\"challenge\":\"{}\",\"origin\":\"https://{}\",\"crossOrigin\":false}}",
            challenge_str, rp_id
        )
    };

    let cred_id_b64url = b64url_encode(&cred_id);
    Ok(PasskeyCreateResponseData {
        id: cred_id_b64url.clone(),
        raw_id: cred_id_b64url,
        cred_type: "public-key",
        response: PasskeyCreateInnerResponse {
            client_data_json: b64url_encode(client_data_json_str.as_bytes()),
            attestation_object: b64url_encode(&attestation_object_bytes),
            authenticator_data: b64url_encode(&auth_data),
        },
        authenticator_attachment: "platform",
        client_extension_results: serde_json::json!({}),
    })
}

/// Perform Passkey authentication (GetAssertion) for the given Relying Party and credential.
pub async fn get_passkey(
    db: &Db,
    security: &SecurityEngine,
    req: PasskeyGetRequest,
) -> Result<PasskeyGetResponseData, String> {
    let rp_id = req.rp_id.trim().to_lowercase();
    if rp_id.is_empty() {
        return Err("Relying Party ID cannot be empty".into());
    }

    let all_creds = db
        .get_credentials()
        .map_err(|e| format!("Failed to read credentials: {}", e))?;

    // Match requested credential or default for RP
    let cred = if let Some(cid_str) = &req.credential_id {
        let norm_cid = if let Ok(bytes) = b64url_decode(cid_str) {
            hex::encode(&bytes)
        } else {
            cid_str.to_lowercase()
        };
        all_creds
            .into_iter()
            .find(|c| c.rp_id.eq_ignore_ascii_case(&rp_id) && c.id.to_lowercase() == norm_cid)
            .ok_or_else(|| format!("Credential '{}' not found for domain '{}'", cid_str, rp_id))?
    } else {
        all_creds
            .into_iter()
            .find(|c| c.rp_id.eq_ignore_ascii_case(&rp_id))
            .ok_or_else(|| format!("No credential found for domain '{}'", rp_id))?
    };

    // Determine auth verification method
    let auth_method = if let Some(uv) = &req.user_verification {
        let uv_upper = uv.to_uppercase();
        if uv_upper.contains("BIOMETRIC") || uv_upper.contains("DEVICE_CREDENTIAL") {
            uv_upper
        } else {
            "USER_VERIFIED".to_string()
        }
    } else if security.is_pin_configured() {
        if let Some(pin) = &req.pin {
            match security.verify_pin(pin) {
                Ok(true) => "PIN_VERIFIED".to_string(),
                _ => return Err("Invalid 6-digit PIN".into()),
            }
        } else {
            match security
                .request_user_verification(&rp_id, "GetAssertion", &cred.user_name)
                .await
            {
                Ok(method) => method,
                Err(err) => return Err(format!("Verification failed: {}", err)),
            }
        }
    } else {
        "NONE".to_string()
    };

    // Increment sign_count
    let new_count = db
        .increment_sign_count(&cred.id)
        .unwrap_or(cred.sign_count + 1);

    // Build authenticatorData
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let flags = 0x01 | 0x04; // UP | UV

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&new_count.to_be_bytes());

    // Determine client_data_json & client_data_hash
    let (client_data_json_bytes, client_data_hash) = if let Some(json_str) = &req.client_data_json {
        let bytes = if let Ok(decoded) = b64url_decode(json_str) {
            decoded
        } else {
            json_str.as_bytes().to_vec()
        };
        let hash = Sha256::digest(&bytes).to_vec();
        (bytes, hash)
    } else if let Some(hash_str) = &req.client_data_hash {
        let h = b64url_decode(hash_str)
            .or_else(|_| hex::decode(hash_str).map_err(|e| e.to_string()))
            .map_err(|e| format!("Invalid clientDataHash: {}", e))?;
        if h.len() != 32 {
            return Err("clientDataHash must be a 32-byte SHA-256 digest".into());
        }
        (Vec::new(), h)
    } else {
        let challenge_str = req.challenge.unwrap_or_default();
        let fallback_json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://{}\",\"crossOrigin\":false}}",
            challenge_str, rp_id
        );
        let bytes = fallback_json.into_bytes();
        let hash = Sha256::digest(&bytes).to_vec();
        (bytes, hash)
    };

    // Sign message = authData + clientDataHash
    let mut message = Vec::new();
    message.extend_from_slice(&auth_data);
    message.extend_from_slice(&client_data_hash);

    let priv_bytes = hex::decode(&cred.private_key_sec1_hex)
        .map_err(|e| format!("Failed to decode private key: {}", e))?;
    let signing_key = SigningKey::from_slice(&priv_bytes)
        .map_err(|e| format!("Failed to recover ECDSA key: {}", e))?;

    let (sig, _) = signing_key.sign(&message);
    let der_sig = sig.to_der();

    let log_msg = format!(
        "Passkey sign-in successful for account '{}' on domain '{}'",
        cred.user_name, rp_id
    );
    db.log_auth(
        Some(&cred.id),
        &rp_id,
        "GetAssertion",
        "SUCCESS",
        &auth_method,
        Some(&log_msg),
    );

    let cred_id_bytes = hex::decode(&cred.id).unwrap_or_default();
    let cred_id_b64url = b64url_encode(&cred_id_bytes);
    let user_id_bytes = hex::decode(&cred.user_id_hex).unwrap_or_default();

    Ok(PasskeyGetResponseData {
        id: cred_id_b64url.clone(),
        raw_id: cred_id_b64url,
        cred_type: "public-key",
        response: PasskeyGetInnerResponse {
            client_data_json: b64url_encode(&client_data_json_bytes),
            authenticator_data: b64url_encode(&auth_data),
            signature: b64url_encode(der_sig.as_bytes()),
            user_handle: b64url_encode(&user_id_bytes),
        },
        authenticator_attachment: "platform",
        client_extension_results: serde_json::json!({}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::security::SecurityEngine;
    use crate::sensor::UsbSensor;

    fn setup_test_env() -> (Db, SecurityEngine) {
        let db = Db::open(":memory:").expect("Failed to open in-memory db");
        let sensor = UsbSensor::new();
        let security = SecurityEngine::new(db.clone(), sensor, false);
        (db, security)
    }

    #[tokio::test]
    async fn test_passkey_create_and_get_with_android_biometric() {
        let (db, security) = setup_test_env();

        // 1. Create Passkey with ANDROID_BIOMETRIC verification
        let create_req = PasskeyCreateRequest {
            rp: RpEntity {
                id: "webauthn.io".to_string(),
                name: Some("WebAuthn.io".to_string()),
            },
            user: UserEntity {
                id: b64url_encode(b"user_12345"),
                name: "alice@example.com".to_string(),
                display_name: Some("Alice".to_string()),
            },
            challenge: Some(b64url_encode(b"random_challenge_bytes")),
            client_data_json: None,
            client_data_hash: None,
            user_verification: Some("ANDROID_BIOMETRIC".to_string()),
            pin: None,
        };

        let create_res = create_passkey(&db, &security, create_req)
            .await
            .expect("create_passkey failed");

        assert_eq!(create_res.cred_type, "public-key");
        assert!(!create_res.id.is_empty());
        assert!(!create_res.response.attestation_object.is_empty());
        assert!(!create_res.response.authenticator_data.is_empty());

        // 2. Query candidates
        let candidates = get_candidates(
            &db,
            &CandidatesRequest {
                rp_id: "webauthn.io".to_string(),
                allow_credentials: vec![],
            },
        );
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].user_name, "alice@example.com");
        assert_eq!(candidates[0].id_b64url, create_res.id);

        // 3. Get Assertion with ANDROID_BIOMETRIC verification
        let get_req = PasskeyGetRequest {
            rp_id: "webauthn.io".to_string(),
            credential_id: Some(create_res.id.clone()),
            challenge: Some(b64url_encode(b"login_challenge_bytes")),
            client_data_json: None,
            client_data_hash: None,
            user_verification: Some("ANDROID_BIOMETRIC".to_string()),
            pin: None,
        };

        let get_res = get_passkey(&db, &security, get_req)
            .await
            .expect("get_passkey failed");

        assert_eq!(get_res.cred_type, "public-key");
        assert_eq!(get_res.id, create_res.id);
        assert!(!get_res.response.signature.is_empty());
        assert!(!get_res.response.authenticator_data.is_empty());

        // 4. Verify audit log recorded ANDROID_BIOMETRIC
        let logs = db.get_auth_logs(None, 10).expect("failed to get auth logs");
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].auth_method, "ANDROID_BIOMETRIC");
        assert_eq!(logs[1].auth_method, "ANDROID_BIOMETRIC");
    }

    #[tokio::test]
    async fn attestation_reports_project_aaguid() {
        let (db, security) = setup_test_env();
        let create_res = create_passkey(
            &db,
            &security,
            PasskeyCreateRequest {
                rp: RpEntity {
                    id: "example.com".to_string(),
                    name: None,
                },
                user: UserEntity {
                    id: b64url_encode(b"user_aaguid"),
                    name: "aaguid@example.com".to_string(),
                    display_name: None,
                },
                challenge: Some(b64url_encode(b"aaguid_challenge")),
                client_data_json: None,
                client_data_hash: None,
                user_verification: Some("ANDROID_BIOMETRIC".to_string()),
                pin: None,
            },
        )
        .await
        .expect("create_passkey failed");

        assert_ne!(PROJECT_AAGUID, [0u8; 16], "AAGUID must identify VrtFido");

        // authenticatorData layout: rpIdHash(32) | flags(1) | signCount(4) | AAGUID(16)
        let auth_data = b64url_decode(&create_res.response.authenticator_data).unwrap();
        assert!(
            auth_data.len() > 53,
            "authData must contain the attested credential data"
        );
        assert_eq!(auth_data[32], 0x01 | 0x04 | 0x40, "UP | UV | AT");
        assert_eq!(
            &auth_data[37..53],
            &PROJECT_AAGUID,
            "by default authData must report the project AAGUID"
        );

        // The attestation object embeds the very same authData, so clients deriving the provider
        // from the attestation see the same identifier.
        let attestation = b64url_decode(&create_res.response.attestation_object).unwrap();
        assert!(
            attestation
                .windows(PROJECT_AAGUID.len())
                .any(|w| w == PROJECT_AAGUID),
            "attestation object must embed the project AAGUID"
        );
    }

    /// The project identity is allow-listed by relying parties, so the exact value (and the string
    /// form the CLI prints) are part of the contract. No other test switches the profile, so the
    /// default asserted here stays stable.
    #[test]
    fn aaguid_identity_defaults_and_strings_are_pinned() {
        assert_eq!(aaguid(), PROJECT_AAGUID);
        assert_eq!(
            aaguid_string_of(PROJECT_AAGUID),
            "e672fbec-badd-58f1-a951-dcfa1a7f2b43"
        );
    }

    #[tokio::test]
    async fn attestation_object_uses_canonical_cbor_key_order() {
        let (db, security) = setup_test_env();
        let create_res = create_passkey(
            &db,
            &security,
            PasskeyCreateRequest {
                rp: RpEntity {
                    id: "example.com".to_string(),
                    name: None,
                },
                user: UserEntity {
                    id: b64url_encode(b"user_cbor"),
                    name: "cbor@example.com".to_string(),
                    display_name: None,
                },
                challenge: Some(b64url_encode(b"cbor_challenge")),
                client_data_json: None,
                client_data_hash: None,
                user_verification: Some("ANDROID_BIOMETRIC".to_string()),
                pin: None,
            },
        )
        .await
        .expect("create_passkey failed");

        let attestation = b64url_decode(&create_res.response.attestation_object).unwrap();

        // CTAP2 canonical CBOR requires map keys in bytewise ascending order of their encodings.
        // Strict Android Credential Manager decoders reject the attestation object outright otherwise, so the header
        // and key order here are part of the wire contract: a3 "fmt" "none" "attStmt" {} "authData".
        let expected_prefix = [
            0xa3, // map(3)
            0x63, b'f', b'm', b't', // "fmt"
            0x64, b'n', b'o', b'n', b'e', // "none"
            0x67, b'a', b't', b't', b'S', b't', b'm', b't', // "attStmt"
            0xa0, // {}
            0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a', // "authData"
        ];
        assert_eq!(
            &attestation[..expected_prefix.len()],
            expected_prefix.as_slice(),
            "attestation object must start with canonically ordered top-level keys"
        );
    }
}
