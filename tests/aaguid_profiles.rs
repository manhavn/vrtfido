use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vrtfido_core::passkey::{
    self, AaguidProfile, PasskeyCreateRequest, RpEntity, UserEntity, SETTING_AAGUID_ACTIVE,
    SETTING_AAGUID_PROFILES,
};
use vrtfido_core::sensor::UsbSensor;
use vrtfido_core::web::{self, AaguidProfilesResponse, ApiResponse, AppState};
use vrtfido_core::{Db, SecurityEngine};

async fn send_http(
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
async fn web_cms_aaguid_profile_lifecycle_persists_in_db_and_export() {
    passkey::set_aaguid_profile(AaguidProfile::Vrtfido);

    let db = Db::open(":memory:").unwrap();
    let sensor = UsbSensor::new();
    let security = SecurityEngine::new(db.clone(), sensor, false);
    let state = AppState {
        db: db.clone(),
        security: security.clone(),
        debug_mode: Arc::new(AtomicBool::new(false)),
        uhid_connected: Arc::new(AtomicBool::new(false)),
        unlimited_fps: false,
        port: 10209,
        internal_api_token: None,
    };

    let app = web::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Initial state defaults to built-in vrtfido.
    let (status, body) = send_http(addr, "GET", "/api/aaguid/profiles", "").await;
    assert!(status.contains("200 OK"), "{status}");
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success);
    let data = res.data.unwrap();
    assert_eq!(data.active_id, "vrtfido");
    assert_eq!(data.active_aaguid, passkey::project_aaguid_string());
    assert_eq!(data.profiles.len(), 1);
    assert!(data.profiles[0].builtin && data.profiles[0].active);

    // 2. Reject invalid inputs: blank name and malformed UUID.
    for payload in [
        r#"{"name":"   ","uuid":"123e4567-e89b-42d3-a456-426614174000"}"#.to_string(),
        r#"{"name":"Bad","uuid":"not-a-uuid"}"#.to_string(),
    ] {
        let (_, body) = send_http(addr, "POST", "/api/aaguid/profiles", &payload).await;
        let err_res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
        assert!(!err_res.success, "expected failure for {payload}");
    }

    // 2b. Non-v4 canonical UUID and project-matching UUID are both accepted.
    let non_v4_uuid = "01900000-0000-1000-0000-000000000001";
    let (_, body) = send_http(
        addr,
        "POST",
        "/api/aaguid/profiles",
        &format!(r#"{{"name":"Non-V4 UUID","uuid":"{non_v4_uuid}","activate":false}}"#),
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);
    let (_, body) = send_http(
        addr,
        "DELETE",
        &format!("/api/aaguid/profiles/{non_v4_uuid}"),
        "",
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);

    let proj_uuid = passkey::project_aaguid_string();
    let (_, body) = send_http(
        addr,
        "POST",
        "/api/aaguid/profiles",
        &format!(r#"{{"name":"Project Copy","uuid":"{proj_uuid}","activate":false}}"#),
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);
    let (_, body) = send_http(
        addr,
        "DELETE",
        &format!("/api/aaguid/profiles/{proj_uuid}"),
        "",
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);

    // 3. Add a valid custom UUIDv4 profile (without activating yet).
    let custom_uuid = "123e4567-e89b-42d3-a456-426614174000";
    let expected_bytes: [u8; 16] = [
        0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x42, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40,
        0x00,
    ];
    let (_, body) = send_http(
        addr,
        "POST",
        "/api/aaguid/profiles",
        &format!(
            r#"{{"name":"Work Profile","uuid":"{}","activate":false}}"#,
            custom_uuid.to_uppercase()
        ),
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);
    let data = res.data.unwrap();
    assert_eq!(data.active_id, "vrtfido");
    assert_eq!(data.profiles.len(), 2);
    assert_eq!(data.profiles[1].aaguid, custom_uuid);
    assert!(!data.profiles[1].active);

    // Reject duplicate UUID.
    let (_, body) = send_http(
        addr,
        "POST",
        "/api/aaguid/profiles",
        &format!(r#"{{"name":"Duplicate","uuid":"{custom_uuid}"}}"#),
    )
    .await;
    let dup_res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(!dup_res.success);

    // 4. Switch active profile via Web API -> persisted in DB and active immediately.
    let (_, body) = send_http(
        addr,
        "POST",
        "/api/aaguid/active",
        &format!(r#"{{"id":"custom:{custom_uuid}"}}"#),
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);
    let data = res.data.unwrap();
    assert_eq!(data.active_id, format!("custom:{custom_uuid}"));
    assert_eq!(data.active_aaguid, custom_uuid);
    assert_eq!(passkey::aaguid(), expected_bytes);
    assert_eq!(
        db.get_app_setting(SETTING_AAGUID_ACTIVE)
            .unwrap()
            .as_deref(),
        Some(format!("custom:{custom_uuid}").as_str())
    );

    // Newly created passkey embeds the switched custom AAGUID in authData[37..53].
    let create_res = passkey::create_passkey(
        &db,
        &security,
        PasskeyCreateRequest {
            rp: RpEntity {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: UserEntity {
                id: passkey::b64url_encode(b"custom_aaguid_user"),
                name: "user@example.com".to_string(),
                display_name: Some("User".to_string()),
            },
            challenge: Some(passkey::b64url_encode(b"challenge_bytes")),
            client_data_json: None,
            client_data_hash: None,
            user_verification: Some("ANDROID_BIOMETRIC".to_string()),
            pin: None,
        },
    )
    .await
    .unwrap();
    let auth_data = passkey::b64url_decode(&create_res.response.authenticator_data).unwrap();
    assert_eq!(&auth_data[37..53], &expected_bytes);

    // 5. Simulated daemon restart: reset in-memory profile, then restore from DB.
    passkey::set_aaguid_profile(AaguidProfile::Vrtfido);
    assert_eq!(passkey::aaguid(), passkey::PROJECT_AAGUID);
    let restored = passkey::apply_active_profile_from_db(&db);
    assert_eq!(restored, AaguidProfile::Custom(expected_bytes));
    assert_eq!(passkey::aaguid(), expected_bytes);

    // 6. Export/import preserves both stored profiles and active selection.
    let export = db.export_data().unwrap();
    let db2 = Db::open(":memory:").unwrap();
    db2.import_data(&export).unwrap();
    assert!(db2
        .get_app_setting(SETTING_AAGUID_PROFILES)
        .unwrap()
        .is_some());
    assert_eq!(
        db2.get_app_setting(SETTING_AAGUID_ACTIVE)
            .unwrap()
            .as_deref(),
        Some(format!("custom:{custom_uuid}").as_str())
    );
    assert_eq!(passkey::load_stored_profiles(&db2).len(), 1);

    // 7. Deleting the active custom profile resets active identity back to vrtfido.
    let (_, body) = send_http(
        addr,
        "DELETE",
        &format!("/api/aaguid/profiles/{custom_uuid}"),
        "",
    )
    .await;
    let res: ApiResponse<AaguidProfilesResponse> = serde_json::from_str(&body).unwrap();
    assert!(res.success, "{:?}", res.error);
    let data = res.data.unwrap();
    assert_eq!(data.active_id, "vrtfido");
    assert_eq!(data.profiles.len(), 1);
    assert_eq!(passkey::aaguid(), passkey::PROJECT_AAGUID);
    assert_eq!(
        db.get_app_setting(SETTING_AAGUID_ACTIVE)
            .unwrap()
            .as_deref(),
        Some("vrtfido")
    );
}
