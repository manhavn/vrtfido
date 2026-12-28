//! RFC 6238 (TOTP) and RFC 4226 (HOTP) authenticator support.
//!
//! Uses only crates already depended on by `vrtfido` plus a self-contained
//! FIPS 180-4 SHA-1 implementation and RFC 2104 HMAC helper for SHA-1/SHA-256/SHA-512.
//! Accounts are persisted under `app_settings` (`totp.accounts`) so they work across
//! every database backend (SQLite, MongoDB, PostgreSQL, MySQL, LibSQL, Resilient)
//! and are included in database export/import.

use crate::db::Db;
use parking_lot::Mutex;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const APP_SETTING_TOTP_ACCOUNTS: &str = "totp.accounts";
pub const MAX_TOTP_ACCOUNTS: usize = 256;

const MIN_SECRET_BYTES: usize = 10;
const MAX_SECRET_BYTES: usize = 128;

static TOTP_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum OtpType {
    #[default]
    #[serde(rename = "totp")]
    Totp,
    #[serde(rename = "hotp")]
    Hotp,
}

impl OtpType {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "totp" => Ok(Self::Totp),
            "hotp" => Ok(Self::Hotp),
            other => Err(format!(
                "Unsupported OTP type '{other}' (expected 'totp' or 'hotp')"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Hotp => "hotp",
        }
    }
}

impl fmt::Display for OtpType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TotpAlgorithm {
    #[default]
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

impl TotpAlgorithm {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_uppercase().as_str() {
            "" | "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            other => Err(format!(
                "Unsupported OTP algorithm '{other}' (expected SHA1, SHA256, or SHA512)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

impl fmt::Display for TotpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTotpAccount {
    pub id: String,
    pub issuer: String,
    pub account_name: String,
    pub secret_base32: String,
    #[serde(default)]
    pub otp_type: OtpType,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
    #[serde(default = "default_digits")]
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub counter: u64,
    pub created_at: String,
}

fn default_digits() -> u8 {
    6
}

fn default_period() -> u64 {
    30
}

/// Public API view of an OTP account. Deliberately omits `secret_base32`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpAccountView {
    pub id: String,
    pub issuer: String,
    pub account_name: String,
    pub otp_type: OtpType,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u64,
    pub counter: u64,
    pub code: String,
    pub remaining_seconds: u64,
    pub created_at: String,
}

/// Full export view for loading an existing saved account into the QR / URI builder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpExportView {
    pub id: String,
    pub issuer: String,
    pub account_name: String,
    pub otp_type: OtpType,
    pub secret_base32: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u64,
    pub counter: u64,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpListResponse {
    pub unix_time: u64,
    pub accounts: Vec<TotpAccountView>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AddTotpRequest {
    pub otpauth_uri: Option<String>,
    pub otp_type: Option<String>,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub secret: Option<String>,
    pub algorithm: Option<String>,
    pub digits: Option<u8>,
    pub period: Option<u64>,
    pub counter: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IncrementHotpRequest {
    pub counter: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PreviewOtpRequest {
    pub secret: String,
    pub otp_type: Option<String>,
    pub algorithm: Option<String>,
    pub digits: Option<u8>,
    pub period: Option<u64>,
    pub counter: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewOtpResponse {
    pub otp_type: OtpType,
    pub code: String,
    pub remaining_seconds: u64,
    pub counter: u64,
    pub period: u64,
    pub digits: u8,
    pub algorithm: TotpAlgorithm,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_account_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

fn now_utc_string() -> String {
    crate::db::timestamp_at(chrono::Duration::zero())
}

/// Normalizes an RFC 4648 Base32 secret (strips whitespace and hyphens, uppercases,
/// removes optional `=` padding) and validates characters + decoded byte length.
pub fn normalize_base32_secret(input: &str) -> Result<String, String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err("Secret key is required".into());
    }

    let trimmed = cleaned.trim_end_matches('=');
    if trimmed.is_empty() {
        return Err("Secret key is empty".into());
    }
    if trimmed.contains('=') {
        return Err("Invalid padding in Base32 secret key".into());
    }

    for ch in trimmed.chars() {
        if !matches!(ch, 'A'..='Z' | '2'..='7') {
            return Err(format!(
                "Invalid character '{ch}' in Base32 secret key (allowed: A-Z, 2-7)"
            ));
        }
    }

    let decoded = decode_base32(trimmed)?;
    if decoded.len() < MIN_SECRET_BYTES {
        return Err(format!(
            "Secret key is too short ({} bytes; minimum {MIN_SECRET_BYTES} bytes)",
            decoded.len()
        ));
    }
    if decoded.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "Secret key is too long ({} bytes; maximum {MAX_SECRET_BYTES} bytes)",
            decoded.len()
        ));
    }

    Ok(trimmed.to_string())
}

/// Strict RFC 4648 Base32 decoder (unpadded or padded).
pub fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let trimmed = cleaned.trim_end_matches('=');
    if trimmed.is_empty() {
        return Err("Base32 input is empty".into());
    }
    if trimmed.contains('=') {
        return Err("Invalid Base32 padding".into());
    }
    if matches!(trimmed.len() % 8, 1 | 3 | 6) {
        return Err("Invalid Base32 length".into());
    }

    let mut out = Vec::with_capacity((trimmed.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in trimmed.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => {
                return Err(format!(
                    "Invalid Base32 character '{}' (allowed: A-Z, 2-7)",
                    ch as char
                ));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    if bits_left > 0 {
        let mask = (1u32 << bits_left) - 1;
        if (buffer & mask) != 0 {
            return Err("Invalid non-zero trailing bits in Base32 secret".into());
        }
    }

    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOtpAuth {
    pub otp_type: OtpType,
    pub issuer: String,
    pub account_name: String,
    pub secret_base32: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u64,
    pub counter: u64,
}

fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{byte:02X}"));
            }
        }
    }
    out
}

/// Parses an `otpauth://totp/...` or `otpauth://hotp/...` URI into validated account parameters.
pub fn parse_otpauth_uri(uri_str: &str) -> Result<ParsedOtpAuth, String> {
    let uri_trimmed = uri_str.trim();
    let url = Url::parse(uri_trimmed).map_err(|e| format!("Invalid otpauth URI: {e}"))?;

    if !url.scheme().eq_ignore_ascii_case("otpauth") {
        return Err("URI scheme must be 'otpauth://'".into());
    }
    let otp_type = match url.host_str().map(|h| h.to_ascii_lowercase()).as_deref() {
        Some("totp") => OtpType::Totp,
        Some("hotp") => OtpType::Hotp,
        _ => return Err("Only 'otpauth://totp/...' and 'otpauth://hotp/...' URIs are supported".into()),
    };

    let raw_label = url.path().trim_start_matches('/');
    let decoded_label = percent_decode_simple(raw_label);
    let (label_issuer, label_account) = if let Some((iss, acct)) = decoded_label.split_once(':') {
        (iss.trim().to_string(), acct.trim().to_string())
    } else {
        (String::new(), decoded_label.trim().to_string())
    };

    let mut secret_raw: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u64 = 30;
    let mut counter: u64 = 0;

    for (key, value) in url.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret_raw = Some(value.into_owned()),
            "issuer" => query_issuer = Some(value.trim().to_string()),
            "algorithm" => algorithm = TotpAlgorithm::parse(&value)?,
            "digits" => {
                digits = value
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| "Invalid digits parameter (expected 6 or 8)".to_string())?;
            }
            "period" => {
                period = value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "Invalid period parameter (expected 10..=120)".to_string())?;
            }
            "counter" => {
                counter = value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "Invalid counter parameter (expected integer >= 0)".to_string())?;
            }
            _ => {}
        }
    }

    let secret_raw = secret_raw.ok_or_else(|| "otpauth URI is missing 'secret' parameter".to_string())?;
    let secret_base32 = normalize_base32_secret(&secret_raw)?;

    validate_params(digits, period)?;

    let issuer = query_issuer
        .filter(|s| !s.is_empty())
        .or_else(|| (!label_issuer.is_empty()).then_some(label_issuer))
        .unwrap_or_default();

    let account_name = if !label_account.is_empty() {
        label_account
    } else if !issuer.is_empty() {
        issuer.clone()
    } else {
        "Account".to_string()
    };

    Ok(ParsedOtpAuth {
        otp_type,
        issuer,
        account_name,
        secret_base32,
        algorithm,
        digits,
        period,
        counter,
    })
}

/// Extracts a Base32 candidate token (at least 16 Base32 characters) from free-form text.
fn extract_base32_candidate(text: &str) -> Option<String> {
    let mut best: Option<String> = None;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_token_char = |b: u8| {
            b.is_ascii_alphabetic() || matches!(b, b'2'..=b'7' | b'=' | b'-')
        };
        if !is_token_char(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_char(bytes[i]) {
            i += 1;
        }
        let candidate = &text[start..i];
        if let Ok(normalized) = normalize_base32_secret(candidate) {
            if normalized.len() >= 16 {
                if best.as_ref().map(|b| normalized.len() > b.len()).unwrap_or(true) {
                    best = Some(normalized);
                }
            }
        }
    }
    best
}

/// Parses free-form OTP content matching `otp2faweb` behavior:
/// 1. Embedded `otpauth://totp/...` or `otpauth://hotp/...` URI anywhere in the input.
/// 2. Pipe-delimited tags such as `Issuer|Account|SECRET`.
/// 3. Raw Base32 secret (or Base32 token extracted from text).
pub fn parse_otp_content(input: &str) -> Result<ParsedOtpAuth, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Content is empty".into());
    }

    if let Some(pos) = trimmed.to_ascii_lowercase().find("otpauth://") {
        let uri_token = trimmed[pos..].split_whitespace().next().unwrap_or("");
        return parse_otpauth_uri(uri_token);
    }

    if trimmed.contains('|') {
        let parts: Vec<&str> = trimmed
            .split('|')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if let Some(secret_base32) = parts
            .iter()
            .rev()
            .find_map(|part| normalize_base32_secret(part).ok().filter(|s| s.len() >= 16))
        {
            let issuer = if parts.len() > 1 {
                parts[0].to_string()
            } else {
                String::new()
            };
            let account_name = if parts.len() > 2 {
                parts[1].to_string()
            } else {
                String::new()
            };
            return Ok(ParsedOtpAuth {
                otp_type: OtpType::Totp,
                issuer,
                account_name,
                secret_base32,
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
            });
        }
    }

    if let Ok(secret_base32) = normalize_base32_secret(trimmed) {
        return Ok(ParsedOtpAuth {
            otp_type: OtpType::Totp,
            issuer: String::new(),
            account_name: String::new(),
            secret_base32,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
        });
    }

    if let Some(secret_base32) = extract_base32_candidate(trimmed) {
        return Ok(ParsedOtpAuth {
            otp_type: OtpType::Totp,
            issuer: String::new(),
            account_name: String::new(),
            secret_base32,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
        });
    }

    Err("No valid otpauth:// URI or Base32 secret found".into())
}

/// Builds a canonical `otpauth://totp/...` or `otpauth://hotp/...` URI from stored parameters.
pub fn build_otpauth_uri(account: &StoredTotpAccount) -> String {
    let issuer = account.issuer.trim();
    let acct = account.account_name.trim();
    let label = match (issuer.is_empty(), acct.is_empty()) {
        (false, false) => format!("{}:{}", encode_uri_component(issuer), encode_uri_component(acct)),
        (false, true) => encode_uri_component(issuer),
        (true, false) => encode_uri_component(acct),
        (true, true) => "OTP".to_string(),
    };

    let mut query = format!(
        "secret={}&digits={}",
        encode_uri_component(&account.secret_base32),
        account.digits
    );
    if !issuer.is_empty() {
        query.push_str(&format!("&issuer={}", encode_uri_component(issuer)));
    }
    if account.algorithm != TotpAlgorithm::Sha1 {
        query.push_str(&format!("&algorithm={}", account.algorithm.as_str()));
    }
    match account.otp_type {
        OtpType::Totp => query.push_str(&format!("&period={}", account.period)),
        OtpType::Hotp => query.push_str(&format!("&counter={}", account.counter)),
    }

    format!("otpauth://{}/{}?{}", account.otp_type.as_str(), label, query)
}

fn validate_params(digits: u8, period: u64) -> Result<(), String> {
    if digits != 6 && digits != 8 {
        return Err(format!("Unsupported digit count {digits} (expected 6 or 8)"));
    }
    if !(10..=120).contains(&period) {
        return Err(format!(
            "Unsupported period {period}s (expected between 10 and 120 seconds)"
        ));
    }
    Ok(())
}

/// Self-contained FIPS 180-4 SHA-1 implementation (avoids adding an extra crate).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha512_digest(data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// RFC 2104 HMAC with caller-provided hash function and block size.
fn hmac_compute<const BLOCK_SIZE: usize, const OUT_SIZE: usize>(
    key: &[u8],
    message: &[u8],
    hash: impl Fn(&[u8]) -> [u8; OUT_SIZE],
) -> [u8; OUT_SIZE] {
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = hash(key);
        key_block[..OUT_SIZE].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + message.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = hash(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + OUT_SIZE);
    for &b in &key_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

fn hmac_for_algorithm(algorithm: TotpAlgorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithm {
        TotpAlgorithm::Sha1 => hmac_compute::<64, 20>(key, message, sha1_digest).to_vec(),
        TotpAlgorithm::Sha256 => hmac_compute::<64, 32>(key, message, sha256_digest).to_vec(),
        TotpAlgorithm::Sha512 => hmac_compute::<128, 64>(key, message, sha512_digest).to_vec(),
    }
}

/// Generates an RFC 4226 HOTP code for `counter`.
pub fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u8,
    algorithm: TotpAlgorithm,
) -> Result<String, String> {
    if digits != 6 && digits != 8 {
        return Err(format!("Unsupported digit count {digits} (expected 6 or 8)"));
    }
    let msg = counter.to_be_bytes();
    let mac = hmac_for_algorithm(algorithm, secret, &msg);

    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);

    let modulo = 10u32.pow(u32::from(digits));
    let otp = binary % modulo;
    Ok(format!("{otp:0width$}", width = usize::from(digits)))
}

/// Generates an RFC 6238 TOTP code and remaining validity seconds for `unix_secs`.
pub fn generate_totp(
    secret: &[u8],
    unix_secs: u64,
    period: u64,
    digits: u8,
    algorithm: TotpAlgorithm,
) -> Result<(String, u64), String> {
    validate_params(digits, period)?;
    let counter = unix_secs / period;
    let remaining_seconds = period - (unix_secs % period);
    let code = generate_hotp(secret, counter, digits, algorithm)?;
    Ok((code, remaining_seconds))
}

/// Stateless preview generator used as a browser fallback when `crypto.subtle` is unavailable.
pub fn preview_code(req: PreviewOtpRequest) -> Result<PreviewOtpResponse, String> {
    let parsed = parse_otp_content(&req.secret)?;
    let otp_type = match req.otp_type.as_deref() {
        Some(t) if !t.trim().is_empty() => OtpType::parse(t)?,
        _ => parsed.otp_type,
    };
    let algorithm = match req.algorithm.as_deref() {
        Some(a) if !a.trim().is_empty() => TotpAlgorithm::parse(a)?,
        _ => parsed.algorithm,
    };
    let digits = req.digits.unwrap_or(parsed.digits);
    let period = req.period.unwrap_or(parsed.period);
    let counter = req.counter.unwrap_or(parsed.counter);
    validate_params(digits, period)?;

    let secret_bytes = decode_base32(&parsed.secret_base32)?;
    let unix_secs = current_unix_secs();
    let (code, remaining_seconds) = match otp_type {
        OtpType::Totp => generate_totp(&secret_bytes, unix_secs, period, digits, algorithm)?,
        OtpType::Hotp => (generate_hotp(&secret_bytes, counter, digits, algorithm)?, 0),
    };

    Ok(PreviewOtpResponse {
        otp_type,
        code,
        remaining_seconds,
        counter,
        period,
        digits,
        algorithm,
    })
}

fn load_stored_accounts_unlocked(db: &Db) -> Result<Vec<StoredTotpAccount>, String> {
    let settings = db.get_app_settings().map_err(|e| e.to_string())?;
    let Some((_, raw_json)) = settings
        .into_iter()
        .find(|(k, _)| k == APP_SETTING_TOTP_ACCOUNTS)
    else {
        return Ok(Vec::new());
    };
    if raw_json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<StoredTotpAccount>>(&raw_json)
        .map_err(|e| format!("Failed to parse stored OTP accounts: {e}"))
}

fn save_stored_accounts_unlocked(db: &Db, accounts: &[StoredTotpAccount]) -> Result<(), String> {
    let json = serde_json::to_string(accounts)
        .map_err(|e| format!("Failed to serialize OTP accounts: {e}"))?;
    db.set_app_setting(APP_SETTING_TOTP_ACCOUNTS, &json)
        .map_err(|e| e.to_string())
}

fn render_account_view(account: &StoredTotpAccount, unix_secs: u64) -> Result<TotpAccountView, String> {
    let secret = decode_base32(&account.secret_base32)?;
    let (code, remaining_seconds) = match account.otp_type {
        OtpType::Totp => {
            generate_totp(&secret, unix_secs, account.period, account.digits, account.algorithm)?
        }
        OtpType::Hotp => (
            generate_hotp(&secret, account.counter, account.digits, account.algorithm)?,
            0,
        ),
    };
    Ok(TotpAccountView {
        id: account.id.clone(),
        issuer: account.issuer.clone(),
        account_name: account.account_name.clone(),
        otp_type: account.otp_type,
        algorithm: account.algorithm,
        digits: account.digits,
        period: account.period,
        counter: account.counter,
        code,
        remaining_seconds,
        created_at: account.created_at.clone(),
    })
}

pub fn list_accounts(db: &Db) -> Result<TotpListResponse, String> {
    let _guard = TOTP_LOCK.lock();
    let stored = load_stored_accounts_unlocked(db)?;
    let unix_time = current_unix_secs();
    let mut accounts = Vec::with_capacity(stored.len());
    for account in &stored {
        accounts.push(render_account_view(account, unix_time)?);
    }
    Ok(TotpListResponse {
        unix_time,
        accounts,
    })
}

pub fn add_account(db: &Db, req: AddTotpRequest) -> Result<TotpAccountView, String> {
    let (otp_type, issuer, account_name, secret_base32, algorithm, digits, period, counter) =
        if let Some(uri) = req.otpauth_uri.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = parse_otpauth_uri(uri)?;
            let otp_type = match req.otp_type.as_deref() {
                Some(t) if !t.trim().is_empty() => OtpType::parse(t)?,
                _ => parsed.otp_type,
            };
            let issuer = req
                .issuer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(parsed.issuer);
            let account_name = req
                .account_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(parsed.account_name);
            let algorithm = match req.algorithm.as_deref() {
                Some(a) if !a.trim().is_empty() => TotpAlgorithm::parse(a)?,
                _ => parsed.algorithm,
            };
            let digits = req.digits.unwrap_or(parsed.digits);
            let period = req.period.unwrap_or(parsed.period);
            let counter = req.counter.unwrap_or(parsed.counter);
            validate_params(digits, period)?;
            (otp_type, issuer, account_name, parsed.secret_base32, algorithm, digits, period, counter)
        } else {
            let secret_raw = req
                .secret
                .as_deref()
                .ok_or_else(|| "Provide either an otpauth:// URI or a Base32 secret key".to_string())?;
            let parsed = parse_otp_content(secret_raw)?;
            let otp_type = match req.otp_type.as_deref() {
                Some(t) if !t.trim().is_empty() => OtpType::parse(t)?,
                _ => parsed.otp_type,
            };
            let algorithm = match req.algorithm.as_deref() {
                Some(a) if !a.trim().is_empty() => TotpAlgorithm::parse(a)?,
                _ => parsed.algorithm,
            };
            let digits = req.digits.unwrap_or(parsed.digits);
            let period = req.period.unwrap_or(parsed.period);
            let counter = req.counter.unwrap_or(parsed.counter);
            validate_params(digits, period)?;
            let issuer = req
                .issuer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(parsed.issuer);
            let account_name = req
                .account_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or(parsed.account_name);
            if issuer.is_empty() && account_name.is_empty() {
                return Err("Please enter an issuer or account name".into());
            }
            let account_name = if account_name.is_empty() {
                issuer.clone()
            } else {
                account_name
            };
            (otp_type, issuer, account_name, parsed.secret_base32, algorithm, digits, period, counter)
        };

    if issuer.chars().count() > 100 {
        return Err("Issuer must be at most 100 characters".into());
    }
    if account_name.chars().count() > 160 {
        return Err("Account name must be at most 160 characters".into());
    }

    let account = StoredTotpAccount {
        id: new_account_id(),
        issuer,
        account_name,
        secret_base32,
        otp_type,
        algorithm,
        digits,
        period,
        counter,
        created_at: now_utc_string(),
    };

    let unix_time = current_unix_secs();
    let view = render_account_view(&account, unix_time)?;

    let _guard = TOTP_LOCK.lock();
    let mut stored = load_stored_accounts_unlocked(db)?;
    if stored.len() >= MAX_TOTP_ACCOUNTS {
        return Err(format!(
            "Maximum number of OTP accounts reached ({MAX_TOTP_ACCOUNTS})"
        ));
    }
    stored.push(account);
    save_stored_accounts_unlocked(db, &stored)?;
    Ok(view)
}

pub fn increment_account_counter(
    db: &Db,
    id: &str,
    explicit_counter: Option<u64>,
) -> Result<TotpAccountView, String> {
    let target = id.trim();
    if target.is_empty() {
        return Err("Account ID is required".into());
    }
    let _guard = TOTP_LOCK.lock();
    let mut stored = load_stored_accounts_unlocked(db)?;
    let Some(account) = stored.iter_mut().find(|a| a.id == target) else {
        return Err("OTP account not found".into());
    };
    if account.otp_type != OtpType::Hotp {
        return Err("Only HOTP accounts have a counter".into());
    }
    account.counter = match explicit_counter {
        Some(val) => val,
        None => account.counter.checked_add(1).ok_or_else(|| "Counter overflow".to_string())?,
    };
    let view = render_account_view(account, current_unix_secs())?;
    save_stored_accounts_unlocked(db, &stored)?;
    Ok(view)
}

pub fn export_account(db: &Db, id: &str) -> Result<Option<TotpExportView>, String> {
    let target = id.trim();
    if target.is_empty() {
        return Err("Account ID is required".into());
    }
    let _guard = TOTP_LOCK.lock();
    let stored = load_stored_accounts_unlocked(db)?;
    let Some(account) = stored.into_iter().find(|a| a.id == target) else {
        return Ok(None);
    };
    let otpauth_uri = build_otpauth_uri(&account);
    Ok(Some(TotpExportView {
        id: account.id,
        issuer: account.issuer,
        account_name: account.account_name,
        otp_type: account.otp_type,
        secret_base32: account.secret_base32,
        algorithm: account.algorithm,
        digits: account.digits,
        period: account.period,
        counter: account.counter,
        otpauth_uri,
    }))
}

pub fn delete_account(db: &Db, id: &str) -> Result<bool, String> {
    let target = id.trim();
    if target.is_empty() {
        return Err("Account ID is required".into());
    }
    let _guard = TOTP_LOCK.lock();
    let mut stored = load_stored_accounts_unlocked(db)?;
    let before = stored.len();
    stored.retain(|a| a.id != target);
    if stored.len() == before {
        return Ok(false);
    }
    save_stored_accounts_unlocked(db, &stored)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sha1_vectors() {
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ];
        for (counter, exp) in expected.iter().enumerate() {
            let code = generate_hotp(secret, counter as u64, 6, TotpAlgorithm::Sha1).unwrap();
            assert_eq!(&code, exp, "HOTP mismatch at counter={counter}");
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors() {
        let key_sha1 = b"12345678901234567890";
        let key_sha256 = b"12345678901234567890123456789012";
        let key_sha512 =
            b"1234567890123456789012345678901234567890123456789012345678901234";

        let cases = [
            (59u64, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for (ts, exp1, exp256, exp512) in cases {
            let (c1, _) = generate_totp(key_sha1, ts, 30, 8, TotpAlgorithm::Sha1).unwrap();
            let (c256, _) = generate_totp(key_sha256, ts, 30, 8, TotpAlgorithm::Sha256).unwrap();
            let (c512, _) = generate_totp(key_sha512, ts, 30, 8, TotpAlgorithm::Sha512).unwrap();
            assert_eq!(c1, exp1, "SHA1 mismatch at t={ts}");
            assert_eq!(c256, exp256, "SHA256 mismatch at t={ts}");
            assert_eq!(c512, exp512, "SHA512 mismatch at t={ts}");
        }
    }

    #[test]
    fn standard_6_digit_sha1_vector() {
        let secret = decode_base32("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(secret, b"Hello!\xde\xad\xbe\xef");
        let (code, remaining) = generate_totp(&secret, 0, 30, 6, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code, "282760");
        assert_eq!(remaining, 30);
    }

    #[test]
    fn base32_validation_and_normalization() {
        assert_eq!(
            normalize_base32_secret("jbsw y3dp-ehpk 3pxp====").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert!(normalize_base32_secret("").is_err());
        assert!(normalize_base32_secret("JBSWY3DP").is_err());
        assert!(normalize_base32_secret("JBSWY3DPEHPK3PX0").is_err());
        assert!(normalize_base32_secret("JBSW=3DPEHPK3PXP").is_err());
    }

    #[test]
    fn parses_otpauth_totp_and_hotp_uri() {
        let totp_uri = "otpauth://totp/Vultr:user%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Vultr&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_otpauth_uri(totp_uri).unwrap();
        assert_eq!(parsed.otp_type, OtpType::Totp);
        assert_eq!(parsed.issuer, "Vultr");
        assert_eq!(parsed.account_name, "user@example.com");
        assert_eq!(parsed.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);

        let hotp_uri = "otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&counter=42";
        let parsed_hotp = parse_otpauth_uri(hotp_uri).unwrap();
        assert_eq!(parsed_hotp.otp_type, OtpType::Hotp);
        assert_eq!(parsed_hotp.issuer, "GitHub");
        assert_eq!(parsed_hotp.account_name, "alice");
        assert_eq!(parsed_hotp.counter, 42);

        assert!(parse_otpauth_uri("https://example.com/?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse_otpauth_uri("otpauth://totp/Test").is_err());
    }

    #[test]
    fn parses_pipe_tags_and_embedded_uri() {
        let piped = parse_otp_content("Vultr|dev@example.com|jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(piped.issuer, "Vultr");
        assert_eq!(piped.account_name, "dev@example.com");
        assert_eq!(piped.secret_base32, "JBSWY3DPEHPK3PXP");

        let embedded = parse_otp_content("backup otpauth://hotp/Corp:bob?secret=JBSWY3DPEHPK3PXP&counter=7 note").unwrap();
        assert_eq!(embedded.otp_type, OtpType::Hotp);
        assert_eq!(embedded.issuer, "Corp");
        assert_eq!(embedded.account_name, "bob");
        assert_eq!(embedded.counter, 7);

        let raw = parse_otp_content("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(raw.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(raw.otp_type, OtpType::Totp);
    }

    #[test]
    fn legacy_json_deserializes_with_totp_defaults() {
        let legacy = r#"[{
            "id": "abc123",
            "issuer": "Vultr",
            "account_name": "old@example.com",
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30,
            "created_at": "2026-12-28 03:36:01"
        }]"#;
        let parsed: Vec<StoredTotpAccount> = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].otp_type, OtpType::Totp);
        assert_eq!(parsed[0].counter, 0);
        let uri = build_otpauth_uri(&parsed[0]);
        assert!(uri.starts_with("otpauth://totp/Vultr:old%40example.com?secret=JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn db_persistence_hotp_increment_export_and_roundtrip() {
        let unique = format!(
            "vrtfido_totp_test_{}_{}.db",
            std::process::id(),
            new_account_id()
        );
        let path1 = std::env::temp_dir().join(&unique);
        let path2 = std::env::temp_dir().join(format!("import_{unique}"));
        let _ = std::fs::remove_file(&path1);
        let _ = std::fs::remove_file(&path2);

        let db1 = Db::open(path1.to_str().unwrap()).unwrap();
        let added = add_account(
            &db1,
            AddTotpRequest {
                otp_type: Some("hotp".into()),
                issuer: Some("Vultr".into()),
                account_name: Some("dev@example.com".into()),
                secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()), // "12345678901234567890"
                counter: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(added.otp_type, OtpType::Hotp);
        assert_eq!(added.counter, 0);
        assert_eq!(added.code, "755224");

        let inc = increment_account_counter(&db1, &added.id, None).unwrap();
        assert_eq!(inc.counter, 1);
        assert_eq!(inc.code, "287082");

        let exported_view = export_account(&db1, &added.id).unwrap().unwrap();
        assert!(exported_view
            .otpauth_uri
            .starts_with("otpauth://hotp/Vultr:dev%40example.com?"));
        assert!(exported_view.otpauth_uri.contains("counter=1"));

        let exported = db1.export_data().unwrap();
        assert!(exported.app_settings.contains_key(APP_SETTING_TOTP_ACCOUNTS));

        let db2 = Db::open(path2.to_str().unwrap()).unwrap();
        db2.import_data(&exported).unwrap();
        let imported_list = list_accounts(&db2).unwrap();
        assert_eq!(imported_list.accounts.len(), 1);
        assert_eq!(imported_list.accounts[0].counter, 1);
        assert_eq!(imported_list.accounts[0].code, "287082");

        assert!(delete_account(&db2, &added.id).unwrap());
        assert!(!delete_account(&db2, &added.id).unwrap());
        assert!(list_accounts(&db2).unwrap().accounts.is_empty());

        let _ = std::fs::remove_file(&path1);
        let _ = std::fs::remove_file(&path2);
    }
}
