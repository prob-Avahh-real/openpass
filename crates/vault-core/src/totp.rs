use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::constant_time_eq;
use crate::error::{VaultError, VaultResult};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub const MIN_OTP_SECRET_BYTES: usize = 10;
pub const MAX_OTP_SECRET_BYTES: usize = 128;
pub const MAX_TOTP_PERIOD: u64 = 300;
pub const MAX_OTPAUTH_URI_LEN: usize = 2048;
pub const DEFAULT_TOTP_WINDOW: u64 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

impl OtpAlgorithm {
    pub fn parse(s: &str) -> VaultResult<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(OtpAlgorithm::Sha1),
            "SHA256" | "SHA-256" => Ok(OtpAlgorithm::Sha256),
            "SHA512" | "SHA-512" => Ok(OtpAlgorithm::Sha512),
            other => Err(VaultError::InvalidOtp(format!(
                "unsupported OTP algorithm: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
    pub time_step: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtpConfig {
    #[serde(rename = "type")]
    pub otp_type: String,
    pub secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
}

/// Normalize a Base32 secret (strip whitespace, uppercase, strip trailing `=`),
/// and decode it to raw secret bytes.
pub fn decode_base32_secret(input: &str) -> VaultResult<(String, Zeroizing<Vec<u8>>)> {
    let stripped: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let normalized = stripped.trim_end_matches('=').to_string();
    if normalized.is_empty() {
        return Err(VaultError::InvalidOtp("empty OTP secret".to_string()));
    }
    let decoded = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| VaultError::InvalidOtp(format!("invalid Base32 secret: {e}")))?;
    if decoded.len() < MIN_OTP_SECRET_BYTES {
        return Err(VaultError::InvalidOtp(format!(
            "decoded OTP secret must be at least {MIN_OTP_SECRET_BYTES} bytes"
        )));
    }
    if decoded.len() > MAX_OTP_SECRET_BYTES {
        return Err(VaultError::InvalidOtp(format!(
            "decoded OTP secret exceeds {MAX_OTP_SECRET_BYTES} bytes"
        )));
    }
    Ok((normalized, Zeroizing::new(decoded)))
}

/// RFC 4226 HOTP generation from raw secret bytes.
pub fn generate_hotp_raw(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> VaultResult<String> {
    if !(6..=8).contains(&digits) {
        return Err(VaultError::InvalidOtp(format!(
            "digits must be 6, 7, or 8; got {digits}"
        )));
    }
    if secret.len() < MIN_OTP_SECRET_BYTES || secret.len() > MAX_OTP_SECRET_BYTES {
        return Err(VaultError::InvalidOtp(
            "OTP secret length is outside the allowed range".to_string(),
        ));
    }
    let counter_bytes = counter.to_be_bytes();
    let mut hmac_bytes: Vec<u8> = match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::InvalidOtp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::InvalidOtp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = <HmacSha512 as Mac>::new_from_slice(secret)
                .map_err(|e| VaultError::InvalidOtp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hmac_bytes[hmac_bytes.len() - 1] & 0x0f) as usize;
    if offset + 3 >= hmac_bytes.len() {
        hmac_bytes.zeroize();
        return Err(VaultError::InvalidOtp(
            "HOTP truncation offset out of range".to_string(),
        ));
    }
    let binary = (((hmac_bytes[offset] & 0x7f) as u32) << 24)
        | ((hmac_bytes[offset + 1] as u32) << 16)
        | ((hmac_bytes[offset + 2] as u32) << 8)
        | (hmac_bytes[offset + 3] as u32);
    hmac_bytes.zeroize();

    let modulo = 10u32.pow(digits);
    let otp = binary % modulo;
    Ok(format!("{:0width$}", otp, width = digits as usize))
}

/// RFC 4226 HOTP verification with constant-time code comparison.
pub fn verify_hotp(
    secret_base32: &str,
    counter: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
    candidate: &str,
) -> VaultResult<bool> {
    let expected = generate_hotp(secret_base32, counter, digits, algorithm)?;
    Ok(constant_time_eq(expected.as_bytes(), candidate.as_bytes()))
}

pub fn generate_hotp(
    secret_base32: &str,
    counter: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> VaultResult<String> {
    let (_, raw) = decode_base32_secret(secret_base32)?;
    generate_hotp_raw(&raw, counter, digits, algorithm)
}

/// RFC 6238 TOTP generation from raw secret bytes.
pub fn generate_totp_raw(
    secret: &[u8],
    unix_time: u64,
    period: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> VaultResult<TotpCode> {
    if period == 0 || period > MAX_TOTP_PERIOD {
        return Err(VaultError::InvalidOtp(format!(
            "period must be in 1..={MAX_TOTP_PERIOD}"
        )));
    }
    let time_step = unix_time / period;
    let remaining_seconds = period - (unix_time % period);
    let code = generate_hotp_raw(secret, time_step, digits, algorithm)?;
    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
        time_step,
    })
}

pub fn generate_totp(
    secret_base32: &str,
    unix_time: u64,
    period: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
) -> VaultResult<TotpCode> {
    let (_, raw) = decode_base32_secret(secret_base32)?;
    generate_totp_raw(&raw, unix_time, period, digits, algorithm)
}

/// RFC 6238 TOTP verification across ±`window` steps with constant-time compares.
pub fn verify_totp(
    secret_base32: &str,
    unix_time: u64,
    period: u64,
    digits: u32,
    algorithm: OtpAlgorithm,
    candidate: &str,
    window: u64,
) -> VaultResult<bool> {
    if period == 0 || period > MAX_TOTP_PERIOD {
        return Err(VaultError::InvalidOtp(format!(
            "period must be in 1..={MAX_TOTP_PERIOD}"
        )));
    }
    let (_, raw) = decode_base32_secret(secret_base32)?;
    let time_step = unix_time / period;
    let window = window.min(10);
    let mut matched = false;
    for delta in 0..=window {
        for step in [
            time_step.saturating_sub(delta),
            time_step.saturating_add(delta),
        ] {
            let code = generate_hotp_raw(&raw, step, digits, algorithm)?;
            if constant_time_eq(code.as_bytes(), candidate.as_bytes()) {
                matched = true;
            }
            if delta == 0 {
                break;
            }
        }
    }
    Ok(matched)
}

/// Parse an `otpauth://totp/...` or `otpauth://hotp/...` URI.
pub fn parse_otpauth_uri(uri: &str) -> VaultResult<OtpConfig> {
    let trimmed = uri.trim();
    if trimmed.len() > MAX_OTPAUTH_URI_LEN {
        return Err(VaultError::InvalidOtp(
            "otpauth URI exceeds maximum length".to_string(),
        ));
    }
    let rest = trimmed
        .strip_prefix("otpauth://")
        .ok_or_else(|| VaultError::InvalidOtp("URI must start with otpauth://".to_string()))?;

    let (otp_type_raw, after_type) = rest
        .split_once('/')
        .ok_or_else(|| VaultError::InvalidOtp("missing OTP type/label separator".to_string()))?;

    let otp_type = otp_type_raw.to_ascii_lowercase();
    if otp_type != "totp" && otp_type != "hotp" {
        return Err(VaultError::InvalidOtp(format!(
            "unsupported otpauth type: {otp_type}"
        )));
    }

    let (label_enc, query_str) = after_type
        .split_once('?')
        .ok_or_else(|| VaultError::InvalidOtp("missing query parameters".to_string()))?;

    let label = percent_decode(label_enc)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((iss, acc)) => (non_empty_trimmed(iss), non_empty_trimmed(acc)),
        None => (None, non_empty_trimmed(&label)),
    };

    let mut secret_raw: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: Option<u64> = if otp_type == "totp" { Some(30) } else { None };
    let mut counter: Option<u64> = if otp_type == "hotp" { Some(0) } else { None };

    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k_raw)?.to_ascii_lowercase();
        let val = percent_decode(v_raw)?;
        match key.as_str() {
            "secret" => secret_raw = Some(val),
            "issuer" => query_issuer = non_empty_trimmed(&val),
            "algorithm" => algorithm = OtpAlgorithm::parse(&val)?,
            "digits" => {
                digits = val
                    .parse::<u32>()
                    .map_err(|_| VaultError::InvalidOtp(format!("invalid digits: {val}")))?;
                if !(6..=8).contains(&digits) {
                    return Err(VaultError::InvalidOtp(format!(
                        "digits must be 6, 7, or 8; got {digits}"
                    )));
                }
            }
            "period" => {
                let p = val
                    .parse::<u64>()
                    .map_err(|_| VaultError::InvalidOtp(format!("invalid period: {val}")))?;
                if p == 0 || p > MAX_TOTP_PERIOD {
                    return Err(VaultError::InvalidOtp(format!(
                        "period must be in 1..={MAX_TOTP_PERIOD}"
                    )));
                }
                period = Some(p);
            }
            "counter" => {
                let c = val
                    .parse::<u64>()
                    .map_err(|_| VaultError::InvalidOtp(format!("invalid counter: {val}")))?;
                counter = Some(c);
            }
            _ => {}
        }
    }

    let secret_str = secret_raw
        .ok_or_else(|| VaultError::InvalidOtp("missing required secret parameter".to_string()))?;
    let (normalized_secret, _) = decode_base32_secret(&secret_str)?;

    Ok(OtpConfig {
        otp_type,
        secret: normalized_secret,
        issuer: query_issuer.or(label_issuer),
        account,
        algorithm,
        digits,
        period,
        counter,
    })
}

fn non_empty_trimmed(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn percent_decode(input: &str) -> VaultResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(VaultError::InvalidOtp(
                    "truncated percent-encoding in URI".to_string(),
                ));
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| VaultError::InvalidOtp(format!("invalid UTF-8 in URI: {e}")))
}

fn hex_val(b: u8) -> VaultResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VaultError::InvalidOtp(
            "invalid hex escape in URI".to_string(),
        )),
    }
}
