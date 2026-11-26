//! Активация WAR+ (`PUT /<prefix>/reg/{id}/account`) без сети в lib.
//! Транспорт инъецируется: в bin-обвязке это curl, в тестах — loopback HTTP.

use super::api::{build_license_request_for_prefix, HttpRequest, WarpError};
use super::WarpProfile;
use std::string::{String, ToString};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseStatus {
    pub account_type: String,
    pub warp_plus: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
}

/// Единственная «дыра» для сети: реализуется системным слоем или тестом.
pub trait LicenseTransport {
    fn send(&mut self, req: &HttpRequest) -> Result<HttpReply, WarpError>;
}

impl<F> LicenseTransport for F
where
    F: FnMut(&HttpRequest) -> Result<HttpReply, WarpError>,
{
    fn send(&mut self, req: &HttpRequest) -> Result<HttpReply, WarpError> {
        self(req)
    }
}

fn json_text(v: &serde_json::Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}

fn json_bool(v: &serde_json::Value) -> Option<bool> {
    match v {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::String(s) => match s.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// cloudflare отдаёт либо плоские поля, либо `result`; `account_type` может
/// дублироваться как `account.type`. WAR+ = `unlimited` + `warp_plus=true`.
pub fn parse_license_response(text: &str, status: Option<u16>) -> Result<LicenseStatus, WarpError> {
    if !status.is_some_and(|s| (200..300).contains(&s)) {
        return Err(WarpError::LicenseNotActive);
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| WarpError::BadJson)?;
    let root = v.get("result").unwrap_or(&v);
    let account_type = root
        .get("account_type")
        .and_then(json_text)
        .or_else(|| {
            root.get("account")
                .and_then(|a| a.get("type"))
                .and_then(json_text)
        })
        .ok_or(WarpError::MissingField("account_type"))?;
    let warp_plus = root
        .get("warp_plus")
        .and_then(json_bool)
        .or_else(|| {
            root.get("account")
                .and_then(|a| a.get("warp_plus"))
                .and_then(json_bool)
        })
        .unwrap_or(false);
    if account_type != "unlimited" || !warp_plus {
        return Err(WarpError::LicenseNotActive);
    }
    Ok(LicenseStatus {
        account_type,
        warp_plus,
    })
}

/// Отправляет PUT и только после подтверждения WAR+ обновляет профиль.
/// `private_key`, `endpoints` и остальные поля не перезаписываются.
pub fn activate_license<T: LicenseTransport>(
    profile: &mut WarpProfile,
    prefix: &str,
    license: &str,
    token: &str,
    transport: &mut T,
) -> Result<LicenseStatus, WarpError> {
    let req = build_license_request_for_prefix(prefix, profile, license, token);
    let reply = transport.send(&req)?;
    let status = parse_license_response(&reply.body, Some(reply.status))?;
    profile.license = Some(license.to_string());
    profile.account_type = Some(status.account_type.clone());
    profile.warp_plus = status.warp_plus;
    Ok(status)
}

#[cfg(test)]
#[path = "license_tests.rs"]
mod license_tests;
