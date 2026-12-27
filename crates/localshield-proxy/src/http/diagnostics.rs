//! Fixed, client-safe diagnostics. Never echo arbitrary provider or stage text.
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use localshield_core::{SensitiveString, ShieldError};
use serde_json::{Value, json};

use super::{Failure, media_type, read_json};
use crate::{json::Node, request::BINARY_MESSAGE};

const ERROR_LIMIT: usize = 64 * 1024;

fn body(status: StatusCode, fields: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        json!({"error":fields}).to_string(),
    )
        .into_response()
}

fn local(code: &str, message: &str) -> Value {
    json!({"code":code,"type":"localshield_error","message":message})
}

pub(super) fn shield(error: ShieldError) -> Response {
    let status =
        StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    let mut fields = match &error {
        ShieldError::Blocked {
            gate, entity_types, ..
        } => {
            let mut fields = local(error.code(), "Request blocked by policy.");
            fields["gate"] = json!(gate);
            fields["entity_types"] = json!(entity_types);
            fields
        }
        ShieldError::Malformed { reason, .. } if reason.as_ref() == BINARY_MESSAGE => {
            local("localshield_unsupported_binary_content", BINARY_MESSAGE)
        }
        ShieldError::Malformed { .. } => {
            local(error.code(), "Invalid or unsupported protocol payload.")
        }
        ShieldError::Timeout { timeout_ms, .. } => {
            let mut fields = local(error.code(), "Inspection timed out.");
            fields["timeout_ms"] = json!(timeout_ms);
            fields
        }
        ShieldError::Panicked { .. } => local(error.code(), "Inspection stopped unexpectedly."),
        ShieldError::Detector(_) => {
            local(error.code(), "Detector unavailable or inspection failed.")
        }
        ShieldError::Policy(_) => local(error.code(), "Policy evaluation failed."),
        ShieldError::Vault(_) => local(error.code(), "Vault or credential store unavailable."),
        ShieldError::Audit(_) => local(error.code(), "Audit recording failed."),
    };
    fields["stage"] = json!(error.stage().as_str());
    body(status, fields)
}

pub(crate) async fn unsupported_endpoint() -> Response {
    body(
        StatusCode::NOT_FOUND,
        local(
            "localshield_unsupported_endpoint",
            "Supported POST routes are /v1/messages, /v1/chat/completions and /v1/responses.",
        ),
    )
}

pub(super) fn unavailable(stopped: bool) -> Response {
    let mut reply = body(
        StatusCode::SERVICE_UNAVAILABLE,
        if stopped {
            local("localshield_proxy_stopped", "Proxy stopped.")
        } else {
            local(
                "localshield_upstream_failure",
                "Unable to contact the upstream provider.",
            )
        },
    );
    if stopped {
        reply.headers_mut().insert(
            header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    reply
}

fn provider_error(raw: &SensitiveString) -> Option<Value> {
    let root = Node::parse(raw.expose()).ok()?;
    let error = root.get("error")?;
    let field = |key| {
        error
            .get(key)
            .and_then(|v| v.text().ok())
            .unwrap_or_default()
    };
    let code = field("code");
    let kind = field("type");
    let message = field("message");
    if code == "context_length_exceeded"
        || kind == "context_length_exceeded"
        || message
            .as_bytes()
            .windows(b"prompt is too long".len())
            .any(|s| s.eq_ignore_ascii_case(b"prompt is too long"))
    {
        return Some(
            json!({"type":"invalid_request_error","code":"context_length_exceeded","message":"prompt is too long for the model context window."}),
        );
    }
    for key in [code, kind] {
        let (ty, message) = match key {
            "invalid_api_key" | "authentication_error" => {
                ("authentication_error", "Provider authentication failed.")
            }
            "permission_error" | "permission_denied" => {
                ("permission_error", "Provider permission denied.")
            }
            "model_not_found" | "invalid_model" => (
                "invalid_request_error",
                "The requested model is unavailable.",
            ),
            "not_found_error" => ("not_found_error", "The requested resource was not found."),
            "insufficient_quota" => ("insufficient_quota", "Provider quota exhausted."),
            "rate_limit_error" | "rate_limit_exceeded" => {
                ("rate_limit_error", "Provider rate limit reached.")
            }
            "overloaded_error" => ("overloaded_error", "Provider overloaded."),
            "invalid_request_error" => ("invalid_request_error", "Provider rejected the request."),
            "api_error" | "server_error" => ("api_error", "Internal upstream error."),
            _ => continue,
        };
        return Some(json!({"code":key,"type":ty,"message":message}));
    }
    None
}

pub(super) async fn provider(upstream: &mut reqwest::Response) -> Result<Response, Failure> {
    let status = upstream.status();
    let fields = if media_type(upstream.headers())
        .is_ok_and(|s| s.eq_ignore_ascii_case("application/json"))
        && upstream
            .content_length()
            .is_none_or(|len| len <= ERROR_LIMIT as u64)
    {
        match read_json(upstream, ERROR_LIMIT).await {
            Ok(raw) => provider_error(&raw),
            Err(Failure::Shield(ShieldError::Malformed { .. })) => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    Ok(body(
        status,
        fields.unwrap_or_else(|| {
            local(
                "localshield_upstream_error",
                "The upstream provider rejected the request.",
            )
        }),
    ))
}
