//! Satu baris log INFO untuk setiap request yang masuk.
//!
//! `TraceLayer` tower-http hanya membuka span (dan detailnya di level DEBUG),
//! jadi tanpa middleware ini tidak ada baris log per request di level INFO —
//! padahal contoh query Loki di AGENTS §9 (`status > 499`, `latency_ms > 500`)
//! mengasumsikan baris itu ada. Yang dicatat hanya metadata aman: method,
//! template path, status, latensi, dan request id. Tidak ada header auth,
//! body, query kredensial, atau identitas pelaku (itu wilayah audit_events).

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;

/// Nama header yang dipasang `SetRequestIdLayer` di `startup`.
const REQUEST_ID: &str = "x-request-id";

/// Catat request selesai dalam satu event `info` ber-field tetap.
pub async fn log_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let request_id = request
        .headers()
        .get(REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();

    let start = Instant::now();
    let response = next.run(request).await;
    let latency_ms = start.elapsed().as_millis() as u64;

    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        latency_ms = latency_ms,
        request_id = %request_id,
        "request selesai",
    );

    response
}
