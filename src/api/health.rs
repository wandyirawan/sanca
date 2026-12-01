use std::sync::OnceLock;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;

use crate::state::AppState;

/// Momen pertama metrics dibaca; `OnceLock` supaya test paralel tidak berebut.
static START: OnceLock<Instant> = OnceLock::new();

/// Route kesehatan: hidup selalu 200, siap hanya kalau database menjawab.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/health/metrics", get(metrics))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: &'static str,
}

/// Kesehatan service.
#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "OK", body = HealthResponse))
)]
pub(crate) async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// Kesiapan untuk load balancer dan probe container: 200 hanya kalau
/// `SELECT 1` berhasil, 503 kalau database tidak menjawab.
async fn readyz(State(state): State<AppState>) -> Response {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({ "status": "ready", "database": "ok" })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "readyz: database tidak menjawab");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "not_ready", "database": "error" })),
            )
                .into_response()
        }
    }
}

/// Angka proses untuk operator: versi, umur proses, dan statistik pool database.
///
/// Bukan format Prometheus (itu jatah Phase 7 dengan exporter khusus), tetapi
/// JSON yang bisa dibaca manusia dan cukup untuk dasbor sederhana.
async fn metrics(State(state): State<AppState>) -> Json<Value> {
    let start = START.get_or_init(Instant::now);

    let now = time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".to_string());

    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": start.elapsed().as_secs(),
        "database": {
            "pool_size": state.pool.size(),
            "pool_idle": state.pool.num_idle(),
        },
        "time": now,
    }))
}
