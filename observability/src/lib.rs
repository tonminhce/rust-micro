//! Logging and metrics shared by the services.
//!
//! Logging: `RUST_LOG` filters (default `info`, e.g. `RUST_LOG=info,sqlx=warn,user_service=debug`),
//! `LOG_FORMAT=json` switches to one JSON object per line for log collectors.
//!
//! Metrics: `GET /metrics` in Prometheus text format. It is not routed by the gateway, so it is
//! reachable only on the internal network.

use axum::{
    extract::{MatchedPath, Request},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::time::Instant;
use tracing_subscriber::EnvFilter;

pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let json = std::env::var("LOG_FORMAT").is_ok_and(|value| value.eq_ignore_ascii_case("json"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// Installs the process-wide recorder. Call once at startup; later calls get a fresh handle
/// only if no recorder exists yet, otherwise `None`.
pub fn install_metrics() -> Option<PrometheusHandle> {
    PrometheusBuilder::new().install_recorder().ok()
}

/// Counts requests and measures latency per route *pattern* (`/api/v1/users/{id}`, never the
/// concrete URL), so label cardinality stays bounded. Add it with `Router::route_layer` so
/// that it only sees matched routes.
pub async fn track(request: Request, next: Next) -> Response {
    let method = request.method().to_string();
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".to_owned());
    let started = Instant::now();

    let response = next.run(request).await;

    let status = response.status().as_u16().to_string();
    metrics::counter!(
        "http_requests_total",
        "method" => method.clone(), "path" => path.clone(), "status" => status
    )
    .increment(1);
    metrics::histogram!("http_request_duration_seconds", "method" => method, "path" => path)
        .record(started.elapsed().as_secs_f64());
    response
}

/// `GET /metrics`. Without a handle (recorder already installed elsewhere) it answers 503.
pub fn metrics_router<S: Clone + Send + Sync + 'static>(handle: Option<PrometheusHandle>) -> Router<S> {
    Router::new().route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                match handle {
                    Some(handle) => handle.render().into_response(),
                    None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }
        }),
    )
}
