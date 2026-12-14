use axum::{body::Body, http::Request, middleware::from_fn, routing::get, Router};
use observability::{install_metrics, metrics_router, track};
use tower::ServiceExt;

async fn body(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn metrics_use_route_patterns_not_concrete_urls() {
    let handle = install_metrics();
    assert!(handle.is_some());

    let app = Router::new()
        .route("/items/{id}", get(|| async { "ok" }))
        .route_layer(from_fn(track))
        .merge(metrics_router(handle));

    for id in ["1", "2", "3"] {
        let request = Request::builder()
            .uri(format!("/items/{id}"))
            .body(Body::empty())
            .unwrap();
        assert!(app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .status()
            .is_success());
    }
    let scrape = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    let text = body(app.oneshot(scrape).await.unwrap()).await;

    assert!(text.contains(r#"path="/items/{id}""#), "{text}");
    assert!(text.contains("http_requests_total"), "{text}");
    assert!(text.contains("http_request_duration_seconds"), "{text}");
    assert!(
        !text.contains("/items/1"),
        "concrete ids must not become labels"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("http_requests_total") && l.ends_with(" 3")),
        "{text}"
    );
}
