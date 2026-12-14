use rust_microservice_starter_kit::build_app;
use std::net::SocketAddr;
use tokio::sync::watch;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    if let Err(e) = run().await {
        eprintln!("Application error: {}", e);
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let app = build_app().await?;

    let http_listener = tokio::net::TcpListener::bind("[::]:3000").await?;
    let grpc_port: u16 = std::env::var("GRPC_PORT")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(50051);
    let grpc_addr: SocketAddr = format!("[::]:{grpc_port}").parse()?;

    tracing::info!("REST on :3000, gRPC on :{grpc_port}");

    // One signal stops both servers, letting in-flight requests finish.
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop_tx.send(true);
    });

    let mut http_stop = stop_rx.clone();
    let mut grpc_stop = stop_rx;

    let rest = axum::serve(http_listener, app.rest.into_make_service())
        .with_graceful_shutdown(async move {
            let _ = http_stop.changed().await;
        });
    let grpc = tonic::transport::Server::builder()
        .add_service(app.grpc)
        .serve_with_shutdown(grpc_addr, async move {
            let _ = grpc_stop.changed().await;
        });

    let (rest_result, grpc_result) = tokio::join!(rest, grpc);
    rest_result?;
    grpc_result?;
    Ok(())
}

/// Resolves on Ctrl+C or SIGTERM (what Docker sends on stop).
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
