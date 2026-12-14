# Build context is the repository root (this crate is a Cargo workspace member):
#   docker build -f user-service/Dockerfile .
FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
# aws-lc-rs backend in images (maintained, no RUSTSEC-2023-0071); needs cmake/clang from this image.
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release -p user-service --no-default-features --features aws-lc --recipe-path recipe.json
COPY . .
RUN cargo build --release -p user-service --no-default-features --features aws-lc --bin user_service

FROM debian:stable-slim AS runtime
WORKDIR /app
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/user_service /usr/local/bin/user_service
ENTRYPOINT ["/usr/local/bin/user_service"]
EXPOSE 3001
