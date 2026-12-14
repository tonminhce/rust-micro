# One-shot migration job for the feature-flags database:
#   docker build -f migration/Dockerfile .   (context: repository root)
FROM rust:1 AS builder
WORKDIR /app
COPY migration/ .
RUN cargo build --release

FROM debian:stable-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/migration /usr/local/bin/migration
# Reads DATABASE_URL from the environment.
ENTRYPOINT ["/usr/local/bin/migration"]
CMD ["up"]
