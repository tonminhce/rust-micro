# AGENTS.md

## Project Mission

This repository is a production-oriented Rust microservices and distributed systems learning platform.
Prioritize correctness, reliability, maintainability, observability, security, and explicit architectural trade-offs over feature velocity.

The human developer owns architectural decisions. The AI agent implements approved designs.

## Architecture Rules

- Follow Hexagonal Architecture for new business services.
- Keep the domain independent of infrastructure frameworks.
- Each service owns its database and migrations.
- Never access another service's database directly.
- External APIs use REST through Kong.
- Internal synchronous communication uses gRPC.
- Use asynchronous messaging when temporal decoupling is required.
- Do not introduce new services, dependencies, or patterns without explaining the trade-offs.
- Record significant decisions in an Architecture Decision Record (`docs/adr/NNNN-title.md`).

## Rust Engineering Standards

- Do not use `unwrap()`, `expect()`, `panic!()`, or `unsafe` in production request paths without documented justification.
- Prefer strongly typed domain models and explicit error types.
- Never block the Tokio runtime with synchronous I/O or expensive CPU operations.
- All background tasks must have bounded concurrency and a shutdown mechanism.
- Prefer simple, idiomatic Rust over unnecessary abstractions.
- Do not hold locks across await points unless explicitly justified.
- Bound queues, buffers, caches, and resource pools.

## Distributed Systems Standards

- Every outbound network call must have a deadline.
- Retry only safe or idempotent operations.
- Use bounded retries with exponential backoff and jitter.
- Assume messages may be duplicated, delayed, or reordered.
- Use transactional outbox when database changes must reliably produce events.
- Define consistency guarantees and failure behavior explicitly.
- Never claim exactly-once processing without proving the guarantees.

## Production Requirements

Every service must define:

- Liveness and readiness endpoints.
- Structured logging and request correlation.
- Metrics and relevant tracing spans.
- Graceful shutdown.
- Configuration validation.
- Resource and concurrency limits.
- Authentication and authorization boundaries.
- Unit and integration tests.
- Failure recovery behavior.

Never log secrets, passwords, access tokens, or sensitive personal data.

## Development Workflow

Before implementation:

1. Analyze the existing repository and constraints.
2. Explain the problem and proposed architecture.
3. Identify applicable patterns and alternatives.
4. Describe failure modes and consistency guarantees.
5. Define API contracts and acceptance criteria.
6. Present an implementation plan for human approval.

During implementation:

- Make small, independently testable changes.
- Preserve backward compatibility unless explicitly approved.
- Do not weaken existing security controls.
- Do not disable failing tests to make CI pass.
- Do not perform unrelated refactoring.

Before completion:

- Run `cargo fmt --all -- --check`.
- Run `cargo clippy --workspace --all-targets -- -D warnings`.
- Run `cargo test --workspace`.
- Run applicable integration and security checks.
- Report actual results, remaining risks, and unverified assumptions.

## Definition of Done

A feature is complete only when its implementation, tests, contracts, operational behavior, and documentation satisfy the approved acceptance criteria.

Never describe an implementation as production-ready solely because it compiles.

## Repository Facts

Read these before changing anything; they describe what exists today.

| Path | Role |
|---|---|
| `src/` | feature-flags service: REST `:3000` + gRPC `:50051` in one process. Layered (`api` / `services` / `models`). |
| `migration/` | feature-flags schema job. Standalone crate with its own `Cargo.lock`, excluded from the workspace. |
| `user-service/` | Identity service: sign-up, login, refresh, password change/reset, e-mail verification. Runs its own migrations at startup. |
| `auth/` (`jwt-auth`) | RS256 issue/verify, axum middleware, gRPC interceptor, Redis revocation. Verifying services hold only public keys. |
| `observability/` | `RUST_LOG` / `LOG_FORMAT=json`, Prometheus `/metrics`. |
| `proto/` | Shared gRPC contract. The only code two services may share besides `jwt-auth` and `observability`. |
| `gateway/kong.yml` | Kong DB-less. Only port `8000` is published; Kong does not verify JWTs, services do. |
| `docker-compose.yml`, `docker-compose.secure.yml` | Dev stack and the TLS/password overlay. Secrets come from `.env` (see `.env.example`). |
| `deny.toml` | cargo-deny policy (advisories, licenses, sources). Enforced in CI. |

Conventions already in force (do not undo them):

- **No source comments.** The owner removed all comments from source files on purpose. Express intent through names, types and tests; put rationale in `README.md` or an ADR.
- Crypto backend is a feature: default `rust-crypto`, Docker images and one CI step use `aws-lc`. Exactly one must be enabled.
- Access tokens are revoked through Redis (`jwt:nbf:<user id>`); fail closed (`503`) unless `REVOCATION_FAIL_OPEN=true`.
- Service-to-service gRPC calls carry a short-lived `service` role token; user tokens are rejected there and vice versa.
- Login responses must not reveal whether a username or e-mail exists (same status, similar timing).
- Passwords, tokens and key material must never appear in logs or error messages.
- Tests that need PostgreSQL / Redis / TLS containers are `#[ignore]`d and read `TEST_*` environment variables; CI runs them with `--include-ignored`.

## Known Gaps Against These Rules (verified 2026-12-14)

Do not hide these; fix them only when asked, as separate changes.

- `cargo fmt --all -- --check` reports differences (about 200 hunks). The code base has never been formatted with `cargo fmt`.
- `cargo clippy --workspace --all-targets -- -D warnings` fails in `jwt-auth` (`result_large_err`).
- The feature-flags service has a single public health route (`/`), not separate liveness and readiness endpoints. user-service has `/health` and `/ready`.
- user-service follows a layered design (api / services / models), not Hexagonal. New business services should be Hexagonal; migrating existing ones needs an ADR and approval.
- There is no asynchronous messaging and no transactional outbox. No ADR directory exists yet.
- Tracing is request-level (`TraceLayer`); there are no custom spans around business operations.
- No CI job enforces crate dependency boundaries or the "no `unwrap`/`expect`/`panic!` in request paths" rule.

## Enforcement

Prompts are not enough. These rules are only real where something fails when they are broken:

- CI (`.github/workflows/rust.yml`): build, tests with PostgreSQL and Redis, aws-lc build, cargo-deny.
- Tests: any security control above must have a test that fails when the control is removed.
- Review: the human developer approves designs before implementation and reviews every change.
