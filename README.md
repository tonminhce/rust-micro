<div align="center">

# 🦀 Rust Microservice Starter Kit
  [![Status](https://img.shields.io/badge/status-active-success.svg)]() 
  [![GitHub Issues](https://img.shields.io/github/issues/benborla/rust-microservice-starter-kit.svg)](https://github.com/benborla/rust-microservice-starter-kit/issues)
  [![GitHub Pull Requests](https://img.shields.io/github/issues-pr/benborla/rust-microservice-starter-kit.svg)](https://github.com/benborla/rust-microservice-starter-kit/pulls)
  [![License](https://img.shields.io/badge/license-MIT-blue.svg)](/LICENSE)

</div>

---

<p align="center"> 
A high-performance, type-safe, and memory-safe microservice starter kit built with Rust. This starter kit provides a robust foundation for building efficient APIs, leveraging the power and safety of Rust along with the Axum web framework and Neon for serverless PostgreSQL database interactions.
</p>

## 📝 Table of Contents
- [About](#about)
  - [Key Features](#key-features)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
- [Project Structure](#project-structure)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Built With](#built-with)
- [Authors](#authors)

## 🧐 About <a name="about"></a>
This Rust Microservice Starter Kit provides a solid foundation for building high-performance, type-safe, and memory-safe microservices. It harnesses the power of Rust along with modern frameworks and tools to ensure robust and efficient API development.

**Visit Demo:** https://rust-microservice-starter-kit.fly.dev/

###

### Key Features <a name="key-features"></a>
- **Rust**: A language empowering everyone to build reliable and efficient software.
- **Axum**: A modular web framework built with Tokio, Tower, and Hyper.
- **PostgreSQL** (Neon or any Postgres): each service owns its own database.
- **Microservices**: Kong gateway, gRPC between services, JWT RS256 auth with key rotation and instant revocation.
- **High Performance**: Optimized for speed and efficiency.
- **Type Safety**: Leveraging Rust's strong type system to prevent runtime errors.
- **Memory Safety**: Rust's ownership model ensures memory safety without garbage collection.

## 🏁 Getting Started <a name="getting-started"></a>

### Prerequisites <a name="prerequisites"></a>

1. **Rust (latest stable version)**
   - Visit https://www.rust-lang.org/tools/install
   - Follow the instructions for your operating system

2. **SeaORM CLI**
   Open a terminal and run:
   ```
   cargo install sea-orm-cli
   ```

3. **Neon PostgreSQL**
   🎉 Elevate your database game with Neon! 🚀 Experience the power of serverless, autoscaling PostgreSQL in the cloud. Zero management, instant setup, and a generous free tier to get you started. Unleash the full potential of your applications with Neon's unrivaled performance and flexibility. Try Neon now and witness the revolution in PostgreSQL hosting! ⚡️💪
   
   To get started with Neon:
   - Visit https://neon.tech
   - Sign up for an account
   - Create a new project to get your database credentials

   Alternatively, if you prefer local hosting:
   
   **PostgreSQL (local installation)**
   - Download from https://www.postgresql.org/download/
   - Follow the installation guide for your operating system

### Installation <a name="installation"></a>

1. Clone the repository
   ```
   git clone https://github.com/benborla/rust-microservice-starter-kit.git
   cd rust-microservice-starter-kit
   ```

2. Install dependencies
   ```
   cargo build
   cd migration && cargo build
   ```

3. Set up the database
   ```
   # Create .env file 
   cp .env.dist .env
   # Edit your .env and replace the value of DATABASE_URL,
   # it should be a POSTGRESQL Connection String from your Neon database or your local PostgreSQL server.

   # Run migrations
   cd migration
   cargo run -- up  
   ```

4. Run the application
   ```
   cd ..
   cargo run
   ```

The server should now be running on `http://localhost:3000`.

## 🧩 Architecture: multiple services <a name="architecture"></a>

```
client ──REST──> Kong gateway :8000 ──> feature-flags :3000 (REST) ──> feature-flags-db
                                    └─> user-service  :3001 (REST) ──> user-db
                 user-service ──gRPC (internal network only)──> feature-flags :50051
                 user-service, feature-flags ──> Redis (access-token revocation)
                 user-service ──SMTP──> Mailpit (dev mail catcher, inbox on http://localhost:8025)
```

| Service / crate | Where | Owns | Notes |
|---|---|---|---|
| feature-flags | repo root (`src/`) | `feature_flag` table | REST on :3000 and gRPC on :50051 in one process. Migrations are a separate job (`migration/`) |
| user-service | [user-service/](user-service/) | `users`, `refresh_tokens`, `email_tokens` | Runs its own migrations at startup. Sign-up, login, refresh, password change/reset, e-mail verification |
| jwt-auth | [auth/](auth/) | nothing | RS256 issue/verify, axum middleware, gRPC interceptor, Redis revocation |
| observability | [observability/](observability/) | nothing | `RUST_LOG` / JSON logs, Prometheus `/metrics` |
| proto | [proto/](proto/) | nothing | Shared gRPC contract ([feature_flags.proto](proto/feature_flags/v1/feature_flags.proto)); generated code only |
| gateway | [gateway/kong.yml](gateway/kong.yml) | nothing | Kong DB-less: routing, rate limiting, request size limit, `X-Request-ID` |
| redis, mailpit | compose | nothing | Revocation marks (AOF); dev-only SMTP sink |

Rules: each service has its own database; external clients use REST through the gateway only;
services call each other over gRPC on the Docker network (never published to the host).

How user-service calls feature-flags: one lazily-connected, reused HTTP/2 channel; a 2 s deadline
(`FEATURE_FLAGS_TIMEOUT_MS`) on every call; the gateway's `X-Request-ID` is forwarded as gRPC metadata
and appears in both services' logs. **Fail closed**: flag off, missing, timed out, or feature-flags
unreachable all mean registration is refused (403 / 503). Reads keep working when feature-flags is down.

## 🔐 Authentication (JWT RS256)

- **user-service** is the identity provider: it stores Argon2id password hashes, signs access tokens with the
  **private** key, and manages refresh tokens. Every other service holds only the **public** key and can verify
  tokens but never issue them (`jwt-auth` crate in [auth/](auth/)).
- **Access token**: RS256, 15 min (`JWT_ACCESS_TTL_SECS`), claims `sub` (user id), `role`, `iss`, `aud`, `iat`, `exp`.
  Verification pins the algorithm to RS256 and requires `exp`, `iss`, `aud` and `sub`.
- **Refresh token**: 256-bit random opaque string, 7 days (`JWT_REFRESH_TTL_SECS`), stored only as a SHA-256 hash.
  Each refresh **rotates** it. Replaying a used token revokes the whole login session.
- **Roles**: `user` and `admin`. Sign-up always creates a `user`; the first admin comes from
  `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` (created at startup if missing).

| Endpoint | Access |
|---|---|
| `POST /api/v1/users` (sign-up), `POST /api/v1/auth/login`, `/refresh`, `/logout` | public (login routes are limited to 20 req/min per IP at the gateway) |
| `GET /api/v1/users/me`, `GET /api/v1/users/{id}` | any valid token (`{id}`: own record, or admin) |
| `GET /api/v1/users` | admin |
| `/api/v1/feature_flags/**` | admin |

Also: `POST /api/v1/users/me/password` (needs the current password; revokes all refresh tokens of that user).

**Hardening**
- **Lockout**: after `LOGIN_MAX_FAILED_ATTEMPTS` (5) wrong passwords the account is locked for `LOGIN_LOCK_SECS` (900).
  A locked account answers exactly like a wrong password (same 401), and the counter is one atomic SQL update, so
  parallel guesses cannot dodge it. Side effect: someone can lock a known username out; that is the usual trade-off.
- **Argon2 runs off the async runtime** with a concurrency cap (one per core, max 8), so a login burst queues instead of
  starving other requests. Under a burst, logins wait; they do not fail.
- **Expired refresh tokens** are deleted every `REFRESH_PURGE_INTERVAL_SECS` (3600).
- **Refresh rotation is transactional** (revoke old + insert new commit together).

**Keys and rotation**
- Every token carries a `kid`. Verifiers load all `<kid>.pem` files from `JWT_PUBLIC_KEYS_DIR` (or a single
  `JWT_PUBLIC_KEY(_FILE)` + `JWT_KEY_ID`). Tokens with an unknown or missing `kid` are rejected.
- Services re-scan `JWT_PUBLIC_KEYS_DIR` every `JWT_KEYS_RELOAD_SECS` (30), so public keys need **no restart**; a corrupt
  or empty directory is ignored and the previous keys stay in force.
- Rotate: (1) add `<new>.pem` to the public key directory; (2) restart user-service only, with `JWT_KEY_ID=<new>` and
  the new private key (the signing key is read at startup; compose: `JWT_KEY_ID=v2 JWT_PRIVATE_KEY_NAME=v2-private
  docker compose up -d user-service`); (3) after one access-token TTL (15 min) delete the old public key file. Tokens
  signed with the old key keep working until then, and stop working within one reload interval after deletion.
- `docker compose` generates a dev key pair `v1` on first run. Beyond local dev, supply keys from a secret manager and
  change the bootstrap admin password.

**Service-to-service (gRPC)**: feature-flags' gRPC endpoint requires a `Role::Service` token. user-service mints a
60 s token (`sub=service:user-service`), caches it and renews it shortly before expiry. Service tokens are rejected
on REST user/admin routes, and user tokens are rejected on gRPC.

**Crypto backend**: default `rust-crypto` (pure Rust; builds everywhere, incl. Windows without NASM). The Docker images
and one CI step use `--no-default-features --features aws-lc` (aws-lc-rs; needs a C toolchain/cmake, NASM on Windows).
Why two: the pure-Rust RSA crate carries RUSTSEC-2023-0071 (timing side channel); this service only *verifies*
publicly and signs rarely, but the images use aws-lc-rs anyway.

**E-mail verification and password reset** (mail goes to [Mailpit](https://mailpit.axllent.org) in `docker compose`;
inbox at http://localhost:8025, nothing leaves your machine)
- Sign-up mails a link; `POST|GET /api/v1/auth/verify-email` (`{"token": "..."}` or `?token=`) marks the address verified.
  `POST /api/v1/auth/resend-verification` (signed in) sends a new one and kills the old. `email_verified` is shown
  on the user; login does **not** require it (your call to enforce it where it matters).
- `POST /api/v1/auth/forgot-password {"email"}` always answers `202` and does its work in the background, so neither
  the answer nor its timing reveals whether an address is registered. `POST /api/v1/auth/reset-password
  {"token","new_password"}` sets the password, **unlocks the account**, signs out every session and marks the address
  verified. Tokens: 256 random bits, stored hashed, single use, 24 h (verify) / 1 h (reset); a newer request kills the
  older link, and a weak new password does not burn the token.
- Config: `SMTP_HOST` (unset = mails disabled and logged), `SMTP_PORT` (587 / 465 / 1025 by mode), `SMTP_TLS=none|starttls|tls`
  (default `starttls`; `none` is for Mailpit only and is refused together with credentials), `SMTP_USERNAME` +
  `SMTP_PASSWORD_FILE`, `SMTP_CA_FILE` (private CA), `MAIL_FROM`, `APP_BASE_URL`. Certificate chain and hostname are
  always verified; there is no "accept invalid certificate" switch.

**Hardened stack**: `docker compose -f docker-compose.yml -f docker-compose.secure.yml up --build` runs Redis with
TLS + password and Mailpit with required STARTTLS + login, using a throwaway CA generated into a volume.

**Immediate access-token revocation (Redis)**
- Logout, password change and reset write one number per user to Redis (`jwt:nbf:<user id>` = "tokens issued before
  this are dead", expiring after one token lifetime). **Every** service that verifies tokens reads it, so a token
  revoked in user-service stops working in feature-flags at once. Needs `REDIS_URL` on every service.
- If Redis is unreachable the request is refused with `503` (fail closed). `REVOCATION_FAIL_OPEN=true` flips that:
  tokens with a valid signature are accepted while Redis is down. A failed signature check is never skipped.
- JWT `iat` has one-second resolution, so a token minted in the very same second as the revocation survives. Logging
  out one device invalidates the access tokens of that user's other devices too; they recover with their refresh token.
- Service tokens are not revoked (60 s lifetime). Redis uses AOF persistence in compose, so the revocation marks
  survive a Redis restart (verified); the first request right after a restart is retried once, so it is not refused.
- **Secure Redis**: `REDIS_URL=rediss://host:6379` (TLS), `REDIS_PASSWORD_FILE` (kept out of the URL and logs),
  `REDIS_CA_FILE` (private CA). The certificate chain and hostname are always verified. A wrong or missing password
  stops the service at startup.

**Known limits**: Kong does not verify JWTs, the services do. Anyone who knows a username can still lock it for
15 minutes by guessing; the owner is not stuck, because forgot/reset unlocks it, and Kong allows only 10 login
attempts/min per IP (5/min for the mail-sending routes). Behind a shared NAT those per-IP limits are shared too.

```
curl -X POST localhost:8000/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"..."}'          # -> access_token + refresh_token
curl localhost:8000/api/v1/users/me -H "Authorization: Bearer $ACCESS_TOKEN"
```

Run everything (Docker required, local dev credentials only):

```
docker compose up --build
curl -X POST http://localhost:8000/api/v1/users -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"alice@example.com","password":"a-long-password"}'
```

Tests: `cargo test --workspace` needs no Docker or database. The PostgreSQL and Redis integration tests are
`#[ignore]`d; run them against real services with:

```
TEST_DATABASE_URL=postgres://postgres:test@localhost:5432/test TEST_REDIS_URL=redis://localhost:6379 \
  cargo test --workspace -- --include-ignored
```

TLS tests (`user-service/tests/smtp_tls_tests.rs`, `auth/tests/auth_tests.rs::redis_tls`) are `#[ignore]`d and need
containers with a private CA (see the header of each file for the `TEST_*` variables); CI does not run them.

TLS uses rustls, so no OpenSSL or Perl is required on any platform.

## 🏗️ Project Structure <a name="project-structure"></a>

```
./rust-microservice-starter-kit
├── src/                  feature-flags service (REST + gRPC), api / models / services
├── user-service/         identity service: src/{api,services,models,migration,mailer.rs,password.rs}, tests/
├── auth/                 jwt-auth crate: tokens, middleware, gRPC interceptor, revocation, test fixtures
├── observability/        logging + metrics crate
├── proto/                shared .proto + generated code
├── migration/            feature-flags schema job (own Cargo.lock)
├── gateway/kong.yml      Kong DB-less configuration
├── tests/                feature-flags integration tests (REST, gRPC)
├── docker-compose.yml          dev stack (secrets from .env, see .env.example)
├── docker-compose.secure.yml   overlay: TLS+password Redis, STARTTLS SMTP
├── deny.toml             cargo-deny policy
└── .github/workflows/rust.yml  CI: build+test (Postgres, Redis), aws-lc build, cargo-deny
```

## 🔧 Running Tests <a name="running-tests"></a>

You can find the test files in the `./tests` directory. 
Note: A sample unit test is available. To run the tests, use:

```
cargo test
```

## 🚀 Deployment <a name="deployment"></a>

You can deploy this project using [Fly.io](https://fly.io/).

## 🛠️ Built With <a name="built-with"></a>

- [Rust](https://www.rust-lang.org/) - Programming Language
- [Axum](https://github.com/tokio-rs/axum) - Web Framework 
- [Tokio](https://tokio.rs/) - Asynchronous Runtime
- [SeaORM](https://www.sea-ql.org/SeaORM/) - ORM and Query Builder
- [SeaORM CLI](https://www.sea-ql.org/SeaORM/docs/generate-entity/sea-orm-cli/) - Official SeaORM CLI tool
- [PostgreSQL](https://www.postgresql.org/) - Database
- [Neon](https://neon.tech/) - 🌟 Serverless PostgreSQL for the modern developer 🚀

## ✍️ Authors <a name="authors"></a>

- [@benborla](https://github.com/benborla) - Idea & Initial work
