use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, Response},
    Router,
};
use jwt_auth::{testing, Role};
use sea_orm::{DatabaseBackend, DatabaseConnection, MockDatabase, MockExecResult};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use user_service::{
    api::{routes::create_router, state::AppState},
    clients::feature_flags::FeatureFlagClient,
    error::AppError,
    models::{refresh_token, user},
    mailer::MemoryMailer,
    password,
    services::{
        account_service::{AccountService, AccountSettings},
        auth_service::{AuthService, LoginPolicy},
        user_service::UserService,
    },
};

pub const PASSWORD: &str = "correct horse battery";

#[derive(Clone, Copy)]
pub enum FlagState {
    Enabled,
    Disabled,
    Unavailable,
}

/// Stands in for the feature-flags service and records which flags were asked for.
pub struct FakeFlags {
    state: FlagState,
    pub asked: Mutex<Vec<String>>,
    /// Request ids received alongside each question.
    pub request_ids: Mutex<Vec<Option<String>>>,
}

impl FakeFlags {
    pub fn new(state: FlagState) -> Arc<Self> {
        Arc::new(Self {
            state,
            asked: Mutex::new(vec![]),
            request_ids: Mutex::new(vec![]),
        })
    }
}

#[async_trait]
impl FeatureFlagClient for FakeFlags {
    async fn is_enabled(&self, name: &str, request_id: Option<&str>) -> Result<bool, AppError> {
        self.asked.lock().unwrap().push(name.to_string());
        self.request_ids
            .lock()
            .unwrap()
            .push(request_id.map(str::to_string));
        match self.state {
            FlagState::Enabled => Ok(true),
            FlagState::Disabled => Ok(false),
            FlagState::Unavailable => Err(AppError::UpstreamUnavailable("fake outage".into())),
        }
    }
}

fn password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| password::hash(PASSWORD).unwrap())
}

/// A stored user whose password is [`PASSWORD`].
pub fn user(id: i32, username: &str) -> user::Model {
    user::Model {
        id,
        username: username.to_string(),
        email: format!("{username}@example.com"),
        password_hash: password_hash().to_string(),
        role: "user".to_string(),
        failed_attempts: 0,
        locked_until: 0,
        email_verified: false,
    }
}

pub fn refresh_row(id: i32, user_id: i32) -> refresh_token::Model {
    refresh_token::Model {
        id,
        user_id,
        family_id: "family".into(),
        token_hash: "hash".into(),
        expires_at: i64::MAX,
        revoked: false,
    }
}

pub fn db_with(rows: Vec<Vec<user::Model>>) -> DatabaseConnection {
    MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results(rows)
        .into_connection()
}

/// Like [`db_with`], plus one successful UPDATE/INSERT result (e.g. the failed-login counter).
pub fn db_with_exec(rows: Vec<Vec<user::Model>>) -> DatabaseConnection {
    MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results(rows)
        .append_exec_results([MockExecResult {
            last_insert_id: 0,
            rows_affected: 1,
        }])
        .into_connection()
}

pub fn app_with(db: DatabaseConnection, flags: Arc<FakeFlags>) -> Router {
    let issuer = Arc::new(testing::issuer(Duration::from_secs(900)));
    let auth = Arc::new(AuthService::new(
            db.clone(),
            issuer,
            Duration::from_secs(3600),
            LoginPolicy::default(),
        )
        .unwrap());
    let users = Arc::new(UserService::new(db.clone(), flags));
    let accounts = Arc::new(AccountService::new(
        db,
        Arc::new(MemoryMailer::default()),
        auth.clone(),
        AccountSettings::default(),
    ));
    create_router(AppState { users, auth, accounts }, testing::verifier())
}

pub fn app(db: DatabaseConnection, flags: Arc<FakeFlags>) -> Router {
    app_with(db, flags)
}

pub fn bearer(user_id: i32, role: Role) -> String {
    format!("Bearer {}", testing::token(user_id, role))
}

pub fn get(uri: &str, authorization: Option<String>) -> Request<Body> {
    let mut request = Request::builder().uri(uri);
    if let Some(value) = authorization {
        request = request.header("Authorization", value);
    }
    request.body(Body::empty()).unwrap()
}

pub fn post_json(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub fn register_body(username: &str, email: &str) -> Value {
    json!({ "username": username, "email": email, "password": PASSWORD })
}

pub async fn body_json(response: Response<Body>) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
