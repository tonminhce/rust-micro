use crate::clients::feature_flags::FeatureFlagClient;
use crate::error::AppError;
use crate::models::user::{self, Entity as Users, Model as User};
use crate::password;
use jwt_auth::Role;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, NotSet, QueryFilter, Set,
    SqlErr,
};
use serde::Deserialize;
use std::sync::Arc;

/// Registration is controlled by this flag, owned by the feature-flags service.
pub const REGISTRATION_FLAG: &str = "allow_site_registration";

const MIN_PASSWORD_LEN: usize = 8;
// Bounds the work Argon2 does for one request.
const MAX_PASSWORD_LEN: usize = 128;

#[derive(Deserialize)]
pub struct NewUser {
    pub username: String,
    pub email: String,
    pub password: String,
}

pub struct UserService {
    db: DatabaseConnection,
    flags: Arc<dyn FeatureFlagClient>,
}

async fn hash_in_background(password: String) -> Result<String, AppError> {
    tokio::task::spawn_blocking(move || password::hash(&password))
        .await
        .map_err(|err| AppError::Config(format!("password hashing task failed: {err}")))?
}

impl UserService {
    pub fn new(db: DatabaseConnection, flags: Arc<dyn FeatureFlagClient>) -> Self {
        Self { db, flags }
    }

    /// Used by the readiness probe. Deliberately does not touch the feature-flags
    /// service: this service can still serve reads when that dependency is down.
    pub async fn ping(&self) -> Result<(), AppError> {
        self.db.ping().await.map_err(AppError::Database)
    }

    /// Public sign-up. Always creates a plain `user`; admins are never self-registered.
    pub async fn register(
        &self,
        input: NewUser,
        request_id: Option<&str>,
    ) -> Result<User, AppError> {
        let username = input.username.trim().to_string();
        let email = input.email.trim().to_string();

        // Validate first so bad input never costs a network call.
        if username.is_empty() {
            return Err(AppError::BadRequest("username must not be empty".into()));
        }
        if !email.contains('@') {
            return Err(AppError::BadRequest("email is not valid".into()));
        }
        if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&input.password.chars().count()) {
            return Err(AppError::BadRequest(format!(
                "password must be {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} characters"
            )));
        }

        // Fail closed: if the flag is off, missing, or cannot be read, nobody registers.
        if !self.flags.is_enabled(REGISTRATION_FLAG, request_id).await? {
            return Err(AppError::Forbidden(
                "registration is currently disabled".into(),
            ));
        }

        let password_hash = hash_in_background(input.password).await?;
        self.insert(username, email, password_hash, Role::User).await
    }

    /// Creates the admin account on first start. Does nothing if the username exists.
    pub async fn ensure_admin(
        &self,
        username: &str,
        email: &str,
        password: &str,
    ) -> Result<(), AppError> {
        let exists = Users::find()
            .filter(user::Column::Username.eq(username))
            .one(&self.db)
            .await?
            .is_some();
        if exists {
            return Ok(());
        }
        let password_hash = hash_in_background(password.to_string()).await?;
        self.insert(username.into(), email.into(), password_hash, Role::Admin)
            .await?;
        tracing::info!("bootstrap admin '{username}' created");
        Ok(())
    }

    async fn insert(
        &self,
        username: String,
        email: String,
        password_hash: String,
        role: Role,
    ) -> Result<User, AppError> {
        let new_user = user::ActiveModel {
            id: NotSet,
            username: Set(username),
            email: Set(email),
            password_hash: Set(password_hash),
            role: Set(role.as_str().to_string()),
        };

        new_user.insert(&self.db).await.map_err(|err| {
            match err.sql_err() {
                Some(SqlErr::UniqueConstraintViolation(_)) => {
                    AppError::Conflict("username or email already exists".into())
                }
                _ => AppError::Database(err),
            }
        })
    }

    pub async fn list(&self) -> Result<Vec<User>, AppError> {
        Users::find().all(&self.db).await.map_err(AppError::Database)
    }

    pub async fn get(&self, id: i32) -> Result<User, AppError> {
        Users::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(AppError::Database)?
            .ok_or_else(|| AppError::NotFound(format!("User {id} not found")))
    }
}
