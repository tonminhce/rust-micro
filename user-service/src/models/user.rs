use sea_orm::entity::prelude::*;
use serde::Serialize;

/// Database row. Deliberately not `Serialize`: it holds the password hash, so it must
/// never be returned to a client directly. Use [`UserResponse`].
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    #[sea_orm(unique)]
    pub username: String,
    #[sea_orm(unique)]
    pub email: String,
    pub password_hash: String,
    /// `user` or `admin`.
    pub role: String,
    /// Consecutive wrong passwords since the last success or lock expiry.
    pub failed_attempts: i32,
    /// Unix seconds until which logins are refused; 0 when not locked.
    pub locked_until: i64,
    /// True once the owner has proven control of `email` (verification link or reset).
    pub email_verified: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

/// What clients may see.
#[derive(Debug, Serialize)]
pub struct UserResponse {
    pub id: i32,
    pub username: String,
    pub email: String,
    pub role: String,
    pub email_verified: bool,
}

impl From<Model> for UserResponse {
    fn from(user: Model) -> Self {
        Self {
            id: user.id,
            username: user.username,
            email: user.email,
            role: user.role,
            email_verified: user.email_verified,
        }
    }
}
