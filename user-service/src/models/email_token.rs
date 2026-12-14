use sea_orm::entity::prelude::*;

pub const KIND_VERIFY: &str = "verify";
pub const KIND_RESET: &str = "reset";

/// A one-time token that was mailed to a user. Only its SHA-256 is stored.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "email_tokens")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub user_id: i32,
    /// [`KIND_VERIFY`] or [`KIND_RESET`].
    pub kind: String,
    #[sea_orm(unique)]
    pub token_hash: String,
    /// Unix seconds.
    pub expires_at: i64,
    pub used: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
