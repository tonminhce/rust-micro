use sea_orm::entity::prelude::*;

/// One issued refresh token. Tokens issued from the same login share a `family_id`;
/// if a revoked token is ever presented again, the whole family is revoked.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "refresh_tokens")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub user_id: i32,
    pub family_id: String,
    #[sea_orm(unique)]
    pub token_hash: String,
    /// Unix seconds.
    pub expires_at: i64,
    pub revoked: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
