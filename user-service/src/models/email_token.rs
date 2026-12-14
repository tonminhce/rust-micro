use sea_orm::entity::prelude::*;

pub const KIND_VERIFY: &str = "verify";
pub const KIND_RESET: &str = "reset";

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "email_tokens")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub user_id: i32,

    pub kind: String,
    #[sea_orm(unique)]
    pub token_hash: String,

    pub expires_at: i64,
    pub used: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
