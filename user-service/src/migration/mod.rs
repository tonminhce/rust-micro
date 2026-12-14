//! Schema migrations owned by the user-service. They run automatically at startup
//! (see `build_app`), so the service never depends on another service's database.

use sea_orm_migration::prelude::*;

mod m20261214_000001_create_users_table;
mod m20261215_000001_add_auth;
mod m20261216_000001_add_lockout;
mod m20261217_000001_add_email;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261214_000001_create_users_table::Migration),
            Box::new(m20261215_000001_add_auth::Migration),
            Box::new(m20261216_000001_add_lockout::Migration),
            Box::new(m20261217_000001_add_email::Migration),
        ]
    }
}
