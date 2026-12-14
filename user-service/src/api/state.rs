use crate::services::{auth_service::AuthService, user_service::UserService};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub users: Arc<UserService>,
    pub auth: Arc<AuthService>,
}
