//! Outgoing e-mail. Services depend on the [`Mailer`] trait; production uses SMTP
//! (Mailpit in local dev, any real relay elsewhere), tests use [`MemoryMailer`].

use crate::error::AppError;
use async_trait::async_trait;
use lettre::{
    message::Mailbox,
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use std::{env, sync::Mutex};

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), AppError>;
}

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    /// `SMTP_HOST` (required), `SMTP_PORT` (1025), `SMTP_TLS` = `none` | `starttls`
    /// (default) | `tls`, `SMTP_USERNAME` / `SMTP_PASSWORD` (optional), `MAIL_FROM`.
    /// `none` is for local Mailpit only: credentials and mail would travel in clear text.
    pub fn from_env() -> Result<Option<Self>, AppError> {
        let Ok(host) = env::var("SMTP_HOST") else {
            return Ok(None);
        };
        let port: u16 = env::var("SMTP_PORT")
            .ok()
            .map(|v| v.parse().map_err(|_| AppError::Config(format!("SMTP_PORT '{v}' invalid"))))
            .transpose()?
            .unwrap_or(1025);
        let tls = env::var("SMTP_TLS").unwrap_or_else(|_| "starttls".into());

        let builder = match tls.as_str() {
            "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&host),
            "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
                .map_err(|e| AppError::Config(format!("SMTP: {e}")))?,
            "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
                .map_err(|e| AppError::Config(format!("SMTP: {e}")))?,
            other => return Err(AppError::Config(format!("SMTP_TLS '{other}' invalid"))),
        };
        let mut builder = builder.port(port);
        if let (Ok(user), Ok(pass)) = (env::var("SMTP_USERNAME"), env::var("SMTP_PASSWORD")) {
            builder = builder.credentials(Credentials::new(user, pass));
        }

        let from = env::var("MAIL_FROM").unwrap_or_else(|_| "no-reply@example.com".into());
        let from = from
            .parse()
            .map_err(|e| AppError::Config(format!("MAIL_FROM '{from}' invalid: {e}")))?;
        Ok(Some(Self { transport: builder.build(), from }))
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), AppError> {
        let message = Message::builder()
            .from(self.from.clone())
            .to(to
                .parse()
                .map_err(|e| AppError::BadRequest(format!("recipient address invalid: {e}")))?)
            .subject(subject)
            .body(body.to_string())
            .map_err(|e| AppError::Config(format!("cannot build mail: {e}")))?;
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| AppError::UpstreamUnavailable(format!("SMTP: {e}")))
    }
}

/// Used when `SMTP_HOST` is not configured: sending fails loudly instead of silently
/// dropping verification / reset mails.
pub struct DisabledMailer;

#[async_trait]
impl Mailer for DisabledMailer {
    async fn send(&self, _to: &str, subject: &str, _body: &str) -> Result<(), AppError> {
        Err(AppError::UpstreamUnavailable(format!(
            "no SMTP_HOST configured, cannot send '{subject}'"
        )))
    }
}

#[derive(Clone, Debug)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// Collects mails in memory (tests).
#[derive(Default)]
pub struct MemoryMailer {
    pub sent: Mutex<Vec<Mail>>,
}

impl MemoryMailer {
    /// First token-looking `token=<value>` found in the most recent mail to `to`.
    pub fn last_token_for(&self, to: &str) -> Option<String> {
        let sent = self.sent.lock().unwrap();
        let mail = sent.iter().rev().find(|m| m.to == to)?;
        mail.body
            .split("token=")
            .nth(1)
            .map(|rest| rest.split_whitespace().next().unwrap_or("").to_string())
    }
}

#[async_trait]
impl Mailer for MemoryMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), AppError> {
        self.sent.lock().unwrap().push(Mail {
            to: to.into(),
            subject: subject.into(),
            body: body.into(),
        });
        Ok(())
    }
}
