//! Outgoing e-mail. Services depend on the [`Mailer`] trait; production uses SMTP
//! (Mailpit in local dev, any real relay elsewhere), tests use [`MemoryMailer`].

use crate::error::AppError;
use async_trait::async_trait;
use lettre::{
    message::Mailbox,
    transport::smtp::{
        authentication::Credentials,
        client::{Certificate, Tls, TlsParameters},
    },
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpTls {
    /// Clear text. Local Mailpit only: mail and credentials travel unprotected.
    None,
    /// Connect in clear text, then require an upgrade with STARTTLS (port 587).
    StartTls,
    /// TLS from the first byte (port 465).
    Tls,
}

impl SmtpTls {
    pub fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "none" => Ok(Self::None),
            "starttls" => Ok(Self::StartTls),
            "tls" => Ok(Self::Tls),
            other => Err(AppError::Config(format!(
                "SMTP_TLS '{other}' invalid (none|starttls|tls)"
            ))),
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::None => 1025,
            Self::StartTls => 587,
            Self::Tls => 465,
        }
    }
}

impl SmtpMailer {
    /// The server certificate is always verified (hostname and chain). `ca_pem` adds a
    /// private CA to the built-in web roots; there is deliberately no "skip verification".
    pub fn new(
        host: &str,
        port: Option<u16>,
        tls: SmtpTls,
        credentials: Option<(String, String)>,
        from: &str,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, AppError> {
        let bad = |what: &str, e: &dyn std::fmt::Display| AppError::Config(format!("SMTP {what}: {e}"));

        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(port.unwrap_or_else(|| tls.default_port()));
        if tls != SmtpTls::None {
            let mut params = TlsParameters::builder(host.to_string());
            if let Some(pem) = ca_pem {
                params = params.add_root_certificate(
                    Certificate::from_pem(pem).map_err(|e| bad("SMTP_CA_FILE", &e))?,
                );
            }
            let params = params.build_rustls().map_err(|e| bad("TLS", &e))?;
            builder = builder.tls(if tls == SmtpTls::Tls {
                Tls::Wrapper(params)
            } else {
                Tls::Required(params)
            });
        } else if credentials.is_some() {
            return Err(AppError::Config(
                "SMTP credentials with SMTP_TLS=none would be sent in clear text; refusing".into(),
            ));
        }
        if let Some((user, pass)) = credentials {
            builder = builder.credentials(Credentials::new(user, pass));
        }

        let from = from.parse().map_err(|e| bad("MAIL_FROM", &e))?;
        Ok(Self { transport: builder.build(), from })
    }

    /// `SMTP_HOST` (required, else `None`), `SMTP_PORT`, `SMTP_TLS` = `none` | `starttls`
    /// (default) | `tls`, `SMTP_USERNAME` + `SMTP_PASSWORD_FILE` (or `SMTP_PASSWORD`),
    /// `SMTP_CA_FILE` (private CA), `MAIL_FROM`.
    pub fn from_env() -> Result<Option<Self>, AppError> {
        let Ok(host) = env::var("SMTP_HOST") else {
            return Ok(None);
        };
        let port = env::var("SMTP_PORT")
            .ok()
            .map(|v| v.parse().map_err(|_| AppError::Config(format!("SMTP_PORT '{v}' invalid"))))
            .transpose()?;
        let tls = SmtpTls::parse(&env::var("SMTP_TLS").unwrap_or_else(|_| "starttls".into()))?;

        let password = match (env::var("SMTP_PASSWORD_FILE"), env::var("SMTP_PASSWORD")) {
            (Ok(path), _) => Some(
                std::fs::read_to_string(&path)
                    .map_err(|e| AppError::Config(format!("cannot read SMTP_PASSWORD_FILE: {e}")))?
                    .trim()
                    .to_string(),
            ),
            (_, Ok(password)) => Some(password),
            _ => None,
        };
        let credentials = env::var("SMTP_USERNAME").ok().zip(password);

        let ca = match env::var("SMTP_CA_FILE") {
            Ok(path) => Some(
                std::fs::read(&path)
                    .map_err(|e| AppError::Config(format!("cannot read SMTP_CA_FILE {path}: {e}")))?,
            ),
            Err(_) => None,
        };
        let from = env::var("MAIL_FROM").unwrap_or_else(|_| "no-reply@example.com".into());
        Self::new(&host, port, tls, credentials, &from, ca.as_deref()).map(Some)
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
