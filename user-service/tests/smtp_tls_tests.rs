//! SMTP over STARTTLS / implicit TLS / with authentication, against real Mailpit
//! containers started with a private CA. `#[ignore]`d; see the README ("Testing TLS").
//!
//!   TEST_TLS_DIR=target/tlstest            (ca.pem, server.pem with SAN localhost only)
//!   TEST_SMTP_STARTTLS_PORT=21025 TEST_SMTP_STARTTLS_API=28025   (STARTTLS required + auth)
//!   TEST_SMTP_TLS_PORT=21465      TEST_SMTP_TLS_API=28026        (implicit TLS + auth)

use std::{env, fs, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};
use user_service::mailer::{Mailer, SmtpMailer, SmtpTls};

/// Needs the TLS Mailpit containers; without them the test reports "skipped" and passes,
/// so a blanket `--include-ignored` (as CI runs) does not fail.
fn skip() -> bool {
    let missing = env::var("TEST_TLS_DIR").is_err();
    if missing {
        eprintln!("skipped: TEST_TLS_DIR not set");
    }
    missing
}

fn ca() -> Vec<u8> {
    fs::read(format!("{}/ca.pem", env::var("TEST_TLS_DIR").expect("TEST_TLS_DIR"))).unwrap()
}

fn port(var: &str) -> u16 {
    env::var(var).unwrap_or_else(|_| panic!("{var} not set")).parse().unwrap()
}

fn creds(pass: &str) -> Option<(String, String)> {
    Some(("mailuser".into(), pass.into()))
}

fn mailer(host: &str, port: u16, tls: SmtpTls, pass: &str, with_ca: bool) -> SmtpMailer {
    let ca = ca();
    SmtpMailer::new(host, Some(port), tls, creds(pass), "no-reply@example.com", with_ca.then_some(ca.as_slice()))
        .unwrap()
}

/// Minimal HTTP GET against Mailpit's API (no HTTP client dependency).
async fn mailpit_messages(api_port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", api_port)).await.unwrap();
    stream
        .write_all(b"GET /api/v1/messages HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}

async fn assert_delivered(api_var: &str, subject: &str) {
    for _ in 0..40 {
        if mailpit_messages(port(api_var)).await.contains(subject) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("mail with subject {subject:?} never showed up in Mailpit");
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn starttls_with_private_ca_and_login_delivers() {
    if skip() { return; }
    let m = mailer("localhost", port("TEST_SMTP_STARTTLS_PORT"), SmtpTls::StartTls, "mailpass", true);
    m.send("to@example.com", "starttls-ok", "hello").await.unwrap();
    assert_delivered("TEST_SMTP_STARTTLS_API", "starttls-ok").await;
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn implicit_tls_with_private_ca_and_login_delivers() {
    if skip() { return; }
    let m = mailer("localhost", port("TEST_SMTP_TLS_PORT"), SmtpTls::Tls, "mailpass", true);
    m.send("to@example.com", "implicit-tls-ok", "hello").await.unwrap();
    assert_delivered("TEST_SMTP_TLS_API", "implicit-tls-ok").await;
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn a_server_with_an_untrusted_certificate_is_refused() {
    if skip() { return; }
    // Same server, but we do not trust its CA: must fail instead of sending anyway.
    for (p, tls) in [
        (port("TEST_SMTP_STARTTLS_PORT"), SmtpTls::StartTls),
        (port("TEST_SMTP_TLS_PORT"), SmtpTls::Tls),
    ] {
        let m = mailer("localhost", p, tls, "mailpass", false);
        assert!(m.send("to@example.com", "must-not-arrive-untrusted", "x").await.is_err());
    }
    let _ = tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!mailpit_messages(port("TEST_SMTP_STARTTLS_API")).await.contains("must-not-arrive-untrusted"));
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn a_certificate_for_another_hostname_is_refused() {
    if skip() { return; }
    // The cert only names `localhost`; connecting as 127.0.0.1 must not be accepted.
    let m = mailer("127.0.0.1", port("TEST_SMTP_STARTTLS_PORT"), SmtpTls::StartTls, "mailpass", true);
    assert!(m.send("to@example.com", "must-not-arrive-hostname", "x").await.is_err());
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn wrong_smtp_password_is_refused() {
    if skip() { return; }
    let m = mailer("localhost", port("TEST_SMTP_STARTTLS_PORT"), SmtpTls::StartTls, "wrong", true);
    assert!(m.send("to@example.com", "must-not-arrive-auth", "x").await.is_err());
    assert!(!mailpit_messages(port("TEST_SMTP_STARTTLS_API")).await.contains("must-not-arrive-auth"));
}

#[tokio::test]
#[ignore = "needs TLS Mailpit containers"]
async fn plain_text_client_cannot_talk_to_a_tls_only_server() {
    if skip() { return; }
    let m = SmtpMailer::new("localhost", Some(port("TEST_SMTP_STARTTLS_PORT")), SmtpTls::None, None, "a@example.com", None).unwrap();
    assert!(m.send("to@example.com", "must-not-arrive-plain", "x").await.is_err());
}

// ---- no server needed ----

#[test]
fn credentials_are_never_sent_without_tls() {
    let result = SmtpMailer::new(
        "localhost", None, SmtpTls::None, creds("x"), "a@example.com", None,
    );
    assert!(result.is_err());
}

#[test]
fn tls_mode_names_are_strict() {
    assert!(SmtpTls::parse("starttls").is_ok());
    assert!(SmtpTls::parse("tls").is_ok());
    assert!(SmtpTls::parse("none").is_ok());
    assert!(SmtpTls::parse("off").is_err());
    assert!(SmtpTls::parse("").is_err());
}

#[test]
fn a_garbage_ca_file_is_a_config_error() {
    let result = SmtpMailer::new(
        "localhost", None, SmtpTls::StartTls, None, "a@example.com", Some(b"not a pem"),
    );
    assert!(result.is_err());
}
