//! Password reset by e-mail (#40): asking for a link, and using it.
//!
//! Offered when the instance has a mail server (`[smtp]`), a public address
//! (`web.base_url`) and accepts passwords. Asking answers the same to
//! everyone, and at once: the message, if any, is sent aside. Using a link
//! replaces the password, closes the sessions and revokes the API tokens of
//! the account; it opens no session, so the second factors are still asked
//! at the next sign-in.

use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use maud::html;
use serde::Deserialize;

use super::pages::{hash_new_password, ActionResult};
use super::views;
use super::{blocking, AppError, AppState, St};
use crate::auth;
use crate::db::{Database, RESET_TTL_SECS};

/// Whether this instance resets passwords by e-mail
pub fn available(st: &AppState, db: &Database) -> Result<bool, AppError> {
    Ok(st.config.smtp.is_some() && !st.config.web.base_url.trim().is_empty() && crate::settings::password_sign_in(db)?)
}

fn require_available(st: &AppState, db: &Database) -> Result<(), AppError> {
    if available(st, db)? {
        Ok(())
    } else {
        Err(AppError::NotFound)
    }
}

fn ask_page(sent: bool) -> maud::Markup {
    views::auth_notice(
        "Reset your password",
        html! {
            @if sent {
                p.card.notice {
                    "If an account with a password and an e-mail address matches, a message was sent to that address. "
                    "Its link works once, for " (RESET_TTL_SECS / 60) " minutes."
                }
            }
            p.muted { "Reset by e-mail " (views::beta(&crate::beta::PASSWORD_RESET)) }
            form.stack.card method="post" action="/forgot" {
                label { "Username or e-mail address" input type="text" name="account" required autofocus autocomplete="username" maxlength="254"; }
                button type="submit" { "Send me a link" }
            }
            p.muted {
                "No message arrives for an account without an address, a suspended one, or one that signs in through "
                "a single sign-on provider: ask an administrator."
            }
            p { a href="/login" { "Back to the sign-in page" } }
        },
        None,
    )
}

pub async fn forgot_form(State(st): St) -> ActionResult {
    blocking(|| {
        require_available(&st, &st.db()?)?;
        Ok(ask_page(false).into_response())
    })
}

#[derive(Deserialize)]
pub struct ForgotForm {
    #[serde(default)]
    account: String,
}

pub async fn forgot(State(st): St, super::ClientAddr(client): super::ClientAddr, Form(form): Form<ForgotForm>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        require_available(&st, &db)?;
        // One client may only ask so many times, whatever the account
        super::count_start(&st, &client)?;
        let (token, hash) = auth::new_token();
        let target = if form.account.len() <= 254 { db.start_password_reset(&form.account, &hash)? } else { None };
        if let Some(target) = target {
            let config = st.config.clone();
            let link = format!("{}/reset/{token}", config.web.base_url.trim_end_matches('/'));
            let body = format!(
                "Hello {},\n\nA password reset was asked for your Vulnizard account.\n\n{link}\n\n\
                 The link works once, for {} minutes. Using it replaces your password, closes your sessions and \
                 revokes your API tokens.\n\nIf you did not ask for it, ignore this message: nothing changes.\n",
                target.username,
                RESET_TTL_SECS / 60
            );
            // Sent aside: the answer takes the same time whether there is a message or not
            let spawned = std::thread::Builder::new().name("reset-mail".into()).spawn(move || {
                match crate::notify::send_account_mail(&config, &target.email, "Vulnizard: reset your password", &body) {
                    Ok(()) => tracing::info!("password reset link sent to the address of '{}'", target.username),
                    Err(e) => tracing::warn!("password reset link of '{}' not sent: {e:#}", target.username),
                }
            });
            if let Err(e) = spawned {
                tracing::warn!("password reset link not sent: {e}");
            }
        }
        Ok(ask_page(true).into_response())
    })
}

fn new_password_page(token: &str, error: Option<&str>) -> maud::Markup {
    views::auth_notice(
        "Choose a new password",
        html! {
            @if let Some(error) = error { p.error { (error) } }
            form.stack.card method="post" action={ "/reset/" (token) } {
                label { "New password" input type="password" name="password" required autofocus autocomplete="new-password"; }
                label { "Again" input type="password" name="confirm" required autocomplete="new-password"; }
                p.muted { (auth::PASSWORD_RULES) }
                button type="submit" { "Replace my password" }
            }
            p.muted { "Your sessions are closed and your API tokens revoked. Two-step sign-in, if you set it up, is still asked." }
        },
        None,
    )
}

fn expired_page() -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        views::auth_notice(
            "This link no longer works",
            html! {
                p { "A reset link works once, for " (RESET_TTL_SECS / 60) " minutes." }
                p { a.btn href="/forgot" { "Ask for a new one" } " " a href="/login" { "Back to the sign-in page" } }
            },
            None,
        ),
    )
        .into_response()
}

/// A token is what `auth::new_token` makes: anything else is not looked up
fn well_formed(token: &str) -> bool {
    (20..=128).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub async fn reset_form(State(st): St, Path(token): Path<String>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        require_available(&st, &db)?;
        if !well_formed(&token) || db.pending_password_reset(&auth::hash_token(&token))?.is_none() {
            return Ok(expired_page());
        }
        Ok(new_password_page(&token, None).into_response())
    })
}

#[derive(Deserialize)]
pub struct ResetForm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    confirm: String,
}

pub async fn reset(
    State(st): St,
    super::ClientAddr(client): super::ClientAddr,
    Path(token): Path<String>,
    Form(form): Form<ResetForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        require_available(&st, &db)?;
        super::count_start(&st, &client)?;
        let hash = auth::hash_token(&token);
        let Some((_, username)) = (if well_formed(&token) { db.pending_password_reset(&hash)? } else { None }) else {
            return Ok(expired_page());
        };
        let refuse = |why: &str| Ok((StatusCode::BAD_REQUEST, new_password_page(&token, Some(why))).into_response());
        if form.password != form.confirm {
            return refuse("The two passwords differ.");
        }
        if let Err(why) = auth::check_new_password(&form.password, &username) {
            return refuse(&why);
        }
        let password_hash = hash_new_password(&st, &form.password)?;
        if db.finish_password_reset(&hash, &password_hash)?.is_none() {
            return Ok(expired_page());
        }
        Ok(views::auth_notice(
            "Password replaced",
            html! {
                p { "Your password is replaced. Your sessions were closed and your API tokens revoked." }
                p { a.btn href="/login" { "Sign in" } }
            },
            None,
        )
        .into_response())
    })
}
