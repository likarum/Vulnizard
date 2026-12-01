//! Single sign-on with OpenID Connect: authorization code flow with PKCE.
//!
//! ID token validation: issuer, audience, expiry and nonce are always
//! verified, and so is the signature, against the keys the provider
//! publishes (`jwks_uri`). A provider that publishes no keys is trusted for
//! what its token endpoint answers over TLS, authenticated with the client
//! secret, which OpenID Connect Core allows (§3.1.3.7, rule 6); this is why
//! the issuer must be an `https` URL (plain `http` for loopback only).
//!
//! A provider of the GitHub kind has no ID token: it is OAuth 2.0, and the
//! identity is read from its API with the access token just obtained.

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Path, Query, State};
use axum::http::header::{self, HeaderValue};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

use super::pages::{auth_page, start_session_from};
use super::SSO_SESSION_TTL_SECS;
use super::{blocking, AppError, AppState, St};
use crate::auth;
use crate::db::Database;
use crate::db::{Provider, ProviderKind};

/// With `__Host-` (secure contexts) the cookie cannot be planted by a sibling subdomain
const STATE_COOKIE: &str = "vz_oidc";
const SECURE_STATE_COOKIE: &str = "__Host-vz_oidc";
const DISCOVERY_RETRY: Duration = Duration::from_secs(30);
const STATE_TTL_SECS: i64 = 600;

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    /// Where the keys that sign the ID tokens are published
    #[serde(default)]
    jwks_uri: Option<String>,
    /// Where a browser is sent to close its session at the provider
    #[serde(default)]
    end_session_endpoint: Option<String>,
}

/// GitHub publishes no metadata: its endpoints are known. `github.com` has
/// its API on another host; an Enterprise Server has it under `/api/v3`.
fn github_endpoints(issuer: &str) -> Result<Discovery> {
    let base = check_endpoint(issuer)?;
    let root = issuer.trim_end_matches('/');
    let api = if base.host_str() == Some("github.com") { "https://api.github.com".to_string() } else { format!("{root}/api/v3") };
    Ok(Discovery {
        issuer: root.to_string(),
        authorization_endpoint: format!("{root}/login/oauth/authorize"),
        token_endpoint: format!("{root}/login/oauth/access_token"),
        userinfo_endpoint: Some(format!("{api}/user")),
        jwks_uri: None,
        end_session_endpoint: None,
    })
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("vulnizard/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// `https` everywhere, `http` only towards the local machine
fn check_endpoint(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw).with_context(|| format!("invalid URL: {raw}"))?;
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => bail!("OIDC endpoints must use https: {raw}"),
    }
}

fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Provider metadata, fetched once and cached
/// Every provider a user may sign in with: the one of the configuration
/// file, then those declared in the administration UI.
pub fn enabled_providers(st: &AppState, db: &Database) -> Result<Vec<Provider>> {
    let mut providers: Vec<Provider> = st.config.oidc.iter().map(Provider::from_config).collect();
    providers.extend(db.list_sso_providers()?.into_iter().filter(|p| p.enabled));
    Ok(providers)
}

fn find_provider(st: &AppState, slug: &str) -> Result<Option<Provider>, AppError> {
    blocking(|| {
        let db = st.db()?;
        Ok(enabled_providers(st, &db)?.into_iter().find(|p| p.slug == slug))
    })
}

/// Provider metadata, fetched once per provider and cached
async fn discovery(st: &AppState, provider: &Provider) -> Result<Discovery> {
    if provider.kind == ProviderKind::GitHub {
        return github_endpoints(&provider.issuer);
    }
    // The issuer is part of the key: editing a provider never reuses stale metadata
    let key = format!("{} {}", provider.slug, provider.issuer);
    if let Some(cached) = st.oidc_discovery.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(cached.clone());
    }
    // A provider that is down is not hammered by every login attempt
    if let Some(until) = st.oidc_retry_after.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        if std::time::Instant::now() < *until {
            bail!("provider metadata unavailable (retrying shortly)");
        }
    }
    let fetched = fetch_discovery(&provider.issuer).await;
    if fetched.is_err() {
        st.oidc_retry_after
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), std::time::Instant::now() + DISCOVERY_RETRY);
    }
    let doc = fetched?;
    st.oidc_discovery.lock().unwrap_or_else(|e| e.into_inner()).insert(key, doc.clone());
    Ok(doc)
}

/// Checks that an issuer URL is acceptable (used when a provider is saved)
pub fn check_issuer(issuer: &str) -> Result<()> {
    check_endpoint(issuer).map(|_| ())
}

async fn fetch_discovery(configured_issuer: &str) -> Result<Discovery> {
    let issuer = check_endpoint(configured_issuer)?;
    let url = format!("{}/.well-known/openid-configuration", issuer.as_str().trim_end_matches('/'));
    let doc: Discovery = http_client()?
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| anyhow!("cannot fetch the provider metadata: {}", e.without_url()))?
        .json()
        .await
        .context("invalid provider metadata")?;
    if !same_issuer(&doc.issuer, configured_issuer) {
        bail!("provider metadata issuer does not match the configured issuer");
    }
    check_endpoint(&doc.authorization_endpoint)?;
    if let Some(end_session) = &doc.end_session_endpoint {
        check_endpoint(end_session)?;
    }
    // Endpoints the server itself calls: a self-hosted provider may live on a
    // private network, but its metadata cannot point the server at another
    // internal host.
    for endpoint in std::iter::once(&doc.token_endpoint).chain(doc.userinfo_endpoint.iter()).chain(doc.jwks_uri.iter()) {
        let url = check_endpoint(endpoint)?;
        let same_host = url.host_str() == issuer.host_str();
        if !same_host {
            let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_string();
            let port = url.port_or_known_default().unwrap_or(443);
            let internal = tokio::task::spawn_blocking(move || crate::notify::resolves_to_internal(&host, port))
                .await
                .unwrap_or(true);
            if internal {
                bail!("provider metadata points to an internal host other than the issuer");
            }
        }
    }
    Ok(doc)
}

/// Redirect URI to register at the provider
pub fn redirect_uri(st: &AppState, slug: &str) -> String {
    format!(
        "{}/auth/oidc/{}/callback",
        st.config.web.base_url.trim_end_matches('/'),
        slug
    )
}

fn state_cookie_name(st: &AppState) -> &'static str {
    if st.secure_cookies() {
        SECURE_STATE_COOKIE
    } else {
        STATE_COOKIE
    }
}

fn state_cookie(st: &AppState, value: &str, max_age: i64) -> String {
    format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
        state_cookie_name(st),
        if st.secure_cookies() { "; Secure" } else { "" }
    )
}

/// (slug, label) of the providers shown on the login page
pub fn login_buttons(st: &AppState) -> Vec<(String, String)> {
    blocking(|| {
        st.db()
            .ok()
            .and_then(|db| enabled_providers(st, &db).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.slug, p.name))
            .collect()
    })
}

fn login_error(st: &AppState, message: &str) -> Response {
    let mut resp = (
        StatusCode::BAD_REQUEST,
        auth_page("Log in", Some(message), false, false, &login_buttons(st), super::mfa::passkeys_available(st)),
    )
        .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&state_cookie(st, "", 0)) {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

/// Starts the login: redirects the browser to the identity provider
pub async fn login(
    State(st): St,
    super::ClientAddr(client): super::ClientAddr,
    Path(slug): Path<String>,
) -> Result<Response, AppError> {
    let Some(provider) = find_provider(&st, &slug)? else {
        return Err(AppError::NotFound);
    };
    super::count_start(&st, &client)?;
    let config = &provider;
    let doc = match discovery(&st, config).await {
        Ok(doc) => doc,
        Err(e) => {
            tracing::warn!("SSO unavailable: {e:#}");
            return Ok(login_error(&st, "Single sign-on is unavailable, try again later."));
        }
    };

    let (state, state_hash) = auth::new_token();
    let (nonce, _) = auth::new_token();
    let (verifier, _) = auth::new_token();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let saved = blocking(|| -> Result<()> {
        Database::connect(&st.db_path)?.save_oidc_state(&provider.slug, &state_hash, &verifier, &nonce, STATE_TTL_SECS)
    });
    if let Err(e) = saved {
        tracing::warn!("SSO login not started: {e:#}");
        return Ok(login_error(&st, "Single sign-on is busy, try again in a moment."));
    }

    let mut url = url::Url::parse(&doc.authorization_endpoint).map_err(|e| AppError::Internal(e.into()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &redirect_uri(&st, &provider.slug))
        .append_pair("scope", &config.scopes)
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    Ok((
        [(header::SET_COOKIE, state_cookie(&st, &state, STATE_TTL_SECS))],
        Redirect::to(url.as_str()),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn cookie_value(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// Identity asserted by the provider
struct Identity {
    /// Storage key: issuer + subject
    key: String,
    subject: String,
    /// The provider vouches for the email address
    email_verified: bool,
    username: Option<String>,
    email: Option<String>,
    groups: Vec<String>,
    /// The ID token, when the provider gives one: asked back at sign-out
    id_token: Option<String>,
}

/// The provider did not say the sign-in was made with two factors, and the
/// provider is set to require it
#[derive(Debug)]
struct NoSecondFactor;

impl std::fmt::Display for NoSecondFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the provider did not assert a two-factor sign-in")
    }
}

impl std::error::Error for NoSecondFactor {}

/// Whether the claims of an ID token say two factors were used: `amr` holds
/// "mfa" (RFC 8176), or `acr` is one of the values the administrator listed
/// for this provider. Only the ID token counts: it is what was signed.
fn asserts_two_factors(claims: &Value, accepted_acr: &[String]) -> bool {
    let amr = claims.get("amr").and_then(Value::as_array).is_some_and(|methods| methods.iter().any(|m| m.as_str() == Some("mfa")));
    let acr = claims.get("acr").and_then(Value::as_str).is_some_and(|acr| accepted_acr.iter().any(|accepted| accepted == acr));
    amr || acr
}

fn b64url(part: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).context("malformed base64")
}

/// Checks the signature of a token against the published keys. The key is
/// the one the header names (`kid`); without a name, any key of the right
/// type that verifies. Symmetric algorithms and "none" are refused: the
/// keys of a provider are public.
fn verify_signature(token: &str, jwks: &Value) -> Result<()> {
    use ring::signature;

    let mut parts = token.split('.');
    let (Some(head), Some(body), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        bail!("malformed ID token");
    };
    let header: Value = serde_json::from_slice(&b64url(head)?).context("malformed ID token header")?;
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default();
    let kid = header.get("kid").and_then(Value::as_str);
    let message = &token.as_bytes()[..head.len() + 1 + body.len()];
    let sig = b64url(sig)?;
    let wanted = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => "RSA",
        "ES256" | "ES384" => "EC",
        other => bail!("ID token signed with an algorithm that is not accepted: {other:?}"),
    };
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or_else(|| anyhow!("the provider publishes no keys"))?;
    let field = |key: &Value, name: &str| key.get(name).and_then(Value::as_str).map(String::from);
    let mut tried = 0;
    for key in keys {
        if field(key, "kty").as_deref() != Some(wanted) || field(key, "use").is_some_and(|u| u != "sig") {
            continue;
        }
        if let (Some(kid), Some(key_id)) = (kid, field(key, "kid")) {
            if kid != key_id {
                continue;
            }
        }
        tried += 1;
        let verified = if wanted == "RSA" {
            let (Some(n), Some(e)) = (field(key, "n"), field(key, "e")) else { continue };
            let (Ok(n), Ok(e)) = (b64url(&n), b64url(&e)) else { continue };
            let params: &signature::RsaParameters = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                _ => &signature::RSA_PSS_2048_8192_SHA512,
            };
            signature::RsaPublicKeyComponents { n, e }.verify(params, message, &sig).is_ok()
        } else {
            let (curve, params): (&str, &'static dyn signature::VerificationAlgorithm) = match alg {
                "ES256" => ("P-256", &signature::ECDSA_P256_SHA256_FIXED),
                _ => ("P-384", &signature::ECDSA_P384_SHA384_FIXED),
            };
            if field(key, "crv").as_deref() != Some(curve) {
                continue;
            }
            let (Some(x), Some(y)) = (field(key, "x"), field(key, "y")) else { continue };
            let (Ok(x), Ok(y)) = (b64url(&x), b64url(&y)) else { continue };
            let point: Vec<u8> = std::iter::once(4u8).chain(x).chain(y).collect();
            signature::UnparsedPublicKey::new(params, point).verify(message, &sig).is_ok()
        };
        if verified {
            return Ok(());
        }
    }
    if tried == 0 {
        bail!("no published key matches the one that signed the ID token");
    }
    bail!("ID token signature mismatch")
}

/// The keys of a provider. Read at each sign-in: keys rotate, and a sign-in
/// already asks the provider twice.
async fn fetch_keys(client: &reqwest::Client, jwks_uri: &str) -> Result<Value> {
    client
        .get(jwks_uri)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| anyhow!("cannot fetch the keys of the provider: {}", e.without_url()))?
        .json()
        .await
        .context("invalid key set")
}

fn claim_str(claims: &Value, key: &str) -> Option<String> {
    claims.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// Decodes and validates the ID token claims (see the module documentation)
fn validate_id_token(id_token: &str, issuer: &str, client_id: &str, nonce: &str) -> Result<Value> {
    let payload = id_token.split('.').nth(1).ok_or_else(|| anyhow!("malformed ID token"))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("malformed ID token")?;
    let claims: Value = serde_json::from_slice(&bytes).context("malformed ID token")?;

    if !claim_str(&claims, "iss").is_some_and(|iss| same_issuer(&iss, issuer)) {
        bail!("ID token issuer mismatch");
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(list)) => {
            list.iter().any(|a| a.as_str() == Some(client_id))
                // Several audiences: the authorized party must be us
                && (list.len() == 1 || claims.get("azp").and_then(Value::as_str) == Some(client_id))
        }
        _ => false,
    };
    if !audience_ok {
        bail!("ID token audience mismatch");
    }
    let now = chrono::Utc::now().timestamp();
    if !claims.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp > now - 60) {
        bail!("ID token expired");
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        bail!("ID token nonce mismatch");
    }
    if claim_str(&claims, "sub").is_none() {
        bail!("ID token has no subject");
    }
    Ok(claims)
}

async fn fetch_identity(
    st: &AppState,
    config: &Provider,
    code: &str,
    verifier: &str,
    nonce: &str,
) -> Result<Identity> {
    let doc = discovery(st, config).await?;
    let client = http_client()?;
    let tokens: Value = client
        .post(&doc.token_endpoint)
        // GitHub answers a form unless it is asked for JSON
        .header(header::ACCEPT, "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect_uri(st, &config.slug)),
            ("client_id", &config.client_id),
            ("client_secret", &config.client_secret),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| anyhow!("token request failed: {}", e.without_url()))?
        .json()
        .await
        .context("invalid token response")?;

    if config.kind == ProviderKind::GitHub {
        let access_token = tokens.get("access_token").and_then(Value::as_str).ok_or_else(|| anyhow!("no access token"))?;
        return github_identity(&client, config, &doc, access_token).await;
    }

    let id_token = tokens.get("id_token").and_then(Value::as_str).ok_or_else(|| anyhow!("no ID token"))?;
    match &doc.jwks_uri {
        Some(jwks_uri) => verify_signature(id_token, &fetch_keys(&client, jwks_uri).await?)?,
        None => tracing::warn!("SSO provider '{}' publishes no keys: its ID token is trusted for the channel it came by", config.slug),
    }
    let mut claims = validate_id_token(id_token, &doc.issuer, &config.client_id, nonce)?;
    if config.require_mfa && !asserts_two_factors(&claims, &config.mfa_acr) {
        return Err(NoSecondFactor.into());
    }
    let subject = claim_str(&claims, "sub").ok_or_else(|| anyhow!("no subject"))?;

    // UserInfo completes the claims; its subject must match the ID token
    if let (Some(endpoint), Some(access_token)) =
        (&doc.userinfo_endpoint, tokens.get("access_token").and_then(Value::as_str))
    {
        let userinfo: Value = client
            .get(endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| anyhow!("userinfo request failed: {}", e.without_url()))?
            .json()
            .await
            .context("invalid userinfo response")?;
        if claim_str(&userinfo, "sub").as_deref() != Some(subject.as_str()) {
            bail!("userinfo subject mismatch");
        }
        if let (Some(target), Some(source)) = (claims.as_object_mut(), userinfo.as_object()) {
            for (key, value) in source {
                target.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }

    Ok(Identity {
        // Accounts are bound to the issuer and the subject together
        key: format!("{} {}", doc.issuer.trim_end_matches('/'), subject),
        email_verified: match claims.get("email_verified") {
            Some(Value::Bool(verified)) => *verified,
            Some(Value::String(verified)) => verified == "true",
            _ => false,
        },
        username: claim_str(&claims, "preferred_username"),
        email: claim_str(&claims, "email"),
        groups: claims
            .get("groups")
            .and_then(Value::as_array)
            .map(|g| g.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        subject,
        id_token: Some(id_token.to_string()),
    })
}

/// The identity of a GitHub account, read from the API with its access
/// token: its numeric id (a login can be renamed and taken by another), its
/// login, its primary verified address, and the organizations it shows as
/// groups (those the token may list).
async fn github_identity(client: &reqwest::Client, config: &Provider, doc: &Discovery, access_token: &str) -> Result<Identity> {
    let user_url = doc.userinfo_endpoint.as_deref().ok_or_else(|| anyhow!("no user endpoint"))?;
    let read = |url: String| async move {
        client
            .get(url)
            .bearer_auth(access_token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| anyhow!("request to the provider failed: {}", e.without_url()))?
            .json::<Value>()
            .await
            .context("invalid answer of the provider")
    };
    let user = read(user_url.to_string()).await?;
    let id = user.get("id").and_then(Value::as_i64).ok_or_else(|| anyhow!("the provider gave no account id"))?;
    if config.require_mfa && user.get("two_factor_authentication").and_then(Value::as_bool) != Some(true) {
        return Err(NoSecondFactor.into());
    }
    // The address shown on a profile is not verified: only the list of addresses says so
    let email = match read(format!("{user_url}/emails")).await {
        Ok(Value::Array(addresses)) => addresses
            .iter()
            .find(|a| a.get("primary").and_then(Value::as_bool) == Some(true) && a.get("verified").and_then(Value::as_bool) == Some(true))
            .and_then(|a| claim_str(a, "email")),
        _ => None,
    };
    let groups = match read(format!("{user_url}/orgs")).await {
        Ok(Value::Array(orgs)) => orgs.iter().filter_map(|o| claim_str(o, "login")).collect(),
        _ => Vec::new(),
    };
    Ok(Identity {
        key: format!("{} {id}", doc.issuer.trim_end_matches('/')),
        subject: id.to_string(),
        email_verified: email.is_some(),
        username: claim_str(&user, "login"),
        email,
        groups,
        id_token: None,
    })
}

/// Where the browser of a session opened through a provider goes to close
/// its session there too, when the provider publishes such a place. The ID
/// token names the session to close; the provider then sends the browser
/// back to the sign-in page.
pub async fn end_session_url(st: &AppState, slug: &str, id_token: Option<&str>) -> Option<String> {
    let provider = find_provider(st, slug).ok()??;
    let doc = discovery(st, &provider).await.ok()?;
    let mut url = url::Url::parse(doc.end_session_endpoint.as_deref()?).ok()?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", &provider.client_id);
        query.append_pair("post_logout_redirect_uri", &format!("{}/login", st.config.web.base_url.trim_end_matches('/')));
        if let Some(id_token) = id_token {
            query.append_pair("id_token_hint", id_token);
        }
    }
    Some(url.into())
}

/// Local username derived from the provider's claims
fn local_username(identity: &Identity) -> String {
    // An unverified email is not an identity: it is never used to name the account
    let source = identity
        .username
        .clone()
        .or_else(|| {
            identity
                .email
                .as_deref()
                .filter(|_| identity.email_verified)
                .and_then(|e| e.split('@').next())
                .map(String::from)
        })
        .unwrap_or_default();
    let slug: String = source
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .take(32)
        .collect();
    let slug = slug.trim_matches(|c| c == '-' || c == '.').to_string();
    if auth::valid_slug(&slug, 3, 32) && !auth::is_reserved_username(&slug) {
        slug
    } else {
        format!("user-{}", &auth::hash_token(&identity.subject)[..8])
    }
}

/// Finds, links or creates the local account of an identity
/// Domain restriction: with allowed domains, only a verified email of one of
/// them may sign in (indispensable for public providers such as Google).
fn domain_allowed(provider: &Provider, identity: &Identity) -> bool {
    if provider.allowed_domains.is_empty() {
        return true;
    }
    identity.email_verified
        && identity
            .email
            .as_deref()
            .and_then(|e| e.rsplit_once('@'))
            .is_some_and(|(_, domain)| provider.allowed_domains.iter().any(|d| d.eq_ignore_ascii_case(domain)))
}

fn resolve_account(st: &AppState, config: &Provider, identity: &Identity) -> Result<crate::db::Account, String> {
    use crate::db::Scope;

    if !domain_allowed(config, identity) {
        return Err("Your email address is not allowed to sign in with this provider.".into());
    }
    let internal = |e: anyhow::Error| {
        tracing::error!("SSO account resolution failed: {e:#}");
        "Internal error during sign-in.".to_string()
    };
    let db = st.db().map_err(|_| "Internal error during sign-in.".to_string())?;
    // Only an instance provider can make administrators
    let is_admin = config
        .admin_group
        .as_ref()
        .filter(|_| config.scope == Scope::Instance)
        .map(|group| identity.groups.iter().any(|g| g == group));
    let username = local_username(identity);
    let exact_name = identity.username.as_deref().filter(|u| auth::valid_slug(u, 3, 32));

    let mut found = db.find_oidc_account(&identity.key).map_err(internal)?;
    // An account provisioned by SCIM for this very scope, under exactly this
    // name, is the same person: the provider vouches for it
    // Never through a public provider, where anybody chooses their name
    if found.is_none() && !super::admin::is_public_issuer(&config.issuer) {
        // Names the provider vouches for: its username, and its verified email
        let mut names: Vec<&str> = identity.username.as_deref().into_iter().collect();
        if identity.email_verified {
            names.extend(identity.email.as_deref());
        }
        if let Some(id) = db.find_provisioned_account(config.scope, &names).map_err(internal)? {
            // A disabled account is refused before anything is written about it
            let disabled: bool = db
                .conn()
                .query_row("SELECT disabled FROM users WHERE id = ?1", [id], |r| r.get(0))
                .map_err(|e| internal(e.into()))?;
            if disabled {
                return Err("This account is disabled.".into());
            }
            db.set_oidc_subject(id, &identity.key).map_err(internal)?;
            found = db.find_oidc_account(&identity.key).map_err(internal)?;
        }
    }
    if found.is_none() && config.link_existing_accounts {
        // Only an exact `preferred_username` links: no email fallback, no rewriting
        if let Some(exact) = exact_name {
            found = db.link_oidc_account(exact, &identity.key, config.scope).map_err(internal)?;
        }
    }
    let account = match found {
        Some((_, true)) => return Err("This account is disabled.".into()),
        Some((account, false)) => {
            // An account can only use the providers of where it belongs
            let origin = db.user_origin(account.id).map_err(internal)?;
            if !db.scope_contains(config.scope, origin).map_err(internal)? {
                return Err("This account cannot sign in with this provider.".into());
            }
            account
        }
        None if config.auto_create => {
            // The account belongs to what the provider belongs to
            match db.create_oidc_account(&username, identity.email.as_deref(), &identity.key, is_admin.unwrap_or(false), config.scope) {
                Ok(id) => {
                    db.get_account(id).map_err(internal)?.ok_or("Internal error during sign-in.")?
                }
                Err(e) if e.to_string() == "Username already taken" => {
                    return Err(format!(
                        "A local account named “{username}” already exists and is not linked to your identity. Ask an administrator."
                    ))
                }
                Err(e) => return Err(internal(e)),
            }
        }
        None => return Err("No account exists for your identity. Ask an administrator.".into()),
    };
    // Only an account of the instance can be an administrator
    let instance_account = db.user_origin(account.id).map_err(internal)? == Scope::Instance;
    if let Some(is_admin) = is_admin.filter(|_| instance_account) {
        db.sync_admin_flag(account.id, is_admin).map_err(internal)?;
    }
    // Default role of the provider, where it belongs, if the account has no right there yet
    if let Some(role) = config.default_role.as_deref().and_then(crate::rbac::Grant::parse) {
        let grant = || -> anyhow::Result<()> {
            if !db.may_hold_right(account.id, config.scope)? {
                return Ok(());
            }
            match config.scope {
                Scope::Instance => {
                    // A right held through a provisioned group is a right: the default is for
                    // an account that holds nothing
                    if db.user_assignments(account.id)?.is_empty() && !db.holds_group_right(account.id)? {
                        db.set_instance_grant(account.id, Some(role))?;
                    }
                }
                Scope::Organization(org) => {
                    // Any role held there, executive included, stands: the default never replaces
                    // it. A role recorded there counts even while the account cannot use it (an
                    // organization requiring a second factor it has not set up hides it).
                    if db.org_role(account.id, org)?.is_none() && !db.is_direct_member(account.id, config.scope)? {
                        db.set_org_member(org, account.id, role)?;
                    }
                }
                Scope::Project(project) => {
                    if db.project_role(account.id, project)?.is_none() && !db.is_direct_member(account.id, config.scope)? {
                        db.set_project_member(project, account.id, role)?;
                    }
                }
            }
            Ok(())
        };
        grant().map_err(internal)?;
    }
    Ok(account)
}

/// Return from the identity provider
pub async fn callback(
    State(st): St,
    Path(slug): Path<String>,
    Query(q): Query<CallbackQuery>,
    parts: Parts,
) -> Result<Response, AppError> {
    let Some(provider) = find_provider(&st, &slug)? else {
        return Err(AppError::NotFound);
    };
    let config = &provider;
    if q.error.is_some() {
        return Ok(login_error(&st, "Sign-in was refused by the identity provider."));
    }
    let (Some(code), Some(state)) = (q.code.as_deref(), q.state.as_deref()) else {
        return Ok(login_error(&st, "Invalid sign-in response."));
    };
    // The state must be the one this browser started with (login CSRF)
    if cookie_value(&parts, state_cookie_name(&st)).as_deref() != Some(state) {
        return Ok(login_error(&st, "Sign-in session expired, try again."));
    }
    let pending = blocking(|| st.db()?.take_oidc_state(&provider.slug, &auth::hash_token(state)).map_err(AppError::from))?;
    let Some((verifier, nonce)) = pending else {
        return Ok(login_error(&st, "Sign-in session expired, try again."));
    };

    let identity = match fetch_identity(&st, config, code, &verifier, &nonce).await {
        Ok(identity) => identity,
        Err(e) if e.is::<NoSecondFactor>() => {
            tracing::warn!("SSO sign-in refused: provider '{}' did not assert a two-factor sign-in", config.slug);
            return Ok(login_error(
                &st,
                "This provider did not confirm that you signed in with two factors, which is required here.",
            ));
        }
        Err(e) => {
            tracing::warn!("SSO sign-in failed: {e:#}");
            return Ok(login_error(&st, "Sign-in failed at the identity provider."));
        }
    };

    blocking(|| {
        let account = match resolve_account(&st, config, &identity) {
            Ok(account) => account,
            Err(message) => return Ok(login_error(&st, &message)),
        };
        let mut resp =
            start_session_from(&st, &st.db()?, account.id, SSO_SESSION_TTL_SECS, &config.slug, identity.id_token.as_deref())?;
        if let Ok(cookie) = HeaderValue::from_str(&state_cookie(&st, "", 0)) {
            resp.headers_mut().append(header::SET_COOKIE, cookie);
        }
        Ok(resp)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: Value) -> String {
        let enc = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.sig", enc(&serde_json::json!({ "alg": "RS256" })), enc(&claims))
    }

    fn claims() -> Value {
        serde_json::json!({
            "iss": "https://id.example.org", "aud": "vulnizard", "sub": "u1",
            "nonce": "n1", "exp": chrono::Utc::now().timestamp() + 300,
        })
    }

    fn check(c: Value) -> Result<Value> {
        validate_id_token(&token(c), "https://id.example.org/", "vulnizard", "n1")
    }

    /// A token signed RS256 by a key made for this test (`openssl genrsa`), and that key
    const RSA_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InIxIn0.eyJzdWIiOiJ4In0.iQAhdZv6YzCOknYMFu9lBg3YvsG50fBfJcc98YjvDPzgiO7LuVbL3Ivc3PaUhwplotoO-XaO9mERqc0tC146CdlLSGRhS8fy-JVmOPpz6MRyqijhEEVcgF1Q1rNhjjcuQn-VJyHZDJzOkhZfJMNzqLk66QqJGxsU-MMctFwEIqftE5Jky1-RYQfuh7o8F_NVn5yIDPFA88EHm_KQYoC0ZrWqHczK3objp0U-jFZG2PeT_HfDTXtKOoslxv-TE_uIptcwBAizSnr15qu_vT3KTRIXPbUHd_MTLDZZAWese-4rUPbG6WPiUH29RqVlHxHMD8EPhkFqbIqPdFsNAhJj3g";
    const RSA_MODULUS: &str = "u7yG8jzRyOftIPJcW7RiJaEsQFTMWFaWjxlnsmQ0V-wHhundvD4ReS6oggfCifc3VvNDjJArhiZV_Bd5EWvOYzLo517hMYxWo-FbQC1a2dnWqUnID4a9W76TB_p7k3gNNI0fQV9f1klfGMNGLT0IFzJxjQBh7v418m8D-fa4o8nvE6zV7rrzJ3mCku927rr8gxys913TTDVF8B8IRHNkb2RANO2DMf0daxImRrzDVrIrflZHKIJN8BOpPoA7ptAOHtFSqupmvP_9z4LAhhlF7UY0kAyFIyQS1B3U6Jz50j9A463-IqWhKFRS1sNKB4Q6pSD4wn27_Km41ejaFTVfNw";

    #[test]
    fn the_signature_is_checked_against_the_published_keys() {
        let key = |kid: &str| serde_json::json!({ "kty": "RSA", "use": "sig", "kid": kid, "n": RSA_MODULUS, "e": "AQAB" });
        let keys = |list: Vec<Value>| serde_json::json!({ "keys": list });
        assert!(verify_signature(RSA_TOKEN, &keys(vec![key("r1")])).is_ok());
        // The key is found among others, and without a name on the key
        let mut unnamed = key("r1");
        unnamed.as_object_mut().unwrap().remove("kid");
        assert!(verify_signature(RSA_TOKEN, &keys(vec![serde_json::json!({ "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA" }), unnamed])).is_ok());

        // Another name, an encryption key, no key at all
        let refused = |jwks: Value| verify_signature(RSA_TOKEN, &jwks).unwrap_err().to_string();
        assert!(refused(keys(vec![key("r2")])).contains("no published key"));
        let mut encryption = key("r1");
        encryption["use"] = "enc".into();
        assert!(refused(keys(vec![encryption])).contains("no published key"));
        assert!(refused(serde_json::json!({})).contains("publishes no keys"));

        // What was signed is the header and the claims: changing either breaks it
        let (head, rest) = RSA_TOKEN.split_once('.').unwrap();
        let (_, sig) = rest.split_once('.').unwrap();
        let enc = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        let other_claims = format!("{head}.{}.{sig}", enc(serde_json::json!({ "sub": "admin" })));
        assert!(verify_signature(&other_claims, &keys(vec![key("r1")])).unwrap_err().to_string().contains("signature mismatch"));

        // No signature, a shared secret, a truncated token: never accepted
        for alg in ["none", "HS256", ""] {
            let unsigned = format!("{}.{}.{sig}", enc(serde_json::json!({ "alg": alg, "kid": "r1" })), enc(serde_json::json!({ "sub": "x" })));
            assert!(verify_signature(&unsigned, &keys(vec![key("r1")])).unwrap_err().to_string().contains("not accepted"), "{alg}");
        }
        assert!(verify_signature("a.b", &keys(vec![key("r1")])).is_err());
        assert!(verify_signature("a.b.c.d", &keys(vec![key("r1")])).is_err());
    }

    #[test]
    fn two_factors_are_read_from_amr_or_an_accepted_acr() {
        let accepted = vec!["urn:example:mfa".to_string()];
        assert!(asserts_two_factors(&serde_json::json!({ "amr": ["pwd", "mfa"] }), &[]));
        assert!(asserts_two_factors(&serde_json::json!({ "acr": "urn:example:mfa" }), &accepted));
        assert!(!asserts_two_factors(&serde_json::json!({ "amr": ["pwd"] }), &accepted));
        assert!(!asserts_two_factors(&serde_json::json!({ "acr": "urn:example:mfa" }), &[]));
        assert!(!asserts_two_factors(&serde_json::json!({ "amr": "mfa", "acr": 2 }), &accepted));
        assert!(!asserts_two_factors(&serde_json::json!({}), &accepted));
    }

    #[test]
    fn github_endpoints_follow_the_host() {
        let public = github_endpoints("https://github.com/").unwrap();
        assert_eq!(public.authorization_endpoint, "https://github.com/login/oauth/authorize");
        assert_eq!(public.token_endpoint, "https://github.com/login/oauth/access_token");
        assert_eq!(public.userinfo_endpoint.as_deref(), Some("https://api.github.com/user"));
        let server = github_endpoints("https://ghe.example.org").unwrap();
        assert_eq!(server.userinfo_endpoint.as_deref(), Some("https://ghe.example.org/api/v3/user"));
        assert!(github_endpoints("http://ghe.example.org").is_err());
    }

    #[test]
    fn id_token_claims_are_validated() {
        assert!(check(claims()).is_ok());
        for (key, bad) in [
            ("iss", serde_json::json!("https://evil.example.org")),
            ("aud", serde_json::json!("other-client")),
            ("aud", serde_json::json!(["vulnizard", "other"])), // no azp
            ("nonce", serde_json::json!("replayed")),
            ("exp", serde_json::json!(chrono::Utc::now().timestamp() - 3600)),
            ("sub", serde_json::json!("")),
        ] {
            let mut c = claims();
            c[key] = bad;
            assert!(check(c).is_err(), "{key} should be rejected");
        }
        let mut multi = claims();
        multi["aud"] = serde_json::json!(["vulnizard", "other"]);
        multi["azp"] = serde_json::json!("vulnizard");
        assert!(check(multi).is_ok());
        assert!(validate_id_token("garbage", "https://id.example.org", "vulnizard", "n1").is_err());
    }

    #[test]
    fn endpoints_require_https_except_loopback() {
        assert!(check_endpoint("https://id.example.org/authorize").is_ok());
        assert!(check_endpoint("http://127.0.0.1:9000/token").is_ok());
        assert!(check_endpoint("http://localhost:9000/token").is_ok());
        assert!(check_endpoint("http://id.example.org/token").is_err());
        assert!(check_endpoint("http://localhost.evil.example/token").is_err());
        assert!(check_endpoint("ftp://id.example.org/").is_err());
    }

    #[test]
    fn usernames_are_derived_safely() {
        let id = |username: Option<&str>, email: Option<&str>| Identity {
            key: "https://id.example.org subject-1".into(),
            subject: "subject-1".into(),
            email_verified: true,
            username: username.map(String::from),
            email: email.map(String::from),
            groups: vec![],
            id_token: None,
        };
        assert_eq!(local_username(&id(Some("Mehdi B"), None)), "mehdi-b");
        assert_eq!(local_username(&id(None, Some("jane.doe@example.org"))), "jane.doe");
        assert_eq!(local_username(&id(Some("../x"), None)), "user-".to_string() + &auth::hash_token("subject-1")[..8]);
        assert!(local_username(&id(None, None)).starts_with("user-"));
        // Names of automatic actors of the audit trail are never given to an account
        assert!(local_username(&id(Some("System"), None)).starts_with("user-"));
        // An unverified email never names the account
        let mut unverified = id(None, Some("root@example.org"));
        unverified.email_verified = false;
        assert!(local_username(&unverified).starts_with("user-"));
    }

    #[test]
    fn domain_restriction_needs_a_verified_email() {
        let provider = |domains: &[&str]| Provider {
            slug: "p".into(),
            name: "P".into(),
            issuer: "https://id.example.org".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            scopes: "openid".into(),
            auto_create: true,
            link_existing_accounts: false,
            admin_group: None,
            allowed_domains: domains.iter().map(|d| d.to_string()).collect(),
            enabled: true,
            from_config: false,
            scope: crate::db::Scope::Instance,
            scope_label: String::new(),
            default_role: None,
            kind: ProviderKind::Oidc,
            require_mfa: false,
            mfa_acr: vec![],
        };
        let id = |email: Option<&str>, verified: bool| Identity {
            key: "k".into(),
            subject: "s".into(),
            email_verified: verified,
            username: None,
            email: email.map(String::from),
            groups: vec![],
            id_token: None,
        };
        let corp = provider(&["corp.example"]);
        assert!(domain_allowed(&corp, &id(Some("a@Corp.Example"), true)));
        assert!(!domain_allowed(&corp, &id(Some("a@corp.example"), false)));
        assert!(!domain_allowed(&corp, &id(Some("a@gmail.com"), true)));
        assert!(!domain_allowed(&corp, &id(Some("a@corp.example@gmail.com"), true)));
        assert!(!domain_allowed(&corp, &id(Some("a@evilcorp.example"), true)));
        assert!(!domain_allowed(&corp, &id(None, true)));
        assert!(domain_allowed(&provider(&[]), &id(None, false)));
    }
}
