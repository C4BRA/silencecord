use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use silence_protocol::{DiscordGuildInfo, DiscordProfile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{NetError, Result};

pub const DEFAULT_OAUTH_PORT: u16 = 48123;
pub const DEFAULT_DISCORD_CLIENT_ID: Option<&str> = option_env!("SILENCECORD_DEFAULT_CLIENT_ID");
pub const DEFAULT_LEDGER_ADDR: Option<&str> = option_env!("SILENCECORD_DEFAULT_LEDGER_ADDR");
pub const DEFAULT_OFFICIAL_SERVER_INVITE: Option<&str> = option_env!("SILENCECORD_OFFICIAL_INVITE");

const DISCORD_AUTHORIZE_URL: &str = "https://discord.com/oauth2/authorize";
const DISCORD_TOKEN_URL: &str = "https://discord.com/api/v10/oauth2/token";
const DISCORD_ME_URL: &str = "https://discord.com/api/v10/users/@me";
const DISCORD_GUILDS_URL: &str = "https://discord.com/api/v10/users/@me/guilds";

/// Configurable OAuth2 endpoints (defaults to official Discord API; overridable in local QA
/// tests so dummy Discord accounts exercise the full PKCE S256 authorization flow).
#[derive(Clone, Debug)]
pub struct OAuthEndpoints {
    pub authorize_url: String,
    pub token_url: String,
    pub me_url: String,
    pub guilds_url: String,
}

impl OAuthEndpoints {
    pub fn discord_official() -> Self {
        Self {
            authorize_url: DISCORD_AUTHORIZE_URL.to_string(),
            token_url: DISCORD_TOKEN_URL.to_string(),
            me_url: DISCORD_ME_URL.to_string(),
            guilds_url: DISCORD_GUILDS_URL.to_string(),
        }
    }
}

impl Default for OAuthEndpoints {
    fn default() -> Self {
        Self::discord_official()
    }
}

#[derive(Clone, Debug)]
pub struct OAuthLoginResult {
    pub profile: DiscordProfile,
    /// Short-lived OAuth2 access token kept ONLY in memory long enough to register with the
    /// ledger bot, then immediately cleared. Never written to disk or logged.
    pub access_token: String,
    pub guilds: Vec<DiscordGuildInfo>,
}

#[derive(Clone, Debug)]
pub struct OAuthSession {
    pub authorize_url: String,
    pub code_verifier: String,
    pub state: String,
    pub redirect_uri: String,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct DiscordMeResponse {
    id: String,
    username: String,
    global_name: Option<String>,
    avatar: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscordGuildResponse {
    id: String,
    name: String,
    icon: Option<String>,
}

/// Builds an official Discord OAuth2 Authorization Code + PKCE (S256) session
/// requesting ONLY the minimal `identify guilds` scopes (never user tokens, never message access).
pub fn build_auth_session(client_id: &str, port: u16) -> Result<OAuthSession> {
    build_auth_session_with_endpoints(client_id, port, &OAuthEndpoints::discord_official())
}

/// Builds an OAuth2 Authorization Code + PKCE (S256) session against the given endpoints.
pub fn build_auth_session_with_endpoints(
    client_id: &str,
    port: u16,
    endpoints: &OAuthEndpoints,
) -> Result<OAuthSession> {
    let cid = client_id.trim();
    if cid.is_empty() {
        return Err(NetError::OAuth(
            "Discord Application Client ID is required".into(),
        ));
    }
    let mut verifier_bytes = [0u8; 32];
    getrandom::fill(&mut verifier_bytes).map_err(|e| NetError::OAuth(e.to_string()))?;
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);

    let mut state_bytes = [0u8; 16];
    getrandom::fill(&mut state_bytes).map_err(|e| NetError::OAuth(e.to_string()))?;
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());

    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let mut url = url::Url::parse(&endpoints.authorize_url)
        .map_err(|e| NetError::OAuth(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("client_id", cid)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", "identify guilds")
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "consent");

    Ok(OAuthSession {
        authorize_url: url.to_string(),
        code_verifier,
        state,
        redirect_uri,
    })
}

/// Runs the official Discord OAuth2 PKCE flow using a temporary localhost loopback listener,
/// returning the profile, guild list, and a transient in-memory token for ledger registration.
pub async fn run_oauth_flow_with_guilds(
    client_id: &str,
    port: u16,
    open_browser: bool,
) -> Result<OAuthLoginResult> {
    run_oauth_flow_with_endpoints(
        client_id,
        port,
        open_browser,
        &OAuthEndpoints::discord_official(),
    )
    .await
}

/// Runs the OAuth2 PKCE flow against the supplied endpoints.
pub async fn run_oauth_flow_with_endpoints(
    client_id: &str,
    port: u16,
    open_browser: bool,
    endpoints: &OAuthEndpoints,
) -> Result<OAuthLoginResult> {
    let session = build_auth_session_with_endpoints(client_id, port, endpoints)?;
    run_oauth_session(client_id, port, &session, open_browser, endpoints).await
}

/// Executes an already-built `OAuthSession` (lets automated tests pass the exact PKCE
/// `authorize_url` / `state` / `code_challenge` to a mock authorization server).
pub async fn run_oauth_session(
    client_id: &str,
    port: u16,
    session: &OAuthSession,
    open_browser: bool,
    endpoints: &OAuthEndpoints,
) -> Result<OAuthLoginResult> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| NetError::OAuth(format!("bind 127.0.0.1:{port}: {e}")))?;

    if open_browser {
        let _ = open::that(&session.authorize_url);
    }

    let code = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        accept_oauth_callback(&listener, &session.state),
    )
    .await
    .map_err(|_| NetError::OAuth("OAuth2 login timed out after 3 minutes".into()))??;

    exchange_code_for_login(
        client_id.trim(),
        &code,
        &session.code_verifier,
        &session.redirect_uri,
        endpoints,
    )
    .await
}

/// Runs the official Discord OAuth2 PKCE flow and immediately drops the access token.
pub async fn run_oauth_flow(
    client_id: &str,
    port: u16,
    open_browser: bool,
) -> Result<DiscordProfile> {
    Ok(run_oauth_flow_with_guilds(client_id, port, open_browser)
        .await?
        .profile)
}

async fn accept_oauth_callback(listener: &TcpListener, expected_state: &str) -> Result<String> {
    loop {
        let (mut socket, _) = listener
            .accept()
            .await
            .map_err(|e| NetError::OAuth(format!("accept callback: {e}")))?;
        let mut buf = [0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let first_line = req.lines().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
        if !path.starts_with("/callback") {
            let _ = socket
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            continue;
        }

        let full_url = format!("http://127.0.0.1{path}");
        let parsed = url::Url::parse(&full_url).map_err(|e| NetError::OAuth(e.to_string()))?;
        let mut code = None;
        let mut state = None;
        let mut err = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => err = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(e) = err {
            let html = format!(
                "<html><body style='font-family:sans-serif;background:#111318;color:#eee;padding:40px'>\
                <h2>Sign-in cancelled</h2><p>Discord returned: {e}</p><p>You may close this tab.</p></body></html>"
            );
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{html}",
                html.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            return Err(NetError::OAuth(format!("Discord OAuth error: {e}")));
        }

        if state.as_deref() != Some(expected_state) {
            let _ = socket
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 19\r\n\r\nInvalid OAuth state")
                .await;
            return Err(NetError::OAuth("OAuth2 state mismatch (possible CSRF)".into()));
        }

        let Some(code) = code else {
            let _ = socket
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 18\r\n\r\nMissing OAuth code")
                .await;
            return Err(NetError::OAuth("missing authorization code".into()));
        };

        let html = "<html><body style='font-family:system-ui;background:#0f1117;color:#e6e8f0;display:flex;justify-content:center;align-items:center;height:100vh;margin:0'>\
            <div style='text-align:center;background:#1a1d26;padding:36px 48px;border-radius:16px;border:1px solid #2b3040'>\
            <h2 style='margin:0 0 10px;color:#34d399'>✓ Verified with Discord</h2>\
            <p style='margin:0;color:#9ca3af'>You can close this tab and return to SilenceCord.</p></div></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{html}",
            html.len()
        );
        let _ = socket.write_all(resp.as_bytes()).await;
        return Ok(code);
    }
}

async fn exchange_code_for_login(
    client_id: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    endpoints: &OAuthEndpoints,
) -> Result<OAuthLoginResult> {
    let client = reqwest::Client::new();
    let token_resp = client
        .post(&endpoints.token_url)
        .form(&[
            ("client_id", client_id),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await?;

    if !token_resp.status().is_success() {
        let status = token_resp.status();
        let body = token_resp.text().await.unwrap_or_default();
        return Err(NetError::OAuth(format!(
            "token exchange failed ({status}): {body}"
        )));
    }
    let token: TokenResponse = token_resp.json().await?;

    let me_resp = client
        .get(&endpoints.me_url)
        .bearer_auth(&token.access_token)
        .send()
        .await?;
    if !me_resp.status().is_success() {
        let status = me_resp.status();
        let body = me_resp.text().await.unwrap_or_default();
        return Err(NetError::OAuth(format!(
            "users/@me failed ({status}): {body}"
        )));
    }
    let me: DiscordMeResponse = me_resp.json().await?;

    let guilds = match client
        .get(&endpoints.guilds_url)
        .bearer_auth(&token.access_token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<Vec<DiscordGuildResponse>>()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|g| DiscordGuildInfo {
                id: g.id,
                name: g.name,
                icon_hash: g.icon,
            })
            .collect(),
        _ => Vec::new(),
    };

    Ok(OAuthLoginResult {
        profile: DiscordProfile {
            discord_id: me.id,
            username: me.username,
            global_name: me.global_name,
            avatar_hash: me.avatar,
        },
        access_token: token.access_token,
        guilds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_session_builds_valid_discord_url() {
        let s = build_auth_session("123456789012345678", 48123).unwrap();
        assert!(s.authorize_url.contains("client_id=123456789012345678"));
        assert!(s.authorize_url.contains("scope=identify+guilds"));
        assert!(s.authorize_url.contains("code_challenge_method=S256"));
        assert!(s.authorize_url.contains("response_type=code"));
        assert_eq!(s.redirect_uri, "http://127.0.0.1:48123/callback");
    }

    #[tokio::test]
    async fn loopback_callback_validates_state_and_extracts_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move { accept_oauth_callback(&listener, "goodstate").await });

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client
            .write_all(b"GET /callback?code=AUTH_CODE_XYZ&state=goodstate HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 512];
        let n = client.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(srv.await.unwrap().unwrap(), "AUTH_CODE_XYZ");
    }
}
