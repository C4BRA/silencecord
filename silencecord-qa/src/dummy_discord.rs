use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use silence_net::OAuthEndpoints;
use silence_protocol::{DiscordGuildInfo, DiscordProfile};
use silencecord_bot::MockGuildBackend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DummyAccount {
    pub discord_id: String,
    pub username: String,
    pub global_name: Option<String>,
    pub avatar_hash: Option<String>,
    pub guild_ids: Vec<String>,
    pub oauth_token: String,
}

impl DummyAccount {
    pub fn preset(username: &str, guild_ids: &[&str]) -> Self {
        let slug = username.trim().to_ascii_lowercase();
        let mut h = Sha256::new();
        h.update(slug.as_bytes());
        let digest = h.finalize();
        let numeric_id = format!(
            "9{}",
            u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8])) % 100_000_000_000_000_000
        );
        Self {
            discord_id: numeric_id,
            username: slug.clone(),
            global_name: Some(capitalize(username)),
            avatar_hash: None,
            guild_ids: guild_ids.iter().map(|g| (*g).to_string()).collect(),
            oauth_token: format!("dummy_tok_{}", hex::encode(&digest[..12])),
        }
    }

    pub fn profile(&self) -> DiscordProfile {
        DiscordProfile {
            discord_id: self.discord_id.clone(),
            username: self.username.clone(),
            global_name: self.global_name.clone(),
            avatar_hash: self.avatar_hash.clone(),
        }
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[derive(Clone, Debug)]
struct PendingAuthCode {
    account_username: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
}

struct ServerState {
    guilds: HashMap<String, DiscordGuildInfo>,
    accounts: HashMap<String, DummyAccount>,         // username -> account
    tokens: HashMap<String, String>,                 // oauth_token -> username
    codes: HashMap<String, PendingAuthCode>,         // code -> pending
    active_username: Option<String>,
    code_seq: u64,
}

/// Localhost mock Discord OAuth2 PKCE + REST API server.
/// Allows dummy Discord accounts to authenticate through the exact same PKCE S256
/// `build_auth_session_with_endpoints` / `run_oauth_flow_with_endpoints` code path
/// as real Discord users — verifying `state`, `redirect_uri`, and SHA-256 `code_verifier`.
pub struct DummyDiscordServer {
    base_url: String,
    state: Arc<RwLock<ServerState>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for DummyDiscordServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

impl DummyDiscordServer {
    pub async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let base_url = format!("http://127.0.0.1:{port}");
        let state = Arc::new(RwLock::new(ServerState {
            guilds: HashMap::new(),
            accounts: HashMap::new(),
            tokens: HashMap::new(),
            codes: HashMap::new(),
            active_username: None,
            code_seq: 1,
        }));

        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st_c = Arc::clone(&st);
                tokio::spawn(async move {
                    let _ = handle_http_conn(&mut stream, st_c).await;
                });
            }
        });

        Ok(Self {
            base_url,
            state,
            _task: task,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn endpoints(&self) -> OAuthEndpoints {
        OAuthEndpoints {
            authorize_url: format!("{}/oauth2/authorize", self.base_url),
            token_url: format!("{}/api/v10/oauth2/token", self.base_url),
            me_url: format!("{}/api/v10/users/@me", self.base_url),
            guilds_url: format!("{}/api/v10/users/@me/guilds", self.base_url),
        }
    }

    pub async fn add_guild(&self, id: &str, name: &str) {
        self.state.write().await.guilds.insert(
            id.to_string(),
            DiscordGuildInfo {
                id: id.to_string(),
                name: name.to_string(),
                icon_hash: None,
            },
        );
    }

    pub async fn add_account(&self, account: DummyAccount) {
        let mut st = self.state.write().await;
        if st.active_username.is_none() {
            st.active_username = Some(account.username.clone());
        }
        st.tokens
            .insert(account.oauth_token.clone(), account.username.clone());
        st.accounts.insert(account.username.clone(), account);
    }

    pub async fn set_active_account(&self, username: &str) {
        self.state.write().await.active_username = Some(username.to_string());
    }

    pub async fn account_guilds(&self, username: &str) -> Vec<DiscordGuildInfo> {
        let st = self.state.read().await;
        let Some(acc) = st.accounts.get(username) else {
            return vec![];
        };
        acc.guild_ids
            .iter()
            .filter_map(|gid| st.guilds.get(gid).cloned())
            .collect()
    }

    /// Registers all known guilds, memberships, and dummy OAuth tokens inside a
    /// `MockGuildBackend` so `silencecord-bot` validates dummy accounts via the real
    /// `LedgerRequest::Register` protocol path.
    pub async fn sync_to_mock_ledger(&self, backend: &MockGuildBackend, guild_filter: &[&str]) {
        let st = self.state.read().await;
        for (gid, guild) in &st.guilds {
            if !guild_filter.is_empty() && !guild_filter.contains(&gid.as_str()) {
                continue;
            }
            backend.add_guild(guild.clone()).await;
        }
        for acc in st.accounts.values() {
            let mut acc_guilds = Vec::new();
            for gid in &acc.guild_ids {
                if !guild_filter.is_empty() && !guild_filter.contains(&gid.as_str()) {
                    continue;
                }
                if let Some(g) = st.guilds.get(gid) {
                    backend.set_membership(gid, &acc.discord_id).await;
                    acc_guilds.push(g.clone());
                }
            }
            backend
                .register_oauth_token(&acc.oauth_token, acc.profile(), acc_guilds)
                .await;
        }
    }

    /// Completes a PKCE authorize URL produced by `build_auth_session_with_endpoints` on behalf
    /// of `account_username`, hitting `/oauth2/authorize` and following the 302 redirect back to
    /// the client's localhost callback port.
    pub async fn complete_authorize_url(
        &self,
        auth_url: &str,
        account_username: &str,
    ) -> Result<(), String> {
        let mut parsed = url::Url::parse(auth_url).map_err(|e| e.to_string())?;
        parsed
            .query_pairs_mut()
            .append_pair("dummy_user", account_username);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(parsed.as_str())
            .send()
            .await
            .map_err(|e| format!("GET dummy authorize failed: {e}"))?;
        if !resp.status().is_redirection() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("expected 302 redirect from dummy authorize, got: {body}"));
        }
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| "missing Location header from dummy authorize".to_string())?
            .to_string();
        let cb_resp = client
            .get(&location)
            .send()
            .await
            .map_err(|e| format!("callback hit {location} failed: {e}"))?;
        if !cb_resp.status().is_success() {
            return Err(format!(
                "OAuth loopback callback returned HTTP {}",
                cb_resp.status()
            ));
        }
        Ok(())
    }

    /// Issues a dummy OAuth code + performs a real HTTP PKCE loopback dance on an ephemeral port,
    /// returning the same `OAuthLoginResult` produced by `run_oauth_flow_with_endpoints`.
    pub async fn login_account_via_pkce(
        &self,
        client_id: &str,
        port: u16,
        account_username: &str,
    ) -> Result<silence_net::OAuthLoginResult, String> {
        let endpoints = self.endpoints();
        let session = silence_net::build_auth_session_with_endpoints(client_id, port, &endpoints)
            .map_err(|e| e.to_string())?;
        let auth_url = session.authorize_url.clone();
        let user = account_username.to_string();
        let cid = client_id.to_string();
        let base_url = self.base_url.clone();

        let flow_session = session.clone();
        let oauth_task = tokio::spawn(async move {
            silence_net::run_oauth_session(&cid, port, &flow_session, false, &endpoints)
                .await
                .map_err(|e| e.to_string())
        });

        // Give the loopback listener a moment to bind.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        // Build a lightweight authorize trigger (we can't call self across spawn cleanly so hit directly).
        let mut parsed = url::Url::parse(&auth_url).map_err(|e| e.to_string())?;
        parsed.query_pairs_mut().append_pair("dummy_user", &user);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(parsed.as_str())
            .send()
            .await
            .map_err(|e| format!("authorize {base_url}: {e}"))?;
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| "missing redirect Location".to_string())?
            .to_string();
        let cb_resp = client
            .get(&location)
            .send()
            .await
            .map_err(|e| format!("callback {location}: {e}"))?;
        if !cb_resp.status().is_success() {
            return Err(format!("callback returned HTTP {}", cb_resp.status()));
        }

        oauth_task
            .await
            .map_err(|e| e.to_string())?
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<(String, String, HashMap<String, String>, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::other("request headers too large"));
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let body_str = String::from_utf8_lossy(&body[..body.len().min(content_len.max(body.len()))]).to_string();
    Ok((method, target, headers, body_str))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> std::io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn handle_http_conn(
    stream: &mut tokio::net::TcpStream,
    state: Arc<RwLock<ServerState>>,
) -> std::io::Result<()> {
    let (method, target, headers, body) = read_http_request(stream).await?;
    let full = url::Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let path = full.path();

    match (method.as_str(), path) {
        ("GET", "/oauth2/authorize") => {
            let mut params: HashMap<String, String> = HashMap::new();
            for (k, v) in full.query_pairs() {
                params.insert(k.into_owned(), v.into_owned());
            }
            let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
            let oauth_state = params.get("state").cloned().unwrap_or_default();
            let challenge = params.get("code_challenge").cloned().unwrap_or_default();
            let method_pkce = params
                .get("code_challenge_method")
                .cloned()
                .unwrap_or_default();
            let dummy_user = params.get("dummy_user").cloned();

            let mut st = state.write().await;
            let username = dummy_user
                .or_else(|| st.active_username.clone())
                .unwrap_or_default();
            if !st.accounts.contains_key(&username) {
                return write_http_response(
                    stream,
                    "404 Not Found",
                    "text/plain",
                    &[],
                    &format!("Unknown dummy account: {username}"),
                )
                .await;
            }
            let code = format!("dummy_code_{}", st.code_seq);
            st.code_seq += 1;
            st.codes.insert(
                code.clone(),
                PendingAuthCode {
                    account_username: username,
                    redirect_uri: redirect_uri.clone(),
                    code_challenge: challenge,
                    code_challenge_method: method_pkce,
                },
            );
            drop(st);

            let mut cb = match url::Url::parse(&redirect_uri) {
                Ok(u) => u,
                Err(_) => {
                    return write_http_response(
                        stream,
                        "400 Bad Request",
                        "text/plain",
                        &[],
                        "invalid redirect_uri",
                    )
                    .await;
                }
            };
            cb.query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("state", &oauth_state);
            let loc = cb.to_string();
            write_http_response(stream, "302 Found", "text/plain", &[("Location", &loc)], "")
                .await
        }
        ("POST", "/api/v10/oauth2/token") => {
            let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let code = form.get("code").cloned().unwrap_or_default();
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let redirect_uri = form.get("redirect_uri").cloned().unwrap_or_default();

            let mut st = state.write().await;
            let Some(pending) = st.codes.remove(&code) else {
                return write_http_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    &[],
                    r#"{"error":"invalid_grant"}"#,
                )
                .await;
            };
            if pending.redirect_uri != redirect_uri || pending.code_challenge_method != "S256" {
                return write_http_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    &[],
                    r#"{"error":"invalid_request"}"#,
                )
                .await;
            }
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if computed != pending.code_challenge {
                return write_http_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    &[],
                    r#"{"error":"pkce_mismatch"}"#,
                )
                .await;
            }
            let Some(acc) = st.accounts.get(&pending.account_username) else {
                return write_http_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    &[],
                    r#"{"error":"unknown_account"}"#,
                )
                .await;
            };
            let json = serde_json::json!({
                "access_token": acc.oauth_token,
                "token_type": "Bearer",
                "scope": "identify guilds"
            })
            .to_string();
            write_http_response(stream, "200 OK", "application/json", &[], &json).await
        }
        ("GET", "/api/v10/users/@me") => {
            let Some(acc) = extract_bearer_account(&headers, &state).await else {
                return write_http_response(
                    stream,
                    "401 Unauthorized",
                    "application/json",
                    &[],
                    r#"{"message":"401: Unauthorized"}"#,
                )
                .await;
            };
            let json = serde_json::json!({
                "id": acc.discord_id,
                "username": acc.username,
                "global_name": acc.global_name,
                "avatar": acc.avatar_hash,
            })
            .to_string();
            write_http_response(stream, "200 OK", "application/json", &[], &json).await
        }
        ("GET", "/api/v10/users/@me/guilds") => {
            let Some(acc) = extract_bearer_account(&headers, &state).await else {
                return write_http_response(
                    stream,
                    "401 Unauthorized",
                    "application/json",
                    &[],
                    r#"{"message":"401: Unauthorized"}"#,
                )
                .await;
            };
            let st = state.read().await;
            let guilds: Vec<serde_json::Value> = acc
                .guild_ids
                .iter()
                .filter_map(|gid| st.guilds.get(gid))
                .map(|g| {
                    serde_json::json!({
                        "id": g.id,
                        "name": g.name,
                        "icon": g.icon_hash,
                    })
                })
                .collect();
            let json = serde_json::to_string(&guilds).unwrap_or_else(|_| "[]".into());
            write_http_response(stream, "200 OK", "application/json", &[], &json).await
        }
        _ => write_http_response(stream, "404 Not Found", "text/plain", &[], "not found").await,
    }
}

async fn extract_bearer_account(
    headers: &HashMap<String, String>,
    state: &Arc<RwLock<ServerState>>,
) -> Option<DummyAccount> {
    let auth = headers.get("authorization")?;
    let tok = auth.strip_prefix("Bearer ")?.trim();
    let st = state.read().await;
    let uname = st.tokens.get(tok)?;
    st.accounts.get(uname).cloned()
}
