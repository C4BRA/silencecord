use std::sync::Arc;
use std::time::Duration;

use arti_client::TorClient;
use silence_crypto::{IdentityKeys, PublicIdentity};
use silence_protocol::{
    current_timestamp_ms, pack_payload, sign_ledger_auth, unpack_payload, DiscoveryCard,
    LedgerRequest, LedgerResponse,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tor_rtcompat::PreferredRuntime;

use crate::{ConnectionLog, NetError, Result};

const MAX_LEDGER_FRAME: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct LedgerClient {
    tor_client: Option<Arc<TorClient<PreferredRuntime>>>,
    conn_log: ConnectionLog,
}

impl LedgerClient {
    pub fn new(
        tor_client: Option<Arc<TorClient<PreferredRuntime>>>,
        conn_log: ConnectionLog,
    ) -> Self {
        Self {
            tor_client,
            conn_log,
        }
    }

    pub fn set_connection_log(&mut self, conn_log: ConnectionLog) {
        self.conn_log = conn_log;
    }

    pub fn is_onion_addr(addr: &str) -> bool {
        addr.trim().to_ascii_lowercase().contains(".onion:")
            || addr.trim().to_ascii_lowercase().ends_with(".onion")
    }

    async fn exchange(&self, ledger_addr: &str, req: &LedgerRequest) -> Result<LedgerResponse> {
        let addr = ledger_addr.trim();
        if addr.is_empty() {
            return Err(NetError::InvalidState("Ledger address is empty".into()));
        }

        if Self::is_onion_addr(addr) {
            let Some(tor) = self.tor_client.as_ref() else {
                let msg = format!("Cannot reach {addr}: embedded Tor is not active");
                self.conn_log.warn("Ledger", &msg);
                return Err(NetError::Tor(msg));
            };
            let mut prefs = arti_client::StreamPrefs::new();
            prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
            let mut stream = tokio::time::timeout(
                Duration::from_secs(30),
                tor.connect_with_prefs(addr, &prefs),
            )
            .await
            .map_err(|_| {
                let msg = format!("Ledger Tor connect timeout ({addr})");
                self.conn_log.warn("Ledger", &msg);
                NetError::Tor(msg)
            })?
            .map_err(|e| {
                let msg = format!("Ledger Tor connect failed ({addr}): {e}");
                self.conn_log.warn("Ledger", &msg);
                NetError::Tor(msg)
            })?;
            write_ledger_frame(&mut stream, req).await?;
            tokio::time::timeout(Duration::from_secs(30), read_ledger_frame(&mut stream))
                .await
                .map_err(|_| {
                    let msg = format!("Ledger Tor response timeout ({addr})");
                    self.conn_log.warn("Ledger", &msg);
                    NetError::Tor(msg)
                })?
        } else {
            let mut stream = tokio::time::timeout(
                Duration::from_secs(8),
                TcpStream::connect(addr),
            )
            .await
            .map_err(|_| {
                let msg = format!("Ledger TCP connect timeout ({addr})");
                self.conn_log.warn("Ledger", &msg);
                NetError::Transport(msg)
            })?
            .map_err(|e| {
                let msg = format!("Ledger TCP connect failed ({addr}): {e}");
                self.conn_log.warn("Ledger", &msg);
                NetError::Transport(msg)
            })?;
            write_ledger_frame(&mut stream, req).await?;
            tokio::time::timeout(Duration::from_secs(15), read_ledger_frame(&mut stream))
                .await
                .map_err(|_| {
                    let msg = format!("Ledger TCP response timeout ({addr})");
                    self.conn_log.warn("Ledger", &msg);
                    NetError::Transport(msg)
                })?
        }
    }

    pub async fn ping(&self, ledger_addr: &str) -> Result<PublicIdentity> {
        match self.exchange(ledger_addr, &LedgerRequest::Ping).await? {
            LedgerResponse::Pong { bot_pubkey, .. } => {
                self.conn_log.success(
                    "Ledger",
                    format!("Connected to ledger bot {} ({ledger_addr})", bot_pubkey.short_id()),
                );
                Ok(bot_pubkey)
            }
            LedgerResponse::Error(e) => Err(NetError::Transport(e)),
            other => Err(NetError::Transport(format!("unexpected pong: {other:?}"))),
        }
    }

    pub async fn register(
        &self,
        ledger_addr: &str,
        keys: &IdentityKeys,
        oauth_access_token: String,
        card: DiscoveryCard,
        discoverable: bool,
    ) -> Result<LedgerResponse> {
        let timestamp_ms = current_timestamp_ms();
        let ctx = [u8::from(discoverable)];
        let signature = sign_ledger_auth(keys, "register", &ctx, timestamp_ms);
        let req = LedgerRequest::Register {
            oauth_access_token,
            card,
            discoverable,
            timestamp_ms,
            signature,
        };
        let resp = self.exchange(ledger_addr, &req).await?;
        match &resp {
            LedgerResponse::Registered {
                username,
                guild_count,
                ..
            } => {
                self.conn_log.success(
                    "Ledger",
                    format!("Registered @{username} across {guild_count} shared server ledger(s)"),
                );
            }
            LedgerResponse::Error(e) => {
                self.conn_log
                    .warn("Ledger", format!("Registration rejected: {e}"));
            }
            _ => {}
        }
        Ok(resp)
    }

    pub async fn dev_register_mock(
        &self,
        ledger_addr: &str,
        keys: &IdentityKeys,
        discord_id: String,
        username: String,
        global_name: Option<String>,
        guild_ids: Vec<String>,
        card: DiscoveryCard,
        discoverable: bool,
    ) -> Result<LedgerResponse> {
        let timestamp_ms = current_timestamp_ms();
        let ctx = [u8::from(discoverable)];
        let signature = sign_ledger_auth(keys, "dev_register", &ctx, timestamp_ms);
        let req = LedgerRequest::DevRegisterMock {
            discord_id,
            username,
            global_name,
            guild_ids,
            card,
            discoverable,
            timestamp_ms,
            signature,
        };
        self.exchange(ledger_addr, &req).await
    }

    pub async fn set_discoverable(
        &self,
        ledger_addr: &str,
        keys: &IdentityKeys,
        discoverable: bool,
    ) -> Result<()> {
        let timestamp_ms = current_timestamp_ms();
        let ctx = [u8::from(discoverable)];
        let signature = sign_ledger_auth(keys, "set_discoverable", &ctx, timestamp_ms);
        let req = LedgerRequest::SetDiscoverable {
            pub_identity: keys.public_identity(),
            discoverable,
            timestamp_ms,
            signature,
        };
        match self.exchange(ledger_addr, &req).await? {
            LedgerResponse::Ok => {
                self.conn_log.info(
                    "Ledger",
                    format!(
                        "Updated ledger discoverability to {}",
                        if discoverable { "ON" } else { "OFF (post-handshake only)" }
                    ),
                );
                Ok(())
            }
            LedgerResponse::Error(e) => {
                self.conn_log
                    .warn("Ledger", format!("Failed to update discoverability: {e}"));
                Err(NetError::Transport(e))
            }
            _ => Ok(()),
        }
    }

    pub async fn fetch_directory(
        &self,
        ledger_addr: &str,
        keys: &IdentityKeys,
        oauth_access_token: Option<String>,
        guild_ids: Vec<String>,
    ) -> Result<LedgerResponse> {
        let timestamp_ms = current_timestamp_ms();
        let ctx = guild_ids.join(",");
        let signature = sign_ledger_auth(keys, "fetch_directory", ctx.as_bytes(), timestamp_ms);
        let req = LedgerRequest::FetchDirectory {
            oauth_access_token,
            pub_identity: keys.public_identity(),
            guild_ids,
            timestamp_ms,
            signature,
        };
        let resp = self.exchange(ledger_addr, &req).await?;
        match &resp {
            LedgerResponse::Directory { directories, .. } => {
                let total_members: usize = directories.iter().map(|d| d.members.len()).sum();
                self.conn_log.info(
                    "Ledger",
                    format!(
                        "Synced {} server phonebook(s), {total_members} discoverable entry(ies)",
                        directories.len()
                    ),
                );
            }
            LedgerResponse::Error(e) => {
                self.conn_log
                    .warn("Ledger", format!("Directory fetch failed: {e}"));
            }
            _ => {}
        }
        Ok(resp)
    }
}

async fn write_ledger_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &LedgerRequest,
) -> Result<()> {
    let payload = pack_payload(req)?;
    if payload.len() > MAX_LEDGER_FRAME {
        return Err(NetError::Transport("ledger request exceeds 4 MiB".into()));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_ledger_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<LedgerResponse> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_LEDGER_FRAME {
        return Err(NetError::Transport(format!(
            "invalid ledger response length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(unpack_payload(&buf)?)
}
