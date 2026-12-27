use std::path::{Path, PathBuf};

use futures::future::BoxFuture;
use iced::Task;
use silence_net::updater::{install_update_for_current_exe, relaunch_and_exit as real_relaunch};
use silence_net::{run_oauth_flow_with_guilds, OAuthLoginResult};

use crate::state::Message;

/// Injectable OS side-effect boundary so `silencecord-client` runs identically in production
/// and inside headless agentic UI tests (`silencecord-qa`) with zero real dialogs, browsers,
/// system clipboard mutation, binary replacement, or `process::exit`.
pub trait PlatformHooks: Send + Sync {
    fn pick_image_file(&self) -> BoxFuture<'static, Option<(String, Vec<u8>)>>;
    fn pick_attachment_file(&self) -> BoxFuture<'static, Option<PathBuf>>;
    fn save_file(
        &self,
        suggested_name: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'static, Result<Option<PathBuf>, String>>;
    fn open_url(&self, url: &str);
    fn write_clipboard(&self, text: String) -> Task<Message>;
    fn run_oauth(
        &self,
        client_id: String,
        port: u16,
    ) -> BoxFuture<'static, Result<OAuthLoginResult, String>>;
    fn install_update(
        &self,
        archive_bytes: Vec<u8>,
        kind: String,
    ) -> BoxFuture<'static, Result<PathBuf, String>>;
    fn relaunch_and_exit(&self, exe_path: &Path) -> Result<(), String>;
    fn quit_app(&self);
}

/// Default production implementation using native dialogs, browser launch, clipboard,
/// official Discord OAuth2 PKCE, and atomic binary replacement.
pub struct RealPlatform;

impl PlatformHooks for RealPlatform {
    fn pick_image_file(&self) -> BoxFuture<'static, Option<(String, Vec<u8>)>> {
        Box::pin(async move {
            let file = rfd::AsyncFileDialog::new()
                .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
                .pick_file()
                .await?;
            let name = file.file_name();
            let bytes = file.read().await;
            Some((name, bytes))
        })
    }

    fn pick_attachment_file(&self) -> BoxFuture<'static, Option<PathBuf>> {
        Box::pin(async move {
            let file = rfd::AsyncFileDialog::new().pick_file().await?;
            Some(file.path().to_path_buf())
        })
    }

    fn save_file(
        &self,
        suggested_name: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'static, Result<Option<PathBuf>, String>> {
        Box::pin(async move {
            if let Some(dest) = rfd::AsyncFileDialog::new()
                .set_file_name(&suggested_name)
                .save_file()
                .await
            {
                let path = dest.path().to_path_buf();
                tokio::fs::write(&path, bytes)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Some(path))
            } else {
                Ok(None)
            }
        })
    }

    fn open_url(&self, url: &str) {
        let _ = open::that(url);
    }

    fn write_clipboard(&self, text: String) -> Task<Message> {
        iced::clipboard::write(text)
    }

    fn run_oauth(
        &self,
        client_id: String,
        port: u16,
    ) -> BoxFuture<'static, Result<OAuthLoginResult, String>> {
        Box::pin(async move {
            run_oauth_flow_with_guilds(&client_id, port, true)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn install_update(
        &self,
        archive_bytes: Vec<u8>,
        kind: String,
    ) -> BoxFuture<'static, Result<PathBuf, String>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                install_update_for_current_exe(&archive_bytes, &kind).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        })
    }

    fn relaunch_and_exit(&self, exe_path: &Path) -> Result<(), String> {
        real_relaunch(exe_path).map_err(|e| e.to_string())
    }

    fn quit_app(&self) {
        std::process::exit(0);
    }
}
