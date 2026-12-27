use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use futures::StreamExt;
use iced::widget::Id;
use iced::{keyboard, Settings, Size, Task};
use iced_runtime::Action;
use iced_test::selector::Candidate;
use iced_test::Simulator;
use silence_net::{OAuthEndpoints, OAuthLoginResult};
use silencecord_client::platform::PlatformHooks;
use silencecord_client::state::{AppConfig, AppState, Message, Modal};
use tokio::sync::mpsc;

static INIT_BACKEND: Once = Once::new();

fn ensure_software_backend() {
    INIT_BACKEND.call_once(|| {
        if std::env::var_os("ICED_TEST_BACKEND").is_none() {
            // SAFETY: invoked once before spawning simulator threads; selects pure-CPU tiny-skia.
            unsafe {
                std::env::set_var("ICED_TEST_BACKEND", "tiny-skia");
            }
        }
    });
}

#[derive(Clone)]
struct DummyOAuthHook {
    endpoints: OAuthEndpoints,
    account_username: String,
}

/// Deterministic test double for OS side effects (`rfd`, `open`, clipboard, OAuth2 browser,
/// binary replace/relaunch, and `process::exit`).
#[derive(Default)]
pub struct TestPlatform {
    image_picks: Mutex<VecDeque<(String, Vec<u8>)>>,
    attachment_picks: Mutex<VecDeque<PathBuf>>,
    save_paths: Mutex<VecDeque<PathBuf>>,
    clipboard: Mutex<Vec<String>>,
    opened_urls: Mutex<Vec<String>>,
    oauth_hook: Mutex<Option<DummyOAuthHook>>,
    staged_update: Mutex<Option<(Vec<u8>, String, PathBuf)>>,
    relaunch_called: AtomicBool,
    quit_called: AtomicBool,
}

impl TestPlatform {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_dummy_oauth(&self, endpoints: OAuthEndpoints, account_username: &str) {
        *self.oauth_hook.lock().unwrap() = Some(DummyOAuthHook {
            endpoints,
            account_username: account_username.to_string(),
        });
    }

    pub fn queue_image_pick(&self, name: impl Into<String>, bytes: Vec<u8>) {
        self.image_picks
            .lock()
            .unwrap()
            .push_back((name.into(), bytes));
    }

    pub fn queue_attachment_pick(&self, path: PathBuf) {
        self.attachment_picks.lock().unwrap().push_back(path);
    }

    pub fn queue_save_path(&self, path: PathBuf) {
        self.save_paths.lock().unwrap().push_back(path);
    }

    pub fn clipboard_history(&self) -> Vec<String> {
        self.clipboard.lock().unwrap().clone()
    }

    pub fn last_clipboard(&self) -> Option<String> {
        self.clipboard.lock().unwrap().last().cloned()
    }

    pub fn opened_urls(&self) -> Vec<String> {
        self.opened_urls.lock().unwrap().clone()
    }

    pub fn relaunch_called(&self) -> bool {
        self.relaunch_called.load(Ordering::SeqCst)
    }

    pub fn quit_called(&self) -> bool {
        self.quit_called.load(Ordering::SeqCst)
    }

    pub fn staged_update_size(&self) -> Option<usize> {
        self.staged_update
            .lock()
            .unwrap()
            .as_ref()
            .map(|(b, _, _)| b.len())
    }
}

impl PlatformHooks for TestPlatform {
    fn pick_image_file(&self) -> BoxFuture<'static, Option<(String, Vec<u8>)>> {
        let item = self.image_picks.lock().unwrap().pop_front();
        Box::pin(async move { item })
    }

    fn pick_attachment_file(&self) -> BoxFuture<'static, Option<PathBuf>> {
        let item = self.attachment_picks.lock().unwrap().pop_front();
        Box::pin(async move { item })
    }

    fn save_file(
        &self,
        _suggested_name: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'static, Result<Option<PathBuf>, String>> {
        let dest = self.save_paths.lock().unwrap().pop_front();
        Box::pin(async move {
            if let Some(path) = dest {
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
        self.opened_urls.lock().unwrap().push(url.to_string());
    }

    fn write_clipboard(&self, text: String) -> Task<Message> {
        self.clipboard.lock().unwrap().push(text);
        Task::none()
    }

    fn run_oauth(
        &self,
        client_id: String,
        port: u16,
    ) -> BoxFuture<'static, Result<OAuthLoginResult, String>> {
        let hook = self.oauth_hook.lock().unwrap().clone();
        Box::pin(async move {
            let Some(hook) = hook else {
                return Err("TestPlatform has no dummy OAuth hook configured".into());
            };
            let endpoints = hook.endpoints;
            let user = hook.account_username;
            let actual_port = if port == 0 { pick_free_port() } else { port };
            let session = silence_net::build_auth_session_with_endpoints(
                &client_id,
                actual_port,
                &endpoints,
            )
            .map_err(|e| e.to_string())?;
            let auth_url = session.authorize_url.clone();
            let cid = client_id.clone();

            let flow_session = session.clone();
            let flow = tokio::spawn(async move {
                silence_net::run_oauth_session(&cid, actual_port, &flow_session, false, &endpoints)
                    .await
                    .map_err(|e| e.to_string())
            });

            // Trigger authorize -> 302 redirect -> client loopback callback.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut parsed = url::Url::parse(&auth_url).map_err(|e| e.to_string())?;
            parsed.query_pairs_mut().append_pair("dummy_user", &user);
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            let resp = http
                .get(parsed.as_str())
                .send()
                .await
                .map_err(|e| format!("dummy authorize failed: {e}"))?;
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "dummy authorize missing Location header".to_string())?
                .to_string();
            let cb_resp = http
                .get(&location)
                .send()
                .await
                .map_err(|e| format!("dummy callback failed: {e}"))?;
            if !cb_resp.status().is_success() {
                return Err(format!("dummy callback returned HTTP {}", cb_resp.status()));
            }
            flow.await.map_err(|e| e.to_string())?
        })
    }

    fn install_update(
        &self,
        archive_bytes: Vec<u8>,
        kind: String,
    ) -> BoxFuture<'static, Result<PathBuf, String>> {
        let fake_exe = std::env::temp_dir().join(format!(
            "silencecord-qa-staged-update-{}",
            archive_bytes.len()
        ));
        *self.staged_update.lock().unwrap() = Some((archive_bytes, kind, fake_exe.clone()));
        Box::pin(async move { Ok(fake_exe) })
    }

    fn relaunch_and_exit(&self, _exe_path: &Path) -> Result<(), String> {
        self.relaunch_called.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn quit_app(&self) {
        self.quit_called.store(true, Ordering::SeqCst);
    }
}

/// Full headless UI + Tokio async runtime driver for `silencecord_client::state::AppState`.
/// Mounts the REAL `AppState::view()` inside `iced_test::Simulator`, executes REAL `Task<Message>`
/// futures concurrently on Tokio, and renders real software PNG screenshots via `tiny-skia`.
pub struct AppDriver {
    pub app: AppState,
    pub platform: Arc<TestPlatform>,
    pub size: Size,
    msg_tx: mpsc::UnboundedSender<Message>,
    msg_rx: mpsc::UnboundedReceiver<Message>,
    in_flight: Arc<AtomicUsize>,
}

impl AppDriver {
    pub async fn boot(
        cfg: AppConfig,
        platform: Arc<TestPlatform>,
        size: Size,
    ) -> Result<Self, String> {
        ensure_software_backend();
        let (msg_tx, msg_rx) = mpsc::unbounded_channel();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let (app, boot_task) = AppState::boot(cfg);
        let mut driver = Self {
            app,
            platform,
            size,
            msg_tx,
            msg_rx,
            in_flight,
        };
        driver.spawn_task(boot_task);
        driver.drain_tasks(Duration::from_secs(15)).await?;
        Ok(driver)
    }

    fn spawn_task(&self, task: Task<Message>) {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return;
        };
        let tx = self.msg_tx.clone();
        let counter = Arc::clone(&self.in_flight);
        counter.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            while let Some(action) = stream.next().await {
                if let Action::Output(msg) = action {
                    if tx.send(msg).is_err() {
                        break;
                    }
                }
            }
            counter.fetch_sub(1, Ordering::SeqCst);
        });
    }

    pub fn dispatch_now(&mut self, msg: Message) {
        let task = self.app.update(msg);
        self.spawn_task(task);
    }

    pub async fn dispatch(&mut self, msg: Message) -> Result<(), String> {
        self.dispatch_now(msg);
        self.drain_tasks(Duration::from_secs(15)).await
    }

    /// Runs queued async tasks & resulting messages until completely quiescent or `timeout`.
    pub async fn drain_tasks(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            while let Ok(msg) = self.msg_rx.try_recv() {
                let task = self.app.update(msg);
                self.spawn_task(task);
            }
            if self.in_flight.load(Ordering::SeqCst) == 0 {
                // Double-check channel didn't receive just as counter decremented.
                tokio::task::yield_now().await;
                if let Ok(msg) = self.msg_rx.try_recv() {
                    let task = self.app.update(msg);
                    self.spawn_task(task);
                    continue;
                }
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "drain_tasks timed out after {timeout:?} (in_flight={}) — {}",
                    self.in_flight.load(Ordering::SeqCst),
                    self.diagnostics()
                ));
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            if let Ok(Some(msg)) = tokio::time::timeout(wait, self.msg_rx.recv()).await {
                let task = self.app.update(msg);
                self.spawn_task(task);
            }
        }
    }

    pub async fn tick(&mut self) -> Result<(), String> {
        self.dispatch(Message::Tick).await
    }

    pub fn with_simulator<R>(&self, f: impl FnOnce(&mut Simulator<'_, Message>) -> R) -> (R, Vec<Message>) {
        let mut sim = Simulator::with_size(Settings::default(), self.size, self.app.view());
        let out = f(&mut sim);
        let msgs: Vec<Message> = sim.into_messages().collect();
        (out, msgs)
    }

    pub async fn click_id(&mut self, id: &str) -> Result<(), String> {
        let target_id = Id::from(id.to_string());
        let (res, msgs) = self.with_simulator(|sim| sim.click(target_id).map(|_| ()));
        res.map_err(|e| format!("click_id({id:?}) failed: {e} — {}", self.diagnostics()))?;
        for m in msgs {
            self.dispatch_now(m);
        }
        self.drain_tasks(Duration::from_secs(15)).await
    }

    pub async fn click_text(&mut self, exact: &str) -> Result<(), String> {
        let (res, msgs) = self.with_simulator(|sim| sim.click(exact).map(|_| ()));
        res.map_err(|e| format!("click_text({exact:?}) failed: {e} — {}", self.diagnostics()))?;
        for m in msgs {
            self.dispatch_now(m);
        }
        self.drain_tasks(Duration::from_secs(15)).await
    }

    pub async fn click_text_contains(&mut self, needle: &str) -> Result<(), String> {
        let needle_s = needle.to_string();
        let (res, msgs) = self.with_simulator(|sim| {
            sim.click(move |c: Candidate<'_>| match c {
                Candidate::Text {
                    id,
                    bounds,
                    visible_bounds,
                    content,
                } if content.contains(&needle_s) => Some(iced_test::selector::Text::Raw {
                    id: id.cloned(),
                    bounds,
                    visible_bounds,
                }),
                _ => None,
            })
            .map(|_| ())
        });
        res.map_err(|e| format!("click_text_contains({needle:?}) failed: {e} — {}", self.diagnostics()))?;
        for m in msgs {
            self.dispatch_now(m);
        }
        self.drain_tasks(Duration::from_secs(15)).await
    }

    pub async fn click_and_type_id(
        &mut self,
        id: &str,
        text: &str,
        submit_enter: bool,
    ) -> Result<(), String> {
        let target_id = Id::from(id.to_string());
        let (res, msgs) = self.with_simulator(|sim| {
            sim.click(target_id)?;
            sim.typewrite(text);
            if submit_enter {
                sim.tap_key(keyboard::Key::Named(keyboard::key::Named::Enter));
            }
            Ok::<(), iced_test::Error>(())
        });
        res.map_err(|e| format!("click_and_type_id({id:?}) failed: {e} — {}", self.diagnostics()))?;
        for m in msgs {
            self.dispatch_now(m);
        }
        self.drain_tasks(Duration::from_secs(15)).await
    }

    pub fn find_text(&self, exact: &str) -> bool {
        let (found, _) = self.with_simulator(|sim| sim.find(exact).is_ok());
        found
    }

    pub fn find_text_contains(&self, needle: &str) -> bool {
        let needle_s = needle.to_string();
        let (found, _) = self.with_simulator(|sim| {
            sim.find(move |c: Candidate<'_>| match c {
                Candidate::Text { content, .. } if content.contains(&needle_s) => Some(()),
                Candidate::TextInput { state, .. } if state.text().contains(&needle_s) => Some(()),
                _ => None,
            })
            .is_ok()
        });
        found
    }

    pub fn dump_visible_texts(&self) -> Vec<String> {
        let collected = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&collected);
        let _ = self.with_simulator(|sim| {
            let _ = sim.find(move |c: Candidate<'_>| {
                if let Candidate::Text { content, .. } = c {
                    let t = content.trim();
                    if !t.is_empty() {
                        sink.lock().unwrap().push(t.to_string());
                    }
                }
                None::<()>
            });
        });
        let out = collected.lock().unwrap().clone();
        out
    }

    pub async fn wait_until<F>(&mut self, timeout: Duration, label: &str, mut pred: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if pred(self) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "wait_until({label}) timed out after {timeout:?} — {}",
                    self.diagnostics()
                ));
            }
            let _ = self.tick().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    pub async fn wait_for_text(&mut self, needle: &str, timeout: Duration) -> Result<(), String> {
        self.wait_until(timeout, &format!("text containing {needle:?}"), |d| {
            d.find_text_contains(needle)
        })
        .await
    }

    pub async fn wait_for_node_ready(&mut self, timeout: Duration) -> Result<(), String> {
        self.wait_until(timeout, "node ready", |d| d.app.node.is_some())
            .await
    }

    /// Renders the real `AppState::view()` via `iced_test`'s headless software renderer and writes
    /// a PNG screenshot directly to `path`.
    pub fn save_screenshot(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let stem = path
            .with_extension("")
            .to_path_buf();
        let (snap_res, _) = self.with_simulator(|sim| sim.snapshot(&self.app.theme()));
        let snapshot = snap_res.map_err(|e| format!("snapshot failed: {e}"))?;

        // Remove any prior `<stem>-*.png` written by `Snapshot::matches_image` so it always writes fresh.
        let stem_name = stem
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shot")
            .to_string();
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with(&format!("{stem_name}-")) && fname.ends_with(".png") {
                    let _ = std::fs::remove_file(ent.path());
                }
            }
        }
        let written = snapshot
            .matches_image(&stem)
            .map_err(|e| format!("matches_image failed: {e}"))?;
        if !written {
            return Err("expected fresh snapshot write".into());
        }
        // Rename `<stem>-<renderer>.png` to the exact requested `path`.
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with(&format!("{stem_name}-")) && fname.ends_with(".png") {
                    let _ = std::fs::rename(ent.path(), path);
                    return Ok(());
                }
            }
        }
        Err(format!("rendered PNG not found for {}", path.display()))
    }

    pub fn diagnostics(&self) -> String {
        let recent_logs: Vec<String> = self
            .app
            .conn_log
            .snapshot()
            .into_iter()
            .rev()
            .take(5)
            .map(|e| format!("[{}][{}] {}", e.level.tag(), e.component, e.message))
            .collect();
        format!(
            "screen={:?} modal={:?} net={:?} toast={:?} contacts={} reqs={} groups={} msgs={} logs={:?}",
            self.app.screen,
            modal_tag(&self.app.modal),
            self.app.net_status,
            self.app.toast.as_ref().map(|(s, _)| s.as_str()),
            self.app.contacts.len(),
            self.app.requests.len(),
            self.app.groups.len(),
            self.app.messages.len(),
            recent_logs,
        )
    }

    pub fn dump_state_json(&self) -> serde_json::Value {
        serde_json::json!({
            "screen": format!("{:?}", self.app.screen),
            "modal": modal_tag(&self.app.modal),
            "active_tab": format!("{:?}", self.app.active_tab),
            "net_status": self.app.net_status.label(),
            "my_address": self.app.my_address,
            "contacts": self.app.contacts.len(),
            "requests": self.app.requests.len(),
            "groups": self.app.groups.len(),
            "messages": self.app.messages.len(),
            "ledgers": self.app.ledger_directories.len(),
            "toast": self.app.toast.as_ref().map(|(s, _)| s.clone()),
            "visible_texts": self.dump_visible_texts(),
        })
    }
}

fn modal_tag(m: &Modal) -> &'static str {
    match m {
        Modal::None => "None",
        Modal::BeginPrivateChat => "BeginPrivateChat",
        Modal::CreateGroup { .. } => "CreateGroup",
        Modal::GroupInvite { .. } => "GroupInvite",
        Modal::Settings => "Settings",
        Modal::ConnectionLogs => "ConnectionLogs",
        Modal::SafetyNumber { .. } => "SafetyNumber",
        Modal::ImageLightbox { .. } => "ImageLightbox",
        Modal::VideoPlayer => "VideoPlayer",
    }
}

pub fn make_test_config(
    data_dir: PathBuf,
    platform: Arc<TestPlatform>,
    ledger_addrs: Vec<String>,
) -> AppConfig {
    AppConfig {
        data_dir,
        dev_identity: None,
        use_local_transport: true,
        local_port: 0,
        oauth_port: pick_free_port(),
        env_client_id: Some("1586674817082593363".into()),
        ledger_addrs,
        env_official_invite: Some("https://discord.gg/silencecord-qa".into()),
        enforce_updates: false,
        update_manifest_url: String::new(),
        update_pubkey: None,
        disable_default_relays: true,
        platform,
    }
}

pub fn pick_free_port() -> u16 {
    let std_l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
    std_l.local_addr().expect("local_addr").port()
}

pub fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("silencecord-qa-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}
