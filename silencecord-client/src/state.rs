use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::widget::{container, image, qr_code, stack, text};
use iced::{Element, Length, Subscription, Task};
use silence_crypto::{DecryptingReader, IdentityKeys, PublicIdentity};
use silence_media::{decode_animated_gif, GifFrame, InMemoryVideoPlayer};
use silence_net::updater::{
    check_for_update, current_target_key, download_and_verify_archive, is_localhost_http,
    DownloadProgress, UpdateCheckResult,
};
use silence_net::{
    ArtiTorTransport, BlindRelayClient, ConnectionLog, LocalTcpTransport, NetStatus,
    OAuthLoginResult, PeerPresenceInfo, SilenceNode, Transport,
};
use silence_protocol::{
    current_timestamp_ms, format_ttl_label, ChatContent, DiscordProfile, DiscoveryCard,
    GroupInviteProposal, LedgerGuildDirectory, MediaPointer,
};
use silence_storage::{
    ContactRecord, EncryptedStore, GroupRecord, HandshakeRequestRecord, LocalProfile,
    RequestDirection, RequestStatus, StoredMessage,
};

use crate::platform::PlatformHooks;
use crate::theme;
use crate::views;

#[derive(Clone)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub dev_identity: Option<String>,
    pub use_local_transport: bool,
    pub local_port: u16,
    pub oauth_port: u16,
    pub env_client_id: Option<String>,
    pub ledger_addrs: Vec<String>,
    pub env_official_invite: Option<String>,
    pub enforce_updates: bool,
    pub update_manifest_url: String,
    pub update_pubkey: Option<String>,
    pub disable_default_relays: bool,
    pub platform: Arc<dyn PlatformHooks>,
}

impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig")
            .field("data_dir", &self.data_dir)
            .field("dev_identity", &self.dev_identity)
            .field("use_local_transport", &self.use_local_transport)
            .field("local_port", &self.local_port)
            .field("oauth_port", &self.oauth_port)
            .field("ledger_addrs", &self.ledger_addrs)
            .field("enforce_updates", &self.enforce_updates)
            .field("update_manifest_url", &self.update_manifest_url)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Screen {
    Updating,
    Login,
    Main,
}

#[derive(Clone, Debug)]
pub enum UpdateStage {
    Checking,
    Downloading { version: String, notes: String },
    Installing { version: String },
    Error(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveTab {
    Dms,
    Group([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisappearingPreset {
    Off,
    Secs30,
    Mins5,
    Hour1,
    Hours24,
    Days7,
}

impl DisappearingPreset {
    pub const ALL: &'static [DisappearingPreset] = &[
        DisappearingPreset::Off,
        DisappearingPreset::Secs30,
        DisappearingPreset::Mins5,
        DisappearingPreset::Hour1,
        DisappearingPreset::Hours24,
        DisappearingPreset::Days7,
    ];

    pub fn to_secs(self) -> Option<u64> {
        match self {
            DisappearingPreset::Off => None,
            DisappearingPreset::Secs30 => Some(30),
            DisappearingPreset::Mins5 => Some(300),
            DisappearingPreset::Hour1 => Some(3600),
            DisappearingPreset::Hours24 => Some(86_400),
            DisappearingPreset::Days7 => Some(7 * 86_400),
        }
    }

    pub fn from_secs(secs: Option<u64>) -> Self {
        match secs {
            None | Some(0) => DisappearingPreset::Off,
            Some(30) => DisappearingPreset::Secs30,
            Some(300) => DisappearingPreset::Mins5,
            Some(3600) => DisappearingPreset::Hour1,
            Some(86_400) => DisappearingPreset::Hours24,
            Some(604_800) => DisappearingPreset::Days7,
            Some(_) => DisappearingPreset::Off,
        }
    }
}

impl std::fmt::Display for DisappearingPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DisappearingPreset::Off => write!(f, "⏱ Off"),
            DisappearingPreset::Secs30 => write!(f, "⏱ 30s"),
            DisappearingPreset::Mins5 => write!(f, "⏱ 5m"),
            DisappearingPreset::Hour1 => write!(f, "⏱ 1h"),
            DisappearingPreset::Hours24 => write!(f, "⏱ 24h"),
            DisappearingPreset::Days7 => write!(f, "⏱ 7d"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerOption {
    pub guild_id: String,
    pub label: String,
}

impl std::fmt::Display for LedgerOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label)
    }
}

#[derive(Clone, Debug)]
pub enum Modal {
    None,
    BeginPrivateChat,
    CreateGroup { editing_group_id: Option<[u8; 32]> },
    GroupInvite { group_id: [u8; 32] },
    Settings,
    ConnectionLogs,
    SafetyNumber { contact_pubkey: [u8; 32] },
    ImageLightbox {
        media_id: [u8; 32],
        filename: String,
        handle: image::Handle,
    },
    VideoPlayer,
}

pub struct VideoModalState {
    pub filename: String,
    pub player: Arc<InMemoryVideoPlayer>,
    pub duration_ms: u64,
    pub current_ms: u64,
    pub playing: bool,
    pub current_frame: Option<image::Handle>,
    pub status: Option<String>,
}

pub struct GifAnimState {
    pub frames: Vec<GifFrame>,
    pub current_idx: usize,
    pub elapsed_ms: u64,
    pub handle: image::Handle,
}

pub struct AppState {
    pub config: AppConfig,
    pub screen: Screen,
    pub active_tab: ActiveTab,
    pub active_dm_group_id: Option<[u8; 32]>,
    pub modal: Modal,

    // Login
    pub oauth_client_id_input: String,
    pub login_ledger_addr_input: String,
    pub show_advanced_login: bool,
    pub oauth_in_progress: bool,
    pub oauth_error: Option<String>,
    /// Short-lived OAuth2 access token held ONLY in memory until initial ledger registration finishes.
    pub pending_oauth_token: Option<String>,

    // Node & identity
    pub node: Option<Arc<SilenceNode>>,
    pub my_pub: Option<PublicIdentity>,
    pub my_address: String,
    pub my_contact_uri: String,
    pub my_contact_qr: Option<qr_code::Data>,
    pub net_status: NetStatus,
    pub live_net_status: Arc<tokio::sync::RwLock<NetStatus>>,
    pub conn_log: ConnectionLog,
    pub local_profile: LocalProfile,

    // Cached data
    pub contacts: Vec<ContactRecord>,
    pub requests: Vec<HandshakeRequestRecord>,
    pub groups: Vec<GroupRecord>,
    pub messages: Vec<StoredMessage>,
    pub ledger_directories: Vec<LedgerGuildDirectory>,
    pub selected_ledger_guild_id: Option<String>,
    pub current_disappearing_ttl: Option<u64>,
    pub message_expirations: HashMap<[u8; 32], (u64, Option<u64>)>,
    pub peer_presence: HashMap<[u8; 32], PeerPresenceInfo>,
    pub official_invite_url: Option<String>,
    pub bot_invite_url: Option<String>,
    pub decrypted_images: HashMap<[u8; 32], image::Handle>,
    pub media_thumbnails: HashMap<[u8; 32], image::Handle>,
    pub embed_thumbnails: HashMap<String, image::Handle>,
    pub group_icon_handles: HashMap<[u8; 32], (Vec<u8>, image::Handle)>,
    pub group_icon_preview_handle: Option<image::Handle>,
    pub gif_animations: HashMap<[u8; 32], GifAnimState>,
    pub pending_media_downloads: HashSet<[u8; 32]>,
    pub media_downloads: HashMap<[u8; 32], (u64, u64)>,

    // Composer
    pub composer_text: String,
    pub reply_to_msg_id: Option<[u8; 32]>,
    pub send_embeds: bool,

    // Modals state
    pub handshake_target_input: String,
    pub handshake_intro_input: String,
    pub group_name_input: String,
    pub group_icon_bytes: Option<Vec<u8>>,
    pub selected_invite_contacts: HashSet<[u8; 32]>,
    pub invite_expiry_idx: usize, // 0=24h, 1=7d, 2=Never
    pub invite_max_uses_idx: usize, // 0=1, 1=5, 2=Unlimited
    pub generated_invite_uri: String,
    pub generated_invite_qr: Option<qr_code::Data>,
    pub join_invite_uri_input: String,
    pub settings_discoverable: bool,
    pub settings_appear_offline: bool,
    pub settings_ledger_addrs: Vec<String>,
    pub new_ledger_addr_input: String,
    pub settings_relays_input: String,
    pub settings_client_id_input: String,

    // Video player
    pub video_state: Option<VideoModalState>,
    pub active_video_ptr: Option<MediaPointer>,

    // Toast notification
    pub toast: Option<(String, u8)>,
    pub tick_counter: u64,

    // Mandatory auto-updater
    pub update_stage: UpdateStage,
    pub update_progress: DownloadProgress,
    pub last_bg_update_check_tick: u64,
    pub update_retry_count: u32,
}

#[derive(Clone, Debug)]
pub enum Message {
    // Auto-updater
    StartUpdateCheck,
    UpdateCheckFinished(Result<UpdateCheckResult, String>),
    UpdateInstallFinished(Result<PathBuf, String>),
    QuitApp,

    // Login
    OAuthClientIdChanged(String),
    LoginLedgerAddrChanged(String),
    ToggleAdvancedLogin,
    StartDiscordOAuth,
    CancelDiscordOAuth,
    DiscordOAuthFinished(Result<OAuthLoginResult, String>),
    ExistingProfileLoaded(Option<(DiscordProfile, String, Vec<String>)>),

    // Node lifecycle
    NodeReady(Result<NodeInitPayload, String>),
    Tick,
    RefreshResult(SnapshotData),
    NodeToast(String),
    RefreshLedger,
    LedgerRefreshFinished(Result<usize, String>),

    // Navigation
    SelectDmsTab,
    SelectGroupTab([u8; 32]),
    SelectDmContact([u8; 32]),
    SelectLedger(LedgerOption),
    OpenModal(Modal),
    CloseModal,
    CopyText(String, String),
    OpenUrl(String),

    // Handshakes
    HandshakeTargetChanged(String),
    HandshakeIntroChanged(String),
    SubmitHandshake,
    ShakeHandsWithLedgerMember(DiscoveryCard),
    HandshakeFinished(Result<String, String>),
    AcceptRequest([u8; 16]),
    RejectRequest([u8; 16], bool),
    RequestActionFinished(Result<Option<[u8; 32]>, String>),

    // Groups & Invites
    GroupNameChanged(String),
    PickGroupIcon,
    GroupIconPicked(Option<Vec<u8>>),
    ToggleInviteContact([u8; 32]),
    SubmitCreateOrEditGroup,
    GroupActionFinished(Result<[u8; 32], String>),
    SetInviteExpiry(usize),
    SetInviteMaxUses(usize),
    GenerateInviteLink,
    InviteLinkGenerated(Result<String, String>),
    SendDmGroupInvites,
    DmGroupInvitesSent(Result<usize, String>),
    JoinInviteUriChanged(String),
    SubmitJoinByInviteUri,
    AcceptGroupInviteCard(GroupInviteProposal),
    JoinGroupFinished(Result<String, String>),

    // Messaging
    ComposerChanged(String),
    ToggleSendEmbeds,
    SetReplyTo(Option<[u8; 32]>),
    SendMessage,
    SendReaction([u8; 32], String),
    SetDisappearingTimer(DisappearingPreset),
    DisappearingTimerSaved(Result<Option<u64>, String>),
    PickAndSendAttachment,
    AttachmentSent(Result<(), String>),
    MessageSent(Result<(), String>),

    // Media & Video
    DownloadMedia(MediaPointer),
    MediaLoaded {
        media_id: [u8; 32],
        mime: String,
        filename: String,
        plaintext: Option<Vec<u8>>,
        err: Option<String>,
    },
    SaveMediaToDisk(MediaPointer),
    OpenImageLightbox(MediaPointer),
    OpenVideoPlayer(MediaPointer),
    VideoPlayerReady(Result<VideoReadyPayload, String>),
    VideoTogglePlay,
    VideoSeekChanged(f32),
    VideoFrameDecoded(Result<(u64, u32, u32, Vec<u8>), String>),

    // Settings & Logs
    SettingsDiscoverableToggled(bool),
    SettingsAppearOfflineToggled(bool),
    NewLedgerAddrChanged(String),
    AddCommunityLedger,
    RemoveCommunityLedger(String),
    ReverifyLedgersWithDiscord,
    SettingsRelaysChanged(String),
    SettingsClientIdChanged(String),
    SaveSettings,
    SettingsSaved(Result<(), String>),
    ClearConnectionLogs,
    RetryConnection,
}

#[derive(Clone)]
pub struct NodeInitPayload {
    pub node: Arc<SilenceNode>,
    pub my_pub: PublicIdentity,
    pub my_address: String,
    pub my_contact_uri: String,
    pub net_status: NetStatus,
    pub profile: LocalProfile,
}

impl std::fmt::Debug for NodeInitPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeInitPayload")
            .field("my_address", &self.my_address)
            .field("net_status", &self.net_status)
            .finish()
    }
}

impl std::fmt::Debug for VideoReadyPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VideoReadyPayload")
            .field("filename", &self.filename)
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
}

#[derive(Clone)]
pub struct VideoReadyPayload {
    pub filename: String,
    pub player: Arc<InMemoryVideoPlayer>,
    pub duration_ms: u64,
    pub first_frame: Option<(u32, u32, Vec<u8>)>,
}

#[derive(Clone, Debug)]
pub struct SnapshotData {
    pub net_status: NetStatus,
    pub my_address: String,
    pub my_contact_uri: String,
    pub contacts: Vec<ContactRecord>,
    pub requests: Vec<HandshakeRequestRecord>,
    pub groups: Vec<GroupRecord>,
    pub messages: Vec<StoredMessage>,
    pub ledger_directories: Vec<LedgerGuildDirectory>,
    pub disappearing_ttl: Option<u64>,
    pub message_expirations: HashMap<[u8; 32], (u64, Option<u64>)>,
    pub purged_media_ids: Vec<[u8; 32]>,
    pub peer_presence: HashMap<[u8; 32], PeerPresenceInfo>,
    pub official_invite_url: Option<String>,
    pub bot_invite_url: Option<String>,
    pub media_downloads: HashMap<[u8; 32], (u64, u64)>,
}

impl AppState {
    pub fn boot(config: AppConfig) -> (Self, Task<Message>) {
        let initial_cid = config.env_client_id.clone().unwrap_or_default();
        let initial_ledgers = config.ledger_addrs.clone();
        let initial_ledger_str = initial_ledgers.join(", ");
        let show_advanced_login = initial_cid.trim().is_empty();
        let dev_mode = config.dev_identity.is_some();
        let initial_status = if config.use_local_transport {
            NetStatus::BootstrappingTor("Starting local dev transport".into())
        } else {
            NetStatus::BootstrappingTor("Starting embedded Tor".into())
        };
        let live_net_status = Arc::new(tokio::sync::RwLock::new(initial_status.clone()));
        let conn_log = ConnectionLog::new();
        conn_log.info(
            "App",
            format!(
                "SilenceCord started (mode={}, data_dir={})",
                if config.use_local_transport {
                    "local-dev"
                } else {
                    "embedded-tor"
                },
                config.data_dir.display()
            ),
        );

        let initial_screen = if config.enforce_updates {
            Screen::Updating
        } else if dev_mode {
            Screen::Main
        } else {
            Screen::Login
        };
        let update_progress = DownloadProgress::new();
        let state = Self {
            config: config.clone(),
            screen: initial_screen,
            active_tab: ActiveTab::Dms,
            active_dm_group_id: None,
            modal: Modal::None,
            oauth_client_id_input: initial_cid.clone(),
            login_ledger_addr_input: initial_ledger_str,
            show_advanced_login,
            oauth_in_progress: false,
            oauth_error: None,
            pending_oauth_token: None,
            node: None,
            my_pub: None,
            my_address: String::new(),
            my_contact_uri: String::new(),
            my_contact_qr: None,
            net_status: initial_status,
            live_net_status: Arc::clone(&live_net_status),
            conn_log: conn_log.clone(),
            local_profile: LocalProfile::default(),
            contacts: vec![],
            requests: vec![],
            groups: vec![],
            messages: vec![],
            ledger_directories: vec![],
            selected_ledger_guild_id: None,
            current_disappearing_ttl: None,
            message_expirations: HashMap::new(),
            peer_presence: HashMap::new(),
            official_invite_url: config.env_official_invite.clone(),
            bot_invite_url: None,
            decrypted_images: HashMap::new(),
            media_thumbnails: HashMap::new(),
            embed_thumbnails: HashMap::new(),
            group_icon_handles: HashMap::new(),
            group_icon_preview_handle: None,
            gif_animations: HashMap::new(),
            pending_media_downloads: HashSet::new(),
            media_downloads: HashMap::new(),
            composer_text: String::new(),
            reply_to_msg_id: None,
            send_embeds: true,
            handshake_target_input: String::new(),
            handshake_intro_input: String::new(),
            group_name_input: String::new(),
            group_icon_bytes: None,
            selected_invite_contacts: HashSet::new(),
            invite_expiry_idx: 1,
            invite_max_uses_idx: 1,
            generated_invite_uri: String::new(),
            generated_invite_qr: None,
            join_invite_uri_input: String::new(),
            settings_discoverable: true,
            settings_appear_offline: false,
            settings_ledger_addrs: initial_ledgers,
            new_ledger_addr_input: String::new(),
            settings_relays_input: LocalProfile::default().relays.join(", "),
            settings_client_id_input: initial_cid,
            video_state: None,
            active_video_ptr: None,
            toast: None,
            tick_counter: 0,
            update_stage: UpdateStage::Checking,
            update_progress,
            last_bg_update_check_tick: 0,
            update_retry_count: 0,
        };

        let task = if config.enforce_updates {
            state.spawn_update_check()
        } else {
            state.start_normal_boot()
        };

        (state, task)
    }

    fn spawn_update_check(&self) -> Task<Message> {
        let url = self.config.update_manifest_url.clone();
        let pubkey = self.config.update_pubkey.clone().unwrap_or_default();
        let current = env!("CARGO_PKG_VERSION").to_string();
        let target = current_target_key().to_string();
        Task::perform(
            async move {
                check_for_update(&url, &pubkey, &current, &target)
                    .await
                    .map_err(|e| e.to_string())
            },
            Message::UpdateCheckFinished,
        )
    }

    fn start_normal_boot(&self) -> Task<Message> {
        let config = self.config.clone();
        if let Some(dev_handle) = config.dev_identity.clone() {
            let profile = DiscordProfile {
                discord_id: format!("dev_{dev_handle}"),
                username: dev_handle.clone(),
                global_name: Some(dev_handle),
                avatar_hash: None,
            };
            Task::perform(
                init_node(
                    config,
                    Some(profile),
                    None,
                    vec![],
                    Arc::clone(&self.live_net_status),
                    self.conn_log.clone(),
                ),
                Message::NodeReady,
            )
        } else {
            Task::perform(try_load_existing_profile(config), |res| {
                Message::ExistingProfileLoaded(res.ok().flatten())
            })
        }
    }

    pub fn title(&self) -> String {
        if let Some(p) = &self.local_profile.discord_profile {
            format!("SilenceCord — @{}", p.username)
        } else {
            "SilenceCord".into()
        }
    }

    pub fn theme(&self) -> iced::Theme {
        theme::app_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        iced::time::every(Duration::from_millis(120)).map(|_| Message::Tick)
    }

    pub fn current_group_id(&self) -> Option<[u8; 32]> {
        match self.active_tab {
            ActiveTab::Dms => self.active_dm_group_id,
            ActiveTab::Group(gid) => Some(gid),
        }
    }

    pub fn current_group(&self) -> Option<&GroupRecord> {
        let gid = self.current_group_id()?;
        self.groups.iter().find(|g| g.metadata.group_id == gid)
    }

    pub fn pending_incoming_count(&self) -> usize {
        self.requests
            .iter()
            .filter(|r| r.direction == RequestDirection::Incoming && r.status == RequestStatus::Pending)
            .count()
    }

    pub fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), 32));
    }

    pub fn contact_name_for(&self, ed25519_pub: &[u8; 32]) -> String {
        if let Some(me) = &self.my_pub {
            if &me.ed25519_pub == ed25519_pub {
                return self
                    .local_profile
                    .discord_profile
                    .as_ref()
                    .map(|p| format!("{} (You)", p.display_name()))
                    .unwrap_or_else(|| "You".into());
            }
        }
        if let Some(c) = self
            .contacts
            .iter()
            .find(|c| &c.pub_identity.ed25519_pub == ed25519_pub)
        {
            return c.display_name();
        }
        for g in &self.groups {
            if let Some(m) = g
                .members
                .iter()
                .find(|m| &m.pub_identity.ed25519_pub == ed25519_pub)
            {
                if let Some(p) = &m.profile {
                    return p.display_name().to_string();
                }
            }
        }
        hex::encode(&ed25519_pub[..4])
    }

    fn trigger_refresh(&self) -> Task<Message> {
        let Some(node) = self.node.clone() else {
            return Task::none();
        };
        let active_gid = self.current_group_id();
        let is_main = self.screen == Screen::Main;
        Task::perform(
            async move {
                let _ = node.purge_expired_messages().await;
                let purged_media_ids = node.drain_purged_media_ids().await;
                if is_main {
                    if let Some(gid) = active_gid {
                        let _ = node.mark_group_viewed(&gid).await;
                    }
                }
                let contacts = node.list_contacts().await.unwrap_or_default();
                let requests = node.list_requests().await.unwrap_or_default();
                let groups = node.list_groups().await.unwrap_or_default();
                let (messages, disappearing_ttl, message_expirations) = if let Some(gid) = active_gid
                {
                    let msgs = node.list_ordered_messages(&gid).await.unwrap_or_default();
                    let ttl = node.get_group_disappearing_ttl(&gid).await.ok().flatten();
                    let exps = node.list_group_expirations(&gid).await.unwrap_or_default();
                    (msgs, ttl, exps)
                } else {
                    (vec![], None, HashMap::new())
                };
                let ledger_directories = node.list_ledger_directories().await;
                let peer_presence = node.peer_presence_map().await;
                let (official_invite_url, bot_invite_url) = node.ledger_links().await;
                let media_downloads = node.active_media_downloads().await;
                SnapshotData {
                    net_status: node.net_status(),
                    my_address: node.my_address(),
                    my_contact_uri: node.my_contact_uri().await.unwrap_or_default(),
                    contacts,
                    requests,
                    groups,
                    messages,
                    ledger_directories,
                    disappearing_ttl,
                    message_expirations,
                    purged_media_ids,
                    peer_presence,
                    official_invite_url,
                    bot_invite_url,
                    media_downloads,
                }
            },
            Message::RefreshResult,
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            // ---- Mandatory Auto-Updater ----
            Message::StartUpdateCheck => {
                self.update_retry_count = self.update_retry_count.saturating_add(1);
                self.screen = Screen::Updating;
                self.update_stage = UpdateStage::Checking;
                self.conn_log.info("Updater", "Checking for signed release updates…");
                self.spawn_update_check()
            }
            Message::UpdateCheckFinished(Ok(UpdateCheckResult::UpToDate {
                latest_version, ..
            })) => {
                self.conn_log.success(
                    "Updater",
                    format!("Client is up to date (v{latest_version})"),
                );
                if self.screen == Screen::Updating {
                    self.screen = if self.config.dev_identity.is_some() {
                        Screen::Main
                    } else {
                        Screen::Login
                    };
                    return self.start_normal_boot();
                }
                Task::none()
            }
            Message::UpdateCheckFinished(Ok(UpdateCheckResult::UpdateAvailable {
                latest_version,
                notes,
                target,
                ..
            })) => {
                self.conn_log.info(
                    "Updater",
                    format!("Mandatory update available: v{latest_version} — downloading…"),
                );
                self.screen = Screen::Updating;
                self.update_stage = UpdateStage::Downloading {
                    version: latest_version.clone(),
                    notes,
                };
                self.update_progress.reset(target.size);
                let progress = self.update_progress.clone();
                let allow_localhost = is_localhost_http(&self.config.update_manifest_url);
                let platform = Arc::clone(&self.config.platform);
                Task::perform(
                    async move {
                        let archive_bytes =
                            download_and_verify_archive(&target, allow_localhost, progress)
                                .await
                                .map_err(|e| e.to_string())?;
                        let kind = target.archive.clone();
                        platform.install_update(archive_bytes, kind).await
                    },
                    Message::UpdateInstallFinished,
                )
            }
            Message::UpdateCheckFinished(Err(err)) => {
                self.conn_log.error("Updater", format!("Update check failed: {err}"));
                if self.screen == Screen::Updating {
                    self.update_stage = UpdateStage::Error(err);
                }
                Task::none()
            }
            Message::UpdateInstallFinished(Ok(exe_path)) => {
                self.update_stage = UpdateStage::Installing {
                    version: "latest".into(),
                };
                if let Err(e) = self.config.platform.relaunch_and_exit(&exe_path) {
                    self.update_stage =
                        UpdateStage::Error(format!("Update installed, failed to relaunch: {e}"));
                }
                Task::none()
            }
            Message::UpdateInstallFinished(Err(err)) => {
                self.conn_log.error("Updater", format!("Update install failed: {err}"));
                self.screen = Screen::Updating;
                self.update_stage = UpdateStage::Error(format!("Update failed: {err}"));
                Task::none()
            }
            Message::QuitApp => {
                self.config.platform.quit_app();
                Task::none()
            }

            // ---- OAuth2 Login ----
            Message::OAuthClientIdChanged(val) => {
                self.oauth_client_id_input = val;
                Task::none()
            }
            Message::LoginLedgerAddrChanged(val) => {
                self.login_ledger_addr_input = val;
                Task::none()
            }
            Message::ToggleAdvancedLogin => {
                self.show_advanced_login = !self.show_advanced_login;
                Task::none()
            }
            Message::StartDiscordOAuth => {
                let cid = self.oauth_client_id_input.trim().to_string();
                if cid.is_empty() {
                    self.show_advanced_login = true;
                    self.oauth_error =
                        Some("Enter your Discord Application Client ID under Advanced first.".into());
                    return Task::none();
                }
                self.oauth_error = None;
                self.oauth_in_progress = true;
                self.conn_log.info(
                    "OAuth2",
                    format!("Starting Discord OAuth2 PKCE flow on loopback port {}", self.config.oauth_port),
                );
                let port = self.config.oauth_port;
                let platform = Arc::clone(&self.config.platform);
                Task::perform(
                    async move { platform.run_oauth(cid, port).await },
                    Message::DiscordOAuthFinished,
                )
            }
            Message::CancelDiscordOAuth => {
                self.oauth_in_progress = false;
                self.oauth_error = Some("Sign-in cancelled.".into());
                self.conn_log.warn("OAuth2", "Sign-in cancelled by user");
                Task::none()
            }
            Message::ExistingProfileLoaded(Some((profile, saved_cid, saved_ledgers))) => {
                if !saved_cid.is_empty() && self.oauth_client_id_input.is_empty() {
                    self.oauth_client_id_input = saved_cid.clone();
                    self.settings_client_id_input = saved_cid;
                    self.show_advanced_login = false;
                }
                if !saved_ledgers.is_empty() {
                    for addr in &saved_ledgers {
                        if !self.settings_ledger_addrs.iter().any(|a| a == addr) {
                            self.settings_ledger_addrs.push(addr.clone());
                        }
                    }
                    if self.login_ledger_addr_input.is_empty() {
                        self.login_ledger_addr_input = saved_ledgers.join(", ");
                    }
                }
                self.local_profile.discord_profile = Some(profile.clone());
                self.screen = Screen::Main;
                if self.node.is_none() {
                    let cfg = self.config.clone();
                    let live = Arc::clone(&self.live_net_status);
                    let log = self.conn_log.clone();
                    let cid_opt = Some(self.oauth_client_id_input.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let ledger_override = parse_ledger_addrs(&self.login_ledger_addr_input);
                    return Task::perform(
                        init_node(cfg, Some(profile), cid_opt, ledger_override, live, log),
                        Message::NodeReady,
                    );
                }
                Task::none()
            }
            Message::ExistingProfileLoaded(None) => Task::none(),
            Message::DiscordOAuthFinished(Ok(result)) => {
                self.oauth_in_progress = false;
                self.oauth_error = None;
                self.conn_log.success(
                    "OAuth2",
                    format!(
                        "Verified Discord handle @{} ({} server(s) visible)",
                        result.profile.username,
                        result.guilds.len()
                    ),
                );
                self.local_profile.discord_profile = Some(result.profile.clone());
                self.pending_oauth_token = Some(result.access_token);
                self.screen = Screen::Main;
                if self.node.is_none() {
                    let cfg = self.config.clone();
                    let live = Arc::clone(&self.live_net_status);
                    let log = self.conn_log.clone();
                    let cid_opt = Some(self.oauth_client_id_input.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let ledger_override = parse_ledger_addrs(&self.login_ledger_addr_input);
                    return Task::perform(
                        init_node(cfg, Some(result.profile), cid_opt, ledger_override, live, log),
                        Message::NodeReady,
                    );
                }
                let node = self.node.clone().unwrap();
                let tok = self.pending_oauth_token.take();
                return Task::perform(
                    async move {
                        node.register_with_ledger(tok)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(node.list_ledger_directories().await.len())
                    },
                    Message::LedgerRefreshFinished,
                );
            }
            Message::DiscordOAuthFinished(Err(err)) => {
                if self.oauth_in_progress {
                    self.oauth_in_progress = false;
                    self.conn_log.error("OAuth2", format!("Sign-in failed: {err}"));
                    self.oauth_error = Some(err);
                }
                Task::none()
            }

            // ---- Node Init & Tick ----
            Message::NodeReady(Ok(payload)) => {
                self.my_pub = Some(payload.my_pub);
                self.my_address = payload.my_address;
                self.my_contact_qr = qr_code::Data::new(payload.my_contact_uri.as_bytes()).ok();
                self.my_contact_uri = payload.my_contact_uri;
                self.net_status = payload.net_status;
                self.local_profile = payload.profile.clone();
                self.settings_discoverable = payload.profile.discoverable_by_handle;
                self.settings_appear_offline = payload.profile.appear_offline;
                self.settings_ledger_addrs = payload.profile.ledger_addrs.clone();
                self.settings_relays_input = payload.profile.relays.join(", ");
                if !payload.profile.discord_client_id.is_empty() {
                    self.settings_client_id_input = payload.profile.discord_client_id.clone();
                    self.oauth_client_id_input = payload.profile.discord_client_id.clone();
                }
                if !payload.profile.official_server_invite.is_empty() {
                    self.official_invite_url = Some(payload.profile.official_server_invite.clone());
                }
                payload.node.spawn_background_relay_sync();
                let node_for_reg = payload.node.clone();
                let tok = self.pending_oauth_token.take();
                self.node = Some(payload.node);
                self.show_toast("SilenceCord node online");
                let mut tasks = vec![self.trigger_refresh()];
                if let Some(t) = tok {
                    tasks.push(Task::perform(
                        async move {
                            node_for_reg
                                .register_with_ledger(Some(t))
                                .await
                                .map_err(|e| e.to_string())?;
                            Ok(node_for_reg.list_ledger_directories().await.len())
                        },
                        Message::LedgerRefreshFinished,
                    ));
                }
                Task::batch(tasks)
            }
            Message::NodeReady(Err(err)) => {
                self.net_status = NetStatus::Error(err.clone());
                if let Ok(mut g) = self.live_net_status.try_write() {
                    *g = NetStatus::Error(err.clone());
                }
                self.conn_log.error("Node", format!("Initialization failed: {err}"));
                self.show_toast(format!("Node error: {err}"));
                Task::none()
            }
            Message::Tick => {
                self.tick_counter += 1;
                if let Ok(st) = self.live_net_status.try_read() {
                    self.net_status = st.clone();
                }
                if let Some((_, ttl)) = &mut self.toast {
                    if *ttl == 0 {
                        self.toast = None;
                    } else {
                        *ttl -= 1;
                    }
                }

                // Animate GIF frames smoothly in memory
                for anim in self.gif_animations.values_mut() {
                    if anim.frames.len() > 1 {
                        anim.elapsed_ms += 120;
                        let delay = anim.frames[anim.current_idx].delay_ms;
                        if anim.elapsed_ms >= delay {
                            anim.elapsed_ms = 0;
                            anim.current_idx = (anim.current_idx + 1) % anim.frames.len();
                            let f = &anim.frames[anim.current_idx];
                            anim.handle = image::Handle::from_rgba(f.width, f.height, f.rgba.clone());
                        }
                    }
                }

                // Advance video playback when playing
                let mut tasks = Vec::new();
                if let Some(vs) = &mut self.video_state {
                    if vs.playing && vs.duration_ms > 0 {
                        vs.current_ms = (vs.current_ms + 120).min(vs.duration_ms);
                        if vs.current_ms >= vs.duration_ms {
                            vs.playing = false;
                        }
                        let ts = vs.current_ms;
                        let player = Arc::clone(&vs.player);
                        tasks.push(Task::perform(
                            async move {
                                tokio::task::spawn_blocking(move || {
                                    player
                                        .decode_frame_at(ts, 720)
                                        .map(|f| (ts, f.width, f.height, f.rgba))
                                        .map_err(|e| e.to_string())
                                })
                                .await
                                .map_err(|e| e.to_string())?
                            },
                            Message::VideoFrameDecoded,
                        ));
                    }
                }

                // Poll node snapshot every ~600ms
                if self.node.is_some() && self.tick_counter % 5 == 0 {
                    tasks.push(self.trigger_refresh());
                }

                // Re-check for mandatory signed updates every 6 hours while running (180,000 * 120ms)
                if self.config.enforce_updates
                    && self.screen == Screen::Main
                    && self.tick_counter.saturating_sub(self.last_bg_update_check_tick) >= 180_000
                {
                    self.last_bg_update_check_tick = self.tick_counter;
                    tasks.push(self.spawn_update_check());
                }

                Task::batch(tasks)
            }
            Message::RefreshResult(snap) => {
                self.net_status = snap.net_status;
                if self.my_contact_uri != snap.my_contact_uri && !snap.my_contact_uri.is_empty() {
                    self.my_contact_qr = qr_code::Data::new(snap.my_contact_uri.as_bytes()).ok();
                    self.my_contact_uri = snap.my_contact_uri;
                }
                self.my_address = snap.my_address;
                self.contacts = snap.contacts;
                self.requests = snap.requests;
                self.groups = snap.groups;
                self.messages = snap.messages;
                self.ledger_directories = snap.ledger_directories;
                self.current_disappearing_ttl = snap.disappearing_ttl;
                self.message_expirations = snap.message_expirations;
                // Default ledger dropdown to the first/official server when unset or removed.
                let selected_valid = self
                    .selected_ledger_guild_id
                    .as_ref()
                    .map(|id| self.ledger_directories.iter().any(|d| &d.guild_id == id))
                    .unwrap_or(false);
                if !selected_valid {
                    self.selected_ledger_guild_id =
                        self.ledger_directories.first().map(|d| d.guild_id.clone());
                }
                // Evict any media handles whose backing messages expired.
                for media_id in &snap.purged_media_ids {
                    self.decrypted_images.remove(media_id);
                    self.media_thumbnails.remove(media_id);
                    self.gif_animations.remove(media_id);
                    self.pending_media_downloads.remove(media_id);
                    if self
                        .active_video_ptr
                        .as_ref()
                        .map(|p| &p.media_id == media_id)
                        .unwrap_or(false)
                    {
                        self.active_video_ptr = None;
                        self.video_state = None;
                        if matches!(self.modal, Modal::VideoPlayer) {
                            self.modal = Modal::None;
                        }
                    }
                    if let Modal::ImageLightbox { media_id: open_id, .. } = &self.modal {
                        if open_id == media_id {
                            self.modal = Modal::None;
                        }
                    }
                }
                self.peer_presence = snap.peer_presence;
                if snap.official_invite_url.is_some() {
                    self.official_invite_url = snap.official_invite_url;
                }
                if snap.bot_invite_url.is_some() {
                    self.bot_invite_url = snap.bot_invite_url;
                }
                self.media_downloads = snap.media_downloads;

                // Cache decoded RGBA image handles once per media/embed/group so `view()` never
                // recreates `image::Handle::from_bytes(...)` IDs (which made thumbnails collapse to
                // 0px and re-decode every 600ms tick).
                for g in &self.groups {
                    let gid = g.metadata.group_id;
                    if let Some(icon_bytes) = &g.metadata.icon_png {
                        let needs_update = match self.group_icon_handles.get(&gid) {
                            Some((prev, _)) => prev != icon_bytes,
                            None => true,
                        };
                        if needs_update {
                            if let Some(handle) = decode_rgba_handle(icon_bytes) {
                                self.group_icon_handles
                                    .insert(gid, (icon_bytes.clone(), handle));
                            }
                        }
                    } else {
                        self.group_icon_handles.remove(&gid);
                    }
                }
                for sm in &self.messages {
                    if let ChatContent::Text {
                        embeds,
                        attachments,
                        ..
                    } = sm.msg.content.unwrap_inner()
                    {
                        for em in embeds {
                            if !self.embed_thumbnails.contains_key(&em.url) {
                                if let Some(thumb) = &em.thumbnail_bytes {
                                    if let Some(handle) = decode_rgba_handle(thumb) {
                                        self.embed_thumbnails.insert(em.url.clone(), handle);
                                    }
                                }
                            }
                        }
                        for ptr in attachments {
                            if !self.media_thumbnails.contains_key(&ptr.media_id) {
                                if let Some(thumb) = &ptr.thumbnail_bytes {
                                    if let Some(handle) = decode_rgba_handle(thumb) {
                                        self.media_thumbnails.insert(ptr.media_id, handle);
                                    }
                                }
                            }
                        }
                    }
                }

                // Automatically decrypt any inline or locally-cached image/GIF previews in memory
                let mut img_tasks = Vec::new();
                if let Some(node) = self.node.clone() {
                    for sm in &self.messages {
                        if let ChatContent::Text { attachments, .. } = sm.msg.content.unwrap_inner() {
                            for ptr in attachments {
                                if (ptr.is_image() || ptr.is_gif())
                                    && !self.decrypted_images.contains_key(&ptr.media_id)
                                    && !self.gif_animations.contains_key(&ptr.media_id)
                                    && !self.pending_media_downloads.contains(&ptr.media_id)
                                {
                                    if ptr.inline_ciphertext.is_some() {
                                        self.pending_media_downloads.insert(ptr.media_id);
                                        let n = node.clone();
                                        let p = ptr.clone();
                                        img_tasks.push(Task::perform(
                                            async move { decrypt_media_task(n, p).await },
                                            |r| r,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                Task::batch(img_tasks)
            }
            Message::NodeToast(t) => {
                self.show_toast(t);
                Task::none()
            }
            Message::RefreshLedger => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                self.show_toast("Refreshing server phonebooks…");
                Task::perform(
                    async move {
                        node.refresh_ledger_directory()
                            .await
                            .map(|dirs| dirs.len())
                            .map_err(|e| e.to_string())
                    },
                    Message::LedgerRefreshFinished,
                )
            }
            Message::LedgerRefreshFinished(Ok(n)) => {
                self.show_toast(format!("Synced {n} server ledger(s)"));
                self.trigger_refresh()
            }
            Message::LedgerRefreshFinished(Err(err)) => {
                self.show_toast(format!("Ledger sync: {err}"));
                Task::none()
            }

            // ---- Navigation ----
            Message::SelectDmsTab => {
                self.active_tab = ActiveTab::Dms;
                self.reply_to_msg_id = None;
                self.trigger_refresh()
            }
            Message::SelectGroupTab(gid) => {
                self.active_tab = ActiveTab::Group(gid);
                self.reply_to_msg_id = None;
                self.trigger_refresh()
            }
            Message::SelectDmContact(dm_gid) => {
                self.active_tab = ActiveTab::Dms;
                self.active_dm_group_id = Some(dm_gid);
                self.reply_to_msg_id = None;
                self.trigger_refresh()
            }
            Message::SelectLedger(opt) => {
                self.selected_ledger_guild_id = Some(opt.guild_id);
                Task::none()
            }
            Message::OpenModal(m) => {
                if let Modal::CreateGroup { editing_group_id } = &m {
                    if let Some(gid) = editing_group_id {
                        if let Some(g) = self.groups.iter().find(|g| &g.metadata.group_id == gid) {
                            self.group_name_input = g.metadata.name.clone();
                            self.group_icon_bytes = g.metadata.icon_png.clone();
                            self.group_icon_preview_handle = g
                                .metadata
                                .icon_png
                                .as_deref()
                                .and_then(decode_rgba_handle);
                        }
                    } else {
                        self.group_name_input.clear();
                        self.group_icon_bytes = None;
                        self.group_icon_preview_handle = None;
                        self.selected_invite_contacts.clear();
                    }
                }
                if matches!(m, Modal::GroupInvite { .. }) {
                    self.selected_invite_contacts.clear();
                    self.generated_invite_uri.clear();
                    self.generated_invite_qr = None;
                }
                self.modal = m;
                Task::none()
            }
            Message::CloseModal => {
                self.modal = Modal::None;
                self.video_state = None;
                self.active_video_ptr = None;
                Task::none()
            }
            Message::CopyText(value, label) => {
                self.show_toast(format!("Copied {label}"));
                self.config.platform.write_clipboard(value)
            }
            Message::OpenUrl(u) => {
                self.config.platform.open_url(&u);
                Task::none()
            }

            // ---- Handshakes ----
            Message::HandshakeTargetChanged(v) => {
                self.handshake_target_input = v;
                Task::none()
            }
            Message::HandshakeIntroChanged(v) => {
                self.handshake_intro_input = v;
                Task::none()
            }
            Message::SubmitHandshake => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let target = self.handshake_target_input.trim().to_string();
                let intro = self.handshake_intro_input.trim().to_string();
                if target.is_empty() {
                    self.show_toast("Enter a @handle or silence://add/ link");
                    return Task::none();
                }
                Task::perform(
                    async move {
                        let res = if target.starts_with("silence://add/") {
                            node.start_handshake_by_uri(&target, &intro).await
                        } else {
                            node.start_handshake_by_handle(&target, &intro).await
                        };
                        res.map(|_| format!("Private chat request sent to {target}"))
                            .map_err(|e| e.to_string())
                    },
                    Message::HandshakeFinished,
                )
            }
            Message::ShakeHandsWithLedgerMember(card) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let handle = card.display_handle();
                let my_name = self
                    .local_profile
                    .discord_profile
                    .as_ref()
                    .map(|p| format!("@{}", p.username))
                    .unwrap_or_else(|| "a SilenceCord user".into());
                let intro = format!("Hi from {my_name} via SilenceCord server ledger!");
                Task::perform(
                    async move {
                        node.start_handshake_from_card(card, &intro)
                            .await
                            .map(|_| format!("Handshake sent to {handle}!"))
                            .map_err(|e| e.to_string())
                    },
                    Message::HandshakeFinished,
                )
            }
            Message::HandshakeFinished(Ok(msg)) => {
                self.handshake_target_input.clear();
                self.handshake_intro_input.clear();
                self.modal = Modal::None;
                self.show_toast(msg);
                self.trigger_refresh()
            }
            Message::HandshakeFinished(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }
            Message::AcceptRequest(req_id) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                Task::perform(
                    async move {
                        node.accept_handshake(&req_id)
                            .await
                            .map(Some)
                            .map_err(|e| e.to_string())
                    },
                    Message::RequestActionFinished,
                )
            }
            Message::RejectRequest(req_id, block) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                Task::perform(
                    async move {
                        node.reject_handshake(&req_id, block)
                            .await
                            .map(|_| None)
                            .map_err(|e| e.to_string())
                    },
                    Message::RequestActionFinished,
                )
            }
            Message::RequestActionFinished(Ok(Some(dm_gid))) => {
                self.active_tab = ActiveTab::Dms;
                self.active_dm_group_id = Some(dm_gid);
                self.show_toast("Encrypted 1-on-1 DM established!");
                self.trigger_refresh()
            }
            Message::RequestActionFinished(Ok(None)) => self.trigger_refresh(),
            Message::RequestActionFinished(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }

            // ---- Groups & Invites ----
            Message::GroupNameChanged(v) => {
                self.group_name_input = v;
                Task::none()
            }
            Message::PickGroupIcon => {
                let platform = Arc::clone(&self.config.platform);
                Task::perform(
                    async move {
                        let (file_name, bytes) = platform.pick_image_file().await?;
                        let prep = silence_media::strip_exif_and_prepare(
                            &bytes,
                            &silence_media::guess_mime(&file_name, &bytes),
                        )
                        .ok()?;
                        Some(prep.thumbnail_png)
                    },
                    Message::GroupIconPicked,
                )
            }
            Message::GroupIconPicked(bytes) => {
                if let Some(ref raw) = bytes {
                    self.group_icon_preview_handle = decode_rgba_handle(raw);
                    self.group_icon_bytes = bytes;
                    self.show_toast("Group icon stripped of EXIF & loaded");
                }
                Task::none()
            }
            Message::ToggleInviteContact(pk) => {
                if !self.selected_invite_contacts.remove(&pk) {
                    self.selected_invite_contacts.insert(pk);
                }
                Task::none()
            }
            Message::SubmitCreateOrEditGroup => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let name = self.group_name_input.trim().to_string();
                if name.is_empty() {
                    self.show_toast("Please enter a group name");
                    return Task::none();
                }
                let icon = self.group_icon_bytes.clone();
                let editing = match self.modal {
                    Modal::CreateGroup { editing_group_id } => editing_group_id,
                    _ => None,
                };
                let contacts: Vec<[u8; 32]> =
                    self.selected_invite_contacts.iter().copied().collect();

                Task::perform(
                    async move {
                        if let Some(gid) = editing {
                            node.update_group_metadata(&gid, &name, icon)
                                .await
                                .map(|_| gid)
                                .map_err(|e| e.to_string())
                        } else {
                            node.create_group(&name, icon, &contacts)
                                .await
                                .map_err(|e| e.to_string())
                        }
                    },
                    Message::GroupActionFinished,
                )
            }
            Message::GroupActionFinished(Ok(gid)) => {
                self.modal = Modal::None;
                self.active_tab = ActiveTab::Group(gid);
                self.show_toast("Encrypted group saved");
                self.trigger_refresh()
            }
            Message::GroupActionFinished(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }
            Message::SetInviteExpiry(idx) => {
                self.invite_expiry_idx = idx;
                Task::none()
            }
            Message::SetInviteMaxUses(idx) => {
                self.invite_max_uses_idx = idx;
                Task::none()
            }
            Message::GenerateInviteLink => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Modal::GroupInvite { group_id } = self.modal else {
                    return Task::none();
                };
                let exp = match self.invite_expiry_idx {
                    0 => Some(24 * 3600),
                    1 => Some(7 * 24 * 3600),
                    _ => None,
                };
                let max_uses = match self.invite_max_uses_idx {
                    0 => Some(1),
                    1 => Some(5),
                    _ => None,
                };
                Task::perform(
                    async move {
                        node.create_invite_link(&group_id, exp, max_uses)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::InviteLinkGenerated,
                )
            }
            Message::InviteLinkGenerated(Ok(uri)) => {
                self.generated_invite_qr = qr_code::Data::new(uri.as_bytes()).ok();
                self.generated_invite_uri = uri;
                self.show_toast("Custom invite link generated (contains NO group keys)");
                Task::none()
            }
            Message::InviteLinkGenerated(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }
            Message::SendDmGroupInvites => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Modal::GroupInvite { group_id } = self.modal else {
                    return Task::none();
                };
                let pks: Vec<[u8; 32]> = self.selected_invite_contacts.iter().copied().collect();
                if pks.is_empty() {
                    self.show_toast("Select at least one contact");
                    return Task::none();
                }
                Task::perform(
                    async move {
                        node.invite_contacts_to_group(&group_id, &pks)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::DmGroupInvitesSent,
                )
            }
            Message::DmGroupInvitesSent(Ok(n)) => {
                self.selected_invite_contacts.clear();
                self.show_toast(format!("Sent {n} encrypted group invite card(s) via DMs"));
                self.trigger_refresh()
            }
            Message::DmGroupInvitesSent(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }
            Message::JoinInviteUriChanged(v) => {
                self.join_invite_uri_input = v;
                Task::none()
            }
            Message::SubmitJoinByInviteUri => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let uri = self.join_invite_uri_input.trim().to_string();
                if uri.is_empty() {
                    return Task::none();
                }
                Task::perform(
                    async move {
                        node.join_group_by_invite_uri(&uri)
                            .await
                            .map(|_| "Join request sent — waiting for MLS Welcome!".to_string())
                            .map_err(|e| e.to_string())
                    },
                    Message::JoinGroupFinished,
                )
            }
            Message::AcceptGroupInviteCard(proposal) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                Task::perform(
                    async move {
                        node.accept_group_invite_card(&proposal)
                            .await
                            .map(|_| format!("Joining '{}' over MLS…", proposal.group_name))
                            .map_err(|e| e.to_string())
                    },
                    Message::JoinGroupFinished,
                )
            }
            Message::JoinGroupFinished(Ok(msg)) => {
                self.join_invite_uri_input.clear();
                self.modal = Modal::None;
                self.show_toast(msg);
                self.trigger_refresh()
            }
            Message::JoinGroupFinished(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }

            // ---- Messaging ----
            Message::ComposerChanged(v) => {
                self.composer_text = v;
                Task::none()
            }
            Message::ToggleSendEmbeds => {
                self.send_embeds = !self.send_embeds;
                Task::none()
            }
            Message::SetReplyTo(id) => {
                self.reply_to_msg_id = id;
                Task::none()
            }
            Message::SendMessage => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Some(gid) = self.current_group_id() else {
                    return Task::none();
                };
                let body = self.composer_text.trim().to_string();
                if body.is_empty() {
                    return Task::none();
                }
                let reply_to = self.reply_to_msg_id.take();
                let embeds = self.send_embeds;
                self.composer_text.clear();
                Task::perform(
                    async move {
                        node.send_text_message(&gid, &body, reply_to, embeds)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::MessageSent,
                )
            }
            Message::SendReaction(target_msg_id, emoji) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Some(gid) = self.current_group_id() else {
                    return Task::none();
                };
                let add = if let Some(me) = &self.my_pub {
                    let reactions = aggregate_reactions(&self.messages);
                    !reactions
                        .get(&target_msg_id)
                        .and_then(|list| list.iter().find(|(e, _)| e == &emoji))
                        .map(|(_, senders)| senders.contains(&me.ed25519_pub))
                        .unwrap_or(false)
                } else {
                    true
                };
                Task::perform(
                    async move {
                        node.send_reaction(&gid, target_msg_id, &emoji, add)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::MessageSent,
                )
            }
            Message::SetDisappearingTimer(preset) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Some(gid) = self.current_group_id() else {
                    return Task::none();
                };
                let ttl = preset.to_secs();
                self.current_disappearing_ttl = ttl;
                Task::perform(
                    async move {
                        node.set_group_disappearing_ttl(&gid, ttl)
                            .await
                            .map(|_| ttl)
                            .map_err(|e| e.to_string())
                    },
                    Message::DisappearingTimerSaved,
                )
            }
            Message::DisappearingTimerSaved(Ok(ttl)) => {
                self.current_disappearing_ttl = ttl;
                let msg = match ttl {
                    Some(s) => format!("Disappearing messages set to {}", format_ttl_label(s)),
                    None => "Disappearing messages turned off".into(),
                };
                self.show_toast(msg);
                self.trigger_refresh()
            }
            Message::DisappearingTimerSaved(Err(err)) => {
                self.show_toast(format!("Timer update failed: {err}"));
                Task::none()
            }
            Message::MessageSent(Ok(())) => self.trigger_refresh(),
            Message::MessageSent(Err(err)) => {
                self.show_toast(format!("Send failed: {err}"));
                Task::none()
            }
            Message::PickAndSendAttachment => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let Some(gid) = self.current_group_id() else {
                    return Task::none();
                };
                let caption = self.composer_text.trim().to_string();
                self.composer_text.clear();
                let platform = Arc::clone(&self.config.platform);
                Task::perform(
                    async move {
                        let Some(path) = platform.pick_attachment_file().await else {
                            return Ok(());
                        };
                        node.send_file_attachment(&gid, &path, &caption)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::AttachmentSent,
                )
            }
            Message::AttachmentSent(Ok(())) => {
                self.show_toast("Encrypted media sent (EXIF stripped)");
                self.trigger_refresh()
            }
            Message::AttachmentSent(Err(err)) => {
                self.show_toast(format!("Upload failed: {err}"));
                Task::none()
            }

            // ---- Media & In-Memory Video Player ----
            Message::DownloadMedia(ptr) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                if !self.pending_media_downloads.insert(ptr.media_id) {
                    return Task::none();
                }
                Task::perform(
                    async move { decrypt_media_task(node, ptr).await },
                    |r| r,
                )
            }
            Message::MediaLoaded {
                media_id,
                mime,
                filename,
                plaintext,
                err,
            } => {
                self.pending_media_downloads.remove(&media_id);
                if let Some(e) = err {
                    self.show_toast(format!("Media error ({filename}): {e}"));
                    return Task::none();
                }
                if let Some(bytes) = plaintext {
                    if mime == "image/gif" {
                        if let Ok(frames) = decode_animated_gif(&bytes) {
                            if let Some(first) = frames.first() {
                                let handle = image::Handle::from_rgba(
                                    first.width,
                                    first.height,
                                    first.rgba.clone(),
                                );
                                self.decrypted_images.insert(media_id, handle.clone());
                                self.gif_animations.insert(
                                    media_id,
                                    GifAnimState {
                                        frames,
                                        current_idx: 0,
                                        elapsed_ms: 0,
                                        handle,
                                    },
                                );
                            }
                        }
                    } else if mime.starts_with("image/") {
                        if let Some(handle) = decode_rgba_handle(&bytes) {
                            self.decrypted_images.insert(media_id, handle);
                        }
                    }
                }
                Task::none()
            }
            Message::SaveMediaToDisk(ptr) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let platform = Arc::clone(&self.config.platform);
                Task::perform(
                    async move {
                        let ct = node.download_media(&ptr).await.map_err(|e| e.to_string())?;
                        let plain = DecryptingReader::new(Cursor::new(&ct), &ptr.file_key)
                            .and_then(|r| r.read_all())
                            .map_err(|e| e.to_string())?;
                        match platform.save_file(ptr.filename.clone(), plain).await? {
                            Some(_) => Ok(format!("Saved decrypted copy of {}", ptr.filename)),
                            None => Ok("Save cancelled".into()),
                        }
                    },
                    |res: Result<String, String>| match res {
                        Ok(s) => Message::NodeToast(s),
                        Err(e) => Message::NodeToast(format!("Save failed: {e}")),
                    },
                )
            }
            Message::OpenImageLightbox(ptr) => {
                if let Some(handle) = self.decrypted_images.get(&ptr.media_id).cloned() {
                    self.modal = Modal::ImageLightbox {
                        media_id: ptr.media_id,
                        filename: ptr.filename,
                        handle,
                    };
                }
                Task::none()
            }
            Message::OpenVideoPlayer(ptr) => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                self.modal = Modal::VideoPlayer;
                self.video_state = None;
                self.active_video_ptr = Some(ptr.clone());
                Task::perform(
                    async move {
                        let ct = node.download_media(&ptr).await.map_err(|e| e.to_string())?;
                        let key = ptr.file_key;
                        let filename = ptr.filename.clone();
                        tokio::task::spawn_blocking(move || {
                            let player = Arc::new(
                                InMemoryVideoPlayer::from_encrypted_bytes(ct, key)
                                    .map_err(|e| e.to_string())?,
                            );
                            let dur = player.duration_ms.max(ptr.duration_ms.unwrap_or(0));
                            let first_frame = player
                                .decode_frame_at(0, 720)
                                .ok()
                                .map(|f| (f.width, f.height, f.rgba));
                            Ok(VideoReadyPayload {
                                filename,
                                player,
                                duration_ms: dur,
                                first_frame,
                            })
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    Message::VideoPlayerReady,
                )
            }
            Message::VideoPlayerReady(Ok(payload)) => {
                let first_handle = payload
                    .first_frame
                    .map(|(w, h, rgba)| image::Handle::from_rgba(w, h, rgba));
                self.video_state = Some(VideoModalState {
                    filename: payload.filename,
                    player: payload.player,
                    duration_ms: payload.duration_ms,
                    current_ms: 0,
                    playing: false,
                    current_frame: first_handle,
                    status: if !InMemoryVideoPlayer::ffmpeg_available() {
                        Some("ffmpeg not found on PATH".into())
                    } else {
                        None
                    },
                });
                Task::none()
            }
            Message::VideoPlayerReady(Err(err)) => {
                self.modal = Modal::None;
                self.show_toast(format!("Video error: {err}"));
                Task::none()
            }
            Message::VideoTogglePlay => {
                if let Some(vs) = &mut self.video_state {
                    vs.playing = !vs.playing;
                    if vs.playing && vs.current_ms >= vs.duration_ms {
                        vs.current_ms = 0;
                    }
                }
                Task::none()
            }
            Message::VideoSeekChanged(ms_f) => {
                let Some(vs) = &mut self.video_state else {
                    return Task::none();
                };
                let ts = ms_f as u64;
                vs.current_ms = ts;
                let player = Arc::clone(&vs.player);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            player
                                .decode_frame_at(ts, 720)
                                .map(|f| (ts, f.width, f.height, f.rgba))
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    Message::VideoFrameDecoded,
                )
            }
            Message::VideoFrameDecoded(Ok((_ts, w, h, rgba))) => {
                if let Some(vs) = &mut self.video_state {
                    vs.current_frame = Some(image::Handle::from_rgba(w, h, rgba));
                }
                Task::none()
            }
            Message::VideoFrameDecoded(Err(_)) => Task::none(),

            // ---- Settings ----
            Message::SettingsDiscoverableToggled(v) => {
                self.settings_discoverable = v;
                Task::none()
            }
            Message::SettingsAppearOfflineToggled(v) => {
                self.settings_appear_offline = v;
                Task::none()
            }
            Message::NewLedgerAddrChanged(v) => {
                self.new_ledger_addr_input = v;
                Task::none()
            }
            Message::AddCommunityLedger => {
                let addr = self.new_ledger_addr_input.trim().to_string();
                if addr.is_empty() {
                    self.show_toast("Enter a Ledger Bot address (<id>.onion:9444 or host:port)");
                    return Task::none();
                }
                self.new_ledger_addr_input.clear();
                if !self.settings_ledger_addrs.iter().any(|a| a == &addr) {
                    self.settings_ledger_addrs.push(addr.clone());
                }
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let cid = if !self.settings_client_id_input.trim().is_empty() {
                    self.settings_client_id_input.trim().to_string()
                } else {
                    self.oauth_client_id_input.trim().to_string()
                };
                if self.config.dev_identity.is_none() && !cid.is_empty() {
                    let port = self.config.oauth_port;
                    let platform = Arc::clone(&self.config.platform);
                    self.show_toast("Opening Discord to verify & register with new ledger…");
                    Task::batch(vec![
                        Task::perform(
                            async move {
                                let _ = node.add_ledger_addr(addr).await;
                            },
                            |_| Message::Tick,
                        ),
                        Task::perform(
                            async move { platform.run_oauth(cid, port).await },
                            Message::DiscordOAuthFinished,
                        ),
                    ])
                } else {
                    self.show_toast("Added community ledger; refreshing phonebooks…");
                    Task::perform(
                        async move {
                            node.add_ledger_addr(addr)
                                .await
                                .map_err(|e| e.to_string())?;
                            node.refresh_ledger_directory()
                                .await
                                .map(|dirs| dirs.len())
                                .map_err(|e| e.to_string())
                        },
                        Message::LedgerRefreshFinished,
                    )
                }
            }
            Message::RemoveCommunityLedger(addr) => {
                self.settings_ledger_addrs.retain(|a| a != &addr);
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let updated = self.settings_ledger_addrs.clone();
                self.show_toast("Removed server ledger");
                Task::perform(
                    async move {
                        node.set_ledger_addrs(updated)
                            .await
                            .map_err(|e| e.to_string())?;
                        node.refresh_ledger_directory()
                            .await
                            .map(|dirs| dirs.len())
                            .map_err(|e| e.to_string())
                    },
                    Message::LedgerRefreshFinished,
                )
            }
            Message::ReverifyLedgersWithDiscord => {
                let cid = if !self.settings_client_id_input.trim().is_empty() {
                    self.settings_client_id_input.trim().to_string()
                } else {
                    self.oauth_client_id_input.trim().to_string()
                };
                if cid.is_empty() {
                    self.show_toast("Enter your Discord Application Client ID first");
                    return Task::none();
                }
                let port = self.config.oauth_port;
                let platform = Arc::clone(&self.config.platform);
                self.show_toast("Opening Discord to re-verify all configured ledgers…");
                Task::perform(
                    async move { platform.run_oauth(cid, port).await },
                    Message::DiscordOAuthFinished,
                )
            }
            Message::SettingsRelaysChanged(v) => {
                self.settings_relays_input = v;
                Task::none()
            }
            Message::SettingsClientIdChanged(v) => {
                self.settings_client_id_input = v;
                Task::none()
            }
            Message::SaveSettings => {
                let Some(node) = self.node.clone() else {
                    return Task::none();
                };
                let disc = self.settings_discoverable;
                let appear_offline = self.settings_appear_offline;
                let ledger_addrs = self.settings_ledger_addrs.clone();
                let relays: Vec<String> = self
                    .settings_relays_input
                    .split([',', '\n', ' '])
                    .map(|l| l.trim().to_string())
                    .filter(|l| l.starts_with("wss://") || l.starts_with("ws://"))
                    .collect();
                let cid = self.settings_client_id_input.trim().to_string();
                Task::perform(
                    async move {
                        node.update_profile_settings(disc, appear_offline, ledger_addrs, relays, cid)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::SettingsSaved,
                )
            }
            Message::SettingsSaved(Ok(())) => {
                self.local_profile.discoverable_by_handle = self.settings_discoverable;
                self.local_profile.appear_offline = self.settings_appear_offline;
                self.local_profile.ledger_addrs = self.settings_ledger_addrs.clone();
                self.local_profile.discord_client_id = self.settings_client_id_input.trim().to_string();
                self.local_profile.relays = self
                    .settings_relays_input
                    .split([',', '\n', ' '])
                    .map(|l| l.trim().to_string())
                    .filter(|l| l.starts_with("wss://") || l.starts_with("ws://"))
                    .collect();
                self.modal = Modal::None;
                self.show_toast("Settings saved & encrypted");
                self.trigger_refresh()
            }
            Message::SettingsSaved(Err(err)) => {
                self.show_toast(err);
                Task::none()
            }
            Message::ClearConnectionLogs => {
                self.conn_log.clear();
                self.show_toast("Connection logs cleared");
                Task::none()
            }
            Message::RetryConnection => {
                if self.node.is_some() {
                    return Task::none();
                }
                let msg = if self.config.use_local_transport {
                    NetStatus::BootstrappingTor("Retrying local dev transport".into())
                } else {
                    NetStatus::BootstrappingTor("Retrying embedded Tor".into())
                };
                self.net_status = msg.clone();
                if let Ok(mut g) = self.live_net_status.try_write() {
                    *g = msg;
                }
                self.conn_log.set_progress(Some(0));
                self.conn_log.info("App", "Retrying network connection…");
                let cfg = self.config.clone();
                let profile = self.local_profile.discord_profile.clone();
                let live = Arc::clone(&self.live_net_status);
                let log = self.conn_log.clone();
                let cid_opt = Some(self.oauth_client_id_input.trim().to_string())
                    .filter(|s| !s.is_empty());
                let ledger_override = self.settings_ledger_addrs.clone();
                Task::perform(
                    init_node(cfg, profile, cid_opt, ledger_override, live, log),
                    Message::NodeReady,
                )
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let base: Element<'_, Message> = match self.screen {
            Screen::Updating => views::updating::view(self),
            Screen::Login => views::login::view(self),
            Screen::Main => iced::widget::row![
                views::sidebar::rail(self),
                views::sidebar::channel_pane(self),
                views::chat::view(self),
            ]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        };

        let mut layers = vec![base];
        if !matches!(self.modal, Modal::None) {
            layers.push(views::modals::view(self));
        }
        if let Some((msg, _)) = &self.toast {
            let toast_el = container(
                container(text(msg).size(13).color(theme::TEXT_PRIMARY))
                    .padding([10, 18])
                    .style(theme::box_style(theme::BG_CARD, Some(theme::ACCENT_INDIGO), 10.0)),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(iced::alignment::Horizontal::Center)
            .align_y(iced::alignment::Vertical::Top)
            .padding(16);
            layers.push(toast_el.into());
        }

        stack(layers).width(Length::Fill).height(Length::Fill).into()
    }
}

fn decode_rgba_handle(bytes: &[u8]) -> Option<image::Handle> {
    if bytes.is_empty() {
        return None;
    }
    match ::image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            Some(image::Handle::from_rgba(w, h, rgba.into_raw()))
        }
        Err(_) => Some(image::Handle::from_bytes(bytes.to_vec())),
    }
}

/// Aggregates reactions in deterministic first-seen chronological order and tracks active
/// reactors per `(target_msg_id, emoji)` by sender pubkey so toggles never duplicate counts.
pub fn aggregate_reactions(
    messages: &[StoredMessage],
) -> HashMap<[u8; 32], Vec<(String, BTreeSet<[u8; 32]>)>> {
    let mut out: HashMap<[u8; 32], Vec<(String, BTreeSet<[u8; 32]>)>> = HashMap::new();
    for sm in messages {
        if let ChatContent::Reaction {
            target_msg_id,
            emoji,
            add,
        } = sm.msg.content.unwrap_inner()
        {
            let list = out.entry(*target_msg_id).or_default();
            let senders = if let Some((_, set)) = list.iter_mut().find(|(e, _)| e == emoji) {
                set
            } else {
                list.push((emoji.clone(), BTreeSet::new()));
                &mut list.last_mut().unwrap().1
            };
            if *add {
                senders.insert(sm.msg.sender_pubkey);
            } else {
                senders.remove(&sm.msg.sender_pubkey);
            }
        }
    }
    let _ = current_timestamp_ms();
    out
}

fn parse_ledger_addrs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', '\n', ' ']) {
        let trimmed = part.trim();
        if !trimmed.is_empty() && !out.iter().any(|a: &String| a == trimmed) {
            let _ = current_timestamp_ms();
    out.push(trimmed.to_string());
        }
    }
    let _ = current_timestamp_ms();
    out
}

async fn try_load_existing_profile(
    cfg: AppConfig,
) -> Result<Option<(DiscordProfile, String, Vec<String>)>, String> {
    let keychain = silence_crypto::KeychainStore::new(
        &cfg.data_dir,
        "default",
        cfg.use_local_transport || cfg.dev_identity.is_some(),
    );
    let Some(seed) = keychain.load_seed().map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let keys = IdentityKeys::from_seed(seed);
    let store =
        EncryptedStore::open(&cfg.data_dir, *keys.storage_master_key()).map_err(|e| e.to_string())?;
    let Some(profile) = store.load_profile().map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    Ok(profile
        .discord_profile
        .map(|dp| (dp, profile.discord_client_id, profile.ledger_addrs)))
}

async fn init_node(
    cfg: AppConfig,
    discord_profile: Option<DiscordProfile>,
    client_id_override: Option<String>,
    ledger_addrs_override: Vec<String>,
    live_status: Arc<tokio::sync::RwLock<NetStatus>>,
    conn_log: ConnectionLog,
) -> Result<NodeInitPayload, String> {
    conn_log.info("Node", "Loading cryptographic identity & encrypted store…");
    let account = cfg.dev_identity.as_deref().unwrap_or("default");
    let prefer_file = cfg.use_local_transport || cfg.dev_identity.is_some();
    let keychain = silence_crypto::KeychainStore::new(&cfg.data_dir, account, prefer_file);
    let keys = keychain.load_or_create().map_err(|e| {
        let m = format!("keychain load/create: {e}");
        conn_log.error("Node", &m);
        m
    })?;
    let my_pub = keys.public_identity();
    conn_log.info("Node", format!("Identity fingerprint: {}", my_pub.short_id()));
    let store = EncryptedStore::open(&cfg.data_dir, *keys.storage_master_key()).map_err(|e| {
        let m = format!("open encrypted store: {e}");
        conn_log.error("Node", &m);
        m
    })?;
    let mut stored_profile = store.load_profile().map_err(|e| e.to_string())?.unwrap_or_default();
    let mut profile_dirty = false;
    if let Some(cid) = client_id_override.or_else(|| cfg.env_client_id.clone()) {
        if !cid.trim().is_empty() && stored_profile.discord_client_id != cid.trim() {
            stored_profile.discord_client_id = cid.trim().to_string();
            profile_dirty = true;
        }
    }
    for addr in cfg
        .ledger_addrs
        .iter()
        .chain(ledger_addrs_override.iter())
    {
        let trimmed = addr.trim();
        if !trimmed.is_empty() && !stored_profile.ledger_addrs.iter().any(|a| a == trimmed) {
            stored_profile.ledger_addrs.push(trimmed.to_string());
            profile_dirty = true;
        }
    }
    if let Some(inv) = cfg.env_official_invite.clone() {
        if !inv.trim().is_empty() && stored_profile.official_server_invite.trim().is_empty() {
            stored_profile.official_server_invite = inv.trim().to_string();
            profile_dirty = true;
        }
    }
    if profile_dirty {
        let _ = store.save_profile(&stored_profile);
    }

    let (transport, tor_handle): (Arc<dyn Transport>, Option<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>>) =
        if cfg.use_local_transport {
            conn_log.info(
                "LocalDev",
                format!("Binding localhost TCP transport on port {}", cfg.local_port),
            );
            let t = LocalTcpTransport::bind(cfg.local_port)
                .await
                .map_err(|e| {
                    let m = e.to_string();
                    conn_log.error("LocalDev", &m);
                    m
                })?;
            let st = t.status();
            conn_log.success("LocalDev", format!("Listening on {}", t.my_address()));
            *live_status.write().await = st;
            (Arc::new(t), None)
        } else {
            let t = ArtiTorTransport::start(
                &cfg.data_dir,
                "silencecord",
                Arc::clone(&live_status),
                conn_log.clone(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let h = t.clone_client();
            (Arc::new(t), Some(h))
        };

    if cfg.disable_default_relays {
        stored_profile.relays.clear();
        let _ = store.save_profile(&stored_profile);
    }
    let relay_urls = stored_profile.relays.clone();
    let relay = BlindRelayClient::new(relay_urls.clone(), tor_handle)
        .with_log(conn_log.clone());
    conn_log.info(
        "Relay",
        format!("Configured {} blind relay(s)", relay_urls.len()),
    );
    let node = SilenceNode::start(keys, store, transport, relay, discord_profile)
        .await
        .map_err(|e| {
            let m = e.to_string();
            conn_log.error("Node", format!("SilenceNode start failed: {m}"));
            m
        })?;
    node.set_connection_log(conn_log.clone()).await;

    let my_address = node.my_address();
    let my_contact_uri = node.my_contact_uri().await.map_err(|e| e.to_string())?;
    let net_status = node.net_status();
    *live_status.write().await = net_status.clone();
    let profile = node.profile().await;
    conn_log.success("Node", format!("Node ready at {my_address}"));

    Ok(NodeInitPayload {
        node,
        my_pub,
        my_address,
        my_contact_uri,
        net_status,
        profile,
    })
}

async fn decrypt_media_task(node: Arc<SilenceNode>, ptr: MediaPointer) -> Message {
    match node.download_media(&ptr).await {
        Ok(ct) => match DecryptingReader::new(Cursor::new(&ct), &ptr.file_key)
            .and_then(|r| r.read_all())
        {
            Ok(plain) => Message::MediaLoaded {
                media_id: ptr.media_id,
                mime: ptr.mime,
                filename: ptr.filename,
                plaintext: Some(plain),
                err: None,
            },
            Err(e) => Message::MediaLoaded {
                media_id: ptr.media_id,
                mime: ptr.mime,
                filename: ptr.filename,
                plaintext: None,
                err: Some(e.to_string()),
            },
        },
        Err(e) => Message::MediaLoaded {
            media_id: ptr.media_id,
            mime: ptr.mime,
            filename: ptr.filename,
            plaintext: None,
            err: Some(e.to_string()),
        },
    }
}
