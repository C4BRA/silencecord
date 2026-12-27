use iced::widget::{
    button, checkbox, column, container, image, qr_code, row, scrollable, slider, text, text_input,
    Space,
};
use iced::{Alignment, Element, Length};

use crate::state::{AppState, Message, Modal};
use crate::theme;

pub fn view(state: &AppState) -> Element<'_, Message> {
    let body: Element<'_, Message> = match &state.modal {
        Modal::None => return Space::new().into(),
        Modal::BeginPrivateChat => begin_private_chat_modal(state),
        Modal::CreateGroup { editing_group_id } => create_group_modal(state, *editing_group_id),
        Modal::GroupInvite { group_id } => group_invite_modal(state, *group_id),
        Modal::Settings => settings_modal(state),
        Modal::ConnectionLogs => connection_logs_modal(state),
        Modal::SafetyNumber { contact_pubkey } => safety_number_modal(state, *contact_pubkey),
        Modal::ImageLightbox {
            filename, handle, ..
        } => {
            column![
                row![
                    text(filename).size(15).color(theme::TEXT_PRIMARY),
                    Space::new().width(Length::Fill),
                    button(container(text("Close").size(12)).id("modal-close"))
                        .padding([6, 12])
                        .style(theme::chip_button)
                        .on_press(Message::CloseModal),
                ]
                .align_y(Alignment::Center),
                image(handle.clone()).width(760),
            ]
            .spacing(12)
            .into()
        }
        Modal::VideoPlayer => video_player_modal(state),
    };

    let card = container(body)
        .max_width(820)
        .padding(24)
        .style(theme::box_style(theme::BG_MODAL, Some(theme::BORDER_SUBTLE), 14.0));

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::overlay_style)
        .into()
}

fn begin_private_chat_modal(state: &AppState) -> Element<'_, Message> {
    let mut col = column![
        row![
            text("Begin Private Chat").size(20).color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .align_y(Alignment::Center),
        text(
            "Enter a Discord @handle (if discoverable) or paste a friend's silence://add/... Contact Link.\n\
             Works even if they are offline (delivered via Tor blind mailbox).",
        )
        .size(12)
        .color(theme::TEXT_MUTED),
        text_input("@bob or silence://add/...", &state.handshake_target_input)
            .id("begin-chat-target")
            .on_input(Message::HandshakeTargetChanged)
            .padding(10)
            .style(theme::input_style)
            .width(Length::Fill),
        text_input("Optional intro message (e.g. Hey, it's Alice!)", &state.handshake_intro_input)
            .id("begin-chat-intro")
            .on_input(Message::HandshakeIntroChanged)
            .on_submit(Message::SubmitHandshake)
            .padding(10)
            .style(theme::input_style)
            .width(Length::Fill),
        row![
            button(text("Send Request").size(13))
                .padding([9, 18])
                .style(theme::primary_button)
                .on_press(Message::SubmitHandshake),
            button(text("Copy My Contact Link").size(12))
                .padding([9, 14])
                .style(theme::chip_button)
                .on_press(Message::CopyText(
                    state.my_contact_uri.clone(),
                    "Contact Link".into(),
                )),
        ]
        .spacing(10),
    ]
    .spacing(12)
    .width(500);

    if let Some(qr) = &state.my_contact_qr {
        col = col.push(
            container(
                column![
                    text("Or share your personal QR code").size(11).color(theme::TEXT_DIM),
                    qr_code(qr).cell_size(4),
                ]
                .spacing(6)
                .align_x(Alignment::Center),
            )
            .padding(12)
            .width(Length::Fill)
            .center_x(Length::Fill)
            .style(theme::box_style(iced::Color::WHITE, None, 10.0)),
        );
    }

    col.into()
}

fn create_group_modal(state: &AppState, editing: Option<[u8; 32]>) -> Element<'_, Message> {
    let title = if editing.is_some() {
        "Edit Encrypted Group"
    } else {
        "Create Encrypted Group"
    };

    let mut col = column![
        row![
            text(title).size(20).color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .align_y(Alignment::Center),
        text("100% off Discord — creates an isolated MLS group (epoch 0) on your device.")
            .size(12)
            .color(theme::TEXT_MUTED),
        text_input("Group name (e.g. Weekend Squad)", &state.group_name_input)
            .id("group-name-input")
            .on_input(Message::GroupNameChanged)
            .padding(10)
            .style(theme::input_style)
            .width(Length::Fill),
        row![
            button(text("Pick Custom Group Icon").size(12))
                .padding([8, 12])
                .style(theme::chip_button)
                .on_press(Message::PickGroupIcon),
            if let Some(handle) = &state.group_icon_preview_handle {
                Element::from(image(handle.clone()).width(44).height(44))
            } else {
                text("No icon selected").size(11).color(theme::TEXT_DIM).into()
            },
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    ]
    .spacing(12)
    .width(460);

    if editing.is_none() && !state.contacts.is_empty() {
        col = col.push(
            text("Optional: invite SilenceCord contacts now (or leave unchecked to start solo)")
                .size(11)
                .color(theme::TEXT_DIM),
        );
        let mut list = column![].spacing(6);
        for c in &state.contacts {
            let pk = c.pub_identity.ed25519_pub;
            let checked = state.selected_invite_contacts.contains(&pk);
            list = list.push(
                checkbox(checked)
                    .label(format!("{} ({})", c.display_name(), c.handle()))
                    .on_toggle(move |_| Message::ToggleInviteContact(pk)),
            );
        }
        col = col.push(scrollable(list).height(Length::Fixed(130.0)));
    }

    let submit_label = if editing.is_some() {
        "Save Changes"
    } else if state.selected_invite_contacts.is_empty() {
        "Create Solo Group (Skip Invites)"
    } else {
        "Create & Send Invites"
    };
    col = col.push(
        button(text(submit_label).size(13))
            .padding([10, 18])
            .style(theme::primary_button)
            .on_press(Message::SubmitCreateOrEditGroup),
    );
    col.into()
}

fn group_invite_modal(state: &AppState, group_id: [u8; 32]) -> Element<'_, Message> {
    let is_join_only = group_id == [0u8; 32];
    let mut col = column![
        row![
            text(if is_join_only {
                "Join Group via Invite Link"
            } else {
                "Invite to Group / Join"
            })
            .size(20)
            .color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(12)
    .width(520);

    if !is_join_only {
        col = col.push(
            text("Option A: Generate a custom silence://invite/... link (safe to paste in Discord — contains NO encryption keys).")
                .size(12)
                .color(theme::TEXT_MUTED),
        );
        col = col.push(
            row![
                text("Expiry:").size(12).color(theme::TEXT_DIM),
                button(text("24h").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_expiry_idx == 0))
                    .on_press(Message::SetInviteExpiry(0)),
                button(text("7d").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_expiry_idx == 1))
                    .on_press(Message::SetInviteExpiry(1)),
                button(text("Never").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_expiry_idx == 2))
                    .on_press(Message::SetInviteExpiry(2)),
                Space::new().width(10),
                text("Uses:").size(12).color(theme::TEXT_DIM),
                button(text("1").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_max_uses_idx == 0))
                    .on_press(Message::SetInviteMaxUses(0)),
                button(text("5").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_max_uses_idx == 1))
                    .on_press(Message::SetInviteMaxUses(1)),
                button(text("∞").size(11))
                    .padding([5, 10])
                    .style(theme::subtle_button(state.invite_max_uses_idx == 2))
                    .on_press(Message::SetInviteMaxUses(2)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
        col = col.push(
            button(text("Generate Invite Link").size(12))
                .padding([8, 16])
                .style(theme::primary_button)
                .on_press(Message::GenerateInviteLink),
        );

        if !state.generated_invite_uri.is_empty() {
            col = col.push(
                row![
                    container(
                        text(&state.generated_invite_uri)
                            .size(10)
                            .color(theme::TEXT_MUTED)
                            .wrapping(text::Wrapping::Glyph),
                    )
                    .padding(8)
                    .width(Length::Fill)
                    .clip(true)
                    .style(theme::box_style(theme::BG_INPUT, Some(theme::BORDER_SUBTLE), 6.0)),
                    button(container(text("Copy").size(12)).id("copy-invite-uri"))
                        .padding([8, 12])
                        .style(theme::emerald_button)
                        .on_press(Message::CopyText(
                            state.generated_invite_uri.clone(),
                            "Invite Link".into(),
                        )),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
            if let Some(qr) = &state.generated_invite_qr {
                col = col.push(
                    container(qr_code(qr).cell_size(3))
                        .padding(10)
                        .center_x(Length::Fill)
                        .width(Length::Fill)
                        .style(theme::box_style(iced::Color::WHITE, None, 8.0)),
                );
            }
        }

        if !state.contacts.is_empty() {
            col = col.push(
                text("Option B: Send interactive Invite Cards directly via 1-on-1 DMs")
                    .size(12)
                    .color(theme::TEXT_MUTED),
            );
            let mut list = column![].spacing(5);
            for c in &state.contacts {
                let pk = c.pub_identity.ed25519_pub;
                let checked = state.selected_invite_contacts.contains(&pk);
                list = list.push(
                    checkbox(checked)
                        .label(format!("{} ({})", c.display_name(), c.handle()))
                        .on_toggle(move |_| Message::ToggleInviteContact(pk)),
                );
            }
            col = col.push(scrollable(list).height(Length::Fixed(100.0)));
            col = col.push(
                button(text("Send DM Invite Cards").size(12))
                    .padding([8, 14])
                    .style(theme::emerald_button)
                    .on_press(Message::SendDmGroupInvites),
            );
        }
    }

    col = col.push(
        column![
            text("Join a group with an invite link:").size(12).color(theme::TEXT_MUTED),
            row![
                text_input("silence://invite/...", &state.join_invite_uri_input)
                    .id("join-invite-input")
                    .on_input(Message::JoinInviteUriChanged)
                    .on_submit(Message::SubmitJoinByInviteUri)
                    .padding(10)
                    .style(theme::input_style)
                    .width(Length::Fill),
                button(container(text("Join").size(12)).id("join-invite-submit"))
                    .padding([9, 16])
                    .style(theme::primary_button)
                    .on_press(Message::SubmitJoinByInviteUri),
            ]
            .spacing(8),
        ]
        .spacing(6),
    );

    col.into()
}

fn settings_modal(state: &AppState) -> Element<'_, Message> {
    let header = row![
        text("Privacy & Network Settings").size(20).color(theme::TEXT_PRIMARY),
        Space::new().width(Length::Fill),
        button(container(text("Close").size(12)).id("modal-close"))
            .padding([6, 12])
            .style(theme::chip_button)
            .on_press(Message::CloseModal),
    ]
    .align_y(Alignment::Center);

    let mut scroll_col = column![
        row![
            text(format!("Network: {}", state.net_status.label()))
                .size(12)
                .color(if state.net_status.is_shielded() {
                    theme::ACCENT_EMERALD
                } else if matches!(state.net_status, silence_net::NetStatus::Error(_)) {
                    theme::ACCENT_DANGER
                } else {
                    theme::ACCENT_AMBER
                }),
            Space::new().width(Length::Fill),
            button(
                text(format!("Connection Logs ({})", state.conn_log.len())).size(12),
            )
            .padding([6, 12])
            .style(theme::chip_button)
            .on_press(Message::OpenModal(Modal::ConnectionLogs)),
        ]
        .align_y(Alignment::Center),
        row![
            container(
                text(format!("Address: {}", state.my_address))
                    .size(11)
                    .color(theme::TEXT_MUTED)
                    .wrapping(text::Wrapping::Glyph),
            )
            .padding(8)
            .width(Length::Fill)
            .clip(true)
            .style(theme::box_style(theme::BG_INPUT, Some(theme::BORDER_SUBTLE), 6.0)),
            button(text("Copy").size(11))
                .padding([8, 12])
                .style(theme::chip_button)
                .on_press(Message::CopyText(
                    state.my_address.clone(),
                    "Onion Address".into(),
                )),
        ]
        .spacing(8),
        row![
            container(
                text(format!("Contact URI: {}", state.my_contact_uri))
                    .size(10)
                    .color(theme::TEXT_DIM)
                    .wrapping(text::Wrapping::Glyph),
            )
            .padding(8)
            .width(Length::Fill)
            .clip(true)
            .style(theme::box_style(theme::BG_INPUT, Some(theme::BORDER_SUBTLE), 6.0)),
            button(text("Copy").size(11))
                .padding([8, 12])
                .style(theme::chip_button)
                .on_press(Message::CopyText(
                    state.my_contact_uri.clone(),
                    "Contact Link".into(),
                )),
        ]
        .spacing(8),
        checkbox(state.settings_discoverable)
            .label("Auto-discoverable in shared server ledgers (uncheck for Post-Handshake Only)")
            .on_toggle(Message::SettingsDiscoverableToggled),
        checkbox(state.settings_appear_offline)
            .label("Appear Offline to SilenceCord contacts")
            .on_toggle(Message::SettingsAppearOfflineToggled),
        text("Server Ledgers (Official + Community Bots)").size(12).color(theme::TEXT_DIM),
        if state.settings_ledger_addrs.is_empty() {
            Element::from(
                text("No ledger bots configured yet.")
                    .size(11)
                    .color(theme::TEXT_DIM),
            )
        } else {
            let mut list = column![].spacing(4);
            for addr in &state.settings_ledger_addrs {
                list = list.push(
                    row![
                        container(text(addr).size(10).color(theme::TEXT_MUTED))
                            .padding([6, 8])
                            .width(Length::Fill)
                            .style(theme::box_style(theme::BG_INPUT, Some(theme::BORDER_SUBTLE), 6.0)),
                        button(text("Remove").size(10))
                            .padding([6, 10])
                            .style(theme::danger_button)
                            .on_press(Message::RemoveCommunityLedger(addr.clone())),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }
            Element::from(list)
        },
        row![
            text_input(
                "Add community bot (<id>.onion:9444 or host:port)",
                &state.new_ledger_addr_input,
            )
            .id("settings-new-ledger")
            .on_input(Message::NewLedgerAddrChanged)
            .on_submit(Message::AddCommunityLedger)
            .padding(8)
            .style(theme::input_style)
            .width(Length::Fill),
            button(text("Add & Verify").size(11))
                .padding([8, 12])
                .style(theme::emerald_button)
                .on_press(Message::AddCommunityLedger),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        {
            let mut actions = row![
                button(text("Refresh Phonebooks").size(11))
                    .padding([6, 10])
                    .style(theme::chip_button)
                    .on_press(Message::RefreshLedger),
                button(text("Re-verify with Discord").size(11))
                    .padding([6, 10])
                    .style(theme::chip_button)
                    .on_press(Message::ReverifyLedgersWithDiscord),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            if let Some(url) = &state.bot_invite_url {
                if !url.trim().is_empty() {
                    actions = actions.push(
                        button(text("Add Bot to Server").size(11))
                            .padding([6, 10])
                            .style(theme::chip_button)
                            .on_press(Message::OpenUrl(url.clone())),
                    );
                }
            }
            actions
        },
        text("Discord OAuth2 Client ID").size(12).color(theme::TEXT_DIM),
        text_input("Discord Application Client ID", &state.settings_client_id_input)
            .on_input(Message::SettingsClientIdChanged)
            .padding(8)
            .style(theme::input_style)
            .width(Length::Fill),
        text("Public Blind Offline Mailboxes (comma-separated wss:// relays)").size(12).color(theme::TEXT_DIM),
        text_input("wss://relay.primal.net, wss://relay.nostr.band, wss://relay.damus.io", &state.settings_relays_input)
            .on_input(Message::SettingsRelaysChanged)
            .padding(8)
            .style(theme::input_style)
            .width(Length::Fill),
    ]
    .spacing(10)
    .padding([0, 6]);

    if let Some(qr) = &state.my_contact_qr {
        scroll_col = scroll_col.push(
            container(qr_code(qr).cell_size(3))
                .padding(8)
                .center_x(Length::Fill)
                .width(Length::Fill)
                .style(theme::box_style(iced::Color::WHITE, None, 8.0)),
        );
    }

    let footer = row![
        text(format!("SilenceCord v{}", env!("CARGO_PKG_VERSION")))
            .size(11)
            .color(theme::TEXT_DIM),
        Space::new().width(Length::Fill),
        button(container(text("Save Settings").size(13)).id("settings-save"))
            .padding([10, 18])
            .style(theme::primary_button)
            .on_press(Message::SaveSettings),
    ]
    .align_y(Alignment::Center);

    column![
        header,
        scrollable(scroll_col).height(Length::Fixed(500.0)),
        footer,
    ]
    .spacing(12)
    .width(540)
    .into()
}

fn connection_logs_modal(state: &AppState) -> Element<'_, Message> {
    let entries = state.conn_log.snapshot();
    let progress = state.conn_log.progress();
    let is_error = matches!(state.net_status, silence_net::NetStatus::Error(_));
    let badge_color = if state.net_status.is_shielded() {
        theme::ACCENT_EMERALD
    } else if is_error {
        theme::ACCENT_DANGER
    } else {
        theme::ACCENT_AMBER
    };

    let status_banner = {
        let mut inner = column![
            row![
                text(state.net_status.label()).size(12).color(badge_color),
                Space::new().width(Length::Fill),
                if let Some(pct) = progress {
                    text(format!("{pct}%")).size(12).color(badge_color)
                } else {
                    text("").size(12)
                },
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        if let Some(pct) = progress {
            let filled = (pct as u16).max(1);
            let remaining = (100u16).saturating_sub(filled);
            let mut bar = row![
                container(Space::new().height(6))
                    .width(Length::FillPortion(filled))
                    .style(theme::box_style(badge_color, None, 3.0)),
            ];
            if remaining > 0 {
                bar = bar.push(
                    container(Space::new().height(6))
                        .width(Length::FillPortion(remaining))
                        .style(theme::box_style(theme::BG_INPUT, None, 3.0)),
                );
            }
            inner = inner.push(bar);
        }

        if !state.my_address.is_empty() {
            inner = inner.push(
                text(format!("Address: {}", state.my_address))
                    .size(11)
                    .color(theme::TEXT_DIM),
            );
        }

        container(inner)
            .padding(12)
            .width(Length::Fill)
            .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0))
    };

    let mut log_list = column![].spacing(4).padding(10).width(Length::Fill);
    if entries.is_empty() {
        log_list = log_list.push(
            text("No connection events recorded yet.")
                .size(12)
                .color(theme::TEXT_DIM),
        );
    } else {
        for entry in &entries {
            let level_color = match entry.level {
                silence_net::LogLevel::Info => theme::TEXT_MUTED,
                silence_net::LogLevel::Success => theme::ACCENT_EMERALD,
                silence_net::LogLevel::Warn => theme::ACCENT_AMBER,
                silence_net::LogLevel::Error => theme::ACCENT_DANGER,
            };
            log_list = log_list.push(
                row![
                    text(entry.format_time()).size(11).color(theme::TEXT_DIM),
                    text(format!("[{}]", entry.level.tag()))
                        .size(11)
                        .color(level_color),
                    text(format!("[{}]", entry.component))
                        .size(11)
                        .color(theme::ACCENT_INDIGO),
                    text(entry.message.clone()).size(11).color(theme::TEXT_PRIMARY),
                ]
                .spacing(6),
            );
        }
    }

    let log_box = container(scrollable(log_list).height(Length::Fixed(380.0)))
        .width(Length::Fill)
        .style(theme::box_style(theme::BG_INPUT, Some(theme::BORDER_SUBTLE), 8.0));

    let mut footer = row![
        button(container(text("Copy Logs").size(12)).id("logs-copy"))
            .padding([8, 14])
            .style(theme::primary_button)
            .on_press(Message::CopyText(
                state.conn_log.export_text(),
                "Connection Logs".into(),
            )),
        button(text("Clear").size(12))
            .padding([8, 14])
            .style(theme::chip_button)
            .on_press(Message::ClearConnectionLogs),
        Space::new().width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if state.node.is_none() || is_error {
        footer = footer.push(
            button(text("Retry Connection").size(12))
                .padding([8, 14])
                .style(theme::emerald_button)
                .on_press(Message::RetryConnection),
        );
    }

    column![
        row![
            text("Connection Logs").size(20).color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            button(text("Back to Settings").size(12))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::OpenModal(Modal::Settings)),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        status_banner,
        log_box,
        footer,
    ]
    .spacing(12)
    .width(720)
    .into()
}

fn safety_number_modal(state: &AppState, pk: [u8; 32]) -> Element<'_, Message> {
    let contact = state
        .contacts
        .iter()
        .find(|c| c.pub_identity.ed25519_pub == pk);
    let sn = match (&state.my_pub, contact) {
        (Some(me), Some(c)) => me.safety_number(&c.pub_identity),
        _ => "Unavailable".into(),
    };
    let title = contact
        .map(|c| format!("Safety Number — {}", c.display_name()))
        .unwrap_or_else(|| "Safety Number".into());

    column![
        row![
            text(title).size(18).color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .align_y(Alignment::Center),
        text("Compare these emojis and numbers out-of-band to verify no one swapped keys during handshake:")
            .size(12)
            .color(theme::TEXT_MUTED),
        container(text(sn).size(18).color(theme::ACCENT_EMERALD))
            .padding(20)
            .width(Length::Fill)
            .center_x(Length::Fill)
            .style(theme::box_style(theme::BG_CARD, Some(theme::ACCENT_EMERALD), 10.0)),
    ]
    .spacing(12)
    .width(460)
    .into()
}

fn video_player_modal(state: &AppState) -> Element<'_, Message> {
    let Some(vs) = &state.video_state else {
        let mut col = column![].spacing(12).width(560);
        let title_text = if let Some(ptr) = &state.active_video_ptr {
            if state.media_downloads.contains_key(&ptr.media_id) {
                "Downloading encrypted video over Tor…"
            } else {
                "Decrypting & probing video in memory…"
            }
        } else {
            "Decrypting video in memory…"
        };
        col = col.push(
            row![
                text(title_text).size(16).color(theme::TEXT_PRIMARY),
                Space::new().width(Length::Fill),
                button(container(text("Close").size(12)).id("modal-close"))
                    .padding([6, 12])
                    .style(theme::chip_button)
                    .on_press(Message::CloseModal),
            ]
            .align_y(Alignment::Center),
        );
        if let Some(ptr) = &state.active_video_ptr {
            if let Some((done, total)) = state.media_downloads.get(&ptr.media_id).copied() {
                let total_eff = total.max(ptr.ciphertext_size).max(1);
                let pct = ((done as f64 / total_eff as f64).clamp(0.0, 1.0) * 100.0).round() as u16;
                let filled = pct.max(1);
                let remaining = 100u16.saturating_sub(filled);
                let mut bar = row![
                    container(Space::new().height(8))
                        .width(Length::FillPortion(filled))
                        .style(theme::box_style(theme::ACCENT_EMERALD, None, 4.0)),
                ];
                if remaining > 0 {
                    bar = bar.push(
                        container(Space::new().height(8))
                            .width(Length::FillPortion(remaining))
                            .style(theme::box_style(theme::BG_INPUT, None, 4.0)),
                    );
                }
                col = col.push(bar);
                col = col.push(
                    text(format!(
                        "{:.1} / {:.1} MB ({pct}%) — resumable single Tor stream",
                        done as f64 / (1024.0 * 1024.0),
                        total_eff as f64 / (1024.0 * 1024.0),
                    ))
                    .size(11)
                    .color(theme::TEXT_MUTED),
                );
            }
            col = col.push(
                row![
                    text("Zero plaintext bytes are written to disk.")
                        .size(12)
                        .color(theme::TEXT_DIM),
                    Space::new().width(Length::Fill),
                    button(text("Save Decrypted Copy").size(11))
                        .padding([6, 12])
                        .style(theme::chip_button)
                        .on_press(Message::SaveMediaToDisk(ptr.clone())),
                ]
                .align_y(Alignment::Center),
            );
        } else {
            col = col.push(
                text("Zero plaintext bytes are written to disk.")
                    .size(12)
                    .color(theme::TEXT_DIM),
            );
        }
        return col.into();
    };

    let viewport: Element<'_, Message> = if let Some(handle) = &vs.current_frame {
        image(handle.clone()).width(700).into()
    } else {
        container(
            text(
                vs.status
                    .as_deref()
                    .unwrap_or("Decoding first frame…"),
            )
            .size(13)
            .color(theme::TEXT_MUTED),
        )
        .height(260)
        .width(700)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::box_style(theme::BG_INPUT, None, 8.0))
        .into()
    };

    let max_ms = vs.duration_ms.max(1000) as f32;
    column![
        row![
            text(format!("🎬 {}", vs.filename))
                .size(15)
                .color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            text("In-Memory SCMF Stream").size(10).color(theme::ACCENT_EMERALD),
            button(container(text("Close").size(12)).id("modal-close"))
                .padding([6, 12])
                .style(theme::chip_button)
                .on_press(Message::CloseModal),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        viewport,
        row![
            button(container(text(if vs.playing { "⏸ Pause" } else { "▶ Play" }).size(12)).id("video-play-toggle"))
                .padding([7, 14])
                .style(theme::primary_button)
                .on_press(Message::VideoTogglePlay),
            slider(0.0..=max_ms, vs.current_ms as f32, Message::VideoSeekChanged)
                .width(Length::Fill),
            text(format!(
                "{:.1}s / {:.1}s",
                vs.current_ms as f32 / 1000.0,
                max_ms / 1000.0
            ))
            .size(11)
            .color(theme::TEXT_MUTED),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(12)
    .width(720)
    .into()
}
