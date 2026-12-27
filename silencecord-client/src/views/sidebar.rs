use iced::widget::{button, column, container, image, pick_list, row, scrollable, text, Space};
use iced::{Alignment, Element, Length};

use crate::state::{ActiveTab, AppState, LedgerOption, Message, Modal};
use crate::theme;

pub fn rail(state: &AppState) -> Element<'_, Message> {
    let dm_active = matches!(state.active_tab, ActiveTab::Dms);
    let pending = state.pending_incoming_count();
    let dm_label = if pending > 0 {
        format!("DM ({pending})")
    } else {
        "DM".into()
    };

    let dm_btn = button(
        container(text(dm_label).size(12))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(48)
    .height(48)
    .style(theme::rail_button(dm_active))
    .on_press(Message::SelectDmsTab);

    let sep = container(Space::new().height(1))
        .width(32)
        .height(1)
        .style(theme::box_style(theme::BORDER_SUBTLE, None, 0.0));

    let mut group_col = column![].spacing(10).align_x(Alignment::Center);
    for g in state.groups.iter().filter(|g| !g.metadata.is_dm) {
        let gid = g.metadata.group_id;
        let is_active = state.active_tab == ActiveTab::Group(gid);
        let content: Element<'_, Message> = if let Some((_, handle)) = state.group_icon_handles.get(&gid) {
            image(handle.clone()).width(44).height(44).into()
        } else {
            let initials: String = g
                .metadata
                .name
                .split_whitespace()
                .filter_map(|w| w.chars().next())
                .take(2)
                .collect::<String>()
                .to_uppercase();
            let fallback = if initials.is_empty() {
                "G".into()
            } else {
                initials
            };
            container(text(fallback).size(15))
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .into()
        };
        group_col = group_col.push(
            button(content)
                .width(48)
                .height(48)
                .padding(0)
                .style(theme::rail_button(is_active))
                .on_press(Message::SelectGroupTab(gid)),
        );
    }

    let add_group_btn = button(
        container(text("+").size(24).color(theme::ACCENT_EMERALD))
            .id("rail-add-group")
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(48)
    .height(48)
    .style(theme::rail_button(false))
    .on_press(Message::OpenModal(Modal::CreateGroup {
        editing_group_id: None,
    }));

    let shield_color = if state.net_status.is_shielded() {
        theme::ACCENT_EMERALD
    } else if matches!(state.net_status, silence_net::NetStatus::LocalDev(_)) {
        theme::ACCENT_INDIGO
    } else {
        theme::ACCENT_AMBER
    };

    let shield_dot = button(
        container(text("●").size(14).color(shield_color))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(44)
    .height(28)
    .padding(0)
    .style(theme::subtle_button(false))
    .on_press(Message::OpenModal(Modal::ConnectionLogs));

    let settings_btn = button(
        container(text("⚙").size(19))
            .id("rail-settings")
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(44)
    .height(44)
    .style(theme::subtle_button(false))
    .on_press(Message::OpenModal(Modal::Settings));

    let col = column![
        dm_btn,
        sep,
        scrollable(group_col).height(Length::Fill),
        add_group_btn,
        shield_dot,
        settings_btn,
    ]
    .spacing(10)
    .padding([12, 10])
    .align_x(Alignment::Center)
    .width(72)
    .height(Length::Fill);

    container(col)
        .style(theme::box_style(theme::BG_RAIL, None, 0.0))
        .into()
}

pub fn channel_pane(state: &AppState) -> Element<'_, Message> {
    let header_title = match state.active_tab {
        ActiveTab::Dms => "Direct Messages".to_string(),
        ActiveTab::Group(gid) => state
            .groups
            .iter()
            .find(|g| g.metadata.group_id == gid)
            .map(|g| g.metadata.name.clone())
            .unwrap_or_else(|| "Group".into()),
    };

    let header = container(
        row![
            text(header_title).size(15).color(theme::TEXT_PRIMARY),
            Space::new().width(Length::Fill),
            text(if state.net_status.is_shielded() {
                "🧅"
            } else {
                "🔒"
            })
            .size(13),
        ]
        .align_y(Alignment::Center),
    )
    .padding([14, 14])
    .width(Length::Fill)
    .style(theme::box_style(theme::BG_SIDEBAR, None, 0.0));

    let body: Element<'_, Message> = match state.active_tab {
        ActiveTab::Dms => dms_body(state),
        ActiveTab::Group(gid) => group_body(state, gid),
    };

    let me_name = state
        .local_profile
        .discord_profile
        .as_ref()
        .map(|p| p.display_name().to_string())
        .unwrap_or_else(|| "Connecting…".into());
    let me_handle = state
        .local_profile
        .discord_profile
        .as_ref()
        .map(|p| format!("@{}", p.username))
        .unwrap_or_default();

    let status_bar = container(
        column![
            row![
                column![
                    text(me_name).size(13).color(theme::TEXT_PRIMARY),
                    text(me_handle).size(11).color(theme::TEXT_DIM),
                ]
                .spacing(1),
                Space::new().width(Length::Fill),
                button(container(text("Settings").size(11)).id("sidebar-settings"))
                    .padding([5, 10])
                    .style(theme::chip_button)
                    .on_press(Message::OpenModal(Modal::Settings)),
            ]
            .align_y(Alignment::Center),
            button(
                text(state.net_status.label())
                    .size(10)
                    .color(if state.net_status.is_shielded() {
                        theme::ACCENT_EMERALD
                    } else if matches!(state.net_status, silence_net::NetStatus::Error(_)) {
                        theme::ACCENT_DANGER
                    } else {
                        theme::TEXT_DIM
                    }),
            )
            .padding(0)
            .style(theme::subtle_button(false))
            .on_press(Message::OpenModal(Modal::ConnectionLogs)),
        ]
        .spacing(4),
    )
    .padding([10, 12])
    .width(Length::Fill)
    .style(theme::box_style(theme::BG_RAIL, None, 0.0));

    container(
        column![
            header,
            scrollable(body).height(Length::Fill),
            status_bar,
        ]
        .width(268)
        .height(Length::Fill),
    )
    .style(theme::box_style(theme::BG_SIDEBAR, None, 0.0))
    .into()
}

fn dms_body(state: &AppState) -> Element<'_, Message> {
    let mut col = column![
        button(
            container(text("+ Begin Private Chat").size(13))
                .center_x(Length::Fill),
        )
        .padding([10, 12])
        .width(Length::Fill)
        .style(theme::primary_button)
        .on_press(Message::OpenModal(Modal::BeginPrivateChat)),
        button(
            container(text("Join Group via Invite Link").size(12))
                .center_x(Length::Fill),
        )
        .padding([8, 12])
        .width(Length::Fill)
        .style(theme::chip_button)
        .on_press(Message::OpenModal(Modal::GroupInvite {
            group_id: [0u8; 32],
        })),
    ]
    .spacing(8)
    .padding(10);

    // Incoming Requests
    let incoming: Vec<_> = state
        .requests
        .iter()
        .filter(|r| {
            r.direction == silence_storage::RequestDirection::Incoming
                && r.status == silence_storage::RequestStatus::Pending
        })
        .collect();
    if !incoming.is_empty() {
        col = col.push(
            text(format!("REQUESTS ({})", incoming.len()))
                .size(11)
                .color(theme::ACCENT_AMBER),
        );
        for req in incoming {
            let rid = req.request_id;
            let card = container(
                column![
                    text(req.peer_card.display_handle())
                        .size(13)
                        .color(theme::TEXT_PRIMARY),
                    if !req.intro_message.is_empty() {
                        Element::from(
                            text(&req.intro_message)
                                .size(11)
                                .color(theme::TEXT_MUTED),
                        )
                    } else {
                        Space::new().height(0).into()
                    },
                    row![
                        button(text("Accept").size(11))
                            .padding([5, 10])
                            .style(theme::emerald_button)
                            .on_press(Message::AcceptRequest(rid)),
                        button(text("Ignore").size(11))
                            .padding([5, 10])
                            .style(theme::chip_button)
                            .on_press(Message::RejectRequest(rid, false)),
                        button(text("Block").size(11))
                            .padding([5, 10])
                            .style(theme::danger_button)
                            .on_press(Message::RejectRequest(rid, true)),
                    ]
                    .spacing(6),
                ]
                .spacing(6),
            )
            .padding(10)
            .width(Length::Fill)
            .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0));
            col = col.push(card);
        }
    }

    col = col.push(
        text(format!("CONTACTS ({})", state.contacts.len()))
            .size(11)
            .color(theme::TEXT_DIM),
    );

    if state.contacts.is_empty() {
        col = col.push(
            text("No private contacts yet.\nClick '+ Begin Private Chat' or shake hands from a Server Ledger below.")
                .size(12)
                .color(theme::TEXT_DIM),
        );
    } else {
        for c in &state.contacts {
            let active = state.active_dm_group_id == Some(c.dm_group_id);
            let is_online = state
                .peer_presence
                .get(&c.pub_identity.ed25519_pub)
                .map(|p| p.status == silence_protocol::PresenceStatus::Online)
                .unwrap_or(false);
            let dot_color = if is_online {
                theme::ACCENT_EMERALD
            } else {
                theme::TEXT_DIM
            };
            let btn = button(
                row![
                    text("●").size(10).color(dot_color),
                    column![
                        text(format!("{} 🔒", c.display_name())).size(13),
                        text(format!(
                            "{} · {}",
                            c.handle(),
                            if is_online { "Online" } else { "Offline" }
                        ))
                        .size(10)
                        .color(theme::TEXT_DIM),
                    ]
                    .spacing(1),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([8, 10])
            .width(Length::Fill)
            .style(theme::subtle_button(active))
            .on_press(Message::SelectDmContact(c.dm_group_id));
            col = col.push(btn);
        }
    }

    // Server Ledgers (Federated Discord Server Phonebooks)
    col = col.push(Space::new().height(4));
    col = col.push(
        row![
            text("SERVER LEDGERS").size(11).color(theme::TEXT_DIM),
            Space::new().width(Length::Fill),
            button(container(text("↻").size(12).color(theme::TEXT_MUTED)).id("ledger-refresh"))
                .padding([2, 6])
                .style(theme::subtle_button(false))
                .on_press(Message::RefreshLedger),
        ]
        .align_y(Alignment::Center),
    );

    if state.ledger_directories.is_empty() {
        let mut onboard = column![
            text("No server phonebooks loaded yet.")
                .size(11)
                .color(theme::TEXT_MUTED),
            text("Join a Discord server running silencecord-bot, or add a community bot's .onion:9444 address in Settings.")
                .size(10)
                .color(theme::TEXT_DIM),
        ]
        .spacing(6);
        if let Some(inv) = &state.official_invite_url {
            if !inv.trim().is_empty() {
                onboard = onboard.push(
                    button(text("Join Official Server").size(11))
                        .padding([5, 10])
                        .style(theme::chip_button)
                        .on_press(Message::OpenUrl(inv.clone())),
                );
            }
        }
        col = col.push(
            container(onboard)
                .padding(10)
                .width(Length::Fill)
                .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0)),
        );
    } else {
        let my_discord_id = state
            .local_profile
            .discord_profile
            .as_ref()
            .map(|p| p.discord_id.as_str());
        let options: Vec<LedgerOption> = state
            .ledger_directories
            .iter()
            .map(|d| LedgerOption {
                guild_id: d.guild_id.clone(),
                label: format!("{} ({})", d.guild_name, d.members.len()),
            })
            .collect();
        let selected_id = state
            .selected_ledger_guild_id
            .as_deref()
            .filter(|id| state.ledger_directories.iter().any(|d| d.guild_id == *id))
            .unwrap_or_else(|| state.ledger_directories[0].guild_id.as_str());
        let selected_opt = options.iter().find(|o| o.guild_id == selected_id).cloned();

        col = col.push(
            pick_list(options, selected_opt, Message::SelectLedger)
                .width(Length::Fill)
                .padding([6, 10])
                .text_size(12)
                .style(theme::pick_list_style)
                .menu_style(theme::menu_style),
        );

        if let Some(dir) = state
            .ledger_directories
            .iter()
            .find(|d| d.guild_id == selected_id)
        {
            for member in &dir.members {
                let is_me = my_discord_id == Some(member.discord_id.as_str())
                    || state.my_pub.as_ref() == Some(&member.card.pub_identity);
                let is_contact = state
                    .contacts
                    .iter()
                    .any(|c| c.pub_identity == member.card.pub_identity);

                let right_el: Element<'_, Message> = if is_me {
                    text("You").size(10).color(theme::TEXT_DIM).into()
                } else if is_contact {
                    text("✓ Contact").size(10).color(theme::ACCENT_EMERALD).into()
                } else {
                    button(text("Shake Hands").size(10))
                        .padding([4, 8])
                        .style(theme::emerald_button)
                        .on_press(Message::ShakeHandsWithLedgerMember(member.card.clone()))
                        .into()
                };

                col = col.push(
                    container(
                        row![
                            column![
                                text(format!("{} 🔒", member.display_name()))
                                    .size(12)
                                    .color(theme::TEXT_PRIMARY),
                                text(member.display_handle())
                                    .size(10)
                                    .color(theme::TEXT_DIM),
                            ]
                            .spacing(1)
                            .width(Length::Fill),
                            right_el,
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 8])
                    .width(Length::Fill)
                    .style(theme::box_style(theme::BG_CARD, None, 6.0)),
                );
            }
        }
    }

    // Outgoing Pending
    let outgoing: Vec<_> = state
        .requests
        .iter()
        .filter(|r| {
            r.direction == silence_storage::RequestDirection::Outgoing
                && r.status == silence_storage::RequestStatus::Pending
        })
        .collect();
    if !outgoing.is_empty() {
        col = col.push(
            text(format!("PENDING SENT ({})", outgoing.len()))
                .size(11)
                .color(theme::TEXT_DIM),
        );
        for req in outgoing {
            col = col.push(
                container(
                    text(format!("⏳ {}", req.peer_card.display_handle()))
                        .size(12)
                        .color(theme::TEXT_MUTED),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(theme::box_style(theme::BG_CARD, None, 6.0)),
            );
        }
    }

    col.into()
}

fn group_body(state: &AppState, gid: [u8; 32]) -> Element<'_, Message> {
    let Some(group) = state.groups.iter().find(|g| g.metadata.group_id == gid) else {
        return container(text("Group not found").size(13).color(theme::TEXT_DIM))
            .padding(14)
            .into();
    };

    let mut col = column![
        container(
            column![
                text(format!("MLS Epoch #{}", group.epoch))
                    .size(11)
                    .color(theme::ACCENT_EMERALD),
                text("Off-Discord · End-to-End Encrypted")
                    .size(11)
                    .color(theme::TEXT_DIM),
            ]
            .spacing(2),
        )
        .padding(10)
        .width(Length::Fill)
        .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0)),
        button(container(text("Invite Friends / Create Link").size(12)).center_x(Length::Fill))
            .padding([9, 10])
            .width(Length::Fill)
            .style(theme::primary_button)
            .on_press(Message::OpenModal(Modal::GroupInvite { group_id: gid })),
        button(container(text("Edit Name / Group Icon").size(12)).center_x(Length::Fill))
            .padding([8, 10])
            .width(Length::Fill)
            .style(theme::chip_button)
            .on_press(Message::OpenModal(Modal::CreateGroup {
                editing_group_id: Some(gid),
            })),
        text(format!("MEMBERS ({})", group.members.len()))
            .size(11)
            .color(theme::TEXT_DIM),
    ]
    .spacing(8)
    .padding(10);

    for m in &group.members {
        let name = m
            .profile
            .as_ref()
            .map(|p| p.display_name().to_string())
            .unwrap_or_else(|| m.pub_identity.short_id());
        let handle = m
            .profile
            .as_ref()
            .map(|p| format!("@{}", p.username))
            .unwrap_or_else(|| m.pub_identity.short_id());
        col = col.push(
            container(
                column![
                    text(name).size(13).color(theme::TEXT_PRIMARY),
                    text(format!("{handle} · TOFU")).size(10).color(theme::TEXT_DIM),
                ]
                .spacing(1),
            )
            .padding([7, 10])
            .width(Length::Fill)
            .style(theme::box_style(theme::BG_CARD, None, 6.0)),
        );
    }

    col.into()
}
