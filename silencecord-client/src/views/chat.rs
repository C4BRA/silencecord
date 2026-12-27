use iced::widget::{
    button, column, container, image, pick_list, row, scrollable, text, text_input, Space,
};
use iced::{Alignment, Element, Length};
use silence_protocol::{current_timestamp_ms, format_ttl_label, ChatContent, MediaPointer};
use silence_storage::DeliveryState;

use crate::state::{aggregate_reactions, ActiveTab, AppState, DisappearingPreset, Message, Modal};
use crate::theme;

pub fn view(state: &AppState) -> Element<'_, Message> {
    let Some(group) = state.current_group() else {
        return container(
            column![
                text("Welcome to SilenceCord").size(22).color(theme::TEXT_PRIMARY),
                text(
                    "Select a contact, click '+ Begin Private Chat' to shake hands, \n\
                     or click '+' on the left rail to create an encrypted group.",
                )
                .size(13)
                .color(theme::TEXT_MUTED),
                row![
                    button(text("Begin Private Chat").size(13))
                        .padding([10, 16])
                        .style(theme::primary_button)
                        .on_press(Message::OpenModal(Modal::BeginPrivateChat)),
                    button(text("Create Group").size(13))
                        .padding([10, 16])
                        .style(theme::chip_button)
                        .on_press(Message::OpenModal(Modal::CreateGroup {
                            editing_group_id: None,
                        })),
                ]
                .spacing(10),
            ]
            .spacing(14)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::box_style(theme::BG_CHAT, None, 0.0))
        .into();
    };

    let gid = group.metadata.group_id;
    let is_dm = group.metadata.is_dm;

    let mut header_row = row![
        text(if is_dm {
            format!("@ {}", group.metadata.name)
        } else {
            format!("# {}", group.metadata.name)
        })
        .size(16)
        .color(theme::TEXT_PRIMARY),
        container(
            text(format!("E2EE · MLS #{}", group.epoch))
                .size(10)
                .color(theme::ACCENT_EMERALD),
        )
        .padding([3, 8])
        .style(theme::box_style(
            iced::Color::from_rgba(0.133, 0.773, 0.369, 0.14),
            None,
            10.0,
        )),
        Space::new().width(Length::Fill),
        pick_list(
            DisappearingPreset::ALL,
            Some(DisappearingPreset::from_secs(state.current_disappearing_ttl)),
            Message::SetDisappearingTimer,
        )
        .padding([5, 10])
        .text_size(11)
        .style(theme::pick_list_style)
        .menu_style(theme::menu_style),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if is_dm {
        if let Some(contact) = state.contacts.iter().find(|c| c.dm_group_id == gid) {
            let pk = contact.pub_identity.ed25519_pub;
            header_row = header_row.push(
                button(container(text("Safety Number").size(11)).id("btn-safety-number"))
                    .padding([6, 10])
                    .style(theme::chip_button)
                    .on_press(Message::OpenModal(Modal::SafetyNumber {
                        contact_pubkey: pk,
                    })),
            );
            if let Some(p) = &contact.profile {
                if !p.discord_id.is_empty() && !p.discord_id.starts_with("dev_") {
                    header_row = header_row.push(
                        button(text("Open on Discord").size(11))
                            .padding([6, 10])
                            .style(theme::chip_button)
                            .on_press(Message::OpenUrl(p.discord_deep_link())),
                    );
                }
            }
        }
    } else if matches!(state.active_tab, ActiveTab::Group(_)) {
        header_row = header_row.push(
            button(text("Invite").size(11))
                .padding([6, 12])
                .style(theme::primary_button)
                .on_press(Message::OpenModal(Modal::GroupInvite { group_id: gid })),
        );
    }

    let header = container(header_row)
        .padding([12, 18])
        .width(Length::Fill)
        .style(theme::box_style(theme::BG_CHAT, Some(theme::BORDER_SUBTLE), 0.0));

    // Aggregate reactions deterministically in first-seen chronological order per sender
    let reactions = aggregate_reactions(&state.messages);

    let mut msg_col = column![].spacing(10).padding([12, 18]);
    let mut text_count = 0usize;
    let now_ms = current_timestamp_ms();
    for sm in &state.messages {
        match sm.msg.content.unwrap_inner() {
            ChatContent::Reaction { .. } | ChatContent::PeerAnnouncement { .. } => continue,
            ChatContent::DisappearingTimerUpdate { ttl_secs } => {
                let sender = state.contact_name_for(&sm.msg.sender_pubkey);
                let label = match ttl_secs {
                    Some(secs) => format!("⏱ {sender} set disappearing messages to {}", format_ttl_label(*secs)),
                    None => format!("⏱ {sender} turned off disappearing messages"),
                };
                msg_col = msg_col.push(text(label).size(11).color(theme::ACCENT_AMBER));
                continue;
            }
            ChatContent::GroupMetaUpdate(meta) => {
                msg_col = msg_col.push(
                    text(format!("ℹ Group updated to '{}'", meta.name))
                        .size(11)
                        .color(theme::TEXT_DIM),
                );
                continue;
            }
            ChatContent::GroupInviteCard(prop) => {
                text_count += 1;
                let sender = state.contact_name_for(&sm.msg.sender_pubkey);
                let already_member = state
                    .groups
                    .iter()
                    .any(|g| g.metadata.group_id == prop.group_id);
                let card = container(
                    column![
                        text(format!("{sender} invited you to an encrypted group"))
                            .size(11)
                            .color(theme::TEXT_MUTED),
                        row![
                            text(prop.group_name.clone()).size(16).color(theme::TEXT_PRIMARY),
                            Space::new().width(Length::Fill),
                            if already_member {
                                Element::from(
                                    text("✓ Joined").size(12).color(theme::ACCENT_EMERALD),
                                )
                            } else {
                                button(text("Join Group").size(12))
                                    .padding([7, 14])
                                    .style(theme::emerald_button)
                                    .on_press(Message::AcceptGroupInviteCard(prop.clone()))
                                    .into()
                            },
                        ]
                        .align_y(Alignment::Center),
                        text("Off-Discord MLS group · zero keys exposed in invite")
                            .size(10)
                            .color(theme::TEXT_DIM),
                    ]
                    .spacing(6),
                )
                .padding(14)
                .max_width(440)
                .style(theme::box_style(theme::BG_CARD, Some(theme::ACCENT_INDIGO), 10.0));
                msg_col = msg_col.push(card);
            }
            ChatContent::Text {
                body,
                reply_to,
                embeds,
                attachments,
            } => {
                text_count += 1;
                let sender = state.contact_name_for(&sm.msg.sender_pubkey);
                let delivery_badge = match &sm.delivery {
                    DeliveryState::Sending => "…",
                    DeliveryState::SentDirect => "✓",
                    DeliveryState::QueuedBlindRelay => "◌",
                    DeliveryState::Received => "",
                    DeliveryState::Failed(_) => "!",
                };
                let time_str = format_ts(sm.msg.hlc_ms);

                let exp_badge: Element<'_, Message> =
                    if let Some((ttl_secs, expires_at_opt)) =
                        state.message_expirations.get(&sm.msg.msg_id)
                    {
                        let rem_secs = match expires_at_opt {
                            Some(exp_ms) => exp_ms.saturating_sub(now_ms).div_ceil(1000).max(1),
                            None => *ttl_secs,
                        };
                        text(format!("⏱ {}", format_ttl_label(rem_secs)))
                            .size(10)
                            .color(theme::ACCENT_AMBER)
                            .into()
                    } else {
                        Space::new().width(0).into()
                    };

                let mut inner = column![
                    row![
                        text(sender).size(13).color(theme::TEXT_PRIMARY),
                        text(time_str).size(10).color(theme::TEXT_DIM),
                        text(delivery_badge).size(10).color(theme::ACCENT_EMERALD),
                        exp_badge,
                        Space::new().width(Length::Fill),
                        button(text("↩").size(11))
                            .padding([2, 6])
                            .style(theme::subtle_button(false))
                            .on_press(Message::SetReplyTo(Some(sm.msg.msg_id))),
                        button(text("👍").size(11))
                            .padding([2, 5])
                            .style(theme::subtle_button(false))
                            .on_press(Message::SendReaction(sm.msg.msg_id, "👍".into())),
                        button(text("❤️").size(11))
                            .padding([2, 5])
                            .style(theme::subtle_button(false))
                            .on_press(Message::SendReaction(sm.msg.msg_id, "❤️".into())),
                        button(text("😂").size(11))
                            .padding([2, 5])
                            .style(theme::subtle_button(false))
                            .on_press(Message::SendReaction(sm.msg.msg_id, "😂".into())),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                ]
                .spacing(5);

                if let Some(rid) = reply_to {
                    if let Some(parent) = state.messages.iter().find(|m| &m.msg.msg_id == rid) {
                        if let ChatContent::Text { body: pb, .. } = parent.msg.content.unwrap_inner() {
                            let snippet: String = pb.chars().take(60).collect();
                            inner = inner.push(
                                container(text(format!("↪ {snippet}")).size(11).color(theme::TEXT_DIM))
                                    .padding([3, 8])
                                    .style(theme::box_style(theme::BG_INPUT, None, 6.0)),
                            );
                        }
                    }
                }

                if !body.is_empty() {
                    inner = inner.push(text(body).size(14).color(theme::TEXT_PRIMARY));
                }

                // Private sender-fetched Rich Embeds
                for em in embeds {
                    let mut ecol = column![].spacing(3);
                    if let Some(site) = &em.site_name {
                        ecol = ecol.push(text(site).size(10).color(theme::TEXT_DIM));
                    }
                    if let Some(t) = &em.title {
                        ecol = ecol.push(
                            button(text(t).size(13).color(theme::ACCENT_INDIGO))
                                .padding(0)
                                .style(theme::subtle_button(false))
                                .on_press(Message::OpenUrl(em.url.clone())),
                        );
                    }
                    if let Some(desc) = &em.description {
                        ecol = ecol.push(text(desc).size(12).color(theme::TEXT_MUTED));
                    }
                    if let Some(handle) = state.embed_thumbnails.get(&em.url) {
                        ecol = ecol.push(image(handle.clone()).width(180));
                    }
                    inner = inner.push(
                        container(ecol)
                            .padding(10)
                            .max_width(420)
                            .style(theme::box_style(theme::BG_CARD, Some(theme::ACCENT_INDIGO), 8.0)),
                    );
                }

                // Encrypted Attachments (Images, GIFs, Videos, Arbitrary Files)
                for ptr in attachments {
                    inner = inner.push(attachment_card(state, ptr));
                }

                // Reactions row (deterministic order, per-user toggle highlight)
                if let Some(rlist) = reactions.get(&sm.msg.msg_id) {
                    let my_pk = state.my_pub.as_ref().map(|m| m.ed25519_pub);
                    let mut rrow = row![].spacing(6);
                    for (emoji, senders) in rlist {
                        if !senders.is_empty() {
                            let reacted_by_me = my_pk
                                .as_ref()
                                .map(|pk| senders.contains(pk))
                                .unwrap_or(false);
                            rrow = rrow.push(
                                button(text(format!("{emoji} {}", senders.len())).size(11))
                                    .padding([3, 8])
                                    .style(theme::reaction_chip(reacted_by_me))
                                    .on_press(Message::SendReaction(sm.msg.msg_id, emoji.clone())),
                            );
                        }
                    }
                    inner = inner.push(rrow);
                }

                msg_col = msg_col.push(
                    container(inner)
                        .padding([6, 10])
                        .width(Length::Fill)
                        .style(theme::box_style(theme::BG_CHAT, None, 8.0)),
                );
            }
            _ => {}
        }
    }

    if text_count == 0 {
        msg_col = msg_col.push(
            container(
                text("🔒 Messages here are end-to-end encrypted with MLS (RFC 9420). Say hello!")
                    .size(13)
                    .color(theme::TEXT_DIM),
            )
            .padding(24)
            .center_x(Length::Fill),
        );
    }

    // Composer Bar
    let mut composer_col = column![].spacing(6).padding([10, 16]);
    if state.reply_to_msg_id.is_some() {
        composer_col = composer_col.push(
            row![
                text("Replying to message").size(11).color(theme::ACCENT_INDIGO),
                button(text("✕").size(11))
                    .padding([1, 6])
                    .style(theme::subtle_button(false))
                    .on_press(Message::SetReplyTo(None)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }

    let input_row = row![
        button(container(text("+").size(18)).id("composer-attach"))
            .width(38)
            .height(38)
            .style(theme::chip_button)
            .on_press(Message::PickAndSendAttachment),
        text_input("Send an encrypted message…", &state.composer_text)
            .id("composer-input")
            .on_input(Message::ComposerChanged)
            .on_submit(Message::SendMessage)
            .padding(10)
            .style(theme::input_style)
            .width(Length::Fill),
        button(
            text(if state.send_embeds { "Embed ON" } else { "Embed OFF" }).size(10),
        )
        .padding([8, 10])
        .style(theme::chip_button)
        .on_press(Message::ToggleSendEmbeds),
        button(container(text("Send").size(13)).id("composer-send"))
            .padding([9, 18])
            .style(theme::primary_button)
            .on_press(Message::SendMessage),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    composer_col = composer_col.push(input_row);

    container(
        column![
            header,
            scrollable(msg_col).height(Length::Fill),
            container(composer_col)
                .width(Length::Fill)
                .style(theme::box_style(theme::BG_SIDEBAR, None, 0.0)),
        ]
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .style(theme::box_style(theme::BG_CHAT, None, 0.0))
    .into()
}

fn download_pill<'a>(state: &'a AppState, ptr: &MediaPointer) -> Option<Element<'a, Message>> {
    let (done, total) = state.media_downloads.get(&ptr.media_id).copied()?;
    let total_eff = total.max(ptr.ciphertext_size).max(1);
    let pct = ((done as f64 / total_eff as f64).clamp(0.0, 1.0) * 100.0).round() as u16;
    Some(
        container(
            text(format!(
                "Downloading {:.1} / {:.1} MB ({pct}%)…",
                done as f64 / (1024.0 * 1024.0),
                total_eff as f64 / (1024.0 * 1024.0),
            ))
            .size(10)
            .color(theme::ACCENT_EMERALD),
        )
        .padding([3, 8])
        .style(theme::box_style(theme::BG_INPUT, Some(theme::ACCENT_EMERALD), 6.0))
        .into(),
    )
}

fn attachment_card<'a>(state: &'a AppState, ptr: &'a MediaPointer) -> Element<'a, Message> {
    let size_label = format_bytes(ptr.plaintext_size);

    if ptr.is_image() || ptr.is_gif() {
        if let Some(anim) = state.gif_animations.get(&ptr.media_id) {
            return column![
                button(image(anim.handle.clone()).width(320))
                    .padding(0)
                    .style(theme::subtle_button(false))
                    .on_press(Message::OpenImageLightbox(ptr.clone())),
                row![
                    text(format!("{} · {size_label} · GIF", ptr.filename))
                        .size(10)
                        .color(theme::TEXT_DIM),
                    button(text("Save").size(10))
                        .padding([2, 8])
                        .style(theme::chip_button)
                        .on_press(Message::SaveMediaToDisk(ptr.clone())),
                ]
                .spacing(8),
            ]
            .spacing(4)
            .into();
        }
        if let Some(handle) = state.decrypted_images.get(&ptr.media_id) {
            return column![
                button(image(handle.clone()).width(320))
                    .padding(0)
                    .style(theme::subtle_button(false))
                    .on_press(Message::OpenImageLightbox(ptr.clone())),
                row![
                    text(format!("{} · {size_label} · EXIF stripped", ptr.filename))
                        .size(10)
                        .color(theme::TEXT_DIM),
                    button(text("Save").size(10))
                        .padding([2, 8])
                        .style(theme::chip_button)
                        .on_press(Message::SaveMediaToDisk(ptr.clone())),
                ]
                .spacing(8),
            ]
            .spacing(4)
            .into();
        }
        let preview: Element<'a, Message> =
            if let Some(handle) = state.media_thumbnails.get(&ptr.media_id) {
                image(handle.clone()).width(220).into()
            } else {
                text("Encrypted image").size(12).color(theme::TEXT_MUTED).into()
            };
        return container(
            {
                let mut c = column![
                    preview,
                    row![
                        text(format!("{} · {size_label}", ptr.filename))
                            .size(11)
                            .color(theme::TEXT_MUTED),
                        button(text("Decrypt & View").size(11))
                            .padding([5, 10])
                            .style(theme::primary_button)
                            .on_press(Message::DownloadMedia(ptr.clone())),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(6);
                if let Some(pill) = download_pill(state, ptr) {
                    c = c.push(pill);
                }
                c
            },
        )
        .padding(10)
        .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0))
        .into();
    }

    if ptr.is_video() {
        let mut vcol = column![].spacing(6);
        if let Some(handle) = state.media_thumbnails.get(&ptr.media_id) {
            vcol = vcol.push(image(handle.clone()).width(260));
        }
        let dur = ptr
            .duration_ms
            .map(|d| format!(" · {}s", d / 1000))
            .unwrap_or_default();
        vcol = vcol.push(
            row![
                text(format!("🎬 {} · {size_label}{dur}", ptr.filename))
                    .size(12)
                    .color(theme::TEXT_PRIMARY),
                button(text("▶ Play Encrypted").size(11))
                    .padding([6, 12])
                    .style(theme::emerald_button)
                    .on_press(Message::OpenVideoPlayer(ptr.clone())),
                button(text("Save").size(11))
                    .padding([6, 10])
                    .style(theme::chip_button)
                    .on_press(Message::SaveMediaToDisk(ptr.clone())),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
        if let Some(pill) = download_pill(state, ptr) {
            vcol = vcol.push(pill);
        }
        return container(vcol)
            .padding(10)
            .max_width(480)
            .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0))
            .into();
    }

    // Generic arbitrary encrypted file
    let mut fcol = column![
        row![
            column![
                text(format!("📄 {}", ptr.filename))
                    .size(13)
                    .color(theme::TEXT_PRIMARY),
                text(format!("{size_label} · {} · SCMF Encrypted", ptr.mime))
                    .size(10)
                    .color(theme::TEXT_DIM),
            ]
            .spacing(2),
            Space::new().width(16),
            button(text("Download & Save").size(11))
                .padding([6, 12])
                .style(theme::primary_button)
                .on_press(Message::SaveMediaToDisk(ptr.clone())),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(6);
    if let Some(pill) = download_pill(state, ptr) {
        fcol = fcol.push(pill);
    }
    container(fcol)
    .padding(12)
    .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0))
    .into()
}

fn format_ts(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.format("%H:%M").to_string())
        .unwrap_or_default()
}

fn format_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}
