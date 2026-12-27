use iced::widget::{button, column, container, row, text, text_input, Space};
use iced::{Alignment, Element, Length};

use crate::state::{AppState, Message};
use crate::theme;

pub fn view(state: &AppState) -> Element<'_, Message> {
    let badge = container(
        text("OFFICIAL DISCORD OAUTH2 · PKCE S256 · EMBEDDED TOR")
            .size(11)
            .color(theme::ACCENT_EMERALD),
    )
    .padding([4, 12])
    .style(theme::box_style(
        iced::Color::from_rgba(0.133, 0.773, 0.369, 0.14),
        Some(iced::Color::from_rgba(0.133, 0.773, 0.369, 0.45)),
        12.0,
    ));

    let title = text("SilenceCord").size(34).color(theme::TEXT_PRIMARY);
    let subtitle = text(
        "Two-layered private messaging: Discord provides your verified @handle and shared server phonebooks.\n\
         All DMs, off-Discord groups, embeds & media stay E2EE over embedded Tor — never touching Discord.",
    )
    .size(13)
    .color(theme::TEXT_MUTED);

    let action_area: Element<'_, Message> = if state.oauth_in_progress {
        let waiting = column![
            text("Waiting for Discord authorization in your browser…")
                .size(14)
                .color(theme::ACCENT_EMERALD),
            text("Approve the official Discord prompt — no code copying required.")
                .size(12)
                .color(theme::TEXT_MUTED),
            row![
                button(text("Cancel").size(13))
                    .padding([9, 18])
                    .style(theme::chip_button)
                    .on_press(Message::CancelDiscordOAuth),
            ]
            .spacing(10),
        ]
        .spacing(10)
        .align_x(Alignment::Center);
        container(waiting)
            .padding(16)
            .width(Length::Fill)
            .center_x(Length::Fill)
            .style(theme::box_style(theme::BG_CARD, Some(theme::ACCENT_EMERALD), 10.0))
            .into()
    } else {
        button(
            container(text("Continue with Discord").size(15)).center_x(Length::Fill),
        )
        .padding([13, 20])
        .width(Length::Fill)
        .style(theme::primary_button)
        .on_press(Message::StartDiscordOAuth)
        .into()
    };

    let adv_label = if state.show_advanced_login {
        "▾ Hide Advanced: App Client ID / Ledger Address"
    } else {
        "▸ Advanced: App Client ID / Ledger Address"
    };
    let adv_toggle = button(text(adv_label).size(11).color(theme::TEXT_MUTED))
        .padding([4, 6])
        .style(theme::subtle_button(false))
        .on_press(Message::ToggleAdvancedLogin);

    let mut card_col = column![
        badge,
        title,
        subtitle,
        Space::new().height(4),
        action_area,
        adv_toggle,
    ]
    .spacing(12)
    .width(Length::Fill);

    if state.show_advanced_login {
        let setup_hint = container(
            column![
                text("Self-host / First-time Discord App Client ID Setup").size(12).color(theme::TEXT_PRIMARY),
                text(format!(
                    "1. Create an app at discord.com/developers/applications\n\
                     2. OAuth2 -> Redirects -> add: http://127.0.0.1:{}/callback\n\
                     3. OAuth2 -> enable Public Client & paste your Application Client ID below.",
                    state.config.oauth_port
                ))
                .size(11)
                .color(theme::TEXT_MUTED),
            ]
            .spacing(6),
        )
        .padding(12)
        .width(Length::Fill)
        .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 10.0));

        let client_id_input = text_input(
            "Discord Application Client ID (e.g. 123456789012345678)",
            &state.oauth_client_id_input,
        )
        .id("login-client-id")
        .on_input(Message::OAuthClientIdChanged)
        .padding(10)
        .style(theme::input_style)
        .width(Length::Fill);

        let ledger_input = text_input(
            "Optional Ledger Bot address(es), comma-separated (<id>.onion:9444)",
            &state.login_ledger_addr_input,
        )
        .id("login-ledger-addr")
        .on_input(Message::LoginLedgerAddrChanged)
        .padding(10)
        .style(theme::input_style)
        .width(Length::Fill);

        card_col = card_col.push(
            column![
                setup_hint,
                text("Application Client ID").size(11).color(theme::TEXT_MUTED),
                client_id_input,
                text("Ledger Bot Address (Optional)").size(11).color(theme::TEXT_MUTED),
                ledger_input,
            ]
            .spacing(8),
        );
    }

    if let Some(invite) = &state.official_invite_url {
        if !invite.trim().is_empty() {
            card_col = card_col.push(
                button(
                    text("Join Official SilenceCord Server")
                        .size(12)
                        .color(theme::ACCENT_INDIGO),
                )
                .padding([6, 10])
                .style(theme::subtle_button(false))
                .on_press(Message::OpenUrl(invite.clone())),
            );
        }
    }

    if let Some(err) = &state.oauth_error {
        card_col = card_col.push(
            container(text(err).size(12).color(iced::Color::from_rgb(1.0, 0.65, 0.65)))
                .padding(10)
                .width(Length::Fill)
                .style(theme::box_style(
                    iced::Color::from_rgba(0.855, 0.239, 0.278, 0.14),
                    Some(theme::ACCENT_DANGER),
                    8.0,
                )),
        );
    }

    let footer = text(
        "Your cryptographic identity & Tor v3 .onion key stay exclusively on this device (OS keychain / encrypted SQLite). \
         OAuth access tokens are discarded immediately after reading your handle.",
    )
    .size(11)
    .color(theme::TEXT_DIM);
    card_col = card_col.push(footer);

    let card = container(card_col)
        .max_width(520)
        .padding(32)
        .style(theme::box_style(theme::BG_MODAL, Some(theme::BORDER_SUBTLE), 16.0));

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::box_style(theme::BG_RAIL, None, 0.0))
        .into()
}
