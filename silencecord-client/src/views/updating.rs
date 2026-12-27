use iced::widget::{button, column, container, row, text, Space};
use iced::{Alignment, Element, Length};

use crate::state::{AppState, Message, UpdateStage};
use crate::theme;

pub fn view(state: &AppState) -> Element<'_, Message> {
    let badge = container(
        text("MANDATORY SECURITY UPDATE · ED25519 VERIFIED")
            .size(11)
            .color(theme::ACCENT_EMERALD),
    )
    .padding([4, 12])
    .style(theme::box_style(
        iced::Color::from_rgba(0.133, 0.773, 0.369, 0.14),
        Some(iced::Color::from_rgba(0.133, 0.773, 0.369, 0.45)),
        12.0,
    ));

    let title = text(format!("SilenceCord v{}", env!("CARGO_PKG_VERSION")))
        .size(32)
        .color(theme::TEXT_PRIMARY);

    let body: Element<'_, Message> = match &state.update_stage {
        UpdateStage::Checking => column![
            text("Checking for updates…")
                .size(15)
                .color(theme::ACCENT_EMERALD),
            text(
                "SilenceCord verifies the latest Ed25519-signed release over direct HTTPS \
                 before connecting to Tor."
            )
            .size(12)
            .color(theme::TEXT_MUTED),
        ]
        .spacing(8)
        .into(),
        UpdateStage::Downloading { version, notes } => {
            let pct = (state.update_progress.fraction() * 100.0).round() as u16;
            let filled = pct.max(1);
            let remaining = 100u16.saturating_sub(filled);
            let downloaded_mb = state.update_progress.downloaded() as f64 / (1024.0 * 1024.0);
            let total_mb = state.update_progress.total() as f64 / (1024.0 * 1024.0);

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

            let size_label = if total_mb > 0.0 {
                format!("{downloaded_mb:.1} / {total_mb:.1} MB ({pct}%)")
            } else {
                format!("{downloaded_mb:.1} MB")
            };

            let mut col = column![
                text(format!("Downloading SilenceCord v{version}…"))
                    .size(15)
                    .color(theme::ACCENT_EMERALD),
                bar,
                text(size_label).size(11).color(theme::TEXT_DIM),
            ]
            .spacing(8);

            if !notes.trim().is_empty() {
                col = col.push(
                    container(text(notes.trim()).size(11).color(theme::TEXT_MUTED))
                        .padding(10)
                        .width(Length::Fill)
                        .style(theme::box_style(theme::BG_CARD, Some(theme::BORDER_SUBTLE), 8.0)),
                );
            }
            col.into()
        }
        UpdateStage::Installing { version } => column![
            text(format!(
                "Verifying Ed25519 signature & installing v{version}…"
            ))
            .size(15)
            .color(theme::ACCENT_EMERALD),
            text("SilenceCord will relaunch automatically once installed.")
                .size(12)
                .color(theme::TEXT_MUTED),
        ]
        .spacing(8)
        .into(),
        UpdateStage::Error(err) => column![
            text("Update Check Required")
                .size(16)
                .color(iced::Color::from_rgb(1.0, 0.65, 0.65)),
            text(
                "SilenceCord cannot launch until the latest signed release is verified. \
                 Check your internet connection and retry."
            )
            .size(12)
            .color(theme::TEXT_MUTED),
            container(
                text(err)
                    .size(11)
                    .color(iced::Color::from_rgb(1.0, 0.72, 0.72)),
            )
            .padding(10)
            .width(Length::Fill)
            .style(theme::box_style(
                iced::Color::from_rgba(0.855, 0.239, 0.278, 0.14),
                Some(theme::ACCENT_DANGER),
                8.0,
            )),
            row![
                button(container(text("Retry Update Check").size(13)).id("retry-update"))
                    .padding([10, 18])
                    .style(theme::primary_button)
                    .on_press(Message::StartUpdateCheck),
                button(text("Quit").size(13))
                    .padding([10, 18])
                    .style(theme::chip_button)
                    .on_press(Message::QuitApp),
                if state.update_retry_count > 1 {
                    Element::from(
                        text(format!("Attempt #{}", state.update_retry_count))
                            .size(11)
                            .color(theme::TEXT_DIM),
                    )
                } else {
                    Space::new().width(0).into()
                },
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(10)
        .into(),
    };

    let card = container(
        column![badge, title, Space::new().height(4), body]
            .spacing(12)
            .width(Length::Fill),
    )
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
