use iced::overlay::menu;
use iced::widget::{button, container, pick_list, text_input};
use iced::{Background, Border, Color, Shadow, Theme};

// Sleek Discord-minimal dark palette
pub const BG_RAIL: Color = Color::from_rgb(0.067, 0.071, 0.086);      // #111216
pub const BG_SIDEBAR: Color = Color::from_rgb(0.098, 0.106, 0.129);   // #191b21
pub const BG_CHAT: Color = Color::from_rgb(0.122, 0.133, 0.161);      // #1f2229
pub const BG_CARD: Color = Color::from_rgb(0.157, 0.169, 0.208);      // #282b35
pub const BG_INPUT: Color = Color::from_rgb(0.094, 0.102, 0.125);     // #181a20
pub const BG_MODAL: Color = Color::from_rgb(0.114, 0.122, 0.149);     // #1d1f26
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.208, 0.224, 0.275);// #353946

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.933, 0.941, 0.961); // #eef0f5
pub const TEXT_MUTED: Color = Color::from_rgb(0.580, 0.616, 0.690);   // #949db0
pub const TEXT_DIM: Color = Color::from_rgb(0.420, 0.451, 0.525);     // #6b7386

pub const ACCENT_INDIGO: Color = Color::from_rgb(0.345, 0.396, 0.949);// #5865f2
pub const ACCENT_INDIGO_HOVER: Color = Color::from_rgb(0.278, 0.322, 0.769);
pub const ACCENT_EMERALD: Color = Color::from_rgb(0.133, 0.773, 0.369);// #22c55e
pub const ACCENT_AMBER: Color = Color::from_rgb(0.961, 0.620, 0.043); // #f59e0b
pub const ACCENT_DANGER: Color = Color::from_rgb(0.855, 0.239, 0.278);// #da3d47
pub const ACCENT_DANGER_HOVER: Color = Color::from_rgb(0.710, 0.180, 0.216);

pub fn app_theme() -> Theme {
    Theme::Dark
}

pub fn box_style(bg: Color, border: Option<Color>, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border.unwrap_or(Color::TRANSPARENT),
            width: if border.is_some() { 1.0 } else { 0.0 },
            radius: radius.into(),
        },
        shadow: Shadow::default(),
        text_color: Some(TEXT_PRIMARY),
        snap: true,
    }
}

pub fn overlay_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.72))),
        border: Border::default(),
        shadow: Shadow::default(),
        text_color: Some(TEXT_PRIMARY),
        snap: true,
    }
}

pub fn primary_button(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_INDIGO_HOVER,
        button::Status::Disabled => Color::from_rgb(0.22, 0.24, 0.34),
        _ => ACCENT_INDIGO,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::WHITE,
        border: Border {
            radius: 8.0.into(),
            ..Border::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn emerald_button(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.086, 0.639, 0.290),
        _ => Color::from_rgb(0.098, 0.690, 0.319),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::WHITE,
        border: Border {
            radius: 8.0.into(),
            ..Border::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn danger_button(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_DANGER_HOVER,
        _ => ACCENT_DANGER,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::WHITE,
        border: Border {
            radius: 8.0.into(),
            ..Border::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn subtle_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Color::from_rgb(0.200, 0.220, 0.278)
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Color::from_rgb(0.165, 0.180, 0.224)
                }
                _ => Color::TRANSPARENT,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { TEXT_PRIMARY } else { TEXT_MUTED },
            border: Border {
                radius: 8.0.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn rail_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            ACCENT_INDIGO
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Color::from_rgb(0.200, 0.220, 0.280)
                }
                _ => BG_CARD,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border {
                radius: if active { 14.0 } else { 22.0 }.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn chip_button(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.22, 0.24, 0.30),
        _ => BG_CARD,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn reaction_chip(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Color::from_rgba(0.345, 0.396, 0.949, 0.30)
                }
                _ => Color::from_rgba(0.345, 0.396, 0.949, 0.18),
            }
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => {
                    Color::from_rgb(0.22, 0.24, 0.30)
                }
                _ => BG_CARD,
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: TEXT_PRIMARY,
            border: Border {
                color: if active { ACCENT_INDIGO } else { BORDER_SUBTLE },
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn input_style(_: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => ACCENT_INDIGO,
        text_input::Status::Hovered => Color::from_rgb(0.29, 0.32, 0.39),
        _ => BORDER_SUBTLE,
    };
    text_input::Style {
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 8.0.into(),
        },
        icon: TEXT_MUTED,
        placeholder: TEXT_DIM,
        value: TEXT_PRIMARY,
        selection: ACCENT_INDIGO,
    }
}

pub fn pick_list_style(_: &Theme, status: pick_list::Status) -> pick_list::Style {
    let border_color = match status {
        pick_list::Status::Opened { .. } => ACCENT_INDIGO,
        pick_list::Status::Hovered => Color::from_rgb(0.29, 0.32, 0.39),
        _ => BORDER_SUBTLE,
    };
    pick_list::Style {
        text_color: TEXT_PRIMARY,
        placeholder_color: TEXT_DIM,
        handle_color: TEXT_MUTED,
        background: Background::Color(BG_INPUT),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 8.0.into(),
        },
    }
}

pub fn menu_style(_: &Theme) -> menu::Style {
    menu::Style {
        background: Background::Color(BG_MODAL),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: TEXT_PRIMARY,
        selected_text_color: Color::WHITE,
        selected_background: Background::Color(ACCENT_INDIGO),
        shadow: Shadow::default(),
    }
}
