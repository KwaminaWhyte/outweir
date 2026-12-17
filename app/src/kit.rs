//! Every colour, size and shared piece of the interface. Screens use nothing else.
use gpui::{App, Div, FontWeight, Hsla, SharedString, Stateful, Window, WindowAppearance, div, prelude::*, px, rgb};
use gpui_component::{Icon, Sizable, Theme, ThemeMode};
use gpui_kit_assets::IconName;

pub const PAD: f32 = 28.;
pub const ROW: f32 = 40.;
pub const SIDE: f32 = 216.;
/// Text never runs wider than this.
pub const READ: f32 = 720.;
pub const SMALL: f32 = 12.;
pub const TEXT: f32 = 13.;
pub const LEAD: f32 = 15.;
pub const TITLE: f32 = 22.;
pub const ROUND: f32 = 8.;
pub const MONO: &str = if cfg!(target_os = "macos") { "Menlo" } else { "DejaVu Sans Mono" };

#[derive(Clone, Copy)]
pub struct Tokens {
    pub canvas: Hsla,
    pub panel: Hsla,
    pub ink: Hsla,
    pub mute: Hsla,
    pub line: Hsla,
    pub accent: Hsla,
    pub on_accent: Hsla,
    pub soft: Hsla,
    pub good: Hsla,
    pub warn: Hsla,
    pub warn_soft: Hsla,
    pub bad: Hsla,
    pub bad_soft: Hsla,
}

impl gpui::Global for Tokens {}

impl Tokens {
    fn of(dark: bool) -> Self {
        let c = |v: u32| Hsla::from(rgb(v));
        if dark {
            Self {
                canvas: c(0x0e1615),
                panel: c(0x152120),
                ink: c(0xe3ecea),
                mute: c(0x95a8a3),
                line: c(0x293937),
                accent: c(0x5cc4b8),
                on_accent: c(0x06201d),
                soft: c(0x173532),
                good: c(0x7fcf97),
                warn: c(0xf0b45c),
                warn_soft: c(0x35280f),
                bad: c(0xff8f84),
                bad_soft: c(0x3d1d1a),
            }
        } else {
            Self {
                canvas: c(0xf5f7f6),
                panel: c(0xffffff),
                ink: c(0x14211f),
                mute: c(0x586863),
                line: c(0xd5dedb),
                accent: c(0x0b6e66),
                on_accent: c(0xffffff),
                soft: c(0xe0efec),
                good: c(0x256b3c),
                warn: c(0x8a5100),
                warn_soft: c(0xfbeed9),
                bad: c(0xad2b21),
                bad_soft: c(0xfae3e0),
            }
        }
    }

    pub fn get(cx: &App) -> Self {
        *cx.global::<Self>()
    }

    /// Also restyles the ready-made controls, so they match the rest.
    pub fn apply(appearance: WindowAppearance, window: Option<&mut Window>, cx: &mut App) {
        let dark = matches!(appearance, WindowAppearance::Dark | WindowAppearance::VibrantDark);
        let t = Self::of(dark);
        cx.set_global(t);
        Theme::change(if dark { ThemeMode::Dark } else { ThemeMode::Light }, window, cx);
        Theme::update(cx, |theme| {
            theme.font_size = px(TEXT);
            theme.mono_font_size = px(SMALL);
            theme.radius = px(ROUND - 2.);
            theme.shadow = false;
            let c = &mut theme.colors;
            (c.background, c.foreground, c.border, c.input) = (t.panel, t.ink, t.line, t.line);
            (c.muted, c.muted_foreground, c.ring, c.caret) = (t.soft, t.mute, t.accent, t.accent);
            (c.primary, c.primary_hover, c.primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.button_primary, c.button_primary_hover, c.button_primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.primary_foreground, c.button_primary_foreground) = (t.on_accent, t.on_accent);
            (c.danger, c.button_danger, c.danger_foreground, c.button_danger_foreground) = (t.bad, t.bad, t.panel, t.panel);
            (c.button_danger_hover, c.button_danger_active) = (t.bad.opacity(0.9), t.bad.opacity(0.8));
            (c.button, c.button_foreground, c.button_hover, c.button_active) = (t.panel, t.ink, t.soft, t.soft);
            (c.popover, c.popover_foreground) = (t.panel, t.ink);
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Good,
    Warn,
    Bad,
}

impl Tone {
    pub fn ink(self, t: Tokens) -> Hsla {
        match self {
            Self::Plain => t.mute,
            Self::Good => t.good,
            Self::Warn => t.warn,
            Self::Bad => t.bad,
        }
    }

    pub fn fill(self, t: Tokens) -> Hsla {
        match self {
            Self::Plain | Self::Good => t.soft,
            Self::Warn => t.warn_soft,
            Self::Bad => t.bad_soft,
        }
    }
}

pub fn row() -> Div {
    div().flex().items_center()
}

pub fn col() -> Div {
    div().flex().flex_col()
}

/// Colour never stands alone, so a tag always has words.
pub fn tag(label: impl Into<SharedString>, tone: Tone, t: Tokens) -> Div {
    div()
        .flex_none()
        .px_2()
        .py(px(2.))
        .rounded(px(ROUND / 2.))
        .bg(tone.fill(t))
        .text_color(tone.ink(t))
        .text_size(px(SMALL))
        .font_weight(FontWeight::MEDIUM)
        .child(label.into())
}

pub fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(TITLE))
        .font_weight(FontWeight::SEMIBOLD)
        .line_height(px(TITLE * 1.3))
        .child(text.into())
}

pub fn heading(text: impl Into<SharedString>) -> Div {
    div().text_size(px(LEAD)).font_weight(FontWeight::SEMIBOLD).child(text.into())
}

pub fn quiet(text: impl Into<SharedString>, t: Tokens) -> Div {
    div().text_color(t.mute).child(text.into())
}

pub fn code(text: impl Into<SharedString>) -> Div {
    div().font_family(MONO).text_size(px(SMALL)).child(text.into())
}

pub fn icon(name: IconName, color: Hsla) -> Icon {
    Icon::new(name).small().text_color(color)
}

/// A bordered group of rows. Give each row `line()`, except the last.
pub fn panel(t: Tokens) -> Div {
    col()
        .flex_none()
        .bg(t.panel)
        .border_1()
        .border_color(t.line)
        .rounded(px(ROUND))
        .overflow_hidden()
}

/// The top of every page.
pub fn page_head(name: &'static str, about: impl Into<SharedString>, t: Tokens, actions: impl IntoElement) -> Div {
    row()
        .flex_none()
        .items_end()
        .justify_between()
        .gap_4()
        .px(px(PAD))
        .pt(px(PAD))
        .pb_4()
        .child(col().gap_1().min_w_0().child(title(name)).child(quiet(about, t)))
        .child(row().flex_none().gap_2().child(actions))
}

/// A scrolling page body.
pub fn page_body(id: &'static str) -> Stateful<Div> {
    col().id(id).flex_1().min_h_0().overflow_y_scroll().px(px(PAD)).pb(px(PAD)).gap_6()
}

/// Shown when there is nothing to list: what it means, and what to do.
pub fn empty(name: IconName, head: impl Into<SharedString>, text: impl Into<SharedString>, t: Tokens) -> Div {
    col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_3()
        .px(px(PAD))
        .pb(px(PAD * 2.))
        .child(
            div()
                .p_3()
                .rounded_full()
                .bg(t.soft)
                .child(Icon::new(name).large().text_color(t.accent)),
        )
        .child(heading(head))
        .child(quiet(text, t).max_w(px(420.)).text_center())
}

/// A message across the page, such as a lost connection.
pub fn banner(name: IconName, tone: Tone, text: impl Into<SharedString>, t: Tokens) -> Div {
    row()
        .flex_none()
        .gap_3()
        .px(px(PAD))
        .py_2()
        .bg(tone.fill(t))
        .border_b_1()
        .border_color(t.line)
        .child(icon(name, if tone == Tone::Plain { t.accent } else { tone.ink(t) }))
        .child(div().flex_1().min_w_0().child(text.into()))
}

pub fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86_400),
    }
}

pub fn bytes(n: u64) -> String {
    match n {
        0..1000 => format!("{n} bytes"),
        1000..1_000_000 => format!("{:.1} KB", n as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", n as f64 / 1e6),
        _ => format!("{:.1} GB", n as f64 / 1e9),
    }
}

/// `1 incident`, `2 incidents`.
pub fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_sizes_read_naturally() {
        assert_eq!(ago(100, 90), "just now");
        assert_eq!(ago(10_000, 9_000), "16 min ago");
        assert_eq!(ago(0, 50), "just now", "a server clock ahead of this one");
        assert_eq!(bytes(4198), "4.2 KB");
        assert_eq!(count(1, "rule"), "1 rule");
        assert_eq!(count(0, "rule"), "0 rules");
    }
}
