//! Every colour, size and shared piece of the interface. Screens use nothing else.
use gpui::{
    App, BoxShadow, Div, FontWeight, Hsla, SharedString, Stateful, Window, WindowAppearance, black, div, point, prelude::*, px, rgb, white,
};
use gpui_component::{Icon, Sizable, Theme, ThemeMode};
use gpui_kit_assets::IconName;

pub const PAD: f32 = 28.;
pub const ROW: f32 = 40.;
pub const SIDE: f32 = 216.;
/// Text never runs wider than this.
pub const READ: f32 = 720.;
pub const SMALL: f32 = 12.;
pub const TEXT: f32 = 13.;
pub const LEAD: f32 = 14.;
pub const TITLE: f32 = 20.;
pub const ROUND: f32 = 10.;
/// Room for the window buttons on a Mac.
pub const TOP: f32 = if cfg!(target_os = "macos") { 48. } else { 16. };
pub const MONO: &str = if cfg!(target_os = "macos") { "Menlo" } else { "DejaVu Sans Mono" };

#[derive(Clone, Copy)]
pub struct Tokens {
    pub canvas: Hsla,
    pub panel: Hsla,
    /// The sidebar. See-through where the window lets the desktop shine through.
    pub side: Hsla,
    /// The part of a switch that moves.
    pub thumb: Hsla,
    pub ink: Hsla,
    pub mute: Hsla,
    pub line: Hsla,
    /// Behind something selected, pressed or under the pointer.
    pub fill: Hsla,
    pub accent: Hsla,
    pub on_accent: Hsla,
    pub soft: Hsla,
    pub good: Hsla,
    pub warn: Hsla,
    pub warn_soft: Hsla,
    pub bad: Hsla,
    pub bad_soft: Hsla,
    /// A button that does something drastic. White text is readable on it.
    pub drastic: Hsla,
}

impl gpui::Global for Tokens {}

impl Tokens {
    fn of(dark: bool) -> Self {
        let c = |v: u32| Hsla::from(rgb(v));
        // Neutral greys, as the system uses. Colour is kept for what it means.
        if dark {
            Self {
                canvas: c(0x1e1e20),
                panel: c(0x2a2a2d),
                side: c(0x252527),
                thumb: c(0x636367),
                ink: c(0xf5f5f7),
                mute: c(0xa8a8ae),
                line: white().opacity(0.1),
                fill: white().opacity(0.08),
                accent: c(0x5cc4b8),
                on_accent: c(0x06201d),
                soft: c(0x5cc4b8).opacity(0.16),
                good: c(0x7fcf97),
                warn: c(0xf0b45c),
                warn_soft: c(0xf0b45c).opacity(0.15),
                bad: c(0xff8f84),
                bad_soft: c(0xff8f84).opacity(0.15),
                drastic: c(0xc9342a),
            }
        } else {
            Self {
                canvas: c(0xf7f7f8),
                panel: c(0xffffff),
                side: c(0xececee),
                thumb: c(0xffffff),
                ink: c(0x1d1d1f),
                mute: c(0x636368),
                line: black().opacity(0.09),
                fill: black().opacity(0.055),
                accent: c(0x0b6e66),
                on_accent: c(0xffffff),
                soft: c(0x0b6e66).opacity(0.1),
                good: c(0x256b3c),
                warn: c(0x8a5100),
                warn_soft: c(0xe08a00).opacity(0.14),
                bad: c(0xb3261e),
                bad_soft: c(0xd93025).opacity(0.1),
                drastic: c(0xb3261e),
            }
        }
    }

    pub fn get(cx: &App) -> Self {
        *cx.global::<Self>()
    }

    /// Also restyles the ready-made controls, so they match the rest.
    pub fn apply(appearance: WindowAppearance, window: Option<&mut Window>, cx: &mut App) {
        let dark = matches!(appearance, WindowAppearance::Dark | WindowAppearance::VibrantDark);
        let mut t = Self::of(dark);
        let wishes = crate::system::wishes();
        if !cfg!(test) {
            cx.set_reduce_motion(wishes.still);
        }
        if !wishes.opaque && !cfg!(test) {
            t.side = t.side.opacity(0.72);
        }
        cx.set_global(t);
        Theme::change(if dark { ThemeMode::Dark } else { ThemeMode::Light }, window, cx);
        Theme::update(cx, |theme| {
            theme.font_size = px(TEXT);
            theme.mono_font_size = px(SMALL);
            theme.radius = px(ROUND - 3.);
            theme.shadow = false;
            // Only drawn where the app draws its own window frame.
            theme.window_radius = px(ROUND);
            let c = &mut theme.colors;
            (c.background, c.foreground, c.border, c.input) = (t.panel, t.ink, t.line, t.line);
            (c.muted, c.muted_foreground, c.ring, c.caret) = (t.fill, t.mute, t.accent, t.accent);
            (c.primary, c.primary_hover, c.primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.button_primary, c.button_primary_hover, c.button_primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.primary_foreground, c.button_primary_foreground) = (t.on_accent, t.on_accent);
            (c.danger, c.button_danger, c.danger_foreground, c.button_danger_foreground) = (t.drastic, t.drastic, white(), white());
            (c.button_danger_hover, c.button_danger_active) = (t.drastic.opacity(0.9), t.drastic.opacity(0.8));
            (c.button, c.button_foreground, c.button_hover, c.button_active) = (t.fill, t.ink, t.line, t.line);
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
            Self::Plain => t.fill,
            Self::Good => t.soft,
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
        .rounded_full()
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

/// A dot and a word: enough to rank a long list without shouting.
pub fn mark(label: impl Into<SharedString>, tone: Tone, t: Tokens) -> Div {
    row()
        .flex_none()
        .gap(px(6.))
        .child(div().size(px(7.)).rounded_full().bg(tone.ink(t)))
        .child(
            div()
                .text_size(px(SMALL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(tone.ink(t))
                .child(label.into()),
        )
}

/// Lifts something just off the page.
pub fn lift() -> Vec<BoxShadow> {
    let layer = |y: f32, blur: f32, strength: f32| BoxShadow {
        color: black().opacity(strength),
        offset: point(px(0.), px(y)),
        blur_radius: px(blur),
        spread_radius: px(0.),
        inset: false,
    };
    vec![layer(1., 2., 0.1), layer(2., 6., 0.07)]
}

/// Rows in a panel, with lines between them that start where the text does.
pub fn rows<E: IntoElement>(items: impl IntoIterator<Item = E>, t: Tokens) -> Div {
    panel(t).children(
        items
            .into_iter()
            .enumerate()
            .map(|(n, item)| col().when(n > 0, |c| c.child(div().h(px(1.)).ml_4().bg(t.line))).child(item)),
    )
}

/// A bordered group. Use `rows` for a list.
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
        .pb_5()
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
                .p_4()
                .rounded_full()
                .bg(t.fill)
                .child(Icon::new(name).large().text_color(t.mute)),
        )
        .child(heading(head))
        .child(quiet(text, t).max_w(px(420.)).text_center())
}

/// A message across the page, such as a lost connection.
pub fn banner(name: IconName, tone: Tone, text: impl Into<SharedString>, t: Tokens) -> Div {
    row()
        .flex_none()
        .gap_3()
        .mx(px(PAD))
        .mt_3()
        .px_4()
        .py_2()
        .rounded(px(ROUND))
        .bg(tone.fill(t))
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
