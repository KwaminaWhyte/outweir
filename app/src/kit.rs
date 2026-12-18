//! Every colour, size and shared piece of the interface. Screens use nothing else.
use gpui::{App, Div, FontWeight, Hsla, SharedString, Stateful, Window, WindowAppearance, black, div, prelude::*, px, rgb, white};
use gpui_component::{Icon, Sizable, Theme, ThemeMode};
use gpui_kit_assets::IconName;

/// Reading width and native titlebar clearance.
pub const READ: f32 = 720.;
pub const TOP: f32 = if cfg!(target_os = "macos") { 48. } else { 12. };

#[derive(Clone, Copy)]
pub struct Tokens {
    pub pad: f32,
    pub gap: f32,
    pub row: f32,
    pub row_pad: f32,
    pub sidebar: f32,
    pub round: f32,
    pub tab_height: f32,
    pub text: f32,
    pub small: f32,
    pub lead: f32,
    pub title: f32,
    pub nav_size: f32,
    pub code_size: f32,
    pub hero: f32,
    pub body_font: crate::preferences::Family,
    pub heading_font: crate::preferences::Family,
    pub nav_font: crate::preferences::Family,
    pub code_font: crate::preferences::Family,
    pub dark: bool,
    pub canvas: Hsla,
    pub panel: Hsla,
    /// The sidebar. See-through where the window lets the desktop shine through.
    pub side: Hsla,
    pub ink: Hsla,
    pub mute: Hsla,
    pub line: Hsla,
    /// Behind something selected, pressed or under the pointer.
    pub fill: Hsla,
    pub accent: Hsla,
    pub on_accent: Hsla,
    pub soft: Hsla,
    pub good: Hsla,
    pub good_soft: Hsla,
    pub warn: Hsla,
    pub warn_soft: Hsla,
    pub bad: Hsla,
    pub bad_soft: Hsla,
    /// A button that does something drastic. White text is readable on it.
    pub drastic: Hsla,
    pub on_drastic: Hsla,
}

impl gpui::Global for Tokens {}

impl Tokens {
    pub fn of(dark: bool, p: &crate::preferences::Preferences) -> Self {
        let palette = if dark { &p.appearance.dark } else { &p.appearance.light };
        let c = |s: &str| Hsla::from(rgb(crate::preferences::hex(s).unwrap_or(0x365eea)));
        let accent = c(&palette.accent);
        let good = c(&palette.success);
        let warn = c(&palette.warning);
        let bad = c(&palette.danger);
        let typography = &p.appearance.typography;
        let layout = &p.appearance.layout;
        Self {
            pad: layout.padding,
            gap: layout.section_gap,
            row: layout.row_height,
            row_pad: layout.row_padding,
            sidebar: layout.sidebar_width,
            round: layout.radius,
            tab_height: layout.tab_height,
            text: typography.body_size,
            small: typography.small_size,
            lead: typography.heading_size,
            title: typography.title_size,
            nav_size: typography.navigation_size,
            code_size: typography.code_size,
            hero: typography.hero_size,
            body_font: typography.body,
            heading_font: typography.headings,
            nav_font: typography.navigation,
            code_font: typography.code,
            dark,
            canvas: c(&palette.canvas),
            panel: c(&palette.panel),
            side: c(&palette.sidebar),
            ink: c(&palette.text),
            mute: c(&palette.muted),
            line: c(&palette.border),
            fill: if dark { white().opacity(0.055) } else { black().opacity(0.035) },
            accent,
            on_accent: contrast(&palette.accent),
            soft: accent.opacity(if dark { 0.16 } else { 0.09 }),
            good,
            good_soft: good.opacity(0.12),
            warn,
            warn_soft: warn.opacity(0.13),
            bad,
            bad_soft: bad.opacity(0.12),
            drastic: bad,
            on_drastic: contrast(&palette.danger),
        }
    }

    pub fn get(cx: &App) -> Self {
        *cx.global::<Self>()
    }

    /// Also restyles the ready-made controls, so they match the rest.
    pub fn apply(appearance: WindowAppearance, window: Option<&mut Window>, cx: &mut App) {
        let p = cx.try_global::<crate::preferences::Preferences>().cloned().unwrap_or_default();
        let dark = match p.appearance.scheme {
            crate::preferences::Scheme::Light => false,
            crate::preferences::Scheme::Dark => true,
            crate::preferences::Scheme::System => matches!(appearance, WindowAppearance::Dark | WindowAppearance::VibrantDark),
        };
        let mut t = Self::of(dark, &p);
        let wishes = crate::system::wishes();
        if !cfg!(test) {
            cx.set_reduce_motion(wishes.still || !p.appearance.motion);
        }
        if !wishes.opaque && !cfg!(test) {
            t.side = t.side.opacity(0.72);
        }
        cx.set_global(t);
        Theme::change(if dark { ThemeMode::Dark } else { ThemeMode::Light }, window, cx);
        Theme::update(cx, |theme| {
            theme.font_family = t.body_font.name().into();
            theme.mono_font_family = t.code_font.name().into();
            theme.font_size = px(t.text);
            theme.mono_font_size = px(t.small);
            theme.radius = px((t.round - 3.).max(0.));
            theme.shadow = false;
            // Only drawn where the app draws its own window frame.
            theme.window_radius = px(t.round);
            let c = &mut theme.colors;
            (c.background, c.foreground, c.border, c.input) = (t.panel, t.ink, t.line, t.line);
            (c.muted, c.muted_foreground, c.ring, c.caret) = (t.fill, t.mute, t.accent, t.accent);
            (c.primary, c.primary_hover, c.primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.button_primary, c.button_primary_hover, c.button_primary_active) = (t.accent, t.accent.opacity(0.9), t.accent.opacity(0.8));
            (c.primary_foreground, c.button_primary_foreground) = (t.on_accent, t.on_accent);
            (c.danger, c.button_danger, c.danger_foreground, c.button_danger_foreground) =
                (t.drastic, t.drastic, t.on_drastic, t.on_drastic);
            (c.button_danger_hover, c.button_danger_active) = (t.drastic.opacity(0.9), t.drastic.opacity(0.8));
            (c.button, c.button_foreground, c.button_hover, c.button_active) = (t.fill, t.ink, t.line, t.line);
            (c.popover, c.popover_foreground) = (t.panel, t.ink);
        });
    }
}

fn contrast(hex: &str) -> Hsla {
    let value = crate::preferences::hex(hex).unwrap_or(0x365eea);
    let linear = |n: u32| {
        let v = f64::from(n) / 255.;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    let luminance = 0.2126 * linear((value >> 16) & 255) + 0.7152 * linear((value >> 8) & 255) + 0.0722 * linear(value & 255);
    if luminance > 0.179 { black() } else { white() }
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
            Self::Good => t.good_soft,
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
        .text_size(px(t.small))
        .font_weight(FontWeight::MEDIUM)
        .child(label.into())
}

pub fn title(text: impl Into<SharedString>, t: Tokens) -> Div {
    div()
        .font_family(t.heading_font.name())
        .text_size(px(t.title))
        .font_weight(FontWeight::SEMIBOLD)
        .line_height(px(t.title * 1.3))
        .child(text.into())
}

pub fn heading(text: impl Into<SharedString>, t: Tokens) -> Div {
    div()
        .font_family(t.heading_font.name())
        .text_size(px(t.lead))
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn quiet(text: impl Into<SharedString>, t: Tokens) -> Div {
    div().text_color(t.mute).child(text.into())
}

pub fn code(text: impl Into<SharedString>, t: Tokens) -> Div {
    div()
        .font_family(t.code_font.name())
        .text_size(px(t.code_size))
        .line_height(px(t.code_size * 1.45))
        .child(text.into())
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
                .text_size(px(t.small))
                .font_weight(FontWeight::MEDIUM)
                .text_color(tone.ink(t))
                .child(label.into()),
        )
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
        .rounded(px(t.round))
        .overflow_hidden()
}

/// The top of every page.
pub fn page_head(name: &'static str, about: impl Into<SharedString>, t: Tokens, actions: impl IntoElement) -> Div {
    row()
        .flex_none()
        .items_end()
        .justify_between()
        .gap_4()
        .px(px(t.pad))
        .pt(px(t.pad))
        .pb_5()
        .child(col().gap_1().min_w_0().child(title(name, t)).child(quiet(about, t)))
        .child(row().flex_none().gap_2().child(actions))
}

/// A scrolling page body.
pub fn page_body(id: &'static str, t: Tokens) -> Stateful<Div> {
    col()
        .id(id)
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(t.pad))
        .pb(px(t.pad))
        .gap(px(t.gap))
}

/// Shown when there is nothing to list: what it means, and what to do.
pub fn empty(name: IconName, head: impl Into<SharedString>, text: impl Into<SharedString>, t: Tokens) -> Div {
    col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_3()
        .px(px(t.pad))
        .pb(px(t.pad * 2.))
        .child(
            div()
                .p_4()
                .rounded_full()
                .bg(t.fill)
                .child(Icon::new(name).large().text_color(t.mute)),
        )
        .child(heading(head, t))
        .child(quiet(text, t).max_w(px(420.)).text_center())
}

/// A message across the page, such as a lost connection.
pub fn banner(name: IconName, tone: Tone, text: impl Into<SharedString>, t: Tokens) -> Div {
    row()
        .flex_none()
        .gap_3()
        .mx(px(t.pad))
        .mt_3()
        .px_4()
        .py_2()
        .rounded(px(t.round))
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
