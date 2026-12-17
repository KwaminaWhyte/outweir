//! What each page looks like. Decisions live in `app.rs` and the shared crates.
mod incidents;
mod machines;
mod overview;
mod review;
mod rules;

use std::time::Instant;

use gpui::{AnyElement, Context, FontWeight, SharedString, Window, WindowControlArea, div, prelude::*, px};
use gpui_component::{
    Sizable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
use sluice_model::{Mode, Severity};

use crate::{
    app::{Page, Sluice},
    kit::{LEAD, ROUND, SIDE, SMALL, TEXT, Tokens, Tone, banner, col, empty, icon, row},
    link::Job,
};

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Learn => "Learn",
        Mode::Guard => "Guard",
        Mode::Enforce => "Enforce",
        Mode::Isolate => "Isolated",
    }
}

impl Sluice {
    fn nav(&self, page: Page, name: IconName, label: &'static str, n: usize, t: Tokens, cx: &mut Context<Self>) -> AnyElement {
        let on = self.page == page;
        let ink = if on { t.accent } else { t.mute };
        row()
            .id(label)
            .role(gpui::Role::Button)
            .aria_label(if n > 0 { format!("{label}, {n}") } else { label.to_string() })
            .tab_index(0)
            .gap_3()
            .h(px(34.))
            .px_3()
            .rounded(px(ROUND))
            .cursor_pointer()
            .when(on, |d| d.bg(t.soft).text_color(t.accent).font_weight(FontWeight::SEMIBOLD))
            .when(!on, |d| d.hover(|s| s.bg(t.soft.opacity(0.6))))
            .focus_visible(|s| s.border_1().border_color(t.accent))
            .child(icon(name, ink))
            .child(div().flex_1().child(label))
            .when(n > 0, |d| {
                let tone = if page == Page::Incidents { Tone::Bad } else { Tone::Plain };
                d.child(
                    div()
                        .px(px(7.))
                        .rounded_full()
                        .bg(tone.fill(t))
                        .text_color(tone.ink(t))
                        .text_size(px(SMALL))
                        .child(n.to_string()),
                )
            })
            .on_click(cx.listener(move |this, _, _, cx| this.go(page, cx)))
            .into_any_element()
    }

    fn sidebar(&self, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let data = self.data();
        let critical = data.map_or(0, |d| d.incidents.iter().filter(|i| i.severity == Severity::Critical).count());
        let new = data.map_or(0, |d| d.learned.len());
        let (name, under, tone): (SharedString, SharedString, Tone) = match self.machine() {
            None => ("No machine yet".into(), "Add one to start".into(), Tone::Plain),
            Some(m) => {
                let (under, tone) = match (&m.lost, &m.data) {
                    (Some(_), _) => ("Can't reach it", Tone::Bad),
                    (None, None) => ("Connecting", Tone::Plain),
                    (None, Some(d)) => (
                        mode_name(d.status.mode),
                        if d.status.mode == Mode::Learn { Tone::Warn } else { Tone::Good },
                    ),
                };
                (m.name.clone().into(), under.into(), tone)
            }
        };
        col()
            .w(px(SIDE))
            .flex_none()
            .h_full()
            .bg(t.panel)
            .border_r_1()
            .border_color(t.line)
            .child(
                // Room for the window buttons, and a place to drag the window.
                div()
                    .h(px(if cfg!(target_os = "macos") { 44. } else { 16. }))
                    .flex_none()
                    .window_control_area(WindowControlArea::Drag),
            )
            .child(
                row()
                    .id("machine")
                    .role(gpui::Role::Button)
                    .aria_label(format!("{name}, {under}. Change machine"))
                    .tab_index(0)
                    .mx_3()
                    .mb_4()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .rounded(px(ROUND))
                    .border_1()
                    .border_color(t.line)
                    .cursor_pointer()
                    .hover(|s| s.bg(t.soft))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .child(div().truncate().font_weight(FontWeight::SEMIBOLD).child(name))
                            .child(div().text_size(px(SMALL)).text_color(tone.ink(t)).child(under)),
                    )
                    .child(icon(IconName::ChevronsUpDown, t.mute))
                    .on_click(cx.listener(|this, _, _, cx| this.go(Page::Machines, cx))),
            )
            .child(
                col()
                    .px_3()
                    .gap_1()
                    .child(self.nav(Page::Overview, IconName::ShieldCheck, "Overview", 0, t, cx))
                    .child(self.nav(Page::Incidents, IconName::TriangleAlert, "Incidents", critical, t, cx))
                    .child(self.nav(Page::Review, IconName::ListChecks, "Review", new, t, cx))
                    .child(self.nav(Page::Rules, IconName::ScrollText, "Rules", 0, t, cx))
                    .child(self.nav(Page::Machines, IconName::Server, "Machines", 0, t, cx)),
            )
    }

    /// Messages that matter on every page.
    fn banners(&self, t: Tokens, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut out = vec![];
        if let Some(p) = &self.problem {
            let close = Button::new("close-problem")
                .ghost()
                .small()
                .label("Dismiss")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.problem = None;
                    cx.notify();
                }));
            out.push(
                banner(IconName::CircleAlert, Tone::Bad, format!("That didn't work: {p}"), t)
                    .child(close)
                    .into_any_element(),
            );
        }
        let Some(m) = self.machine() else { return out };
        if let (Some(why), Some(_), Some(seen)) = (&m.lost, &m.data, m.seen) {
            let text = format!(
                "Can't reach {}, so this may be out of date. Last answer: {}. {why}",
                m.name,
                since(seen)
            );
            out.push(banner(IconName::Unplug, Tone::Warn, text, t).into_any_element());
        }
        if let Some(left) = m.deadline.map(|d| d.saturating_duration_since(Instant::now()).as_secs()) {
            out.push(
                banner(
                    IconName::Timer,
                    Tone::Plain,
                    format!("Trying a change. It undoes itself in {}:{:02}.", left / 60, left % 60),
                    t,
                )
                .child(
                    Button::new("undo")
                        .small()
                        .label("Undo now")
                        .on_click(cx.listener(|this, _, _, cx| this.send(Job::Undo, cx))),
                )
                .child(
                    Button::new("keep")
                        .small()
                        .primary()
                        .label("Keep it")
                        .on_click(cx.listener(|this, _, _, cx| this.send(Job::Keep, cx))),
                )
                .into_any_element(),
            );
        }
        out
    }

    /// For pages that need data: what to show when there is none.
    fn waiting(&self, t: Tokens) -> AnyElement {
        match self.machine() {
            None => empty(
                IconName::Server,
                "No machine yet",
                "Add a server on the Machines page. Sluice connects with your own SSH access.",
                t,
            ),
            Some(m) => match &m.lost {
                Some(why) => empty(
                    IconName::Unplug,
                    format!("Can't reach {}", m.name),
                    format!("{why}. Trying again by itself."),
                    t,
                ),
                None => empty(
                    IconName::Server,
                    format!("Connecting to {}", m.name),
                    "This takes a few seconds the first time.",
                    t,
                ),
            },
        }
        .into_any_element()
    }
}

fn since(then: Instant) -> String {
    let s = then.elapsed().as_secs();
    crate::kit::ago(s, 0)
}

impl Render for Sluice {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::get(cx);
        let page = match self.page {
            Page::Machines => self.machines_page(t, cx).into_any_element(),
            _ if self.data().is_none() => self.waiting(t),
            Page::Overview => self.overview_page(t, cx).into_any_element(),
            Page::Incidents => self.incidents_page(t, cx).into_any_element(),
            Page::Review => self.review_page(t, cx).into_any_element(),
            Page::Rules => self.rules_page(window, t, cx).into_any_element(),
        };
        row()
            .items_stretch()
            .size_full()
            .bg(t.canvas)
            .text_color(t.ink)
            .text_size(px(TEXT))
            .line_height(px(LEAD * 1.3))
            .child(self.sidebar(t, cx))
            .child(col().flex_1().min_w_0().h_full().children(self.banners(t, cx)).child(page))
    }
}
