//! What each page looks like. Decisions live in `app.rs` and the shared crates.
mod incidents;
mod machines;
mod overview;
mod review;
mod rules;

use std::time::Instant;

use gpui::{AnyElement, Context, Decorations, Div, FontWeight, Pixels, SharedString, Window, WindowControlArea, div, prelude::*, px};
use gpui_component::{
    Sizable, TitleBar,
    button::{Button, ButtonVariants},
    window_corner_radii,
};
use gpui_kit_assets::IconName;
use sluice_model::Mode;

use crate::{
    app::{Page, Sluice, is_open},
    kit::{LEAD, PAD, ROUND, SIDE, SMALL, TEXT, TOP, Tokens, Tone, banner, col, empty, icon, row},
    link::Job,
    motion::{breathe, enter, glide, reveal},
};

/// Height of a sidebar row.
const NAV: f32 = 32.;

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Learn => "Learn",
        Mode::Guard => "Guard",
        Mode::Ask => "Ask",
        Mode::Enforce => "Enforce",
        Mode::Isolate => "Isolated",
    }
}

impl Sluice {
    fn nav(&self, page: Page, name: IconName, n: usize, t: Tokens, cx: &mut Context<Self>) -> AnyElement {
        let (on, label) = (self.page == page, page.name());
        row()
            .id(label)
            .role(gpui::Role::Button)
            .aria_label(if n > 0 { format!("{label}, {n}") } else { label.to_string() })
            .aria_selected(on)
            .tab_index(0)
            .gap_3()
            .h(px(NAV))
            .px_3()
            .rounded(px(ROUND - 2.))
            .when(on, |d| d.font_weight(FontWeight::MEDIUM))
            .when(!on, |d| d.hover(|s| s.bg(t.fill.opacity(0.5))))
            .focus_visible(|s| s.border_1().border_color(t.accent))
            .child(icon(name, if on { t.accent } else { t.mute }))
            .child(div().flex_1().child(label))
            .when(n > 0, |d| {
                let critical = page == Page::Incidents;
                d.child(enter(
                    ("count", n),
                    0.,
                    div()
                        .text_size(px(SMALL))
                        .text_color(if critical { t.bad } else { t.mute })
                        .when(critical, |d| {
                            d.px(px(7.)).rounded_full().bg(t.bad_soft).font_weight(FontWeight::MEDIUM)
                        })
                        .child(n.to_string()),
                ))
            })
            .on_click(cx.listener(move |this, _, _, cx| this.go(page, cx)))
            .into_any_element()
    }

    fn sidebar(&self, round: Pixels, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let data = self.data();
        let critical = data.map_or(0, |d| d.incidents.iter().filter(|i| is_open(i)).count());
        let new = data.map_or(0, |d| d.learned.len());
        let waiting = self.machine().map_or(0, |m| m.questions());
        let (name, under, tone): (SharedString, SharedString, Tone) = match self.machine() {
            None => ("No machine yet".into(), "Add one to start".into(), Tone::Plain),
            Some(m) => {
                let (under, tone) = match (&m.lost, &m.data) {
                    _ if m.locked => ("Locked", Tone::Plain),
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
            .bg(t.side)
            .rounded_bl(round)
            .border_r_1()
            .border_color(t.line)
            .child(
                // Room for the window buttons, and a place to drag the window.
                div().h(px(TOP)).flex_none().window_control_area(WindowControlArea::Drag),
            )
            .child(
                row()
                    .id("machine")
                    .role(gpui::Role::Button)
                    .aria_label(format!("{name}, {under}. Change machine"))
                    .tab_index(0)
                    .mx_3()
                    .mb_3()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .rounded(px(ROUND - 2.))
                    .hover(|s| s.bg(t.fill.opacity(0.5)))
                    .active(|s| s.bg(t.fill))
                    .focus_visible(|s| s.border_1().border_color(t.accent))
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
                    .relative()
                    .mx_3()
                    .child(glide(
                        "here",
                        self.page as usize as f32,
                        div().absolute().left_0().w_full().h(px(NAV)).rounded(px(ROUND - 2.)).bg(t.fill),
                        |d, at| d.top(px(at * NAV)),
                    ))
                    .child(self.nav(Page::Overview, IconName::ShieldCheck, waiting, t, cx))
                    .child(self.nav(Page::Incidents, IconName::TriangleAlert, critical, t, cx))
                    .child(self.nav(Page::Review, IconName::ListChecks, new, t, cx))
                    .child(self.nav(Page::Rules, IconName::ScrollText, 0, t, cx))
                    .child(self.nav(Page::Machines, IconName::Server, 0, t, cx)),
            )
    }

    /// Messages that matter on every page.
    fn banners(&self, t: Tokens, cx: &mut Context<Self>) -> Vec<(&'static str, Div)> {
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
            out.push((
                "problem",
                banner(IconName::CircleAlert, Tone::Bad, format!("That didn't work: {p}"), t).child(close),
            ));
        }
        let Some(m) = self.machine() else { return out };
        if let (Some(why), Some(_), Some(seen)) = (&m.lost, &m.data, m.seen) {
            let text = format!(
                "Can't reach {}, so this may be out of date. Last answer: {}. {why}",
                m.name,
                since(seen)
            );
            out.push(("lost", banner(IconName::Unplug, Tone::Warn, text, t)));
        }
        if let Some(left) = m.deadline.map(|d| d.saturating_duration_since(Instant::now()).as_secs()) {
            out.push((
                "trial",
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
                ),
            ));
        }
        out
    }

    /// For pages that need data: what to show when there is none.
    fn waiting(&self, t: Tokens, cx: &mut Context<Self>) -> AnyElement {
        match self.machine() {
            None => empty(
                IconName::Server,
                "No machine yet",
                "Add a server on the Machines page. Sluice connects with your own SSH access.",
                t,
            ),
            Some(m) if m.locked => {
                let text = "Sluice guards every account on this computer, so seeing and changing it takes an administrator's password.";
                empty(IconName::Lock, "Locked", text, t)
                    .when_some(m.lost.clone(), |c, why| c.child(div().text_color(t.warn).child(why)))
                    .child(
                        Button::new("unlock")
                            .primary()
                            .label("Unlock")
                            .on_click(cx.listener(|this, _, _, cx| this.unlock(cx))),
                    )
            }
            Some(m) => match &m.lost {
                Some(why) => empty(
                    IconName::Unplug,
                    format!("Can't reach {}", m.name),
                    format!("{why}. Trying again by itself."),
                    t,
                ),
                None => {
                    let text = "This takes a few seconds the first time.";
                    let wait = empty(IconName::Server, format!("Connecting to {}", m.name), text, t);
                    return breathe("connecting", wait).into_any_element();
                }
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
            _ if self.data().is_none() => self.waiting(t, cx),
            Page::Overview => self.overview_page(t, cx).into_any_element(),
            Page::Incidents => self.incidents_page(t, cx).into_any_element(),
            Page::Review => self.review_page(t, cx).into_any_element(),
            Page::Rules => self.rules_page(window, t, cx).into_any_element(),
        };
        // Some Linux desktops leave the title bar to the app.
        let bare = matches!(window.window_decorations(), Decorations::Client { .. });
        let round = window_corner_radii(window, cx);
        let body = row()
            .items_stretch()
            .flex_1()
            .min_h_0()
            .w_full()
            .text_color(t.ink)
            .text_size(px(TEXT))
            .line_height(px(LEAD * 1.3))
            .child(self.sidebar(round.bottom_left, t, cx))
            .child(
                col()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(t.canvas)
                    .rounded_br(round.bottom_right)
                    // The window can be dragged by its top edge. Underneath, so it never covers a button.
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .w_full()
                            .h(px(PAD - 4.))
                            .window_control_area(WindowControlArea::Drag),
                    )
                    .children(self.banners(t, cx).into_iter().map(|(id, b)| reveal(id, 56., b)))
                    .child(enter(("page", self.page as usize), 8., col().flex_1().min_h_0().child(page))),
            );
        col()
            .size_full()
            .when(bare, |c| {
                let name = div().w_full().text_center().text_color(t.mute).text_size(px(SMALL)).child("Sluice");
                c.child(TitleBar::new().bg(t.side).border_color(t.line).child(name))
            })
            .child(body)
    }
}
