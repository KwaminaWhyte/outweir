//! What each page looks like. Decisions live in `app.rs` and the shared crates.
mod connections;
mod home;
mod incidents;
mod machines;
mod overview;
mod rules;
mod settings;
mod tabs;

use std::time::Instant;

use gpui::{AnyElement, Context, Decorations, Div, FontWeight, Pixels, Window, WindowControlArea, div, img, prelude::*, px};
use gpui_component::{
    Sizable, TitleBar,
    button::{Button, ButtonVariants},
    window_corner_radii,
};
use gpui_kit_assets::IconName;
use outweir_model::Mode;

use crate::{
    app::{Outweir, Page, is_open},
    kit::{Tokens, Tone, banner, col, empty, icon, row},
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

impl Outweir {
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
            .rounded(px((t.round - 2.).max(0.)))
            .when(on, |d| d.bg(t.soft).font_weight(FontWeight::MEDIUM))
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
                        .text_size(px(t.small))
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
        let waiting = self.machine().map_or(0, |m| m.questions());
        col()
            .w(px(t.sidebar))
            .flex_none()
            .h_full()
            .bg(t.side)
            .font_family(t.nav_font.name())
            .text_size(px(t.nav_size))
            .rounded_bl(round)
            .border_r_1()
            .border_color(t.line)
            .child(
                div()
                    .h(px(crate::kit::TOP))
                    .flex_none()
                    .window_control_area(WindowControlArea::Drag),
            )
            .child(
                row()
                    .px_6()
                    .pt_3()
                    .pb_6()
                    .gap_2()
                    .child(img("outweir-icon.png").size(px(30.)))
                    .child(div().text_size(px(t.lead)).font_weight(FontWeight::SEMIBOLD).child("Outweir")),
            )
            .when(self.page.is_workspace(), |side| {
                side.child(
                    col()
                        .relative()
                        .mx_3()
                        .when((self.page as usize) < 4, |c| {
                            c.child(glide(
                                "nav-marker",
                                self.page as usize as f32,
                                div().absolute().left_0().w(px(2.)).h(px(18.)).rounded_full().bg(t.accent),
                                |d, at| d.top(px(7. + at * NAV)),
                            ))
                        })
                        .child(self.nav(Page::Overview, IconName::ShieldCheck, 0, t, cx))
                        .child(self.nav(Page::Incidents, IconName::TriangleAlert, critical, t, cx))
                        .child(self.nav(Page::Connections, IconName::ListChecks, waiting, t, cx))
                        .child(self.nav(Page::Rules, IconName::ScrollText, 0, t, cx)),
                )
            })
            .child(div().flex_1())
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
        if !self.page.is_workspace() {
            return out;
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
                "Add a server on the Machines page. Outweir connects with your own SSH access.",
                t,
            ),
            Some(m) if m.locked => {
                let text = "Outweir guards every account on this computer, so seeing and changing it takes an administrator's password.";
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

impl Render for Outweir {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.receive_models(window, cx);
        if let Some((url, model)) = self.chat.discovered.take()
            && self.preferences.assistant.auto_detect_local
            && self.preferences.assistant.model.is_empty()
            && self.settings.draft.assistant.auto_detect_local
            && self.settings.value("ai_model", cx).trim().is_empty()
        {
            self.preferences.assistant.enabled = true;
            self.preferences.assistant.model = model.clone();
            self.preferences.assistant.url = url.clone();
            if let Some(field) = self.settings.fields.get("ai_url") {
                field.update(cx, |field, cx| field.set_value(url, window, cx));
            }
            self.settings.draft.assistant = self.preferences.assistant.clone();
            if let Some(field) = self.settings.fields.get("ai_model") {
                field.update(cx, |field, cx| field.set_value(model, window, cx));
            }
            cx.set_global(self.preferences.clone());
            self.set_model_choices(self.chat.local_models.clone(), window, cx);
        }
        let t = Tokens::get(cx);
        if std::mem::take(&mut self.chat.local_catalog_pending)
            && self.settings.draft.assistant.provider == crate::preferences::AiProvider::Local
            && self.chat.local_url.as_deref() == Some(self.settings.value("ai_url", cx).trim())
        {
            self.set_model_choices(self.chat.local_models.clone(), window, cx);
        }
        if let Some(text) = self.pending_editor.take() {
            self.editor.update(cx, |editor, cx| editor.set_value(text, window, cx));
        }
        let page = match self.page {
            Page::Home => self.home_page(t, cx).into_any_element(),
            Page::Machines => self.machines_page(t, cx).into_any_element(),
            Page::Settings => self.settings_page(window, t, cx).into_any_element(),
            _ if self.data().is_none() => self.waiting(t, cx),
            Page::Overview => self.overview_page(t, cx).into_any_element(),
            Page::Incidents => self.incidents_page(t, cx).into_any_element(),
            Page::Connections => self.connections_page(t, cx).into_any_element(),
            Page::Rules => self.rules_page(window, t, cx).into_any_element(),
        };
        // Some Linux desktops leave the title bar to the app.
        let bare = matches!(window.window_decorations(), Decorations::Client { .. });
        let round = window_corner_radii(window, cx);
        let body = row()
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &crate::ShowHome, _, cx| this.go(Page::Home, cx)))
            .on_action(cx.listener(|this, _: &crate::ShowMachines, _, cx| this.go(Page::Machines, cx)))
            .on_action(cx.listener(|this, _: &crate::ShowSettings, _, cx| this.go(Page::Settings, cx)))
            .on_action(cx.listener(|this, _: &crate::CycleNext, _, cx| this.cycle_workspace(1, cx)))
            .on_action(cx.listener(|this, _: &crate::CyclePrevious, _, cx| this.cycle_workspace(-1, cx)))
            .on_action(cx.listener(|this, _: &crate::CloseWorkspace, window, cx| {
                if this.page.is_workspace() {
                    if let Some(id) = this.machine().map(|m| m.id) {
                        this.request_close_workspace(id, window, cx);
                    }
                } else if cfg!(target_os = "macos") {
                    cx.hide();
                } else {
                    this.go(Page::Home, cx);
                }
            }))
            .items_stretch()
            .flex_1()
            .min_h_0()
            .w_full()
            .font_family(t.body_font.name())
            .text_color(t.ink)
            .text_size(px(t.text))
            .line_height(px(t.text * 1.5))
            .when(self.page.is_workspace(), |r| r.child(self.sidebar(round.bottom_left, t, cx)))
            .child(
                col()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .bg(t.canvas)
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .w_full()
                            .h(px(crate::kit::TOP))
                            .window_control_area(WindowControlArea::Drag),
                    )
                    .rounded_br(round.bottom_right)
                    .when(!self.page.is_workspace(), |c| c.rounded_bl(round.bottom_left))
                    .child(self.workspace_tabs(t, cx))
                    .children(self.banners(t, cx).into_iter().map(|(id, b)| reveal(id, 56., b)))
                    .child(enter(("page", self.page as usize), 8., col().flex_1().min_h_0().child(page))),
            );
        col()
            .size_full()
            .when(bare, |c| {
                let name = div()
                    .w_full()
                    .text_center()
                    .text_color(t.mute)
                    .text_size(px(t.small))
                    .child("Outweir");
                c.child(TitleBar::new().bg(t.side).border_color(t.line).child(name))
            })
            .child(body)
    }
}
