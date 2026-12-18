use gpui::{Context, FontWeight, SharedString, div, prelude::*, px};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
use outweir_model::Mode;

use super::{
    incidents::{context, headline, level},
    mode_name,
};
use crate::{
    app::{IncidentFilter, Outweir, Page, is_open, now},
    kit::{Tokens, Tone, ago, col, count, heading, icon, page_body, panel, quiet, row, rows},
    link::Snapshot,
    motion::enter,
};

/// The one sentence someone opens the app for.
fn verdict(d: &Snapshot) -> (IconName, Tone, String, &'static str) {
    let critical = d.incidents.iter().filter(|i| is_open(i)).count();
    if d.status.mode == Mode::Isolate {
        (
            IconName::ShieldAlert,
            Tone::Bad,
            "This machine is isolated".into(),
            "Only rules and SSH get through. Choose another mode when it is clean.",
        )
    } else if critical > 0 {
        (
            IconName::ShieldAlert,
            Tone::Bad,
            format!("{} to look at", count(critical, "critical incident")),
            "Each one says what was read, where it went and what to replace.",
        )
    } else if !d.status.questions.is_empty() {
        (
            IconName::ShieldQuestionMark,
            Tone::Warn,
            format!("{} waiting for you", count(d.status.questions.len(), "connection")),
            "Blocked until you allow them. If you don't know a program, keep it blocked.",
        )
    } else if d.status.mode == Mode::Learn {
        (
            IconName::ShieldQuestionMark,
            Tone::Warn,
            "Learning, not blocking".into(),
            "Outweir is recording what is normal here. Thefts are reported but not stopped. Switch to Guard when you are ready.",
        )
    } else if !d.status.problems.is_empty() {
        (
            IconName::ShieldAlert,
            Tone::Warn,
            "Protected, with problems".into(),
            "Some protection is weaker than your rules suggest.",
        )
    } else {
        (
            IconName::ShieldCheck,
            Tone::Good,
            "Protected".into(),
            "Nothing critical is waiting for you.",
        )
    }
}

pub const MODES: [(Mode, &str); 4] = [
    (Mode::Learn, "Records connections and blocks nothing."),
    (Mode::Guard, "Blocks unknown destinations after a program reads a secret."),
    (Mode::Ask, "Blocks new destinations until you answer in Outweir."),
    (Mode::Enforce, "Blocks every connection without a rule."),
];

impl Outweir {
    fn modes(&self, d: &Snapshot, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.machine().is_none_or(|m| m.busy || m.lost.is_some());
        let about = MODES
            .iter()
            .find(|(mode, _)| *mode == d.status.mode)
            .map_or("Only approved routes and management ports remain reachable.", |(_, text)| *text);
        col()
            .gap_3()
            .child(
                row()
                    .gap_3()
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(heading(format!("Protection · {}", mode_name(d.status.mode)), t))
                            .child(quiet(about, t).text_size(px(t.small))),
                    )
                    .child(
                        Button::new("change-mode")
                            .label(if self.changing_mode { "Done" } else { "Change…" })
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.changing_mode = !this.changing_mode;
                                cx.notify();
                            })),
                    )
                    .when(d.status.mode != Mode::Isolate, |r| {
                        r.child(
                            Button::new("isolate-machine")
                                .ghost()
                                .label("Isolate machine…")
                                .text_color(t.bad)
                                .disabled(busy)
                                .on_click(cx.listener(|this, _, window, cx| this.set_mode(Mode::Isolate, window, cx))),
                        )
                    }),
            )
            .when(self.changing_mode, |c| {
                c.child(panel(t).children(MODES.into_iter().enumerate().map(|(n, (mode, about))| {
                    let on = mode == d.status.mode;
                    row()
                        .gap_4()
                        .px_4()
                        .py(px(t.row_pad))
                        .when(n > 0, |r| r.border_t_1().border_color(t.line))
                        .child(
                            col()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(heading(mode_name(mode), t))
                                .child(quiet(about, t).text_size(px(t.small))),
                        )
                        .child(
                            Button::new(("choose-mode", n))
                                .label(if on { "Current" } else { "Use this mode" })
                                .disabled(on || busy)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.changing_mode = false;
                                    this.set_mode(mode, window, cx);
                                })),
                        )
                })))
            })
    }

    pub fn overview_page(&self, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(d) = self.data() else { return page_body("overview", t) };
        let (mark, tone, head, about) = verdict(d);
        let urgent = tone == Tone::Bad && d.status.mode != Mode::Isolate;
        let s = &d.status;
        let facts = [
            (
                s.watched_files,
                if s.watched_files == 1 {
                    "secret file watched"
                } else {
                    "secret files watched"
                },
                None,
            ),
            (s.rules, if s.rules == 1 { "rule" } else { "rules" }, Some(Page::Rules)),
            (d.learned.len(), "destinations without a rule", Some(Page::Connections)),
        ];
        page_body("overview", t)
            .child(
                row()
                    .gap_4()
                    .pt(px(t.pad + 4.))
                    .child(
                        div()
                            .p_3()
                            .rounded(px(t.round))
                            .bg(tone.fill(t))
                            .child(gpui_component::Icon::new(mark).size(px(t.title + 6.)).text_color(tone.ink(t))),
                    )
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(t.title))
                                    .line_height(px(t.title * 1.3))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(head),
                            )
                            .child(quiet(about, t)),
                    )
                    .when(urgent, |r| {
                        r.child(
                            Button::new("look")
                                .primary()
                                .label("View incidents")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.picked = None;
                                    this.incident_filter = IncidentFilter::Open;
                                    this.go(Page::Incidents, cx);
                                })),
                        )
                    }),
            )
            .child(self.modes(d, t, cx))
            .when(!s.questions.is_empty(), |p| {
                p.child(
                    row()
                        .gap_3()
                        .child(icon(IconName::ListChecks, t.warn))
                        .child(
                            div()
                                .flex_1()
                                .child(format!("{} waiting for your answer", count(s.questions.len(), "connection"))),
                        )
                        .child(
                            Button::new("answer-connections")
                                .primary()
                                .label("Review connections")
                                .on_click(cx.listener(|this, _, _, cx| this.go(Page::Connections, cx))),
                        ),
                )
            })
            .child(
                panel(t)
                    .flex_row()
                    .children(facts.into_iter().enumerate().map(|(n, (value, label, page))| {
                        col()
                            .id(("fact", n))
                            .flex_1()
                            .p_4()
                            .when(n > 0, |c| c.border_l_1().border_color(t.line))
                            .child(
                                div()
                                    .text_size(px(t.title))
                                    .line_height(px(t.title * 1.2))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(value.to_string()),
                            )
                            .child(quiet(label, t).text_size(px(t.small)))
                            .when_some(page, |c, page| {
                                c.hover(|h| h.bg(t.fill.opacity(0.4)))
                                    .active(|h| h.bg(t.fill))
                                    .on_click(cx.listener(move |this, _, _, cx| this.go(page, cx)))
                            })
                    })),
            )
            .when(!s.problems.is_empty() || s.unsent_alerts > 0, |p| {
                let alerts = (s.unsent_alerts > 0).then(|| {
                    format!(
                        "{} not sent. {}",
                        count(s.unsent_alerts as usize, "alert"),
                        s.alert_error.as_deref().unwrap_or("")
                    )
                });
                p.child(col().gap_3().child(heading("Problems", t)).child(rows(
                    s.problems.iter().cloned().chain(alerts).map(|text| {
                        row()
                            .items_start()
                            .gap_3()
                            .px_4()
                            .py(px(t.row_pad))
                            .child(div().pt(px(2.)).child(icon(IconName::TriangleAlert, t.warn)))
                            .child(div().flex_1().min_w_0().child(text))
                    }),
                    t,
                )))
            })
            .child(
                col()
                    .gap_3()
                    .child(heading("Latest incidents", t))
                    .when(d.incidents.is_empty(), |c| {
                        c.child(quiet("None. If something tries to send your secrets out, it appears here.", t))
                    })
                    .when(!d.incidents.is_empty(), |c| {
                        c.child(rows(
                            d.incidents.iter().take(4).enumerate().map(|(n, i)| {
                                let id = i.id.clone();
                                let line = row()
                                    .id(("latest", n))
                                    .min_h(px(t.row + 16.))
                                    .px_4()
                                    .gap_3()
                                    .hover(|h| h.bg(t.fill.opacity(0.4)))
                                    .active(|h| h.bg(t.fill))
                                    .child(div().w(px(80.)).flex_none().flex().child(level(i, t)))
                                    .child(
                                        col()
                                            .flex_1()
                                            .min_w_0()
                                            .gap_1()
                                            .child(div().truncate().child(headline(i)))
                                            .when(!context(i).is_empty(), |c| {
                                                c.child(quiet(context(i), t).text_size(px(t.small)).truncate())
                                            }),
                                    )
                                    .child(quiet(ago(now(), i.updated), t).flex_none().text_size(px(t.small)))
                                    .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx)));
                                enter(SharedString::from(i.id.clone()), -6., div().child(line))
                            }),
                            t,
                        ))
                    }),
            )
    }
}
