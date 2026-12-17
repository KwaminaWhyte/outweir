use gpui::{Context, FontWeight, SharedString, div, prelude::*, px, relative};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
use sluice_model::Mode;

use super::{incidents::level, mode_name};
use crate::{
    app::{Page, Sluice, is_open, now, short},
    kit::{PAD, ROUND, ROW, SMALL, TITLE, Tokens, Tone, ago, code, col, count, heading, icon, lift, page_body, panel, quiet, row, rows},
    link::{Job, Snapshot},
    motion::{enter, glide},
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
            "Sluice is recording what is normal here. Thefts are reported but not stopped. Switch to Guard when you are ready.",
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

const MODES: [(Mode, &str); 5] = [
    (Mode::Learn, "Learn records everything and blocks nothing."),
    (Mode::Guard, "Guard blocks unknown destinations once a program has read a secret."),
    (
        Mode::Ask,
        "Ask blocks every new destination until you allow it. Keep this app running to be asked.",
    ),
    (Mode::Enforce, "Enforce blocks everything without a rule."),
    (Mode::Isolate, "Isolate cuts everything except your rules and SSH, at once."),
];

impl Sluice {
    /// The mode, as one switch. The sentence below follows the pointer, so each choice can be read first.
    fn modes(&self, d: &Snapshot, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.machine().is_none_or(|m| m.busy || m.lost.is_some());
        let now = MODES.iter().position(|(m, _)| *m == d.status.mode).unwrap_or(0);
        let shown = self.pointed.unwrap_or(d.status.mode);
        let about = MODES.iter().find(|(m, _)| *m == shown).map_or("", |(_, a)| a);
        let share = 1. / MODES.len() as f32;
        let thumb = div()
            .absolute()
            .top_0()
            .h_full()
            .w(relative(share))
            .rounded(px(ROUND - 3.))
            .bg(t.thumb)
            .shadow(lift());
        let parts = MODES.map(|(mode, about)| {
            let on = d.status.mode == mode;
            let label = if mode == Mode::Isolate && !on { "Isolate" } else { mode_name(mode) };
            div()
                .id(label)
                .role(gpui::Role::RadioButton)
                .aria_label(format!("{label}. {about}"))
                .aria_selected(on)
                .tab_index(0)
                .relative()
                .flex_1()
                .h(px(30.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(ROUND - 3.))
                .font_weight(if on { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                .text_color(match (on, mode) {
                    (true, Mode::Isolate) => t.bad,
                    (true, _) => t.ink,
                    _ => t.mute,
                })
                .focus_visible(|s| s.border_1().border_color(t.accent))
                .child(label)
                .on_hover(cx.listener(move |this, over: &bool, _, cx| {
                    if *over {
                        this.pointed = Some(mode);
                    } else if this.pointed == Some(mode) {
                        this.pointed = None;
                    }
                    cx.notify();
                }))
                .when(!on && !busy, |s| {
                    s.hover(|h| h.text_color(t.ink))
                        .on_click(cx.listener(move |this, _, window, cx| this.set_mode(mode, window, cx)))
                })
        });
        col()
            .gap_2()
            .child(
                div()
                    .p(px(2.))
                    .rounded(px(ROUND - 1.))
                    .bg(t.fill)
                    .when(busy, |s| s.opacity(0.6))
                    .child(
                        row()
                            .relative()
                            .child(glide("mode", now as f32, thumb, move |d, at| d.left(relative(at * share))))
                            .children(parts),
                    ),
            )
            .child(enter(("about", shown as usize), 0., quiet(about, t).px_1().text_size(px(SMALL))))
    }

    /// Blocked connections, each with a yes and a no.
    fn questions(&self, d: &Snapshot, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.machine().is_none_or(|m| m.busy || m.lost.is_some());
        let button = |n: usize, label: &'static str, id: &str, allow: bool, cx: &mut Context<Self>| {
            let id = id.to_string();
            Button::new((label, n))
                .small()
                .label(label)
                .disabled(busy)
                .on_click(cx.listener(move |this, _, _, cx| this.send(Job::Answer(id.clone(), allow), cx)))
        };
        let lines = d.status.questions.iter().enumerate().map(|(n, q)| {
            let theft = d.theft(&q.dest).is_some();
            let who = if q.place.is_empty() {
                q.program.clone()
            } else {
                format!("{} in {}", q.program, q.place)
            };
            let why = if theft {
                Some("Data may have been stolen this way. Deal with the incident first.".to_string())
            } else {
                q.cannot.clone()
            };
            let line = row()
                .gap_3()
                .px_4()
                .py_3()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            row()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_none()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(short(&q.program).to_string()),
                                )
                                .child(quiet("to", t).flex_none())
                                .child(code(q.dest.clone()).min_w_0().truncate()),
                        )
                        .child(quiet(format!("{who}. {}", count(q.count as usize, "attempt")), t).text_size(px(SMALL)))
                        .when_some(why.clone(), |c, why| {
                            c.child(div().text_size(px(SMALL)).text_color(t.warn).child(why))
                        }),
                )
                .child(button(n, "Keep blocking", &q.id, false, cx))
                .when(why.is_none(), |r| r.child(button(n, "Allow", &q.id, true, cx).primary()));
            enter(SharedString::from(q.id.clone()), -6., div().child(line))
        });
        col()
            .gap_3()
            .child(heading("Waiting for your answer"))
            .child(rows(lines.collect::<Vec<_>>(), t))
    }

    pub fn overview_page(&self, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(d) = self.data() else { return page_body("overview") };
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
            (d.learned.len(), "destinations without a rule", Some(Page::Review)),
        ];
        page_body("overview")
            .child(
                row()
                    .gap_4()
                    .pt(px(PAD + 4.))
                    .child(
                        div()
                            .p_3()
                            .rounded(px(ROUND))
                            .bg(tone.fill(t))
                            .child(gpui_component::Icon::new(mark).size(px(TITLE + 6.)).text_color(tone.ink(t))),
                    )
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(TITLE))
                                    .line_height(px(TITLE * 1.3))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(head),
                            )
                            .child(quiet(about, t)),
                    )
                    .when(urgent, |r| {
                        r.child(Button::new("look").primary().label("Open").on_click(cx.listener(|this, _, _, cx| {
                            this.picked = None;
                            this.go(Page::Incidents, cx);
                        })))
                    }),
            )
            .child(self.modes(d, t, cx))
            .when(!s.questions.is_empty(), |p| p.child(self.questions(d, t, cx)))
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
                                    .text_size(px(TITLE))
                                    .line_height(px(TITLE * 1.2))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(value.to_string()),
                            )
                            .child(quiet(label, t).text_size(px(SMALL)))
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
                p.child(col().gap_3().child(heading("Problems")).child(rows(
                    s.problems.iter().cloned().chain(alerts).map(|text| {
                        row()
                            .items_start()
                            .gap_3()
                            .px_4()
                            .py_3()
                            .child(div().pt(px(2.)).child(icon(IconName::TriangleAlert, t.warn)))
                            .child(div().flex_1().min_w_0().child(text))
                    }),
                    t,
                )))
            })
            .child(
                col()
                    .gap_3()
                    .child(heading("Latest incidents"))
                    .when(d.incidents.is_empty(), |c| {
                        c.child(quiet("None. If something tries to send your secrets out, it appears here.", t))
                    })
                    .when(!d.incidents.is_empty(), |c| {
                        c.child(rows(
                            d.incidents.iter().take(4).enumerate().map(|(n, i)| {
                                let id = i.id.clone();
                                let line = row()
                                    .id(("latest", n))
                                    .h(px(ROW))
                                    .px_4()
                                    .gap_3()
                                    .hover(|h| h.bg(t.fill.opacity(0.4)))
                                    .active(|h| h.bg(t.fill))
                                    .child(div().w(px(80.)).flex_none().flex().child(level(i, t)))
                                    .child(div().flex_1().min_w_0().truncate().child(i.title.clone()))
                                    .child(quiet(ago(now(), i.updated), t).flex_none().text_size(px(SMALL)))
                                    .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx)));
                                enter(SharedString::from(i.id.clone()), -6., div().child(line))
                            }),
                            t,
                        ))
                    }),
            )
    }
}
