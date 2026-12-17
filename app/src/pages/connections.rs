use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
};
use gpui_kit_assets::IconName;
use sluice_model::RAW_SOCKET;
use sluice_policy::suggest;

use crate::{
    app::{ConnectionView, Sluice, row_of, short},
    kit::{ROW, SMALL, Tokens, Tone, code, col, count, empty, heading, page_body, page_head, panel, quiet, row, rows, tag},
    link::{Job, Snapshot},
    motion::enter,
};

fn columns(tick: impl IntoElement, program: impl IntoElement, dest: impl IntoElement, seen: impl IntoElement) -> Div {
    row()
        .px_4()
        .gap_4()
        .child(div().w(px(18.)).flex_none().child(tick))
        .child(div().flex_1().min_w_0().child(program))
        .child(div().flex_1().min_w_0().child(dest))
        .child(div().w(px(72.)).flex_none().flex().justify_end().child(seen))
}

impl Sluice {
    pub fn connections_page(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let Some(d) = self.data() else { return col() };
        let tabs = row().gap_2().children(
            [
                (ConnectionView::Waiting, format!("Waiting for you ({})", d.status.questions.len())),
                (ConnectionView::Learned, format!("Learned ({})", d.learned.len())),
            ]
            .into_iter()
            .enumerate()
            .map(|(n, (view, label))| {
                Button::new(("connections-tab", n))
                    .label(label)
                    .when(self.connections == view, |b| b.primary())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.connections = view;
                        cx.notify();
                    }))
            }),
        );
        col()
            .flex_1()
            .min_h_0()
            .child(page_head(
                "Connections",
                "Decide which programs may reach new destinations.",
                t,
                div(),
            ))
            .child(div().px(px(crate::kit::PAD)).pb_4().child(tabs))
            .child(match self.connections {
                ConnectionView::Learned => self.learned_connections(t, cx),
                ConnectionView::Waiting if d.status.questions.is_empty() => empty(
                    IconName::ListChecks,
                    "Nothing waiting for you",
                    "Connections blocked in Ask mode appear here until you answer.",
                    t,
                ),
                ConnectionView::Waiting => col()
                    .flex_1()
                    .min_h_0()
                    .child(page_body("waiting-connections").child(self.questions(d, t, cx))),
            })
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
                .when_some(d.theft(&q.dest).map(str::to_string), |r, id| {
                    r.child(
                        Button::new(("question-incident", n))
                            .small()
                            .label("View incident")
                            .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx))),
                    )
                })
                .child(button(n, "Keep blocking", &q.id, false, cx))
                .when(why.is_none(), |r| r.child(button(n, "Allow", &q.id, true, cx).primary()));
            enter(SharedString::from(q.id.clone()), -6., div().child(line))
        });
        col()
            .gap_3()
            .child(heading("Waiting for your answer"))
            .child(rows(lines.collect::<Vec<_>>(), t))
    }

    fn learned_connections(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let Some(d) = self.data() else { return col() };
        if d.learned.is_empty() {
            return empty(
                IconName::ListChecks,
                "No learned destinations",
                "Every connection so far has a rule. New destinations appear here, so you can decide about them.",
                t,
            );
        }
        // A row can change or vanish after it was ticked.
        let picked = d
            .learned
            .iter()
            .filter(|l| self.chosen.contains(&row_of(l)) && d.theft(&l.dest).is_none())
            .count();
        let ready = picked > 0 && self.machine().is_some_and(|m| !m.busy && m.lost.is_none());
        let allow = Button::new("allow")
            .primary()
            .label(if picked > 0 { format!("Allow {picked}") } else { "Allow".into() })
            .disabled(!ready)
            .on_click(cx.listener(|this, _, _, cx| this.allow_chosen(cx)));
        let about = format!(
            "{} without a rule. Tick the ones you expect.",
            count(d.learned.len(), "destination")
        );
        let head = |s: &'static str| quiet(s, t).text_size(px(SMALL));
        col()
            .flex_1()
            .min_h_0()
            .child(
                row()
                    .px(px(crate::kit::PAD))
                    .pb_4()
                    .gap_3()
                    .child(quiet(about, t).flex_1())
                    .child(allow),
            )
            .child(
                page_body("learned-connections").child(
                    panel(t)
                        .flex_none()
                        .child(
                            columns(div(), head("Program"), head("Destination"), head("Seen"))
                                .h(px(32.))
                                .border_b_1()
                                .border_color(t.line),
                        )
                        .children(d.learned.iter().enumerate().map(|(n, l)| {
                            let key = row_of(l);
                            let rule = suggest(&l.program, &l.place, &l.dest);
                            let theft = d.theft(&l.dest);
                            let off = match &rule {
                                _ if theft.is_some() => Some("Data may have been stolen this way. Deal with the incident first.".into()),
                                _ if l.dest == RAW_SOCKET => Some(
                                    "Enforce mode refuses this. If you trust the program, add it to packet_programs on the Rules page."
                                        .into(),
                                ),
                                None => Some("No safe rule can be written for this one.".into()),
                                Some(s) => s.reason(),
                            };
                            let linked = theft.map(str::to_string).or_else(|| l.incident.clone());
                            let on = self.chosen.contains(&key) && theft.is_none();
                            let tick = Checkbox::new(("tick", n))
                                .checked(on)
                                .disabled(off.is_some())
                                .accessibility_label(format!("{} to {}", l.who(), l.dest))
                                .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                    if *on {
                                        this.chosen.insert(key.clone());
                                    } else {
                                        this.chosen.remove(&key);
                                    }
                                    cx.notify();
                                }));
                            let unsafe_place = rule.as_ref().is_some_and(|s| s.off.is_some_and(|w| w.starts_with("Off")));
                            columns(
                                tick,
                                col()
                                    .gap_1()
                                    .child(code(l.program.clone()).truncate())
                                    .when(!l.place.is_empty(), |c| {
                                        c.child(quiet(format!("in {}", l.place), t).text_size(px(SMALL)))
                                    })
                                    .when_some(off, |c, why| c.child(quiet(why, t).text_size(px(SMALL))))
                                    .when_some(linked, |c, id| {
                                        c.child(
                                            Button::new(("learned-incident", n))
                                                .ghost()
                                                .small()
                                                .label("View incident")
                                                .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx))),
                                        )
                                    }),
                                row()
                                    .gap_2()
                                    .child(code(l.dest.clone()).min_w_0().truncate())
                                    .when(l.refused, |r| r.child(tag("You said no", Tone::Plain, t)))
                                    .when(unsafe_place || l.incident.is_some(), |r| r.child(tag("Check first", Tone::Warn, t))),
                                quiet(l.count.to_string(), t),
                            )
                            .min_h(px(ROW))
                            .py_2()
                            .when(n > 0, |r| r.border_t_1().border_color(t.line))
                            .hover(|h| h.bg(t.fill.opacity(0.4)))
                            .when(on, |r| r.bg(t.soft))
                        })),
                ),
            )
    }
}
