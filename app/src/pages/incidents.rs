use gpui::{ClipboardItem, Context, Div, FontWeight, SharedString, div, prelude::*, px};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
use sluice_model::{Exposure, Incident, Mode, Severity};

use crate::{
    app::{Sluice, is_open, now},
    kit::{PAD, READ, ROUND, SMALL, TITLE, Tokens, Tone, ago, bytes, code, col, count, empty, heading, icon, mark, quiet, row, rows, tag},
    motion::enter,
};

pub fn level(i: &Incident, t: Tokens) -> Div {
    if i.resolved {
        mark("Dealt with", Tone::Plain, t)
    } else if i.severity == Severity::Critical {
        mark("Critical", Tone::Bad, t)
    } else {
        mark("Warning", Tone::Warn, t)
    }
}

/// What happened to the data, in one careful sentence.
fn summary(i: &Incident) -> String {
    let sent = if i.bytes_sent > 0 {
        format!("At least {} went out", bytes(i.bytes_sent))
    } else {
        "Nothing was sent".into()
    };
    let after = if i.bytes_sent > 0 && !i.files.is_empty() {
        " after the read"
    } else {
        ""
    };
    let blocked = if i.blocked > 0 {
        format!(" {} blocked.", count(i.blocked as usize, "attempt"))
    } else {
        String::new()
    };
    if i.programs.is_empty() && i.destinations.is_empty() {
        String::new()
    } else {
        format!("{sent}{after}.{blocked}")
    }
}

fn section(name: &'static str, body: impl IntoElement) -> Div {
    col().gap_3().child(heading(name)).child(body)
}

fn lines(items: &[String], t: Tokens) -> Div {
    rows(items.iter().map(|text| div().px_4().py(px(10.)).child(code(text.clone()))), t)
}

impl Sluice {
    fn incident_detail(&self, i: &Incident, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let tone = match i.exposure {
            Some(Exposure::Likely) => Tone::Bad,
            Some(Exposure::Possible) => Tone::Warn,
            _ => Tone::Good,
        };
        let isolated = self.data().is_some_and(|d| d.status.mode == Mode::Isolate);
        let report = i.report();
        let text = summary(i);
        let packages = i.packages();
        let (id, resolved) = (i.id.clone(), i.resolved);
        let busy = self.machine().is_none_or(|m| m.busy || m.lost.is_some());
        col()
            .id(SharedString::from(format!("story {}", i.id)))
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .p(px(PAD))
            .child(enter(
                SharedString::from(i.id.clone()),
                6.,
                col()
                    .max_w(px(READ))
                    .gap_6()
                    .child(
                        col()
                            .gap_2()
                            .child(
                                row()
                                    .gap_2()
                                    .child(level(i, t))
                                    .child(quiet(format!("{}  {}", ago(now(), i.started), i.id), t).text_size(px(SMALL))),
                            )
                            .child(
                                div()
                                    .text_size(px(TITLE))
                                    .line_height(px(TITLE * 1.25))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(i.title.clone()),
                            )
                            .when(!text.is_empty(), |c| c.child(quiet(text, t)))
                            .when(i.incomplete, |c| {
                                c.child(quiet("Some events are missing, so this may not be the full picture.", t))
                            }),
                    )
                    .child(
                        row()
                            .gap_2()
                            .when(is_open(i) && !isolated, |r| {
                                r.child(
                                    Button::new("isolate")
                                        .danger()
                                        .label("Isolate this machine")
                                        .on_click(cx.listener(|this, _, window, cx| this.set_mode(Mode::Isolate, window, cx))),
                                )
                            })
                            .child(
                                Button::new("resolve")
                                    .label(if resolved { "Open again" } else { "Mark as dealt with" })
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, _, cx| this.resolve(id.clone(), !resolved, cx))),
                            )
                            .child(Button::new("copy").label("Copy report").on_click(move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(report.clone()));
                            })),
                    )
                    .when(!i.files.is_empty(), |c| {
                        c.child(section(
                            "What was read",
                            rows(
                                i.files.iter().map(|f| {
                                    row()
                                        .justify_between()
                                        .gap_4()
                                        .px_4()
                                        .py_3()
                                        .child(
                                            col()
                                                .min_w_0()
                                                .gap_1()
                                                .child(code(f.path.clone()))
                                                .when(!f.keys.is_empty(), |c| c.child(quiet(f.keys.join(", "), t).text_size(px(SMALL)))),
                                        )
                                        .child(if f.decoy {
                                            tag("Decoy", Tone::Plain, t)
                                        } else {
                                            tag(i.result(), tone, t)
                                        })
                                }),
                                t,
                            ),
                        ))
                    })
                    .when(!i.advice.is_empty(), |c| {
                        c.child(section(
                            "What to do",
                            col().gap_2().children(i.advice.iter().map(|a| {
                                row()
                                    .items_start()
                                    .gap_3()
                                    .child(div().pt(px(2.)).child(icon(IconName::ArrowRight, t.accent)))
                                    .child(div().flex_1().min_w_0().child(a.clone()))
                            })),
                        ))
                    })
                    .when(!i.destinations.is_empty(), |c| {
                        c.child(section(
                            if i.bytes_sent > 0 {
                                "Where it went"
                            } else {
                                "Where it tried to send"
                            },
                            lines(&i.destinations, t),
                        ))
                    })
                    .when(!i.programs.is_empty(), |c| {
                        c.child(section("Programs, first to last", lines(&i.programs, t)))
                    })
                    .when(!packages.is_empty(), |c| c.child(section("Packages that ran", lines(&packages, t))))
                    .when(!i.places.is_empty(), |c| c.child(section("Where they ran", lines(&i.places, t)))),
            ))
    }

    pub fn incidents_page(&self, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let list = self.data().map(|d| d.incidents.as_slice()).unwrap_or_default();
        let Some(open) = self.incident() else {
            return empty(
                IconName::ShieldCheck,
                "No incidents",
                "If a program reads a secret and sends data somewhere you haven't approved, the full story appears here.",
                t,
            );
        };
        row()
            .flex_1()
            .min_h_0()
            .items_stretch()
            .child(
                col()
                    .id("incident-list")
                    .w(px(300.))
                    .flex_none()
                    .h_full()
                    .overflow_y_scroll()
                    .p_2()
                    .pt(px(PAD - 8.))
                    .gap(px(2.))
                    .border_r_1()
                    .border_color(t.line)
                    .children(list.iter().enumerate().map(|(n, i)| {
                        let (on, id) = (i.id == open.id, i.id.clone());
                        let line = col()
                            .id(("incident", n))
                            .role(gpui::Role::Button)
                            .aria_label(i.title.clone())
                            .tab_index(0)
                            .flex_none()
                            .gap_1()
                            .px_3()
                            .py(px(10.))
                            .rounded(px(ROUND - 2.))
                            .aria_selected(on)
                            .focus_visible(|s| s.border_1().border_color(t.accent))
                            .when(on, |c| c.bg(t.fill))
                            .when(!on, |c| c.hover(|h| h.bg(t.fill.opacity(0.4))))
                            .child(
                                row()
                                    .justify_between()
                                    .child(level(i, t))
                                    .child(quiet(ago(now(), i.updated), t).text_size(px(SMALL))),
                            )
                            .child(div().when(i.resolved, |d| d.text_color(t.mute)).child(i.title.clone()))
                            .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx)));
                        enter(SharedString::from(format!("row {}", i.id)), -6., div().flex_none().child(line))
                    })),
            )
            .child(self.incident_detail(open, t, cx))
    }
}
