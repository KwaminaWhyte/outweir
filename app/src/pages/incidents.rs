use gpui::{ClipboardItem, Context, Div, FontWeight, SharedString, div, prelude::*, px};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
};
use gpui_kit_assets::IconName;
use outweir_model::{Exposure, Incident, Mode, Severity};

use crate::{
    app::{IncidentFilter, Outweir, is_open, now, short},
    kit::{READ, Tokens, Tone, ago, bytes, code, col, count, empty, heading, icon, mark, quiet, row, rows, tag},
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

/// Short labels for lists; the full evidence remains in the detail view.
pub fn headline(i: &Incident) -> String {
    if i.exposure.is_some() {
        i.result().into()
    } else {
        let text = i
            .title
            .strip_prefix("A program ")
            .or_else(|| i.title.strip_prefix("A "))
            .unwrap_or(&i.title);
        let mut chars = text.chars();
        chars
            .next()
            .map_or_else(String::new, |first| first.to_uppercase().chain(chars).collect())
    }
}

pub fn context(i: &Incident) -> String {
    let program = i.programs.last().map(|p| short(p)).unwrap_or("");
    let dest = i.destinations.first().map(String::as_str).unwrap_or("");
    match (program.is_empty(), dest.is_empty()) {
        (false, false) => format!("{program} → {dest}"),
        (false, true) => program.into(),
        (true, _) => dest.into(),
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

fn section(name: &'static str, body: impl IntoElement, t: Tokens) -> Div {
    col().gap_3().child(heading(name, t)).child(body)
}

fn lines(items: &[String], t: Tokens) -> Div {
    rows(items.iter().map(|text| div().px_4().py(px(10.)).child(code(text.clone(), t))), t)
}

impl Outweir {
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
            .p(px(t.pad))
            .child(enter(
                SharedString::from(i.id.clone()),
                6.,
                col()
                    .max_w(px(READ))
                    .gap(px(t.gap))
                    .child(
                        col()
                            .gap_2()
                            .child(
                                row()
                                    .gap_2()
                                    .child(level(i, t))
                                    .child(quiet(format!("{}  {}", ago(now(), i.started), i.id), t).text_size(px(t.small))),
                            )
                            .child(
                                div()
                                    .text_size(px(t.title))
                                    .line_height(px(t.title * 1.25))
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
                            .flex_wrap()
                            .gap_2()
                            .when(is_open(i) && !isolated, |r| {
                                r.child(
                                    Button::new("isolate")
                                        .danger()
                                        .disabled(busy)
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
                                        .py(px(t.row_pad))
                                        .child(
                                            col()
                                                .min_w_0()
                                                .gap_1()
                                                .child(code(f.path.clone(), t))
                                                .when(!f.keys.is_empty(), |c| c.child(quiet(f.keys.join(", "), t).text_size(px(t.small)))),
                                        )
                                        .child(if f.decoy {
                                            tag("Decoy", Tone::Plain, t)
                                        } else {
                                            tag(i.result(), tone, t)
                                        })
                                }),
                                t,
                            ),
                            t,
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
                            t,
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
                            t,
                        ))
                    })
                    .when(!i.programs.is_empty(), |c| {
                        c.child(section("Programs, first to last", lines(&i.programs, t), t))
                    })
                    .when(!packages.is_empty(), |c| {
                        c.child(section("Packages that ran", lines(&packages, t), t))
                    })
                    .when(!i.places.is_empty(), |c| c.child(section("Where they ran", lines(&i.places, t), t))),
            ))
    }

    pub fn incidents_page(&self, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let list = self.data().map(|d| d.incidents.as_slice()).unwrap_or_default();
        let open = self.incident();
        let filters = row().gap_1().px_2().pb_3().children(
            [
                (IncidentFilter::All, "All"),
                (IncidentFilter::Open, "Open"),
                (IncidentFilter::Resolved, "Resolved"),
            ]
            .into_iter()
            .enumerate()
            .map(|(n, (filter, label))| {
                Button::new(("incident-filter", n))
                    .small()
                    .label(label)
                    .when(self.incident_filter == filter, |b| b.primary())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.incident_filter = filter;
                        this.picked = None;
                        cx.notify();
                    }))
            }),
        );
        row()
            .flex_1()
            .min_h_0()
            .items_stretch()
            .child(
                col()
                    .id("incident-list")
                    .w(gpui::relative(0.34))
                    .min_w(px(230.))
                    .max_w(px(300.))
                    .flex_none()
                    .h_full()
                    .overflow_y_scroll()
                    .p_2()
                    .pt(px(t.pad - 8.))
                    .gap(px(2.))
                    .border_r_1()
                    .border_color(t.line)
                    .child(filters)
                    .children(list.iter().filter(|i| self.incident_filter.includes(i)).enumerate().map(|(n, i)| {
                        let (on, id) = (open.is_some_and(|open| i.id == open.id), i.id.clone());
                        let line = col()
                            .id(("incident", n))
                            .role(gpui::Role::Button)
                            .aria_label(i.title.clone())
                            .tab_index(0)
                            .flex_none()
                            .gap_1()
                            .px_3()
                            .py(px(10.))
                            .rounded(px((t.round - 2.).max(0.)))
                            .aria_selected(on)
                            .focus_visible(|s| s.border_1().border_color(t.accent))
                            .when(on, |c| c.bg(t.soft))
                            .when(!on, |c| c.hover(|h| h.bg(t.fill.opacity(0.4))))
                            .child(
                                row()
                                    .justify_between()
                                    .child(level(i, t))
                                    .child(quiet(ago(now(), i.updated), t).text_size(px(t.small))),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .when(i.resolved, |d| d.text_color(t.mute))
                                    .child(headline(i)),
                            )
                            .when(!context(i).is_empty(), |c| {
                                c.child(quiet(context(i), t).text_size(px(t.small)).truncate())
                            })
                            .on_click(cx.listener(move |this, _, _, cx| this.open_incident(id.clone(), cx)));
                        enter(SharedString::from(format!("row {}", i.id)), -6., div().flex_none().child(line))
                    })),
            )
            .child(match open {
                Some(i) => self.incident_detail(i, t, cx).into_any_element(),
                None => empty(
                    IconName::ShieldCheck,
                    match self.incident_filter {
                        IncidentFilter::All => "No incidents",
                        IncidentFilter::Open => "No open incidents",
                        IncidentFilter::Resolved => "No resolved incidents",
                    },
                    if list.is_empty() {
                        "Incidents appear here with evidence and next steps."
                    } else {
                        "Choose another filter to see the other incidents."
                    },
                    t,
                )
                .into_any_element(),
            })
    }
}
