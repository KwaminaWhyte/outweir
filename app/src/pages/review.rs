use gpui::{Context, Div, div, prelude::*, px};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
};
use gpui_kit_assets::IconName;
use sluice_model::RAW_SOCKET;
use sluice_policy::suggest;

use crate::{
    app::{Sluice, row_of},
    kit::{ROW, SMALL, Tokens, Tone, code, col, count, empty, page_body, page_head, panel, quiet, row, tag},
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
    pub fn review_page(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let Some(d) = self.data() else { return col() };
        if d.learned.is_empty() {
            return empty(
                IconName::ListChecks,
                "Nothing to review",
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
        col().flex_1().min_h_0().child(page_head("Review", about, t, allow)).child(
            page_body("review").child(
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
                            _ if theft.is_some() => Some("Data may have been stolen this way. Deal with the incident first."),
                            _ if l.dest == RAW_SOCKET => {
                                Some("Enforce mode refuses this. If you trust the program, add it to packet_programs on the Rules page.")
                            }
                            None => Some("No safe rule can be written for this one."),
                            Some(s) => s.off.map(|why| why.trim_start_matches("Off because p").trim()),
                        };
                        let off = off.map(|s| if s.starts_with("rograms") { format!("P{s}") } else { s.to_string() });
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
                                .when_some(off, |c, why| c.child(quiet(why, t).text_size(px(SMALL)))),
                            row()
                                .gap_2()
                                .child(code(l.dest.clone()).min_w_0().truncate())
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
