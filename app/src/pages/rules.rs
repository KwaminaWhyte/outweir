use gpui::{Context, Div, FontWeight, Window, div, prelude::*, px};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
    input::Textarea,
};
use gpui_kit_assets::IconName;
use outweir_policy::{Config, Proto, Rule};

use crate::{
    app::Outweir,
    kit::{Tokens, code, col, count, empty, icon, page_body, page_head, panel, quiet, row},
};

fn who(r: &Rule) -> String {
    let w = &r.who;
    let parts = [
        w.exe.as_ref().map(|p| p.display().to_string()),
        w.unit.as_ref().map(|u| format!("service {u}")),
        w.container.as_ref().map(|c| format!("container {c}")),
        w.pod.as_ref().map(|p| format!("pod {p}")),
        w.any.then(|| "every program".to_string()),
    ];
    parts.into_iter().flatten().collect::<Vec<_>>().join(" in ")
}

fn to(r: &Rule) -> String {
    let w = &r.to;
    let place = w
        .host
        .clone()
        .or(w.net.clone())
        .or(w.container.as_ref().map(|c| format!("container {c}")))
        .unwrap_or_default();
    let port = w.port.map_or_else(|| ", any port".into(), |p| format!(":{p}"));
    let proto = match w.proto {
        Some(Proto::Tcp) => " (tcp)",
        Some(Proto::Udp) => " (udp)",
        None => "",
    };
    format!("{place}{port}{proto}")
}

fn columns(name: impl IntoElement, who: impl IntoElement, to: impl IntoElement) -> Div {
    row()
        .px_4()
        .gap_4()
        .child(div().flex_1().min_w_0().child(name))
        .child(div().flex_1().min_w_0().child(who))
        .child(div().flex_1().min_w_0().child(to))
}

impl Outweir {
    fn rules_editor(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let error = self.edit_error(cx);
        let changed = self.data().is_some_and(|d| d.config != *self.editor.read(cx).value());
        let buttons = row()
            .gap_2()
            .child(Button::new("cancel").label("Cancel").on_click(cx.listener(|this, _, _, cx| {
                this.editing = false;
                cx.notify();
            })))
            .child(
                Button::new("apply")
                    .primary()
                    .label("Try it")
                    .disabled(error.is_some() || !changed)
                    .on_click(cx.listener(|this, _, _, cx| this.apply_edit(cx))),
            );
        let about = "A change takes effect at once, and undoes itself in 5 minutes unless you keep it.";
        col().flex_1().min_h_0().child(page_head("Edit rules", about, t, buttons)).child(
            col()
                .flex_1()
                .min_h_0()
                .px(px(t.pad))
                .pb(px(t.pad))
                .gap_3()
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .font_family(t.code_font.name())
                        .child(Textarea::new(&self.editor).h_full()),
                )
                .child(match error {
                    Some(e) => row()
                        .items_start()
                        .gap_2()
                        .child(div().pt(px(2.)).child(icon(IconName::CircleAlert, t.bad)))
                        .child(code(e, t).flex_1().min_w_0().text_color(t.bad)),
                    None => row()
                        .gap_2()
                        .child(icon(IconName::Check, t.good))
                        .child(quiet("These rules are valid.", t)),
                }),
        )
    }

    pub fn rules_page(&self, _: &mut Window, t: Tokens, cx: &mut Context<Self>) -> Div {
        if self.editing {
            return self.rules_editor(t, cx);
        }
        let edit = Button::new("edit")
            .label("Edit as text")
            .on_click(cx.listener(|this, _, window, cx| this.edit_rules(window, cx)));
        let rules = self
            .data()
            .and_then(|d| Config::parse(&d.config).ok())
            .map(|c| c.rule)
            .unwrap_or_default();
        if rules.is_empty() {
            return empty(
                IconName::ScrollText,
                "No rules yet",
                "Rules say which program may send data where. The Connections page writes them from what it has seen.",
                t,
            )
            .child(edit);
        }
        let head = |s: &'static str| quiet(s, t).text_size(px(t.small));
        let about = format!("{}. Everything else depends on the mode.", count(rules.len(), "approved route"));
        col().flex_1().min_h_0().child(page_head("Rules", about, t, edit)).child(
            page_body("rules", t).child(
                panel(t)
                    .flex_none()
                    .child(
                        columns(head("Name"), head("Who"), head("May send to"))
                            .h(px(32.))
                            .border_b_1()
                            .border_color(t.line),
                    )
                    .children(rules.iter().enumerate().map(|(n, r)| {
                        columns(
                            div().truncate().font_weight(FontWeight::MEDIUM).child(r.name.clone()),
                            code(who(r), t).truncate(),
                            code(to(r), t).truncate(),
                        )
                        .h(px(t.row))
                        .when(n + 1 < rules.len(), |d| d.border_b_1().border_color(t.line))
                    })),
            ),
        )
    }
}
