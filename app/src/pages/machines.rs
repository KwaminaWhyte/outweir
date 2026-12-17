use gpui::{ClipboardItem, Context, Div, FontWeight, div, prelude::*, px};
use gpui_component::{
    Sizable,
    button::{Button, ButtonVariants},
    input::Input,
};
use gpui_kit_assets::IconName;
use sluice_client::Target;
use sluice_model::Mode;

use super::mode_name;
use crate::{
    app::{Page, Sluice, is_open},
    kit::{READ, ROUND, SMALL, Tokens, Tone, code, col, count, heading, icon, page_body, page_head, quiet, row, rows, tag},
};

/// Lets one account use Sluice as root, and nothing else.
const SUDO: &str = "echo \"$USER ALL=(root) NOPASSWD: /usr/bin/sluice rpc\" | sudo install -m 440 /dev/stdin /etc/sudoers.d/sluice-app";

impl Sluice {
    fn machine_list(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        rows(
            self.machines.iter().enumerate().map(|(n, m)| {
                let state = match (&m.lost, &m.data) {
                    _ if m.locked => tag("Locked", Tone::Plain, t),
                    (Some(_), _) => tag("Can't reach it", Tone::Bad, t),
                    (None, None) => tag("Connecting", Tone::Plain, t),
                    (None, Some(d)) => tag(
                        mode_name(d.status.mode),
                        match d.status.mode {
                            Mode::Learn => Tone::Warn,
                            Mode::Isolate => Tone::Bad,
                            _ => Tone::Good,
                        },
                        t,
                    ),
                };
                let under = m.lost.clone().unwrap_or_else(|| match &m.target {
                    Target::Ssh(host) => format!("{host}, over SSH"),
                    Target::Admin => "The agent on this computer".into(),
                    Target::Local(path) => path.display().to_string(),
                });
                row()
                    .id(("machine", n))
                    .role(gpui::Role::Button)
                    .aria_label(m.name.clone())
                    .tab_index(0)
                    .gap_3()
                    .px_4()
                    .py_3()
                    .hover(|h| h.bg(t.fill.opacity(0.4)))
                    .active(|h| h.bg(t.fill))
                    .child(div().p_3().rounded(px(ROUND)).bg(t.soft).child(icon(IconName::Server, t.accent)))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .child(div().font_weight(FontWeight::SEMIBOLD).child(m.name.clone()))
                            .child(quiet(under, t).text_size(px(SMALL)).truncate())
                            .when_some(m.data.as_ref(), |c, d| {
                                let open = d.incidents.iter().filter(|i| is_open(i)).count();
                                let waiting = d.status.questions.len();
                                c.child(
                                    quiet(format!("{} · {} waiting", count(open, "critical incident"), waiting), t)
                                        .text_size(px(SMALL))
                                        .when(open > 0, |d| d.text_color(t.bad)),
                                )
                            }),
                    )
                    .child(state)
                    .when(matches!(m.target, Target::Ssh(_)), |r| {
                        r.child(
                            Button::new(("forget", n))
                                .ghost()
                                .small()
                                .label("Remove")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.forget(n, cx);
                                })),
                        )
                    })
                    .child(icon(IconName::ChevronRight, t.mute))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.choose_machine(n, cx);
                        this.go(this.workspace_page, cx);
                    }))
            }),
            t,
        )
    }

    pub fn machines_page(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let step = |n: &'static str, text: &'static str| {
            row()
                .items_start()
                .gap_3()
                .child(
                    div()
                        .w(px(16.))
                        .flex_none()
                        .text_color(t.accent)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(n),
                )
                .child(div().flex_1().min_w_0().child(text))
        };
        let adding = self.adding_machine || self.machines.is_empty();
        let add = Button::new("add-machine")
            .label(if adding { "Cancel" } else { "Add machine…" })
            .on_click(cx.listener(|this, _, _, cx| {
                this.adding_machine = !this.adding_machine;
                this.host_error = None;
                cx.notify();
            }));
        col().flex_1().min_h_0().child(page_head("Machines", "Computers you protect with Sluice.", t, row().gap_2()
            .child(Button::new("machine-settings").ghost().icon(IconName::Settings).tooltip("Settings").accessibility_label("Settings")
                .on_click(cx.listener(|this, _, _, cx| this.go(Page::Settings, cx))))
            .when(!self.machines.is_empty(), |d| d.child(add)))).child(
            page_body("machines")
                .when(!self.machines.is_empty(), |p| p.child(self.machine_list(t, cx).flex_none().max_w(px(READ))))
                .when(adding, |p| p.child(
                    col()
                        .max_w(px(READ))
                        .gap_3()
                        .child(heading("Add a server"))
                        .child(
                            row()
                                .gap_2()
                                .child(div().flex_1().child(Input::new(&self.host).aria_label("Server name")))
                                .child(Button::new("add").primary().label("Connect").on_click(
                                    cx.listener(|this, _, window, cx| this.add_typed(window, cx)),
                                )),
                        )
                        .when_some(self.host_error.clone(), |c, e| c.child(div().text_color(t.bad).child(e)))
                        .when(!self.hosts.is_empty(), |c| {
                            c.child(
                                row()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(quiet("From your SSH config:", t))
                                    .children(self.hosts.iter().enumerate().map(|(n, h)| {
                                        let host = h.clone();
                                        Button::new(("host", n)).small().label(h.clone()).on_click(cx.listener(move |this, _, _, cx| {
                                            this.add(&host, cx);
                                        }))
                                    })),
                            )
                        }),
                ))
                .when(adding, |p| p.child(
                    col()
                        .max_w(px(READ))
                        .gap_3()
                        .child(heading("Before you connect"))
                        .child(step("1", "Install Sluice on the server and start it."))
                        .child(step("2", "Check that you can reach it with ssh in a terminal, without typing a password. Sluice uses your own keys and never stores them."))
                        .child(step("3", "On the server, let your account talk to Sluice. Anyone with this account can then change its rules:"))
                        .child(
                            row()
                                .items_start()
                                .gap_3()
                                .p_3()
                                .rounded(px(ROUND))
                                .border_1()
                                .border_color(t.line)
                                .bg(t.panel)
                                .child(code(SUDO).flex_1().min_w_0())
                                .child(Button::new("copy-sudo").small().icon(IconName::Copy).tooltip("Copy").accessibility_label("Copy command").on_click(
                                    |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(SUDO.into())),
                                )),
                        ),
                )),
        )
    }
}
