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
    app::{Sluice, popup},
    kit::{READ, ROUND, SMALL, Tokens, Tone, code, col, heading, page_body, page_head, quiet, row, rows, tag},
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
                        if d.status.mode == Mode::Learn { Tone::Warn } else { Tone::Good },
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
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .child(div().font_weight(FontWeight::SEMIBOLD).child(m.name.clone()))
                            .child(quiet(under, t).text_size(px(SMALL)).truncate()),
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
                    .on_click(cx.listener(move |this, _, _, cx| this.choose_machine(n, cx)))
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
        col().flex_1().min_h_0().child(page_head("Machines", "Servers you protect with Sluice.", t, div())).child(
            page_body("machines")
                .when(!self.machines.is_empty(), |p| p.child(self.machine_list(t, cx).flex_none().max_w(px(READ))))
                .child(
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
                )
                .child(
                    col()
                        .max_w(px(READ))
                        .gap_3()
                        .child(heading("Popups on this computer"))
                        .child(quiet("Critical incidents pop up while Sluice is running. Send a test to be sure: if nothing appears, they are switched off in your system settings.", t))
                        .child(
                            row()
                                .gap_2()
                                .child(Button::new("test-popup").label("Send a test popup").on_click(|_, _, cx| popup(cx, "This is a test", "Critical incidents will look like this.")))
                                .when(cfg!(target_os = "macos"), |r| {
                                    r.child(Button::new("popup-settings").label("Open notification settings").on_click(|_, _, cx| {
                                        cx.open_url("x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=com.addens.sluice");
                                    }))
                                }),
                        ),
                )
                .child(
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
                ),
        )
    }
}
