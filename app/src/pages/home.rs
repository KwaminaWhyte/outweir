use crate::{
    app::{Outweir, Page, is_open},
    kit::{Tokens, col, heading, page_body, panel, quiet, row},
    motion::{breathe, enter},
    settings::Section,
};
use gpui::{Context, Div, FontWeight, div, linear_color_stop, linear_gradient, prelude::*, px};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    input::Textarea,
};
use gpui_kit_assets::IconName;
use outweir_ai::Role;

impl Outweir {
    pub fn home_page(&self, t: Tokens, cx: &mut Context<Self>) -> Div {
        let has_chat = !self.chat.history.is_empty();
        let enabled = self.preferences.assistant.enabled;
        let online = self.machines.iter().filter(|m| m.data.is_some() && m.lost.is_none()).count();
        let incidents: usize = self
            .machines
            .iter()
            .filter_map(|m| m.data.as_ref())
            .map(|d| d.incidents.iter().filter(|i| is_open(i)).count())
            .sum();
        let logo = div()
            .relative()
            .size(px(if has_chat { 64. } else { 104. }))
            .flex()
            .items_center()
            .justify_center()
            .rounded_full()
            .bg(linear_gradient(
                135.,
                linear_color_stop(t.accent.opacity(0.15), 0.),
                linear_color_stop(t.accent.opacity(0.02), 1.),
            ))
            .child(
                div()
                    .size(px(if has_chat { 48. } else { 80. }))
                    .rounded(px(t.round + 12.))
                    .bg(t.accent)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        gpui::svg()
                            .path("flow.svg")
                            .size(px(if has_chat { 34. } else { 58. }))
                            .text_color(t.on_accent),
                    ),
            );
        let hero = col()
            .items_center()
            .text_center()
            .gap_3()
            .child(enter("home-logo", 12., div().child(logo)))
            .when(!has_chat, |c| {
                c.child(
                    div()
                        .text_size(px(t.small))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.accent)
                        .child("A LITTLE CLARITY. A LOT MORE CONTROL."),
                )
            })
            .child(enter(
                "home-heading",
                8.,
                div()
                    .font_family(t.heading_font.name())
                    .text_size(px(if has_chat { t.title } else { t.hero }))
                    .font_weight(FontWeight::SEMIBOLD)
                    .line_height(px(if has_chat { t.title * 1.2 } else { t.hero * 1.2 }))
                    .child(if has_chat {
                        "Let’s make sense of it."
                    } else {
                        "Your space. A clearer picture."
                    }),
            ))
            .when(!has_chat, |c| {
                c.child(quiet("Understand your connections, keep your machines close, and find your next step.", t).max_w(px(530.)))
            });
        let mut body = page_body("home", t).items_center().pt(px(t.gap)).gap(px(t.gap)).child(hero);
        if has_chat {
            body = body.child(
                col()
                    .id("chat-conversation")
                    .track_scroll(&self.chat.scroll)
                    .w_full()
                    .max_w(px(720.))
                    .max_h(px(260.))
                    .overflow_y_scroll()
                    .gap_3()
                    .children(self.chat.history.iter().enumerate().map(|(n, message)| {
                        let user = message.role == Role::User;
                        col()
                            .id(("chat-message", n))
                            .gap_2()
                            .p_4()
                            .rounded(px(t.round))
                            .bg(if user { t.soft } else { t.panel })
                            .child(
                                div()
                                    .text_size(px(t.small))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if user { t.accent } else { t.mute })
                                    .child(if user { "You" } else { "Outweir AI" }),
                            )
                            .child(div().child(message.text.clone()))
                    })),
            );
        }
        if self.chat.busy {
            body = body.child(breathe("chat-thinking", quiet("Thinking with your provider…", t)));
        }
        if let Some(error) = &self.chat.error {
            body = body.child(
                panel(t)
                    .w_full()
                    .max_w(px(720.))
                    .p_4()
                    .gap_3()
                    .child(div().text_color(t.bad).child(error.clone()))
                    .when(
                        !self.chat.busy && self.chat.history.last().is_some_and(|message| message.role == Role::User),
                        |c| {
                            c.child(Button::new("retry-chat").small().label("Edit and retry").on_click(cx.listener(
                                |this, _, window, cx| {
                                    if let Some(message) = this.chat.history.pop() {
                                        this.chat.input.update(cx, |input, cx| input.set_value(message.text, window, cx));
                                    }
                                    this.chat.error = None;
                                    this.chat.prepared = None;
                                    cx.notify();
                                },
                            )))
                        },
                    ),
            );
        }
        if let Some(prepared) = &self.chat.prepared {
            body = body.child(
                panel(t)
                    .w_full()
                    .max_w(px(720.))
                    .p_4()
                    .gap_3()
                    .child(heading("Review before sending", t))
                    .child(
                        quiet(
                            format!(
                                "To {} · {}",
                                prepared.ai.url.as_deref().unwrap_or("Anthropic"),
                                prepared.ai.model.as_deref().unwrap_or("default model")
                            ),
                            t,
                        )
                        .text_size(px(t.small)),
                    )
                    .child(
                        quiet(
                            "This is the exact conversation and evidence sent with Outweir’s fixed instructions.",
                            t,
                        )
                        .text_size(px(t.small)),
                    )
                    .child(
                        div()
                            .h(px(170.))
                            .font_family(t.code_font.name())
                            .text_size(px(t.code_size))
                            .child(Textarea::new(&self.chat.preview).h_full().readonly(true)),
                    )
                    .child(
                        row()
                            .gap_2()
                            .justify_end()
                            .child(
                                Button::new("cancel-chat-preview")
                                    .label("Cancel")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.chat.prepared = None;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("confirm-chat-send")
                                    .primary()
                                    .label("Send to provider")
                                    .on_click(cx.listener(|this, _, window, cx| this.send_chat(window, cx))),
                            ),
                    ),
            );
        } else {
            body =
                body.child(enter(
                    "home-composer",
                    4.,
                    panel(t)
                        .w_full()
                        .max_w(px(720.))
                        .p_4()
                        .gap_3()
                        .child(
                            row()
                                .gap_2()
                                .child(crate::kit::icon(IconName::Sparkles, t.accent))
                                .child(
                                    quiet(
                                        if enabled {
                                            self.preferences.assistant.model.clone()
                                        } else {
                                            "Your AI assistant".into()
                                        },
                                        t,
                                    )
                                    .text_size(px(t.small)),
                                )
                                .child(div().flex_1())
                                .when(!enabled, |r| {
                                    r.child(Button::new("configure-home-ai").ghost().small().label("Connect a model").on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.settings.section = Section::Ai;
                                            this.go(Page::Settings, cx);
                                        }),
                                    ))
                                }),
                        )
                        .child(
                            div()
                                .h(px(76.))
                                .child(Textarea::new(&self.chat.input).h_full().disabled(self.chat.busy)),
                        )
                        .child(
                            row()
                                .gap_3()
                                .flex_wrap()
                                .child(
                                    Checkbox::new("include-machine")
                                        .checked(self.chat.include_machine)
                                        .disabled(self.machine().is_none() || self.chat.busy)
                                        .label(
                                            self.machine()
                                                .map_or_else(|| "Include machine context".to_string(), |m| format!("Context: {}", m.name)),
                                        )
                                        .on_click(cx.listener(|this, on: &bool, _, cx| {
                                            this.chat.include_machine = *on;
                                            cx.notify();
                                        })),
                                )
                                .child(div().flex_1())
                                .when(has_chat, |r| {
                                    r.child(
                                        Button::new("clear-chat")
                                            .ghost()
                                            .small()
                                            .label("New chat")
                                            .disabled(self.chat.busy)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.chat.history.clear();
                                                this.chat.suggestions.clear();
                                                this.chat.error = None;
                                                cx.notify();
                                            })),
                                    )
                                })
                                .child(
                                    Button::new("preview-chat")
                                        .primary()
                                        .icon(IconName::ArrowUp)
                                        .label("Review & send")
                                        .disabled(!enabled || self.chat.busy)
                                        .on_click(cx.listener(|this, _, window, cx| this.prepare_chat(window, cx))),
                                ),
                        ),
                ));
        }
        let prompts = if self.chat.suggestions.is_empty() {
            vec![
                "Explain protection modes".to_string(),
                "How should I review a connection?".into(),
                "What does likely exposed mean?".into(),
            ]
        } else {
            self.chat.suggestions.clone()
        };
        body = body
            .child(
                row()
                    .w_full()
                    .max_w(px(720.))
                    .gap_2()
                    .flex_wrap()
                    .children(prompts.into_iter().enumerate().map(|(n, prompt)| {
                        Button::new(("chat-suggestion", n))
                            .ghost()
                            .small()
                            .label(prompt.clone())
                            .disabled(self.chat.busy)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.chat.input.update(cx, |input, cx| input.set_value(prompt.clone(), window, cx));
                                this.chat.prepared = None;
                                cx.notify();
                            }))
                    })),
            )
            .child(quiet("Chat can be wrong. Keep secret values out of your messages.", t).text_size(px(t.small)))
            .when(!has_chat, |c| {
                c.child(
                    row()
                        .w_full()
                        .max_w(px(720.))
                        .gap_3()
                        .flex_wrap()
                        .child(Self::home_card(
                            "machines",
                            "Your machines",
                            format!("{online} connected · {} saved", self.machines.len()),
                            IconName::Server,
                            Page::Machines,
                            t,
                            cx,
                        ))
                        .child(Self::home_card(
                            "appearance",
                            "Make it yours",
                            "Colors, type & space".into(),
                            IconName::Palette,
                            Page::Settings,
                            t,
                            cx,
                        ))
                        .child(Self::home_card(
                            "activity",
                            "Needs attention",
                            format!("{incidents} critical incidents"),
                            IconName::ShieldCheck,
                            Page::Machines,
                            t,
                            cx,
                        )),
                )
            });
        col().flex_1().min_h_0().child(body)
    }
    fn home_card(
        id: &'static str,
        name: &'static str,
        about: String,
        icon: IconName,
        page: Page,
        t: Tokens,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        Button::new(id)
            .ghost()
            .flex_1()
            .min_w(px(190.))
            .h_auto()
            .p_4()
            .justify_start()
            .border_1()
            .border_color(t.line)
            .rounded(px(t.round))
            .child(
                row().gap_3().child(crate::kit::icon(icon, t.accent)).child(
                    col()
                        .items_start()
                        .gap_1()
                        .child(div().font_weight(FontWeight::MEDIUM).child(name))
                        .child(quiet(about, t).text_size(px(t.small))),
                ),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if id == "activity" {
                    this.go_to_trouble(cx);
                    if !this.page.is_workspace() {
                        this.go(Page::Machines, cx);
                    }
                    return;
                }
                if page == Page::Settings {
                    this.settings.section = Section::Appearance;
                }
                this.go(page, cx);
            }))
    }
}
