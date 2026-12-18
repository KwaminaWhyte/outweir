use crate::{
    app::{Outweir, popup},
    kit::{Tokens, code, col, heading, page_body, page_head, panel, quiet, row},
    preferences::{AiProvider, Family, Scheme},
    settings::{Section, numbers},
};
use gpui::{Context, Div, Window, div, prelude::*, px};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    input::Input,
    select::Select,
    switch::Switch,
};
use gpui_kit_assets::IconName;

impl Outweir {
    fn setting_field(&self, key: &str, label: &str, t: Tokens) -> Div {
        let id = key.to_string();
        row()
            .gap_4()
            .justify_between()
            .px_4()
            .py(px(t.row_pad))
            .child(div().flex_1().child(label.to_string()))
            .when_some(self.settings.fields.get(key), |r, field| {
                r.child(div().w(px(150.)).child(Input::new(field).aria_label(id)))
            })
    }
    fn number_settings(&self, layout: bool, t: Tokens) -> Div {
        panel(t).children(
            numbers(&self.settings.draft)
                .into_iter()
                .enumerate()
                .filter(|(n, _)| (*n >= 7) == layout)
                .map(|(_, (key, label, _))| self.setting_field(key, &format!("{label} · px"), t)),
        )
    }
    pub fn settings_page(&self, window: &mut Window, t: Tokens, cx: &mut Context<Self>) -> Div {
        let candidate = self.settings.candidate(cx);
        let valid = candidate.is_ok();
        let section = self.settings.section;
        let menu = row()
            .id("settings-categories")
            .overflow_x_scroll()
            .flex_none()
            .gap_1()
            .p_1()
            .rounded(px(t.round))
            .bg(t.fill)
            .children(
                [
                    (Section::Appearance, "Appearance", IconName::Palette),
                    (Section::Typography, "Typography", IconName::Type),
                    (Section::Layout, "Layout", IconName::SlidersHorizontal),
                    (Section::Ai, "AI assistant", IconName::Sparkles),
                    (Section::Notifications, "Notifications", IconName::Bell),
                ]
                .into_iter()
                .enumerate()
                .map(|(n, (section, label, _))| {
                    Button::new(("settings-section", n))
                        .ghost()
                        .flex_none()
                        .h(px(34.))
                        .px_4()
                        .label(label)
                        .when(self.settings.section == section, |b| b.bg(t.panel).text_color(t.accent))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.section = section;
                            cx.notify();
                        }))
                }),
            );
        let mut content = col().flex_1().min_w_0().gap(px(t.gap));
        match section {
            Section::Appearance => {
                let scheme = self.settings.draft.appearance.scheme;
                content = content
                    .child(heading("Make Outweir feel like you", t))
                    .child(quiet("Choose a theme, then fine-tune every surface and status color.", t))
                    .child(
                        row().gap_2().flex_wrap().children(
                            [(Scheme::System, "System"), (Scheme::Light, "Light"), (Scheme::Dark, "Dark")]
                                .into_iter()
                                .enumerate()
                                .map(|(n, (scheme, label))| {
                                    Button::new(("scheme", n))
                                        .label(label)
                                        .when(self.settings.draft.appearance.scheme == scheme, |b| b.primary())
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.settings.draft.appearance.scheme = scheme;
                                            this.settings.saved = false;
                                            cx.notify();
                                        }))
                                }),
                        ),
                    )
                    .child(
                        row().gap_2().child(quiet("Edit palette", t)).children(
                            [(false, "Light"), (true, "Dark")]
                                .into_iter()
                                .enumerate()
                                .map(|(n, (dark, label))| {
                                    Button::new(("palette", n))
                                        .small()
                                        .label(label)
                                        .when(self.settings.dark_palette == dark, |b| b.primary())
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.settings.dark_palette = dark;
                                            cx.notify();
                                        }))
                                }),
                        ),
                    );
                let prefix = if self.settings.dark_palette { "dark" } else { "light" };
                content = content.child(
                    panel(t).children(
                        [
                            ("accent", "Accent"),
                            ("canvas", "Canvas"),
                            ("panel", "Panels"),
                            ("sidebar", "Sidebar"),
                            ("text", "Primary text"),
                            ("muted", "Secondary text"),
                            ("border", "Borders"),
                            ("success", "Success"),
                            ("warning", "Warning"),
                            ("danger", "Danger"),
                        ]
                        .into_iter()
                        .map(|(key, label)| {
                            let key = format!("{prefix}_{key}");
                            let color = crate::preferences::hex(&self.settings.value(&key, cx)).ok().map(gpui::rgb);
                            row()
                                .when_some(color, |r, color| r.child(div().ml_4().size(px(16.)).rounded_full().bg(color)))
                                .child(self.setting_field(&key, label, t).flex_1())
                        }),
                    ),
                );
                let _ = scheme;
            }
            Section::Typography => {
                content = content
                    .child(heading("Type, with your own rhythm", t))
                    .child(quiet("Pick a family for each section. Sizes are in pixels.", t));
                for (n, label, family) in [
                    (0, "Body text", self.settings.draft.appearance.typography.body),
                    (1, "Headings", self.settings.draft.appearance.typography.headings),
                    (2, "Navigation", self.settings.draft.appearance.typography.navigation),
                    (3, "Code & paths", self.settings.draft.appearance.typography.code),
                ] {
                    content = content.child(
                        col().gap_2().child(heading(label, t)).child(
                            row().gap_2().flex_wrap().children(
                                [Family::Manrope, Family::System, Family::Serif, Family::Mono]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, font)| {
                                        Button::new(("font", n * 4 + i))
                                            .small()
                                            .label(font.label())
                                            .when(family == font, |b| b.bg(t.soft).text_color(t.accent))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let fonts = &mut this.settings.draft.appearance.typography;
                                                match n {
                                                    0 => fonts.body = font,
                                                    1 => fonts.headings = font,
                                                    2 => fonts.navigation = font,
                                                    _ => fonts.code = font,
                                                }
                                                this.settings.saved = false;
                                                cx.notify();
                                            }))
                                    }),
                            ),
                        ),
                    );
                }
                content = content.child(self.number_settings(false, t));
            }
            Section::Layout => {
                content = content
                    .child(heading("Room to breathe", t))
                    .child(quiet("Adjust density, padding, tab size, and the shape of the interface.", t))
                    .child(self.number_settings(true, t))
                    .child(
                        row().gap_3().child(div().flex_1().child("Interface animations")).child(
                            Switch::new("appearance-motion")
                                .checked(self.settings.draft.appearance.motion)
                                .on_click(cx.listener(|this, on: &bool, _, cx| {
                                    this.settings.draft.appearance.motion = *on;
                                    cx.notify();
                                })),
                        ),
                    )
                    .child(quiet("Your system’s Reduce Motion setting always takes priority.", t));
            }
            Section::Ai => {
                content = content
                    .child(heading("Your assistant. Your provider.", t))
                    .child(quiet(
                        "Connect a local model or your own provider. Chat has no access to change protection rules.",
                        t,
                    ))
                    .child(
                        row().gap_3().child(div().flex_1().child("Enable AI chat")).child(
                            Switch::new("ai-enabled")
                                .checked(self.settings.draft.assistant.enabled)
                                .on_click(cx.listener(|this, on: &bool, _, cx| {
                                    this.settings.draft.assistant.enabled = *on;
                                    this.settings.draft.assistant.auto_detect_local = false;
                                    cx.notify();
                                })),
                        ),
                    )
                    .child(
                        row().gap_2().flex_wrap().children(
                            [
                                AiProvider::Local,
                                AiProvider::Openai,
                                AiProvider::Anthropic,
                                AiProvider::Google,
                                AiProvider::Deepseek,
                                AiProvider::Kimi,
                                AiProvider::Compatible,
                            ]
                            .map(|provider| (provider, provider.label()))
                            .into_iter()
                            .enumerate()
                            .map(|(n, (provider, label))| {
                                Button::new(("ai-provider", n))
                                    .small()
                                    .label(label)
                                    .when(self.settings.draft.assistant.provider == provider, |b| b.primary())
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.select_provider(provider, window, cx);
                                    }))
                            }),
                        ),
                    )
                    .child(
                        panel(t).p_4().gap_4().children(
                            [("ai_url", "API endpoint"), ("ai_key_file", "Private API key file")]
                                .into_iter()
                                .map(|(key, label)| {
                                    col()
                                        .gap_2()
                                        .child(heading(label, t))
                                        .when_some(self.settings.fields.get(key), |c, field| {
                                            c.child(Input::new(field).aria_label(label))
                                        })
                                }),
                        ),
                    )
                    .child(
                        col()
                            .gap_2()
                            .child(heading("Model", t))
                            .child(
                                row()
                                    .gap_2()
                                    .child(
                                        Select::new(&self.settings.models.select)
                                            .placeholder("Choose an available model")
                                            .search_placeholder("Search models…")
                                            .w_full()
                                            .disabled(
                                                self.settings.models.loading.is_some()
                                                    || self.settings.models.choices.is_empty()
                                                    || !self.settings.models.matches(&self.settings, cx),
                                            ),
                                    )
                                    .child(
                                        Button::new("refresh-models")
                                            .label(if self.settings.models.loading.is_some() {
                                                "Loading…"
                                            } else {
                                                "Load models"
                                            })
                                            .disabled(self.settings.models.loading.is_some())
                                            .on_click(cx.listener(|this, _, _, cx| this.refresh_models(cx))),
                                    ),
                            )
                            .child(quiet(
                                "Load the models available to your account or local server, then choose a chat model.",
                                t,
                            ))
                            .when_some(self.settings.models.note.clone(), |c, error| {
                                c.child(div().text_color(t.bad).child(error))
                            }),
                    )
                    .child(quiet(
                        "Use a private key file, not a pasted key. Chat history stays in memory. You review the data before every request.",
                        t,
                    ))
                    .child(code("Example local endpoint: http://127.0.0.1:11434/v1", t));
            }
            Section::Notifications => {
                content = content
                    .child(heading("Keep the important things close", t))
                    .child(quiet(
                        "Critical incidents appear as system notifications while Outweir is running.",
                        t,
                    ))
                    .child(
                        row()
                            .gap_2()
                            .flex_wrap()
                            .child(
                                Button::new("test-popup")
                                    .label("Send test notification")
                                    .on_click(|_, _, cx| popup(cx, "This is a test", "Critical incidents will look like this.")),
                            )
                            .when(cfg!(target_os = "macos"), |r| {
                                r.child(
                                    Button::new("popup-settings")
                                        .label("System notification settings")
                                        .on_click(|_, _, cx| {
                                            cx.open_url(
                                                "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=com.addens.outweir",
                                            )
                                        }),
                                )
                            }),
                    );
            }
        }
        let preview = if let Ok(p) = &candidate {
            Some(Tokens::of(
                match p.appearance.scheme {
                    Scheme::Dark => true,
                    Scheme::Light => false,
                    Scheme::System => t.dark,
                },
                p,
            ))
        } else {
            None
        };
        let actions = row()
            .gap_2()
            .child(
                Button::new("reset-appearance")
                    .ghost()
                    .label("Reset appearance")
                    .on_click(cx.listener(|this, _, window, cx| this.reset_appearance(window, cx))),
            )
            .child(
                Button::new("apply-preferences")
                    .primary()
                    .label("Apply changes")
                    .disabled(!valid)
                    .on_click(cx.listener(|this, _, window, cx| this.apply_preferences(window, cx))),
            );
        col()
            .flex_1()
            .min_h_0()
            .child(page_head("Settings", "A space that works the way you do.", t, actions))
            .when_some(
                self.settings.error.clone().or_else(|| candidate.err().map(|e| e.to_string())),
                |c, error| c.child(div().mx(px(t.pad)).pb_3().text_color(t.bad).child(error)),
            )
            .when(self.settings.saved, |c| {
                c.child(div().mx(px(t.pad)).pb_3().text_color(t.good).child("Preferences saved"))
            })
            .child(
                page_body("settings", t).items_center().child(
                    col().w_full().max_w(px(1000.)).gap(px(t.gap)).child(menu).child(
                        row()
                            .items_start()
                            .gap(px(t.gap))
                            .child(content)
                            .when(window.bounds().size.width > px(1080.), |r| {
                                r.when_some(preview, |r, p| r.child(self.appearance_preview(p)))
                            }),
                    ),
                ),
            )
    }
    fn appearance_preview(&self, t: Tokens) -> Div {
        col().w(px(220.)).flex_none().gap_3().child(quiet("LIVE PREVIEW", t)).child(
            panel(t)
                .p_4()
                .gap_4()
                .font_family(t.body_font.name())
                .text_color(t.ink)
                .bg(t.canvas)
                .child(heading("Your space", t))
                .child(quiet("A little more you.", t))
                .child(
                    div()
                        .rounded(px(t.round))
                        .bg(t.soft)
                        .p_3()
                        .text_color(t.accent)
                        .child("Selected workspace"),
                )
                .child(div().text_size(px(t.text)).child("Protection is ready."))
                .child(code("api.example.com:443", t))
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(t.round))
                        .bg(t.accent)
                        .text_color(t.on_accent)
                        .child("Primary action"),
                ),
        )
    }
}
