//! Editable preference fields. Validation, preview, application and persistence share one model.
use crate::{
    app::Outweir,
    kit::Tokens,
    preferences::{AiProvider, Appearance, Preferences, ProviderProfile},
};
use anyhow::{Context, Result, ensure};
use gpui::{App, AppContext, Context as ViewContext, Entity, Subscription, Window};
use gpui_component::input::InputState;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Appearance,
    Typography,
    Layout,
    Ai,
    Notifications,
}
pub struct SettingsState {
    pub models: crate::model_picker::ModelPicker,
    pub section: Section,
    pub draft: Preferences,
    pub fields: BTreeMap<String, Entity<InputState>>,
    pub dark_palette: bool,
    pub error: Option<String>,
    pub saved: bool,
    _watch: Vec<Subscription>,
}
impl SettingsState {
    pub fn new(p: &Preferences, window: &mut Window, cx: &mut ViewContext<Outweir>) -> Self {
        let mut fields = BTreeMap::new();
        let mut watch = vec![];
        let mut add = |key: String, value: String| {
            let field = cx.new(|cx| {
                let mut field = InputState::new(window, cx);
                field.set_value(value, window, cx);
                field
            });
            watch.push(cx.observe(&field, |this, _, cx| {
                this.settings.saved = false;
                cx.notify();
            }));
            fields.insert(key, field);
        };
        for (prefix, palette) in [("light", &p.appearance.light), ("dark", &p.appearance.dark)] {
            for (name, value) in palette.colors() {
                add(format!("{prefix}_{name}"), value.into());
            }
        }
        for (key, _, value) in numbers(p) {
            add(key.into(), format!("{value}"));
        }
        for (key, value) in [
            ("ai_url", &p.assistant.url),
            ("ai_model", &p.assistant.model),
            ("ai_key_file", &p.assistant.key_file),
        ] {
            add(key.into(), value.clone());
        }
        Self {
            models: crate::model_picker::ModelPicker::new(
                &p.assistant.model,
                (
                    p.assistant.provider,
                    p.assistant.url.trim().into(),
                    p.assistant.key_file.trim().into(),
                ),
                window,
                cx,
            ),
            section: Section::Appearance,
            draft: p.clone(),
            fields,
            dark_palette: false,
            error: None,
            saved: false,
            _watch: watch,
        }
    }
    pub fn value(&self, key: &str, cx: &App) -> String {
        self.fields.get(key).map(|f| f.read(cx).value().to_string()).unwrap_or_default()
    }
    pub fn candidate(&self, cx: &App) -> Result<Preferences> {
        let mut p = self.draft.clone();
        for (prefix, palette) in [("light", &mut p.appearance.light), ("dark", &mut p.appearance.dark)] {
            for key in [
                "accent", "canvas", "panel", "sidebar", "text", "muted", "border", "success", "warning", "danger",
            ] {
                palette.set(key, self.value(&format!("{prefix}_{key}"), cx));
            }
        }
        let number = |key: &str| -> Result<f32> {
            self.value(key, cx)
                .trim()
                .parse()
                .with_context(|| format!("{key} must be a number"))
        };
        let t = &mut p.appearance.typography;
        t.body_size = number("body_size")?;
        t.heading_size = number("heading_size")?;
        t.title_size = number("title_size")?;
        t.small_size = number("small_size")?;
        t.navigation_size = number("navigation_size")?;
        t.code_size = number("code_size")?;
        t.hero_size = number("hero_size")?;
        let l = &mut p.appearance.layout;
        l.padding = number("padding")?;
        l.section_gap = number("section_gap")?;
        l.row_height = number("row_height")?;
        l.row_padding = number("row_padding")?;
        l.sidebar_width = number("sidebar_width")?;
        l.radius = number("radius")?;
        l.tab_height = number("tab_height")?;
        p.assistant.url = self.value("ai_url", cx);
        p.assistant.model = self.value("ai_model", cx);
        p.assistant.key_file = self.value("ai_key_file", cx);
        p.assistant.profiles.insert(
            p.assistant.provider,
            ProviderProfile {
                url: p.assistant.url.clone(),
                model: p.assistant.model.clone(),
                key_file: p.assistant.key_file.clone(),
            },
        );
        p.validate()?;
        if p.assistant.enabled {
            ensure!(
                self.models.matches(self, cx),
                "Load models for this endpoint and API key file, then select a model."
            );
            p.assistant.configuration()?;
        }
        Ok(p)
    }
}
pub fn numbers(p: &Preferences) -> [(&'static str, &'static str, f32); 14] {
    let t = &p.appearance.typography;
    let l = &p.appearance.layout;
    [
        ("body_size", "Body text", t.body_size),
        ("heading_size", "Section headings", t.heading_size),
        ("title_size", "Page titles", t.title_size),
        ("small_size", "Secondary text", t.small_size),
        ("navigation_size", "Navigation", t.navigation_size),
        ("code_size", "Code & paths", t.code_size),
        ("hero_size", "Home heading", t.hero_size),
        ("padding", "Page padding", l.padding),
        ("section_gap", "Section spacing", l.section_gap),
        ("row_height", "Row height", l.row_height),
        ("row_padding", "Row padding", l.row_padding),
        ("sidebar_width", "Sidebar width", l.sidebar_width),
        ("radius", "Corner radius", l.radius),
        ("tab_height", "Tab height", l.tab_height),
    ]
}
impl Outweir {
    pub fn select_provider(&mut self, provider: AiProvider, window: &mut Window, cx: &mut ViewContext<Self>) {
        let old = self.settings.draft.assistant.provider;
        if old == provider {
            return;
        }
        let current = ProviderProfile {
            url: self.settings.value("ai_url", cx),
            model: self.settings.value("ai_model", cx),
            key_file: self.settings.value("ai_key_file", cx),
        };
        self.settings.draft.assistant.profiles.insert(old, current);
        let profile = self.settings.draft.assistant.profiles.get(&provider).cloned().unwrap_or_else(|| {
            if provider == AiProvider::Local {
                ProviderProfile {
                    url: self.chat.local_url.clone().unwrap_or_else(|| provider.endpoint().into()),
                    model: self.chat.local_models.first().cloned().unwrap_or_default(),
                    key_file: String::new(),
                }
            } else {
                ProviderProfile {
                    url: provider.endpoint().into(),
                    ..Default::default()
                }
            }
        });
        self.settings.draft.assistant.provider = provider;
        self.settings.draft.assistant.auto_detect_local = false;
        for (key, value) in [
            ("ai_url", profile.url),
            ("ai_model", profile.model),
            ("ai_key_file", profile.key_file),
        ] {
            if let Some(field) = self.settings.fields.get(key) {
                field.update(cx, |field, cx| field.set_value(value, window, cx));
            }
        }
        self.settings.saved = false;
        self.reset_model_picker(window, cx);
        cx.notify();
    }

    pub fn apply_preferences(&mut self, window: &mut Window, cx: &mut ViewContext<Self>) {
        match self.settings.candidate(cx) {
            Ok(p) => {
                self.preferences = p.clone();
                cx.set_global(p.clone());
                Tokens::apply(window.appearance(), Some(window), cx);
                self.settings.draft = p.clone();
                match p.save() {
                    Ok(()) => {
                        self.settings.saved = true;
                        self.settings.error = None;
                    }
                    Err(error) => self.settings.error = Some(format!("Applied for this session; could not save: {error}")),
                }
            }
            Err(error) => self.settings.error = Some(error.to_string()),
        }
        cx.notify();
    }
    pub fn reset_appearance(&mut self, window: &mut Window, cx: &mut ViewContext<Self>) {
        let mut p = self.preferences.clone();
        p.appearance = Appearance::default();
        let section = self.settings.section;
        self.settings = SettingsState::new(&p, window, cx);
        self.settings.section = section;
        self.apply_preferences(window, cx);
    }
}
