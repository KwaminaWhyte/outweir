//! A searchable catalog of actual provider model IDs, loaded without sending chat content.
use crate::{app::Outweir, chat, preferences::AiProvider, settings::SettingsState};
use anyhow::Result;
use futures::channel::oneshot;
use gpui::{App, AppContext, Context, Entity, SharedString, Subscription, Window};
use gpui_component::select::{SearchableVec, SelectEvent, SelectState};
use outweir_policy::Ai;
use std::io::{Read, Write};

pub type Source = (AiProvider, String, String);
type CatalogReply = (Source, Result<Vec<String>, String>);
pub struct ModelPicker {
    pub select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub choices: Vec<String>,
    pub loading: Option<Source>,
    pub source: Option<Source>,
    pub note: Option<String>,
    pending: Option<CatalogReply>,
    _watch: Subscription,
}
impl ModelPicker {
    pub fn new(model: &str, source: Source, window: &mut Window, cx: &mut Context<Outweir>) -> Self {
        let choices: Vec<String> = if model.is_empty() { vec![] } else { vec![model.into()] };
        let select = cx.new(|cx| {
            let items = choices.iter().cloned().map(SharedString::from).collect::<Vec<_>>();
            let mut state = SelectState::new(SearchableVec::new(items), None, window, cx).searchable(true);
            state.set_selected_value(&SharedString::from(model.to_string()), window, cx);
            state
        });
        let watch = cx.subscribe_in(&select, window, |this, _, event, window, cx| {
            if let SelectEvent::Confirm(Some(model)) = event {
                if let Some(field) = this.settings.fields.get("ai_model") {
                    field.update(cx, |field, cx| field.set_value(model.clone(), window, cx));
                }
                this.settings.saved = false;
                cx.notify();
            }
        });
        Self {
            select,
            choices,
            loading: None,
            source: Some(source),
            note: None,
            pending: None,
            _watch: watch,
        }
    }
    pub fn matches(&self, settings: &SettingsState, cx: &App) -> bool {
        self.source.as_ref().is_none_or(|source| *source == source_of(settings, cx))
    }
}
fn source_of(settings: &SettingsState, cx: &App) -> Source {
    (
        settings.draft.assistant.provider,
        settings.value("ai_url", cx).trim().into(),
        settings.value("ai_key_file", cx).trim().into(),
    )
}
impl Outweir {
    pub fn reset_model_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let model = self.settings.value("ai_model", cx);
        self.settings.models = ModelPicker::new(&model, source_of(&self.settings, cx), window, cx);
        if self.settings.draft.assistant.provider == AiProvider::Local
            && !self.chat.local_models.is_empty()
            && self.chat.local_url.as_deref() == Some(self.settings.value("ai_url", cx).trim())
        {
            self.set_model_choices(self.chat.local_models.clone(), window, cx);
        }
    }
    pub fn set_model_choices(&mut self, choices: Vec<String>, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.settings.value("ai_model", cx);
        let selected = if choices.contains(&current) { current } else { String::new() };
        let items = choices.iter().cloned().map(SharedString::from).collect::<Vec<_>>();
        self.settings.models.select.update(cx, |select, cx| {
            select.set_items(SearchableVec::new(items), window, cx);
            select.set_selected_value(&SharedString::from(selected.clone()), window, cx);
        });
        if let Some(field) = self.settings.fields.get("ai_model") {
            field.update(cx, |field, cx| field.set_value(selected, window, cx));
        }
        self.settings.models.choices = choices;
        self.settings.models.source = Some(source_of(&self.settings, cx));
    }
    pub fn receive_models(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some((source, result)) = self.settings.models.pending.take() {
            if source != source_of(&self.settings, cx) {
                if self.settings.models.loading.as_ref() == Some(&source) {
                    self.settings.models.loading = None;
                }
                return;
            }
            self.settings.models.loading = None;
            match result {
                Ok(models) => {
                    self.set_model_choices(models, window, cx);
                    self.settings.models.note = None;
                }
                Err(error) => self.settings.models.note = Some(error),
            }
        }
    }
    pub fn refresh_models(&mut self, cx: &mut Context<Self>) {
        if self.settings.models.loading.is_some() {
            return;
        }
        let source = source_of(&self.settings, cx);
        let mut assistant = self.settings.draft.assistant.clone();
        assistant.enabled = true;
        assistant.url = source.1.clone();
        assistant.key_file = source.2.clone();
        // Endpoint validation is shared with chat. Catalog requests never use this model field.
        assistant.model = "catalog".into();
        let ai = match assistant.configuration() {
            Ok(ai) => ai,
            Err(error) => {
                self.settings.models.note = Some(error.to_string());
                cx.notify();
                return;
            }
        };
        self.settings.models.loading = Some(source.clone());
        self.settings.models.note = None;
        let (out, reply) = oneshot::channel();
        std::thread::spawn(move || {
            let result = chat::worker_call::<Vec<String>>("--ai-models-worker", &ai).map_err(|e| e.to_string());
            let _ = out.send(result);
        });
        cx.spawn(async move |this, cx| {
            let result = reply.await.unwrap_or_else(|_| Err("The model catalog worker stopped".into()));
            let _ = this.update(cx, |this, cx| {
                if this.settings.models.loading.as_ref() == Some(&source) {
                    this.settings.models.pending = Some((source, result));
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
}
pub fn worker() -> Result<()> {
    chat::regular_user()?;
    let mut input = String::new();
    std::io::stdin().take(1 << 20).read_to_string(&mut input)?;
    let ai: Ai = serde_json::from_str(&input)?;
    let result = (|| -> Result<Vec<String>> {
        let key = ai.key_file.as_ref().map(chat::read_key).transpose()?;
        outweir_ai::models(&ai, key.as_deref())
    })()
    .map_err(|e| e.to_string());
    std::io::stdout().write_all(&serde_json::to_vec(&result)?)?;
    Ok(())
}
