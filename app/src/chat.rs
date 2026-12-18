//! Chat state and its isolated, unprivileged provider worker. No policy actions live here.
use crate::{
    app::Outweir,
    preferences::{AiProvider, Assistant},
};
use anyhow::{Context, Result, ensure};
use futures::channel::oneshot;
use gpui::{AppContext, Context as ViewContext, Entity, ScrollHandle, Window};
use gpui_component::input::TextareaState;
use outweir_ai::{ChatReply, Message, Prompt, Redactor, Role};
use outweir_policy::{Ai, Config};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

pub struct Prepared {
    pub prompt: Prompt,
    pub question: String,
    pub ai: Ai,
    pub json_mode: bool,
}
pub struct Chat {
    pub input: Entity<TextareaState>,
    pub preview: Entity<TextareaState>,
    pub history: Vec<Message>,
    pub scroll: ScrollHandle,
    pub suggestions: Vec<String>,
    pub prepared: Option<Prepared>,
    pub busy: bool,
    pub error: Option<String>,
    pub include_machine: bool,
    pub local_models: Vec<String>,
    pub local_url: Option<String>,
    pub local_catalog_pending: bool,
    pub discovered: Option<(String, String)>,
}
impl Chat {
    pub fn new(window: &mut Window, cx: &mut ViewContext<Outweir>) -> Self {
        let input = cx.new(|cx| TextareaState::new(window, cx).placeholder("Ask about your protection, an incident, or a connection…"));
        let preview = cx.new(|cx| TextareaState::new(window, cx));
        Self {
            input,
            preview,
            history: vec![],
            scroll: ScrollHandle::new(),
            suggestions: vec![],
            prepared: None,
            busy: false,
            error: None,
            include_machine: false,
            local_models: vec![],
            local_url: None,
            local_catalog_pending: false,
            discovered: None,
        }
    }
}
impl Assistant {
    pub fn configuration(&self) -> Result<Ai> {
        ensure!(self.enabled, "Enable AI chat in Settings first");
        ensure!(!self.model.trim().is_empty(), "Choose a model in Settings first");
        let provider = if self.provider == AiProvider::Anthropic {
            "anthropic"
        } else {
            "openai-compatible"
        };
        let url = if self.provider == AiProvider::Anthropic && self.url.trim().is_empty() {
            "https://api.anthropic.com/v1/messages"
        } else {
            self.url.trim()
        };
        let mut text = format!(
            "mode=\"learn\"\n[ai]\nprovider={}\nurl={}\nmodel={}\n",
            serde_json::to_string(provider)?,
            serde_json::to_string(url)?,
            serde_json::to_string(self.model.trim())?
        );
        if !self.key_file.trim().is_empty() {
            text.push_str(&format!("key_file={}\n", serde_json::to_string(self.key_file.trim())?));
        }
        let ai = Config::parse(&text)?.ai.context("No AI configuration")?;
        if self.provider == AiProvider::Local {
            ensure!(
                url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:") || url.starts_with("http://[::1]:"),
                "A local model must use a loopback address"
            );
        }
        Ok(ai)
    }
}
impl Outweir {
    pub fn discover_local_model(&mut self, cx: &mut ViewContext<Self>) {
        if cfg!(test) || !self.preferences.assistant.auto_detect_local {
            return;
        }
        let (out, reply) = oneshot::channel();
        std::thread::spawn(move || {
            let _ = out.send(outweir_ai::local_models().ok());
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Some(discovered)) = reply.await {
                let models = discovered.models;
                let _ = this.update(cx, |this, cx| {
                    if this.preferences.assistant.auto_detect_local
                        && this.preferences.assistant.provider == AiProvider::Local
                        && this.preferences.assistant.model.is_empty()
                    {
                        this.chat.discovered = models.first().map(|model| (discovered.url.clone(), model.clone()));
                    }
                    this.chat.local_url = Some(discovered.url);
                    this.chat.local_models = models;
                    this.chat.local_catalog_pending = true;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn prepare_chat(&mut self, window: &mut Window, cx: &mut ViewContext<Self>) {
        if self.chat.busy {
            return;
        }
        let result = (|| -> Result<Prepared> {
            let question = self.chat.input.read(cx).value().to_string();
            let ai = self.preferences.assistant.configuration()?;
            let machine = self.machine().map(|m| m.name.as_str()).unwrap_or("");
            let redactor = Redactor::new(machine, &[]);
            let context = if self.chat.include_machine {
                let d = self.data().context("Connect to a machine before adding its context")?;
                let incidents = d
                    .incidents
                    .iter()
                    .take(5)
                    .map(|i| {
                        let prompt = outweir_ai::explain(i, &redactor)?;
                        Ok(serde_json::from_str::<serde_json::Value>(&prompt.data)?)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Some(json!({"mode":d.status.mode,"rule_count":d.status.rules,"waiting":d.status.questions.len(),"incidents":incidents}))
            } else {
                None
            };
            Ok(Prepared {
                prompt: outweir_ai::chat(&self.chat.history, &question, context, &redactor)?,
                question,
                ai,
                json_mode: self.preferences.assistant.provider.json_mode(),
            })
        })();
        match result {
            Ok(prepared) => {
                self.chat
                    .preview
                    .update(cx, |s, cx| s.set_value(prepared.prompt.data.clone(), window, cx));
                self.chat.prepared = Some(prepared);
                self.chat.error = None;
            }
            Err(error) => self.chat.error = Some(error.to_string()),
        }
        cx.notify();
    }
    pub fn send_chat(&mut self, window: &mut Window, cx: &mut ViewContext<Self>) {
        if self.chat.busy {
            return;
        }
        let Some(prepared) = self.chat.prepared.take() else {
            return;
        };
        self.chat.history.push(Message {
            role: Role::User,
            text: prepared.question,
        });
        self.chat.scroll.scroll_to_bottom();
        self.chat.input.update(cx, |s, cx| s.set_value("", window, cx));
        self.chat.busy = true;
        self.chat.error = None;
        let (out, reply) = oneshot::channel();
        std::thread::spawn(move || {
            let _ = out.send(call(WorkerJob {
                ai: prepared.ai,
                prompt: prepared.prompt,
                json_mode: prepared.json_mode,
            }));
        });
        cx.spawn(async move |this, cx| {
            let result = reply.await.unwrap_or_else(|_| Err(anyhow::anyhow!("The AI worker stopped")));
            let _ = this.update(cx, |this, cx| {
                this.chat.busy = false;
                match result {
                    Ok(reply) => {
                        this.chat.history.push(Message {
                            role: Role::Assistant,
                            text: reply.answer,
                        });
                        this.chat.suggestions = reply.suggestions;
                        this.chat.scroll.scroll_to_bottom();
                    }
                    Err(error) => this.chat.error = Some(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}
#[derive(Serialize, Deserialize)]
struct WorkerJob {
    ai: Ai,
    prompt: Prompt,
    json_mode: bool,
}
fn call(job: WorkerJob) -> Result<ChatReply> {
    worker_call("--ai-chat-worker", &job)
}
pub(crate) fn worker_call<R: serde::de::DeserializeOwned>(flag: &str, job: &impl Serialize) -> Result<R> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg(flag)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Could not start AI worker")?;
    serde_json::to_writer(child.stdin.take().context("No worker pipe")?, &job)?;
    let output = child.wait_with_output()?;
    ensure!(output.status.success(), "The AI worker stopped before replying");
    let answer: Result<R, String> = serde_json::from_slice(&output.stdout).context("Invalid AI worker reply")?;
    answer.map_err(anyhow::Error::msg)
}
pub fn worker() -> Result<()> {
    regular_user()?;
    let mut text = String::new();
    std::io::stdin().take(1 << 20).read_to_string(&mut text)?;
    let job: WorkerJob = serde_json::from_str(&text)?;
    let result = (|| -> Result<ChatReply> {
        let key = job.ai.key_file.as_ref().map(read_key).transpose()?;
        outweir_ai::read_chat(&outweir_ai::send_chat(&job.ai, key.as_deref(), &job.prompt, job.json_mode)?)
    })()
    .map_err(|error| error.to_string());
    std::io::stdout().write_all(&serde_json::to_vec(&result)?)?;
    Ok(())
}
pub(crate) fn regular_user() -> Result<()> {
    let uid = Command::new("/usr/bin/id").arg("-u").output()?;
    ensure!(
        uid.status.success() && String::from_utf8_lossy(&uid.stdout).trim() != "0",
        "AI chat must run as a regular user"
    );
    Ok(())
}
pub(crate) fn read_key(path: &PathBuf) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            fs::metadata(path)?.permissions().mode() & 0o077 == 0,
            "API key file must be private (chmod 600)"
        );
    }
    ensure!(fs::metadata(path)?.len() <= 65536, "API key file is too large");
    let key = fs::read_to_string(path).context("Could not read API key file")?;
    ensure!(key.len() <= 65536, "API key file is too large");
    Ok(key.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_provider_presets_validate_without_sharing_credentials() {
        for provider in [
            AiProvider::Local,
            AiProvider::Openai,
            AiProvider::Anthropic,
            AiProvider::Google,
            AiProvider::Deepseek,
            AiProvider::Kimi,
            AiProvider::Compatible,
        ] {
            let ai = Assistant {
                enabled: true,
                provider,
                url: provider.endpoint().into(),
                model: "chosen-model".into(),
                key_file: if provider == AiProvider::Local {
                    String::new()
                } else {
                    "/private/provider-key".into()
                },
                ..Default::default()
            };
            assert!(ai.configuration().is_ok(), "{provider:?}");
        }
        let ai = Assistant {
            enabled: true,
            provider: AiProvider::Compatible,
            url: "http://external.example/v1".into(),
            model: "model".into(),
            ..Default::default()
        };
        assert!(ai.configuration().is_err(), "remote endpoints need HTTPS");
        let ai = Assistant {
            enabled: true,
            model: String::new(),
            ..Default::default()
        };
        assert!(ai.configuration().is_err(), "never guess an unavailable model");
    }
}
