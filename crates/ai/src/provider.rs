//! One request, one answer. No tools, no history.
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use outweir_policy::{Ai, Provider};
use serde_json::{Value, json};

use crate::Prompt;

const ANTHROPIC: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_MODEL: &str = "claude-opus-5-5";

struct Call {
    url: String,
    headers: Vec<(&'static str, String)>,
    body: Value,
}

fn anthropic(ai: &Ai, key: &str, p: &Prompt) -> Call {
    let model = ai.model.as_deref().unwrap_or(ANTHROPIC_MODEL);
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": p.system,
        "messages": [{"role": "user", "content": p.data}],
        "output_config": {"format": {"type": "json_schema", "schema": p.schema}},
    });
    let mut headers = vec![("x-api-key", key.to_string()), ("anthropic-version", "2026-10-21".into())];
    if ai.model.is_none() {
        // Reports about attacks can trip a safety filter, so let another model answer instead.
        body["fallbacks"] = json!("default");
        headers.push(("anthropic-beta", "server-side-fallback-2026-07-01".into()));
    }
    Call {
        url: ai.url.clone().unwrap_or_else(|| ANTHROPIC.into()),
        headers,
        body,
    }
}

/// OpenAI's chat format, which Ollama, llama.cpp and most other services also accept.
fn compatible(ai: &Ai, key: Option<&str>, p: &Prompt) -> Result<Call> {
    let base = ai.url.as_deref().context("`ai.url` is missing")?;
    Ok(Call {
        url: format!("{}/chat/completions", base.trim_end_matches('/')),
        headers: key.map(|k| ("Authorization", format!("Bearer {k}"))).into_iter().collect(),
        body: json!({
            "model": ai.model,
            "messages": [{"role": "system", "content": p.system}, {"role": "user", "content": p.data}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "answer", "strict": true, "schema": p.schema}},
        }),
    })
}

fn answer(provider: Provider, reply: &Value) -> Result<String> {
    match provider {
        Provider::Anthropic => {
            match reply["stop_reason"].as_str() {
                Some("refusal") => bail!("the AI declined to answer"),
                Some("max_tokens") => bail!("the answer was too long"),
                _ => {}
            }
            let parts = reply["content"].as_array().context("the reply has no content")?;
            Ok(parts
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect())
        }
        Provider::OpenaiCompatible => {
            let first = &reply["choices"][0];
            ensure!(first["finish_reason"] != "length", "the answer was too long");
            Ok(first["message"]["content"]
                .as_str()
                .context("the AI declined to answer")?
                .to_string())
        }
    }
}

pub fn send(ai: &Ai, key: Option<&str>, p: &Prompt) -> Result<String> {
    send_inner(ai, key, p, false, Duration::from_secs(300))
}

/// Chat adapters can use JSON object mode on services without strict schema support.
pub fn send_chat(ai: &Ai, key: Option<&str>, p: &Prompt, json_mode: bool) -> Result<String> {
    send_inner(ai, key, p, json_mode, Duration::from_secs(90))
}

fn send_inner(ai: &Ai, key: Option<&str>, p: &Prompt, json_mode: bool, timeout: Duration) -> Result<String> {
    let mut call = match ai.provider {
        Provider::Anthropic => anthropic(ai, key.context("`ai.key_file` is missing")?, p),
        Provider::OpenaiCompatible => compatible(ai, key, p)?,
    };
    if json_mode && ai.provider == Provider::OpenaiCompatible {
        call.body["response_format"] = json!({"type":"json_object"});
        call.body["messages"][0]["content"] = json!(format!("{}\nReturn JSON matching this schema: {}", p.system, p.schema));
    }
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut request = agent.post(&call.url);
    for (k, v) in call.headers {
        request = request.header(k, v);
    }
    let mut reply = request.send_json(&call.body).context("cannot reach the AI provider")?;
    let status = reply.status();
    let body = reply.body_mut().with_config().limit(4 << 20).read_to_string()?;
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if !status.is_success() {
        let why = value["error"]["message"].as_str().unwrap_or("no reason given");
        let why: String = why.chars().filter(|c| !c.is_control()).take(300).collect();
        bail!("the AI provider answered {status}: {why}");
    }
    answer(ai.provider, &value)
}

/// A loopback-only, bounded probe; it never sends user data or starts a model.
pub struct LocalModels {
    pub url: String,
    pub models: Vec<String>,
}
pub fn local_models() -> Result<LocalModels> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(750)))
        .max_redirects(0)
        .build()
        .new_agent();
    for (endpoint, url, array, field) in [
        ("http://127.0.0.1:11434/api/tags", "http://127.0.0.1:11434/v1", "models", "name"),
        ("http://127.0.0.1:1234/v1/models", "http://127.0.0.1:1234/v1", "data", "id"),
        ("http://127.0.0.1:8080/v1/models", "http://127.0.0.1:8080/v1", "data", "id"),
    ] {
        let reply = (|| -> Result<Value> { Ok(agent.get(endpoint).call()?.body_mut().with_config().limit(1 << 20).read_json()?) })();
        if let Ok(reply) = reply {
            let models: Vec<String> = reply[array]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m[field].as_str())
                .filter(|name| !name.is_empty() && name.len() < 200)
                .take(50)
                .map(str::to_string)
                .collect();
            if !models.is_empty() {
                return Ok(LocalModels { url: url.into(), models });
            }
        }
    }
    bail!("No local model was found")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ai(provider: Provider, model: Option<&str>) -> Ai {
        Ai {
            provider,
            url: (provider == Provider::OpenaiCompatible).then(|| "http://127.0.0.1:11434/v1/".into()),
            model: model.map(Into::into),
            key_file: None,
        }
    }

    fn prompt() -> Prompt {
        Prompt {
            system: "s".into(),
            data: "d".into(),
            schema: json!({"type": "object"}),
        }
    }

    #[test]
    fn requests_have_the_documented_shape() {
        let c = anthropic(&ai(Provider::Anthropic, None), "k", &prompt());
        assert_eq!(c.body["model"], ANTHROPIC_MODEL);
        assert_eq!(c.body["output_config"]["format"]["type"], "json_schema");
        assert_eq!(c.body["fallbacks"], "default");
        assert!(anthropic(&ai(Provider::Anthropic, Some("claude-haiku-5-5")), "k", &prompt()).body["fallbacks"].is_null());
        let c = compatible(&ai(Provider::OpenaiCompatible, Some("m")), None, &prompt()).unwrap();
        assert_eq!(c.url, "http://127.0.0.1:11434/v1/chat/completions");
        assert!(c.headers.is_empty());
    }

    #[test]
    fn refusals_and_cut_answers_are_errors() {
        let a = Provider::Anthropic;
        assert!(answer(a, &json!({"stop_reason": "refusal", "content": []})).is_err());
        assert!(answer(a, &json!({"stop_reason": "max_tokens", "content": [{"type": "text", "text": "{"}]})).is_err());
        let ok = json!({"stop_reason": "end_turn", "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "{}"}]});
        assert_eq!(answer(a, &ok).unwrap(), "{}");
        let o = Provider::OpenaiCompatible;
        assert!(answer(o, &json!({"choices": [{"finish_reason": "length", "message": {"content": "{"}}]})).is_err());
        assert!(answer(o, &json!({"choices": [{"message": {"content": null}}]})).is_err());
    }
}
