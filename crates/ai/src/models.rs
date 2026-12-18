//! Fetch the provider's catalog rather than guessing model names.
use anyhow::{Context, Result, ensure};
use outweir_policy::{Ai, Provider};
use serde_json::Value;
use std::time::Duration;

/// Reads model metadata only. Credentials stay on the configured origin; redirects are refused.
pub fn models(ai: &Ai, key: Option<&str>) -> Result<Vec<String>> {
    let base = ai.url.as_deref().context("Choose an API endpoint first")?.trim_end_matches('/');
    let endpoint = if ai.provider == Provider::Anthropic {
        format!("{}/models?limit=1000", base.strip_suffix("/messages").unwrap_or(base))
    } else {
        format!("{base}/models")
    };
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(12)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut request = agent.get(&endpoint);
    match ai.provider {
        Provider::Anthropic => {
            request = request
                .header("x-api-key", key.context("Choose an API key file first")?)
                .header("anthropic-version", "2026-10-21");
        }
        Provider::OpenaiCompatible => {
            if let Some(key) = key {
                request = request.header("Authorization", format!("Bearer {key}"));
            }
        }
    }
    let mut response = request.call().context("Cannot reach the model catalog")?;
    ensure!(
        response.status().is_success(),
        "Model catalog returned {}. Check the endpoint and API key file.",
        response.status()
    );
    let value: Value = response.body_mut().with_config().limit(2 << 20).read_json()?;
    model_ids(&value)
}

fn model_ids(value: &Value) -> Result<Vec<String>> {
    let data = value["data"].as_array().context("This endpoint did not return a model catalog")?;
    let mut models: Vec<String> = data
        .iter()
        .filter_map(|item| item["id"].as_str())
        .filter(|id| !id.is_empty() && id.len() <= 200 && id.chars().all(|c| !c.is_whitespace() && !c.is_control()))
        .take(2000)
        .map(str::to_string)
        .collect();
    models.sort();
    models.dedup();
    ensure!(
        !models.is_empty(),
        "No models are available from this endpoint. Start a local model or check your account access."
    );
    Ok(models)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn catalog_is_sorted_deduplicated_and_requires_real_model_ids() {
        assert_eq!(
            model_ids(&json!({"data":[{"id":"z-model"},{"id":"a-model"},{"id":"z-model"},{"id":""},{"id":"bad\nmodel"},{}]})).unwrap(),
            ["a-model", "z-model"]
        );
        assert!(model_ids(&json!({"data":[]})).is_err());
        assert!(model_ids(&json!({"error":"not a catalog"})).is_err());
    }
}
