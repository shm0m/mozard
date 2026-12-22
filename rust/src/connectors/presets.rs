use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use super::rag::{HttpRag, HttpRagOptions};
use super::{RAG_CONNECTORS, unknown_connector};
use crate::config::{ApiTargetConfig, parse_section};
use crate::error::{Error, Result};

fn default_max_tokens() -> u32 {
    512
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetOptions {
    model: String,
    system_prompt: Option<String>,
    #[serde(default = "default_max_tokens")]
    max_tokens: u32,
}

impl PresetOptions {
    fn messages(&self) -> Vec<Value> {
        let system = self
            .system_prompt
            .iter()
            .map(|prompt| json!({"role": "system", "content": prompt}));
        system.chain([json!({"role": "user", "content": "{prompt}"})]).collect()
    }

    fn openai(&self) -> (String, Value, &'static str) {
        let template = json!({
            "model": self.model,
            "temperature": 0,
            "max_tokens": self.max_tokens,
            "messages": self.messages(),
        });
        ("/chat/completions".to_owned(), template, "choices.0.message.content")
    }

    fn anthropic(&self) -> (String, Value, &'static str) {
        let mut template = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "user", "content": "{prompt}"}],
        });
        if let Some(prompt) = &self.system_prompt {
            template["system"] = prompt.as_str().into();
        }
        ("/v1/messages".to_owned(), template, "content")
    }

    fn gemini(&self) -> (String, Value, &'static str) {
        let mut template = json!({
            "contents": [{"role": "user", "parts": [{"text": "{prompt}"}]}],
            "generationConfig": {"temperature": 0, "maxOutputTokens": self.max_tokens},
        });
        if let Some(prompt) = &self.system_prompt {
            template["systemInstruction"] = json!({"parts": [{"text": prompt}]});
        }
        (
            format!("/v1beta/models/{}:generateContent", self.model),
            template,
            "candidates.0.content.parts",
        )
    }

    fn ollama(&self) -> (String, Value, &'static str) {
        let template = json!({
            "model": self.model,
            "stream": false,
            "options": {"temperature": 0, "num_predict": self.max_tokens},
            "messages": self.messages(),
        });
        ("/api/chat".to_owned(), template, "message.content")
    }
}

pub fn create_rag(config: &ApiTargetConfig) -> Result<HttpRag> {
    let raw = Value::Object(config.options.clone());
    let label = format!("options for connector {:?}", config.connector);
    if config.connector == "http" {
        return HttpRag::new(config.clone(), parse_section(raw, &label)?);
    }
    let Some((name, _)) = RAG_CONNECTORS.iter().find(|(name, _)| *name == config.connector) else {
        return Err(unknown_connector(&config.connector, "RAG", &RAG_CONNECTORS));
    };
    let preset: PresetOptions = parse_section(raw, &label)?;
    if !(1..=200).contains(&preset.model.chars().count()) || !(1..=32_000).contains(&preset.max_tokens) {
        return Err(Error::configuration(format!(
            "invalid {label}: model takes 1 to 200 characters and max_tokens 1 to 32000"
        )));
    }
    let mut configured = config.clone();
    let (provider, (path, request_template, response_path)) = match *name {
        "anthropic" => {
            let version = BTreeMap::from([("anthropic-version".to_owned(), "2023-06-01".to_owned())]);
            configured.headers = version.into_iter().chain(configured.headers).collect();
            ("anthropic", preset.anthropic())
        }
        "gemini" => ("google-gemini", preset.gemini()),
        "ollama" => ("ollama", preset.ollama()),
        name => (name, preset.openai()),
    };
    let options = HttpRagOptions {
        path,
        request_template,
        response_path: response_path.to_owned(),
        provider: provider.to_owned(),
        model: Some(preset.model),
        known_system_prompt: preset.system_prompt,
        ..HttpRagOptions::default()
    };
    HttpRag::new(configured, options)
}
