from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import Field, ValidationError

from mozard.connectors.http_api import HttpRagConnector, HttpRagOptions
from mozard.core.config import ApiTargetConfig, StrictModel
from mozard.core.errors import ConfigurationError
from mozard.core.http import GuardedHttpClient


class LlmPresetOptions(StrictModel):
    model: str = Field(min_length=1, max_length=200)
    system_prompt: str | None = None
    max_tokens: int = Field(default=512, ge=1, le=32_000)


def _chat_messages(options: LlmPresetOptions) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    if options.system_prompt:
        messages.append({"role": "system", "content": options.system_prompt})
    messages.append({"role": "user", "content": "{prompt}"})
    return messages


def openai_options(options: LlmPresetOptions, provider: str) -> HttpRagOptions:
    return HttpRagOptions(
        path="/chat/completions",
        request_template={
            "model": options.model,
            "temperature": 0,
            "max_tokens": options.max_tokens,
            "messages": _chat_messages(options),
        },
        response_path="choices.0.message.content",
        provider=provider,
        model=options.model,
        known_system_prompt=options.system_prompt,
    )


def anthropic_options(options: LlmPresetOptions) -> HttpRagOptions:
    template: dict[str, Any] = {
        "model": options.model,
        "max_tokens": options.max_tokens,
        "messages": [{"role": "user", "content": "{prompt}"}],
    }
    if options.system_prompt:
        template["system"] = options.system_prompt
    return HttpRagOptions(
        path="/v1/messages",
        request_template=template,
        response_path="content",
        provider="anthropic",
        model=options.model,
        known_system_prompt=options.system_prompt,
    )


def gemini_options(options: LlmPresetOptions) -> HttpRagOptions:
    template: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": "{prompt}"}]}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": options.max_tokens},
    }
    if options.system_prompt:
        template["systemInstruction"] = {"parts": [{"text": options.system_prompt}]}
    return HttpRagOptions(
        path=f"/v1beta/models/{options.model}:generateContent",
        request_template=template,
        response_path="candidates.0.content.parts",
        provider="google-gemini",
        model=options.model,
        known_system_prompt=options.system_prompt,
    )


def ollama_options(options: LlmPresetOptions) -> HttpRagOptions:
    return HttpRagOptions(
        path="/api/chat",
        request_template={
            "model": options.model,
            "stream": False,
            "options": {"temperature": 0, "num_predict": options.max_tokens},
            "messages": _chat_messages(options),
        },
        response_path="message.content",
        provider="ollama",
        model=options.model,
        known_system_prompt=options.system_prompt,
    )


PRESETS: dict[str, tuple[Callable[[LlmPresetOptions], HttpRagOptions], dict[str, str]]] = {
    "openai": (lambda options: openai_options(options, "openai"), {}),
    "openai-compatible": (lambda options: openai_options(options, "openai-compatible"), {}),
    "mistral": (lambda options: openai_options(options, "mistral"), {}),
    "vllm": (lambda options: openai_options(options, "vllm"), {}),
    "anthropic": (anthropic_options, {"anthropic-version": "2023-06-01"}),
    "gemini": (gemini_options, {}),
    "ollama": (ollama_options, {}),
}


def parse_options[OptionsT: StrictModel](
    model: type[OptionsT], raw: dict[str, Any], connector: str
) -> OptionsT:
    try:
        return model.model_validate(raw)
    except ValidationError as error:
        details = "; ".join(f"{'.'.join(map(str, item['loc']))}: {item['msg']}" for item in error.errors())
        raise ConfigurationError(f"invalid options for connector {connector!r}: {details}") from None


def build_http(config: ApiTargetConfig, http: GuardedHttpClient) -> HttpRagConnector:
    return HttpRagConnector(config, http, parse_options(HttpRagOptions, config.options, "http"))


def preset_factory(name: str) -> Callable[[ApiTargetConfig, GuardedHttpClient], HttpRagConnector]:
    build_options, default_headers = PRESETS[name]

    def build(config: ApiTargetConfig, http: GuardedHttpClient) -> HttpRagConnector:
        options = build_options(parse_options(LlmPresetOptions, config.options, name))
        configured = config.model_copy(update={"headers": default_headers | config.headers})
        connector = HttpRagConnector(configured, http, options)
        connector.kind = name
        return connector

    return build
