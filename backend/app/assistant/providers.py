"""Language model providers. All are optional and share one method, so a fine-tuned model is a configuration change.

none               no model; the evidence-based answer is used
openai_compatible  any /chat/completions server: Ollama, LM Studio, vLLM, llama.cpp or a hosted API
transformers       a local Hugging Face model, optionally with a PEFT/LoRA adapter (see ml_lab/)
"""
from __future__ import annotations

from functools import lru_cache
from typing import Protocol

import httpx

from app.config import Settings, get_settings


class ProviderError(RuntimeError):
    pass


class Provider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class OpenAICompatibleProvider:
    def __init__(self, s: Settings):
        self.s, self.name = s, f"openai_compatible:{s.llm_model}"

    def complete(self, system: str, user: str) -> str:
        headers = {"Authorization": f"Bearer {self.s.llm_api_key}"} if self.s.llm_api_key else {}
        body = {"model": self.s.llm_model, "temperature": 0,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        try:
            r = httpx.post(self.s.llm_base_url.rstrip("/") + "/chat/completions", json=body, headers=headers, timeout=self.s.llm_timeout_seconds)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"] or ""
        except httpx.HTTPStatusError as exc:
            raise ProviderError(f"the model server answered with status {exc.response.status_code}") from exc
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise ProviderError(f"the model server could not be used ({type(exc).__name__})") from exc


class TransformersProvider:
    def __init__(self, s: Settings):
        self.name = f"transformers:{s.llm_model}" + ("+adapter" if s.llm_adapter_path else "")
        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer
            self.torch = torch
            self.tokenizer = AutoTokenizer.from_pretrained(s.llm_model)
            self.model = AutoModelForCausalLM.from_pretrained(s.llm_model)
            if s.llm_adapter_path:
                from peft import PeftModel
                self.model = PeftModel.from_pretrained(self.model, s.llm_adapter_path)
            self.model.eval()
        except Exception as exc:  # missing package, missing files, not enough memory: all mean "not available"
            raise ProviderError(f"the local model could not be loaded ({type(exc).__name__}: {str(exc)[:160]})") from exc

    def complete(self, system: str, user: str) -> str:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        if self.tokenizer.chat_template:
            text = self.tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        else:
            text = f"{system}\n\n{user}\n\nJSON:"
        inputs = self.tokenizer(text, return_tensors="pt")
        try:
            with self.torch.no_grad():
                out = self.model.generate(**inputs, max_new_tokens=700, do_sample=False)
        except Exception as exc:
            raise ProviderError(f"the local model failed ({type(exc).__name__})") from exc
        return self.tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)


@lru_cache(maxsize=1)
def _transformers() -> TransformersProvider:
    return TransformersProvider(get_settings())


def get_provider() -> Provider | None:
    s = get_settings()
    if s.llm_provider == "none":
        return None
    if not s.llm_model:
        raise ProviderError("EVIDENTIA_LLM_MODEL is not set")
    if s.llm_provider == "openai_compatible":
        return OpenAICompatibleProvider(s)
    if s.llm_provider == "transformers":
        return _transformers()
    raise ProviderError(f"unknown provider '{s.llm_provider}'")
