"""Provider-agnostic LLM calls (Anthropic or OpenAI) with rate-limit
retry + pydantic schema validation.

Provider selection: config key `llm_provider` = "anthropic" (default)
or "openai". Keys live in the OS credential store via appconfig secrets:
`anthropic_api_key` / `openai_api_key`.
"""
from __future__ import annotations
import json
import time
from typing import Any, Optional, Tuple, Type
from pydantic import BaseModel, ValidationError

from timescribe import appconfig


# --- AI health: last-known provider status, surfaced in Settings so a low
# credit balance / billing failure is visible instead of silently failing.
# (Anthropic/OpenAI don't expose a live balance to an API key, so we report
# the last call's outcome and flag the specific "out of credit" error.) ---
_ai_health = {"ok": True, "error": None, "provider": None, "billing": False,
              "at": None}


def ai_health() -> dict:
    return dict(_ai_health)


def _is_billing_error(msg: str) -> bool:
    m = (msg or "").lower()
    return any(s in m for s in (
        "credit balance is too low", "insufficient", "billing", "quota",
        "payment", "current quota", "402"))


def _mark_ai_ok(provider: str) -> None:
    _ai_health.update(ok=True, error=None, provider=provider, billing=False,
                      at=time.time())


def _mark_ai_error(provider: str, exc: Exception) -> None:
    _ai_health.update(ok=False, error=str(exc)[:300], provider=provider,
                      billing=_is_billing_error(str(exc)), at=time.time())


def _resolve(model: Optional[str]) -> Tuple[str, str]:
    """Return (provider, model) honoring config + per-call override.
    'halo_org' resolves to its underlying provider (the org key's provider)."""
    cfg = appconfig.load()
    provider = (cfg.get("llm_provider") or "anthropic").lower()
    if provider == "halo_org":
        provider = (cfg.get("org_ai_provider") or "openai").lower()
        default = cfg.get("org_ai_model_default", "gpt-4o-mini")
        return (provider, model or default)
    if provider == "openai":
        m = model or cfg.get("openai_model_default", "gpt-4o-mini")
    else:
        provider = "anthropic"
        m = model or cfg.get("anthropic_model_default", "claude-haiku-4-5")
    return provider, m


def _api_key_for(provider: str) -> Optional[str]:
    """The key to use for a provider. In org mode, the shared org key
    (fetched from Halo, cached in the credential store) takes precedence."""
    cfg = appconfig.load()
    if (cfg.get("llm_provider") or "").lower() == "halo_org":
        org = appconfig.get_secret("org_ai_key")
        if org:
            return org
    return appconfig.get_secret(f"{provider}_api_key")


def _meter(provider: str, model: str, usage, in_key: str, out_key: str) -> None:
    """Price this call from the provider's own token counts and append it to
    the local spend ledger (never raises)."""
    try:
        from timescribe import aicost
        i = int(getattr(usage, in_key, 0) or 0)
        o = int(getattr(usage, out_key, 0) or 0)
        c = aicost.record(provider, model, i, o)
        print(f"[llm] {provider}/{model}: {i} in + {o} out tokens = ${c:.4f}")
    except Exception as exc:
        print(f"[llm] metering skipped: {exc}")


class Truncated(RuntimeError):
    """The model stopped because it hit the output limit: the answer is cut
    off mid-way and can never parse. Asking it to 'fix the JSON' at the same
    limit just pays for the same cut-off again."""


# Largest answer we will ask for when an answer is cut off.
OUTPUT_CEILING = {"anthropic": 32000, "openai": 16000}


def _call_anthropic(system_prompt, messages, model, temperature, max_tokens) -> str:
    from anthropic import Anthropic
    key = _api_key_for("anthropic")
    if not key:
        raise RuntimeError("No Anthropic API key available (personal or org).")
    client = Anthropic(api_key=key, timeout=900.0)
    # Streamed: a long answer (a whole busy day) can take minutes, and the
    # SDK refuses large non-streamed requests.
    with client.messages.stream(
        model=model, max_tokens=max_tokens, temperature=temperature,
        system=system_prompt, messages=messages,
    ) as stream:
        resp = stream.get_final_message()
    _meter("anthropic", model, getattr(resp, "usage", None), "input_tokens", "output_tokens")
    text = "".join(getattr(b, "text", "") for b in (resp.content or []) if getattr(b, "type", "text") == "text")
    if getattr(resp, "stop_reason", "") == "max_tokens":
        raise Truncated(max_tokens)
    return text


def _call_openai(system_prompt, messages, model, temperature, max_tokens) -> str:
    try:
        from openai import OpenAI
    except ImportError:
        raise RuntimeError("openai package not installed. Run: pip install openai")
    key = _api_key_for("openai")
    if not key:
        raise RuntimeError("No OpenAI API key available (personal or org).")
    client = OpenAI(api_key=key)
    oai_messages = [{"role": "system", "content": system_prompt}] + messages
    resp = client.chat.completions.create(
        model=model, max_tokens=max_tokens, temperature=temperature,
        messages=oai_messages,
    )
    _meter("openai", model, getattr(resp, "usage", None), "prompt_tokens", "completion_tokens")
    if getattr(resp.choices[0], "finish_reason", "") == "length":
        raise Truncated(max_tokens)
    return resp.choices[0].message.content or ""


def _strip_fences(text: str) -> str:
    """Return just the JSON payload from a model response. Models sometimes
    wrap JSON in ```json ... ``` fences or add a line of prose despite
    instructions, so: strip a fenced block, then fall back to the outermost
    {...} / [...] span. Robust to trailing prose after the closing fence."""
    t = (text or "").strip()
    # 1) Remove a leading ```lang line and the matching trailing ``` fence.
    if t.startswith("```"):
        nl = t.find("\n")
        t = t[nl + 1:] if nl != -1 else t[3:]
        end = t.rfind("```")
        if end != -1:
            t = t[:end]
        t = t.strip()
    # 2) If prose remains around it, carve out the outermost JSON object/array.
    if t and t[0] not in "{[":
        starts = [i for i in (t.find("{"), t.find("[")) if i != -1]
        if starts:
            t = t[min(starts):]
    if t and t[-1] not in "}]":
        ends = [i for i in (t.rfind("}"), t.rfind("]")) if i != -1]
        if ends:
            t = t[:max(ends) + 1]
    return t.strip()


def generate(*, system_prompt: str, user_prompt: str,
             model: Optional[str] = None, temperature: float = 0.3,
             max_tokens: int = 4096, schema: Optional[Type[BaseModel]] = None,
             retries: int = 2) -> Any:
    provider, model = _resolve(model)
    call = _call_openai if provider == "openai" else _call_anthropic
    messages = [{"role": "user", "content": user_prompt}]

    last_exc = None
    ceiling = max(max_tokens, OUTPUT_CEILING.get(provider, 16000))
    attempt = -1
    while attempt < retries:
        attempt += 1
        try:
            try:
                text = call(system_prompt, messages, model, temperature, max_tokens)
            except Truncated:
                if max_tokens >= ceiling:
                    _mark_ai_ok(provider)
                    raise RuntimeError(
                        f"The AI's answer was cut off at the largest size ({ceiling} tokens). "
                        "This day has too much activity to process in one go.")
                print(f"[llm] answer cut off at {max_tokens} tokens; asking again with room for {min(max_tokens * 2, ceiling)}")
                max_tokens = min(max_tokens * 2, ceiling)
                messages = [{"role": "user", "content": user_prompt}]
                attempt -= 1                      # a bigger limit is not a failed attempt
                continue
            _mark_ai_ok(provider)
            if schema is None:
                return text
            try:
                return schema.model_validate_json(_strip_fences(text))
            except (json.JSONDecodeError, ValidationError) as ve:
                if attempt < retries:
                    messages.append({"role": "assistant", "content": text})
                    messages.append({"role": "user", "content":
                        f"That failed schema validation: {ve}. Reply with valid "
                        f"JSON only, no preamble."})
                    continue
                raise RuntimeError(f"Schema validation failed after retries: {ve}")
        except RuntimeError as exc:
            if "cut off at the largest size" in str(exc):
                raise
            last_exc = exc
            msg = str(exc).lower()
            if attempt < retries:
                time.sleep(2)
                continue
            break
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            if ("rate_limit" in msg or "429" in msg) and attempt < retries:
                print(f"[llm] {provider} rate limited; waiting 30s...")
                time.sleep(30)
                continue
            if attempt < retries:
                time.sleep(2)
                continue
            break
    _mark_ai_error(provider, last_exc)
    raise RuntimeError(f"{provider} call failed: {last_exc!r}")
