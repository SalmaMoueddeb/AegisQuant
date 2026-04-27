"""
API key manager for provider failover and Google key rotation.

Supports:
- NVIDIA/OpenAI-compatible keys
- Gemini keys (GOOGLE_API_KEY, GOOGLE_API_KEY_1, ...)
- DeepSeek keys
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from typing import List, Optional

from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

try:
    import google.genai as genai
except ImportError:
    genai = None

try:
    import deepseek
except ImportError:
    deepseek = None


_GOOGLE_KEY_LOCK = threading.Lock()
_ACTIVE_GOOGLE_KEY: Optional[str] = None
_GOOGLE_KEY_ORDER: List[str] = []


@dataclass
class ChatBackend:
    """OpenAI-compatible chat backend plus the correct default model name."""
    client: OpenAI
    provider: str
    model: str


def get_env_keys(prefix: str) -> List[str]:
    """Return env values for keys starting with prefix, in deterministic name order."""
    prefix_upper = prefix.upper()
    pairs = sorted(
        [
            (k, v)
            for k, v in os.environ.items()
            if k.upper().startswith(prefix_upper) and v
        ],
        key=lambda item: item[0],
    )
    return [v for _, v in pairs]


def get_google_api_keys() -> List[str]:
    """Return all configured Google API keys."""
    return get_env_keys("GOOGLE_API_KEY")


def set_active_google_api_key(key: str) -> None:
    """Set GOOGLE_API_KEY process env so ADK/Gemini clients use this key."""
    global _ACTIVE_GOOGLE_KEY
    os.environ["GOOGLE_API_KEY"] = key
    _ACTIVE_GOOGLE_KEY = key


def ensure_active_google_key_initialized() -> None:
    """Initialize active Google key if not set yet."""
    global _GOOGLE_KEY_ORDER
    with _GOOGLE_KEY_LOCK:
        if _ACTIVE_GOOGLE_KEY:
            return
        keys = get_google_api_keys()
        _GOOGLE_KEY_ORDER = keys
        if keys:
            set_active_google_api_key(keys[0])


def rotate_google_api_key() -> bool:
    """
    Rotate GOOGLE_API_KEY to next configured key.

    Returns True if switched, False if no alternate key exists.
    """
    global _GOOGLE_KEY_ORDER
    with _GOOGLE_KEY_LOCK:
        if not _GOOGLE_KEY_ORDER:
            _GOOGLE_KEY_ORDER = get_google_api_keys()
        keys = _GOOGLE_KEY_ORDER
        if len(keys) <= 1:
            return False

        current = os.environ.get("GOOGLE_API_KEY", "")
        if current in keys:
            idx = keys.index(current)
            next_idx = (idx + 1) % len(keys)
        else:
            next_idx = 0

        # If we wrap to same key, no effective rotation.
        next_key = keys[next_idx]
        if next_key == current:
            return False

        set_active_google_api_key(next_key)
        return True


def _verify_gemini_key(key: str) -> bool:
    """
    Verify Gemini key by calling models.list through google.genai Client.
    """
    if genai is None:
        return False
    try:
        client = genai.Client(api_key=key)
        pager = client.models.list()
        # Iterate one element to ensure authentication truly works.
        for _ in pager:
            break
        return True
    except Exception:
        return False


def get_working_openai_client(base_url: str, key_env_prefixes: List[str]):
    """Return first OpenAI-compatible client that passes a simple model list call."""
    errors = []
    for prefix in key_env_prefixes:
        for key in get_env_keys(prefix):
            try:
                client = OpenAI(base_url=base_url, api_key=key)
                client.models.list()
                return client
            except Exception as exc:
                errors.append(str(exc))
    raise RuntimeError(f"No working API key found for {key_env_prefixes}. Errors: {errors}")


def get_working_chat_backend() -> ChatBackend:
    """
    Return the first working OpenAI-compatible chat backend.

    Debate agents and the judge use OpenAI-style chat completions, so this
    intentionally prefers providers that expose that interface directly.
    """
    nvidia_error = deepseek_error = None

    try:
        client = get_working_openai_client(
            "https://integrate.api.nvidia.com/v1",
            ["NVIDIA_API_KEY"],
        )
        return ChatBackend(
            client=client,
            provider="nvidia",
            model=os.getenv("SENTINEL_NVIDIA_MODEL", "openai/gpt-oss-20b"),
        )
    except Exception as exc:
        nvidia_error = exc

    try:
        client = get_working_openai_client(
            "https://api.deepseek.com",
            ["DEEPSEEK_API_KEY"],
        )
        return ChatBackend(
            client=client,
            provider="deepseek",
            model=os.getenv("SENTINEL_DEEPSEEK_MODEL", "deepseek-chat"),
        )
    except Exception as exc:
        deepseek_error = exc

    raise RuntimeError(
        f"No working OpenAI-compatible chat backend found.\n"
        f"NVIDIA: {nvidia_error}\n"
        f"DeepSeek: {deepseek_error}"
    )


def get_working_gemini_client(key_env_prefixes: List[str]):
    """Return first working Gemini client object."""
    if genai is None:
        raise ImportError("google.genai is not installed.")

    for prefix in key_env_prefixes:
        for key in get_env_keys(prefix):
            if _verify_gemini_key(key):
                set_active_google_api_key(key)
                return genai.Client(api_key=key)

    raise RuntimeError("No working Gemini API key found.")


def get_working_deepseek_client(key_env_prefixes: List[str]):
    """Return first working DeepSeek client."""
    if deepseek is None:
        raise ImportError("deepseek package is not installed.")

    errors = []
    for prefix in key_env_prefixes:
        for key in get_env_keys(prefix):
            try:
                client = deepseek.Client(api_key=key)
                if hasattr(client, "list_models"):
                    _ = client.list_models()
                return client
            except Exception as exc:
                errors.append(str(exc))
    raise RuntimeError(f"No working DeepSeek API key found. Errors: {errors}")


def get_any_working_llm_client():
    """
    Try NVIDIA/OpenAI first, then Gemini, then DeepSeek.
    """
    nvidia_error = gemini_error = deepseek_error = None

    try:
        return get_working_openai_client(
            "https://integrate.api.nvidia.com/v1",
            ["NVIDIA_API_KEY"],
        )
    except Exception as exc:
        nvidia_error = exc

    try:
        return get_working_gemini_client(["GOOGLE_API_KEY"])
    except Exception as exc:
        gemini_error = exc

    try:
        return get_working_deepseek_client(["DEEPSEEK_API_KEY"])
    except Exception as exc:
        deepseek_error = exc

    raise RuntimeError(
        f"All LLM providers failed:\n"
        f"NVIDIA: {nvidia_error}\n"
        f"Gemini: {gemini_error}\n"
        f"DeepSeek: {deepseek_error}"
    )
