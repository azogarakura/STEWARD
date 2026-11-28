import requests
import time
import json
import re
from datetime import datetime

# ── OpenAI-compatible chat completion payload helpers ──────────────────────

def _build_system_prompt() -> str:
    """Return a short neutral system prompt for the intelligence probe."""
    return (
        "You are a concise reasoning assistant. "
        "Answer the user request in exactly one word if possible. "
        "Do not add explanations, examples, or formatting."
    )


def _build_phone_number_prompt() -> str:
    """
    A deterministic logic puzzle that tests multi-step reasoning.
    Prompt: "Format the following phone number as: (XXX) XXX-XXXX.
              The digits are 5551234567.
              Output ONLY the formatted number."
    Expected: "(555) 123-4567"
    """
    return (
        "Format the following phone number as: (XXX) XXX-XXXX.\n"
        "The digits are 5551234567.\n\n"
        "Output ONLY the formatted number."
    )


def normalize_chat_endpoint(base_url: str) -> str:
    """Normalize base URL to point directly to /chat/completions."""
    url = base_url.rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    if url.endswith("/v1") or "/v1" in url or "/openai" in url:
        return f"{url}/chat/completions"
    return f"{url}/v1/chat/completions"


def _build_tool_call_probe(model_name: str = "default") -> tuple[str, dict]:
    """
    A minimal tool definition that the provider should acknowledge
    by emitting a tool-call JSON block.
    Returns (system_prompt, payload_dict).
    """
    system_prompt = (
        "You are a helpful assistant. If the user asks a question, "
        "you may use the available tools to answer accurately."
    )
    tools = [
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Get the current weather for a city",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "city": {"type": "string", "description": "City name"},
                    },
                    "required": ["city"],
                },
            },
        }
    ]
    payload = {
        "model": model_name or "default",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": "What is the weather in Paris?"},
        ],
        "tools": tools,
        "tool_choice": "auto",
    }
    return system_prompt, payload


class ValidationResult:
    """Holds the benchmark results for one provider."""
    def __init__(self, provider: str):
        self.provider = provider
        self.speed_ms = None
        self.intel_tier = None
        self.supports_tools = None
        self.status = "unknown"
        self.error = None
        self.elapsed_ms = None
        self.ttft_ms = None
        self.ttft_fallback = False
        self.success = False

    def model_dump(self) -> dict:
        return {
            "provider": self.provider,
            "speed_ms": self.speed_ms,
            "intel_tier": self.intel_tier,
            "supports_tools": self.supports_tools,
            "status": self.status,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "ttft_ms": self.ttft_ms,
            "ttft_fallback": self.ttft_fallback,
            "success": self.success,
        }


# ── Health check (speed) ──────────────────────────────────────────────────

HEALTH_MAX_CHUNKS = 256
HEALTH_MAX_BYTES = 1024 * 1024
HEALTH_MAX_WALL_SECONDS = 30.0
HEALTH_MAX_TTFT_SECONDS = 15.0


def _clock():
    return time.perf_counter()


def _sse_content(chunk):
    """Return non-empty assistant content from one SSE data chunk."""
    try:
        data = json.loads(chunk)
        delta = data["choices"][0]["delta"]
        content = delta.get("content")
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    if not isinstance(content, str) or not content:
        return None
    return content


def _streaming_health_check(url, payload, headers, timeout, result, started):
    """Measure TTFT from a bounded SSE probe; return False when unsupported."""
    try:
        resp = requests.post(
            url, json=payload, headers=headers, timeout=timeout, stream=True
        )
    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
        raise
    except Exception as exc:
        result.status = "error"
        result.error = str(exc)
        return False
    if resp.status_code == 401:
        result.status = "invalid_key"
        result.error = f"HTTP 401 - Invalid API key for {result.provider}"
        return True
    if resp.status_code == 429:
        result.status = "rate_limited"
        result.error = f"HTTP 429 - Rate limited for {result.provider}"
        result.speed_ms = int((time.perf_counter() - started) * 1000)
        return True
    if not (200 <= resp.status_code < 300):
        return False
    content_type = str(resp.headers.get("content-type", "")).lower()
    if "text/event-stream" not in content_type:
        return False
    chunks = 0
    total_bytes = 0
    try:
        for chunk in resp.iter_lines(chunk_size=1, decode_unicode=True):
            if chunk is None:
                continue
            chunks += 1
            raw = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
            total_bytes += len(raw)
            if chunks > HEALTH_MAX_CHUNKS:
                result.status = "error"
                result.error = "Streaming health probe exceeded the chunk limit"
                return True
            if total_bytes > HEALTH_MAX_BYTES:
                result.status = "error"
                result.error = "Streaming health probe exceeded the byte limit"
                return True
            if _clock() - started > HEALTH_MAX_WALL_SECONDS:
                result.status = "error"
                result.error = "Streaming health probe exceeded the wall-clock limit"
                return True
            if not isinstance(chunk, str) or not chunk.startswith("data:"):
                continue
            payload_text = chunk[5:].strip()
            if not payload_text or payload_text == "[DONE]":
                continue
            if _sse_content(payload_text) is None:
                continue
            ttft = _clock() - started
            if ttft > HEALTH_MAX_TTFT_SECONDS:
                result.status = "error"
                result.error = "Streaming health probe exceeded the TTFT limit"
                return True
            if result.ttft_ms is None:
                result.ttft_ms = int(ttft * 1000)
        if result.ttft_ms is None:
            result.status = "error"
            result.error = "Streaming health probe returned no content"
            return True
    except requests.exceptions.Timeout:
        raise
    except Exception as exc:
        result.status = "error"
        result.error = str(exc)
        return True
    completed = _clock()
    result.elapsed_ms = int((completed - started) * 1000)
    result.speed_ms = result.elapsed_ms
    result.status = "healthy"
    result.success = True
    return True


def health_check(base_url: str, api_key: str, timeout: float = 15.0, model_name: str = "default") -> ValidationResult:
    """
    Send a minimal 'Say "OK"' payload and measure total elapsed request time.
    Returns a ValidationResult with speed_ms and elapsed_ms set on success.
    """
    result = ValidationResult(base_url)
    url = normalize_chat_endpoint(base_url)

    payload = {
        "model": model_name or "default",
        "messages": [{"role": "user", "content": "Say 'OK' and nothing else."}],
        "temperature": 0.0,
        "max_tokens": 5,
    }
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    start = _clock()
    try:
        if _streaming_health_check(url, payload, headers, timeout, result, start):
            return result
        result.ttft_fallback = True
        resp = requests.post(url, json=payload, headers=headers, timeout=timeout)
        completed = time.perf_counter()
        elapsed = int((completed - start) * 1000)

        if resp.status_code == 401:
            result.status = "invalid_key"
            result.error = f"HTTP 401 - Invalid API key for {base_url}"
            return result
        if resp.status_code == 429:
            result.status = "rate_limited"
            result.error = f"HTTP 429 - Rate limited for {base_url}"
            result.speed_ms = int(elapsed)
            return result
        if not (200 <= resp.status_code < 300):
            result.status = "error"
            error_detail = (resp.text or "").strip()[:300]
            result.error = f"HTTP {resp.status_code} - {error_detail}"
            return result

        try:
            data = resp.json()
        except ValueError:
            data = {"raw": resp.text[:200]}

        result.speed_ms = elapsed
        result.elapsed_ms = elapsed
        result.status = "healthy"
        result.success = True
        return result

    except requests.exceptions.Timeout:
        result.status = "timeout"
        result.error = f"Request to {base_url} timed out after {timeout}s"
        return result
    except requests.exceptions.ConnectionError as e:
        result.status = "connection_error"
        result.error = f"Cannot connect to {base_url} - {e}"
        return result
    except Exception as e:
        result.status = "error"
        result.error = str(e)
        return result


# ── Intelligence probe (tiering) ──────────────────────────────────────────

def intelligence_probe(base_url: str, api_key: str, timeout: float = 15.0, model_name: str = "default") -> ValidationResult:
    """
    Send a standardized logic puzzle and parse the answer.
    Correct "(555) 123-4567"   -> Tier 1: Genius
    Partial match            -> Tier 2: Standard
    Gibberish                -> Tier 3: Fast
    Falls back to the speed probe result if the puzzle fails.
    """
    result = health_check(base_url, api_key, timeout=timeout, model_name=model_name)
    if not result.success:
        return result

    url = normalize_chat_endpoint(base_url)
    system_prompt = _build_system_prompt()
    prompt = _build_phone_number_prompt()

    payload = {
        "model": model_name or "default",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.0,
        "max_tokens": 10,
    }
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=timeout)
        if resp.status_code == 401:
            result.status = "invalid_key"
            result.error = f"HTTP 401 - Invalid API key for {base_url}"
            return result
        if resp.status_code == 429:
            result.status = "rate_limited"
            result.error = f"HTTP 429 - Rate limited for {base_url}"
            return result
        if not (200 <= resp.status_code < 300):
            result.status = "error"
            result.error = f"HTTP {resp.status_code} - {(resp.text or '').strip()[:200]}"
            return result

        data = resp.json()
        content = ""
        for choice in data.get("choices", []):
            if "message" in choice and "content" in choice["message"]:
                content += choice["message"]["content"] or ""

        match = re.search(r"\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}", content)
        clean = content.strip().replace("\n", " ").replace("  ", " ")

        if match and match.group(0) == "(555) 123-4567":
            result.intel_tier = "Tier 1: Genius"
        elif match:
            result.intel_tier = "Tier 2: Standard"
        else:
            result.intel_tier = "Tier 3: Fast"

        result.status = "healthy"
        result.success = True
        return result

    except Exception as e:
        result.error = f"Intelligence probe error: {e}"
        return result


# ── Tool Calling Check (function calling support) ─────────────────────────

def tool_calling_check(base_url: str, api_key: str, timeout: float = 15.0, model_name: str = "default") -> ValidationResult:
    """
    Send a dummy tools array with a get_weather function. If the provider
    returns a valid tool-call JSON block in the response, supports_tools = True.
    """
    result = health_check(base_url, api_key, timeout=timeout, model_name=model_name)
    if not result.success:
        return result

    url = normalize_chat_endpoint(base_url)
    system_prompt, payload = _build_tool_call_probe(model_name=model_name)

    try:
        resp = requests.post(
            url,
            json=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
            timeout=timeout,
        )
        if resp.status_code == 401:
            result.status = "invalid_key"
            result.error = f"HTTP 401 - Invalid API key for {base_url}"
            return result
        if resp.status_code == 429:
            result.status = "rate_limited"
            result.error = f"HTTP 429 - Rate limited for {base_url}"
            return result
        if not (200 <= resp.status_code < 300):
            result.supports_tools = False
            return result

        data = resp.json()
        tool_calls = 0
        for choice in data.get("choices", []):
            message = choice.get("message", {})
            if "tool_calls" in message and message["tool_calls"]:
                tool_calls = len(message["tool_calls"])

        result.supports_tools = tool_calls > 0
        result.status = "healthy"
        result.success = True
        return result

    except Exception as e:
        result.error = f"Tool-call probe error: {e}"
        result.supports_tools = False
        return result


# ── Full validation pipeline ─────────────────────────────────────────────

def validate_provider(
    name: str,
    base_url: str,
    api_key: str,
    model_name: str = "default",
) -> ValidationResult:
    """
    Run health check, intelligence probe, and tool-calling check in sequence.
    Returns a ValidationResult whose fields can be written back to the DB.
    """
    result = ValidationResult(name)

    # 1. Total request elapsed time
    speed = health_check(base_url, api_key, model_name=model_name)
    result.speed_ms = speed.speed_ms
    result.elapsed_ms = speed.elapsed_ms
    result.ttft_ms = speed.ttft_ms
    result.ttft_fallback = speed.ttft_fallback
    if not speed.success:
        result.status = speed.status
        result.error = speed.error
        return result

    # 2. Intelligence
    intel = intelligence_probe(base_url, api_key, model_name=model_name)
    if intel.success:
        result.intel_tier = intel.intel_tier
    elif intel.status in ("invalid_key", "rate_limited"):
        result.status = intel.status
        result.error = intel.error
        return result

    # 3. Tools
    tools = tool_calling_check(base_url, api_key, model_name=model_name)
    result.supports_tools = bool(tools.supports_tools) if tools.success else False

    result.status = "healthy"
    result.success = True
    return result
