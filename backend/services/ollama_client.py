"""
Thin client for a local Ollama server.

All settings come from environment variables (see .env.example) so the
model can be changed without touching code:

    OLLAMA_URL          default http://localhost:11434
    OLLAMA_MODEL        default llama3.2:3b
    OLLAMA_NUM_CTX      default 8192   (context window in tokens)
    OLLAMA_NUM_PREDICT  default 2048   (max tokens to generate)
    OLLAMA_TEMPERATURE  default 0.1    (low = factual, repeatable)
    OLLAMA_TIMEOUT      default 600    (seconds)
"""

import json
import os
import time
import urllib.error
import urllib.request

from dotenv import load_dotenv

load_dotenv()


class OllamaError(RuntimeError):
    """Raised when Ollama is unreachable or returns an unusable answer."""


def get_settings():
    return {
        "url": os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/"),
        "model": os.getenv("OLLAMA_MODEL", "llama3.2:3b"),
        "num_ctx": int(os.getenv("OLLAMA_NUM_CTX", "8192")),
        "num_predict": int(os.getenv("OLLAMA_NUM_PREDICT", "2048")),
        "temperature": float(os.getenv("OLLAMA_TEMPERATURE", "0.1")),
        "timeout": int(os.getenv("OLLAMA_TIMEOUT", "600")),
    }


def _request(path, payload=None, timeout=10):
    settings = get_settings()
    url = f"{settings['url']}{path}"

    data = None
    method = "GET"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        method = "POST"

    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise OllamaError(f"Ollama returned HTTP {error.code}: {body[:300]}") from error
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise OllamaError(
            f"Cannot reach Ollama at {settings['url']}. "
            "Is 'ollama serve' running?"
        ) from error
    except json.JSONDecodeError as error:
        raise OllamaError("Ollama returned invalid JSON.") from error


def health():
    """Report whether Ollama is running and the configured model is pulled."""
    settings = get_settings()
    result = {
        "online": False,
        "url": settings["url"],
        "model": settings["model"],
        "model_available": False,
        "installed_models": [],
        "num_ctx": settings["num_ctx"],
        "error": None,
    }

    try:
        tags = _request("/api/tags", timeout=3)
    except OllamaError as error:
        result["error"] = str(error)
        return result

    names = [model.get("name", "") for model in tags.get("models", [])]
    result["online"] = True
    result["installed_models"] = names

    wanted = settings["model"]
    result["model_available"] = any(
        name == wanted or name == f"{wanted}:latest" for name in names
    )
    if not result["model_available"]:
        result["error"] = f"Model '{wanted}' is not pulled. Run: ollama pull {wanted}"

    return result


def inline_schema_refs(schema):
    """
    Replace $ref/$defs in a JSON schema (as produced by Pydantic) with the
    referenced definitions, so the schema is flat for Ollama's `format`.
    """
    definitions = schema.get("$defs", {})

    def resolve(node):
        if isinstance(node, dict):
            if "$ref" in node:
                name = node["$ref"].split("/")[-1]
                return resolve(definitions[name])
            return {
                key: resolve(value)
                for key, value in node.items()
                if key not in ("$defs", "title")
            }
        if isinstance(node, list):
            return [resolve(item) for item in node]
        return node

    return resolve(schema)


def _chat_payload(messages, stream, num_predict=None, temperature=None):
    settings = get_settings()
    return {
        "model": settings["model"],
        "messages": messages,
        "stream": stream,
        "keep_alive": "10m",
        "options": {
            "temperature": settings["temperature"] if temperature is None else temperature,
            "num_ctx": settings["num_ctx"],
            "num_predict": num_predict or settings["num_predict"],
        },
    }


def chat_stream(messages, num_predict=1024, temperature=0.3):
    """
    Stream a free-text chat answer. Yields text chunks as the model writes.
    Raises OllamaError if Ollama cannot be reached.
    """
    settings = get_settings()
    payload = _chat_payload(messages, True, num_predict, temperature)

    request = urllib.request.Request(
        f"{settings['url']}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        response = urllib.request.urlopen(request, timeout=settings["timeout"])
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise OllamaError(f"Ollama returned HTTP {error.code}: {body[:300]}") from error
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise OllamaError(
            f"Cannot reach Ollama at {settings['url']}. Is 'ollama serve' running?"
        ) from error

    with response:
        for line in response:
            line = line.strip()
            if not line:
                continue
            try:
                part = json.loads(line)
            except json.JSONDecodeError:
                continue
            if part.get("error"):
                raise OllamaError(str(part["error"]))
            chunk = (part.get("message") or {}).get("content", "")
            if chunk:
                yield chunk
            if part.get("done"):
                break


def chat_text(messages, num_predict=1024, temperature=0.3):
    """Non-streaming version of chat_stream. Returns the full answer."""
    return "".join(chat_stream(messages, num_predict, temperature))


def chat_json(system_prompt, user_prompt, schema, num_predict=None):
    """
    Ask the model for a JSON answer that follows `schema`.

    Returns (parsed_dict, metadata). Raises OllamaError on failure.
    """
    settings = get_settings()

    payload = {
        "model": settings["model"],
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": inline_schema_refs(schema),
        "keep_alive": "10m",
        "options": {
            "temperature": settings["temperature"],
            "num_ctx": settings["num_ctx"],
            "num_predict": num_predict or settings["num_predict"],
        },
    }

    started = time.monotonic()
    result = _request("/api/chat", payload, timeout=settings["timeout"])
    elapsed = round(time.monotonic() - started, 1)

    content = (result.get("message") or {}).get("content", "").strip()
    if not content:
        raise OllamaError("Ollama returned an empty response.")

    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as error:
        raise OllamaError(
            "The model's answer was not valid JSON "
            "(it may have run out of tokens; try a larger OLLAMA_NUM_PREDICT)."
        ) from error

    prompt_tokens = result.get("prompt_eval_count")
    metadata = {
        "model": settings["model"],
        "duration_seconds": elapsed,
        "prompt_tokens": prompt_tokens,
        "output_tokens": result.get("eval_count"),
        "context_window": settings["num_ctx"],
        "context_warning": (
            prompt_tokens is not None
            and prompt_tokens >= settings["num_ctx"] - 50
        ),
    }

    return parsed, metadata
