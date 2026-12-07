import io
import json
import urllib.error
from unittest.mock import patch

import pytest

from backend.ai_schemas import AIReportOutput
from backend.services import ollama_client


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def fake_urlopen(body):
    def _open(request, timeout=None):
        _open.request = request
        return FakeResponse(json.dumps(body).encode("utf-8"))
    return _open


def test_chat_json_sends_schema_and_context_window(monkeypatch):
    monkeypatch.setenv("OLLAMA_NUM_CTX", "8192")
    opener = fake_urlopen({
        "message": {"content": json.dumps({"overall_assessment": "ok"})},
        "prompt_eval_count": 1200,
        "eval_count": 300,
    })

    with patch("urllib.request.urlopen", opener):
        parsed, meta = ollama_client.chat_json(
            "system", "user", AIReportOutput.model_json_schema()
        )

    sent = json.loads(opener.request.data)
    assert parsed["overall_assessment"] == "ok"
    assert sent["options"]["num_ctx"] == 8192
    assert sent["messages"][0]["role"] == "system"
    assert "$defs" not in json.dumps(sent["format"])
    assert meta["context_warning"] is False


def test_context_warning_when_prompt_fills_window(monkeypatch):
    monkeypatch.setenv("OLLAMA_NUM_CTX", "2048")
    opener = fake_urlopen({"message": {"content": "{}"}, "prompt_eval_count": 2048})

    with patch("urllib.request.urlopen", opener):
        _, meta = ollama_client.chat_json("s", "u", {"type": "object"})

    assert meta["context_warning"] is True


def test_invalid_json_raises_ollama_error():
    opener = fake_urlopen({"message": {"content": "not json {"}})

    with patch("urllib.request.urlopen", opener):
        with pytest.raises(ollama_client.OllamaError):
            ollama_client.chat_json("s", "u", {"type": "object"})


def test_unreachable_server_raises_ollama_error():
    def refuse(request, timeout=None):
        raise urllib.error.URLError("connection refused")

    with patch("urllib.request.urlopen", refuse):
        with pytest.raises(ollama_client.OllamaError):
            ollama_client.chat_json("s", "u", {"type": "object"})


def test_health_reports_missing_model(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:7b")
    opener = fake_urlopen({"models": [{"name": "llama3.2:3b"}]})

    with patch("urllib.request.urlopen", opener):
        result = ollama_client.health()

    assert result["online"] is True
    assert result["model_available"] is False
    assert "ollama pull qwen2.5:7b" in result["error"]


def test_inline_schema_refs_removes_defs():
    flat = ollama_client.inline_schema_refs(AIReportOutput.model_json_schema())

    assert "$ref" not in json.dumps(flat)
    assert flat["properties"]["key_risks"]["items"]["type"] == "object"
