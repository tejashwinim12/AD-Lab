from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app
from backend.services import ollama_client


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    test_client = TestClient(app)
    test_client.post("/import-data")
    test_client.post("/analyze")
    return test_client


def offline(*args, **kwargs):
    raise ollama_client.OllamaError("offline")


def test_report_falls_back_when_ollama_is_offline(client):
    with patch.object(ollama_client, "chat_json", offline):
        report = client.post("/ai/reports").json()

    assert report["status"] == "fallback"
    assert report["report"]["remediation_plan"]
    assert report["error"] == "offline"


def test_report_is_saved_and_listed(client):
    with patch.object(ollama_client, "chat_json", offline):
        created = client.post("/ai/reports").json()

    latest = client.get("/ai/reports/latest").json()
    history = client.get("/ai/reports").json()

    assert latest["id"] == created["id"]
    assert history[0]["id"] == created["id"]


def test_ai_report_with_hallucinations_is_cleaned(client):
    findings = client.get("/findings").json()
    real_id = findings[0]["id"]

    fake_answer = {
        "overall_assessment": "Lab domain has serious account hygiene issues.",
        "key_risks": [{"finding_ids": [real_id, 9999], "risk": "r", "potential_impact": "i"}],
        "attack_paths": [{"finding_ids": [9999], "description": "invented"}],
    }
    fake_notes = {"R1": "admin01 is a Domain Admin; check it is not a service account first."}

    with patch.object(
        ollama_client,
        "chat_json",
        side_effect=[(fake_answer, {"model": "test"}), (fake_notes, {})],
    ):
        report = client.post("/ai/reports").json()

    assert report["status"] == "success"
    assert report["guardrails"]["invented_ids_removed"] == [9999]
    assert report["report"]["attack_paths"] == []
    plan = report["report"]["remediation_plan"]
    covered = {i for s in plan for i in s["finding_ids"]}
    assert covered == {f["id"] for f in findings}
    assert plan[0]["source"] == "ai"
    assert "Domain Admin" in plan[0]["rationale"]
    assert report["raw_ai_output"]["report"]["overall_assessment"]


def test_report_survives_failed_notes_call(client):
    answer = {"overall_assessment": "ok"}

    with patch.object(
        ollama_client,
        "chat_json",
        side_effect=[(answer, {"model": "test"}), ollama_client.OllamaError("timeout")],
    ):
        report = client.post("/ai/reports").json()

    assert report["status"] == "success"
    assert report["raw_ai_output"]["remediation_notes_error"] == "timeout"
    assert all(s["source"] == "catalog" for s in report["report"]["remediation_plan"])


def test_latest_report_404_before_any_report(client):
    assert client.get("/ai/reports/latest").status_code == 404


def test_remediation_endpoint_covers_all_findings(client):
    findings = client.get("/findings").json()
    playbooks = client.get("/remediation").json()

    assert {str(f["id"]) for f in findings} == set(playbooks)


def test_explain_finding_without_ollama_still_returns_playbook(client):
    finding_id = client.get("/findings").json()[0]["id"]

    with patch.object(ollama_client, "chat_json", offline):
        result = client.post(f"/ai/findings/{finding_id}/explain").json()

    assert result["status"] == "unavailable"
    assert result["playbook"]["fix"]


def test_explain_unknown_finding_is_404(client):
    assert client.post("/ai/findings/999999/explain").status_code == 404
