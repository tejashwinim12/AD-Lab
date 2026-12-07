from backend.services.ai_investigation_service import (
    NO_PATH_TEXT,
    attach_playbooks,
    compute_verified_links,
    validate_report,
)

FINDINGS = [
    {"id": 1, "title": "Privileged Account Password Never Expires", "severity": "CRITICAL",
     "affected_object": "admin01", "description": "", "recommendation": "Fix admin01"},
    {"id": 2, "title": "User In Privileged Group", "severity": "HIGH",
     "affected_object": "admin01",
     "description": "User 'admin01' is a member of privileged group 'Domain Admins'.",
     "recommendation": "Review membership"},
    {"id": 3, "title": "Empty Security Group", "severity": "LOW",
     "affected_object": "Empty Security Group", "description": "", "recommendation": "Remove group"},
    {"id": 4, "title": "Stale Computer Account", "severity": "MEDIUM",
     "affected_object": "PC02", "description": "", "recommendation": "Disable PC02"},
]
MEMBERSHIPS = [{"username": "admin01", "group": "Domain Admins"}]


def make_context():
    return {
        "findings": FINDINGS,
        "memberships": MEMBERSHIPS,
        "asset_platforms": {},
        "domain": "lab.local",
        "verified_links": compute_verified_links(FINDINGS, MEMBERSHIPS),
    }


def test_invented_finding_ids_are_removed():
    raw = {"key_risks": [{"finding_ids": [1, 99], "risk": "Admin password", "potential_impact": "x"}]}

    report, guard = validate_report(raw, make_context())

    assert report["key_risks"][0]["finding_ids"] == [1]
    assert guard["invented_ids_removed"] == [99]


def test_item_with_only_invented_ids_is_dropped():
    raw = {"key_risks": [{"finding_ids": [42], "risk": "Made up", "potential_impact": ""}]}

    report, guard = validate_report(raw, make_context())

    assert report["key_risks"] == []
    assert guard["items_dropped"] == 1


def test_attack_path_between_unrelated_objects_is_rejected():
    # admin01 and PC02 have no relationship in the data
    raw = {"attack_paths": [{"finding_ids": [1, 4], "description": "Attacker pivots from PC02"}]}

    report, guard = validate_report(raw, make_context())

    assert report["attack_paths"] == []
    assert report["attack_path_note"] == NO_PATH_TEXT
    assert guard["unsupported_paths_rejected"] == 1


def test_attack_path_on_linked_findings_is_kept():
    raw = {"attack_paths": [{"finding_ids": [1, 2], "description": "Non-expiring Domain Admin password"}]}

    report, _ = validate_report(raw, make_context())

    assert len(report["attack_paths"]) == 1
    assert report["attack_paths"][0]["verified"] is True


def test_single_finding_attack_path_is_rejected():
    raw = {"attack_paths": [{"finding_ids": [1], "description": "One finding is not a path"}]}

    report, _ = validate_report(raw, make_context())

    assert report["attack_paths"] == []


def test_every_finding_gets_a_remediation_step():
    report, _ = validate_report({}, make_context())

    covered = {i for step in report["remediation_plan"] for i in step["finding_ids"]}
    assert covered == {1, 2, 3, 4}


def test_remediation_plan_is_sorted_by_severity():
    report, _ = validate_report({}, make_context())

    plan = report["remediation_plan"]
    assert [step["severity"] for step in plan] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert [step["group"] for step in plan] == ["R1", "R2", "R3", "R4"]
    assert plan[0]["priority"] == 1


def test_ai_notes_attach_to_groups():
    raw = {"remediation_notes": [
        {"group": "R1", "rationale": "admin01 is a Domain Admin; a stale password is high impact."},
        {"group": "r4", "rationale": "Check the group is unused before removal."},
    ]}

    report, guard = validate_report(raw, make_context())

    plan = {step["group"]: step for step in report["remediation_plan"]}
    assert plan["R1"]["source"] == "ai"
    assert "Domain Admin" in plan["R1"]["rationale"]
    assert plan["R4"]["source"] == "ai"  # key matching is case-insensitive
    assert plan["R2"]["source"] == "catalog"
    assert guard["steps_without_ai_rationale"] == 2


def test_unknown_group_keys_are_removed():
    raw = {"remediation_notes": [{"group": "R99", "rationale": "made up"}]}

    report, guard = validate_report(raw, make_context())

    assert guard["unknown_groups_removed"] == ["R99"]
    assert all(step["source"] == "catalog" for step in report["remediation_plan"])


def test_empty_rationale_is_dropped():
    raw = {"remediation_notes": [{"group": "R1", "rationale": "   "}]}

    report, guard = validate_report(raw, make_context())

    assert report["remediation_plan"][0]["source"] == "catalog"
    assert guard["items_dropped"] == 1


def test_bad_schema_does_not_crash():
    report, guard = validate_report({"key_risks": "not a list"}, make_context())

    assert guard["schema_errors"]
    assert len(report["remediation_plan"]) == 4  # coverage still guaranteed


def test_playbook_commands_come_from_catalog():
    context = make_context()

    report, _ = validate_report({}, context)
    report = attach_playbooks(report, context)

    step = next(s for s in report["remediation_plan"] if s["finding_ids"] == [2])
    assert "Remove-ADGroupMember -Identity 'Domain Admins' -Members 'admin01'" in step["playbooks"][0]["fix"]


def test_remediation_schema_requires_every_group():
    from backend.services.ai_investigation_service import (
        build_remediation_groups,
        remediation_schema,
    )

    schema = remediation_schema(build_remediation_groups(FINDINGS))

    assert schema["required"] == ["R1", "R2", "R3", "R4"]
    assert schema["properties"]["R1"] == {"type": "string"}


def test_remediation_prompt_names_objects_and_facts():
    from backend.services.ai_investigation_service import (
        build_remediation_groups,
        build_remediation_prompt,
    )

    context = make_context()
    context["users"] = [{"username": "admin01", "enabled": True, "privileged": True,
                         "password_never_expires": True, "last_logon": "2026-08-18"}]

    prompt = build_remediation_prompt(build_remediation_groups(FINDINGS), context)

    assert "R1 [CRITICAL] Privileged Account Password Never Expires | objects: admin01" in prompt
    assert "privileged=True" in prompt


def test_main_report_schema_does_not_ask_for_notes():
    from backend.services.ai_investigation_service import REPORT_SCHEMA

    assert "remediation_notes" not in REPORT_SCHEMA["properties"]


def test_verified_links_use_shared_objects_and_memberships():
    links = compute_verified_links(FINDINGS, MEMBERSHIPS)

    assert any(set(link["finding_ids"]) == {1, 2} for link in links)


def test_report_schema_forces_the_model_to_fill_every_section():
    from backend.services.ai_investigation_service import REPORT_SCHEMA
    from backend.services.ollama_client import inline_schema_refs

    flat = inline_schema_refs(REPORT_SCHEMA)
    props = flat["properties"]

    assert set(flat["required"]) == {
        "overall_assessment", "key_risks", "relationships", "attack_paths",
        "immediate_actions", "insufficient_evidence",
    }
    assert props["overall_assessment"]["minLength"] == 40
    assert props["key_risks"]["minItems"] == 1
    assert props["immediate_actions"]["minItems"] == 1
    assert props["key_risks"]["items"]["required"] == ["finding_ids", "risk", "potential_impact"]
    assert "minItems" not in props["attack_paths"]  # empty is allowed when unsupported


def test_validation_stays_lenient_for_imperfect_answers():
    # the strict schema is only for Ollama; a partial answer must still be kept
    report, guard = validate_report({"overall_assessment": "short"}, make_context())

    assert report["overall_assessment"] == "short"
    assert guard["schema_errors"] is None
