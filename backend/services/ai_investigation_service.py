"""
AI security investigation.

Flow:
  1. build_ai_context()   compact, fact-only context from the database
  2. Ollama               writes the analysis as JSON in a fixed schema
  3. validate_report()    guardrails: drop invented finding IDs, reject
                          relationships/attack paths the data does not
                          support, sort by severity, make sure every
                          finding has a remediation step
  4. attach playbooks     exact commands come from remediation_catalog,
                          never from the model
  5. save                 stored in the ai_reports table

If Ollama is offline, a deterministic report is built and saved instead,
so the page always has something useful to show.
"""

import json
from datetime import datetime

from pydantic import ValidationError

from backend.ai_schemas import AIReportOutput, FindingExplanation
from backend.models import (
    AIReport,
    Asset,
    Computer,
    DirectoryInfo,
    Finding,
    Group,
    Membership,
    User,
)
from backend.services import ollama_client
from backend.services.remediation_catalog import get_playbook
from backend.services.risk_engine import (
    count_by_severity,
    environment_score,
    risk_level,
    severity_rank,
)

NO_PATH_TEXT = "No evidence-supported attack paths could be established."


# =====================================================================
# Context
# =====================================================================


def _finding_dict(finding):
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": str(finding.severity or "").upper(),
        "category": finding.category,
        "description": finding.description,
        "affected_object": finding.affected_object,
        "recommendation": finding.recommendation,
    }


def build_ai_context(db):
    findings = [_finding_dict(f) for f in db.query(Finding).order_by(Finding.id).all()]
    users = db.query(User).all()
    groups = db.query(Group).all()
    computers = db.query(Computer).all()
    assets = db.query(Asset).all()

    memberships = [
        {"username": m.username, "group": m.group_name}
        for m in db.query(Membership).order_by(Membership.id).all()
    ]
    info = db.query(DirectoryInfo).first()

    score = environment_score(findings)

    return {
        "domain": info.domain_name if info else None,
        "findings": findings,
        "users": [
            {
                "username": u.username,
                "enabled": u.enabled,
                "privileged": u.privileged,
                "password_never_expires": u.password_never_expires,
                "last_logon": u.last_logon,
            }
            for u in users
        ],
        "groups": [
            {"name": g.name, "privileged": g.privileged, "member_count": g.member_count}
            for g in groups
        ],
        "computers": [
            {
                "hostname": c.hostname,
                "operating_system": c.operating_system,
                "enabled": c.enabled,
                "stale": c.stale,
                "last_logon": c.last_logon,
            }
            for c in computers
        ],
        "assets": [
            {
                "hostname": a.hostname,
                "platform": a.platform,
                "firewall_status": a.firewall_status,
                "last_update_date": a.last_update_date,
                "last_seen": a.last_seen,
            }
            for a in assets
        ],
        "asset_platforms": {a.hostname: a.platform for a in assets},
        "memberships": memberships,
        "environment_score": score,
        "risk_level": risk_level(score),
        "severity_counts": count_by_severity(findings),
        "verified_links": compute_verified_links(findings, memberships),
    }


# =====================================================================
# Evidence graph: which findings are provably connected
# =====================================================================


def _finding_group(finding):
    description = str(finding.get("description") or "")
    marker = "group '"
    if finding.get("title") == "User In Privileged Group" and marker in description:
        return description.split(marker, 1)[1].split("'", 1)[0]
    return None


def _object_graph(findings, memberships):
    """Undirected graph of object names; edges come only from real data."""
    graph = {}

    def link(a, b):
        graph.setdefault(a, set()).add(b)
        graph.setdefault(b, set()).add(a)

    for finding in findings:
        obj = str(finding.get("affected_object") or "")
        graph.setdefault(obj, set())
        group = _finding_group(finding)
        if group:
            link(obj, group)

    for membership in memberships:
        link(str(membership["username"]), str(membership["group"]))

    return graph


def _connected(objects, graph):
    objects = [str(o) for o in objects]
    if len(set(objects)) <= 1:
        return True

    start = objects[0]
    seen, stack = {start}, [start]
    while stack:
        for neighbour in graph.get(stack.pop(), ()):
            if neighbour not in seen:
                seen.add(neighbour)
                stack.append(neighbour)
    return all(o in seen for o in objects)


def compute_verified_links(findings, memberships):
    """Groups of findings that share an object or are linked by membership."""
    by_object = {}
    for finding in findings:
        by_object.setdefault(str(finding.get("affected_object")), []).append(finding)

    links = []
    for obj, items in by_object.items():
        if len(items) > 1:
            links.append({
                "finding_ids": [f["id"] for f in items],
                "reason": f"All of these findings affect '{obj}'.",
            })

    for membership in memberships:
        user, group = str(membership["username"]), str(membership["group"])
        user_ids = [f["id"] for f in by_object.get(user, [])]
        group_ids = [f["id"] for f in by_object.get(group, [])]
        if user_ids and group_ids:
            links.append({
                "finding_ids": user_ids + group_ids,
                "reason": f"User '{user}' is a member of group '{group}'.",
            })

    return links


# =====================================================================
# Prompt
# =====================================================================

SYSTEM_PROMPT = """You are a senior Active Directory security analyst.
You write investigation reports for administrators of a lab domain.

Rules you must follow:
- Use only facts in the supplied data. Never invent users, groups, computers,
  vulnerabilities, finding IDs or attacks.
- Every item you write must cite the finding IDs it is based on (the numbers
  after #). Use only IDs that appear in the FINDINGS list.
- A finding is a misconfiguration, not proof of an attack. Describe
  consequences as potential risks.
- relationships: only use the VERIFIED LINKS supplied, explaining why each
  link matters. Do not create other links.
- attack_paths: only describe a path if it is built from findings in one
  VERIFIED LINK and the findings together make the path plausible. Otherwise
  return an empty list.
- Do not calculate a risk score. The application already calculated it.
- insufficient_evidence: list what the data does not tell you (for example
  missing logon history, ACLs, GPOs, Kerberos settings).
- Be specific and concise. Plain English, no markdown."""


def build_remediation_groups(findings):
    """One remediation group per finding title, highest severity first."""
    by_title = {}
    for finding in findings:
        by_title.setdefault(finding["title"], []).append(finding)

    ordered = sorted(
        by_title.values(),
        key=lambda items: max(severity_rank(f["severity"]) for f in items),
        reverse=True,
    )

    groups = []
    for number, items in enumerate(ordered, start=1):
        severity = max((f["severity"] for f in items), key=severity_rank)
        groups.append({
            "group": f"R{number}",
            "title": items[0]["title"],
            "severity": severity,
            "finding_ids": [f["id"] for f in items],
            "objects": sorted({str(f["affected_object"]) for f in items}),
            "action": items[0]["recommendation"] or f"Remediate: {items[0]['title']}",
        })
    return groups


def _format_findings(findings):
    return "\n".join(
        f"#{f['id']} [{f['severity']}] {f['title']} | object: {f['affected_object']} | {f['description']}"
        for f in findings
    )


def build_user_prompt(context):
    counts = context["severity_counts"]

    users = "\n".join(
        f"- {u['username']}: enabled={u['enabled']}, privileged={u['privileged']}, "
        f"password_never_expires={u['password_never_expires']}, last_logon={u['last_logon']}"
        for u in context["users"]
    ) or "- none"
    groups = "\n".join(
        f"- {g['name']}: privileged={g['privileged']}, members={g['member_count']}"
        for g in context["groups"]
    ) or "- none"
    computers = "\n".join(
        f"- {c['hostname']} ({c['operating_system']}): enabled={c['enabled']}, "
        f"stale={c['stale']}, last_logon={c['last_logon']}"
        for c in context["computers"]
    ) or "- none"
    assets = "\n".join(
        f"- {a['hostname']} ({a['platform']}): firewall={a['firewall_status']}, "
        f"last_update={a['last_update_date']}, last_seen={a['last_seen']}"
        for a in context["assets"]
    ) or "- none"
    memberships = "\n".join(
        f"- {m['username']} -> {m['group']}" for m in context["memberships"]
    ) or "- none"
    links = "\n".join(
        f"- findings {l['finding_ids']}: {l['reason']}" for l in context["verified_links"]
    ) or "- none"

    return f"""DOMAIN: {context['domain'] or 'unknown'}
TODAY: {datetime.now().strftime('%Y-%m-%d')}
APPLICATION RISK SCORE: {context['environment_score']}/100 ({context['risk_level']} risk)
FINDING COUNTS: critical={counts['CRITICAL']}, high={counts['HIGH']}, medium={counts['MEDIUM']}, low={counts['LOW']}

FINDINGS:
{_format_findings(context['findings']) or 'none'}

VERIFIED LINKS (computed by the application from real data):
{links}

USERS:
{users}

GROUPS:
{groups}

GROUP MEMBERSHIPS (the only known memberships):
{memberships}

COMPUTERS:
{computers}

ASSETS:
{assets}

Write the investigation report as JSON."""


# =====================================================================
# Guardrails
# =====================================================================


def validate_report(raw, context):
    """
    Check the model's answer against the data.

    Returns (clean_report_dict, guardrails_dict).
    """
    findings = {f["id"]: f for f in context["findings"]}
    graph = _object_graph(context["findings"], context["memberships"])

    guard = {
        "schema_errors": None,
        "invented_ids_removed": [],
        "items_dropped": 0,
        "unsupported_links_rejected": 0,
        "unsupported_paths_rejected": 0,
        "unknown_groups_removed": [],
        "steps_without_ai_rationale": 0,
    }

    try:
        parsed = AIReportOutput.model_validate(raw)
    except ValidationError as error:
        guard["schema_errors"] = f"{error.error_count()} field(s) did not match the schema"
        parsed = AIReportOutput()
        if isinstance(raw, dict) and isinstance(raw.get("overall_assessment"), str):
            parsed.overall_assessment = raw["overall_assessment"]

    def clean_ids(ids):
        valid, invented = [], []
        for finding_id in ids:
            (valid if finding_id in findings else invented).append(finding_id)
        guard["invented_ids_removed"].extend(invented)
        return list(dict.fromkeys(valid))

    def supported(ids):
        return len(ids) >= 2 and _connected(
            [findings[i]["affected_object"] for i in ids], graph
        )

    key_risks = []
    for item in parsed.key_risks:
        ids = clean_ids(item.finding_ids)
        if not ids or not item.risk.strip():
            guard["items_dropped"] += 1
            continue
        key_risks.append({
            "finding_ids": ids,
            "severity": _max_severity(ids, findings),
            "risk": item.risk.strip(),
            "potential_impact": item.potential_impact.strip(),
        })
    key_risks.sort(key=lambda r: severity_rank(r["severity"]), reverse=True)

    relationships = []
    for item in parsed.relationships:
        ids = clean_ids(item.finding_ids)
        if not supported(ids):
            guard["unsupported_links_rejected"] += 1
            continue
        relationships.append({"finding_ids": ids, "explanation": item.explanation.strip()})

    attack_paths = []
    for item in parsed.attack_paths:
        ids = clean_ids(item.finding_ids)
        if not supported(ids) or not item.description.strip():
            guard["unsupported_paths_rejected"] += 1
            continue
        attack_paths.append({
            "finding_ids": ids,
            "description": item.description.strip(),
            "verified": True,
        })

    groups = build_remediation_groups(context["findings"])
    known_groups = {g["group"] for g in groups}
    notes = {}
    for item in parsed.remediation_notes:
        key = item.group.strip().upper()
        if key not in known_groups:
            guard["unknown_groups_removed"].append(item.group)
            continue
        if not item.rationale.strip() or key in notes:
            guard["items_dropped"] += 1
            continue
        notes[key] = item.rationale.strip()

    plan = []
    for priority, group in enumerate(groups, start=1):
        has_note = group["group"] in notes
        if not has_note:
            guard["steps_without_ai_rationale"] += 1
        plan.append({
            "priority": priority,
            "group": group["group"],
            "title": group["title"],
            "severity": group["severity"],
            "finding_ids": group["finding_ids"],
            "objects": group["objects"],
            "action": group["action"],
            "rationale": notes.get(group["group"], ""),
            "source": "ai" if has_note else "catalog",
        })

    guard["invented_ids_removed"] = sorted(set(guard["invented_ids_removed"]))

    report = {
        "overall_assessment": parsed.overall_assessment.strip(),
        "key_risks": key_risks,
        "relationships": relationships,
        "attack_paths": attack_paths,
        "attack_path_note": None if attack_paths else NO_PATH_TEXT,
        "remediation_plan": plan,
        "immediate_actions": [a.strip() for a in parsed.immediate_actions if a.strip()][:7],
        "insufficient_evidence": [e.strip() for e in parsed.insufficient_evidence if e.strip()],
    }
    return report, guard


def _max_severity(ids, findings):
    return max(
        (findings[i]["severity"] for i in ids if i in findings),
        key=severity_rank,
        default="LOW",
    )


def attach_playbooks(report, context):
    findings = {f["id"]: f for f in context["findings"]}
    platforms = context.get("asset_platforms", {})

    for step in report["remediation_plan"]:
        step["playbooks"] = []
        for finding_id in step["finding_ids"]:
            finding = findings[finding_id]
            playbook = get_playbook(
                finding,
                platform=platforms.get(finding["affected_object"]),
                domain_name=context.get("domain"),
            )
            if playbook:
                playbook["finding_id"] = finding_id
                step["playbooks"].append(playbook)
    return report


# =====================================================================
# Fallback (Ollama offline)
# =====================================================================


def build_fallback_report(context):
    counts = context["severity_counts"]
    findings = context["findings"]

    assessment = (
        f"The application found {len(findings)} finding(s): "
        f"{counts['CRITICAL']} critical, {counts['HIGH']} high, "
        f"{counts['MEDIUM']} medium and {counts['LOW']} low. "
        f"The calculated risk score is {context['environment_score']}/100 "
        f"({context['risk_level']} risk). The AI model was not available, "
        "so this report was built from the findings without AI analysis."
    )

    raw = {
        "overall_assessment": assessment,
        "key_risks": [
            {
                "finding_ids": [f["id"]],
                "risk": f"{f['title']} on {f['affected_object']}",
                "potential_impact": f["description"] or "",
            }
            for f in findings
            if f["severity"] in ("CRITICAL", "HIGH")
        ],
        "relationships": [
            {"finding_ids": l["finding_ids"], "explanation": l["reason"]}
            for l in context["verified_links"]
        ],
        "attack_paths": [],
        "remediation_notes": [],
        "immediate_actions": [
            f"{f['title']} on {f['affected_object']}: {f['recommendation']}"
            for f in findings
            if f["severity"] == "CRITICAL"
        ],
        "insufficient_evidence": [
            "AI analysis was not available (Ollama offline or model not pulled)."
        ],
    }
    report, guard = validate_report(raw, context)
    return attach_playbooks(report, context), guard


# =====================================================================
# Public API
# =====================================================================

def build_report_schema():
    """
    Schema sent to Ollama. Stricter than the Pydantic model: every section is
    required, and the assessment, key risks and immediate actions must not be
    empty, so the model cannot answer with only some of the fields.
    (Validation of the answer stays lenient: see validate_report.)
    """
    schema = AIReportOutput.model_json_schema()
    props = schema["properties"]
    props.pop("remediation_notes", None)

    props["overall_assessment"]["minLength"] = 40
    props["key_risks"]["minItems"] = 1
    props["immediate_actions"]["minItems"] = 1
    props["immediate_actions"]["maxItems"] = 5
    props["insufficient_evidence"]["minItems"] = 1

    schema["required"] = list(props)
    for definition in schema.get("$defs", {}).values():
        definition["required"] = list(definition.get("properties", {}))
    return schema


REPORT_SCHEMA = build_report_schema()

REMEDIATION_SYSTEM_PROMPT = """You are a senior Active Directory security analyst.
For each remediation group you get, write 1-2 sentences for the administrator:
why this fix matters for the named objects, and what to check before making
the change. Mention the object names. Use only the supplied facts. Do not
claim anything is compromised. Do not write shell commands. No markdown."""


def remediation_schema(groups):
    """Every group key is a required string, so the model cannot skip one."""
    keys = [g["group"] for g in groups]
    return {
        "type": "object",
        "properties": {key: {"type": "string"} for key in keys},
        "required": keys,
    }


def build_remediation_prompt(groups, context):
    users = {u["username"]: u for u in context.get("users", [])}
    lines = []
    for g in groups:
        facts = []
        for obj in g["objects"]:
            user = users.get(obj)
            if user:
                facts.append(
                    f"{obj}: enabled={user['enabled']}, privileged={user['privileged']}, "
                    f"password_never_expires={user['password_never_expires']}, "
                    f"last_logon={user['last_logon']}"
                )
        fact_text = f" | facts: {'; '.join(facts)}" if facts else ""
        lines.append(
            f"{g['group']} [{g['severity']}] {g['title']} | objects: {', '.join(g['objects'])}"
            f" | planned action: {g['action']}{fact_text}"
        )
    return (
        f"DOMAIN: {context.get('domain') or 'unknown'}\n\n"
        "REMEDIATION GROUPS:\n" + "\n".join(lines) +
        "\n\nReturn JSON with one key per group (R1, R2, ...) and the note as the value."
    )


def request_remediation_notes(context):
    """Second, focused model call. Returns (notes_list, raw_answer)."""
    groups = build_remediation_groups(context["findings"])
    if not groups:
        return [], None

    raw, _ = ollama_client.chat_json(
        REMEDIATION_SYSTEM_PROMPT,
        build_remediation_prompt(groups, context),
        remediation_schema(groups),
        num_predict=150 * len(groups) + 200,
    )
    notes = [
        {"group": key, "rationale": value}
        for key, value in (raw or {}).items()
        if isinstance(value, str)
    ]
    return notes, raw
EXPLAIN_SCHEMA = FindingExplanation.model_json_schema()


def _summary(context):
    counts = context["severity_counts"]
    return {
        "total_findings": len(context["findings"]),
        "critical": counts["CRITICAL"],
        "high": counts["HIGH"],
        "medium": counts["MEDIUM"],
        "low": counts["LOW"],
        "users_reviewed": len(context["users"]),
        "groups_reviewed": len(context["groups"]),
        "computers_reviewed": len(context["computers"]),
        "assets_reviewed": len(context["assets"]),
        "environment_score": context["environment_score"],
        "risk_level": context["risk_level"],
    }


def generate_report(db):
    """Run the AI investigation, validate it, save it and return it."""
    context = build_ai_context(db)
    metadata, error, raw_output = {}, None, None

    if not context["findings"]:
        report, guard = build_fallback_report(context)
        status = "no_findings"
    else:
        try:
            raw, metadata = ollama_client.chat_json(
                SYSTEM_PROMPT, build_user_prompt(context), REPORT_SCHEMA
            )
            raw_notes, notes_error = None, None
            try:
                notes, raw_notes = request_remediation_notes(context)
                if isinstance(raw, dict):
                    raw["remediation_notes"] = notes
            except ollama_client.OllamaError as exc:
                notes_error = str(exc)

            raw_output = {"report": raw, "remediation_notes": raw_notes}
            if notes_error:
                raw_output["remediation_notes_error"] = notes_error
            report, guard = validate_report(raw, context)
            report = attach_playbooks(report, context)
            status = "success"
        except ollama_client.OllamaError as exc:
            error = str(exc)
            report, guard = build_fallback_report(context)
            status = "fallback"

    payload = {
        "summary": _summary(context),
        "findings": [
            {k: f[k] for k in ("id", "title", "severity", "affected_object")}
            for f in context["findings"]
        ],
        "report": report,
        "guardrails": guard,
        "metadata": metadata,
        "raw_ai_output": raw_output,
        "error": error,
    }

    record = AIReport(
        created_at=datetime.now().isoformat(timespec="seconds"),
        model=metadata.get("model") or ollama_client.get_settings()["model"],
        status=status,
        duration_seconds=metadata.get("duration_seconds"),
        payload_json=json.dumps(payload, default=str),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return serialize_report(record)


def serialize_report(record):
    payload = json.loads(record.payload_json or "{}")
    payload.update({
        "id": record.id,
        "created_at": record.created_at,
        "model": record.model,
        "status": record.status,
        "duration_seconds": record.duration_seconds,
    })
    return payload


def get_latest_report(db):
    record = db.query(AIReport).order_by(AIReport.id.desc()).first()
    return serialize_report(record) if record else None


def get_report(db, report_id):
    record = db.query(AIReport).filter(AIReport.id == report_id).first()
    return serialize_report(record) if record else None


def list_reports(db, limit=20):
    records = db.query(AIReport).order_by(AIReport.id.desc()).limit(limit).all()
    result = []
    for record in records:
        summary = json.loads(record.payload_json or "{}").get("summary", {})
        result.append({
            "id": record.id,
            "created_at": record.created_at,
            "model": record.model,
            "status": record.status,
            "duration_seconds": record.duration_seconds,
            "total_findings": summary.get("total_findings"),
            "environment_score": summary.get("environment_score"),
        })
    return result


def get_remediation_playbooks(db):
    """Playbook for every current finding, keyed by finding id."""
    context = build_ai_context(db)
    platforms = context["asset_platforms"]
    result = {}
    for finding in context["findings"]:
        playbook = get_playbook(
            finding,
            platform=platforms.get(finding["affected_object"]),
            domain_name=context["domain"],
        )
        if playbook:
            result[finding["id"]] = playbook
    return result


EXPLAIN_SYSTEM_PROMPT = """You are a senior Active Directory security analyst
explaining one finding to an administrator. Use only the supplied facts.
Do not write shell commands; the verified commands are already provided.
Do not claim the account or machine is compromised. Plain English, no markdown."""


def explain_finding(db, finding_id):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        return None

    context = build_ai_context(db)
    data = _finding_dict(finding)
    playbook = get_playbook(
        data,
        platform=context["asset_platforms"].get(data["affected_object"]),
        domain_name=context["domain"],
    )

    related = [
        f"#{f['id']} [{f['severity']}] {f['title']}"
        for f in context["findings"]
        if f["affected_object"] == data["affected_object"] and f["id"] != data["id"]
    ]

    prompt = f"""FINDING #{data['id']} [{data['severity']}] {data['title']}
Object: {data['affected_object']}
Details: {data['description']}
Application recommendation: {data['recommendation']}
Other findings on the same object: {', '.join(related) or 'none'}
Verified fix that will be shown to the administrator: {playbook['fix'] if playbook else 'none'}

Explain why this matters, the business impact, what to check before
changing it, and what to check after the change. Answer as JSON."""

    try:
        raw, metadata = ollama_client.chat_json(
            EXPLAIN_SYSTEM_PROMPT, prompt, EXPLAIN_SCHEMA, num_predict=800
        )
        explanation = FindingExplanation.model_validate(raw).model_dump()
        status, error = "success", None
    except (ollama_client.OllamaError, ValidationError) as exc:
        explanation, metadata = None, {}
        status, error = "unavailable", str(exc)

    return {
        "finding": data,
        "playbook": playbook,
        "explanation": explanation,
        "status": status,
        "error": error,
        "metadata": metadata,
    }


def investigate_security(db):
    """Backward-compatible: latest saved report (does not call the model)."""
    return get_latest_report(db) or {
        "summary": _summary(build_ai_context(db)),
        "report": None,
        "status": "none",
    }
