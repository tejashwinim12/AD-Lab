"""
"Ask your directory" chat.

Every question is answered from a fresh snapshot of the current data
(findings, users, groups, memberships, computers, assets, risk score and the
verified fix commands), so the model does not rely on its own memory.

After the answer, check_citations() verifies every "#<id>" the model cited
against the real finding IDs, so the UI can flag invented references.
"""

import re

from backend.services import ollama_client
from backend.services.ai_investigation_service import build_ai_context
from backend.services.remediation_catalog import get_playbook
from backend.services.risk_engine import risk_summary

MAX_HISTORY_MESSAGES = 8
MAX_LIST_ITEMS = 60
MAX_MESSAGE_CHARS = 2000

CITATION_PATTERN = re.compile(r"#(\d+)\b")

CHAT_RULES = """You are an Active Directory security assistant inside the
"AD Security Analyzer" lab tool. You answer the administrator's questions
about THEIR directory using only the DIRECTORY DATA below.

Rules:
- Use only facts in the DIRECTORY DATA. If the data does not answer the
  question, say "The data does not show that" and say what data is missing.
- When you mention a finding, cite its ID like #12. Only cite IDs that exist
  in the FINDINGS list.
- Findings are misconfigurations, not proof of an attack. Never claim an
  account or machine is compromised.
- If you give a command, copy it exactly from VERIFIED FIX COMMANDS and put
  it in a ```powershell code block. Never write your own commands. Always
  tell the user to run the verify step first.
- When asked about one object (a user, group or computer), only use findings
  whose object is that one, and only give their commands. Check the object
  first: do not suggest disabling an account that is already disabled.
- Each finding ID belongs to exactly one object (shown after the "|"). Only
  cite an ID next to the object it belongs to.
- Only state group memberships that appear in GROUP MEMBERSHIPS or KEY FACTS.
- For "which/how many" questions, use the KEY FACTS lists; they are complete.
- Do not infer settings that are not in the data (domain password policy,
  GPOs, ACLs, Kerberos). Say the data does not include them.
- Never recommend deleting or disabling an account without verifying it first.
- The risk score is calculated by the application; never invent a score.
- Be concise: short paragraphs or short bullet lists."""


def _prioritised(items, name_key, flagged, extra_flag=None, limit=MAX_LIST_ITEMS):
    """Objects with findings (or privileged) first, then the rest, up to limit."""
    def important(item):
        return item.get(name_key) in flagged or bool(extra_flag and item.get(extra_flag))

    ordered = [i for i in items if important(i)] + [i for i in items if not important(i)]
    hidden = max(0, len(ordered) - limit)
    return ordered[:limit], hidden


def _hidden_note(count):
    return f"\n- ... {count} more without findings not shown" if count else ""


def build_key_facts(context):
    """Pre-computed lists, so a small model does not have to filter tables."""
    def names(items):
        return ", ".join(items) if items else "none"

    users = context["users"]
    computers = context["computers"]
    privileged_groups = {g["name"] for g in context["groups"] if g["privileged"]}

    privileged = [
        f"{u['username']} ({'enabled' if u['enabled'] else 'DISABLED'})"
        for u in users if u["privileged"]
    ]
    privileged_members = [
        f"{m['username']} in {m['group']}"
        for m in context["memberships"] if m["group"] in privileged_groups
    ]

    return "\n".join([
        f"- Privileged accounts ({len(privileged)}): {names(privileged)}",
        f"- Members of privileged groups: {names(privileged_members)}",
        f"- Disabled accounts: {names([u['username'] for u in users if not u['enabled']])}",
        f"- Passwords that never expire: {names([u['username'] for u in users if u['password_never_expires']])}",
        f"- Privileged groups: {names(sorted(privileged_groups))}",
        f"- Empty groups: {names([g['name'] for g in context['groups'] if not g['member_count']])}",
        f"- Stale computers: {names([c['hostname'] for c in computers if c['stale']])}",
        f"- Disabled computers: {names([c['hostname'] for c in computers if not c['enabled']])}",
        f"- Totals: {len(users)} users, {len(context['groups'])} groups, "
        f"{len(computers)} computers, {len(context['findings'])} findings",
    ])


def build_chat_system_prompt(db):
    context = build_ai_context(db)
    risk = risk_summary(context["findings"])

    findings = "\n".join(
        f"#{f['id']} [{f['severity']}] {f['title']} | {f['affected_object']} | {f['description']}"
        for f in context["findings"]
    ) or "none (no analysis has been run, or nothing was found)"

    flagged = {str(f["affected_object"]) for f in context["findings"]}
    user_items, hidden_users = _prioritised(context["users"], "username", flagged, "privileged")
    group_items, hidden_groups = _prioritised(context["groups"], "name", flagged, "privileged")
    computer_items, hidden_computers = _prioritised(context["computers"], "hostname", flagged)

    users = "\n".join(
        f"- {u['username']}: enabled={u['enabled']}, privileged={u['privileged']}, "
        f"password_never_expires={u['password_never_expires']}, last_logon={u['last_logon']}"
        for u in user_items
    ) + _hidden_note(hidden_users) or "- none"
    groups = "\n".join(
        f"- {g['name']}: privileged={g['privileged']}, members={g['member_count']}"
        for g in group_items
    ) + _hidden_note(hidden_groups) or "- none"
    memberships = "\n".join(
        f"- {m['username']} -> {m['group']}" for m in context["memberships"]
    ) or "- none"
    computers = "\n".join(
        f"- {c['hostname']} ({c['operating_system']}): enabled={c['enabled']}, "
        f"stale={c['stale']}, last_logon={c['last_logon']}"
        for c in computer_items
    ) + _hidden_note(hidden_computers) or "- none"
    assets = "\n".join(
        f"- {a['hostname']} ({a['platform']}): firewall={a['firewall_status']}, "
        f"last_update={a['last_update_date']}, last_seen={a['last_seen']}"
        for a in context["assets"]
    ) or "- none"
    score_lines = "\n".join(
        f"- {row['title']} ({row['severity']}, {row['object_count']} object(s)): "
        f"fixing it raises the score by {row['points_gained']}"
        for row in risk["breakdown"]
    ) or "- nothing to fix"

    commands, seen = [], set()
    for finding in context["findings"]:
        playbook = get_playbook(
            finding,
            platform=context["asset_platforms"].get(finding["affected_object"]),
            domain_name=context["domain"],
        )
        if playbook and (finding["title"], finding["affected_object"]) not in seen:
            seen.add((finding["title"], finding["affected_object"]))
            commands.append(
                f"- #{finding['id']} {finding['title']} ({finding['affected_object']}):\n"
                f"  verify: {playbook['verify']}\n  fix: {playbook['fix']}"
            )

    return f"""{CHAT_RULES}

DIRECTORY DATA
Domain: {context['domain'] or 'unknown'}
Risk score: {risk['score']}/100 ({risk['risk_level']} risk)

KEY FACTS (complete lists, computed by the application):
{build_key_facts(context)}

FINDINGS:
{findings}

WHAT RAISES THE SCORE:
{score_lines}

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

VERIFIED FIX COMMANDS:
{chr(10).join(commands) or '- none'}"""


def clean_history(messages):
    """Keep the last few user/assistant turns, trimmed to a safe length."""
    cleaned = []
    for message in messages or []:
        role = message.get("role")
        content = str(message.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            cleaned.append({"role": role, "content": content[:MAX_MESSAGE_CHARS]})

    cleaned = cleaned[-MAX_HISTORY_MESSAGES:]
    while cleaned and cleaned[0]["role"] != "user":
        cleaned.pop(0)
    return cleaned


def build_messages(db, history):
    history = clean_history(history)
    if not history or history[-1]["role"] != "user":
        raise ValueError("The last message must be a question from the user.")
    return [{"role": "system", "content": build_chat_system_prompt(db)}] + history


def check_citations(text, valid_ids):
    cited = [int(match) for match in CITATION_PATTERN.findall(text or "")]
    cited = list(dict.fromkeys(cited))
    valid = set(valid_ids)
    return {
        "cited_ids": [i for i in cited if i in valid],
        "invented_ids": [i for i in cited if i not in valid],
    }


def stream_answer(db, history):
    """Generator of text chunks; errors become a readable message."""
    messages = build_messages(db, history)
    try:
        yield from ollama_client.chat_stream(messages)
    except ollama_client.OllamaError as error:
        yield f"\n\n[AI unavailable: {error}]"


def answer(db, history):
    messages = build_messages(db, history)
    text = ollama_client.chat_text(messages)
    valid_ids = [f["id"] for f in build_ai_context(db)["findings"]]
    return {"answer": text, **check_citations(text, valid_ids)}
