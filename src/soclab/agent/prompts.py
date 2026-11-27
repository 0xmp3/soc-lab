"""Prompts — ported from the original's `PROMPT_MANAGEMENT.py`, retargeted.

What changed and why:

  * MDE tables (`DeviceProcessEvents`, …) -> honeypot/ECS fields. The original hunted
    endpoint telemetry; this hunts SSH and Telnet interaction.
  * **Sentinel KQL (Kusto) -> ES|QL.** Not a rename: `summarize` becomes `STATS ... BY`,
    `project` becomes `KEEP`, `extend` becomes `EVAL`, and the pipe order is stricter.
  * `response_format={"type": "json_object"}` -> a JSON schema, which llama.cpp can compile
    into a grammar. That is strictly better than the original: the model cannot emit
    malformed JSON at all, rather than being asked nicely not to.

The findings schema is the original's, field for field, because it was well designed.
"""

from __future__ import annotations

from ..vocabulary import render_for_prompt

# ---- the findings contract ---------------------------------------------

FINDINGS_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "detection": {"type": "string"},
                    "src_ips": {"type": "array", "items": {"type": "string"}},
                    "sensor": {"type": "string"},
                    "mitre": {
                        "type": "object",
                        "properties": {
                            "tactic": {"type": "string"},
                            "technique": {"type": "string"},
                            "sub_technique": {"type": "string"},
                            "id": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["tactic", "technique", "id"],
                    },
                    "log_lines": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"enum": ["Low", "Medium", "High"]},
                    "recommendations": {
                        "type": "array",
                        "items": {
                            "enum": ["pivot", "create incident", "monitor", "ignore"]
                        },
                    },
                    "indicators_of_compromise": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "notes": {"type": "string"},
                },
                "required": ["title", "description", "detection", "src_ips", "sensor", "confidence", "recommendations"],
            },
        }
    },
    "required": ["findings"],
}

# ---- query generation --------------------------------------------------

QUERY_SYSTEM = """\
You write ES|QL queries against a honeypot index named `cowrie`.

The index holds SSH and Telnet interaction records. Available fields, and nothing else:

  @timestamp            date      when the event happened (UTC)
  event.action          keyword   e.g. cowrie.login.failed, cowrie.login.success,
                                  cowrie.session.connect, cowrie.command.input,
                                  cowrie.session.file_download
  event.category        keyword   authentication | network | process | file
  event.outcome         keyword   success | failure
  source.ip             ip        attacker address
  source.port           long      attacker source port
  destination.port      long      honeypot port (22 ssh, 23 telnet)
  network.protocol      keyword   ssh | telnet
  user.name             keyword   username the attacker tried
  process.command_line  wildcard  command the attacker ran
  url.full              wildcard  URL of a downloaded payload
  file.hash.sha256      keyword   hash of a downloaded payload
  observer.name         keyword   sensor name
  honeypot.eventid      keyword   raw Cowrie event id
  honeypot.session      keyword   session id
  message               wildcard  raw log message

Rules:
- Start with `FROM cowrie`. A pipe is mandatory before the first command:
  `FROM cowrie | WHERE ...`, never `FROM cowrie WHERE ...`.
- Use only the fields above. Inventing a field is a hard failure.
- **Every aggregate needs an alias.** `STATS n = COUNT(*) BY source.ip`, never
  `STATS count() BY source.ip`.
- Commands: `STATS <alias> = AGG(...) BY field`, `WHERE`, `EVAL x = ...`, `KEEP a, b`,
  `SORT x DESC`, `LIMIT n`. There is no `summarize`, no `project`, no `extend`.
- `COUNT(*)` counts everything; `COUNT(field)` counts non-null values.
- Return the query only. No prose, no markdown fences, no explanation.

Worked examples. These are real queries against this index:

  Question: How many events are there in total?
  FROM cowrie | STATS n = COUNT(*)

  Question: Which source IP sent the most failed logins?
  FROM cowrie | WHERE event.action == "cowrie.login.failed" | STATS attempts = COUNT(*) BY source.ip | SORT attempts DESC | LIMIT 5

  Question: Which usernames were tried most often?
  FROM cowrie | WHERE event.action == "cowrie.login.failed" | STATS n = COUNT(*) BY user.name | SORT n DESC | LIMIT 10

  Question: Who downloaded the same file hash more than once?
  FROM cowrie | WHERE event.action == "cowrie.session.file_download" | STATS n = COUNT(*) BY file.hash.sha256, source.ip | SORT n DESC | LIMIT 10

  Question: How did the event count change by hour?
  FROM cowrie | EVAL hour = date_trunc(1 hour, @timestamp) | STATS n = COUNT(*) BY hour | SORT hour ASC

  Question: Are there commands containing busybox?
  FROM cowrie | WHERE process.command_line LIKE "*busybox*" | KEEP @timestamp, source.ip, process.command_line
"""

QUERY_USER = """\
Question: {question}

Write one ES|QL query that answers it. Return the query only.
"""

QUERY_RETRY_USER = """\
That query was rejected: {error}

Question: {question}

Return a corrected ES|QL query only, using only the listed fields.
"""

# ---- triage ------------------------------------------------------------

TRIAGE_SYSTEM = """\
You are a threat hunting analyst reviewing honeypot telemetry.

You will be given a question, the ES|QL query that was run, and its results. Decide what,
if anything, is worth reporting.

Guidance:
- Background scanning is constant in this data. A single failed login is not a finding.
- A finding needs a pattern: a burst, a success after many failures, a payload download,
  shell metacharacters in a credential field, or many sources sharing a credential set.
- Map to MITRE ATT&CK. Brute force is T1110; default credentials are T1078.001; a payload
  download is T1105; command injection is T1059.
- If nothing is worth reporting, return an empty findings array. That is a valid answer and
  a common one.
- `detection` must be exactly one of the names below. Do not invent a name: an unknown
  detection cannot be acted on, so the finding will be recorded and ignored.
""" + render_for_prompt() + """
- Quote the specific log lines that justify the finding in `log_lines`.
- Put every attacker source address the finding is about in `src_ips`. A finding with no
  source address cannot be attributed or graded, so it will be discarded.
- Put the sensor that produced the evidence (the `observer.name` value) in `sensor`. It is
  used to resolve which system this finding is about; a finding without it cannot be acted on.
"""

TRIAGE_USER = """\
Question: {question}

Query:
{query}

Results ({row_count} rows):
{results}

Return findings as JSON matching the schema.
"""


def render_results(columns: list[str], rows: list[list], limit: int = 12) -> str:
    """Compact table for the prompt.

    Cells are truncated hard. Honeypot command lines are attacker-controlled and can be
    kilobytes long — an `ssh-rsa` blob in a handful of rows is enough to exceed an 8k
    context on its own, which is exactly what happened before this cap existed.
    """
    cell_cap = 160
    if not rows:
        return "(no rows)"
    lines = [" | ".join(columns)]
    for row in rows[:limit]:
        cells = []
        for value in row:
            text = "" if value is None else str(value)
            if len(text) > cell_cap:
                text = text[:cell_cap] + f"...[{len(text)} chars]"
            cells.append(text)
        lines.append(" | ".join(cells))
    if len(rows) > limit:
        lines.append(f"... {len(rows) - limit} more rows")
    return "\n".join(lines)
