"""Guardrails — the port of the original's most interesting module.

The original `GUARDRAILS.py` was three things: an allowlist of MDE tables and fields, an
allowlist of models with their cost tiers, and a hard exit when either was violated. That
shape is right. What changes locally:

  * tables -> **indexes**, fields -> **ECS field paths**
  * the model allowlist becomes a **token budget** (there is no dollar cost to cap)
  * `exit(1)` becomes an exception, because a test suite needs to catch it
  * containment actions get an allowlist and default to dry-run

The point is not to make the model safe in general. It is to make the *blast radius* of a
bad generation small and legible: it can only read the honeypot index, it can only name
fields that exist, and it cannot spend more than its budget.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from ..sinks.elastic_bulk import MAPPING as _MAPPING

# ---- what the agent may read -------------------------------------------

ALLOWED_INDEXES: frozenset[str] = frozenset({"cowrie", "cowrie-*", "honeypot-*"})


def _flatten_mapping(props: dict, prefix: str = "") -> list[str]:
    out: list[str] = []
    for name, spec in props.items():
        path = f"{prefix}{name}"
        sub = spec.get("properties")
        if isinstance(sub, dict):
            out.extend(_flatten_mapping(sub, path + "."))
        else:
            out.append(path)
    return out


# Derived from the index mapping, not hand-written. A hand-maintained list drifts: the
# first version of this module predated the honeypot fields and silently rejected the
# agent's queries for them. Deriving means a field the index cannot store is a field the
# agent may not name, and adding a field to the mapping makes it queryable in one place.
ALLOWED_FIELDS: frozenset[str] = frozenset(
    _flatten_mapping(_MAPPING["mappings"]["properties"])
)

# ES|QL keywords and functions the agent is allowed to use. Anything else that looks like
# an identifier is treated as a field reference and must be in ALLOWED_FIELDS.
ALLOWED_KEYWORDS: frozenset[str] = frozenset(
    {
        "from", "where", "stats", "eval", "sort", "limit", "keep", "drop", "rename",
        "dissect", "grok", "enrich", "lookup", "join", "mv_expand", "row", "show",
        "and", "or", "not", "in", "like", "rlike", "is", "null", "true", "false",
        "by", "asc", "desc", "as", "on", "with", "metadata", "nulls", "first", "last",
        "count", "count_distinct", "sum", "avg", "min", "max", "median", "percentile",
        "std_dev", "values", "date_trunc", "date_format", "date_diff", "now", "to_string",
        "to_lower", "to_upper", "length", "substring", "concat", "coalesce", "case",
        "cidr_match", "starts_with", "ends_with", "contains", "split", "trim",
        "bucket", "round", "floor", "ceil", "abs", "mv_count", "mv_first", "mv_last",
        "mv_dedupe", "mv_sort", "mv_append", "mv_concat", "mv_median", "mv_sum",
        "mv_avg", "mv_min", "mv_max", "mv_pseries_weighted_sum", "mv_slice",
        "user_agent", "ip_location", "auto_bucket", "trange", "tbucket",
        "day", "hour", "minute", "second", "month", "year", "week", "quarter",
        "millisecond", "microsecond", "nanosecond",
    }
)

# Verbs that would make this a write path. The agent reads; it never writes.
FORBIDDEN_VERBS: tuple[str, ...] = (
    "delete", "update", "insert", "put", "post", "create", "drop index",
    "alter", "index", "bulk", "reindex", "shutdown", "close",
)

_STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_IDENTIFIER = re.compile(r"[A-Za-z_@][A-Za-z0-9_.@]*")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")

# Aliases the query defines itself: `STATS n = count()`, `EVAL x = ...`, `... AS y`.
# Every `identifier =` (but not `==`) is an alias; a STATS clause can define several.
# Without this, aggregation output columns are rejected as unknown fields.
_ALIAS = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")
_AS_ALIAS = re.compile(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
# `LIKE "%x%"` matches nothing in ES|QL and returns no error. Both quote styles.
_LIKE_WILDCARD = re.compile(r"""\bLIKE\s+(?:"([^"]*%[^"]*)"|'([^']*%[^']*)')""", re.I)

# Kusto verbs that look plausible and are not ES|QL. Named explicitly so the retry prompt
# can say what to use instead, rather than "unknown field SUMMARIZE".
KUSTO_VERBS: dict[str, str] = {
    "summarize": "STATS ... BY",
    "project": "KEEP",
    "extend": "EVAL",
    "take": "LIMIT",
    "top": "SORT ... DESC | LIMIT",
    "mv-expand": "MV_EXPAND",
    "datatable": "ROW",
    "print": "ROW",
    "union": "FROM a, b",
    "materialize": "(not available)",
    "toscalar": "(not available)",
    "bag_unpack": "(not available)",
    "mv-apply": "(not available)",
    "parse": "DISSECT or GROK",
    "render": "(not available)",
    "evaluate": "(not available)",
    "search": "FROM ... | WHERE",
    "find": "FROM ... | WHERE",
}


class GuardrailError(Exception):
    """Raised when a generated query or action violates a guardrail."""


# ---- query validation --------------------------------------------------


@dataclass
class QueryCheck:
    ok: bool
    reason: str | None = None
    index: str | None = None
    fields: tuple[str, ...] = ()

    def raise_if_bad(self) -> None:
        if not self.ok:
            raise GuardrailError(self.reason or "query rejected")


def _split_top_level(text: str) -> list[str]:
    """Split on commas that are not inside parentheses (percentile(a, 95) has one)."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


AGGREGATES = (
    "count", "count_distinct", "sum", "avg", "min", "max", "median",
    "percentile", "std_dev", "values",
)


def _check_wildcard_like(query: str) -> str | None:
    """Reject `LIKE "%...%"` — it matches nothing and returns no error.

    ES|QL's LIKE handles exact matches but appears to ignore `%` wildcards, which makes the
    query return zero rows silently. Zero rows is indistinguishable from "this never
    happened", so a detection built this way reports the absence of an attack that is present
    in the data. RLIKE is the correct operator and matches in both directions.
    """
    for match in _LIKE_WILDCARD.finditer(query):
        pattern = next((g for g in match.groups() if g), "")
        bare = pattern.strip("%").strip(".*")
        return (
            f"LIKE with a wildcard ({pattern[:40]}) returns no rows in ES|QL without an "
            f'error — use RLIKE ".*{bare}.*" instead'
        )
    return None


def _check_stats_aliases(query: str) -> str | None:
    """Every aggregate in a STATS clause needs an alias. Returns an error message or None."""
    for match in re.finditer(r"\bSTATS\b(.*?)(?:\||$)", query, re.IGNORECASE | re.DOTALL):
        clause = match.group(1)
        # Drop the grouping tail: `STATS a = count() BY x` -> `a = count()`
        grouped = re.split(r"\bBY\b", clause, maxsplit=1, flags=re.IGNORECASE)
        for part in _split_top_level(grouped[0]):
            has_aggregate = any(
                re.search(rf"\b{fn}\s*\(", part, re.IGNORECASE) for fn in AGGREGATES
            )
            if has_aggregate and "=" not in part:
                fn = next(
                    fn for fn in AGGREGATES if re.search(rf"\b{fn}\s*\(", part, re.IGNORECASE)
                )
                return (
                    f"aggregate `{part.strip()}` needs an alias: ES|QL requires "
                    f"`STATS n = {fn.upper()}(...) BY field`, not `STATS {fn}(...) BY field`"
                )
    return None


def validate_query(query: str) -> QueryCheck:
    """Check an ES|QL query against the index and field allowlists.

    Deliberately conservative: it rejects anything it cannot prove is a read of an allowed
    index over allowed fields. A false rejection costs one retry; a false acceptance costs
    the whole premise of the guardrail.
    """
    text = query.strip()
    if not text:
        return QueryCheck(False, "empty query")

    # Strip string literals first: a verb inside a quoted value is data, not a command.
    stripped = _STRING_LITERAL.sub('""', text)
    lowered = stripped.lower()

    for verb, replacement in KUSTO_VERBS.items():
        if re.search(rf"\b{re.escape(verb)}\b", lowered):
            return QueryCheck(
                False,
                f"{verb.upper()} is Kusto, not ES|QL — use {replacement}",
            )

    for verb in FORBIDDEN_VERBS:
        if re.search(rf"\b{re.escape(verb)}\b", lowered):
            return QueryCheck(False, f"forbidden verb {verb!r} in query")

    if not lowered.startswith("from "):
        return QueryCheck(False, "query must start with FROM <index>")

    # Index: the first token after FROM.
    match = re.match(r"from\s+([A-Za-z0-9_.\-*]+)", text, re.IGNORECASE)
    if not match:
        return QueryCheck(False, "could not parse the index after FROM")
    index = match.group(1)
    if index not in ALLOWED_INDEXES:
        return QueryCheck(
            False,
            f"index {index!r} is not allowed; allowed: {sorted(ALLOWED_INDEXES)}",
        )

    # ES|QL requires a pipe after the source. `FROM cowrie WHERE x` parses as a field
    # reference in some models' output and is rejected by the engine; catching it here means
    # the retry prompt can say what is wrong instead of the agent burning a turn on it.
    remainder = text[match.end() :].strip()
    if remainder and not remainder.startswith(("|", ",")):
        return QueryCheck(
            False,
            "ES|QL needs a pipe after the index: `FROM cowrie | WHERE ...`, not "
            f"`FROM cowrie {remainder.split()[0]} ...`",
        )

    # ES|QL requires every aggregate to be aliased: `STATS n = COUNT(*) BY x`. A model that
    # writes `STATS count() BY x` gets a 400 from the engine. Catching it here turns a
    # wasted round trip into a retry prompt that names the actual rule.
    stats_error = _check_stats_aliases(stripped)
    if stats_error:
        return QueryCheck(False, stats_error)

    # A wildcard LIKE returns an EMPTY RESULT SET, not an error. In a SOC report that reads as
    # "no evidence of this activity" — the worst possible failure, because it looks like an
    # answer. Verified against the live index: `LIKE "%busybox%"` returns 0 rows where
    # `RLIKE ".*busybox.*"` returns 285,897. Exact-match LIKE works fine.
    like_error = _check_wildcard_like(text)
    if like_error:
        return QueryCheck(False, like_error)

    # Fields: every remaining identifier must be a keyword, a function, an alias the query
    # defined, or an allowed field. The index token is blanked first, so a wildcard index
    # like `cowrie-*` is not re-read as a field named `cowrie`.
    aliases = set(_ALIAS.findall(stripped)) | set(_AS_ALIAS.findall(stripped))
    body = _NUMBER.sub("0", stripped)
    body = body[: match.start(1)] + " " + body[match.end(1) :]
    unknown: list[str] = []
    seen: list[str] = []
    for token in _IDENTIFIER.findall(body):
        lowered_token = token.lower()
        if lowered_token in ALLOWED_KEYWORDS:
            continue
        if token in ALLOWED_FIELDS:
            seen.append(token)
            continue
        if token in aliases:
            continue
        unknown.append(token)

    if unknown:
        unique = sorted(set(unknown))
        return QueryCheck(
            False,
            f"unknown field(s) {unique}; allowed: {sorted(ALLOWED_FIELDS)}",
            index=index,
        )

    return QueryCheck(True, index=index, fields=tuple(sorted(set(seen))))


# ---- token budget ------------------------------------------------------


@dataclass
class TokenBudget:
    """The local replacement for the original's cost ceiling."""

    max_tokens: int = 200_000
    used_prompt: int = 0
    used_completion: int = 0

    @property
    def used(self) -> int:
        return self.used_prompt + self.used_completion

    @property
    def remaining(self) -> int:
        return max(0, self.max_tokens - self.used)

    def charge(self, prompt_tokens: int, completion_tokens: int) -> None:
        if self.used + prompt_tokens + completion_tokens > self.max_tokens:
            raise GuardrailError(
                f"token budget exhausted: {self.used} used of {self.max_tokens}, "
                f"request needed {prompt_tokens + completion_tokens}"
            )
        self.used_prompt += prompt_tokens
        self.used_completion += completion_tokens


# ---- containment actions -----------------------------------------------


@dataclass(frozen=True, slots=True)
class Action:
    name: str
    target: str
    reason: str


ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {"isolate_host", "release_host", "block_ip", "collect_forensics", "open_case", "monitor"}
)

# Actions that change state. Everything else is a note in the case file.
STATEFUL_ACTIONS: frozenset[str] = frozenset({"isolate_host", "release_host", "block_ip"})


@dataclass
class ActionGate:
    """Every stateful action is dry-run unless explicitly armed.

    In the original this was an MDE `isolate` API call against a real tenant. Here it is a
    call against a throwaway VM, and the gate is what stops a prompt injection in a
    honeypot log from isolating the host you are working on.

    The gate is policy; a handler is mechanism. Without a handler a stateful action is
    recorded as `executed: false` with `mode: armed`, so a missing wiring shows up as a
    failure rather than a silent no-op that looks like success.
    """

    armed: bool = False
    allowed_targets: frozenset[str] = frozenset()
    handler: Callable[[str, str, str], dict] | None = None
    log: list[dict] = field(default_factory=list)

    def check(self, action: Action) -> dict:
        if action.name not in ALLOWED_ACTIONS:
            raise GuardrailError(f"action {action.name!r} is not allowed")
        if action.name in STATEFUL_ACTIONS:
            if not self.armed:
                record = {
                    "action": action.name,
                    "target": action.target,
                    "reason": action.reason,
                    "executed": False,
                    "mode": "dry-run",
                    "result": None,
                }
                self.log.append(record)
                return record
            if action.target not in self.allowed_targets:
                raise GuardrailError(
                    f"target {action.target!r} is not in the armed allowlist "
                    f"{sorted(self.allowed_targets)}"
                )

        record = {
            "action": action.name,
            "target": action.target,
            "reason": action.reason,
            "executed": action.name in STATEFUL_ACTIONS,
            "mode": "armed" if self.armed else "dry-run",
            "result": None,
        }
        if record["executed"]:
            if self.handler is None:
                record["executed"] = False
                record["result"] = {"error": "no handler wired"}
            else:
                try:
                    record["result"] = self.handler(
                        action.name, action.target, action.reason
                    )
                except Exception as exc:  # surfaced, then audited — never swallowed
                    record["executed"] = False
                    record["result"] = {"error": f"{type(exc).__name__}: {exc}"}
        self.log.append(record)
        return record


def audit(records: Iterable[dict]) -> str:
    """One line per action, for the audit log."""
    import json

    return "\n".join(json.dumps(r, sort_keys=True) for r in records)
