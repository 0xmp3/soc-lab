"""The agent: prompts, guardrails, model client, executor, loop."""

from .executor import DryRunExecutor, ElasticExecutor, QueryResult
from .guardrails import (
    Action,
    ActionGate,
    GuardrailError,
    TokenBudget,
    validate_query,
)
from .loop import Investigation, investigate
from .model import ChatModel, Completion, ScriptedModel, strip_fences

__all__ = [
    "Action",
    "ActionGate",
    "ChatModel",
    "Completion",
    "DryRunExecutor",
    "ElasticExecutor",
    "GuardrailError",
    "Investigation",
    "QueryResult",
    "ScriptedModel",
    "TokenBudget",
    "investigate",
    "strip_fences",
    "validate_query",
]
