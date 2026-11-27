"""Render an EvalReport as markdown — the thing that goes in the README."""

from __future__ import annotations

from .metrics import EvalReport


def render_markdown(report: EvalReport) -> str:
    recall = report.recall
    fp = report.false_positives
    qv = report.query_validity
    cost = report.cost

    lines: list[str] = []
    lines.append("# Detection evaluation")
    lines.append("")
    lines.append(f"**{report.headline()}**")
    lines.append("")
    lines.append(f"- Model: `{report.model}`")
    lines.append(f"- Source: `{report.source}`")
    lines.append("")

    lines.append("## Detection recall")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append(f"| Campaigns labelled | {recall.total} |")
    lines.append(f"| Detected | {len(recall.detected)} |")
    lines.append(f"| Missed | {len(recall.missed)} |")
    lines.append(f"| Recall | **{recall.rate:.1%}** |")
    lines.append("")
    if recall.missed:
        lines.append("Missed campaigns:")
        lines.append("")
        for campaign in recall.missed:
            lines.append(
                f"- `{campaign.id}` ({campaign.kind}) — expected `{campaign.expected_detection}`"
            )
        lines.append("")

    lines.append("## False positives")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append(f"| Baseline hours | {fp.baseline_hours:.1f} |")
    lines.append(f"| Findings in baseline | {fp.count} |")
    lines.append(f"| **Per 24 h** | **{fp.per_24h:.1f}** |")
    lines.append(f"| Unclassified (outside any window) | {fp.unclassified} |")
    lines.append("")

    lines.append("## Query validity")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append(f"| Queries generated | {qv.total} |")
    lines.append(f"| Valid first try | {qv.valid} |")
    lines.append(f"| Parse failures | {qv.parse_failures} |")
    lines.append(f"| Execution failures | {qv.execution_failures} |")
    lines.append(f"| **Validity** | **{qv.rate:.1%}** |")
    lines.append("")

    lines.append("## Cost")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append(f"| Investigations | {cost.investigations} |")
    lines.append(f"| Prompt tokens | {cost.prompt_tokens} |")
    lines.append(f"| Completion tokens | {cost.completion_tokens} |")
    lines.append(f"| Tokens / investigation | {cost.tokens_per_investigation:.0f} |")
    lines.append(f"| Seconds / investigation | {cost.seconds_per_investigation:.1f} |")
    lines.append(f"| Tokens / second | {cost.tokens_per_second:.1f} |")
    lines.append("")

    if report.notes:
        lines.append("## Notes")
        lines.append("")
        for note in report.notes:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines)
