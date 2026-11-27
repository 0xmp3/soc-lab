"""The four numbers.

Everything else in this project is scaffolding for these:

  1. detection recall over labelled campaigns
  2. false positives per 24 h of baseline traffic
  3. query validity — % of generated queries that parse and execute first time
  4. tokens and seconds per investigation

Each is computed from explicit inputs, so a number in the report can always be traced back
to the findings and labels that produced it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Sequence

from ..labels import Campaign, LabelSet


@dataclass(frozen=True, slots=True)
class Finding:
    """One thing the agent decided was worth reporting."""

    id: str
    title: str
    detection: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    src_ips: tuple[str, ...] = ()
    sensor: str | None = None
    confidence: str = "Medium"
    mitre: str | None = None
    evidence: tuple[str, ...] = ()
    recommendations: tuple[str, ...] = ()

    def overlaps(self, campaign: Campaign) -> bool:
        # A finding without a time window is not disqualified: the agent reports what it
        # found, and matching then rests on the detection name and the source address.
        # Requiring a window the model was never asked for would report recall as zero.
        if self.start is None or self.end is None:
            return True
        return self.start <= campaign.end and self.end >= campaign.start


# ---- 1. recall ---------------------------------------------------------


@dataclass
class RecallResult:
    detected: list[Campaign] = field(default_factory=list)
    missed: list[Campaign] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.detected) + len(self.missed)

    @property
    def rate(self) -> float:
        return len(self.detected) / self.total if self.total else 0.0


def finding_matches_campaign(finding: Finding, campaign: Campaign) -> bool:
    """Did this finding surface *this* campaign?

    Attribution is by source address, not by name. The query prompt deliberately lets the
    model coin a detection name when none of the suggested ones fit, so requiring the names
    to agree measures taxonomy compliance rather than detection — the first version of this
    function scored 0% recall on findings that had correctly identified all three campaigns.

    Name agreement is still reported, as a secondary signal, by `detection_names`.
    """
    if not finding.overlaps(campaign):
        return False
    if finding.src_ips and campaign.src_ips:
        return bool(set(finding.src_ips) & set(campaign.src_ips))
    if finding.detection and campaign.expected_detection:
        return finding.detection == campaign.expected_detection
    return False


def detection_names(
    result: RecallResult, findings: Iterable[Finding]
) -> list[tuple[str, str, str | None]]:
    """For each detected campaign, the expected detection name and the one actually used."""
    findings = list(findings)
    out: list[tuple[str, str, str | None]] = []
    for campaign in result.detected:
        used = next(
            (
                f.detection
                for f in findings
                if finding_matches_campaign(f, campaign) and f.detection
            ),
            None,
        )
        out.append((campaign.id, campaign.expected_detection or "", used))
    return out


def recall(campaigns: Sequence[Campaign], findings: Iterable[Finding]) -> RecallResult:
    findings = list(findings)
    result = RecallResult()
    for campaign in campaigns:
        if any(finding_matches_campaign(f, campaign) for f in findings):
            result.detected.append(campaign)
        else:
            result.missed.append(campaign)
    return result


# ---- 2. false positives ------------------------------------------------


@dataclass
class FalsePositiveResult:
    count: int = 0
    baseline_hours: float = 0.0
    unclassified: int = 0
    baseline_ips: int = 0

    @property
    def per_24h(self) -> float:
        if self.baseline_hours <= 0:
            return 0.0
        return self.count / self.baseline_hours * 24.0


def false_positives(findings: Iterable[Finding], labels: LabelSet) -> FalsePositiveResult:
    """Count findings that land on sources belonging to no labelled campaign.

    In honeypot captures there is no silent window — background scanning never stops — so
    baselining by time would either find no baseline at all or measure noise against itself.
    Baselining by *source* is the honest version: an IP that never joins a labelled campaign
    is the background population.

    A finding here is not proven benign. It is a finding we did not label, which is why the
    count is reported alongside the caveat rather than as a purity score.
    """
    findings = list(findings)
    baseline_ips = set(labels.baseline_ips)
    result = FalsePositiveResult(
        baseline_hours=labels.baseline_hours, baseline_ips=len(baseline_ips)
    )
    for finding in findings:
        if any(finding_matches_campaign(finding, c) for c in labels.campaigns):
            continue
        if finding.src_ips and baseline_ips:
            if all(ip in baseline_ips for ip in finding.src_ips):
                result.count += 1
                continue
        elif finding.start is not None and labels.in_baseline(finding.start):
            result.count += 1
            continue
        result.unclassified += 1
    return result


# ---- 3. query validity -------------------------------------------------


@dataclass(frozen=True, slots=True)
class QueryAttempt:
    prompt: str
    query: str
    parsed: bool
    executed: bool
    error: str | None = None

    @property
    def valid_first_try(self) -> bool:
        return self.parsed and self.executed


@dataclass
class QueryValidityResult:
    total: int = 0
    valid: int = 0
    parse_failures: int = 0
    execution_failures: int = 0

    @property
    def rate(self) -> float:
        return self.valid / self.total if self.total else 0.0


def query_validity(attempts: Iterable[QueryAttempt]) -> QueryValidityResult:
    result = QueryValidityResult()
    for attempt in attempts:
        result.total += 1
        if attempt.valid_first_try:
            result.valid += 1
        elif not attempt.parsed:
            result.parse_failures += 1
        else:
            result.execution_failures += 1
    return result


# ---- 4. cost -----------------------------------------------------------


@dataclass
class CostResult:
    investigations: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def tokens_per_investigation(self) -> float:
        return self.total_tokens / self.investigations if self.investigations else 0.0

    @property
    def seconds_per_investigation(self) -> float:
        return self.seconds / self.investigations if self.investigations else 0.0

    @property
    def tokens_per_second(self) -> float:
        return self.completion_tokens / self.seconds if self.seconds > 0 else 0.0


# ---- the report --------------------------------------------------------


@dataclass
class EvalReport:
    recall: RecallResult
    false_positives: FalsePositiveResult
    query_validity: QueryValidityResult
    cost: CostResult
    model: str = "unknown"
    source: str = "unknown"
    notes: list[str] = field(default_factory=list)

    def headline(self) -> str:
        return (
            f"{self.recall.rate:.0%} recall over {self.recall.total} labelled campaigns, "
            f"{self.false_positives.per_24h:.1f} false positives per 24 h of baseline, "
            f"{self.query_validity.rate:.0%} queries valid first try, "
            f"{self.cost.tokens_per_investigation:.0f} tokens / "
            f"{self.cost.seconds_per_investigation:.1f} s per investigation"
        )
