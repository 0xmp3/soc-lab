"""Response policy: turning a finding into a containment action, safely.

The split matters more than the code.

  * The **model** produces a finding and may *recommend* actions. Recommendations are
    advisory text from an untrusted source — they are parsed from a JSON document the model
    wrote, and the model has just spent a turn reading attacker-controlled log lines.
  * The **policy** decides. It is deterministic, in code, and testable: a mapping from
    detection name to action, a confidence floor, and an inventory lookup.
  * The **inventory** resolves the target. The model never names a host, because the model
    sees attacker IPs and a hint-line injection and the difference between "isolate the
    attacker" and "isolate our endpoint" is one word.

A finding about attacker traffic is a finding about *our* sensor that observed it. So the
action targets the sensor's asset, resolved by the inventory, never by the model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .agent.guardrails import Action
from .eval.metrics import Finding
from .vocabulary import action_triggers

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True, slots=True)
class Asset:
    """A host we own and are willing to contain."""

    name: str
    sensor: str
    address: str = ""
    note: str = ""


@dataclass
class AssetInventory:
    """The set of hosts the agent is permitted to name as a target.

    Deliberately small and explicit. An inventory built from model output is not an
    inventory, it is an instruction.
    """

    assets: dict[str, Asset] = field(default_factory=dict)

    @classmethod
    def from_assets(cls, assets: Iterable[Asset]) -> "AssetInventory":
        return cls({a.name: a for a in assets})

    def for_sensor(self, sensor: str) -> Asset | None:
        if not sensor:
            return None
        for asset in self.assets.values():
            if asset.sensor.lower() == sensor.lower():
                return asset
        return None

    def names(self) -> frozenset[str]:
        return frozenset(self.assets)


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome of evaluating one finding, including refusals.

    A refusal is a first-class result: "we saw this and chose not to act" is exactly what an
    auditor needs, and it is what distinguishes a policy from a filter.
    """

    action: Action | None
    reason: str
    decided_by: str = "policy"

    @property
    def allowed(self) -> bool:
        return self.action is not None


@dataclass
class ContainmentPolicy:
    """Deterministic: same finding, same decision, every time."""

    inventory: AssetInventory
    triggers: dict[str, str] = field(default_factory=action_triggers)
    min_confidence: str = "High"

    def _confidence_ok(self, confidence: str) -> bool:
        have = CONFIDENCE_ORDER.get(str(confidence).strip().lower(), 0)
        need = CONFIDENCE_ORDER.get(self.min_confidence.strip().lower(), 2)
        return have >= need

    def decide(self, finding: Finding) -> Decision:
        detection = (finding.detection or "").strip()
        if not detection:
            return Decision(None, "finding has no detection name to trigger on")

        action_name = self.triggers.get(detection)
        if action_name is None:
            return Decision(
                None,
                f"detection {detection!r} is not in the containment policy "
                f"(known: {sorted(self.triggers)})",
            )

        if not self._confidence_ok(finding.confidence):
            return Decision(
                None,
                f"confidence {finding.confidence!r} is below the floor {self.min_confidence!r}",
            )

        # Recommendations from the model are recorded but never obeyed. If the model asked
        # for something the policy did not, that divergence is the interesting signal.
        if finding.recommendations and "ignore" in {r.lower() for r in finding.recommendations}:
            return Decision(
                None,
                "model recommended 'ignore'; policy defers to that as a lower-risk choice",
            )

        asset = self.inventory.for_sensor(finding.sensor or "")
        if asset is None:
            return Decision(
                None,
                f"no asset in the inventory for sensor {finding.sensor!r}; "
                f"inventory knows sensors "
                f"{sorted({a.sensor for a in self.inventory.assets.values()})}",
            )

        return Decision(
            Action(
                name=action_name,
                target=asset.name,
                reason=f"{detection} at {finding.confidence} confidence on sensor "
                f"{finding.sensor}",
            ),
            f"policy {detection!r} -> {action_name} on {asset.name}",
        )

    def decide_all(self, findings: Iterable[Finding]) -> list[Decision]:
        return [self.decide(f) for f in findings]
