"""One vocabulary for detections, shared by the prompt and the response policy.

Before this existed, the two sides disagreed: the prompt invited the model to coin a
detection name ("or a short kebab-case name of your own"), and the response policy matched
exact strings. The model would invent `ssh-authorized-keys-injection`, the policy knew only
`ssh-authorized-keys-write`, and the finding that correctly identified the attack was refused
for a naming reason. Two subsystems, two vocabularies, silently incompatible.

The fix is not fuzzy matching on model output — that would let text shape decisions. The fix
is that the names are defined once, here, and both sides import them: the prompt enumerates
them so the model has no reason to invent, and the policy triggers on exactly this set.

`action` is the containment action a detection may provoke, or None for detections that are
worth reporting but never worth acting on automatically.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Detection:
    name: str
    description: str
    action: str | None = None


DETECTIONS: tuple[Detection, ...] = (
    Detection(
        "ssh-authorized-keys-write",
        "attacker wrote a key into authorized_keys, establishing persistence",
        action="isolate_host",
    ),
    Detection(
        "busybox-payload-fetch",
        "busybox/wget command fetching a remote payload, the Mirai dropper pattern",
        action="isolate_host",
    ),
    Detection(
        "iot-default-credentials",
        "successful logins using factory-default IoT credentials",
        action="isolate_host",
    ),
    Detection(
        "ssh-bruteforce-burst",
        "a burst of failed logins from one source",
        action="isolate_host",
    ),
    Detection(
        "credential-stuffing-multi-ip",
        "many sources sharing one credential, no success",
        action=None,
    ),
    Detection(
        "malware-payload-downloads",
        "repeated downloads of the same payload hash",
        action=None,
    ),
    Detection(
        "port-scan",
        "port scanning against the sensor",
        action=None,
    ),
)

BY_NAME: dict[str, Detection] = {d.name: d for d in DETECTIONS}


def action_triggers() -> dict[str, str]:
    """detection name -> action, for the detections that may provoke one."""
    return {d.name: d.action for d in DETECTIONS if d.action}


def names() -> list[str]:
    return [d.name for d in DETECTIONS]


def render_for_prompt() -> str:
    """The list the triage prompt hands to the model, so both sides use one vocabulary."""
    lines = []
    for detection in DETECTIONS:
        acted = "" if detection.action else "  (report only, never auto-acts)"
        lines.append(f"  {detection.name:<32} {detection.description}{acted}")
    return "\n".join(lines)
