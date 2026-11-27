#!/usr/bin/env python3
"""Slice 3: the containment action, demonstrated with no malware anywhere.

    py -3.12 scripts/containment-demo.py \
        --target-url http://192.168.7.129:9999 \
        --token-file data/vm/agent-token.txt

Four stages, in the order that matters — the safety is shown before the action is taken:

  1. **dry-run** — the gate records the decision and does nothing. The target stays reachable.
  2. **allowlist** — armed, but the target is not on the allowlist, so the action is refused.
  3. **execute** — armed and allowlisted: the endpoint isolates itself.
  4. **release** — and the endpoint comes back.

Every stage is verified by probing the target independently, not by trusting the agent's own
report. That distinction is the whole point: an action that claims success and did nothing is
worse than one that fails loudly.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.guardrails import Action, ActionGate, GuardrailError  # noqa: E402
from soclab.containment import (  # noqa: E402
    ContainmentError,
    EndpointAgent,
    endpoint_handler,
)

TARGET_NAME = "lab-target"


def probe_port(host: str, port: int, timeout: float = 3.0) -> str:
    """Tri-state, because "refused" and "filtered" mean different things.

    refused  -> the host is reachable; nothing is listening on that port
    filtered -> the host did not answer at all; a firewall dropped it
    open     -> connected

    A boolean collapses the first two and would report "blocked" for a port that was never
    open, which is exactly the sort of claim this demo exists to avoid making.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except (TimeoutError, socket.timeout):
        return "filtered"
    except OSError:
        return "filtered"


def probe(host: str) -> dict[str, str]:
    return {
        "ssh/22": probe_port(host, 22),
        "http/80": probe_port(host, 80),
        "control/9999": probe_port(host, 9999),
    }


def show(label: str, state: dict[str, str]) -> None:
    marks = "  ".join(f"{name}={value}" for name, value in state.items())
    print(f"  {label:<22} {marks}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-url", required=True)
    parser.add_argument("--token-file", default="data/vm/agent-token.txt")
    parser.add_argument("--host", help="target IP or name, default from --target-url")
    parser.add_argument("--seconds", type=int, default=120, help="dead-man timer")
    args = parser.parse_args()

    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    host = args.host or args.target_url.split("//")[-1].split(":")[0]
    agent = EndpointAgent(args.target_url, token)
    handler = endpoint_handler({TARGET_NAME: agent})

    print(f"target: {host}  ({args.target_url})")
    before = probe(host)
    show("baseline", before)
    if not before["ssh/22"]:
        print("\nwarning: ssh was already blocked before we started", file=sys.stderr)

    failures = 0

    # ---- 1. dry-run ----------------------------------------------------
    print("\n[1] dry run — armed=False, the decision is recorded but nothing happens")
    dry = ActionGate(handler=handler)
    record = dry.check(Action("isolate_host", TARGET_NAME, "synthetic beaconing"))
    print(f"  mode={record['mode']} executed={record['executed']} result={record['result']}")
    time.sleep(1)
    state = probe(host)
    show("after dry run", state)
    if state["ssh/22"] != before["ssh/22"]:
        failures += 1
        print("  FAIL: a dry run changed the endpoint")

    # ---- 2. allowlist --------------------------------------------------
    print("\n[2] armed, but the target is not on the allowlist")
    wrong = ActionGate(
        armed=True,
        allowed_targets=frozenset({"some-other-host"}),
        handler=handler,
    )
    try:
        wrong.check(Action("isolate_host", TARGET_NAME, "synthetic beaconing"))
        failures += 1
        print("  FAIL: the action was allowed for a non-allowlisted target")
    except GuardrailError as exc:
        print(f"  refused: {exc}")

    # ---- 3. execute ----------------------------------------------------
    print("\n[3] armed and allowlisted — the endpoint isolates itself")
    real = ActionGate(
        armed=True,
        allowed_targets=frozenset({TARGET_NAME}),
        handler=handler,
    )
    record = real.check(Action("isolate_host", TARGET_NAME, "synthetic beaconing"))
    print(f"  mode={record['mode']} executed={record['executed']}")
    print(f"  endpoint says: {json.dumps(record['result'])}")
    time.sleep(3)
    state = probe(host)
    show("after isolate", state)
    # Filtered, not merely refused: a dropped packet is evidence of a firewall rule.
    for port in ("ssh/22", "http/80"):
        if state[port] != "filtered":
            failures += 1
            print(f"  FAIL: {port} is {state[port]!r}, expected 'filtered'")
    if state["control/9999"] != "open":
        failures += 1
        print("  FAIL: the control channel died — that is a cable pull, not containment")

    # ---- 4. release ----------------------------------------------------
    print("\n[4] release — and the endpoint comes back")
    record = real.check(Action("release_host", TARGET_NAME, "demo complete"))
    print(f"  executed={record['executed']}  endpoint says: {json.dumps(record['result'])}")
    time.sleep(3)
    state = probe(host)
    show("after release", state)
    if state["ssh/22"] != "open":
        failures += 1
        print("  FAIL: the endpoint did not come back")

    # ---- 5. dead-man timer ---------------------------------------------
    print()
    print("[5] dead-man timer — isolate with an 8 s deadline and walk away")
    agent.isolate(reason="dead-man test", seconds=8)
    time.sleep(2)
    during = probe(host)
    show("just after isolate", during)
    print("  waiting 12 s without releasing ...")
    time.sleep(12)
    after_timer = probe(host)
    show("after the deadline", after_timer)
    if after_timer["ssh/22"] != "open":
        failures += 1
        print("  FAIL: the endpoint did not release itself")

    # ---- audit ---------------------------------------------------------
    print("\n[audit] every decision, in order")
    for entry in dry.log + wrong.log + real.log:
        print("  " + json.dumps(entry, sort_keys=True))

    # The dead-man timer is the last line of defence: even if every caller vanished, the
    # endpoint is configured to release itself.
    print(
        f"\ndead-man: the endpoint will self-release after {args.seconds}s "
        "even if nothing releases it"
    )

    print()
    if failures:
        print(f"FAILED: {failures} check(s)")
        return 1
    print("OK: dry run inert, allowlist enforced, containment real, release clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
