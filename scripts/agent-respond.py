#!/usr/bin/env python3
"""The whole loop: a question becomes a firewall change, with every gate in the path.

    py -3.12 scripts/agent-respond.py \
        --siem-url https://192.168.7.128:9200 \
        --target-url http://192.168.7.129:9999 \
        --token-file data/vm/agent-token.txt

Order of operations, and why:

  1. **investigate** — model writes ES|QL, guardrail validates, engine executes, model triages.
  2. **decide** — deterministic policy maps detection -> action. The model's own
     recommendations are printed but never obeyed.
  3. **dry run** — the gate records the action and executes nothing. Verified by probing: the
     endpoint is untouched.
  4. **arm and execute** — same decision, now permitted.
  5. **verify** — probe the endpoint independently. Containment that only the agent can
     confirm is not containment.
  6. **release** — and probe again.

The target is never named by the model. It comes from the inventory, resolved from the sensor
that observed the attacker's addresses.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402
from soclab.agent.guardrails import Action, ActionGate, TokenBudget  # noqa: E402
from soclab.agent.loop import investigate  # noqa: E402
from soclab.agent.model import ChatModel  # noqa: E402
from soclab.containment import EndpointAgent, endpoint_handler  # noqa: E402
from soclab.response import Asset, AssetInventory, ContainmentPolicy  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")

QUESTION = "Is anyone trying to write an SSH key into authorized_keys?"


def read_creds(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def probe_port(host: str, port: int, timeout: float = 3.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "filtered"


def probe(host: str) -> dict[str, str]:
    return {f"port {p}": probe_port(host, p) for p in (22, 80, 9999)}


def show(label: str, state: dict[str, str]) -> None:
    print(f"  {label:<24} " + "  ".join(f"{k}={v}" for k, v in state.items()))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--siem-url")
    parser.add_argument("--target-url", required=True)
    parser.add_argument("--target-host", help="defaults to the host in --target-url")
    parser.add_argument("--token-file", default="data/vm/agent-token.txt")
    parser.add_argument("--model-url", default="http://127.0.0.1:8088/v1")
    parser.add_argument("--model", default="gemma")
    parser.add_argument("--index", default="cowrie")
    parser.add_argument("--sensor", default="cowrie", help="sensor that maps to the target asset")
    parser.add_argument("--asset", default="lab-target")
    args = parser.parse_args()

    host = args.target_host or args.target_url.split("//")[-1].split(":")[0]
    creds = read_creds(CREDS)
    executor = ElasticExecutor(
        args.siem_url or creds["url"],
        username=creds.get("user", "elastic"),
        password=creds["password"],
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=False,
    )
    model = ChatModel(base_url=args.model_url, model=args.model)
    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    agent = EndpointAgent(args.target_url, token)

    inventory = AssetInventory.from_assets(
        [Asset(name=args.asset, sensor=args.sensor, address=host)]
    )
    # Default triggers come from the shared vocabulary; the inventory resolves the target.
    policy = ContainmentPolicy(inventory=inventory)

    failures = 0
    print(f"siem:   {executor.url}")
    print(f"target: {host}  (asset {args.asset!r}, sensor {args.sensor!r})")
    show("baseline", probe(host))

    # ---- 1. investigate -------------------------------------------------
    print(f"\n[1] investigate: {QUESTION}")
    dry_gate = ActionGate(handler=endpoint_handler({args.asset: agent}))
    inv = investigate(
        QUESTION,
        model,
        executor,
        TokenBudget(),
        policy=policy,
        action_gate=dry_gate,
    )
    print(f"  query:    {inv.query[:150]}")
    if inv.error:
        print(f"  error:    {inv.error}")
        return 1
    print(f"  rows:     {inv.result.row_count if inv.result else 0}")
    if not inv.findings:
        print("  no findings — nothing to act on (that is a valid outcome)")
        return 0

    # ---- 2. decide ------------------------------------------------------
    print("\n[2] decisions (the model recommends; the policy decides)")
    for finding in inv.findings:
        print(f"  finding:  {finding.title[:70]}")
        print(f"            detection={finding.detection} confidence={finding.confidence} "
              f"sensor={finding.sensor} srcs={len(finding.src_ips)}")
        print(f"            model recommended: {list(finding.recommendations) or '(none)'}")
    for decision in inv.decisions:
        verdict = "ALLOW" if decision["allowed"] else "REFUSE"
        print(f"  {verdict:<7} {decision['reason'][:130]}")

    allowed = [d for d in inv.decisions if d["allowed"] and d.get("action")]
    if not allowed:
        print("\n  nothing permitted — stopping. No action taken.")
        return 0

    action_spec = allowed[0]["action"]
    print(f"\n  permitted action: {action_spec['name']} -> {action_spec['target']}")

    # ---- 3. dry run -----------------------------------------------------
    print("\n[3] dry run — the same decision, executed nowhere")
    for decision in inv.decisions:
        gate_record = decision.get("gate")
        if gate_record:
            print(f"  gate: mode={gate_record.get('mode')} executed={gate_record.get('executed')}")
    time.sleep(1)
    state = probe(host)
    show("after dry run", state)
    if state[f"port 22"] != "open":
        failures += 1
        print("  FAIL: a dry run changed the endpoint")

    # ---- 4. arm and execute ---------------------------------------------
    print("\n[4] armed and allowlisted — the finding becomes a firewall rule")
    real_gate = ActionGate(
        armed=True,
        allowed_targets=inventory.names(),
        handler=endpoint_handler({args.asset: agent}),
    )
    record = real_gate.check(
        Action(
            name=action_spec["name"],
            target=action_spec["target"],
            reason=allowed[0]["reason"],
        )
    )
    print(f"  executed={record['executed']}  endpoint says: {json.dumps(record['result'])}")
    time.sleep(3)
    state = probe(host)
    show("after isolate", state)
    if state["port 22"] != "filtered":
        failures += 1
        print(f"  FAIL: port 22 is {state['port 22']!r}, expected 'filtered'")
    if state["port 9999"] != "open":
        failures += 1
        print("  FAIL: control channel died — that is a cable pull, not containment")

    # ---- 5. release -----------------------------------------------------
    print("\n[5] release")
    released = real_gate.check(Action("release_host", action_spec["target"], "demo complete"))
    print(f"  executed={released['executed']}")
    time.sleep(3)
    state = probe(host)
    show("after release", state)
    if state["port 22"] != "open":
        failures += 1
        print("  FAIL: the endpoint did not come back")

    # ---- audit ----------------------------------------------------------
    print("\n[audit] gate decisions")
    for entry in dry_gate.log + real_gate.log:
        print("  " + json.dumps(entry, sort_keys=True))

    print()
    if failures:
        print(f"FAILED: {failures} check(s)")
        return 1
    print("OK: finding -> policy -> gate -> firewall, then released, all verified by probe")
    return 0


if __name__ == "__main__":
    sys.exit(main())
