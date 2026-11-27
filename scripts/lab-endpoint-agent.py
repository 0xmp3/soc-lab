#!/usr/bin/env python3
"""A minimal endpoint containment agent, for the lab target VM only.

Mirrors what MDE's isolate actually does: an agent on the host receives a command and applies
network containment itself, keeping the control channel alive. It is *not* a cable pull.

Safety properties, each deliberate:

  * **Token-authenticated.** A shared secret in /etc/lab-agent/token, compared with
    hmac.compare_digest. No token, no action.
  * **Reversible.** `release` removes every rule it added; nothing is one-way.
  * **Bounded.** Isolate starts a dead-man timer (default 300 s). A crashed controller cannot
    leave the target dark forever.
  * **Idempotent.** Isolating an isolated host is a no-op that reports the existing state.
  * **Loopback and the control port survive**, so the agent can always be reached to undo it.
  * **Audited.** Every action appends a line to /var/log/lab-agent.log with the reason.

Run it on the target:

    sudo install -m 600 /dev/null /etc/lab-agent/token && sudo sh -c 'head -c 32 /dev/urandom | base64 > /etc/lab-agent/token'
    sudo python3 lab-endpoint-agent.py --port 9999

This is a simulation harness, not a product. It exists so the SOC agent's containment decision
can be executed against something real that has no malware anywhere near it.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN_PATH = Path("/etc/lab-agent/token")
LOG_PATH = Path("/var/log/lab-agent.log")
CHAIN_IN = "LAB_ISOLATE_IN"
CHAIN_OUT = "LAB_ISOLATE_OUT"

_state: dict[str, object] = {
    "host": os.uname().nodename,
    "isolated": False,
    "since": None,
    "reason": None,
    "deadline": None,
}
_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def audit(record: dict) -> None:
    record["ts"] = now_iso()
    with LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def iptables(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["iptables", *args], capture_output=True, text=True, check=False
    )


def ensure_chain(chain: str) -> None:
    iptables("-N", chain)
    iptables("-F", chain)


def apply_isolation(control_ports: list[int], allow_sources: list[str]) -> None:
    """Block everything except loopback, established flows, and the control channel."""
    ensure_chain(CHAIN_IN)
    iptables("-A", CHAIN_IN, "-i", "lo", "-j", "ACCEPT")
    iptables("-A", CHAIN_IN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    for port in control_ports:
        for src in allow_sources or ["0.0.0.0/0"]:
            iptables("-A", CHAIN_IN, "-p", "tcp", "-s", src, "--dport", str(port), "-j", "ACCEPT")
    iptables("-A", CHAIN_IN, "-j", "DROP")

    ensure_chain(CHAIN_OUT)
    iptables("-A", CHAIN_OUT, "-o", "lo", "-j", "ACCEPT")
    iptables("-A", CHAIN_OUT, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    for port in control_ports:
        for src in allow_sources or ["0.0.0.0/0"]:
            iptables("-A", CHAIN_OUT, "-p", "tcp", "-d", src, "--sport", str(port), "-j", "ACCEPT")
    iptables("-A", CHAIN_OUT, "-j", "DROP")

    # Jump only if not already present, so a repeated isolate does not stack jumps.
    if CHAIN_IN not in iptables("-S", "INPUT").stdout:
        iptables("-I", "INPUT", "1", "-j", CHAIN_IN)
    if CHAIN_OUT not in iptables("-S", "OUTPUT").stdout:
        iptables("-I", "OUTPUT", "1", "-j", CHAIN_OUT)


def undo_isolation() -> None:
    iptables("-D", "INPUT", "-j", CHAIN_IN)
    iptables("-D", "OUTPUT", "-j", CHAIN_OUT)
    iptables("-F", CHAIN_IN)
    iptables("-X", CHAIN_IN)
    iptables("-F", CHAIN_OUT)
    iptables("-X", CHAIN_OUT)


def isolate(reason: str, seconds: int, control_ports: list[int], allow_sources: list[str]) -> dict:
    with _lock:
        if _state["isolated"]:
            return dict(_state, message="already isolated")
        apply_isolation(control_ports, allow_sources)
        _state.update(
            isolated=True,
            since=now_iso(),
            reason=reason,
            deadline=time.time() + seconds if seconds > 0 else None,
        )
        audit({"action": "isolate", "reason": reason, "seconds": seconds})
        if seconds > 0:
            threading.Timer(seconds, _auto_release).start()
        return dict(_state, message="isolated")


def _auto_release() -> None:
    with _lock:
        if not _state["isolated"]:
            return
        deadline = _state.get("deadline")
        if deadline is not None and time.time() < deadline:
            return  # a later isolate extended it
        else:
            _do_release("dead-man timer expired")


def release(reason: str = "requested") -> dict:
    with _lock:
        return _do_release(reason)


def _do_release(reason: str) -> dict:
    if not _state["isolated"]:
        return dict(_state, message="not isolated")
    undo_isolation()
    _state.update(isolated=False, since=None, reason=None, deadline=None)
    audit({"action": "release", "reason": reason})
    return dict(_state, message="released")


def read_token() -> str:
    if TOKEN_PATH.exists():
        return TOKEN_PATH.read_text(encoding="utf-8").strip()
    env = os.environ.get("LAB_AGENT_TOKEN", "")
    return env.strip()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-agent/0.1"

    def log_message(self, fmt: str, *args) -> None:  # quiet by default
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self, token: str) -> bool:
        expected = read_token()
        return bool(expected) and hmac.compare_digest(token or "", expected)

    def do_GET(self) -> None:
        if self.path.startswith("/health"):
            self._send(200, {"host": os.uname().nodename, "isolated": _state["isolated"],
                             "since": _state["since"], "reason": _state["reason"]})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid json"})
            return

        if not self._authorised(str(body.get("token", ""))):
            audit({"action": "denied", "path": self.path, "from": self.client_address[0]})
            self._send(401, {"error": "unauthorised"})
            return

        opts = self.server.agent_options  # type: ignore[attr-defined]
        if self.path.startswith("/isolate"):
            state = isolate(
                str(body.get("reason", "")),
                int(body.get("seconds", opts["seconds"])),
                opts["control_ports"],
                opts["allow_sources"],
            )
            self._send(200, state)
            return
        if self.path.startswith("/release"):
            self._send(200, release(str(body.get("reason", "requested"))))
            return
        self._send(404, {"error": "not found"})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--seconds", type=int, default=300, help="dead-man timer; 0 disables")
    parser.add_argument("--allow-source", action="append", default=[],
                        help="CIDR allowed to reach the control port while isolated")
    args = parser.parse_args()

    if not shutil.which("iptables"):
        print("iptables not found — install it before running this agent")
        return 1
    if not read_token():
        print(f"no token: write one to {TOKEN_PATH} or set LAB_AGENT_TOKEN")
        return 1

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.agent_options = {  # type: ignore[attr-defined]
        "seconds": args.seconds,
        "control_ports": [args.port],
        "allow_sources": args.allow_source,
    }
    audit({"action": "start", "port": args.port, "seconds": args.seconds,
           "allow_source": args.allow_source})
    print(f"lab agent listening on {args.bind}:{args.port} (dead-man {args.seconds}s)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        release("agent shutting down")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
