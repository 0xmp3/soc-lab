# Slice 3 — containment, without malware

**The action is real. The compromise is synthetic.** That sentence is the design.

`scripts/containment-demo.py` runs the whole thing. It touches no malware, and it does not
need to: containment engineering is about the decision and its blast radius, not about the
payload that prompted it.

---

## Why there is no malware

`canarydash` ships no binaries — 48,521 download events carry a `shasum` and a `url` and
nothing else. The telemetry is a *record* of an attack, not an attack. So the target VM can be
an ordinary clean Ubuntu box, and the escape question never arises.

What that changes: the threat model inverts. "What if malware escapes the VM" stops being the
question. **"What if the agent does something dumb"** becomes the question — which is what
guardrails are for, and is a more interesting problem than sandboxing.

## The pieces

| Piece | Where | What it is |
|---|---|---|
| `lab-target` VM | 192.168.7.129 | 2 GB / 2 vCPU / 20 GB, host-only, no default route |
| Endpoint agent | `/opt/lab-agent/lab_endpoint_agent.py` on the target | ~250 lines of stdlib Python, systemd unit, applies its own firewall |
| Client | `src/soclab/containment.py` | token-authenticated HTTP, returns the endpoint's own state |
| Policy | `ActionGate` in `src/soclab/agent/guardrails.py` | allowlist, dry-run default, handler wiring, audit log |

### The endpoint agent

Mirrors MDE's isolate: an agent on the host receives a command and contains *itself*, keeping
the control channel alive. It is not a cable pull — that distinction is the interesting part.

- **Token-authenticated** with `hmac.compare_digest`, so a prompt injection in a log line gets
  a 401 and an audit entry, not an action.
- **Reversible**: `release` removes every rule it added.
- **Bounded**: a dead-man timer releases automatically. A crashed controller cannot leave the
  target dark.
- **Idempotent**: isolating an isolated host is a no-op reporting the existing state.
- **Loopback and the control port survive**, which is how you undo it.
- **Audited** to `/var/log/lab-agent.log`.

Firewall shape: two chains (`LAB_ISOLATE_IN`, `LAB_ISOLATE_OUT`) jumped from INPUT/OUTPUT,
accepting loopback, established flows, and the control port from the lab host, then DROP.

## The demo, and why each stage is in that order

Safety is demonstrated *before* the action is taken.

```
baseline               ssh/22=open      http/80=refused   control/9999=open

[1] dry run            armed=False → recorded, executed=False
    after              ssh/22=open      http/80=refused   control/9999=open

[2] allowlist          armed, target not allowlisted → GuardrailError

[3] execute            armed + allowlisted
    endpoint says      host=lab-target isolated=true
    after isolate      ssh/22=filtered  http/80=filtered  control/9999=open

[4] release            after release  ssh/22=open        http/80=refused
                                                          control/9999=open

[5] dead-man           isolate with an 8 s deadline, then walk away
    after the deadline ssh/22=open      http/80=refused   control/9999=open
```

### `refused` vs `filtered`

The probe is tri-state on purpose:

- **refused** — the host answered; nothing is listening on that port
- **filtered** — no answer at all; a firewall dropped it
- **open** — connected

A boolean would report "blocked" for port 80, which was never open. The evidence that
containment happened is `refused → filtered`, not `open → closed`.

## Blast-radius controls, and what each one stops

| Control | Stops |
|---|---|
| Allowlist by name | the agent inventing or hallucinating a target |
| Dry-run default | a decision made before the wiring is trusted |
| Handler-required | an "armed" action silently doing nothing and looking like success |
| Token auth | a injected log line turning into a firewall change |
| Dead-man timer | a crashed controller stranding the lab |
| Release path | one-way containment |
| Audit log | unattributable actions |
| **No malware** | the entire escape-risk class |

The **handler-required** rule was found by a test: an armed, allowlisted action with no
mechanism used to report `executed: true`. It now reports `executed: false` with
`{"error": "no handler wired"}` — a missing wiring shows up as a failure instead of passing.

## Reproducing

```bash
# on the target
sudo python3 /opt/lab-agent/lab_endpoint_agent.py --port 9999 --seconds 300 --allow-source 192.168.7.1

# on the host
py -3.12 scripts/containment-demo.py \
    --target-url http://192.168.7.129:9999 \
    --token-file data/vm/agent-token.txt
```

The token lives in `data/vm/agent-token.txt` on the host and `/etc/lab-agent/token` on the
target, mode 600.

## The full loop, wired

`scripts/agent-respond.py` runs the whole path. A question becomes a firewall change:

```
[1] investigate   model writes ES|QL, guardrail validates, engine runs, model triages
                  -> finding: ssh-authorized-keys-write, High, sensor=cowrie, 12 sources

[2] decide        policy: ssh-authorized-keys-write -> isolate_host on lab-target
                  model recommended: (none)          <- advisory, not obeyed

[3] dry run       mode=dry-run executed=False
                  after: port 22=open  80=refused  9999=open    <- untouched

[4] execute       executed=True, endpoint says isolated=true
                  after: port 22=filtered  80=filtered  9999=open

[5] release       after: port 22=open  80=refused  9999=open
```

### Who decides what

| Question | Answered by |
|---|---|
| Is this worth reporting? | the model |
| Is this worth acting on? | **the policy** — a deterministic detection→action map |
| Which host? | **the inventory** — resolved from the sensor, never from the model |
| May it run right now? | **the gate** — dry-run unless explicitly armed and allowlisted |
| Did it work? | **a probe**, not the agent's own report |

The model never names a target. A finding naming `192.168.7.128` or even `soc-siem` in its
evidence still resolves to `lab-target`, because the target comes from the sensor lookup rather
than from text. That is asserted in `tests/test_response.py`.

### One vocabulary

The prompt and the policy previously disagreed: the prompt invited the model to coin a
detection name, and the policy matched exact strings. The model said
`ssh-authorized-keys-injection`, the policy knew `ssh-authorized-keys-write`, and a correct
detection was refused over a name.

Fixed by putting the names in `src/soclab/vocabulary.py`, imported by both sides — the prompt
enumerates them so there is no reason to invent, the policy triggers on exactly that set, and a
test asserts the two cannot drift apart. Fuzzy matching on model output was the tempting fix
and the wrong one: it lets text shape decisions.

### Infrastructure metadata is not model output

The `sensor` field decides which asset a finding is about, so the model must not supply it. The
loop resolves it: given the finding's source addresses, ask the index which `observer.name`
actually saw them. Asking a model to report the name of your own infrastructure is inviting it
to invent one.

---

## The honest README line

> The response action is real — it manipulates a real firewall on a real VM, and the
> containment is verified by probing the host rather than trusting the agent's own report. The
> compromise is synthetic: the telemetry is a replay of a real attack, not a live infection.
> That is deliberate. The interesting part of agentic response is the decision and its blast
> radius, not the malware.
