# SOC lab — local, isolated, replayable

**Status: planned, not started.** Written 2026-11-17. Nothing here is decided
except the shape; the open questions are at the bottom.

A rebuild of the cloud agent (`0xmp3/ai-soc-agent`) as a local-first project: a SIEM in an
isolated VM, real attack telemetry replayed into it, and a local model doing the
natural-language → query → triage loop. No cloud, no bill, no exposure, and a
reviewer can run it.

---

## Why

The original ran against a real Azure honeypot with real attack attempts. It
worked, and it cost real money — the bill was **log ingestion**, not compute. A
public SSH honeypot generates gigabytes a day of brute-force noise, and Sentinel
charges per GB ingested. That is the trap, and it is avoidable: you do not need
to attract attacks to have attack telemetry.

Two things this fixes at once:

- **Portfolio.** The current repo cannot be run by anyone — Azure tenant,
  Sentinel workspace, MDE licence, OpenAI key. A reviewer reads the README and
  takes your word for it. The local version is runnable, and the story is
  stronger: *"I rebuilt my cloud SOC agent to run on a laptop, against public
  attack telemetry, with a local model — same architecture, no cloud, no bill."*
- **The itch.** Detection engineering against real captures is the part of
  security work that is actually interesting, and it needs no exposure.

---

## The shape of it

### The lab

| Piece | Spec |
|---|---|
| `soc-siem` VM | Ubuntu Server 24.04, **8 GB RAM, 4 vCPU, 100 GB disk**. Wazuh all-in-one (GPLv2, sized for 8 GB, ships detection rules). Elastic Basic is the alternative — it speaks KQL natively, which is what the original agent generated, but budget 16 GB. |
| Network | NAT while installing packages, then **host-only (VMnet1)** for the lab. No route to the LAN, no route to the internet. |
| Snapshots | One the moment the guest is healthy, then one before each experiment. This is the entire reason to do it in a VM. |
| Bridges to close | Shared folders, drag-and-drop, clipboard sharing. Those are the three ways an "isolated" VM still reaches the host. |

**Hardware, measured 2026-11-17:** 64 GB RAM (49 GB free at the time), 382 GB
free on C:, VMware Workstation installed, one existing VM (`Win11Dev`).

Budget: host ~12 GB, SIEM 8 GB, model on the GPU (VRAM, not system RAM) — about
22 GB of 64. The only real constraint is Strata: it holds ~48 GB when its model
is loaded, so **Strata and the lab VM do not run together.** Pick one per session.

### The model boundary

The model stays on the host; the data stays in the VM. The only thing crossing is
a prompt and a query — no telemetry, no files.

The pattern already exists and is proven on this machine: a reverse SSH tunnel,
`ssh -N -R 8088:127.0.0.1:8088 win11dev@<guest>`, because Mullvad filters inbound
at the WFP layer and host→guest is blocked while guest→host works. The VM sees a
model at its own `127.0.0.1:8088` and learns nothing else.

That is a defensible boundary and it is honest to describe in a README.

### The replay harness

**The thing that makes this engineering instead of a demo.** Do not load the
dataset as a static index. Write a harness that pushes events into the SIEM's
ingest endpoint at controlled speed.

Three things a static index cannot give you:

1. **A live pipeline** — events arrive over time, so the agent reasons about a
   stream rather than a table.
2. **Determinism** — re-run the same 30 days and get the same answer.
3. **A test suite for detections.** "Replay the capture, assert detection X fires
   within N events, measure false positives across the quiet periods."

That last one is the portfolio differentiator. Anyone can install Wazuh. Almost
nobody can say *"my detection fires on 94% of the real brute-force campaigns in
this capture and produces 3 false positives per 24 hours of quiet traffic."*

---

## Data

Real attacker behaviour, zero exposure, zero bill, publishable without redaction
you did not choose.

| Source | What it is |
|---|---|
| Kaggle — Cowrie SSH/Telnet honeypot dataset | Real attack logs and dropped files |
| HuggingFace — `canarydash-honeypot` | Full capture 14–23 Oct 2026, shipped as prebuilt SQLite |
| Zenodo — 160 Cowrie instances, four configurations (Jul 2026) | Unsolicited SSH interaction at scale, configs documented — the useful one for comparing detection rates |
| Splunk BOTS v3 | A full synthetic enterprise breach, open-licensed, built as a CTF. Different flavour (an incident, not a honeypot) but the best thing for practising investigation |

Attacker IPs are personal information under the Privacy Act. Aggregate or hash
them in anything published. (The original repo blacked them out in screenshots,
along with workspace names — keep that habit.)

---

## Slices

Each stands alone. Slice 1 is a portfolio artefact before a line of agent code
exists.

1. **A weekend.** Wazuh in the VM, replay 24 hours of Cowrie data, get one query
   working. Output: a post — *"here's what 24 hours of SSH attacks actually
   looks like."*
2. **The agent loop.** Natural language → query → result → summary, against the
   local model. Carry over the prompt-management and executor structure from the
   original.
3. **Guardrails + eval.** The containment action against a throwaway target VM,
   and the detection-quality numbers below.
4. **The replay harness as a test suite.** Formalise slices 1–3 into something
   that runs on demand and reports pass/fail.

### The eval

This is the headline, not an afterthought. Numbers to produce:

| Metric | Why it matters |
|---|---|
| Detection recall | Of the labelled campaigns in the capture, how many did the agent surface? |
| False positives per 24 h of quiet traffic | The number that separates a detection from a noise generator |
| Query validity | % of generated queries that parse and execute first time |
| Tokens and seconds per investigation | The cost story, now measured locally instead of billed |

---

## Model choice

Measured on this machine, from real use:

| Model | Speed | Trade |
|---|---|---|
| DeepSeek V4.1 IQ2_XXS coder (Strata) | ~10 tok/s | Better at structured output; an investigation takes minutes |
| Qwen Flash 3.8 Next | ~40 tok/s | Fast enough to iterate; weaker on multi-step reasoning |

**Recommendation: build against Qwen, evaluate against DeepSeek.** The loop needs
fast iteration while the prompts and the query shape are being worked out; the
quality judgement is a one-off per change, and 10 tok/s is tolerable for that.
Report both in the eval — "40 tok/s at X% query validity, 10 tok/s at Y%" is a
better result than either alone.

Note: Strata holding 48 GB rules out running the lab VM at the same time. Either
the model runs on the host with a smaller footprint, or the VM is paused while
DeepSeek is loaded.

---

## What to carry over from AI-SOC-Agent

- **`GUARDRAILS.py`** — the most interesting module in the original. An agent that
  can isolate an endpoint is exactly where the safety work lives, and in the local
  version it can actually be demonstrated against a throwaway VM.
- **The prompt-management / executor / model-management split** — the architecture
  was sound; only the backend changes.
- **The audit-logging habit** — every finding and action recorded.
- **The cost ceiling idea** — it becomes a token budget instead of a dollar one.

Do not carry over: the Azure/OpenAI coupling, the outdated model references, the
inflated README register.

---

## Open decisions

1. **Wazuh or Elastic?** Wazuh is lighter and ships rules; Elastic speaks KQL,
   which is what the original agent generated, so the core skill transfers
   directly. Leaning Elastic for that reason, but it costs 8 GB more.
2. **Model boundary.** Host model via tunnel (fast, one shared component) vs a
   small model inside the VM (fully isolated, slow). Leaning host.
3. **Target VM.** A fresh Windows box with Sysmon, or a clone of `Win11Dev`?
   **Never the dev VM itself** — a lab experiment must not be able to damage the
   environment you work in.
4. **Fresh data later?** A ~$5/month VPS with Cowrie is the only way to get new
   real attacks. It is not zero-risk: you are hosting a target, a compromised
   honeypot becomes someone's bot, and some providers suspend for it. Check the
   ToS. Do the dataset version first; rent the box only if the *watching* turns
   out to be what was missed.

---

## Traps

- **Strata and the VM cannot run together** — 48 GB of 64.
- **`rm -rf` on a VM directory with a shared folder can follow it.** Remove the
  share before deleting anything.
- **Take the snapshot before the experiment, not after.** The one time it was
  needed on this machine, there wasn't one.
- **Host-only means no package installs.** Do the setup on NAT, then switch.
- **A "quiet" period in the capture is not quiet** — background scanning is
  constant. Measure false positives against a labelled baseline, not against
  silence.

---

## References

- Wazuh — https://wazuh.com (GPLv2, all-in-one in 8 GB)
- Elastic Security — free Basic licence, KQL/EQL
- Cowrie — https://github.com/cowrie/cowrie
- Splunk BOTS v3 — https://github.com/splunk/botsv3
- Original project — https://github.com/0xmp3/ai-soc-agent
