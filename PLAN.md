# SOC lab — local, isolated, replayable

**Status: all four slices working, 2026-11-18.** The shape is decided; the open questions are
resolved at the bottom with the evidence that resolved them. The 2026-11-17 draft is archived at
`docs/archive/PLAN-2026-11-17-draft.md`; what changed and why is in `docs/DECISIONS.md`.
For the current end-to-end picture read `docs/ARCHITECTURE.md`; this file is the plan it was
built from.

Done: the replay harness, detection engine, eval and agent loop run against synthetic traffic;
the `soc-siem` guest exists and installs unattended (`docs/VM.md`); Elasticsearch 9.5.6 runs in
it, isolated (`docs/ELASTIC.md`); one real day of canarydash — 2,408,361 events — has been
replayed and analysed; the agent runs on that day at 100% recall, 0
false positives and 100% query validity (`docs/agent-eval.md`); a finding becomes a real
firewall rule and is released again, verified by probe (`docs/SLICE3.md`); and all of it runs
as one suite in two tiers (`docs/suite-result.md`).

The day turned out to be Telnet IoT bot traffic with working default credentials, not SSH
brute force: 98,321 successful logins against 1,334 failures. Slice 2's agent should be built
against that reality rather than the assumption.

A rebuild of the cloud agent (`0xmp3/ai-soc-agent`) as a local-first project: a SIEM in an isolated VM, real
attack telemetry replayed into it, and a local model doing the natural-language → query →
triage loop. No cloud, no bill, no exposure, and a reviewer can run it.

---

## Why

The original ran against a real Azure honeypot with real attack attempts. It worked, and it
cost real money — the bill was **log ingestion**, not compute. A public SSH honeypot generates
gigabytes a day of brute-force noise, and Sentinel charges per GB ingested. That is the trap,
and it is avoidable: you do not need to attract attacks to have attack telemetry.

Two things this fixes at once:

- **Portfolio.** The current repo cannot be run by anyone — Azure tenant, Sentinel workspace,
  MDE licence, OpenAI key. A reviewer reads the README and takes your word for it. The local
  version is runnable, and the story is stronger: *"I rebuilt my cloud SOC agent to run on a
  laptop, against public attack telemetry, with a local model — same architecture, no cloud,
  no bill."*
- **The itch.** Detection engineering against real captures is the part of security work that
  is actually interesting, and it needs no exposure.

**Why not a live honeypot.** A live sensor gives you unlabelled noise. The headline metric here
is detection recall over *labelled* campaigns, and you cannot compute recall from traffic you
have not labelled. Live data is a freshness feature, not an evaluation feature — and in this
architecture it is a data-source swap, not a rewrite. See `docs/DECISIONS.md` §7.

---

## The shape of it

### The lab

| Piece | Spec |
|---|---|
| `soc-siem` VM | Ubuntu Server **24.04** (Wazuh's supported list stops there — 26.04 LTS is off-matrix), **8 GB RAM, 4 vCPU, 100 GB disk**. Elastic 9.x single node is the choice; Wazuh 4.14.x is the alternative. |
| Network | NAT while installing packages, then **host-only (VMnet1, 192.168.7.0/24)** for the lab. No route to the LAN, no route to the internet. |
| Snapshots | One the moment the guest is healthy, then one before each experiment. This is the entire reason to do it in a VM. |
| Bridges to close | Shared folders, drag-and-drop, clipboard sharing. Those are the three ways an "isolated" VM still reaches the host. |

**Hardware, measured 2026-11-18:** Ryzen 5 5600 (6C/12T), 63.9 GB RAM (49.3 GB free),
RX 9070 XT 16 GB, C: 766 GB free / D: 610 GB / E: 923 GB, VMware Workstation 26.0.0,
VMnet1 host-only up at 192.168.7.1/24. Four guests defined in Workstation besides the lab pair.
None running.

Budget: host ~12 GB, SIEM 8 GB, model in VRAM. **The model budget line in the previous draft
was wrong** — see §Model choice. The real constraint is that a large model mmap'd from disk
plus an 8 GB guest on a 64 GB host is a thrash, not a budget.

### The model boundary

The model stays on the host; the data stays in the VM. The only thing crossing is a prompt and
a query — no telemetry, no files.

The intended pattern is a reverse SSH tunnel so the VM sees a model at its own
`127.0.0.1:8088` and learns nothing else. **This is unverified on this host**: there is no
`sshd` running on the host and nothing listening on 8088, and the previous draft's command
(`ssh -N -R 8088:127.0.0.1:8088 win11dev@<guest>`) runs host→guest while its own justification
says host→guest is blocked. Test it before the README depends on it. Fallback that needs no
tunnel: the harness runs on the host and talks to the SIEM's HTTP API over the host-only
network, with the model in the same process — the boundary is then "no telemetry leaves the
host", which is weaker but honest.

### The replay harness

**The thing that makes this engineering instead of a demo.** Do not load the dataset as a
static index. Write a harness that pushes events into the SIEM's ingest endpoint at controlled
speed.

Three things a static index cannot give you:

1. **A live pipeline** — events arrive over time, so the agent reasons about a stream rather
   than a table.
2. **Determinism** — re-run the same 30 days and get the same answer.
3. **A test suite for detections.** "Replay the capture, assert detection X fires within N
   events, measure false positives across the quiet periods."

That last one is the portfolio differentiator. Anyone can install a SIEM. Almost nobody can say
*"my detection fires on 94% of the real brute-force campaigns in this capture and produces 3
false positives per 24 hours of baseline traffic."*

**Ingest is why Elastic wins.** Elastic has `POST /_bulk`: NDJSON, rate-controlled, deterministic.
Wazuh has no bulk endpoint — replay goes through `logcollector` file tailing, which seeks to
end-of-file on startup, so the naive "write the file and restart" ingests nothing. For a harness
whose entire value is controlled-speed replay, that asymmetry decides it.

---

## Data

Real attacker behaviour, zero exposure, zero bill, publishable without redaction you did not
choose. Full detail in `docs/DATASETS.md`.

| Source | What it is | Size | Licence |
|---|---|---|---|
| HuggingFace `Ungleicch/canarydash-honeypot` | 9 days of Cowrie + OpenCanary, prebuilt SQLite. **Start here.** | 618 MB → 7.3 GB | none declared |
| Zenodo 21260400 (COW160x4) | 160 instances, 4 configs, 50 days, 211 M events. IPs already anonymised. | 28.7 GB | CC-BY-4.0 |
| Kaggle `melikebaseer/cowrie-sshtelnet-honeypot-dataset` | Logs + captured files. Needs an account. | 7.9 GB | check page |
| Splunk BOTS v3 | Synthetic enterprise breach, pre-indexed Splunk. **Separate track.** | 320 MB | CC0 |

**Malware rule:** Zenodo's `transferred_files.zip` (8.01 GB) and Kaggle's `suspicious_files/` are
live attacker payloads. They never land on the host. Skip them, or fetch them inside the
isolated guest only.

**Privacy:** Zenodo's IPs are already anonymised, so that source needs no work. canarydash has
1,417 real IPs — hash or aggregate before publishing anything derived from it.

---

## Slices

Each stands alone. Slice 1 is a portfolio artefact before a line of agent code exists.

1. **A weekend.** SIEM in the VM, replay 24 hours of Cowrie data, get one query working. Output:
   a post — *"here's what 24 hours of SSH attacks actually looks like."*
2. **The agent loop.** Natural language → query → result → summary, against the local model.
   Carry over the prompt-management and executor structure from the original.
3. **Guardrails + eval.** The containment action against a throwaway target VM, and the
   detection-quality numbers below.
4. **The replay harness as a test suite.** Formalise slices 1–3 into something that runs on
   demand and reports pass/fail.

### The eval

This is the headline, not an afterthought. Numbers to produce:

| Metric | Why it matters |
|---|---|
| Detection recall | Of the labelled campaigns in the capture, how many did the agent surface? |
| False positives per 24 h of baseline traffic | The number that separates a detection from a noise generator |
| Query validity | % of generated queries that parse and execute first time |
| Tokens and seconds per investigation | The cost story, now measured locally instead of billed |

---

## Model choice

Measured on this machine, from real use:

| Model | On disk | Fits 16 GB VRAM? | Speed | Trade |
|---|---|---|---|---|
| DeepSeek V4.1 IQ2_XXS coder (Strata) | **68 GB** (6 shards) | No — mmap'd from disk | ~10 tok/s | Better at structured output; an investigation takes minutes |
| Qwen3.8 Flash Next IQ3_S | **83 GB** (2 shards) | No — mmap'd from disk | ~40 tok/s | Fast enough to iterate; weaker on multi-step reasoning |
| Qwen3.5-4B-3D-Coder Q8_0 | **4.5 GB** | **Yes** | fast | Small; passed over — see below |
| **Gemma 4 26B A4B QAT Q4_K_XL** | **14.2 GB** | **Yes, tightly** | **~38 tok/s** | **the model actually used** — MoE, ~4B active per token |

**Decision: Gemma 4 26B A4B.** It is the only model that is simultaneously VRAM-resident and good
enough at writing ES|QL, because it is sparse — 26B of weights with ~4B active per token, so the
KV cache stays small enough that 14.2 GB of weights fit a 16 GB card. A *dense* 26B would not fit;
that is why "fits 16 GB" and "is 26B" were not contradictory after all.

The 4B was the draft's choice on the grounds that it leaves all 64 GB for the guest. It does — and
it was passed over anyway, because the eval measures query validity, and a 4B is meaningfully
worse at turning a question into correct ES|QL. Every number in `docs/agent-eval.md` is Gemma's.

The draft's "model on the GPU (VRAM, not system RAM)" was wrong for both large models — neither
fits 16 GB, so both lean on system RAM and disk, which is exactly the conflict the draft thought
it had avoided. DeepSeek stays a one-off evaluation with the guest paused; report both in the eval.

---

## What to carry over from AI-SOC-Agent

The original is ~50 KB of Python, mostly prompts. Read it before porting.

- **`GUARDRAILS.py`** — the most interesting module. In the original it is a table/field
  allowlist plus a model allowlist with cost tiers. Locally it becomes an index/field allowlist
  plus a **token** budget, and the containment action becomes demonstrable against a throwaway VM.
- **The prompt-management / executor / model-management split** — the architecture was sound;
  only the backend changes. Note the original emits **Sentinel KQL (Kusto)** and uses OpenAI
  function calling with `response_format={"type":"json_object"}`; locally the query layer is
  rewritten against **ES|QL** and the JSON constraint becomes a llama.cpp grammar.
- **The audit-logging habit** — every finding and action recorded.
- **The cost ceiling idea** — it becomes a token budget instead of a dollar one.

Do not carry over: the Azure/OpenAI coupling, the outdated model references, the inflated README
register.

---

## Open decisions — resolved

1. **Wazuh or Elastic?** → **Elastic 9.x.** Not because of KQL (that argument was wrong — see
   `docs/DECISIONS.md` §1) but because `_bulk` is what makes a deterministic replay harness
   trivial. Wazuh 4.14.x stays as the rules-story alternative, as a separate experiment.
2. **Model boundary.** → Host model, **Gemma 4 26B A4B in VRAM** on loopback 8088. No tunnel
   needed: the harness runs on the host and reaches the SIEM's HTTP API over the host-only
   network. Verified — `/v1/models` responds and every eval number came through it.
3. **Target VM.** → Fresh Windows box with Sysmon. **Never Win11Dev** — a lab experiment must
   not be able to damage the environment you work in.
4. **Fresh data later?** → Not yet. A ~$5/month VPS with Cowrie is the only way to get new real
   attacks, and it is not zero-risk: you are hosting a target, a compromised honeypot becomes
   someone's bot, and some providers suspend for it. The architecture makes it a data-source
   swap, so the decision can wait until the replay lab has produced its numbers.

---

## Traps

- **A large model and the VM cannot run together** — 68 GB of weights mmap'd plus an 8 GB guest
  on 64 GB is a thrash. Gemma at 14.2 GB is the one that coexists with the guest; pause the guest
  for a DeepSeek run.
- **16k context, not 8k.** The triage prompt carries schema, vocabulary, rules, few-shot examples
  and query results. One `ssh-rsa` blob in the results exceeded 8k and killed the investigation.
  Budget for the worst result set, not the average one.
- **`rm -rf` on a VM directory with a shared folder can follow it.** Remove the share before
  deleting anything.
- **Take the snapshot before the experiment, not after.** The one time it was needed on this
  machine, there wasn't one.
- **Host-only means no package installs.** Do the setup on NAT, then switch.
- **A "quiet" period in the capture is not quiet** — background scanning is constant. Measure
  false positives against a labelled baseline, not against silence.
- **`logcollector` seeks to end-of-file on startup** — if Wazuh is ever the target, replay must
  append to a file the collector is already tailing.
- **A pre-indexed dataset is not a data source.** BOTS v3 needs Splunk Enterprise and cannot be
  replayed into Elastic or Wazuh.

---

## References

- Wazuh — https://wazuh.com (GPLv2, 4.14.x stable; 5.0 is rc2, do not build on it)
- Elastic Security — free Basic licence, includes the detection engine; ML/anomaly is Platinum
- Cowrie — https://github.com/cowrie/cowrie
- Splunk BOTS v3 — https://github.com/splunk/botsv3
- Original project — https://github.com/0xmp3/ai-soc-agent
