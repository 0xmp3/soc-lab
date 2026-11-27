# Decisions and corrections

Every entry: what the 2026-11-17 draft said, what is actually true, and what it changes.
Evidence is from a read-only recon of this host on 2026-11-18 plus vendor docs and the
dataset pages themselves.

---

## 1. "Elastic speaks KQL natively, which is what the original agent generated"

**Wrong.** Microsoft Sentinel's KQL is **Kusto**: `summarize`, `join`, `project`, `extend`,
`where`, pipe-chained. Elastic's KQL is **Kibana's filter syntax** — no aggregations, no joins,
no `project`/`extend`. Same acronym, no overlap in the analytics half.

The original agent (`PROMPT_MANAGEMENT.py`, `EXECUTOR.py`) emits Sentinel KQL against MDE tables
(`DeviceProcessEvents`, `DeviceLogonEvents`, …) via `azure-monitor-query`. Porting it to Elastic
means rewriting the query layer against **ES|QL** (or Query DSL) and rewriting the few-shot
examples in the prompts with it.

**Changes:** the argument for Elastic is no longer "the skill transfers". It is ingest — see §2.
The port is real work, budgeted in slice 2, not a backend swap.

---

## 2. The SIEM choice is about ingest, not query language

| | Elastic 9.x | Wazuh 4.14.x |
|---|---|---|
| Bulk ingest | `POST /_bulk`, NDJSON, any rate | **none** |
| Replay path | a loop over a JSONL file | `logcollector` file tailing or syslog |
| Tailing trap | — | seeks to **end-of-file on startup**; write-then-restart ingests nothing |
| Rule iteration | detection engine, rules as code | `wazuh-logtest` (good, but indexes nothing) |
| Licence | Basic free, never expires; ML/anomaly is Platinum | GPLv2 |

The deliverable is "a test suite for detections" — replay, assert, measure. Determinism is the
whole value, and `_bulk` gives it for free. **Decision: Elastic 9.x.** Wazuh stays as a separate
rules-story experiment; the two do not share a pipeline and the README must not imply they do.

---

## 3. "Wazuh all-in-one, sized for 8 GB"

Half right. Wazuh's indexer is **4 GB / 2 cores minimum, 16 GB / 8 cores recommended** per node;
all-in-one supports ~100 agents at 4 GB / 2 cores. 8 GB is a workable lab size for either
product, not a Wazuh-specific fit. Elastic at 8 GB is tight but workable; 16 GB is comfortable.

**Changes:** the 8 GB guest spec stands, but it is a lab compromise for both, not a Wazuh
advantage.

---

## 4. Version pins

- **Wazuh:** 4.14.10 is current stable (5 Nov 2026). 5.0 is **rc2** — do not build on it.
- **Elastic:** 9.x line (9.5.6 at time of writing).
- **Ubuntu:** 24.04 is correct, and for a reason the draft did not state — Wazuh's supported-OS
  list stops at 24.04, so 26.04 LTS would be off-matrix for no benefit.

---

## 5. "Model on the GPU (VRAM, not system RAM) — about 22 GB of 64"

**Wrong, and it inverts the constraint.** Measured on disk:

| Model | Size | Fits 16 GB VRAM |
|---|---|---|
| DeepSeek V4.1 IQ2_XXS coder (6 shards) | **68 GB** | no |
| Qwen3.8 Flash Next IQ3_S (2 shards) | **83 GB** | no |
| Qwen3.5-4B-3D-Coder Q8_0 | **4.5 GB** | **yes** |

Neither large model fits VRAM, so both are mmap'd from disk and lean on system RAM — exactly the
conflict the draft believed it had avoided. The draft's "Strata holds ~48 GB" also understates
the DeepSeek set, which is 68 GB on disk.

**Changes:** build against the 4B (VRAM-resident, leaves all 64 GB for the guest). Treat DeepSeek
as a one-off evaluation run with the guest paused. The "pick one per session" rule now applies
only to the big model.

**Outcome (2026-11-18): superseded.** The 4B was passed over for **Gemma 4 26B A4B QAT Q4_K_XL**
(14.2 GB). The reasoning above assumed "26B" and "fits 16 GB VRAM" were mutually exclusive; they
are not, because Gemma is MoE with ~4B *active* parameters, so the KV cache stays small. It is
VRAM-resident *and* good at writing ES|QL, which the 4B was not. The table's conclusion held —
neither large model fits — but the proposed alternative was the wrong one. See `docs/MODEL.md`.

---

## 6. The tunnel is unverified and self-contradictory

The draft says host→guest is blocked by Mullvad's WFP filtering, then gives
`ssh -N -R 8088:127.0.0.1:8088 win11dev@<guest>` — a host→guest connection. Measured on this
host: **no `sshd` service**, nothing listening on 8088, `ssh-agent` disabled. `known_hosts` has
`192.168.183.134` (a NAT subnet) and `[127.0.0.1]:2222`, so whatever was proven before was not
this.

**Changes:** the boundary is a hypothesis until tested. Fallback that needs no tunnel: harness on
the host, SIEM API over host-only, model in-process. Weaker claim, honest README.

---

## 7. Live honeypot vs replay — the money question

Asked directly: is it worth paying for a real live lab like the original?

**No, not yet, and the reason is measurement, not risk.**

- **Recall needs labels.** The headline metric is "of the labelled campaigns, how many did the
  agent surface". Live traffic arrives unlabelled. You cannot compute recall from it, and you
  cannot compute false positives per 24 h without a labelled baseline either. A live sensor
  produces the one thing this project cannot evaluate against.
- **The attacks are the same attacks.** A fresh VPS honeypot sees the same botnets, the same
  wordlists, the same payload hashes as the Oct 2026 captures. Freshness is not novelty here.
- **The risk is not the honeypot.** Cowrie is a Python emulator — it executes nothing, so it
  cannot infect the host. The real risks are (a) the VPS being used as a bot/relay if
  misconfigured, (b) provider ToS and suspension, (c) running a *real* vulnerable service instead
  of an emulator. None of those touch the gaming/workstation box, which is the actual concern.
- **The architecture makes it a swap.** The harness reads from an `EventSource`. A live sensor is
  a new source implementation, not a rewrite. So the decision is reversible and can wait until
  the replay lab has produced its numbers.

**What the money would buy, if it is ever spent:** operational experience running a sensor, and a
"live" line in the README. Both are worth less than the eval numbers, and both are available
later without changing anything upstream.

**Cheaper middle path, if live data is wanted with zero exposure:** public live feeds (DShield /
SANS ISC, abuse.ch ThreatFox, GreyNoise community) give current attacker IPs and payload hashes
without hosting a target. Unverified for this project — check the API terms before designing
around them.

---

## 8. Malware in the datasets

Two of the four sources ship live attacker payloads:

- Zenodo `transferred_files.zip` — **8.01 GB**, individually password-protected (`infected`)
- Kaggle `suspicious_files/` — same idea

**Decision: neither lands on the host.** Skip them, or fetch inside the isolated guest only. This
is an explicit decision, not a default to drift into.

---

## 9. Privacy

- **Zenodo COW160x4:** `src_ip` is documented as "in anonymized form" — no work needed. Verify on
  a sample of rows before publishing anyway.
- **canarydash:** 1,417 real Cowrie IPs. Hash or aggregate before publishing anything derived.
- **Kaggle:** real IPs, same rule.
- Keep the original repo's habit: black out IPs and workspace names in screenshots.

---

## 10. BOTS v3 is not a fourth feed

It ships **pre-indexed Splunk format** (untar into `$SPLUNK_HOME/etc/apps`, restart, search
`index=botsv3`). It needs Splunk Enterprise plus specific app versions and cannot be replayed
into Elastic or Wazuh. It is the best thing available for practising investigation and the worst
thing for a replay harness. **Separate track.**

---

## 11. Licence check before size check

- canarydash: **no licence declared** → fine for private analysis, not for publishing derived data.
- Zenodo COW160x4: **CC-BY-4.0** → the only one here you can publish from cleanly.
- Kaggle: check the dataset page's licence field.
- BOTS v3: CC0.

This matters more than the download size, because the portfolio artefact is the point.
