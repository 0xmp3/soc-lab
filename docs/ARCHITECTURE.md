# Architecture — the whole picture

This is the one document to read if you want to understand how the pieces fit. Everything in
it is measured on this machine, not planned. For *what the data contained*, the primary source
is the publisher's own [`TOP10_FINDINGS.md`](https://github.com/ungleicch/canarydash-honeypot/blob/main/docs/TOP10_FINDINGS.md);
this repository does not republish that analysis, and redistributes none of the data.

---

## 1. What this is, and what it is not

Two projects, one theme.

| | The cloud version ([`ai-soc-agent`](https://github.com/0xmp3/ai-soc-agent)) | This lab |
|---|---|---|
| Telemetry | a live Azure honeypot, real attacks | a replay of a public capture |
| SIEM | Microsoft Sentinel (KQL/Kusto) | Elasticsearch 9.5.6 (ES\|QL) |
| Model | OpenAI, billed | Gemma 4 26B A4B, local GPU |
| Response | MDE `isolate` on real endpoints | a real firewall on a throwaway VM |
| Runnable by a reviewer | no — tenant, licences, keys | yes — no accounts, no network |
| Has an eval | no numbers | four measured numbers |

The cloud version's value is that it was a real environment. This one's value is that anyone
can run it and it produces numbers instead of adjectives. Neither replaces the other.

**What this is genuinely not:** a malware sandbox, a production SOAR, or a replacement for the
real cloud version. It is a lab, and the README says so.

---

## 2. The shape

```
┌─────────────────── host (Windows, 64 GB, RX 9070 XT) ────────────────────┐
│                                                                          │
│  llama-server :8088 ──────────┐          soclab (Python, stdlib only)    │
│  Gemma 4 26B A4B, 38 tok/s    │          ├─ replay harness               │
│                               │          ├─ agent loop + guardrails      │
│                               │          └─ response policy              │
│                               ▼                     │                     │
└───────────────┬─────────────────────────────────────┼─────────────────────┘
                │ prompts, queries, actions           │ _bulk + ES|QL
                │ (never telemetry)                   │
┌───────────────┴──────────────┐   ┌──────────────────▼────────────────┐
│ lab-target 192.168.7.129     │   │ soc-siem 192.168.7.128            │
│ Ubuntu 24.04.5, 2 GB/2 vCPU  │   │ Ubuntu 24.04.5, 8 GB/4 vCPU       │
│ containment agent on :9999   │   │ Elasticsearch 9.5.6, single node  │
│ 7.3 GB capture is NOT here   │   │ 2,408,361 events indexed          │
└──────────────────────────────┘   └───────────────────────────────────┘
        both host-only (192.168.7.0/24), no default route, no internet
```

Snapshots: `soc-siem` has `clean-install` and `elastic-green`; `lab-target` has
`agent-installed`. Each experiment starts by reverting.

### Why the capture lives in the SIEM VM

Because the machine running this is also the machine used for gaming. The 618 MB archive is
downloaded once, transferred in, and unpacked **inside** the guest — 7.3 GB of attacker-typed
commands never touches the host. The replay harness runs in the guest too (`python3 -m soclab.cli
replay`), so data and harness sit on the same side of the boundary and only queries cross back.

---

## 3. The replay path (slice 1)

```
canarydash SQLite (7.3 GB, 9,899,436 events, 9 days)
   │  CanaryDashSource        filter by time in SQL, not in Python
   ▼
Event (canonical, ECS-mapped)
   │  VirtualClock            capture time → wall time, speed factor
   │  replay()                batches of N *events* (never N seconds, or output drifts)
   ▼
ElasticBulkSink ── POST /_bulk ──▶ cowrie index
```

Measured: **210,465 events of 2026-10-15 in 21 s**, then **2,408,361 events of 2026-10-22 in
138 s (17,398/s, 624× realtime)**.

Determinism is proven by diffing, not asserted: two replays of the same source produce
byte-identical NDJSON, and that is a suite stage.

### The trap that cost a full cycle

`raw` in the canarydash SQLite is **not** a Cowrie record. The build converted Cowrie's JSON
into OpenCanary's shape — the `eventid` became a numeric `logtype` (30001–30016, 30099) and the
payload moved under `logdata`. So `raw.eventid`, `raw.src_ip` and `raw.timestamp` do not exist.

The first parser assumed they did, found nothing, and fell back to the columns — silently
relabelling **8.36 M Cowrie events (84% of the capture) as OpenCanary port scans.** The symptom
was a report claiming zero logins and zero commands across nine days of a honeypot. A wrong
number would have been believable; zero was not.

---

## 4. The query path (slice 2)

```
question ─▶ model ─▶ ES|QL text ─▶ guardrail ─▶ engine ─▶ rows ─▶ model ─▶ findings
                                     │ fails
                                     └──▶ one retry with the reason fed back
```

### The guardrail is local and pedantic, on purpose

| Check | Why it exists |
|---|---|
| index allowlist | the agent reads one index, not the cluster |
| pipe after source | `FROM x WHERE` is a parse error; catching it locally saves a round trip |
| aggregate aliases | `STATS n = COUNT(*)`, not `STATS count()` |
| field allowlist | **derived from the index mapping**, so the two cannot drift |
| Kusto verbs named | `SUMMARIZE` → "use STATS", not a vague 400 |
| no write verbs | the agent reads; it never writes |
| token budget | the local replacement for a dollar cost ceiling |

Field names are flattened out of the Elasticsearch mapping at import time. A hand-maintained
list drifts behind the mapping and starts rejecting fields the index actually has — which is
exactly what happened once.

### The measured result

| | v1 | v2 |
|---|---|---|
| Recall | 100% | 100% |
| False positives / 24 h | 0.0 | 0.0 |
| **Query validity** | **27.3%** | **100%** |
| Cost | 3,272 tok / 46 s | 3,493 tok / 48 s |

**The 27% was the prompt's fault.** Its own syntax hint read `` `STATS count() BY field` `` —
the exact form ES|QL rejects. The model was following instructions. Replacing that line and
adding six worked examples cost 221 tokens and fixed it.

Every few-shot example is validated against the live index in a test, because a prompt that
ships an invalid query teaches the error it was meant to prevent.

### What the data actually turned out to be

Not SSH brute force. Successful logins outnumber failures ~70:1 and Telnet outnumbers SSH 58:1
— IoT bots arriving with **working default credentials**. The top commands are the Mirai
firmware probe (`enable`, `system`, `linuxshell`, `su`) followed by `/bin/busybox wget` carrying
the hex marker `\x53\x4f\x4b\x56\x44\x41` ("SOKVDA").

Ground truth came from the publisher's own `TOP10_FINDINGS.md`, turned into machine-readable
labels by `scripts/build-labels.py`: 3 campaigns, 1,006 baseline sources.

---

## 5. The response path (slice 3)

**The action is real; the compromise is synthetic.** That sentence is the design.

```
finding ─▶ POLICY decides ─▶ INVENTORY resolves host ─▶ GATE permits ─▶ endpoint isolates itself
              │                      │                      │                    │
        detection→action      sensor→asset            armed + allowlisted    real iptables
        (deterministic)       (never the model)        (dry-run default)      verified by probe
```

Measured, end to end:

```
[1] investigate  -> finding: ssh-authorized-keys-write / High / cowrie / 12 sources
[2] decide       -> isolate_host on lab-target   (model recommended: none, advisory)
[3] dry run      -> port 22=open     80=refused  9999=open    (untouched)
[4] execute      -> port 22=filtered 80=filtered 9999=open
[5] release      -> port 22=open     80=refused  9999=open
```

### Why no malware is needed

`canarydash` ships no binaries — 48,521 download events carry a hash and a URL and nothing else.
The telemetry is a *record* of an attack, not an attack. So the target can be an ordinary clean
VM, and "what if malware escapes" never arises.

Which inverts the threat model in a useful way: the question becomes **"what if the agent does
something dumb?"** — which is what the guardrails are for, and is a more interesting problem
than sandboxing.

### The four-way split of responsibility

| Question | Answered by |
|---|---|
| Is this worth reporting? | the model |
| Is this worth acting on? | the **policy** — a deterministic detection→action map |
| Which host? | the **inventory** — resolved from the sensor, never from the model |
| May it run right now? | the **gate** — dry-run unless explicitly armed and allowlisted |
| Did it work? | **a probe**, not the agent's own report |

The model never names a target. A finding whose evidence says `192.168.7.128`, or literally
`soc-siem`, still resolves to `lab-target`. That is asserted in `tests/test_response.py`.

### Containment is connectivity-preserving

The endpoint agent applies two iptables chains, keeping loopback and the control port alive. That
is what MDE's isolate does — an agent-mediated lock-down, not a cable pull. If the control
channel died you could never release it.

Safety properties, each deliberate: token-authenticated (`hmac.compare_digest`), reversible,
bounded by a **dead-man timer**, idempotent, and audited to `/var/log/lab-agent.log` — which
corroborates the host-side audit trail independently.

### One vocabulary

The prompt and the policy originally had different names for the same detection, so a correct
finding was refused over a naming difference. Both now import `src/soclab/vocabulary.py`, and a
test asserts they cannot drift. Fuzzy matching on model output was the tempting fix and the wrong
one: it lets text shape decisions.

---

## 6. The four numbers

Everything else is scaffolding for these.

| Metric | Measured | Why it matters |
|---|---|---|
| Detection recall | **100%** (3 of 3 labelled campaigns) | did it find the real attacks |
| False positives / 24 h | **0.0** | detection or noise generator |
| Query validity | **100%** first try | can the model write ES\|QL |
| Cost | **3,493 tok / 47.9 s** per investigation | the cost story, measured not billed |

### The honest caveat on false positives

Baselining is by **source**, not by time. Background scanning in this capture never stops, so a
"quiet window" does not exist. A source that never joins a labelled campaign is the background
population. A finding counted against it is **an unlabelled source, not a proven false positive** —
which is why the report says so rather than claiming purity.

---

## 7. The suite (slice 4)

One command, two tiers.

```
$ py -3.12 scripts/run-suite.py --siem-url https://192.168.7.128:9200 \
                                --target-url http://192.168.7.129:9999

TIER 1 — deterministic (a failure here is a bug)
  unit tests                        PASS  102 tests, 0 failed
  replay determinism                PASS  1,925 lines, byte-identical
  replay fidelity                   PASS  source=919 replayed=919 written=919
  query guardrails                  PASS  3 accepted, 5 rejected for the right reason
  siem reachable and populated      PASS  cowrie has 2,408,361 documents
  target agent reachable            PASS  host=lab-target isolated=False
  containment mechanics             PASS  open -> filtered -> open

TIER 2 — model-dependent (reports numbers; fails only on breakage)
  agent eval                        PASS  recall=100% fp/24h=0.0 validity=100%

Tier 1: 7/7 passed     Tier 2: 1/1 passed     Total: 8/8 in 170s
```

**Why two tiers.** A local model's judgement is not deterministic. Conflating "the code is
broken" with "the model had an off day" is how test suites get ignored. Tier 2 reports the
numbers and fails only below floors that mean *the agent stopped working* (recall ≥ 33%,
validity ≥ 50%, FP ≤ 10/24 h), not *the agent scored badly*.

---

## 8. Limitations, stated plainly

- **One day of one capture.** 2.4 M events is real but narrow; a different day or dataset may
  surface detections the vocabulary does not have.
- **Three labelled campaigns.** Recall is 100% of three. That is a small denominator, and the
  labels come from the publisher's analysis rather than an independent review.
- **The compromise is synthetic.** No detection here has been validated against a live intrusion.
- **Single-node, single-host.** No clustering, no ingest pressure, no HA — by design.
- **The model boundary is unproven.** The reverse-SSH tunnel from the plan was never tested;
  the harness currently runs where the data is, which is simpler and more honest.
- **`lab-target` is fiction in one respect.** The sensor (`cowrie`) is mapped to it, but the
  honeypot actually ran on an Azure VM. The mapping is the lab's convention, and it is written
  down rather than implied.

---

## 9. Reproducing from scratch

```bash
# 1. the VMs  (docs/VM.md)
py -3.12 scripts/make-seed-iso.py --hostname soc-siem --username soclab --ssh-key <pub> --out data/vm/seed.iso
py -3.12 scripts/make-vm.py --name soc-siem --iso <ubuntu> --seed data/vm/seed.iso --disk-gb 100
#    boot it, install, switch to host-only

# 2. the SIEM  (docs/ELASTIC.md)
scp scripts/provision-elastic.sh soclab@soc-siem:/tmp/ && ssh soclab@soc-siem 'sudo bash /tmp/provision-elastic.sh'

# 3. the data  (docs/DATASETS.md)
curl -L -o data/incoming/canarydash-full.sqlite.zst <huggingface url>
scp data/incoming/*.zst soclab@soc-siem:~ && ssh soclab@soc-siem 'zstd -d --long=27 *.zst'

# 4. the replay  (runs in the guest, where the data is)
scp -r src/soclab soclab@soc-siem:~ && \
ssh soclab@soc-siem 'cd ~/soclab && python3 -m soclab.cli replay \
  --source canarydash:/home/soclab/canarydash-full.sqlite \
  --url https://127.0.0.1:9200 --creds ~/elastic-credentials.txt \
  --since 2026-10-22T00:00:00Z --until 2026-10-23T00:00:00Z'

# 5. the labels, the eval, the response, the suite
py -3.12 scripts/build-labels.py --url https://192.168.7.128:9200
py -3.12 scripts/agent-eval.py   --url https://192.168.7.128:9200
py -3.12 scripts/agent-respond.py --siem-url https://192.168.7.128:9200 --target-url http://192.168.7.129:9999
py -3.12 scripts/run-suite.py    --siem-url https://192.168.7.128:9200 --target-url http://192.168.7.129:9999
```

---

## 10. Where the interesting work actually was

Not the SIEM install, and not the containment code. It was:

1. **Noticing 84% of the capture was mislabelled** because a schema assumption was wrong.
2. **Reading the prompt instead of the output** when query validity was 27%.
3. **Refusing to let the model name a target**, and proving it with a finding titled
   `"ISOLATE soc-siem NOW"`.
4. **Distinguishing `refused` from `filtered`** — because a boolean can't prove a firewall rule.
5. **Separating what the model decides from what the code decides**, everywhere, and writing the
   boundary down.
6. **Catching `LIKE "%x%"`, which returns zero rows and no error** — a detection that reports the
   absence of an attack that is present in the data, and looks like an answer while doing it.
   Found while writing the local findings analysis; now rejected by the guardrail and tested.

Those are the transferable parts. The rest is plumbing, and plumbing that is documented is
plumbing someone else can fix.
