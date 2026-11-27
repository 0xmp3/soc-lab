# soc-lab

A replayable detection lab. Honeypot telemetry goes in at controlled speed, a detection engine
and a local model answer questions over it, and every claim comes out with a number attached to
it.

The point is not the agent. The point is that this repo **measures its own detections** instead
of describing them, and you can run the measurement.

**Scope:** one day of one public capture, 2,408,361 events, three labelled campaigns, six
questions. That is small on purpose. A detection tuned against three campaigns is a starting
point and not a proven rule, and every number below is meant to be read at that size.

---

## Run it

Python 3.11+, nothing to install. No pip, no virtualenv, no SIEM, no model.

```bash
PYTHONPATH=src python -m soclab.demo
```

That runs the whole pipeline:

```
synthetic source (1 day, 4 labelled campaigns)
  -> replay harness -> data/out/demo.ndjson     (stub ingest endpoint)
  -> detector       -> 4 findings
  -> eval           -> recall, false positives, query validity, cost
  -> agent loop     -> scripted model, one rejected query, one retry
```

and writes `data/out/eval.md`. Those numbers validate the machinery and not a detection, because
the traffic is synthetic. That is deliberate: the smoke test has to be deterministic and has to
need nothing from you.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

**106 tests, under a second, no dependencies.** On Windows `python` is `py -3.12`.

The full suite (`scripts/run-suite.py`) also exists and drives both VMs. It ran 8/8 stages in
170 s on 2026-11-18, and the committed result is in [`docs/suite-result.md`](docs/suite-result.md).
It is the one thing here a stranger cannot run, because it wants the two guests up.

---

## The four numbers

Everything else in this repository is scaffolding for these.

| Metric | Measured | What it answers |
|---|---|---|
| Detection recall | **100%, 3 of 3** labelled campaigns | did it find the real attacks |
| False positives / 24 h | **0.0** over 23.8 h of baseline | detection or noise generator |
| Query validity | **100%** first try, up from 27.3% | can the model write ES\|QL |
| Cost | **3,493 tokens / 47.9 s** per investigation | measured, not billed |

Read the recall as three campaigns and not as a benchmark. The baseline is also a set of
*sources* rather than a set of quiet hours, because background scanning never stops in this
capture, so a quiet window does not exist. [`docs/agent-eval.md`](docs/agent-eval.md) records
what each number was computed from and where it is weak.

### 315 false positives per 24 h, then zero

The credential-stuffing rule fired on the top-10 password list, which is the background rate
rather than a campaign. Excluding common passwords took it to zero. This is the metric doing its
job, and it is the kind of thing a demo without an eval never surfaces.

### 27.3% to 100% query validity, from a prompt fix

The prompt's own syntax hint read `STATS count() BY field`, the exact form ES|QL rejects. The
model was not failing at ES|QL. It was following instructions. Replacing that line and adding
six worked examples cost 221 tokens and took validity to 100%, and a retry costs about 1,024
completion tokens plus 25 s, so the examples pay for themselves the first time a retry is
avoided. All six examples are validated against the live index in a test, because a prompt that
ships an invalid query teaches the error it was meant to prevent.

### A parser bug that would have been believable

The capture's `raw` column is not a Cowrie record. The build converted Cowrie JSON into
OpenCanary's shape, so the first version of the source silently relabelled **8.36 M events, 84%
of the capture, as OpenCanary port scans**, and the report claimed zero logins across nine days
of a honeypot. A wrong number would have looked fine. Zero did not.

---

## How it is put together

Each question is answered by exactly one component, and the model is never allowed to answer a
question that is not its own.

| Question | Answered by |
|---|---|
| Is this worth reporting? | the model |
| Is this worth acting on? | the **policy** — a deterministic detection to action map |
| Which host? | the **inventory** — resolved from the sensor, never from the model |
| May it run right now? | the **gate** — dry run unless explicitly armed and allowlisted |
| Did it work? | **a probe**, not the agent's own report |

The model never names a target. A finding whose evidence says the SIEM's own address, or
literally `soc-siem`, still resolves to the lab target, and `tests/test_response.py` asserts it.

Containment is connectivity preserving: two iptables chains that keep loopback and the control
port alive, so it can always be released. It is token authenticated with `hmac.compare_digest`,
reversible, bounded by a dead-man timer, idempotent, and audited to a file the host reads
independently.

The guardrail is local and pedantic on purpose. Index allowlist, pipe placement, aggregate
aliases, a field allowlist derived from the live index mapping so the two cannot drift, Kusto
verbs rejected with the ES\|QL equivalent named, no write verbs, and a token budget standing in
for a dollar ceiling. Field names come out of the Elasticsearch mapping at import time, because
a hand-maintained list drifts and then rejects fields the index actually has. That happened once.

---

## What is real and what is not

| Piece | State |
|---|---|
| Event model + Cowrie parsing | real, tested against the documented Cowrie JSON format |
| Replay harness (clock, batching, determinism) | real, tested. Two replays of one source are byte identical, and that is a suite stage |
| Elastic `_bulk` sink | **verified against a live cluster**, 3,125 events/s |
| Wazuh file sink | real, with the `logcollector` seek-to-end trap documented |
| Detection engine (4 rules) | real, tuned against this capture |
| Eval (4 metrics) | real, tested |
| Agent loop + guardrails | real, tested with a scripted model, and run against a live one |
| Model client | real, exercised against llama.cpp only |
| Two VMs and Elasticsearch 9.5.6 | built and running on 2026-11-18. [`docs/VM.md`](docs/VM.md), [`docs/ELASTIC.md`](docs/ELASTIC.md) |

**What this is not:** a malware sandbox, a production SOAR, or a replacement for a cloud SOC.

The capture is a *record* of an attack and not an attack. It carries hashes and URLs, no
binaries. That inverts the threat model in a way that is more useful than sandboxing it: the
question stops being "what if the malware escapes" and becomes "what if the agent does something
dumb", which is what the guardrails exist for.

---

## Layout

```
docs/ARCHITECTURE.md     the whole picture, measured, including what it does not do
docs/FINDINGS.md         why the analysis is held back, and where the primary source is
docs/agent-eval.md       the four numbers, and the run before the prompt was fixed
docs/agent-eval-v1.md    the 27.3% run, kept because the difference is the point
docs/DATASETS.md         the public captures: size, licence, malware, how to fetch
docs/DECISIONS.md        what the first draft got wrong, and why
docs/suite-result.md     the latest full-suite run
docs/archive/            the original plan draft, kept for the diff

src/soclab/
  events.py              canonical Event + Cowrie parsing + ECS mapping
  clock.py               virtual clock: capture time to wall time
  replay.py              source -> clock -> batches -> sink
  detect.py              four streaming detections, the baseline the agent has to beat
  labels.py              ground truth: campaigns and baseline windows
  sources/               synthetic, cowrie.json, canarydash SQLite
  sinks/                 dry-run NDJSON, Elastic _bulk, Wazuh file
  eval/                  the four numbers plus the markdown report
  agent/                 prompts, guardrails, model client, executor, loop
  demo.py                end to end with no external anything
  containment.py         the endpoint agent and the gate
  response.py            the detection to action policy

tests/                   106 tests, stdlib unittest
```

---

## Data and licence

The capture is [canarydash](https://huggingface.co/datasets/Ungleicch/canarydash-honeypot),
publicly downloadable and **declaring no licence**. So nothing derived from it is redistributed
here: no event data, no label file, no bulk extract, and not the analysis writeup either. The
publisher's own [`TOP10_FINDINGS.md`](https://github.com/ungleicch/canarydash-honeypot/blob/main/docs/TOP10_FINDINGS.md)
is the primary source for what the capture contained, and it is what the three campaigns were
labelled from. [`docs/FINDINGS.md`](docs/FINDINGS.md) records that decision.

The practical consequence is stated plainly: the synthetic path runs from a clone, and the
real-data numbers are checkable by downloading the capture, not by cloning this repository.

Code is MIT. See [`docs/DATASETS.md`](docs/DATASETS.md) for the captures, which of them ship live
malware, and what each licence allows.

---

## What is not done

- Four detections, one capture, one day. Nothing here has been tuned against a second day, and
  nothing here is a detection library.
- The three campaigns are labelled from the publisher's findings. An independent label set would
  be better and does not exist.
- Containment is verified against a throwaway VM, not an endpoint you would care about.
- The model client speaks the OpenAI-compatible API and has only been exercised against
  llama.cpp.
