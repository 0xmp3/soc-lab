# Pointing the agent at a local model

The client speaks OpenAI-compatible `/v1/chat/completions`, so llama.cpp's server, Strata, or
anything else that implements it will work.

```python
from soclab.agent.model import ChatModel
model = ChatModel(base_url="http://127.0.0.1:8088/v1", model="gemma")
```

The `model` name is passed through to the server; llama.cpp accepts and ignores it when only one
gguf is loaded, so `"gemma"` is a label for humans rather than a selector.

## Which model

**`gemma-4-26B-A4B-it-qat-UD-Q4_K_XL`** — 14.2 GB, MoE with ~4B active parameters, 16k context.
This is what every measured number in `docs/agent-eval.md` was produced on.

| Model | On disk | Fits 16 GB VRAM | Use |
|---|---|---|---|
| **`gemma-4-26B-A4B-it-qat-UD-Q4_K_XL`** | **14.2 GB** | **yes, tightly** | **the default** — the reference model for the eval |
| `DeepSeek-V4.1-Flash-1017 IQ2_XXS` (6 shards) | 68 GB | no | one-off evaluation, guest paused |
| `Swift-Qwen3.8-Flash-Next IQ3_S` (2 shards) | 83 GB | no | the "fast" large model; still mmap'd from disk |

Running it:

```bash
./llama-server.exe \
  -m "C:/AI/Models/Gemma/gemma-4-26B-A4B-it-qat-UD-Q4_K_XL.gguf" \
  -c 16384 -ngl 99 -np 1 --jinja --flash-attn on --reasoning-budget 512 \
  --host 127.0.0.1 --port 8088
```

Why this one rather than a small dense model: 14.2 GB of a 16 GB card is tight, and it only
works because it is **MoE** — 26B of weights, ~4B active per token, so the KV cache stays small
and it still generates ~38 tok/s. A dense 26B would not fit. A 4B would fit with room to spare
and be noticeably worse at the one thing the eval measures: writing correct ES|QL from a
description.

**Context matters more than you expect.** 8k was not enough. The triage prompt carries the
schema, the vocabulary, the rules, the few-shot examples and the query results; an `ssh-rsa` blob
in the results blew it and the investigation died mid-run. 16k fixed it. Budget the context for
the *worst* result set, not the average one.

Both large models are mmap'd from disk, so running one alongside an 8 GB guest on a 64 GB host is
a thrash, not a budget.

## JSON, not hope

`ChatModel.complete(..., json_schema=...)` sends `response_format: {"type": "json_schema"}`.
llama.cpp compiles that into a GBNF grammar and constrains decoding, so the model cannot emit
malformed JSON. The original project asked OpenAI for `{"type": "json_object"}` and hoped.

If the server does not support `json_schema`, the loop still works — `_parse_findings` tolerates
a bare array and strips markdown fences — but you lose the guarantee.

## The boundary

As built, and verified running:

```
host   llama-server 127.0.0.1:8088  ─┐
host   harness (replay, agent, policy) ┴─ ES|QL over HTTP ─▶ guest 192.168.7.128:9200
                                                              └─ 7.3 GB capture lives here
```

The model is on host loopback; the harness is on the host; the telemetry is in the guest. Only a
prompt and a query cross the boundary, and the 7.3 GB SQLite never does — which was the original
constraint, and is the one that matters.

An earlier draft of this document described a reverse SSH tunnel as though it were established and
then noted, correctly, that nothing was listening on 8088. That is now tested: `/v1/models` on
127.0.0.1:8088 returns the Gemma gguf, and every number in `docs/agent-eval.md` came through it.

**What this boundary does not buy you:** the harness itself runs on the host, so if the *agent*
misbehaves it misbehaves on the host. Containment is therefore not a shell — it is the gate in
`src/soclab/agent/guardrails.py` (dry-run by default, allowlisted targets, no write verbs) plus a
target VM it can only reach over the host-only network. Isolation protects the data; the gate
protects the host.

The replay path is the exception worth stating: **replay runs inside the guest**, not on the host,
because that is where the uncompressed capture is. `docs/DATASETS.md` has the reason.

## Measuring

`Investigation.model_seconds` accumulates the model's own reported time, separate from harness
wall time, so the cost metric measures the model rather than the Python around it.
