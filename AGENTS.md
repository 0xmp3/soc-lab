# AGENTS.md — conventions for this repo

Read this before changing anything. It records decisions that are easy to undo by accident.

## Ground rules

- **No dependencies.** The core is stdlib-only on purpose: a reviewer must be able to run it
  with `py -3.12` and nothing else. Do not add `requests`, `pandas`, `httpx` or a test
  framework. If something genuinely needs a library, put it behind an optional import and say
  so in the README.
- **Python 3.11+.** `py -3.12` on this host. The Hermes venv's `python` has no pip — do not
  use it for this project.
- **Run the tests before claiming anything works:**
  `PYTHONPATH=src py -3.12 -m unittest discover -s tests`
- **The demo is the smoke test:** `PYTHONPATH=src py -3.12 -m soclab.demo`

## Invariants

- **Determinism.** Batch boundaries are every N events, never every N seconds. A replay of the
  same input must produce byte-identical NDJSON. If you change the harness, re-run the demo
  twice and diff `data/out/demo.ndjson`.
- **The clock never sleeps at speed 0.** Tests inject `sleep`/`now`; never call `time.sleep`
  directly in library code.
- **Guardrails fail closed.** `validate_query` rejects anything it cannot prove is a read of an
  allowed index over allowed fields. A false rejection costs a retry; a false acceptance costs
  the premise.
- **Stateful actions are dry-run unless armed.** `ActionGate(armed=False)` is the default and
  must stay that way. Never arm it against anything but a throwaway VM.
- **Malware never lands on the host.** `transferred_files.zip` (Zenodo) and `suspicious_files/`
  (Kaggle) are live payloads. See `docs/DATASETS.md`.

## Things that will bite you

- **Kusto is not ES|QL.** `SUMMARIZE`/`PROJECT`/`EXTEND` are rejected with a message naming the
  ES|QL equivalent. Do not "fix" that by adding them to the keyword list.
- **Aliases are legal.** `STATS attempts = count()` defines `attempts`; the validator collects
  aliases before checking fields. Removing that makes every aggregation fail.
- **The index token is blanked before field scanning**, so `FROM cowrie-*` is not read as a
  field named `cowrie`.
- **Common passwords are excluded from the credential-stuffing rule.** Without that exclusion
  the rule produces ~315 false positives per 24 h on background scanning. This is the single
  most important tuning decision in `detect.py`.
- **`logcollector` seeks to end-of-file on startup.** If Wazuh is ever the target, the file must
  be appended to while the collector is already running.
- **A "quiet" window is not quiet.** False positives are measured against labelled baseline
  windows, never against silence.

## Style

- Comments explain *why*, not *what*. The code says what it does.
- Docstrings on modules say what the module is for and what it deliberately does not do.
- No emoji, no exclamation marks, no "simply"/"just".
- Numbers in docs must be traceable to a measurement or a source. If you cannot cite it, mark
  it as unverified.
