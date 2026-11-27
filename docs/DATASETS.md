# Datasets

Four public captures. All real, all free. They differ in what they are *for*, and two of them
ship live malware — read the malware note before downloading anything.

Nothing here is downloaded automatically. The commands are for you to run deliberately.

---

## 1. canarydash-honeypot — start here

HuggingFace `Ungleicch/canarydash-honeypot`, mirrored in GitHub `ungleicch/canarydash-honeypot`.

| | |
|---|---|
| Size | 618 MB compressed → **7.3 GB** SQLite |
| Content | 9.9 M events (8.36 M Cowrie, 1.53 M OpenCanary), 428,996 Cowrie sessions, 1,417 Cowrie IPs |
| Period | 9 days, 14–23 Oct 2026 |
| Auth | none — public download |
| Licence | **none declared** — fine for private analysis, not for publishing derived data |
| Malware | not included; hashes and URLs only |

```bash
# needs zstd, which is not installed on this host yet
curl -L -o data/canarydash-full.sqlite.zst \
  https://huggingface.co/datasets/Ungleicch/canarydash-honeypot/resolve/main/canarydash-full.sqlite.zst
zstd -d --long=27 data/canarydash-full.sqlite.zst -o data/canarydash-full.sqlite
```

Then:

```python
from soclab.sources.canarydash_sqlite import CanaryDashSource
source = CanaryDashSource("data/canarydash-full.sqlite")
```

Schema: `events(id, ts, era, ip, logtype, port, usr, pwd, sess, raw)`, `ts` in Unix ms UTC,
`raw` the original JSON record. The repo also carries the raw `cowrie.json.*.gz` logs (about
200 MB, readable by `CowrieJsonSource`), `docs/GLOSSARY.md` for the event-id mapping, and
`docs/DATA_GAPS_AND_ISSUES.md` — read the last one before trusting any count.

### The trap: `raw` is not a Cowrie record

This cost a full analysis cycle. The build converted Cowrie's JSON into OpenCanary's shape,
mapping each Cowrie `eventid` onto a made-up numeric `logtype` (30001–30016, 30099) and
moving the payload under `logdata`:

| Assumption | Reality |
|---|---|
| `raw.eventid` | `raw.logdata.eventid` (or the `logtype` mapping) |
| `raw.src_ip` | `raw.src_host` |
| `raw.timestamp` | the `ts` column |

A parser that assumes the Cowrie shape finds nothing, and if it falls back to the columns it
relabels 8.36 M Cowrie events — 84% of the capture — as OpenCanary port scans. The first
version of `sources/canarydash_sqlite.py` did exactly that, and the symptom was a report
claiming zero logins and zero commands across the whole capture.

Codes, from the repo's own glossary: `30001` connect, `30002` login ok, `30003` login failed,
`30004` command, `30005` command failed, `30006` download, `30007` upload, `30008` client
version, `30009` key exchange, `30010` closed, `30011` TCP forwarding, `30012` terminal size,
`30013` log closed, `30014` fingerprint, `30015` session params, `30016` client env, `30099`
other.

The regression test is `tests/test_canarydash.py`; it builds a fixture in the real shape.

**What the data actually contains** (per day, verified):

| Day | Cowrie | OpenCanary | Sessions | Logins ok | Failed | Commands |
|---|---|---|---|---|---|---|
| 2026-10-15 | 50,542 | 103,394 | 4,265 | 2,262 | 41 | 22,243 |
| 2026-10-18 | 423,633 | 371,719 | 24,575 | 20,328 | 320 | 186,402 |
| 2026-10-20 | 1,564,505 | 19,004 | 76,067 | 71,123 | 3,427 | 709,349 |
| 2026-10-22 | 2,158,598 | 249,763 | 103,095 | 98,321 | 1,334 | 986,669 |
| 2026-10-23 | 2,236,786 | 327,200 | 112,621 | 105,004 | 959 | 1,023,959 |

Two things stand out and both change how the capture should be described:

- **It is not SSH brute force.** Successful logins outnumber failures ~70:1, and Telnet
  sessions outnumber SSH 58:1. These are IoT bots arriving with working default credentials,
  not credential-guessing.
- **The volume is concentrated.** 253 distinct source addresses carry 2.16 M events in a
  single day.

**Why first:** one download, no account, prebuilt, nine days of real brute-force and Telnet bot
traffic. Enough for a first artefact before any agent code exists.

---

## 2. COW160x4 (Zenodo 21260400) — the scale one

Code at `matusmikulas/COW160x4_dataset` (MIT).

| | |
|---|---|
| Licence | **CC-BY-4.0** — the only one here you can publish from cleanly |
| Total | 28.7 GB across five files |
| `data_all.zip` | 19.37 GB — 51 daily log files, event-level JSON |
| `session_aggregation.jsonl.gz` | 1.33 GB — session-level aggregates |
| `transferred_files.zip` | **8.01 GB of live attacker payloads**, password-protected (`infected`) |
| Scale | 211 M events, 38 M sessions, 214 k source IPs, 50 days, 160 instances, 4 configurations |

**IPs are already anonymised** (`src_ip` is documented as "in anonymized form"), which removes
the privacy work for this source. The four parallel configurations — baseline, hardened, and two
persistence-enabled — are what make it useful for *comparing detection rates* rather than just
counting attacks.

The repo ships ClickHouse import scripts and a docker-compose. The authors recommend ClickHouse
over ELK for session-level queries at this scale, which is worth taking seriously before trying
to push 211 M events through a SIEM on a laptop.

**Do not download `transferred_files.zip` to the host.** If the payloads are needed at all,
fetch them inside the isolated guest.

---

## 3. Kaggle Cowrie set — the one with an account

`melikebaseer/cowrie-sshtelnet-honeypot-dataset` — 7.9 GB, split into `logs/` and
`suspicious_files/`.

Requires a Kaggle account and an API token at `~/.kaggle/kaggle.json`. **You place the file; the
agent never reads or types the token.** `suspicious_files/` is malware — same rule as above.
Two associated papers, so it is citable, but check the licence field on the dataset page before
publishing anything derived.

---

## 4. Splunk BOTS v3 — the odd one out

`splunk/botsv3`, CC0, 320 MB. **Pre-indexed Splunk format**: untar into
`$SPLUNK_HOME/etc/apps`, restart, search `index=botsv3 earliest=0`. It needs Splunk Enterprise
plus specific app/add-on versions, and it **cannot be replayed into Elastic or Wazuh**.

It is the best thing available for *practising investigation* — a full synthetic enterprise
breach, built as a CTF with published questions and answers — and the worst thing for a replay
harness. Treat it as a separate track.

---

## Choosing

| Goal | Dataset |
|---|---|
| First artefact this weekend | canarydash — 618 MB, no account, prebuilt |
| Compare detection rates across configurations | COW160x4 — four configs, anonymised, CC-BY |
| Practise investigation / write up an incident | BOTS v3 — but it needs Splunk |
| Volume to stress a pipeline | COW160x4 `data_all.zip` (19 GB) |

## Rules that apply to all of them

- **A "quiet" window is not quiet.** Background scanning is constant in every one of these
  captures. False-positive rates need a labelled baseline, not an empty one.
- **Check the licence before the size.** Two of the four have no usable licence for published
  work.
- **Malware stays in the guest.** Password-protected archives and `suspicious_files/` are live
  payloads, not samples.
- **Hash or aggregate IPs** in anything published, even when the source claims anonymisation —
  verify the claim on a sample of rows first.
