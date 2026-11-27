#!/usr/bin/env python3
"""Derive campaign labels for the replayed day from the publisher's own analysis.

`docs/TOP10_FINDINGS.md` in the canarydash repo enumerates what the capture actually
contains: the ximo/blank-password campaign, IoT factory-default credentials, the Mirai
dropper chain, three dominant payload hashes, and the mdrfckr SSH key backdoor.

This script turns those into machine-readable ground truth for the day that was replayed —
window and source set taken from the index itself, so the labels describe *this* data rather
than the whole nine-day capture.

    py -3.12 scripts/build-labels.py --url https://192.168.7.128:9200 \
        --out data/labels-2026-10-22.json

Without labels, recall is unmeasurable, which is the whole argument for using this capture.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")

# (id, kind, expected_detection, description, WHERE clause)
CAMPAIGNS: list[tuple[str, str, str, str, str]] = [
    (
        "mdrfckr-backdoor",
        "ssh-key-backdoor",
        "ssh-authorized-keys-write",
        "SSH key persisted into authorized_keys (TOP10 #7)",
        'process.command_line LIKE "*authorized_keys*"',
    ),
    (
        "mirai-dropper",
        "iot-dropper",
        "busybox-payload-fetch",
        "Mirai-style firmware probe then busybox fetch (TOP10 #5)",
        'process.command_line LIKE "*linuxshell*"',
    ),
    (
        "iot-default-admin",
        "default-credentials",
        "iot-default-credentials",
        "admin/admin factory default (TOP10 #4)",
        'user.name == "admin" AND honeypot.password == "admin"',
    ),
    (
        "ximo-blank-password",
        "default-credentials",
        "iot-default-credentials",
        "ximo with an empty password (TOP10 #3)",
        'user.name == "ximo" AND honeypot.password == ""',
    ),
]


def read_creds(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def campaign_query(index: str, where: str) -> str:
    return (
        f'FROM {index} | WHERE event.dataset == "cowrie" AND {where} '
        "| STATS n = COUNT(*), t_min = MIN(@timestamp), t_max = MAX(@timestamp) "
        "BY source.ip | SORT n DESC | LIMIT 200"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url")
    parser.add_argument("--index", default="cowrie")
    parser.add_argument("--out", default="data/labels.json")
    args = parser.parse_args()

    creds = read_creds(CREDS)
    executor = ElasticExecutor(
        args.url or creds["url"],
        username=creds.get("user", "elastic"),
        password=creds["password"],
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=False,
    )

    campaigns = []
    for cid, kind, detection, note, where in CAMPAIGNS:
        result = executor.run(campaign_query(args.index, where))
        if not result.ok:
            print(f"{cid:<24} FAILED: {result.error[:160]}", file=sys.stderr)
            continue
        if not result.rows:
            print(f"{cid:<24} no rows — not present in this window", file=sys.stderr)
            continue

        # Column order follows the query; locate by name rather than assuming.
        cols = result.columns
        i_ip, i_n, i_first, i_last = (
            cols.index("source.ip"),
            cols.index("n"),
            cols.index("t_min"),
            cols.index("t_max"),
        )
        rows = sorted(result.rows, key=lambda r: r[i_first])
        start = min(datetime.fromisoformat(str(r[i_first]).replace("Z", "+00:00")) for r in rows)
        end = max(datetime.fromisoformat(str(r[i_last]).replace("Z", "+00:00")) for r in rows)
        ips = [str(r[i_ip]) for r in rows]
        total = sum(int(r[i_n]) for r in rows)
        campaigns.append(
            {
                "id": cid,
                "kind": kind,
                "start": start.astimezone(timezone.utc).isoformat(),
                "end": end.astimezone(timezone.utc).isoformat(),
                "src_ips": ips,
                "expected_detection": detection,
                "note": f"{note}; {total:,} events from {len(ips)} sources",
            }
        )
        print(
            f"{cid:<24} {total:>9,} events  {len(ips):>4} sources  "
            f"{start:%H:%M}–{end:%H:%M} UTC"
        )

    # Baseline population: every source seen, minus the ones in a labelled campaign.
    # Time-based windows are useless here — the dropper campaign recurs all day, so there
    # is no gap to measure against. The background is a set of hosts, not a set of hours.
    all_ips: list[str] = []
    index_span: tuple[str, str] | None = None
    span = executor.run(
        f'FROM {args.index} | STATS n = COUNT(*), t_min = MIN(@timestamp), '
        f"t_max = MAX(@timestamp) BY source.ip | LIMIT 10000"
    )
    if span.ok:
        i_ip = span.columns.index("source.ip")
        all_ips = [str(r[i_ip]) for r in span.rows]
        if span.rows:
            i_min = span.columns.index("t_min")
            i_max = span.columns.index("t_max")
            index_span = (
                str(span.rows[0][i_min]),
                str(span.rows[0][i_max]),
            )
    campaign_ip_set = {ip for c in campaigns for ip in c["src_ips"]}
    baseline_ips = sorted(set(all_ips) - campaign_ip_set)
    print(
        f"sources: {len(all_ips)} total, {len(campaign_ip_set)} in campaigns, "
        f"{len(baseline_ips)} baseline"
    )

    # Day span, for normalising the false-positive rate.
    day_hours = 24.0
    if campaigns:
        day_start = min(datetime.fromisoformat(c["start"]) for c in campaigns).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        day_end = day_start.replace(hour=23, minute=59, second=59)
        windows = sorted(
            (datetime.fromisoformat(c["start"]), datetime.fromisoformat(c["end"]))
            for c in campaigns
        )
        baseline = []
        cursor = day_start
        for start, end in windows:
            if start > cursor:
                baseline.append({"start": cursor.isoformat(), "end": start.isoformat()})
            cursor = max(cursor, end)
        if cursor < day_end:
            baseline.append({"start": cursor.isoformat(), "end": day_end.isoformat()})
    else:
        baseline = []

    payload = {
        "source": f"{args.index} (canarydash, replayed day)",
        "campaigns": campaigns,
        # One window covering the whole replayed period. Baselining is by source now; this
        # exists only so the false-positive rate has a denominator to normalise against.
        "baseline_windows": (
            [{"start": index_span[0], "end": index_span[1]}] if index_span else []
        ),
        "baseline_ips": baseline_ips,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    hours = sum(
        (datetime.fromisoformat(w["end"]) - datetime.fromisoformat(w["start"])).total_seconds()
        for w in baseline
    ) / 3600
    print(f"\n{len(campaigns)} campaigns, {hours:.1f} baseline hours -> {out}")
    return 0 if campaigns else 1


if __name__ == "__main__":
    sys.exit(main())
