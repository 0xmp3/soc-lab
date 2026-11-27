# Suite result

Run 2026-11-18 18:03:19

| Stage | Tier | Result | Detail | Seconds |
|---|---|---|---|---|
| unit tests | 1 | PASS | 106 tests, 0 failed | 0.3 |
| replay determinism | 1 | PASS | 1,925 lines, byte-identical | 0.1 |
| replay fidelity | 1 | PASS | source=919 replayed=919 written=919 | 0.0 |
| query guardrails | 1 | PASS | 3 accepted, 6 rejected for the right reason | 0.0 |
| siem reachable and populated | 1 | PASS | cowrie has 2,408,361 documents | 0.0 |
| target agent reachable | 1 | PASS | host=lab-target isolated=False | 0.0 |
| containment mechanics | 1 | PASS | open -> filtered -> open | 8.2 |
| agent eval | 2 | PASS | recall=100% fp/24h=0.0 validity=100% findings=3 | 126.2 |
