# Detection evaluation

**100% recall over 3 labelled campaigns, 0.0 false positives per 24 h of baseline, 27% queries valid first try, 3272 tokens / 46.3 s per investigation**

- Model: `gemma (llama.cpp, reasoning budget 512)`
- Source: `canarydash 2026-10-22, cowrie`

## Detection recall

| | |
|---|---|
| Campaigns labelled | 3 |
| Detected | 3 |
| Missed | 0 |
| Recall | **100.0%** |

## False positives

| | |
|---|---|
| Baseline hours | 23.8 |
| Findings in baseline | 0 |
| **Per 24 h** | **0.0** |
| Unclassified (outside any window) | 1 |

## Query validity

| | |
|---|---|
| Queries generated | 11 |
| Valid first try | 3 |
| Parse failures | 8 |
| Execution failures | 0 |
| **Validity** | **27.3%** |

## Cost

| | |
|---|---|
| Investigations | 6 |
| Prompt tokens | 8900 |
| Completion tokens | 10732 |
| Tokens / investigation | 3272 |
| Seconds / investigation | 46.3 |
| Tokens / second | 38.6 |

## Notes

- 6 questions, 278s wall, budget 19,632/500,000 tokens.
- Baseline is a set of sources, not a set of hours: background scanning never stops in this capture, so a quiet window does not exist. A finding counted here is an unlabelled source, not a proven false positive.
- Findings were matched to campaigns by source address, not detection name: the prompt lets the model coin a name, so name agreement measures taxonomy, not detection.
