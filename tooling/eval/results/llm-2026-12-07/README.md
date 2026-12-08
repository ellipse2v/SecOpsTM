# Benchmark runs with LLM, 2026-12-07

- Code: `b039e90` (PRs #80, #81 and #79 combined on main)
- Provider: NVIDIA NIM (`SECOPSTM_FORCE_PROVIDER=nvidia_nim`)
- Model: `nvidia/nemotron-3.5-lightning-30b-a3b`, temperature 0.2, reasoning off
- AI cache: off (`SECOPSTM_DISABLE_AI_CACHE=true`); RAG: off (`--no-rag`, set by the harness)
- One run per case, so small differences may be noise.

| Benchmark | Models | Duration | Failed LLM calls |
|---|---|---|---|
| webapp | 2 | 10 min | 6/28 |
| ukraine | 3 | 20 min | 5/102 |
| spacesec | 2 | 6 min | 2/22 |
| acse | first 30 of 100 | 3 h 17 min | 36/499 |

"Without LLM" was rerun on the same commit. The committed `ukraine-ics-baseline.json` and
`acse-eval-baseline.json` have far fewer threats per model than this code produces, so
they are not a valid reference for these runs.

| Measure | Without LLM | With LLM |
|---|---|---|
| AzureGoat recall | 7/7 | 7/7 |
| VulnBank recall | 72/80 | 73/80 |
| Ukraine 2015, Enterprise recall | 8/17 | 9/17 |
| Ukraine 2016, Enterprise recall | 7/15 | 9/15 |
| Ukraine 2022, Enterprise recall | 2/10 | 3/10 |
| Ukraine 2015 / 2016 / 2022, ICS recall | 12/20, 5/6, 3/5 | unchanged |
| Viasat, ATT&CK recall | 12/27 | 16/27 |
| DEF CON 30 / Viasat, SPARTA recall (paths, no LLM involved) | 2/11, 1/8 | unchanged |
| ACSE (30), ATT&CK recall | 151/233 (65%) | 178/233 (76%) |
| ACSE (30), ATT&CK precision | 22% | 16% |
| ACSE (30), CWE recall | 105/196 (54%) | 110/196 (56%) |
| ACSE (30), STRIDE coverage | 193/198 | 193/198 |

ACSE was started on all 100 scenarios, at about 6.5 min each (about 11 h in total). To keep
the finished ones, the CLI processes of scenarios 31 to 100 were terminated, and the harness
skipped them. The scenarios scored are the same as with `--limit 30`.
