# Findings — CLI matrix run 2026-12-02

124 combinations run (rule engine on all 19 templates, 4 projects, every output format and extra
output, log levels, IaC plugins, AI flags without an API key, diff, gate, validate, demo,
download-data, web server with 20 HTTP routes). 122 behave as expected.

## 1. `--gate` passes on a JSON that is not a threat report (CI false pass)
`secopstm --gate output/.../gdaf/gdaf_summary.json --fail-on LOW` → `[GATE] OK`, exit 0.
`run_gate_check` does `report.get("threats", [])`: a file with no `threats` key is treated as a
report with zero threats. Pointing a pipeline at the wrong JSON (e.g. the first `*.json` of the
output folder, which is what happened in this run's first pass) turns the gate green silently.
Suggested fix: exit 2 when `threats` is missing (or `schema_version` absent).
Output: `samples/finding1_gate_not_a_report.txt`.

## 2. Explicit `--implemented-mitigations-file` that does not exist is ignored silently
`--implemented-mitigations-file nope.txt` → exit 0, no warning at all; the report is produced as if
no mitigation were implemented. The CVE equivalent (`--cve-definitions-file nope.yml`) logs a
WARNING, and `--ai-config-file` exits 1 for an explicit missing path for the same reason
("a typo would otherwise ... exit 0"). Suggested fix: warn or exit 1 when the path is explicit.
Command: `samples/finding2_missing_mitig_cmd.txt`.

## Notes (not bugs)
- Without an API key the AI step fails its health check, the run still exits 0 with rule-engine
  threats; `--fail-on-ai-error` correctly exits 3.
- `/graphical` is 404 unless `--graphical-editor` is passed (expected).
- `/api/export_attack_flow` takes the graphical model JSON (`model_json` from
  `/api/markdown_to_json`), not `{"markdown": ...}`; with a markdown payload it returns a
  misleading 404 "model may be too simple".
- `CVE2CAPEC database not found` warning on every run: `external_data/cve2capec` is not shipped;
  `download-data --force` was not run here (it would overwrite tracked files).
- Installation: in this container `pip` points to Python 3.13 while `python` is 3.11, and the
  Debian-installed PyYAML/blinker/cryptography break `pip install -e .`; a venv was used.
