#!/usr/bin/env python
# Copyright 2025 ellipse2v
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Run every SecOpsTM CLI combination and keep each run's generated artifacts.

Usage: python test_runs/run_matrix.py <out_dir>
Run from the repository root. Each case gets <out_dir>/cases/<id>/ with
cmd.txt, stdout.txt, stderr.txt and the output/ folder(s) it produced.
A summary is written to <out_dir>/results.json and <out_dir>/SUMMARY.md.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path.cwd()
OUT = Path(sys.argv[1]).resolve()
CASES = OUT / "cases"
FIX = OUT / "fixtures"
PY = sys.executable
TA = [PY, "-m", "threat_analysis"]
TPL = ROOT / "threatModel_Template"
results = []

CASES.mkdir(parents=True, exist_ok=True)
FIX.mkdir(parents=True, exist_ok=True)

# ── Fixtures ────────────────────────────────────────────────────────────────
(FIX / "terraform").mkdir(exist_ok=True)
(FIX / "terraform" / "main.tf").write_text('''
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "public" {
  vpc_id     = "aws_vpc.main.id"
  cidr_block = "10.0.1.0/24"
}
resource "aws_instance" "web_server" {
  ami           = "ami-12345"
  instance_type = "t3.micro"
  subnet_id     = "aws_subnet.public.id"
}
resource "aws_lambda_function" "processor" {
  function_name = "my-processor"
  runtime       = "python3.11"
}
resource "aws_rds_instance" "primary_db" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
}
resource "aws_iam_user" "deploy_user" { name = "deploy" }
''')
(FIX / "docker-compose.yml").write_text('''version: "3.8"
networks:
  frontend_net:
  backend_net:
services:
  nginx:
    image: nginx:1.25-alpine
    ports: ["443:443"]
    networks: [frontend_net]
    depends_on: [webapp]
  webapp:
    image: myorg/webapp:latest
    environment: [DB_PASSWORD=supersecret, DEBUG=false]
    networks: [frontend_net, backend_net]
    depends_on: [postgres, redis]
  postgres:
    image: postgres:15
    environment:
      POSTGRES_PASSWORD: dbsecret
    networks: [backend_net]
  redis:
    image: redis:7-alpine
    networks: [backend_net]
''')
(FIX / "broken_model.md").write_text("# Threat Model: Broken\n\n## Dataflows\n- **X**: from=\"Nope\", to=\"Nowhere\", protocol=\"HTTP\"\n")
(FIX / "empty_project").mkdir(exist_ok=True)


ONLY = [x for x in os.environ.get("ONLY", "").split(",") if x]


def run(cid, args, desc, expect=(0,), timeout=900, stdin=None, cwd=None):
    """Run one CLI case, capture output and move new output/ folders into the case dir."""
    if ONLY and not any(cid.startswith(o) for o in ONLY):
        return CASES / cid
    cdir = CASES / cid
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    out_root = ROOT / "output"
    before = set(p.name for p in out_root.iterdir()) if out_root.exists() else set()
    cmd = [str(a) for a in args]
    (cdir / "cmd.txt").write_text(" ".join(cmd).replace(str(ROOT) + "/", "") + "\n")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd or ROOT, input=stdin,
                           env={**os.environ, "PYTHONWARNINGS": "ignore", "NO_COLOR": "1"})
        rc, so, se = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, so, se = "TIMEOUT", (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""), \
            (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
    dt = round(time.time() - t0, 1)
    (cdir / "stdout.txt").write_text(so)
    (cdir / "stderr.txt").write_text(se)
    after = set(p.name for p in out_root.iterdir()) if out_root.exists() else set()
    produced = []
    for name in sorted(after - before):
        shutil.move(str(out_root / name), str(cdir / name))
        produced += [str(f.relative_to(cdir)) for f in (cdir / name).rglob("*") if f.is_file()]
    for f in cdir.rglob("*"):
        if f.is_file() and f.name not in ("cmd.txt", "stdout.txt", "stderr.txt") and str(f.relative_to(cdir)) not in produced:
            produced.append(str(f.relative_to(cdir)))
    errs = [l for l in se.splitlines() if " - ERROR - " in l or "Traceback" in l or " - CRITICAL - " in l]
    ok = rc in expect
    results.append(dict(id=cid, desc=desc, cmd=" ".join(cmd[3:] if cmd[:3] == TA else cmd).replace(str(ROOT) + "/", ""),
                        rc=rc, expected=list(expect), ok=ok, seconds=dt, files=len(produced),
                        errors=errs[:5]))
    print(f"[{'OK ' if ok else 'BAD'}] {cid:45s} rc={rc} ({dt}s, {len(produced)} files, {len(errs)} err lines)", flush=True)
    time.sleep(1.1)  # output/ folder names are timestamped per second
    return cdir


def find(cdir, pattern):
    hits = sorted(cdir.rglob(pattern))
    return hits[0] if hits else None


# ── 1. Basic CLI ────────────────────────────────────────────────────────────
run("cli_help", TA + ["--help"], "--help")
run("cli_version", TA + ["--version"], "--version")
run("cli_bad_arg", TA + ["--output-format", "pdf"], "invalid --output-format value", expect=(2,))
run("cli_default_model_noai", TA + ["--no-ai"], "default model (threatModel_Template/threat_model.md)")

# ── 2. Every template, rule engine, all formats ─────────────────────────────
for d in sorted(p for p in TPL.iterdir() if (p / "model.md").exists()):
    run(f"template_{d.name}", TA + ["--model-file", d / "model.md", "--no-ai"], f"template {d.name}, all formats")

M = TPL / "Advanced_Cloud_WebApp" / "model.md"

# ── 3. Output formats & extra outputs on one model ──────────────────────────
for fmt in ["all", "html", "json", "stix"]:
    run(f"format_{fmt}", TA + ["--model-file", M, "--no-ai", "--output-format", fmt], f"--output-format {fmt}")
c = run("stdout_json", TA + ["--model-file", M, "--no-ai", "--stdout"], "--stdout JSON")
if results and results[-1]["id"] == "stdout_json":
  try:
    json.loads((c / "stdout.txt").read_text()); results[-1]["note"] = "stdout is valid JSON"
  except Exception as e:
    results[-1]["ok"] = False; results[-1]["note"] = f"stdout is NOT valid JSON: {e}"
run("output_file_json", TA + ["--model-file", M, "--no-ai", "--output-format", "json", "--output-file", CASES / "output_file_json" / "custom" / "report.json"], "--output-file with json")
run("output_file_html", TA + ["--model-file", M, "--no-ai", "--output-format", "html", "--output-file", CASES / "output_file_html" / "custom" / "report.html"], "--output-file with html")
run("output_file_all", TA + ["--model-file", M, "--no-ai", "--output-file", CASES / "output_file_all" / "custom" / "report.html"], "--output-file with all")
run("output_file_stix", TA + ["--model-file", M, "--no-ai", "--output-format", "stix", "--output-file", CASES / "output_file_stix" / "custom" / "report.json"], "--output-file with stix (no primary report expected)")
run("navigator", TA + ["--model-file", M, "--no-ai", "--navigator"], "--navigator")
run("sarif", TA + ["--model-file", M, "--no-ai", "--sarif"], "--sarif")
run("attack_flow", TA + ["--model-file", M, "--no-ai", "--attack-flow"], "--attack-flow")
run("all_extras", TA + ["--model-file", M, "--no-ai", "--navigator", "--sarif", "--attack-flow"], "--navigator --sarif --attack-flow")
run("json_plus_extras", TA + ["--model-file", M, "--no-ai", "--output-format", "json", "--navigator", "--sarif", "--attack-flow"], "json only + all extras")
run("stdout_plus_extras", TA + ["--model-file", M, "--no-ai", "--stdout", "--navigator", "--sarif"], "--stdout + navigator + sarif")

# ── 4. Log levels ───────────────────────────────────────────────────────────
for lvl in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
    run(f"loglevel_{lvl}", TA + ["--model-file", M, "--no-ai", "--output-format", "json", "--log-level", lvl], f"--log-level {lvl}")

# ── 5. Mitigation / CVE files ───────────────────────────────────────────────
run("implemented_mitigations", TA + ["--model-file", M, "--no-ai", "--implemented-mitigations-file", ROOT / "tests/implemented_mitigations.txt"], "--implemented-mitigations-file")
run("cve_definitions", TA + ["--model-file", M, "--no-ai", "--cve-definitions-file", ROOT / "tests/cve_definitions.yml"], "--cve-definitions-file")
run("mitig_and_cve", TA + ["--model-file", M, "--no-ai", "--implemented-mitigations-file", ROOT / "tests/implemented_mitigations.txt", "--cve-definitions-file", ROOT / "tests/cve_definitions.yml"], "both files")
run("missing_mitig_file", TA + ["--model-file", M, "--no-ai", "--implemented-mitigations-file", "nope.txt"], "explicit nonexistent mitigations file (should warn or fail)", expect=(1, 2))
run("missing_cve_file", TA + ["--model-file", M, "--no-ai", "--cve-definitions-file", "nope.yml"], "explicit nonexistent CVE file", expect=(0, 1, 2))

# ── 6. Projects ─────────────────────────────────────────────────────────────
for d in sorted((TPL / "projects").iterdir()):
    run(f"project_{d.name}", TA + ["--project", d, "--no-ai"], f"--project {d.name}")
P1 = TPL / "projects" / "example_1"
run("project_all_extras", TA + ["--project", P1, "--no-ai", "--navigator", "--sarif", "--attack-flow"], "--project + all extras")
for fmt in ["html", "json", "stix"]:
    run(f"project_format_{fmt}", TA + ["--project", P1, "--no-ai", "--output-format", fmt], f"--project --output-format {fmt}")
run("project_stdout", TA + ["--project", P1, "--no-ai", "--stdout"], "--project --stdout")
run("project_empty", TA + ["--project", FIX / "empty_project", "--no-ai"], "project dir without main.md", expect=(1, 2))

# ── 7. IaC plugins ──────────────────────────────────────────────────────────
run("iac_terraform", TA + ["--terraform-path", FIX / "terraform", "--no-ai"], "--terraform-path (dir)")
run("iac_terraform_file", TA + ["--terraform-path", FIX / "terraform" / "main.tf", "--no-ai"], "--terraform-path (file)")
run("iac_docker_compose", TA + ["--docker-compose-path", FIX / "docker-compose.yml", "--no-ai"], "--docker-compose-path")
for pb in sorted((ROOT / "tests/ansible_playbooks").glob("*/*.yml")):
    run(f"iac_ansible_{pb.parent.name}", TA + ["--ansible-path", pb, "--no-ai"], f"--ansible-path {pb.parent.name}")
run("iac_terraform_extras", TA + ["--terraform-path", FIX / "terraform", "--no-ai", "--navigator", "--sarif", "--attack-flow"], "terraform + all extras")
run("iac_terraform_missing", TA + ["--terraform-path", FIX / "nope", "--no-ai"], "terraform path missing", expect=(1, 2))

# ── 8. Error handling ───────────────────────────────────────────────────────
run("err_missing_model", TA + ["--model-file", "nope.md", "--no-ai"], "nonexistent model file", expect=(1, 2))
run("err_broken_model", TA + ["--model-file", FIX / "broken_model.md", "--no-ai"], "model with dangling dataflow", expect=(0, 1, 2))

# ── 9. AI flags (no API key in this environment) ────────────────────────────
run("ai_default_nokey", TA + ["--model-file", M, "--output-format", "json"], "AI enabled in config, no API key", timeout=900)
run("ai_no_rag", TA + ["--model-file", M, "--output-format", "json", "--no-rag"], "--no-rag", timeout=900)
run("ai_profile_quality", TA + ["--model-file", M, "--output-format", "json", "--no-rag", "--ai-profile", "quality"], "--ai-profile quality", timeout=900)
run("ai_profile_perf", TA + ["--model-file", M, "--output-format", "json", "--no-rag", "--ai-profile", "perf"], "--ai-profile perf", timeout=900)
run("ai_fail_on_error", TA + ["--model-file", M, "--output-format", "json", "--no-rag", "--fail-on-ai-error"], "--fail-on-ai-error without key (expect exit != 0)", expect=(3, 4, 5, 6, 7, 8, 9, 10), timeout=900)
run("ai_noai_fail_on_error", TA + ["--model-file", M, "--output-format", "json", "--no-ai", "--fail-on-ai-error"], "--no-ai + --fail-on-ai-error (AI not requested → 0)")
run("ai_config_package", TA + ["--model-file", M, "--output-format", "json", "--no-ai", "--ai-config-file", ROOT / "threat_analysis/config/ai_config.yaml"], "--ai-config-file explicit")
run("ai_config_missing", TA + ["--model-file", M, "--output-format", "json", "--no-ai", "--ai-config-file", "nope.yaml"], "--ai-config-file missing", expect=(0, 1, 2))

# ── 10. Diff & gate ─────────────────────────────────────────────────────────
jA = find(CASES / "format_json", "mitre_analysis_*.json")
jB = find(CASES / "template_Simple_Monolithic_Web_Application", "mitre_analysis_*.json")
jM = find(CASES / "implemented_mitigations", "mitre_analysis_*.json")
run("diff_same", TA + ["--diff", jA, jA], "--diff identical reports")
run("diff_different_models", TA + ["--diff", jA, jB], "--diff two different models", expect=(1,))
run("diff_with_mitigations", TA + ["--diff", jA, jM], "--diff before/after implemented mitigations", expect=(0, 1))
run("diff_missing", TA + ["--diff", jA, "nope.json"], "--diff missing file", expect=(2,))
for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
    run(f"gate_{sev}", TA + ["--gate", jA, "--fail-on", sev], f"--gate --fail-on {sev}", expect=(0, 1))
run("gate_baseline_same", TA + ["--gate", jA, "--fail-on", "LOW", "--baseline", jA], "--gate with itself as baseline → 0")
run("gate_baseline_other", TA + ["--gate", jA, "--fail-on", "LOW", "--baseline", jB], "--gate with other baseline", expect=(0, 1))
# accepted risks: accept every threat of the report
rep = json.loads(jA.read_text())
threats = rep.get("threats") or []
import yaml  # noqa: E402
from threat_analysis.core.accepted_risks import compute_threat_key  # noqa: E402
# key-based: accept every threat of the report
acc = [{"threat_key": t.get("threat_key") or compute_threat_key(t), "decision": "accepted",
        "rationale": "matrix test", "reviewer": "matrix"} for t in threats]
# pattern-based: accept the first half
pat = [{"stride_category": t.get("stride_category"), "target": t.get("target"),
        "description_contains": (t.get("description") or "")[:40], "decision": "false_positive",
        "rationale": "matrix test", "reviewer": "matrix"} for t in threats[: len(threats) // 2]]
# wrong field name (status instead of decision): should be reported, not silently dropped
bad = [{"stride_category": t.get("stride_category"), "target": t.get("target"),
        "description_contains": (t.get("description") or "")[:40], "status": "accepted"} for t in threats]
(FIX / "accepted_all.yaml").write_text(yaml.safe_dump(acc))
(FIX / "accepted_half.yaml").write_text(yaml.safe_dump(pat))
(FIX / "accepted_bad_field.yaml").write_text(yaml.safe_dump(bad))
run("gate_accepted_all", TA + ["--gate", jA, "--fail-on", "LOW", "--accepted-risks", FIX / "accepted_all.yaml"], "--gate with all threats accepted → 0")
run("gate_accepted_half", TA + ["--gate", jA, "--fail-on", "LOW", "--accepted-risks", FIX / "accepted_half.yaml"], "--gate with half accepted", expect=(0, 1))
run("gate_baseline_and_accepted", TA + ["--gate", jA, "--fail-on", "LOW", "--baseline", jB, "--accepted-risks", FIX / "accepted_half.yaml"], "--gate baseline + accepted", expect=(0, 1))
run("gate_accepted_bad_field", TA + ["--gate", jA, "--fail-on", "LOW", "--accepted-risks", FIX / "accepted_bad_field.yaml"], "--gate with malformed accepted-risks entries (status: instead of decision:)", expect=(1, 2))
run("gate_not_a_report", TA + ["--gate", find(CASES / "format_json", "gdaf_summary.json"), "--fail-on", "LOW"], "--gate on a JSON that is not a threat report (should fail, not pass)", expect=(2,))
run("gate_missing", TA + ["--gate", "nope.json"], "--gate missing report", expect=(2,))

# ── 11. validate ────────────────────────────────────────────────────────────
for d in sorted(p for p in TPL.iterdir() if (p / "model.md").exists()):
    run(f"validate_{d.name}", TA + ["validate", "--model-dir", d], f"validate {d.name}", expect=(0, 1))
for d in sorted((TPL / "projects").iterdir()):
    run(f"validate_project_{d.name}", TA + ["validate", "--model-dir", d, "--verbose"], f"validate --verbose project {d.name}", expect=(0, 1))
run("validate_empty", TA + ["validate", "--model-dir", FIX / "empty_project"], "validate dir without model", expect=(1, 2))

# ── 12. demo ────────────────────────────────────────────────────────────────
run("demo_list", TA + ["demo", "--list"], "demo --list")
run("demo_cloud", TA + ["demo", "--no-browser"], "demo (cloud) --no-browser")
run("demo_onprem", TA + ["demo", "on-prem", "--no-browser"], "demo on-prem --no-browser")
run("demo_ai_nokey", TA + ["demo", "--no-browser", "--ai"], "demo --ai without key", expect=(0, 1, 3), timeout=900)
run("demo_bad", TA + ["demo", "nope", "--no-browser"], "demo unknown model", expect=(1, 2))

# ── 13. download-data (no --force: data already present) ───────────────────
run("download_data_noforce", TA + ["download-data"], "download-data without --force (data present → skip)")


# ── 14. Web server ──────────────────────────────────────────────────────────
def server_case(cid, extra, port):
    if ONLY and not any(cid.startswith(o) for o in ONLY):
        return
    cdir = CASES / cid
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    cmd = TA + ["--server", "--port", str(port), "--model-file", str(M), "--no-ai"] + extra
    (cdir / "cmd.txt").write_text(" ".join(cmd) + "\n")
    so, se = open(cdir / "stdout.txt", "w"), open(cdir / "stderr.txt", "w")
    p = subprocess.Popen(cmd, stdout=so, stderr=se, cwd=ROOT, start_new_session=True)
    checks, base = {}, f"http://127.0.0.1:{port}"
    up = False
    for _ in range(120):
        try:
            urllib.request.urlopen(base + "/", timeout=2); up = True; break
        except Exception:
            time.sleep(1)
    body_md = M.read_text()
    probes = [("GET", "/", None), ("GET", "/simple", None), ("GET", "/graphical", None),
              ("GET", "/diff", None), ("GET", "/api/models", None), ("GET", "/api/ai_status", None),
              ("GET", "/api/data_dictionary", None), ("GET", "/api/workspaces", None),
              ("POST", "/api/validate_markdown", {"markdown": body_md}),
              ("POST", "/api/markdown_to_json", {"markdown": body_md}),
              ("POST", "/api/update", {"markdown": body_md}),
              ("POST", "/api/export", {"markdown": body_md, "format": "svg"}),
              ("POST", "/api/export", {"markdown": body_md, "format": "diagram"}),
              ("POST", "/api/export", {"markdown": body_md, "format": "report"}),
              ("POST", "/api/export_json", {"markdown": body_md}),
              ("POST", "/api/export_navigator_stix", {"markdown": body_md}),
              ("POST", "/api/export_attack_flow", "MODEL_JSON"),
              ("POST", "/api/export_all", {"markdown": body_md}),
              ("POST", "/api/generate_all", {"markdown": body_md}),
              ("POST", "/api/diff_reports", {"old_report": json.loads(jA.read_text()), "new_report": json.loads(jB.read_text())})]
    model_json = None
    for meth, path, payload in probes if up else []:
        if payload == "MODEL_JSON":  # this endpoint takes the graphical model JSON
            payload = model_json or {}
        try:
            req = urllib.request.Request(base + path, method=meth,
                                         data=json.dumps(payload).encode() if payload else None,
                                         headers={"Content-Type": "application/json"})
            r = urllib.request.urlopen(req, timeout=300)
            data = r.read()
            if path == "/api/markdown_to_json":
                model_json = json.loads(data).get("model_json")
            key = f"{meth} {path}" + (f" [{payload['format']}]" if payload and "format" in payload else "")
            checks[key] = r.status
            ext = "zip" if data[:2] == b"PK" else ("json" if data[:1] in b"{[" else "html")
            (cdir / f"resp_{meth}_{path.strip('/').replace('/', '_') or 'root'}{('_' + payload['format']) if payload and 'format' in payload else ''}.{ext}").write_bytes(data)
        except urllib.error.HTTPError as e:
            checks[f"{meth} {path}"] = e.code
        except Exception as e:
            checks[f"{meth} {path}"] = f"ERR {e.__class__.__name__}"
    os.killpg(p.pid, signal.SIGTERM)
    try:
        p.wait(10)
    except Exception:
        os.killpg(p.pid, signal.SIGKILL)
    so.close(); se.close()
    (cdir / "http_checks.json").write_text(json.dumps(checks, indent=2))
    ok = up and checks.get("GET /") == 200
    results.append(dict(id=cid, desc=f"--server {' '.join(extra)} + HTTP probes", cmd=" ".join(cmd[3:]).replace(str(ROOT) + "/", ""),
                        rc="server", expected=["up"], ok=ok, seconds=None, files=len(list(cdir.iterdir())),
                        errors=[], note=json.dumps(checks)))
    print(f"[{'OK ' if ok else 'BAD'}] {cid:45s} {checks}", flush=True)
    # move any output/ dir the server produced
    out_root = ROOT / "output"
    for d in out_root.iterdir():
        if d.name != "example" and d.stat().st_mtime > time.time() - 600:
            shutil.move(str(d), str(cdir / d.name))


server_case("server_simple", [], 5101)
server_case("server_graphical", ["--graphical-editor"], 5102)

# ── Summary ─────────────────────────────────────────────────────────────────
if ONLY and (OUT / "results.json").exists():
    new_ids = {r["id"] for r in results}
    old = [r for r in json.loads((OUT / "results.json").read_text()) if r["id"] not in new_ids]
    order = [r["id"] for r in json.loads((OUT / "results.json").read_text())]
    results = sorted(old + results, key=lambda r: order.index(r["id"]) if r["id"] in order else 10**6)
(OUT / "results.json").write_text(json.dumps(results, indent=2, default=str))
lines = ["# SecOpsTM — CLI combination matrix", "",
         f"Total: {len(results)} cases — {sum(r['ok'] for r in results)} OK, {sum(not r['ok'] for r in results)} unexpected", "",
         "| Status | Case | Command | Exit | Expected | Files | Time (s) | Notes |", "|---|---|---|---|---|---|---|---|"]
for r in results:
    note = (r.get("note") or "") + (" ; ".join(e[-160:] for e in r["errors"][:2]) if r["errors"] else "")
    lines.append(f"| {'✅' if r['ok'] else '❌'} | `{r['id']}` | `{r['cmd'][:110]}` | {r['rc']} | {r['expected']} | {r['files']} | {r['seconds']} | {note.replace('|', '/')[:300]} |")
(OUT / "SUMMARY.md").write_text("\n".join(lines) + "\n")
print(f"\nDone: {sum(r['ok'] for r in results)}/{len(results)} OK")
