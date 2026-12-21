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

"""Build the static live-demo site published on GitHub Pages.

Runs ``secopstm`` (rule engine only, no LLM, no RAG) on a few bundled
templates and lays the outputs out under stable names:

    <out>/index.html
    <out>/<slug>/diagram.html   interactive diagram with the threat layer
    <out>/<slug>/report.html    full STRIDE / MITRE ATT&CK report
    <out>/<slug>/model.md       the model the demo was generated from

A project demo (``"project"``: a folder with main.md and submodel= links)
keeps the whole output tree instead: one diagram and one report per level,
linked to each other, entered through ``main_diagram.html``.

A demo can instead be pinned to reports you generated yourself (for
example with the AI enrichment on, which CI cannot do without an API key):
put them in ``docs/demo/<slug>/`` and the build copies them as they are
instead of regenerating. ``--import`` does that copy from an output folder;
for a project it copies the pages of every level.

Usage:
    python tooling/build_demo_site.py --out site
    python tooling/build_demo_site.py --import advanced-cloud-webapp output/2026-11-02_21-18-05
    python tooling/build_demo_site.py --import control-tower-multilevel output/2026-12-11_18-02-10
    python tooling/build_demo_site.py --unpin advanced-cloud-webapp
"""

from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = REPO_ROOT / "output"
PINNED_DIR = REPO_ROOT / "docs" / "demo"
SITE_URL = "https://ellipse2v.github.io/SecOpsTM"
# The official CTID Attack Flow Builder opens a flow given by URL in ?src=. GitHub Pages serves
# files with Access-Control-Allow-Origin: *, so the Builder can fetch a published .afb.
ATTACK_FLOW_BUILDER = "https://center-for-threat-informed-defense.github.io/attack-flow/ui/"

DEMOS = [
    {
        "slug": "advanced-cloud-webapp",
        "title": "Advanced Cloud Web App",
        "model": "threatModel_Template/Advanced_Cloud_WebApp/model.md",
        "blurb": "API gateway, microservices and a database across three trust zones. "
                 "Small enough to read every threat.",
    },
    {
        "slug": "on-prem-enterprise-network",
        "title": "On-Prem Enterprise Network",
        "model": "threatModel_Template/On-Prem_Enterprise_Network/model.md",
        "blurb": "DMZ, Active Directory, OT/SCADA, finance and dev zones: 40+ elements. "
                 "Shows how the threat layer and STRIDE filter scale.",
    },
    {
        "slug": "air-traffic-control",
        "title": "Air Traffic Control",
        "model": "threatModel_Template/Air_Traffic_Control/model.md",
        "blurb": "Radar, ADS-B, multilateration, navigation aids and data links, with the "
                 "networked systems of the aircraft.",
    },
    {
        "slug": "air-traffic-control-multilevel",
        "title": "Air Traffic Control, three levels",
        "project": "threatModel_Template/projects/air_traffic_control",
        "model": "threatModel_Template/projects/air_traffic_control/main.md",
        "diagram": "main_diagram.html",
        "report": "global_threat_report.html",
        "blurb": "The same system split into sub-models: overview, then the ground segment and the "
                 "aircraft, then the aircraft's core network cabinet. Click a box to go down a level; "
                 "the passenger and the technician follow you down.",
    },
    {
        "slug": "control-tower-multilevel",
        "title": "Control tower and remote tower, three levels",
        "project": "threatModel_Template/projects/control_tower",
        "model": "threatModel_Template/projects/control_tower/main.md",
        "diagram": "main_diagram.html",
        "report": "global_threat_report.html",
        "blurb": "An aerodrome with a conventional tower and a SESAR remote tower that share the radio "
                 "site and the runway lighting. Go down into the tower's equipment room or the remote "
                 "tower's cameras; attack paths cross from one tower to the other.",
    },
    {
        "slug": "px4-drone",
        "title": "PX4 Drone",
        "model": "threatModel_Template/PX4_Drone/model.md",
        "blurb": "Drone on the PX4 autopilot, its remote controller, ground control stations, "
                 "mission server and firmware updates.",
    },
    {
        "slug": "radar-network",
        "title": "Radar Network",
        "model": "threatModel_Template/Radar_Network/model.md",
        "blurb": "Fixed and mobile radar sites that feed a fusion centre over fibre and radio.",
    },
    {
        "slug": "ship-radar",
        "title": "Ship Radar",
        "model": "threatModel_Template/Ship_Radar/model.md",
        "blurb": "Navigation network of a ship: radar, chart display, AIS and sensors on one "
                 "Ethernet network.",
    },
    {
        "slug": "satellite-ground-segment",
        "title": "Satellite and ground segment",
        "model": "threatModel_Template/Satellite_Ground_Segment/model.md",
        "blurb": "Mission control, TT&C ground station, RF link, on-board computer and payload. "
                 "Also published: the EBIOS RM and SPARTA deliverables and the attack paths as "
                 "Attack Flow files.",
        # Extra deliverables: published next to the report, linked from the card.
        "flags": ["--ebios-rm", "--sparta", "--attack-flow"],
    },
    {
        "slug": "ukraine-power-grid",
        "title": "Ukrainian power grid (December 2015)",
        "model": "threatModel_Template/Power_Distribution_Utility/model.md",
        "blurb": "Distribution utility of the kind attacked in western Ukraine in 2015: office network, "
                 "VPN into the SCADA control centre, DMS, UPS and serial-to-Ethernet converters to the "
                 "substations. Also published: the EBIOS RM deliverable and the attack paths as "
                 "Attack Flow files.",
        "flags": ["--ebios-rm", "--attack-flow"],
    },
]


def _run_dirs() -> set[Path]:
    if not OUTPUT_DIR.is_dir():
        return set()
    return {p for p in OUTPUT_DIR.iterdir() if p.is_dir()}


def _single(run_dir: Path, pattern: str) -> Path:
    matches = sorted(run_dir.glob(pattern))
    if len(matches) != 1:
        raise RuntimeError(f"expected one {pattern} in {run_dir}, found {len(matches)}")
    return matches[0]


def _copy_pair(report: Path, diagram: Path, dest: Path) -> None:
    """Copy a report + diagram under stable names, fixing the diagram's links."""
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(report, dest / "report.html")
    # The diagram's "Open in the full report" links point at the timestamped
    # report name; point them at the stable one instead.
    diagram_html = diagram.read_text(encoding="utf-8").replace(report.name, "report.html")
    (dest / "diagram.html").write_text(diagram_html, encoding="utf-8")


# Deliverables of a demo run with "flags": source in the output folder -> published name.
_COMPLIANCE_FILES = {
    "compliance/ebios_rm.html": "compliance/ebios_rm.html",
    "compliance/ebios_rm.xlsx": "compliance/ebios_rm.xlsx",
    "compliance/sparta_report.html": "compliance/sparta_report.html",
}
_EXTRA_DIRS = ("compliance", "attack-flow")


def _gdaf_flows(run_dir: Path) -> list[tuple[dict, Path, int]]:
    """Every GDAF scenario with its .afb file and its rank within its objective (1 = best).

    Publishing only the best path of each objective hid most of what GDAF found: for the
    2015 Ukrainian grid, the firmware and UPS paths and the one that starts with phishing.
    """
    summary_file = run_dir / "gdaf" / "gdaf_summary.json"
    if not summary_file.is_file():
        return []
    scenarios = json.loads(summary_file.read_text(encoding="utf-8")).get("scenarios", [])
    by_objective: dict[str, list[dict]] = {}
    for scenario in scenarios:
        by_objective.setdefault(scenario["objective"], []).append(scenario)
    flows = []
    for objective in sorted(by_objective):
        ranked = sorted(by_objective[objective], key=lambda s: -s.get("path_score", 0))
        for rank, scenario in enumerate(ranked, 1):
            matches = sorted((run_dir / "gdaf").rglob(f"*_{scenario['scenario_id']}.afb"))
            if matches:
                flows.append((scenario, matches[0], rank))
    return flows


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _render_attack_flow_index(demo: dict, flows: list[dict], stix_name: str | None, dest: Path) -> None:
    rows = []
    for flow in flows:
        url = f"{SITE_URL}/{demo['slug']}/attack-flow/{flow['file']}"
        builder = f"{ATTACK_FLOW_BUILDER}?src={quote(url, safe='')}"
        steps = " → ".join(html.escape(f"{t['tech_id']} {t['tech_name']}") for t in flow["techniques"])
        rows.append(f"""
      <tr>
        <td>{html.escape(flow['objective'])}</td>
        <td>{html.escape(flow['actor'])}<br><small>from {html.escape(flow['entry_point'])} to {html.escape(flow['target'])}</small></td>
        <td>{html.escape(flow['risk_level'])} ({flow['path_score']})</td>
        <td><small>{steps}</small></td>
        <td><a href="{html.escape(builder)}">Open in Attack Flow Builder</a><br><a href="{html.escape(flow['file'])}" download>Download .afb</a></td>
      </tr>""")
    stix = (f'<p>The whole model as one STIX 2.1 bundle with the Attack Flow extension: '
            f'<a href="{html.escape(stix_name)}" download>{html.escape(stix_name)}</a>.</p>' if stix_name else "")
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(demo['title'])}: attack flows</title>
  <style>
    body {{ font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; margin:0 auto;
           max-width:1100px; padding:32px 16px; color:#1f2328; }}
    table {{ border-collapse:collapse; width:100%; }}
    th, td {{ border:1px solid #d1d9e0; padding:8px; text-align:left; vertical-align:top; }}
    th {{ background:#f6f8fa; }}
    a {{ color:#1f6feb; }}
  </style>
</head>
<body>
  <p><a href="../../index.html">← All demos</a></p>
  <h1>{html.escape(demo['title'])}: attack flows</h1>
  <p>Every attack path found by GDAF, the highest-scoring first for each objective, exported in the
     <a href="https://center-for-threat-informed-defense.github.io/attack-flow/">MITRE CTID Attack Flow</a>
     format. "Open in Attack Flow Builder" loads the file in the official Builder.</p>
  <table>
    <tr><th>Objective</th><th>Attacker</th><th>Risk (score)</th><th>Steps</th><th>Flow</th></tr>{''.join(rows)}
  </table>
  {stix}
</body>
</html>
"""
    (dest / "index.html").write_text(page, encoding="utf-8")


def _copy_extras(demo: dict, run_dir: Path, dest: Path) -> None:
    """Publish the deliverables that the demo's flags produced next to its report."""
    reports = sorted(run_dir.glob("stride_mitre_report_*.html"))
    for source, name in _COMPLIANCE_FILES.items():
        if (run_dir / source).is_file():
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            if source.endswith(".html") and reports:
                # EBIOS RM links its threats to ../stride_mitre_report_<ts>.html#T-0001;
                # the site publishes that report as report.html.
                html = (run_dir / source).read_text(encoding="utf-8")
                (dest / name).write_text(html.replace(f"../{reports[-1].name}", "../report.html"),
                                         encoding="utf-8")
            else:
                shutil.copyfile(run_dir / source, dest / name)
    flows_dir = dest / "attack-flow"
    flows = []
    for scenario, afb, rank in _gdaf_flows(run_dir):
        flows_dir.mkdir(parents=True, exist_ok=True)
        # The best path keeps the name earlier versions of the site published.
        name = f"{_slugify(scenario['objective'])}{'' if rank == 1 else f'-{rank}'}.afb"
        shutil.copyfile(afb, flows_dir / name)
        flows.append({**scenario, "file": name})
    stix = sorted(run_dir.glob("*_stix_attack_flow.json"))
    stix_name = None
    if stix:
        flows_dir.mkdir(parents=True, exist_ok=True)
        stix_name = "attack_flow_stix.json"
        shutil.copyfile(stix[0], flows_dir / stix_name)
    if flows or stix_name:
        _render_attack_flow_index(demo, flows, stix_name, flows_dir)


def _copy_pinned_extras(pinned: Path, dest: Path) -> None:
    for name in _EXTRA_DIRS:
        if (pinned / name).is_dir():
            shutil.copytree(pinned / name, dest / name, dirs_exist_ok=True)


def pinned_dir(demo: dict) -> Path | None:
    """docs/demo/<slug>/ when it holds pinned pages: report.html + diagram.html, or for a
    project the whole tree, entered through its diagram page."""
    folder = PINNED_DIR / demo["slug"]
    if "project" in demo:
        pages = (demo["diagram"], demo["report"])
    else:
        pages = ("report.html", "diagram.html")
    if all((folder / page).is_file() for page in pages):
        return folder
    return None


# What a project demo keeps of the output folder: its pages. Each one embeds its scripts and
# its diagram, so the .svg copies, static/ (the editor's assets), GDAF and Attack Flow files
# would only make the site and a pinned copy heavier.
_PROJECT_SKIPPED_DIRS = {"gdaf", "afb", "debug", "static"}
_PROJECT_KEPT_SUFFIXES = {".html", ".md"}


def _copy_project_pages(tree: Path, dest: Path) -> None:
    for path in sorted(tree.rglob("*")):
        rel = path.relative_to(tree)
        if not path.is_file() or _PROJECT_SKIPPED_DIRS & set(rel.parts[:-1]) or path.suffix not in _PROJECT_KEPT_SUFFIXES:
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def build_project_demo(demo: dict, out: Path) -> None:
    """Multi-model project (main.md + submodel=): every level's diagram and report."""
    dest = out / demo["slug"]
    pinned = pinned_dir(demo)
    if pinned is not None:
        print(f"= {demo['slug']}: using the pinned project from {pinned.relative_to(REPO_ROOT)}", flush=True)
        shutil.copytree(pinned, dest, dirs_exist_ok=True)
        return
    project = REPO_ROOT / demo["project"]
    before = _run_dirs()
    cmd = [sys.executable, "-m", "threat_analysis", "--project", demo["project"], "--no-rag"]
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)
    # Project mode can leave more than one timestamped folder: keep the one with the project.
    new_dirs = _run_dirs() - before
    trees = [d / project.name for d in new_dirs if (d / project.name).is_dir()]
    if len(trees) != 1:
        raise RuntimeError(f"could not find the output folder of {demo['project']}: {new_dirs}")
    tree = trees[0]
    _copy_project_pages(tree, dest)
    for page in (demo["diagram"], demo["report"]):
        if not (dest / page).is_file():
            raise RuntimeError(f"{demo['slug']}: {page} was not generated")
    shutil.rmtree(tree.parent, ignore_errors=True)


def build_demo(demo: dict, out: Path) -> None:
    if "project" in demo:
        build_project_demo(demo, out)
        return
    dest = out / demo["slug"]
    pinned = pinned_dir(demo)
    if pinned is not None:
        print(f"= {demo['slug']}: using pinned reports from {pinned.relative_to(REPO_ROOT)}", flush=True)
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pinned / "report.html", dest / "report.html")
        shutil.copyfile(pinned / "diagram.html", dest / "diagram.html")
        model = pinned / "model.md" if (pinned / "model.md").is_file() else REPO_ROOT / demo["model"]
        shutil.copyfile(model, dest / "model.md")
        _copy_pinned_extras(pinned, dest)
        return

    before = _run_dirs()
    cmd = [sys.executable, "-m", "threat_analysis", "--model-file", demo["model"], "--no-rag",
           *demo.get("flags", [])]
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)
    new_dirs = _run_dirs() - before
    if len(new_dirs) != 1:
        raise RuntimeError(f"could not find the output folder of {demo['model']}: {new_dirs}")
    run_dir = new_dirs.pop()

    _copy_pair(_single(run_dir, "stride_mitre_report_*.html"),
               _single(run_dir, "tm_diagram_*.html"), dest)
    shutil.copyfile(REPO_ROOT / demo["model"], dest / "model.md")
    _copy_extras(demo, run_dir, dest)
    shutil.rmtree(run_dir, ignore_errors=True)


def _demo(slug: str) -> dict:
    for demo in DEMOS:
        if demo["slug"] == slug:
            return demo
    raise SystemExit(f"unknown demo {slug!r}; choose one of: {', '.join(d['slug'] for d in DEMOS)}")


def import_run(slug: str, run_dir: Path) -> None:
    """Pin the report + diagram of one secopstm output folder to a demo."""
    demo = _demo(slug)
    run_dir = run_dir.resolve()
    dest = PINNED_DIR / slug
    if "project" in demo:
        # The run folder, or the project folder inside it.
        name = Path(demo["project"]).name
        tree = run_dir / name if (run_dir / name).is_dir() else run_dir
        if not (tree / demo["diagram"]).is_file():
            raise SystemExit(f"no {demo['diagram']} in {tree}: give the output folder of a --project run")
        if dest.exists():
            shutil.rmtree(dest)
        _copy_project_pages(tree, dest)
        print(f"Pinned {tree} to {dest.relative_to(REPO_ROOT)}. Commit that folder to publish it.")
        return
    _copy_pair(_single(run_dir, "stride_mitre_report_*.html"),
               _single(run_dir, "tm_diagram_*.html"), dest)
    # Keep the model the reports were generated from, if the run saved it.
    model = run_dir / "model.md"
    if model.is_file():
        shutil.copyfile(model, dest / "model.md")
    for name in _EXTRA_DIRS:
        if (dest / name).exists():
            shutil.rmtree(dest / name)
    _copy_extras(demo, run_dir, dest)
    print(f"Pinned {run_dir} to {dest.relative_to(REPO_ROOT)}. Commit that folder to publish it.")


def unpin(slug: str) -> None:
    demo = _demo(slug)
    folder = PINNED_DIR / demo["slug"]
    if folder.exists():
        shutil.rmtree(folder)
        print(f"Removed {folder.relative_to(REPO_ROOT)}: the demo is regenerated by CI again.")
    else:
        print(f"{slug} is not pinned.")


# Links a card gets for the deliverables its demo publishes (see _copy_extras).
_EXTRA_LINKS = (
    ("--ebios-rm", "compliance/ebios_rm.html", "EBIOS RM (HTML)"),
    ("--ebios-rm", "compliance/ebios_rm.xlsx", "EBIOS RM (Excel)"),
    ("--sparta", "compliance/sparta_report.html", "SPARTA report"),
    ("--attack-flow", "attack-flow/index.html", "Attack Flow"),
)


def _extra_links(demo: dict) -> str:
    flags = set(demo.get("flags", []))
    slug = html.escape(demo["slug"])
    return "".join(f'\n          <a href="{slug}/{href}">{html.escape(label)}</a>'
                   for flag, href, label in _EXTRA_LINKS if flag in flags)


def render_index(out: Path) -> None:
    cards = []
    for demo in DEMOS:
        slug = html.escape(demo["slug"])
        source = ("Pinned report, generated with AI enrichment" if pinned_dir(demo)
                  else "Rule engine only, regenerated on every push to main")
        model_url = f"https://github.com/ellipse2v/SecOpsTM/blob/main/{demo['model']}"
        cards.append(f"""
      <article class="card">
        <h2>{html.escape(demo['title'])}</h2>
        <p>{html.escape(demo['blurb'])}</p>
        <p class="source">{html.escape(source)}</p>
        <div class="links">
          <a class="primary" href="{slug}/{html.escape(demo.get('diagram', 'diagram.html'))}">Interactive diagram</a>
          <a href="{slug}/{html.escape(demo.get('report', 'report.html'))}">Full threat report</a>
          <a href="{html.escape(model_url)}">Model source (Markdown)</a>{_extra_links(demo)}
        </div>
      </article>""")

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SecOpsTM live demo</title>
  <meta name="description" content="Threat modeling as code: one Markdown file in, a STRIDE + MITRE ATT&amp;CK threat report out.">
  <link rel="icon" href="logo.svg">
  <style>
    :root {{ --fg:#1f2328; --muted:#59636e; --bg:#f6f8fa; --card:#fff; --line:#d1d9e0; --accent:#1f6feb; }}
    @media (prefers-color-scheme: dark) {{
      :root {{ --fg:#e6edf3; --muted:#9198a1; --bg:#0d1117; --card:#151b23; --line:#3d444d; --accent:#4493f8; }}
    }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
           color:var(--fg); background:var(--bg); }}
    main {{ max-width:960px; margin:0 auto; padding:48px 16px; }}
    header {{ text-align:center; margin-bottom:40px; }}
    header img {{ width:88px; height:88px; }}
    h1 {{ margin:8px 0 4px; font-size:2.2rem; }}
    .tagline {{ font-size:1.15rem; color:var(--muted); margin:0 0 16px; }}
    pre {{ display:inline-block; text-align:left; background:var(--card); border:1px solid var(--line);
          border-radius:8px; padding:12px 16px; margin:0; overflow-x:auto; max-width:100%; }}
    .grid {{ display:grid; gap:20px; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); }}
    .card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:20px; }}
    .card h2 {{ margin:0 0 8px; font-size:1.25rem; }}
    .card p {{ color:var(--muted); margin:0 0 16px; }}
    .card p.source {{ font-size:.85rem; margin-top:-8px; }}
    .links {{ display:flex; flex-wrap:wrap; gap:8px; }}
    .links a {{ border:1px solid var(--line); border-radius:6px; padding:6px 12px; color:var(--fg);
               text-decoration:none; font-size:.95rem; }}
    .links a.primary {{ background:var(--accent); border-color:var(--accent); color:#fff; }}
    .note {{ color:var(--muted); font-size:.9rem; margin-top:32px; text-align:center; }}
    .note a {{ color:var(--accent); }}
  </style>
</head>
<body>
  <main>
    <header>
      <img src="logo.svg" alt="">
      <h1>SecOpsTM</h1>
      <p class="tagline">Threat modeling as code. One Markdown file in, a STRIDE + MITRE ATT&amp;CK threat report out.</p>
      <pre><code>pip install SecOpsTM
secopstm --model-file threat_model.md</code></pre>
    </header>
    <section class="grid">{''.join(cards)}
    </section>
    <p class="note">
      Built from the templates in the repository on every push to main.<br>
      <a href="https://github.com/ellipse2v/SecOpsTM">Source on GitHub</a> ·
      <a href="https://owasp.org/www-project-secopstm/">OWASP project page</a>
    </p>
  </main>
</body>
</html>
"""
    (out / "index.html").write_text(page, encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    shutil.copyfile(REPO_ROOT / "docs" / "images" / "logo.svg", out / "logo.svg")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="site", help="output folder (default: site)")
    parser.add_argument("--import", dest="import_", nargs=2, metavar=("SLUG", "OUTPUT_DIR"),
                        help="pin the reports of a secopstm output folder to a demo, then exit")
    parser.add_argument("--unpin", metavar="SLUG",
                        help="remove a demo's pinned reports so CI regenerates it, then exit")
    args = parser.parse_args()
    if args.import_:
        import_run(args.import_[0], Path(args.import_[1]))
        return 0
    if args.unpin:
        unpin(args.unpin)
        return 0

    out = Path(args.out).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for demo in DEMOS:
        build_demo(demo, out)
    render_index(out)
    print(f"Demo site written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
