<p align="center">
  <img src="https://raw.githubusercontent.com/ellipse2v/SecOpsTM/main/docs/images/logo.svg" alt="SecOpsTM logo" width="110">
</p>

<h1 align="center">SecOpsTM</h1>

<p align="center">
  <b>Threat modeling as code.</b> One Markdown file in, a STRIDE + MITRE ATT&amp;CK threat report out.<br>
  Interactive diagrams, CAPEC / D3FEND / CVE mapping, attack paths, SARIF and STIX, ready for CI.
</p>

<p align="center">
  <a href="https://ellipse2v.github.io/SecOpsTM/"><b>Live demo</b></a> ·
  <a href="https://github.com/ellipse2v/SecOpsTM#quick-start">Quick start</a> ·
  <a href="https://github.com/ellipse2v/SecOpsTM/blob/main/docs/index.md">Docs</a> ·
  <a href="https://owasp.org/www-project-secopstm/">OWASP project page</a>
</p>

<p align="center">
  <a href="https://owasp.org/www-project-secopstm/"><img src="https://img.shields.io/badge/OWASP-project-000000?logo=owasp&logoColor=white" alt="OWASP project"></a>
  <a href="https://pypi.org/project/SecOpsTM/"><img src="https://img.shields.io/pypi/v/SecOpsTM?label=PyPI&color=3775A9" alt="PyPI version"></a>
  <a href="https://hub.docker.com/r/ellipse2v/secopstm"><img src="https://img.shields.io/docker/pulls/ellipse2v/secopstm?label=Docker%20pulls&color=2496ED" alt="Docker pulls"></a>
  <a href="https://github.com/ellipse2v/SecOpsTM/actions/workflows/coverage_check.yml"><img src="https://github.com/ellipse2v/SecOpsTM/actions/workflows/coverage_check.yml/badge.svg" alt="Tests"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
  <a href="https://github.com/ellipse2v/SecOpsTM/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
</p>

<p align="center">
  <a href="https://ellipse2v.github.io/SecOpsTM/">
    <img src="https://raw.githubusercontent.com/ellipse2v/SecOpsTM/main/docs/images/threat-layer-demo.gif" alt="Interactive threat diagram: threat badges per element, threat panel, STRIDE filter, heat map and zoom" width="900">
  </a>
  <br>
  <sub>The generated HTML diagram: click a badge to list its threats, isolate a STRIDE category, show the heat map. <a href="https://ellipse2v.github.io/SecOpsTM/">Try it live.</a></sub>
</p>

## See it in 30 seconds

```bash
pip install SecOpsTM
secopstm demo                          # analyses a bundled example and opens its diagram
secopstm --model-file threat_model.md  # then your own model
```

No API key, no server: the demo runs the rule engine only. Prefer a browser? The
[live demo](https://ellipse2v.github.io/SecOpsTM/) shows the same reports, including
AI-enriched ones.

<table>
  <tr>
    <td width="50%"><img src="https://raw.githubusercontent.com/ellipse2v/SecOpsTM/main/docs/images/threat-panel.png" alt="Threat panel opened on a dataflow"></td>
    <td width="50%"><img src="https://raw.githubusercontent.com/ellipse2v/SecOpsTM/main/docs/images/stride-filter.png" alt="Threat layer filtered on Spoofing in a large enterprise network"></td>
  </tr>
  <tr>
    <td align="center"><sub>Every component and dataflow carries its threats, scored and mapped to ATT&amp;CK.</sub></td>
    <td align="center"><sub>Scales to real networks: isolate one STRIDE category across 40+ elements.</sub></td>
  </tr>
</table>

A model is plain Markdown that lives next to your code:

```markdown
## Boundaries
- **Internet**: isTrusted=False
- **DMZ**: isTrusted=True

## Actors
- **User**: boundary=Internet

## Servers
- **WebApp**: boundary=DMZ, type="web_server"

## Data
- **Credentials**: classification="SECRET"

## Dataflows
- **Login**: from="User", to="WebApp", protocol="HTTPS", data="Credentials"
```

See [the DSL reference](docs/defining_threat_models.md) and the
[ready-to-use templates](docs/examples.md).

---

## Quick start

### Option A — Docker (no Python setup required)

```bash
docker run -p 127.0.0.1:5000:5000 \
  -v $(pwd)/output:/app/output \
  ellipse2v/secopstm:latest
```

Open <http://localhost:5000>. Reports land in `$(pwd)/output/<timestamp>/`.

> **Security note:** the server is a single-user tool with no authentication by
> default. `-p 127.0.0.1:5000:5000` keeps it reachable only from this machine.
> Token auth and multi-user workspaces are covered in
> [docs/usage.md § Server configuration](docs/usage.md#server-configuration).

#### With AI enrichment (LLM + RAG)

**Default provider: NVIDIA NIM** (Nemotron 3.5 Super, and Nemotron 3 Ultra for the system review) — free API key at https://build.nvidia.com/models

```bash
# Step 1 — Download RAG vector store (one-time, ~200 MB)
docker run --rm -v secopstm-rag:/app/rag ellipse2v/secopstm:latest --init-rag

# Step 2 — Run
docker run -p 127.0.0.1:5000:5000 \
  -e NVIDIA_NIM_API_KEY=your_key \
  -v secopstm-rag:/app/rag \
  -v $(pwd)/output:/app/output \
  ellipse2v/secopstm:latest
```

The provider is picked from the key you pass, no config file to edit. Other supported keys: `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `MISTRAL_API_KEY`, `GROQ_API_KEY`, `XAI_API_KEY`. Ollama works fully offline (no key needed, enable it in `config/ai_config.yaml`). Without any key, SecOpsTM runs its rule engine only.

### Option B — PyPI

```bash
pip install SecOpsTM
secopstm demo     # check the install: analyses a bundled example and opens its diagram
```

The ATT&CK / CAPEC / D3FEND knowledge base ships with the package. For AI threats, export one
provider key (e.g. `export NVIDIA_NIM_API_KEY=...`, free at <https://build.nvidia.com/models>):
SecOpsTM picks that provider by itself.

Install Graphviz for diagram generation:
- Windows: <https://graphviz.org/download/> (in the installer, tick "Add Graphviz to the system PATH")
- macOS: `brew install graphviz`
- Linux: `sudo apt-get install graphviz`

### Option C — From source

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/ellipse2v/SecOpsTM.git
    cd SecOpsTM
    ```

2.  **Install Python dependencies:**
    ```bash
    pip install -e .
    ```
    After this step the `secopstm` command is available in your environment.

3.  **Install Graphviz** (see Option B above).

After installation, restart your terminal or IDE.

### Basic CLI usage

```bash
# Try it: analyse a bundled example (rule engine only, no API key) and open its diagram
secopstm demo                # or: secopstm demo on-prem   (40+ elements)

# Full analysis — HTML + JSON + SVG in output/
secopstm --model-file threatModel_Template/threat_model.md

# Rule engine only, even if config/ai_config.yaml enables an LLM provider
secopstm --model-file model.md --no-ai

# JSON only, printed to stdout — ideal for CI pipelines
secopstm --model-file model.md --stdout

# JSON to a specific file
secopstm --model-file model.md --output-format json --output-file report.json

# Launch the web editor
secopstm --server
```

### In CI: the GitHub Action

Threat-model every pull request: the action analyses your model, posts a comment on the PR, uploads the reports as an artifact and fails the job when threats at or above `gate` are found. The comment opens with what the PR changes in the threat model, computed against the PR's base commit: "This change brings 3 new threats (1 CRITICAL) and 1 new attack path toward 'Customer data exfiltration'", then the new and resolved threats, the attack paths opened or closed and the components added or removed. It is one comment, updated on each push.

```yaml
# .github/workflows/threat-model.yml
name: Threat model
on: pull_request
permissions:
  contents: read
  pull-requests: write      # PR comment
jobs:
  secopstm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ellipse2v/SecOpsTM@main
        with:
          model-file: threat_model.md
          gate: HIGH                       # CRITICAL | HIGH | MEDIUM | LOW | none
          # baseline: threat_baseline.json # only NEW threats fail the gate
          # sarif: 'true'                  # Security > Code scanning (needs security-events: write)
```

Other inputs: `terraform-path` / `ansible-path` (analyse IaC instead of a model), `drift-terraform` (fail when the committed model no longer matches your Terraform, see below), `pr-diff` (`'false'` to skip the analysis of the PR base), `navigator`, `attack-flow`, `accepted-risks`, `ai-config-file`. Outputs: `output-dir`, `report-json`, `report-html`, `threat-diff`, `total-threats`, `critical-threats`... See [`action.yml`](action.yml) for the full list. Without `ai-config-file` the action uses the rule engine only: no API key, nothing leaves the runner.

### Start from Terraform, and keep the model honest

Generate a first `model.md` from your Terraform instead of writing it by hand, then let CI tell you when the infrastructure and the model drift apart:

```bash
terraform plan -out tfplan && terraform show -json tfplan > plan.json
secopstm import terraform plan.json -o threat_model.md   # model.md + BOM/, passes `secopstm validate`
secopstm drift --model threat_model.md --terraform plan.json
```

`drift` reports, among others, a database that Terraform makes publicly accessible while the model says it is not exposed (`DRIFT003`, error), a resource missing from the model (`DRIFT001`), a model server whose `iac="..."` resource was removed (`DRIFT002`), and credentials or connections the model does not declare. In the action, set `drift-terraform: plan.json` (and optionally `drift-fail-on: error`): the findings go to the job summary, the PR comment and, with `sarif: 'true'`, the Security tab. Everything runs in your runner.

### In your AI coding agent: the MCP server

`secopstm mcp` is a local MCP server (stdio, nothing hosted) for Claude Code, Cursor, Copilot and other MCP clients. The agent can read the DSL reference, write and validate a `model.md`, analyse it, diff it against `main` and explain any ATT&CK, SPARTA or CAPEC technique.

```bash
claude mcp add secopstm -- secopstm mcp
# or, in any client's JSON config:
# {"mcpServers": {"secopstm": {"command": "secopstm", "args": ["mcp"]}}}
```

See [docs/mcp.md](docs/mcp.md) for the tools, Docker and example prompts.

---

## Why SecOpsTM

SecOpsTM is an [OWASP project](https://owasp.org/www-project-secopstm/) built on
[pytm](https://github.com/OWASP/pytm). It sits between "code-only" tools and
"drawing" tools: the model is a text file you review in a pull request, and the output
is an interactive report someone outside the security team can actually read.

An honest comparison with the open-source tools you are most likely to consider:

| | **SecOpsTM** | **pytm** | **Threat Dragon** | **Threagile** |
|---|---|---|---|---|
| Model written as | Markdown DSL (or web editor) | Python code | Diagram drawn in a GUI (stored as JSON) | YAML |
| Methodology | STRIDE | STRIDE-style threat library | STRIDE, LINDDUN, CIA, DIE, PLOT4ai | Built-in risk rules |
| Threats found by | Rule engine + optional LLM review of the whole architecture (at most 3 extra threats by default) | Rule engine (threat library) | Per-element suggestions, then manual editing | Rule engine |
| ATT&CK / CAPEC / D3FEND / CVE mapping | All four, plus ATT&CK for ICS (OT) and SPARTA (space) | CAPEC / CWE references | Not built in | CWE references |
| Attack paths across dataflows | Yes | No | No | No |
| Output | Interactive HTML diagram + report, JSON, SARIF, STIX, ATT&CK Navigator | DFD, sequence diagram, templated report | In-app diagram, PDF report | PDF report, Excel, diagrams, JSON |
| CI gate | GitHub Action with PR comment and baseline | Scriptable CLI | Not designed for it | CLI / Docker |
| Generate the model from IaC | Terraform, Ansible, Docker Compose | No | No | No |
| Maturity and community | Young project, small community | Mature, OWASP | Mature, OWASP Flagship, largest community | Established |

**Pick another tool if:**
- you need LINDDUN or privacy threat modeling: Threat Dragon covers it, SecOpsTM is STRIDE only;
- your team wants to draw diagrams rather than write text: Threat Dragon's editor is far more
  polished than SecOpsTM's graphical editor, which is still under development;
- you want a minimal library to script yourself in Python: pytm is lighter and SecOpsTM depends on it anyway.

**Pick SecOpsTM if** you want threat models reviewed like code, threats that come with
ATT&CK techniques and countermeasures rather than a generic list, a gate in CI, and a
report your developers will open. It also has rules or templates for OT, space, drones, radar
and air traffic control, and it is [tested against published threat models and real
attacks](docs/evaluations), misses included. AI is optional: everything above works offline with the
rule engine, and AI-generated threats are labelled as such so you can review them.

---

## Features

**Analysis**
- STRIDE threats for every component, dataflow and trust boundary, mapped to
  MITRE ATT&CK, CAPEC, D3FEND and CVE.
- Context-aware severity: base scores, target multipliers, protocol, network exposure,
  CVE / CWE signals and implemented D3FEND mitigations. [Customizable](docs/customizing_scoring.md).
- Attack chains: multi-step paths that chain threats across dataflows, plus
  [Goal-Driven Attack Flows](docs/gdaf.md) towards the assets you care about. The attacker
  carries a state along each path, and declared controls (encryption, MFA) block the
  techniques they defeat.
- Remediation plan: the three corrections that cut the most attack paths, verified by
  running the path search again, first in the report's executive summary.
- VEX support: fixed CVEs lower the severity without manual edits.

**AI (optional)**
- Hybrid mode: the rule engine, then one LLM review of the whole system that keeps at most
  5 threats the rules missed (`max_system_threats`), plus up to 4 physical, supplier or
  people threats from a wider round. The former per-component LLM and RAG passes are available
  with `ai_scope: "component"`.
- Any LiteLLM provider: NVIDIA NIM, Gemini, OpenAI, Mistral, Groq, xAI, or Ollama fully
  offline. Configured in `config/ai_config.yaml`.
- SOC detection rules, CISO briefing, attack path narratives and an opt-in Red/Blue
  debate. [What each AI pass does](docs/ai_roles.md) and
  [how the debate was evaluated](docs/evaluation.md).

**Outputs**
- Self-contained interactive HTML diagram: threat badges, STRIDE and severity filters,
  heat map, protocol filter, sub-model drill-down.
- HTML and versioned JSON reports, SARIF, STIX 2.1, ATT&CK Navigator layers, Attack Flow
  diagrams, report diff.
- Compliance deliverables built on the attack paths: an EBIOS RM study in five workshops
  (`--ebios-rm`, HTML + Excel, French or English) and a SPARTA analysis of space systems
  (`--sparta`). For EBIOS RM, SecOpsTM computes workshops 3 to 5 from the model; workshop 1
  (business values, feared events) still has to be held with the business owners. See [docs/compliance_deliverables.md](docs/compliance_deliverables.md).

**Workflow**
- `secopstm` CLI and a [GitHub Action](action.yml) for CI.
- Web editor with live diagram, validation and autocomplete; project mode for
  hierarchical models (`secopstm --server --project path/`).
- Models generated from Terraform, Ansible or Docker Compose.
- Extensible threats, mappings and prompts ([extensibility](docs/extensibility.md)).

The complete list is in [docs/features.md](docs/features.md).

---

## Documentation

Everything else (CLI flags, server configuration, DSL reference, AI configuration,
architecture) is in [docs/](docs/index.md). The plan ahead is in the [roadmap](docs/Roadmap.md).
Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Author

ellipse2v
