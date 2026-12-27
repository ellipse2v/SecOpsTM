# Goal-Driven Attack Flow Engine (GDAF)

## Overview

The **Goal-Driven Attack Flow Engine** (GDAF) is a top-down attack scenario generator that works from attacker objectives down to individual attack hops. It is the complement — not the replacement — of the existing bottom-up `AttackChainAnalyzer`.

| Approach | Starting point | Direction | Output |
|---|---|---|---|
| `AttackChainAnalyzer` | Individual threats (per component) | Bottom-up: threats → chains | Multi-step paths derived from existing threat findings |
| `GDAFEngine` | Attacker objectives + threat actor profiles | Top-down: goals → graph traversal → technique assignment | Attack scenarios with MITRE techniques per hop, ranked by risk score |

GDAF answers a different question: **"If an attacker with these capabilities wanted to achieve this objective, what path would they take through this architecture?"**

All processing is fully offline — no network calls. GDAF reads `enterprise-attack.json` from `threat_analysis/external_data/` and the system model from the parsed `ThreatModel`.

---

## How It Works

### Step 1 — Load context YAML

GDAF reads a YAML file that defines `attack_objectives`, `threat_actors`, and `risk_criteria`. See [Context YAML Schema](#context-yaml-schema) below.

### Step 2 — Build a directed graph

`GDAFEngine._build_graph()` creates a node for every actor and server defined in the system model. Dataflows become directed edges carrying metadata (protocol, encryption, authentication). In project mode, the graph is unified across the main model and all sub-models.

Two kinds of edges are added that the model does not draw, so that a path can steal credentials instead of assuming them:

- **Credential reuse.** When an actor logs in to a server G (authenticated flow) and also uses one of their own devices W (type `workstation`, `engineering-workstation`, `client-browser` or `mobile-application`), GDAF adds W → G. An attacker who controls W captures the credentials (keylogging, T1056.001, shown as an enabler of the hop) and logs in to G as that user.
- **Phishing.** When such a device holds a login to another server and no external actor can reach it in the model (no mail server or web proxy drawn), each external actor gets an edge to it: mail and web reach every user.

With them, the Ukrainian grid attack of 2015 shows as phishing → office workstation → VPN with the stolen credentials → SCADA, the way it happened, next to the shorter "VPN with valid accounts" path.

### Step 3 — Identify entry points

For each threat actor, entry points are selected based on the actor's `entry_preference`:
- `internet-facing` — actors in untrusted boundaries, or fallback to untrusted servers (VPN gateways, edge routers)
- `insider` — trusted actors with outbound edges
- `internal` — a foothold already inside: any actor or server of a trusted boundary with outbound edges
- `supply-chain` — build and distribution servers (type containing `cicd`, `pipeline`, `build`, `repository`, `registry`, `package`, `artifact`); falls back to internet-facing when the model has none

### Step 4 — BFS path traversal

`GDAFEngine._bfs_paths()` performs breadth-first search from each entry point to each target asset that matches the objective's `target_asset_names` or `target_types`. The search is bounded by `max_hops` (default 7) and collects up to 20 raw paths per (entry, target) pair before pruning.

Short paths that log in "with valid accounts" always score higher than the longer one that first steals the credentials on a user device. GDAF keeps the best `max_paths_per_objective` paths, plus the best credential-stealing path when none of them is one (`credential_chain: true` on the scenario, "credentials stolen on the way" in the EBIOS RM deliverable).

### Step 5 — Assign MITRE techniques per hop

For every node along a discovered path, `AssetTechniqueMapper.get_techniques()` returns the top-k ranked MITRE ATT&CK techniques. The mapper considers:
- Platform match (asset type → MITRE platform)
- Tactic relevance for the asset type
- Hop position (entry / intermediate / target)
- Actor's known TTPs (boosted score)
- Vulnerability signals on the dataflow or asset (no authentication, no encryption, no MFA, legacy tags)

### Step 5b — Attacker state and controls

The attacker carries a state along the path (`core/technique_states.py`, table in `config/technique_states.yaml`): an account, an interception position, collected data, and a foothold or admin rights per node. A hop's lead technique is chosen with that state in mind; a missing precondition is first obtained by an *enabler* technique (shown before the hop in the `.afb`).

Controls declared in the model take techniques away (`control_gates` in the same YAML): no Adversary-in-the-Middle or sniffing on an encrypted dataflow, no brute force on a server that enforces MFA (declared with `mfa_enabled=True`; a server that does not say so has no MFA). When every candidate technique of a hop is blocked, or a precondition cannot be obtained, the route is **not an attack path** and is dropped (`GDAFEngine.infeasible_paths` counts them).

### Step 6 — Score and classify scenarios

Each hop gets a `hop_score` based on the average technique score multiplied by a vulnerability weight. The path score is the average of all hop scores plus a target asset CIA bonus (0–0.5). Paths are classified as:

| Risk level | Path score threshold |
|---|---|
| CRITICAL | ≥ 4.0 |
| HIGH | ≥ 2.8 |
| MEDIUM | ≥ 1.8 |
| LOW | < 1.8 |

These thresholds alone saturated (IoT gave 28 CRITICAL scenarios out of 28), so the level is then
capped by rank among the model's scenarios: only the top 10 % can stay CRITICAL, the top 35 % HIGH,
the top 75 % MEDIUM, the rest is LOW. A level is never raised. Several actors walking the same route
to the same objective give one scenario, the most severe.

### Step 6b — The corrections that cut the most paths

`core/remediation.py` turns the scenarios into a remediation plan, shown first in the HTML report's Executive Summary and exported as `gdaf_remediation` in the JSON report:

1. **Candidates**: the controls missing on the scenarios' routes: enforce MFA on a server, authenticate or encrypt a dataflow (never the adversary actor's own flow), patch the known CVEs of a server's BOM, raise a server's detection to high.
2. **Paths that matter**: scenarios above `acceptable_risk_score`; if there is none, those at HIGH or above; if there is none, all of them.
3. **Effect of each correction**: each candidate is applied to a copy of the graph and the scenarios it touches are rebuilt by the stateful engine. A path is **cut** when a hop can no longer get its lead technique's preconditions, or when its score falls under the threshold of step 2.
4. **Choice**: three corrections, picked greedily (most new paths cut, then most risk removed on the remaining paths).
5. **Verification**: the whole path search runs again with the three corrections applied. A hardened route can push the attacker to another one: the report gives the verified share, the routes the attacker switches to, and the objectives no longer reached.

The choke points (nodes or dataflows most paths go through, `core/choke_points.py`) stay in the GDAF section: they say where to look, the plan says what to change.

### Step 7 — Output

The top `max_paths_per_objective` scenarios per (actor, target) pair are emitted. `AttackFlowBuilder` serializes each scenario to an Attack Flow `.afb` file, and a `gdaf_summary.json` collects all scenarios. Scenarios are also rendered directly in the HTML threat report — see [GDAF in the HTML Report](#gdaf-in-the-html-report).

---

## GDAF in the HTML Report

When GDAF scenarios are generated, they appear in the HTML threat report as a collapsible **"Goal-Driven Attack Scenarios (GDAF)"** `<details>` accordion, inserted between the *Attack Chain Analysis* section and the *Severity Calculation Explained* section. The accordion is closed by default to keep the report readable; click the header to expand it.

The section is only shown when at least one GDAF scenario has been produced (i.e., a valid context YAML with `attack_objectives` and `threat_actors` was found and produced results). If no scenarios were generated, the section is omitted entirely.

### Summary table

Each scenario occupies one row:

| Column | Content |
|---|---|
| **Risk** | Coloured badge: CRITICAL / HIGH / MEDIUM / LOW |
| **Objective** | `objective_name` from the context YAML |
| **Actor** | `actor_name` + sophistication level in parentheses |
| **Attack Path** | Abbreviated hop chain: `Entry Node → Pivot → … → Target` |
| **Score** | Numeric `path_score` (two decimal places) |
| **Hops** | Total number of hops in the path |
| **Detection** | `detection_coverage` percentage (from BOM `detection_level` averages) |

### Hop details (row expansion)

Clicking a row expands an inline detail panel showing one entry per hop:

- **Node** — asset name
- **Type** — normalized asset type (e.g., `web-server`, `domain-controller`)
- **Protocol** — protocol of the incoming dataflow (if applicable)
- **Flags** — `cleartext` if the dataflow is unencrypted, `no-auth` if unauthenticated
- **Techniques** — MITRE ATT&CK technique IDs and names assigned to this hop, with links to `attack.mitre.org`

---

## Red/Blue Adversarial Debate

> **How well does the debate re-scoring actually prioritise?** See
> [`docs/evaluation.md`](evaluation.md) for the measurement method (determinism +
> ablation) and the runbook. First result (small n, two models): the debate moves
> the GDAF ranking meaningfully — one #1 path dropped to #10 for a defensible
> reason — but the movement does not reproduce run to run
> (`rank_stability (debated)` ≈ 0.11). Treat the Red/Blue reasoning as a narrative
> aid; do not treat `debate_factor` as a prioritisation signal.

An opt-in pass (`config/ai_config.yaml → debate.enabled: true`, on by default) that runs after
GDAF and before the HTML report is written. One configured LLM provider plays two personas —
**Red** (attack) and **Blue** (defence) — that argue over whether the top-scoring GDAF scenarios
actually hold up, using only facts already present in the model (dataflow auth/encryption, hop
protocols, BOM `known_cves`). No new lookups, no invented evidence — everything either persona
cites must come from that grounding block.

**Scope:** only the top `debate.top_n` scenarios (default 5) with an initial viability
≥ `debate.min_viability_threshold` (default 0.5) are debated — `initial_viability = (path_score /
CRITICAL_threshold) × (1 − 0.5 × detection_coverage)`. Debating every scenario would be slow and
wasteful; the point is to stress-test the ones already flagged as most dangerous.

**Per scenario**, up to `debate.max_rounds` rounds (default 3) run:
1. **Red** proposes techniques to advance the attack, citing grounding evidence; if Blue blocked
   the previous approach, Red must try a genuinely different technique or record it under
   `failed_alternatives`.
2. **Blue** decides which of Red's techniques are blocked/detected, naming the control family
   (SIEM / EDR / IDS), and lists `detection_gaps` for anything it cannot cover.
3. Viability for the round is `red_viability − 0.15 × len(techniques_blocked)`. If the change
   from the previous round is below `debate.viability_delta_threshold` (default 0.1), the debate
   is considered converged and stops early.

**Outcome:** the final viability is mapped to a `debate_factor` in
`[debate.debate_factor_min, debate.debate_factor_max]` (default `[0.5, 1.5]`) and applied
directly to the scenario: `scenario.path_score = round(path_score × debate_factor, 2)`, then
`risk_level` is recomputed from the same CRITICAL/HIGH/MEDIUM/LOW thresholds GDAF itself uses,
then capped again by rank across all scenarios.
A scenario Blue fully shuts down score *lower* than GDAF's original estimate; one Red can push
through despite Blue's controls scores *higher*. The debate never creates new threats or
scenarios — it only adjusts the score/risk_level of the ones GDAF already produced, and the
`.afb` Attack Flow files are re-written afterward so they stay consistent with the debated score.

**Fully offline-compatible:** if no AI provider is configured or reachable, the debate pass is
skipped entirely and GDAF's original scores stand unchanged — this is additive enrichment, never
a requirement for GDAF to produce output.

---

## Context YAML Schema

### Linking a context file to a model

The recommended way is to declare `gdaf_context` in the model's `## Context` DSL section:

```markdown
## Context
gdaf_context = context/enterprise_onprem_context.yaml
```

Resolution order:
1. `gdaf_context` key from the model's `## Context` section (path relative to the working directory)
2. `config/context.yaml` (project-wide fallback)

If neither exists, GDAF is silently skipped for that model.

> **Web editor**: When using the **"📂 Load Project"** button in Simple Mode, any `context/` directory found inside the selected project folder is detected automatically. Its YAML files are uploaded to the server on "Generate All", and a **Context ✓** badge appears next to the button. The `gdaf_context` key in `## Context` still takes precedence if present.

### Top-level keys

```yaml
attack_objectives: []    # list of AttackObjective dicts
threat_actors: []        # list of ThreatActor dicts
risk_criteria: {}        # engine tuning parameters
```

Optional keys read only by `--ebios-rm` (see [compliance_deliverables.md](compliance_deliverables.md)):
`feared_events` (id, name, business value, impacts, severity G1 to G4), `feared_event` on each
attack objective, `stakeholders` and `ebios_rm.risk_thresholds`.

### `attack_objectives`

```yaml
attack_objectives:
  - id: OBJ-DOMAIN-COMPROMISE            # unique string ID, used in threat_actor.objectives
    name: "Compromise Active Directory Domain"
    description: "Gain domain admin rights by exploiting trust relationships."
    target_asset_names:                  # exact match against server/actor names in the model
      - "Primary Domain Controller"
    target_types:                        # normalized type match (see Asset Types table)
      - "domain-controller"
    mitre_final_tactic: "credential-access"   # tactic expected at the final hop
    business_impact: "Full domain compromise, all systems accessible"
```

All fields except `id` are optional, but at least one of `target_asset_names` or `target_types` must be non-empty for the objective to match nodes in the graph.

### `threat_actors`

```yaml
threat_actors:
  - id: TA-FIN-CRIMINAL                  # unique string ID
    name: "Financial Cybercriminal"
    sophistication: medium               # low | medium | high | nation-state
    entry_preference: internet-facing    # internet-facing | insider | supply-chain
    objectives:                          # list of attack_objective IDs this actor pursues
      - OBJ-FINANCIAL-EXFIL
      - OBJ-DOMAIN-COMPROMISE
    known_ttps:                          # MITRE technique IDs that get a score boost
      - "T1566.001"
      - "T1059.001"
    capable_tactics:                     # whitelist of tactics this actor can use
      - "initial-access"                 # omit to allow all tactics
      - "execution"
      - "credential-access"
      - "lateral-movement"
      - "exfiltration"
```

**`entry_preference` values:**
- `internet-facing` — selects actors in untrusted boundaries (or untrusted servers as fallback)
- `insider` — selects trusted actors with outgoing dataflows
- `internal` — selects any actor or server of a trusted boundary with outgoing dataflows
- `supply-chain` — selects CI/CD, repository, registry and other build servers (`internet-facing` selection if there is none)

**`sophistication` values:** `low`, `medium`, `high`, `nation-state`. Currently used as informational metadata in output; does not alter graph traversal but is preserved in each `AttackScenario` for reporting.

#### Bundled actor profiles (`profile:`)

An actor can come from a bundled profile ([`threat_analysis/config/threat_actor_profiles.yaml`](../threat_analysis/config/threat_actor_profiles.yaml)) instead of being written by hand. The keys written in the entry win over the profile, and without `objectives` the actor pursues every objective of the context.

```yaml
threat_actors:
  - profile: artex                       # id, name, known_ttps, capable_tactics, sources
  - profile: artex
    id: TA-ARTEX-INSIDE
    entry_preference: internal           # same toolkit, run from a compromised host
    objectives: [OBJ-DB-EXFIL]
```

| Profile | What it is | Source |
|---|---|---|
| `artex` | ARTEX, an open-source agentic AI pentest framework abused by several state-sponsored and financially motivated actors (a tool, not a group). The 30 ATT&CK techniques of the Microsoft table: exposed web apps (T1190, T1505.003), password guessing and spraying (T1110.001/.003), secrets in files and metadata services (T1552.001/.005), cloud and domain account abuse (T1078.004, T1098.001/.003, T1558.003, T1003.006), cloud storage and databases (T1530, T1213.006). No defense-evasion, exfiltration or impact tactics. | [Microsoft, 2026-11-25](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |

An unknown profile name is skipped with a warning. To see which paths of every template a profile can walk, and the corrections that cut the most of them:

```bash
python -m tooling.eval.actor_exposure --profile artex
```

A hop counts as exposed when its lead technique, or an enabler run before it, is one of the profile's techniques (same ATT&CK family counts, so T1021.002 counts for T1021 and T1213 for T1213.006, which the bundled ATT&CK data does not have yet).

### `risk_criteria`

```yaml
risk_criteria:
  acceptable_risk_score: 5.0    # path_score >= this → unacceptable_risk=true
  max_hops: 8                   # maximum path length in hops (default 7)
  max_paths_per_objective: 3    # top N paths kept per (actor, target) pair (default 3)
  # Minimum ScoredTechnique score to render a technique as an OR branch in .afb files.
  # Techniques below this threshold are still used for hop scoring but not displayed.
  # Typical values: 0.5 (broad), 0.8 (default, balanced), 1.2 (key techniques only)
  gdaf_min_technique_score: 0.8
```

`gdaf_min_technique_score` can also be overridden per-model in the `## Context` DSL section:

```markdown
## Context
gdaf_context=./config/my_context.yaml
gdaf_min_technique_score=1.0
```

When set in the DSL, the value is passed directly to the scenario and takes precedence over the context YAML value.

---

## Scoring Algorithm

### Technique scoring (`AssetTechniqueMapper`)

For each technique in `enterprise-attack.json`, a score is computed from additive bonuses:

| Signal | Bonus |
|---|---|
| Platform match (asset type → MITRE platform) | +0.5 |
| Primary tactic for asset type (top 3) | +0.4 |
| Hop position tactic match | +0.3 |
| Key technique for asset type | +0.6 |
| Actor known TTP match | +0.5 |
| No authentication on dataflow/asset (initial-access or lateral-movement) | +0.3 |
| No encryption (credential-access tactics) | +0.2 |
| No MFA (credential-access or initial-access) | +0.2 |
| Legacy tag on asset (initial-access or execution) | +0.2 |

Techniques with a total score below 0.4 are excluded. The top `top_k` (default 3 per hop) are returned.

### Hop scoring

```
hop_weight = 1.0
    + 0.4  if dataflow has no authentication
    + 0.3  if dataflow has no encryption
    + 0.2  if asset has no MFA
    + cia_score × 0.1   (CIA score = normalized 0–1 from confidentiality/integrity/availability)

avg_technique_score = mean(top technique scores for this hop)
hop_score = avg_technique_score × hop_weight
```

### Path scoring

```
path_score = mean(hop_scores across all hops)
           + target_cia_score × 0.5    (CIA bonus from the final target asset)
```

### CIA score formula

```
c = {critical: 3, high: 2, medium: 1, low: 0}[confidentiality]
i = {critical: 3, high: 2, medium: 1, low: 0}[integrity]
a = {critical: 3, high: 2, medium: 1, low: 0}[availability]
cia_score = min((c×3 + i×2 + a) / 18.0, 1.0)   # maximum = 1.0
```

---

## Asset Types

The following `type` values are recognized in `config/asset_types_community.yaml`. When a server's `type=` in the DSL does not exactly match, `_normalize_type()` applies fuzzy matching (e.g., `"web_server"` → `"web-server"`, `"domain_controller"` → `"domain-controller"`).

| Asset type | MITRE platforms | Primary tactics |
|---|---|---|
| `firewall` | Network Devices | initial-access, defense-evasion, lateral-movement |
| `domain-controller` | Windows | credential-access, privilege-escalation, persistence, lateral-movement |
| `auth-server` | Windows, Linux | credential-access, privilege-escalation, initial-access |
| `database` | Windows, Linux | credential-access, collection, exfiltration |
| `web-server` | Windows, Linux | initial-access, execution, persistence |
| `api-gateway` | Windows, Linux | initial-access, execution |
| `file-server` | Windows, Linux | collection, lateral-movement, exfiltration |
| `mail-server` | Windows, Linux, Office Suite | initial-access, collection |
| `management-server` | Windows, Linux | lateral-movement, privilege-escalation, execution |
| `workstation` | Windows | execution, persistence, privilege-escalation, credential-access |
| `load-balancer` | Network Devices, Linux | initial-access, defense-evasion |
| `vpn` / `vpn-gateway` | Network Devices | initial-access, credential-access |
| `plc` | Linux | impact, execution |
| `scada` | Windows, Linux | initial-access, execution, impact |
| `repository` | Linux | collection, exfiltration |
| `cicd` | Linux | execution, persistence, lateral-movement |
| `backup` | Linux, Windows | collection, exfiltration, impact |
| `dns` | Windows, Linux | defense-evasion, lateral-movement, command-and-control |
| `pki` | Windows | credential-access, privilege-escalation |
| `siem` | Linux | defense-evasion, collection |
| `default` (fallback) | Windows, Linux | initial-access, execution, lateral-movement |

**Normalization rules (applied by `_normalize_type()`):**
- Contains "domain" or "dc" → `domain-controller`
- Contains "database", "db", or "sql" → `database`
- Contains "web" and "server" → `web-server`
- Contains "mail" → `mail-server`
- Contains "vpn" → `vpn-gateway`
- Contains "firewall" or "fw" → `firewall`
- Contains "scada" or "hmi" → `scada`
- Contains "workstation", "laptop", or "desktop" → `workstation`
- Contains "pki", equals "ca", or contains "certificate" → `pki`
- Contains "auth" → `auth-server`
- Contains "cicd", "ci_cd", "pipeline", or "jenkins" → `cicd`
- Contains "repository" or "git" → `repository`
- Contains "backup" → `backup`
- Contains "siem" or "log" → `siem`
- Contains "jump", "bastion", or "paw" → `management-server`
- Contains "dns" → `dns`

---

## Output Files

GDAF outputs are written to `output/gdaf/` by default.

### `gdaf_summary.json`

A JSON array of all `AttackScenario` objects:

```json
[
  {
    "scenario_id": "GDAF-A1B2C3D4",
    "objective_id": "OBJ-DOMAIN-COMPROMISE",
    "objective_name": "Compromise Active Directory Domain",
    "objective_description": "...",
    "objective_business_impact": "Full domain compromise",
    "objective_mitre_final_tactic": "credential-access",
    "actor_id": "TA-FIN-CRIMINAL",
    "actor_name": "Financial Cybercriminal",
    "actor_sophistication": "medium",
    "entry_point": "External Attacker",
    "target_asset": "Primary Domain Controller",
    "path_score": 3.72,
    "risk_level": "HIGH",
    "unacceptable_risk": false,
    "detection_coverage": 0.0,
    "hops": [
      {
        "asset_name": "Web Application",
        "asset_type": "web-server",
        "hop_position": "entry",
        "dataflow_name": "HTTPS Request",
        "protocol": "HTTPS",
        "is_encrypted": true,
        "is_authenticated": false,
        "hop_score": 2.45,
        "techniques": [
          {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactics": ["initial-access"],
            "score": 1.8,
            "rationale": "platform match, primary tactic, key technique",
            "url": "https://attack.mitre.org/techniques/T1190"
          }
        ]
      }
    ]
  }
]
```

### `.afb` files

One Attack Flow `.afb` file per scenario, written to `output/gdaf/<objective_id>/<actor_id>_<scenario_id>.afb`. These files follow the **Attack Flow v4.0** Builder format (CTID, November 2026) and open in the [Attack Flow Builder](https://center-for-threat-informed-defense.github.io/attack-flow/ui/) web application:

- each action's TTP holds the ATT&CK tactic ID (`TA0001`; ICS techniques use the ICS matrix, e.g. `TA0106`) and technique ID;
- blocks carry exactly the properties and anchors of the Builder templates (`generation/afb_format.py`); a `condition` (what the attacker gains) continues on its **True** branch;
- each action links to its top 2 **MITRE D3FEND countermeasures** (v4 `countermeasure` blocks, below the action). `AttackFlowBuilder(..., countermeasures_per_action=0)` turns them off.

The STIX export (`*_stix_attack_flow.json`) validates against `attack-flow-schema-2.0.0.json` (still the STIX extension version in Attack Flow v4) and adds the D3FEND countermeasures as `course-of-action` objects (`mitre-d3fend` external reference) linked by `mitigates` relationships. `tests/test_attack_flow_v4_conformance.py` checks both formats.

### MITRE D3FEND countermeasures

`external_data/d3fend_attack_mapping.json` holds the official ATT&CK → D3FEND links (489 techniques, 271 countermeasures), built by `tooling/build_d3fend_attack_mapping.py` from the D3FEND data that the Attack Flow Builder v4 bundles (d3fend.mitre.org itself is not always reachable). `core/d3fend_mapping.py` ranks a technique's countermeasures: links that D3FEND makes both directly and through one of the technique's ATT&CK mitigations first, then the most specific ones, mixing Harden / Isolate / Detect / Evict when the list is cut. The HTML report shows them per threat (D3FEND column, up to 6 per technique), per GDAF hop and per discovered attack path, plus the countermeasures that counter a step of the most GDAF scenarios.

### `opengraph.json` (BloodHound CE)

`output/<run>/gdaf/opengraph.json` holds the same graph and paths in the [BloodHound OpenGraph](https://bloodhound.specterops.io/opengraph/developer/graph-data) format (BloodHound CE v8+, *Administration → File Ingest*). Node kinds: `STMServer`, `STMActor` (model actors), `STMThreatActor`, `STMObjective`. Edge kinds: `STMDataflow` (model dataflows), `STMEntersAt`, `STMAttackStep` (one GDAF hop, aggregated over scenarios: `scenarios`, `techniques`, `success_probability`, `max_risk_score`) and `STMReachesObjective`. Servers carry `choke_point` and `kev_cves`. Example Cypher query:

```cypher
MATCH p=(:STMThreatActor)-[:STMEntersAt|STMAttackStep*1..8]->(:STMServer)-[:STMReachesObjective]->(:STMObjective)
RETURN p
```

The export is a one-way view for exploration; a MAL (Meta Attack Language) export is not implemented.

---

## SPARTA view of space attack paths

[SPARTA](https://sparta.aerospace.org) is the ATT&CK-like matrix of space attacks. GDAF
ranks SPARTA techniques directly only on space elements (satellite, on-board computer, TT&C
link). The ground and user hops of a space attack path would then carry ATT&CK only, and the
steps that exist because the target is a spacecraft would appear nowhere.

A model is a **space system** when it holds an element whose asset type has
`category: space` and `segment: space` (see
[CONTRIBUTING_ASSET_TYPES.md](../CONTRIBUTING_ASSET_TYPES.md)). After the paths are built and
scored, `threat_analysis/core/sparta_crosswalk.py` then adds SPARTA techniques to the hops of
every path that reaches the space segment, or a ground element that sends dataflows to it.
Path choice and scores are unchanged; each added technique says why in its rationale
(`SPARTA view: ...`) and appears with the hop's other techniques in the report, the JSON and
the `.afb` files.

Three sources, all in `threat_analysis/config/sparta_crosswalk.yaml`:

| Section | What it adds |
|---|---|
| `attack_to_sparta` | The SPARTA equivalent of the ATT&CK techniques shown on a hop (e.g. T1078 valid accounts → PER-0005, DE-0011, LM-0007). Chosen by hand, because the SPARTA STIX bundle has no ATT&CK references; a sub-technique entry wins over its family |
| `execution_to_impact` | On the last space hop of a path whose objective ends in impact, the SPARTA v4 impact effect (IMP-0007 to IMP-0014) of the execution technique used there |
| `context_rules` | Steps that follow from the architecture: a compromised ground element commanding the spacecraft (RD-0002.01, the mission's own TT&C access), an unauthenticated space link (REC-0005.04, IA-0008.01), an encrypted one (EX-0006), a spacecraft computer (EX-0012.03), an entry element that serves outside users (IA-0009.03), a space target (REC-0003.02, plus REC-0001.09 for impact) |

The rules read architecture properties only, never a benchmark case. Measured on the SpaceSec
2026 cases in [evaluations/2026-12-12-spacesec26-benchmark.md](evaluations/2026-12-12-spacesec26-benchmark.md).
Non-space models are not touched.

---

## Integration with Project Mode (Sub-model Bridging)

In project mode (multiple markdown files), `GDAFEngine` accepts an `extra_models` parameter. The attack graph is unified across all models: actors and servers from each sub-model are added as nodes, and their dataflows become edges. An actor repeated in a sub-model is the same node (inherited copies). A **server** name declared by two models is two hosts: the second one gets a qualified node name, e.g. `LoadBalancer (api_gateway)`, so a path never jumps from one to the other's peers. Each node takes the BOM of the model that declares it, then the main model's. Objectives and threat actors from a sub-model's own `context/` file are added to the main context (main wins on the same id); if only a sub-model has a context, it is used.

A server with a `_submodel_tm` reference (set by `_recursively_generate_reports()` for servers with `submodel=` in the DSL) is a **box**, not a host. GDAF replaces it by its components:

1. **Into the box** — an edge to the box goes to the component the dataflow names (`to_component=`, `"A/B"` going down several levels), otherwise to the sub-model's entry components (`entry_point=True`, else the servers no other sub-model server sends to). It keeps the real flow's protocol, encryption and authentication.
2. **Out of the box** — an edge from the box leaves from the named component (`from_component=`), otherwise from the sub-model's exit components (servers that send to no other sub-model server).
3. The box keeps no edge and is never an entry point or an objective target. Dataflows copied from parent actors into a sub-model (`inherited_from`) are not graph edges.

A path therefore crosses the firewalls and gateways modelled inside a box instead of hopping over it, and an objective is reached on the database inside a `type=database` box, not on the box.

A sub-model file referenced by two boxes is analysed once; the second box points to the same sub-model.

---

## Example Context File

The following example is suitable for a standard on-premises enterprise network with Active Directory and financial systems.

```yaml
# threatModel_Template/On-Prem_Enterprise_Network/context/enterprise_onprem_context.yaml
# GDAF context for an on-premises enterprise with domain infrastructure

attack_objectives:
  - id: OBJ-DOMAIN-COMPROMISE
    name: "Compromise Active Directory Domain"
    description: "Obtain domain administrator privileges via credential theft or Kerberoasting."
    target_asset_names:
      - "Primary Domain Controller"
      - "Domain Controller"
    target_types:
      - "domain-controller"
    mitre_final_tactic: "credential-access"
    business_impact: "Full domain compromise — all systems, identities, and data accessible"

  - id: OBJ-FINANCIAL-EXFIL
    name: "Financial Data Exfiltration"
    description: "Exfiltrate financial records from the ERP or accounting database."
    target_asset_names:
      - "Financial Database"
      - "ERP Database"
    target_types:
      - "database"
    mitre_final_tactic: "exfiltration"
    business_impact: "Regulatory fines, customer data breach, financial fraud"

  - id: OBJ-RANSOMWARE
    name: "Ransomware Deployment"
    description: "Deploy ransomware to maximize operational disruption."
    target_types:
      - "file-server"
      - "backup"
      - "domain-controller"
    mitre_final_tactic: "impact"
    business_impact: "Full operational shutdown, potential regulatory notification"

threat_actors:
  - id: TA-FIN-CRIMINAL
    name: "Financial Cybercriminal"
    sophistication: medium
    entry_preference: internet-facing
    objectives:
      - OBJ-FINANCIAL-EXFIL
      - OBJ-RANSOMWARE
      - OBJ-DOMAIN-COMPROMISE
    known_ttps:
      - "T1566.001"   # Spearphishing Attachment
      - "T1059.001"   # PowerShell
      - "T1486"       # Data Encrypted for Impact
    capable_tactics:
      - "initial-access"
      - "execution"
      - "persistence"
      - "privilege-escalation"
      - "credential-access"
      - "lateral-movement"
      - "collection"
      - "exfiltration"
      - "impact"

  - id: TA-NATION-STATE
    name: "Nation-State APT"
    sophistication: nation-state
    entry_preference: supply-chain
    objectives:
      - OBJ-DOMAIN-COMPROMISE
      - OBJ-FINANCIAL-EXFIL
    known_ttps:
      - "T1195.002"   # Compromise Software Supply Chain
      - "T1021.001"   # Remote Desktop Protocol
      - "T1558.003"   # Kerberoasting
      - "T1003.001"   # LSASS Memory
    capable_tactics:
      - "initial-access"
      - "execution"
      - "persistence"
      - "privilege-escalation"
      - "defense-evasion"
      - "credential-access"
      - "lateral-movement"
      - "collection"
      - "exfiltration"
      - "command-and-control"

  - id: TA-INSIDER
    name: "Malicious Insider"
    sophistication: low
    entry_preference: insider
    objectives:
      - OBJ-FINANCIAL-EXFIL
    known_ttps:
      - "T1078"   # Valid Accounts
      - "T1048"   # Exfiltration Over Alternative Protocol
    capable_tactics:
      - "initial-access"
      - "collection"
      - "exfiltration"

risk_criteria:
  acceptable_risk_score: 5.0
  max_hops: 8
  max_paths_per_objective: 3
```

---

## Asset Enrichment Sources

GDAF combines multiple enrichment signals when building the attack graph and scoring techniques. The following sources are merged at graph-build time, before any BFS traversal.

### BOM files (Bill of Materials)

Per-asset YAML files placed in a `BOM/` directory alongside the model file (or at the path declared by `bom_directory` in `## Context`). Each file is named after the asset using lowercase with underscores replacing spaces (e.g., `primary_domain_controller.yaml`).

**Supported keys:**

| Key | Type | Effect on scoring |
|---|---|---|
| `os_version` | str | Informational; used for notes |
| `patch_level` | str (`current` / `outdated` / `critical`) | Informational |
| `known_cves` | list of CVE IDs | CVE-CAPEC matching for STRIDE severity boost. When `analysis.state` is present (CycloneDX VEX), only `affected`/`exploitable`/`in_triage` CVEs score; `fixed`/`resolved` act as a mitigation signal. |
| `running_services` | list of protocol names | Added to node `services` set → tactic boosts applied |
| `detection_level` | str (`none` / `low` / `medium` / `high`) | Mapped to `detection_coverage` (0.0–0.8), averaged across hops |
| `credentials_stored` | bool | If true, adds +0.4 to credential-access techniques |
| `software_version` | str | Informational |
| `notes` | str | Informational |

**CVE source priority (single chain, first match wins):**

1. Standalone VEX file/directory (`vex_file` / `vex_directory` in `## Context`, or auto-discovered `VEX/` / `vex.json`)
2. BOM CycloneDX file with `vulnerabilities[].analysis.state` — VEX states parsed automatically
3. BOM `known_cves` without state — all CVEs treated as active (legacy YAML or stateless CycloneDX)
4. `cve_definitions.yml` at project root

**BOM resolution order:**

1. `bom_directory` key in the model's `## Context` DSL section (resolved as a path)
2. `BOM/` subdirectory alongside the model file (auto-discovered)
3. None — BOM enrichment is silently skipped

**VEX resolution order** (for standalone VEX files):

1. `vex_file` key in `## Context` — single VEX document
2. `vex_directory` key in `## Context` — directory of VEX files
3. `VEX/` subdirectory alongside the model file (auto-discovered)
4. `vex.json` file alongside the model file (auto-discovered)
5. None — VEX enrichment skipped; BOM `known_cves` used as fallback

**Example `## Context` declaration:**

```markdown
## Context
- gdaf_context = context/enterprise_onprem_context.yaml
- bom_directory = BOM
```

BOM data overrides DSL values where both are present (e.g., `credentials_stored` in BOM takes precedence over the server DSL attribute).

> **Web editor**: When using the **"📂 Load Project"** button in Simple Mode, the browser automatically detects any `BOM/` directory inside the selected project folder and uploads its YAML files to the server before generation. A **BOM ✓** badge appears next to the button confirming the directory was found. No `bom_directory` entry in `## Context` is required in this workflow.

### `internet_facing` on servers

```markdown
## Servers
- **Edge Router**:
  boundary=DMZ,
  type=firewall,
  internet_facing=True,
  ...
```

When `internet_facing=True`, the server is added as an entry point for `internet-facing` and `supply-chain` threat actors, in addition to untrusted boundary actors. This ensures that internet-exposed servers in trusted boundaries (e.g., a VPN gateway in a partially trusted zone) are still considered as attacker entry points.

### `credentials_stored` on servers

```markdown
## Servers
- **Primary Domain Controller**:
  credentials_stored=True,
  ...
```

When `credentials_stored=True` (DSL or BOM), any MITRE technique whose tactic includes `credential-access` receives a +0.4 score bonus for that node. This reflects the elevated attacker interest in nodes that hold authentication material (AD NTDS.dit, SAM database, credential vaults, HSMs).

### `traversal_difficulty` on boundaries

Boundaries can declare how difficult they are for an attacker to traverse, independently of whether they are trusted.

```markdown
## Boundaries
- **OT SCADA Zone**:
  type=execution-environment,
  isTrusted=True,
  traversal_difficulty=high
```

| Value | hop_weight bonus | Meaning | Examples |
|---|---|---|---|
| `low` | +0.3 | No network filtering, open segment | Internet, flat internal LAN |
| `medium` | +0.1 | Basic firewall rules, logged | Corporate LAN, DMZ |
| `high` | +0.0 | Strict firewall + access control, audited | OT/SCADA zone, payment HSM, classified segment |

The `traversal_difficulty` of the sink node's boundary is applied to each hop's `hop_weight`. Easier segments (low) increase the hop score because they are more easily exploitable; harder segments (high) do not add weight.

### Protocols from dataflows (`services` collection)

GDAF automatically collects all protocols that appear on dataflows connected to each node (both as source and as sink). These are accumulated in the node's `services` set and used to boost relevant techniques:

- **Tactic boost** — if the protocol maps to one or more MITRE tactics (e.g., `smb` → `lateral-movement`, `credential-access`), any technique in those tactics gets +0.35
- **Key-technique boost** — specific high-value techniques associated with the protocol (e.g., `rdp` → `T1021.001`, `T1078`) get +0.5

The `tactic_boost` and `key_techniques` fields in `config/protocols_community.yaml` define these relationships. Protocols from the BOM `running_services` field are merged into the same `services` set.

### `bidirectional` dataflows

Dataflows can be marked bidirectional:

```markdown
## Dataflows
- **AdminConsole**:
  from="Jump Server",
  to="Primary Domain Controller",
  protocol=WinRM,
  bidirectional=True,
  ...
```

When `bidirectional=True`, GDAF generates a reverse edge automatically (`Primary Domain Controller` → `Jump Server`). This allows BFS to discover paths that use the return channel of a bidirectional protocol — important for protocols like RPC, WinRM, and LDAP where responses carry data or commands.

### Data classification and `data_value` scoring

When a dataflow carries `Data` objects, GDAF computes a `data_value` (0.0–1.0) from the highest classification present on that flow:

| Classification | data_value |
|---|---|
| `TOP_SECRET` | 1.0 |
| `SECRET` | 0.7 |
| `RESTRICTED` | 0.4 |
| `PUBLIC` | 0.0 |
| (unknown) | 0.1 |

The `data_value` adds `data_value × 0.3` to the hop's `hop_weight`. A dataflow carrying `TOP_SECRET` data therefore adds +0.3 to every hop along that edge, reflecting the higher attacker motivation to traverse that path.

---

## Key Files

| File | Role |
|---|---|
| `threat_analysis/core/gdaf_engine.py` | `GDAFEngine` — main engine: context loading, graph construction, BFS, scenario assembly |
| `threat_analysis/core/asset_technique_mapper.py` | `AssetTechniqueMapper`, `ScoredTechnique` — maps asset type + attributes to ranked MITRE techniques |
| `threat_analysis/generation/attack_flow_builder.py` | `AttackFlowBuilder` — serializes `AttackScenario` objects to `.afb` Attack Flow files |
| `threat_analysis/generation/opengraph_export.py` | BloodHound OpenGraph export of the GDAF graph and paths |
| `threat_analysis/core/choke_points.py` | Choke points: greedy fixes and minimum node cut over the scenarios |
| `threat_analysis/core/sparta_crosswalk.py`, `threat_analysis/config/sparta_crosswalk.yaml` | SPARTA view of the paths of a space system |
| `config/context.yaml` | Default context file (edit to define your objectives and actors) |
| `threatModel_Template/On-Prem_Enterprise_Network/context/enterprise_onprem_context.yaml` | Example context for on-premises enterprise networks |
| `threat_analysis/external_data/enterprise-attack.json` | MITRE ATT&CK Enterprise dataset (loaded once, class-level cache) |
