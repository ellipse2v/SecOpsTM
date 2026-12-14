# Compliance deliverables: EBIOS RM and SPARTA

SecOpsTM can write two deliverables that critical-system programmes ask for, built on the
same [GDAF](gdaf.md) attack paths as the HTML report:

| Flag | Deliverable | Files in `<output>/compliance/` |
|------|-------------|----------------------------------|
| `--ebios-rm` | EBIOS Risk Manager study (ANSSI method), five workshops | `ebios_rm.html`, `ebios_rm.xlsx`, `ebios_rm.json` |
| `--sparta` | SPARTA analysis of a space system | `sparta_report.html`, `sparta_report.json` |

```bash
secopstm --model-file threatModel_Template/Satellite_Ground_Segment/model.md --ebios-rm --sparta
secopstm --model-file my_model.md --ebios-rm --compliance-lang fr   # EBIOS RM in French (default: en)
```

Both need a GDAF context YAML next to the model (`context/*.yaml`, or `gdaf_context` in
`## Context`). Without one, `--ebios-rm` is skipped with a warning. `--sparta` is skipped for a
model with no space segment element (`leo-satellite`, `onboard-computer`, `ttc-link`, …).
A failure in either deliverable is logged and never stops the analysis.

The [`Satellite_Ground_Segment`](../threatModel_Template/Satellite_Ground_Segment/context/satellite_context.yaml)
template declares everything below and serves as an example.

## EBIOS RM

### What SecOpsTM automates, and what it does not

SecOpsTM **automates workshops 3 to 5**. It does **not** replace workshop 1 with the business
owners.

- **Workshops 1 and 2 are not computed.** Business values, feared events, their severity and
  DICT criteria, risk origins and their target objectives are read from the context YAML. The
  GDAF attack paths start from those same objectives, so these two workshops only repeat what
  someone wrote. They mean something only when that someone held the workshop with the
  business owners (operations, management, the system owner), as the ANSSI method asks.
- **Workshops 3 to 5 are computed from the technical model.** That covers the strategic and
  operational scenarios (the GDAF paths through the declared architecture), their likelihood,
  the treatment plan and the residual risk. In a study done by hand this is the long and most
  subjective part. It is also where the study confronts the business risk with the
  architecture: a serious feared event that no path reaches, or an easy path to an event rated
  minor.

The report says this at the top, tags each workshop "from the context" or "computed from the
model", and warns while workshop 1 is not validated. Once the business owners have agreed with
the business values and feared events, record it in the context YAML:

```yaml
ebios_rm:
  business_validation:
    by: "Head of grid operations"   # required: who validated workshop 1
    date: "2026-11-02"              # optional
    note: "Workshop of 2 November"  # optional
```

| Workshop | Filled from |
|----------|-------------|
| 1. Scope and security baseline | `system_description`, `business_values` (information or process), the model's servers and data (supporting assets), `feared_events` with their DICT criteria and severity, `compliance_requirements` |
| 2. Risk origins / target objectives | `threat_actors` and their `objectives`. Pertinence comes from `sophistication` (or `pertinence: high/medium/low`); a pair is retained when GDAF finds a path |
| 3. Strategic scenarios | one per (risk origin, objective) with paths, each with a short account of who attacks what and how; stakeholders with the threat level calculation; a graphical view of the scenarios |
| 4. Operational scenarios | each GDAF path; its ATT&CK, ATT&CK for ICS and SPARTA techniques sorted into the EBIOS attack sequence (know, get in, find, exploit); a step-by-step write-up; likelihood from the GDAF risk level |
| 5. Risk treatment | severity x likelihood map, a treatment plan (elements whose treatment cuts the most paths; for each, the main report's own measures for its HIGH and CRITICAL threats, then D3FEND measures, with their implementation effort and quick wins; recovery measures for availability feared events of severity G3-G4), residual risk and residual map |

An appendix defines every scale used (severity, likelihood, risk level, DICT criteria,
pertinence, implementation effort). The deliverable lists every value it estimated rather than
read from the context, so it gets confirmed in a workshop.

### Business values and feared events (context YAML, never model.md)

```yaml
business_values:
  - id: "BV-01"
    name: "Satellite mission continuity"
    nature: process                # information or process
    description: "Collecting payload data on every pass and delivering it to customers."

feared_events:
  - id: "FE-01"
    name: "Permanent loss of the payload mission"
    business_value: "BV-01"        # id or name of a business value
    impacts: ["Mission revenue lost", "Contractual penalties"]
    criteria: [D, I]               # D availability, I integrity, C confidentiality, T traceability
    severity: G4                   # G1 minor, G2 significant, G3 serious, G4 critical

attack_objectives:
  - id: "obj-payload-disruption"
    name: "Payload Disruption"
    feared_event: "FE-01"          # the feared event this objective leads to
    ...
```

- Without `business_values`, the lines of `business_goals_to_protect` are used, with a nature
  guessed from their name (flagged).
- An objective without `feared_event` becomes its own feared event, with a severity estimated
  from `min_severity_score` (9+ G4, 7+ G3, 5+ G2, else G1; G3 when absent).
- Without `criteria`, the DICT criteria come from the objectives' final tactic (impact: D, I;
  exfiltration or collection: C; defense evasion: T; otherwise I).

### Stakeholders (optional)

```yaml
stakeholders:
  - name: "Ground station service provider"
    category: "supplier"
    elements: ["Ground-Station", "TTC-Frontend"]    # model elements this party operates
    dependency: 4      # 1..4
    penetration: 3
    maturity: 2
    trust: 2
```

Threat level = exposure / cyber reliability = (dependency x penetration) / (maturity x trust), as
in the EBIOS RM guide; the report shows each term. Zones: danger from 3, control from 1.5, watch
below (`ebios_rm: stakeholder_zones: {danger: 3, control: 1.5}`). Without `stakeholders:`, the
path entry points outside the trusted boundaries are rated from the model (dependency = dataflows
with trusted elements, penetration = 1 + unencrypted or unauthenticated ones, maturity and trust
= 2) and flagged.

### Scales and thresholds

- Likelihood: GDAF risk level CRITICAL = V4, HIGH = V3, MEDIUM = V2, LOW = V1.
- Risk level on severity x likelihood (1 to 16): unacceptable from 9, to be treated from 4,
  acceptable below (`ebios_rm: risk_thresholds: {high: 8, medium: 3}`).
- Implementation effort of a D3FEND measure: built-in table, then its D3FEND tactic, one level
  higher on the space segment (no patch path). Override per measure with
  `ebios_rm: measure_effort: {D3-MFA: low}`. Quick win = low effort and at least 25% of the paths cut.
- Treatment plan, per element to treat: first the measures the main report writes for the HIGH
  and CRITICAL threats on the element and on the flows that enter or leave it (MEDIUM when there
  are none), marked `*` because their effort is not assessed (medium by default); then D3FEND
  countermeasures. The D3FEND one that removes the technique's precondition comes first
  (`threat_analysis/config/treatment_priorities.yaml`: MFA for valid accounts and remote
  services, firmware verification for firmware writes, message authentication for forged
  commands...), then those linked to the most techniques of the hop. Before this table, a VPN
  entered with valid accounts got System Call Filtering and never MFA.
- Recovery rows: for the targets of feared events that hit availability with severity G3 or G4,
  the report's measures that shorten an incident (offline images, spares, manual operation, a
  second path), or D3FEND Restore Software / Restore Configuration when the report has none.
- A risk rated acceptable while one of its paths starts with a login flow (the risk origin holds
  an account: experimenter, contractor) is marked "Review": a path score cannot rate how likely
  the misuse of a legitimate account is.
- An element to treat for which neither the report nor D3FEND has a measure is listed above the
  plan, so an empty line does not read as "nothing to do".
- Residual risk is an estimate: the paths through a treated element are cut, and the residual
  likelihood is that of the most likely remaining path (V1 when all are cut, never zero).
- The graphical view needs Graphviz (`dot`), like the diagrams; without it the button is not shown.

### Link with the main report's threats

The study points at the threats of the main HTML report (`stride_mitre_report_*.html`) by their
ids (`T-0012`). A threat is linked to a supporting asset, an attack step or a risk when its
target is the element or the dataflow of that step; those that share an ATT&CK technique with
the step come first. A link opens the report on the threat's STRIDE tab and highlights the row.

The two risk matrices do not measure the same thing, so they are not expected to match cell for cell:

| | Main report matrix | EBIOS RM risk map |
|---|---|---|
| Rates | each threat on one element (5 x 5) | each strategic scenario, a whole attack path to a feared event (4 x 4) |
| Impact | threat severity score (CVSS-like, 0 to 10) | severity G1 to G4 of the feared event (context YAML) |
| Likelihood | risk signals of the element (CVE, CWE, exposure) | GDAF risk level of the most likely path |

Workshop 5 cross-checks them for each risk: the highest severity of the report threats on its
paths, and a "review" flag when the EBIOS level is acceptable while a CRITICAL threat sits on
the path, or unacceptable while no threat on the path is above MEDIUM. Both cases can be right
(a mild feared event; a chain of medium weaknesses), but they deserve a look in the workshop.
Links need the main report of the same run: with `--ebios-rm` alone in a run that writes no
HTML report, the study is written without them.

## SPARTA

For a space system the deliverable gives:

- the scope split into space segment, space link and ground segment (from the asset type
  registry; a ground element that sends dataflows to the space segment counts as ground segment);
- the SPARTA matrix (ST0001 to ST0009) of the techniques on the attack paths, shaded by the
  number of paths, with the elements each technique targets;
- SPARTA techniques per element, and the SPARTA chain of each path with the reason each
  technique was added;
- countermeasures and choke points.

The bundled SPARTA data (v4.0.1) holds techniques only. The countermeasures shown are the D3FEND
countermeasures of the ATT&CK techniques that the [crosswalk](../threat_analysis/config/sparta_crosswalk.yaml)
maps to each SPARTA technique. On-board techniques with no ATT&CK equivalent need the SPARTA
countermeasures of the official catalogue.

## Limits

- These deliverables prepare a study; they do not replace the workshops. Severity, stakeholder
  ratings and the security baseline status need the people who own the system.
- Likelihood comes from the model. A path missing from the model is missing from the study.
- The SPARTA view generalises less than the ATT&CK one on held-out cases (see the SpaceSec
  benchmark in [evaluation](evaluation.md)).
