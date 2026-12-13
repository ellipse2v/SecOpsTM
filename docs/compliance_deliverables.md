# Compliance deliverables: EBIOS RM and SPARTA

SecOpsTM can write two deliverables that critical-system programmes ask for, built on the
same [GDAF](gdaf.md) attack paths as the HTML report:

| Flag | Deliverable | Files in `<output>/compliance/` |
|------|-------------|----------------------------------|
| `--ebios-rm` | EBIOS Risk Manager study (ANSSI method), five workshops | `ebios_rm.html`, `ebios_rm.xlsx`, `ebios_rm.json` |
| `--sparta` | SPARTA analysis of a space system | `sparta_report.html`, `sparta_report.json` |

```bash
secopstm --model-file threatModel_Template/Satellite_Ground_Segment/model.md --ebios-rm --sparta
secopstm --model-file my_model.md --ebios-rm --compliance-lang en   # EBIOS RM in English (default: fr)
```

Both need a GDAF context YAML next to the model (`context/*.yaml`, or `gdaf_context` in
`## Context`). Without one, `--ebios-rm` is skipped with a warning. `--sparta` is skipped for a
model with no space segment element (`leo-satellite`, `onboard-computer`, `ttc-link`, …).
A failure in either deliverable is logged and never stops the analysis.

The [`Satellite_Ground_Segment`](../threatModel_Template/Satellite_Ground_Segment/context/satellite_context.yaml)
template declares everything below and serves as an example.

## EBIOS RM

| Workshop | Filled from |
|----------|-------------|
| 1. Scope and security baseline | `system_description`, `business_goals_to_protect`, the model's servers and data (supporting assets), `feared_events`, `compliance_requirements` |
| 2. Risk origins / target objectives | `threat_actors` and their `objectives`. Pertinence comes from `sophistication` (or `pertinence: high/medium/low`); a pair is retained when GDAF finds a path |
| 3. Strategic scenarios | one per (risk origin, objective) with paths: entry points, targeted assets, business value, feared event, severity. Stakeholders from `stakeholders:` |
| 4. Operational scenarios | each GDAF path; its ATT&CK, ATT&CK for ICS and SPARTA techniques sorted into the EBIOS attack sequence (know, get in, find, exploit); likelihood from the GDAF risk level |
| 5. Risk treatment | severity x likelihood map, the elements whose treatment cuts the most paths (choke points) with D3FEND countermeasures, residual risk and residual map |

### Feared events (context YAML, never model.md)

```yaml
feared_events:
  - id: "FE-01"
    name: "Permanent loss of the payload mission"
    business_value: "Satellite mission continuity"   # repeat a line of business_goals_to_protect
    impacts: ["Mission revenue lost", "Contractual penalties"]
    severity: G4                                      # G1 minor, G2 significant, G3 serious, G4 critical

attack_objectives:
  - id: "obj-payload-disruption"
    name: "Payload Disruption"
    feared_event: "FE-01"                             # the feared event this objective leads to
    ...
```

An objective without `feared_event` becomes its own feared event, with a severity estimated
from `min_severity_score` (9+ G4, 7+ G3, 5+ G2, else G1; G3 when absent). The deliverable flags
every estimated severity so it gets confirmed in a workshop.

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

Threat level = dependency x penetration / (maturity x trust), as in the EBIOS RM guide. Without
`stakeholders:`, workshop 3 lists the path entry points outside the trusted boundaries instead.

### Scales and thresholds

- Likelihood: GDAF risk level CRITICAL = V4, HIGH = V3, MEDIUM = V2, LOW = V1.
- Risk level on severity x likelihood (1 to 16): unacceptable from 9, to be treated from 4,
  acceptable below. Change it with:

  ```yaml
  ebios_rm:
    risk_thresholds: {high: 8, medium: 3}
  ```

- Residual risk is an estimate: the paths through a treated element are cut, and the residual
  likelihood is that of the most likely remaining path (V1 when all are cut, never zero).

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
