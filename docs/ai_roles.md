# AI roles

When AI is enabled, SecOpsTM runs several distinct LLM passes, each with its own system
prompt and purpose (all defined in `threat_analysis/config/prompts.yaml`, editable without touching Python
code). All roles share the one provider configured in `config/ai_config.yaml`. The only
exception is the system review, which uses the provider's `review_model` when one is set
(see below). Every pass degrades gracefully offline: if no provider is reachable, the tool
falls back to the pytm rule engine silently.

| Role | Purpose | Where it shows up |
|---|---|---|
| **DSL Generation** | Turns a natural-language system description into a valid SecOpsTM Markdown model | "Generate from prompt" in the web editor |
| **System Review** (default, `ai_scope: "system"`) | Reads the whole architecture and the rule threats, proposes only what the rules miss, and a second call judges each proposal. Up to `max_system_threats` threats per model, plus a wider round on physical, environmental, supplier and people threats | `(AI)`-sourced threats in the report; see [System review](#system-review) |
| **STRIDE Component Analysis** (`ai_scope: "component"`) | The former mode: STRIDE threats per batch of actors/servers/boundaries, strictly scoped to the component's declared technology tags (no invented stacks). More threats, weaker ones | Per-component AI enrichment, `(AI)`-sourced threats in the report |
| **RAG System-Level Analysis** (`ai_scope: "component"` only) | Cross-component/cross-boundary threats retrieved from a local ChromaDB knowledge base (CVE, CAPEC, ATT&CK, D3FEND) | System-level pass, `(LLM)`-sourced threats — skipped on small models below `rag.min_components`, and always skipped by the system review |
| **SOC Analyst** | Detection-engineering pass: Sigma/Splunk SPL/KQL rule suggestions and IOCs per threat | HTML report "SOC Analysis" section |
| **CISO Triage** | Board-level risk briefing summarizing the highest-priority threats | HTML report "CISO Briefing" section |
| **Red Team** | Attempts to advance a GDAF attack scenario, citing only facts from the grounding block (CVE, misconfig, exposed ports) | Red/Blue adversarial debate on top GDAF scenarios |
| **Blue Team** | Challenges the Red team's attempt with SIEM/EDR/IDS controls and calls out detection gaps | Red/Blue adversarial debate |
| **Attack Path Narrator** | Short grounded narrative + business impact for each automatically discovered attack path (already-fixed hops/techniques — explains them, never adds new ones). Instructed to never emit an ID (T-number, CVE, CAPEC, D3-); any response that does is discarded, not trusted | "Automatically Discovered Attack Paths" section |

## System review

The default AI threat pass (`threat_generation.ai_scope: "system"` in `config/ai_config.yaml`,
code in `threat_analysis/core/system_review.py`). Rules know component types; they cannot know
that a game score can be forged or that a chatbot's knowledge base can be poisoned. So the LLM
sees what the system is for, its architecture and the threats the rules already found, and is
asked only for what is missing.

1. **Propose.** One call returns at least 8 candidate threats, each on a named component of the
   model. A second round (prompt `system_review.propose_wider`) always follows, on physical,
   environmental, supplier and people threats, with 4 places of its own, or all of them when
   the first round kept nothing. What the first round proposed counts as known for the second.
2. **Filter in code.** A proposal is dropped when its component is not in the model, its STRIDE
   category is invalid, it cites an invented identifier (placeholder, CVE), or its attack
   starts from a component of the model that is already compromised (a supplier stays a valid
   start).
3. **Judge.** A second LLM call scores each remaining proposal, rejects what the rules already
   cover, what is not useful, and what is flawed (`compromised_start`, `invented_fact` when the
   attack relies on a detail the architecture does not give), then ranks the rest. ATT&CK IDs
   are picked by the judge from the component's closed list of candidate techniques.

| Setting (`threat_generation.`) | Default | Effect |
|---|---|---|
| `ai_scope` | `system` | `component` brings back the per-component pass and the RAG pass |
| `max_system_threats` | `5` | Threats the first round may add to a model |
| `reference_cards` | `true` | Adds the closest reference cards (ATLAS, CWE, CAPEC, EMB3D, OWASP API, LINDDUN) to the prompt; needs the local embedding model, skipped otherwise |
| provider `review_model` | model of the provider | Model used for the two review calls. The NVIDIA NIM default is `nvidia/nemotron-3-ultra-550b-a55b` (about 30 s per model); the other passes keep `model` |

**Projects.** With `--project`, each level receives what the review already reported at the
levels analysed before it. Both rounds and the judge see that list, and the judge counts the
same event at another level as covered, whatever the component, so a project does not repeat
one threat at every level. The global project report gets no review of its own. The list is
part of the cache key: a cached review made with another list is redone.

**Failures.** Every failed LLM call logs its model and its cause (empty answer, no JSON,
exception type); `--fail-on-ai-error` turns them into exit code 3.

Prompts are customized in [customizing_prompts.md](customizing_prompts.md); provider setup and
the hybrid engines are described in [features.md § AI-Enhanced Threat Analysis](features.md#ai-enhanced-threat-analysis).
The Red/Blue debate is evaluated in [evaluation.md](evaluation.md).
