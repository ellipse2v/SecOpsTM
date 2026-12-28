# Benchmarks with and without the RAG pass (PR 125)

Date: 2026-12-14. Commit: b898883 (PR 125, `rag-incident-reports`), which runs the RAG pass in
`ai_scope: system` too (`rag.with_system_review: true`). Before that commit the RAG pass was skipped
in system scope, the repository default, so "with RAG" gave the same threats as "without".

Settings: NVIDIA NIM (`SECOPSTM_FORCE_PROVIDER=nvidia_nim`), `nvidia/nemotron-3.5-super-vl-120b-a12b`
for the per-pass calls and `nvidia/nemotron-3-ultra-550b-a55b` for the system review,
`ai_scope: system`, quality profile, repository `config/ai_config.yaml` otherwise unchanged
(`per_element_queries: true`, `top_k_per_element: 3`, `max_documents: 15`).

Runs, each with `--ai`: first without RAG (`--no-rag`), then with `--rag`. The AI cache keeps the
system review from the first run, so the second run differs only by the RAG pass: on every case the
threat count grows by exactly the number of RAG threats. The runs without RAG were on fd464d5. The
only difference from b898883 is the RAG gate, which `--no-rag` bypasses.

    python -m tooling.eval.ukraine_benchmark  --ai [--rag] --out tooling/eval/results/rag-{off,on}-ukraine.json
    python -m tooling.eval.spacesec_benchmark --ai [--rag] --out tooling/eval/results/rag-{off,on}-spacesec.json
    python -m tooling.eval.webapp_benchmark   --ai [--rag] --out tooling/eval/results/rag-{off,on}-webapp.json

## Vector store

`python tooling/build_vector_store.py`: 16,248 passages, built in 4 min 10 s on the NAS (CPU,
`all-MiniLM-L6-v2`). Both RSS feeds answered with the URLs in the script; no fix was needed.

| Source | Passages | Held out |
|---|---|---|
| ATT&CK Enterprise (techniques, procedure examples) | 15,153 | 10 |
| ATT&CK for ICS | 250 | 0 |
| CAPEC | 271 | 0 |
| Attack Flow corpus (CTID) | 227 | 10 |
| CISA Cybersecurity Advisories | 183 | 1 |
| CERT-FR CTI reports | 164 | 9 |

Held-out check on the built store: no passage matches
`ukrain|sandworm|industroyer|blackenergy|viasat|ops-?sat`, nor
`juice ?shop|vulnbank|azuregoat|killdisk|notpetya|acidrain|def ?con ?30|rosat|cysat|ka-sat` (0 hits).
Campaigns C0025, C0028, C0034 and group G0034 are excluded by ATT&CK id.

## Results

Recall / precision, without RAG → with RAG. "Paths" = STRIDE threats + GDAF attack paths.

| Case | Threats | RAG threats | Enterprise (paths) | ICS (paths) | SPARTA (paths) |
|---|---|---|---|---|---|
| Ukraine 2015 | 79 → 84 | 5 | 100% / 39% → 100% / 38% | 100% / 62% → 100% / 62% | |
| Ukraine 2016 | 87 → 92 | 5 | 100% / 34% → 100% / 34% | 100% / 16% → 100% / 16% | |
| Ukraine 2022 | 87 → 93 | 6 | 100% / 23% → 100% / 23% | 100% / 13% → 100% / 13% | |
| DEF CON 30 | 40 → 46 | 6 | no ground truth | | 100% / 38% → 100% / 38% |
| OPS-SAT 2023 (held out) | 53 → 59 | 6 | no ground truth | | 17% / 4% → 17% / 4% |
| ROSAT 1998 (held out) | 59 → 64 | 5 | 78% / 13% → 78% / 11% | | 50% / 8% → 50% / 8% |
| Viasat KA-SAT | 42 → 47 | 5 | 100% / 38% → 100% / 32% | | 100% / 53% → 100% / 53% |

| Web case | Threats | RAG threats | Known vulnerabilities covered | Threats that cover one |
|---|---|---|---|---|
| AzureGoat | 74 → 79 | 5 | 7/7 → 7/7 | 12 → 12 |
| OWASP Juice Shop | 121 → 127 | 6 | 106/106 → 106/106 | 50 → 50 |
| VulnBank | 108 → 114 | 6 | 80/80 → 80/80 | 51 → 51 |

Each case got 5 or 6 RAG threats (50 in all). Every RAG run logged "RAG service initialized
(pre-warmed)", and no RAG call failed. Two other calls of the runs with RAG returned invalid JSON:
the CISO triage on Ukraine 2015 (left out of that run) and the SOC analysis on OPS-SAT.

**Reading.** The RAG pass changes no recall: without it the rules, the system review and GDAF
already find every expected technique on Ukraine, DEF CON 30, Viasat and the web cases, and the
ones still missed (OPS-SAT SPARTA, ROSAT T1098 and T1590) are not found by RAG either. It costs a
little precision where it adds techniques outside the ground truth (Viasat 38% → 32%, ROSAT 13% →
11%, Ukraine 2015 39% → 38%) and adds no threat that covers a known web vulnerability. On these
benchmarks, which are already saturated, RAG adds no measurable gain. What it adds is multi-hop
scenarios across components (phishing → Kerberos → VPN → SCADA-DMS → breaker), some of them tied to
a real incident (examples below). A benchmark with lower recall, or one that scores the scenarios,
would be needed to measure that value.

Durations (whole benchmark, including GDAF and the rule engine): without RAG 1052 s / 1044 s /
737 s; with RAG 532 s / 266 s / 200 s (Ukraine / SpaceSec / web). The second runs were faster
because the AI cache already held the system review; these times do not measure the cost of RAG.
One RAG pass is one LLM call plus about 8 s to load the store.

## Sources named by the RAG threats

The prompt asks the LLM to name the incident or actor a threat comes from. 3 of the 50 RAG
threats do, and the passages they name are in the store:

1. **OPS-SAT, "Flight Control Team Credential Theft via Experimenter-Portal Pivot to Mission
   Control"**: "phishing or adversary-in-the-middle techniques (similar to the Zimbra AiTM
   campaign) to capture Flight Control Team credentials", then Operator-Console → Mission-Control-System
   → OPS-SAT-TTC → Platform-OBC. Source: CISA advisory AA26-204A, "Russian State-Supported Cyber
   Actors Conduct Phishing Campaign Targeting Users of Zimbra Collaboration Suite"
   (<https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-204a>), which describes the
   AiTM technique (T1557).
2. **ROSAT, "Guest Observer exfiltrates science data via FTP from Science-Data-Center"**: "using
   T1048.003 exfiltration over unencrypted non-C2 protocol as seen with Thrip and KONNI". Sources:
   ATT&CK procedure examples Thrip (G0076, "used WinSCP to exfiltrate data from a targeted
   organization over FTP", <https://attack.mitre.org/groups/G0076>) and KONNI (S0356, "used FTP to
   exfiltrate reconnaissance data", <https://attack.mitre.org/software/S0356>).
3. **Power transmission substation (Ukraine 2016/2022), "Remote Access VPN Pivot to
   SQL-Historian-Server via VPN-to-Historian"**: "initial access to Corporate-Workstations via
   phishing (as seen in Zimbra/AiTM campaigns), then uses stolen VPN credentials", then
   SQL-Historian-Server → ICS-Workstation over SMB. Source: the same CISA advisory AA26-204A.

The other 47 RAG threats name ATT&CK or CAPEC ids (e.g. "T1586, T1552.007" on VulnBank) or "real-world
patterns" without a source. The threat JSON keeps neither the retrieved passages nor their URLs,
and the log does not list them, so a reader cannot check which passage a RAG threat comes from.
Keeping the `url` of the passages in the RAG threats would make them checkable.

## Ukraine demo regenerated with RAG

`python -m threat_analysis --model-file threatModel_Template/Power_Distribution_Utility/model.md
--ebios-rm --attack-flow`, default config, RAG on, same store. A first run on b898883 (2026-12-14)
was not published. The pinned run is on fa5393d (main after PRs 125 and 126, the same engine code as
b898883), 2026-12-15: 3 min 32 s, 20 LLM calls, none failed or truncated; 74 rule threats, 5 AI
threats from the system review (from the AI cache) and 5 RAG threats. The RAG pass is not cached,
so its threats change from one run to the next. Pinned to `docs/demo/ukraine-power-grid` with
`tooling/build_demo_site.py --import`.
