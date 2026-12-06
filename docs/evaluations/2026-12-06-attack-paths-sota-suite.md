Chemins d'attaque : points d'étranglement, probabilité, KEV, co-occurrence TIE, validation des étapes LLM, vote, export BloodHound

Évaluation du 6 décembre 2026, branche claude/attack-paths-sota-1796576625 (partie de f4981f1, PR #76). Ces sept chantiers sont ceux qui restaient dans l'état de l'art du 5 décembre 2026 (« Chemins d'attaque et qualité des menaces : état de l'art fin 2026 »). Mesures sans LLM, sur les 18 modèles de `threatModel_Template/` (smoke test exclu), avec `python -m tooling.eval.path_quality`.

## Résultats sans LLM

| Étape | Scénarios | Techniques de tête distinctes (moy.) | Part des 2 plus fréquentes | Cohérence de chaîne (TIE) | Têtes appuyées par une menace | Préconditions non remplies | CRITICAL / HIGH / MEDIUM / LOW |
|---|---|---|---|---|---|---|---|
| Après #76 | 299 | 6,2 | 0,65 | 0,24 | n/m | 0 % | 24 / 91 / 121 / 63 |
| + probabilité et KEV | 298 | 6,2 | 0,66 | n/m | n/m | 0 % | 31 / 72 / 127 / 68 |
| + techniques des menaces | 295 | 5,5 | 0,74 | n/m | 0,68 | 0 % | 36 / 69 / 125 / 65 |
| + co-occurrence TIE (final) | 294 | 6,6 | 0,67 | 0,42 | 0,68 | 0 % | 33 / 69 / 129 / 63 |

n/m : pas encore mesuré à cette étape (la métrique est arrivée avec l'étape suivante). Les fichiers bruts sont dans `tooling/eval/results/path-quality-2026-12-0*.json`. Les étapes 5, 6 et 7 ne changent rien sans LLM (même résultat que la ligne finale).

Le jeu de référence des menaces (`python -m tooling.eval.threat_quality`) ne bouge pas : rappel 0,889 / 0,889 / 0,917, 0 bogus.

## Les sept chantiers

1. **Points d'étranglement** (`core/choke_points.py`). Couverture gloutonne des scénarios par nœud ou flux, et coupe minimale de nœuds (Edmonds-Karp) par objectif. Sur On-Prem, corriger Employee Workstation, Jump Server et le flux FinanceEmpToERP coupe 89 % des 27 scénarios ; sur LLM_RAG, le RAG Orchestrator seul en coupe 74 % sur 85. Affiché dans le rapport HTML et dans `gdaf_choke_points` du JSON. Sources : Sheyner et al., IEEE S&P 2002 ; Noel & Jajodia, « Optimal IDS sensor placement and alert prioritization using attack graphs » (2008) ; BloodHound « Attack Path Management ».
2. **Score probabiliste, KEV et EPSS**. Chaque saut a une probabilité de succès (technique de tête, absence d'authentification, de chiffrement ou de MFA, difficulté de franchissement de la frontière, couverture de détection, nombre d'étapes « enabler », a priori d'exploitation). Le score devient exposition × (0,5 + probabilité du chemin). A priori : CISA KEV (0,85, 0,9 si ransomware connu), EPSS si disponible. 41 des 124 CVE des modèles sont dans le KEV. Sources : MulVAL (Ou et al., USENIX Security 2005) et attack graphs bayésiens (Poolsappasit et al., IEEE TDSC 2012) ; CISA KEV (CC0) ; FIRST EPSS (Jacobs et al., 2021).
3. **Techniques des menaces du nœud**. GDAF favorise (+0,4 au niveau de la famille) les techniques que les menaces du modèle citent déjà pour l'élément ou son flux. 68 % des techniques de tête sont désormais appuyées par une menace (96 % sur On-Prem).
4. **Co-occurrence TIE**. Le choix de la technique de tête tient compte du lift de co-occurrence avec les techniques déjà sur le chemin (CTID Technique Inference Engine, 6 269 rapports, Apache 2.0), d'une pénalité de répétition par famille et d'une pénalité de sur-utilisation à l'échelle du modèle. Cela corrige la perte de diversité de l'étape 3. Source : MITRE CTID, Technique Inference Engine (2024).
5. **Le LLM propose, le moteur valide** (`core/path_step_validator.py`). Pendant le débat Red/Blue, Red peut proposer jusqu'à trois étapes ; chacune n'est gardée que si le saut existe, l'ID est valide et non retiré, la technique est plausible pour l'actif et ses préconditions sont remplies. Les verdicts sont dans le rapport. Sources : Elshazly et al. 2026 (arXiv 2611.24765), Stevanovic & Wachter 2026 (arXiv 2609.15523), PentestGPT v2.
6. **Vote sur plusieurs générations** (`core/threat_vote.py`). `threat_generation.vote_runs: N` lance N générations par composant et ne garde que les menaces trouvées par une majorité stricte. Désactivé par défaut (`vote_runs: 1`). Source : Wang et al., « Self-Consistency » (ICLR 2023).
7. **Export BloodHound OpenGraph** (`generation/opengraph_export.py`). Chaque exécution GDAF écrit `gdaf/opengraph.json`, importable dans BloodHound CE v8+. Sur On-Prem : 35 nœuds, 64 arêtes, les deux points d'étranglement marqués. Pas d'export MAL : il faudrait une spécification de langage complète des actifs SecOpsTM, ce qui est un projet à part. Source : SpecterOps, documentation OpenGraph.

## Ce qui reste à mesurer

- Les étapes 5 et 6 demandent un LLM : `python -m tooling.eval.threat_quality --ai --runs 3` avec `vote_runs: 3`, et un modèle avec débat activé pour compter les étapes proposées, acceptées et refusées.
- EPSS n'est pas dans le fichier livré : FIRST n'est pas joignable depuis l'environnement de construction. `python -m tooling.build_exploit_priors` l'ajoute là où FIRST est joignable.
- `secopstm download-data` remplace `external_data/` en entier et peut supprimer `exploit_priors.json` et `technique_cooccurrence.json` (risque déjà présent pour les autres fichiers livrés). Sans ces fichiers, GDAF retombe sur les règles sans a priori ni co-occurrence.
