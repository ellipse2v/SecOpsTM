Qualité des menaces et des chemins d'attaque : jeu de référence, étiquetage ATT&CK, CTID, état de l'attaquant

Évaluation du 5 décembre 2026, branche claude/project-thread-mn7645 (partie de d4c1386). Sans LLM : les pistes 2 et 3 (prompt) ne sont pas mesurées ici, voir « Ce qui reste à mesurer ». Les pistes viennent de l'état de l'art du 5 décembre 2026 (section 5 pour les menaces, piste 3 pour les chemins).

## Les outils de mesure

- `python -m tooling.eval.threat_quality` : rappel contre un jeu de référence relu à la main (`tooling/eval/gold/threats.yaml`, 3 modèles), exactitude des techniques, menaces « bogus » (fausses par construction), IDs ATT&CK invalides, part de menaces génériques. `--ai --runs 3` pour la version LLM, avec vote sur plusieurs exécutions comme le recommande CIRCL.
- `python -m tooling.eval.path_quality` : scénarios GDAF par modèle, routes distinctes, part de chemins à un seul saut, diversité des techniques de tête, part des deux plus fréquentes, préconditions non remplies, étapes « enabler ».
- `tests/test_threat_quality_gold.py` garde un plancher de rappel et zéro bogus en CI.

## Résultats sans LLM

### Menaces (jeu de référence)

| Modèle | Menaces | Rappel | Exactitude technique | Bogus | IDs invalides |
|---|---|---|---|---|---|
| Three_Tier_Architecture | 35 | 0,889 | 1,0 | 0 | 0 |
| Advanced_Cloud_WebApp | 38 | 0,889 | 1,0 | 0 | 0 |
| On-Prem_Enterprise_Network | 183 | 0,833 | 0,8 | 0 | 0 |

Manquent encore aux règles : vol de session navigateur, DCSync / golden ticket, phishing comme entrée, BOLA. Ce sont les cas que le LLM doit couvrir, et ceux à suivre quand on lancera `--ai`.

Menaces chaînées (piste 5) : 116 sur les 19 modèles, aucune ne touche une entrée bogus, rappel inchangé. Exemples : identifiants obtenus par Kerberoasting sur le contrôleur de domaine réutilisés vers le Jump Server ; un flux en clair intercepté devient aussi un flux modifiable (T1565.002).

### Chemins d'attaque (18 modèles, smoke test exclu, 846 sauts)

| | Avant piste 5 | Après piste 5 |
|---|---|---|
| Sauts dont la technique de tête n'a pas ses préconditions | 40 % | 0 % |
| Techniques de tête distinctes (moyenne par modèle) | 4,6 | 6,2 |
| Part des deux techniques de tête les plus fréquentes | 77 % | 65 % |
| Étapes enabler ajoutées | 0 | 214 |
| Niveaux de risque | | identiques sur les 18 modèles |

Le 0 % est attendu par construction (le moteur planifie les enablers) : ce qui compte, c'est le 40 % d'avant, qui mesure combien de chemins « utilisaient un compte » sans étape qui l'obtenait. Sur On-Prem, T1003.001 (dump LSASS) passe de 36 à 15 hops en tête : il exige un accès admin, donc GDAF préfère maintenant une technique utilisable tout de suite.

Piste 1 (CTID), mesurée au commit précédent : On-Prem passe de 0 à 5 menaces appuyées sur une CVE ; sur Simple_Monolithic, la tête des chemins passe de T1078 5 / T1190 5 à T1190 9 / T1078 1 (les CVE du BOM sont des failles d'application web exposée).

## Ce qui reste à mesurer

- Pistes 2 et 3 (exemples few-shot, liste fermée ATT&CK) : sans clé LLM ici. À lancer : `python -m tooling.eval.threat_quality --ai --runs 3`, puis comparer rappel, bogus et `dropped_off_list_attack_id` dans le résumé IA.
- Le boost GDAF à partir des attack_ids des menaces du nœud (piste suivante, pas faite).

## Sources

- Mbaka & Tuma, *Usefulness of data flow diagrams and large language models for security threat validation*, ESEM 2024 : https://arxiv.org/html/2408.07537v2 (jeu de référence relu)
- Pourhanifeh, AbdulGhaffar & Matrawy, *Threat Modelling using Domain-Adapted Language Models*, 2026 : https://arxiv.org/html/2605.10808 (taux de sorties invalides)
- Bonhomme & Dulaunoy (CIRCL), *Mapping CVEs to MITRE ATT&CK Techniques*, 2026 : https://arxiv.org/pdf/2607.25572 (chaîne CAPEC bruitée, évaluation sur plusieurs exécutions)
- Høst, Lison & Moonen, *TRIAGE*, 2025 : https://arxiv.org/html/2508.18439 (exemples en contexte)
- MITRE CTID, Mappings Explorer (KEV, ATT&CK 16.1) : https://center-for-threat-informed-defense.github.io/mappings-explorer/ ; données : https://github.com/center-for-threat-informed-defense/mappings-explorer (Apache 2.0)
- Ou, Govindavajhala & Appel, *MulVAL: A Logic-based Network Security Analyzer*, USENIX Security 2005
- Nyberg et al., simulateur MAL, 2026 : https://arxiv.org/abs/2609.16563
- Deng et al., PentestGPT v2, 2026 : https://arxiv.org/abs/2602.17622
- MITRE CTID, Attack Flow v2 (nœuds condition) : https://center-for-threat-informed-defense.github.io/attack-flow/
