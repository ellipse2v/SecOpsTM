Systèmes spatiaux : le benchmark SpaceSec 2026, la vue SPARTA et deux cas jamais vus

<!--
Sources :
- Park et al., « Towards automated threat modeling for space systems via SPARTA matrix », SpaceSec 2026 (NDSS), https://www.ndss-symposium.org/wp-content/uploads/spacesec26-67.pdf : tableaux I et II (vérité terrain Viasat et DEF CON 30), scores de rappel ATT&CK de SecOpsTM et de l'outil de l'article
- E. Ear et al., « Characterizing Cyber Attacks against Space Infrastructures with Missing Data », arXiv 2512.02414, attaque n° 79 (ROSAT 1998), figures 4 et 5
- Aerospace Corporation, analyse SPARTA du piratage d'OPS-SAT au CYSAT 2023
- SPARTA v4.0.1, https://sparta.aerospace.org
-->

Évaluation du 12 décembre 2026, sans LLM, sur main après les PR 107 et 109. Commande : `python -m tooling.eval.spacesec_benchmark` (résultats bruts : `tooling/eval/results/spacesec26-held-out-2026-12-12.json` ; mesure avant la vue SPARTA : `spacesec26-baseline-2026-12-05.json`).

## Le benchmark

L'article SpaceSec 2026 de Park et al. compare un gabarit SPARTA pour Microsoft Threat Modeling Tool à SecOpsTM sur deux incidents dont il publie la vérité terrain : le sabotage des modems Viasat KA-SAT (2022) et la manipulation de mémoire d'un satellite à DEF CON 30. Il ne mesure que le rappel ATT&CK : SecOpsTM y obtenait 26 % (Viasat) et 66 % (DEF CON 30), contre 100 % pour l'outil des auteurs.

Le harnais `tooling/eval/spacesec_benchmark.py` rejoue ces cas sur les gabarits `Satellite_Broadband_Network` et `Spacecraft_Flight_Software`, et mesure aussi la précision et le rappel SPARTA. Chaque cas est un fichier `tooling/eval/fixtures/spacesec26/<cas>/ground_truth.yaml`.

- **ATT&CK** : techniques des menaces STRIDE (ce que `--stdout` imprime) et des chemins d'attaque GDAF. Une sous-technique compte pour sa famille.
- **SPARTA** : techniques SPARTA des chemins GDAF. Les identifiants d'impact obsolètes en v4 (IMP-0001 à IMP-0006) comptent comme trouvés si une technique d'impact actuelle est trouvée.
- **Précision (borne basse)** : une technique prédite absente de la vérité terrain peut rester une menace valable pour l'architecture.

## Deux cas tenus à l'écart (held out)

ROSAT 1998 (intrusion au Goddard Space Flight Center) et OPS-SAT au CYSAT 2023 (prise de contrôle de la charge utile expérimentale) servent à vérifier que les règles se généralisent. Leurs modèles (`ROSAT_Ground_Intrusion`, `OPS_SAT_Hosted_Payload`) ont été écrits à partir de l'architecture seule, leur vérité terrain figée avant le premier lancement (`held_out: true`), et aucune règle ne doit être écrite en les regardant. Un test fige leurs planchers.

## Résultats

| Cas | ATT&CK | SPARTA avant PR 107 | SPARTA après PR 107 |
|---|---|---|---|
| Viasat KA-SAT | 27/27 (100 %), précision 39 % | 1/8 (12 %), précision 17 % | **8/8 (100 %)**, précision 53 % |
| DEF CON 30 | non publié | 2/11 (18 %), précision 22 % | **11/11 (100 %)**, précision 38 % |
| ROSAT 1998 (jamais vu) | 7/9 (78 %), précision 13 % | n/a | 2/4 (50 %), précision 8 % |
| OPS-SAT CYSAT 2023 (jamais vu) | non publié | n/a | 1/6 (17 %), précision 4 % |

Le rappel ATT&CK de Viasat est passé de 41 % à 100 % avec les lots de règles du 10 décembre (PR 101). Le rappel SPARTA vient de la vue SPARTA des chemins GDAF (PR 107, décrite dans [gdaf.md](../gdaf.md#sparta-view-of-space-attack-paths)) : table de correspondance ATT&CK → SPARTA relue à la main, effet d'impact SPARTA v4 et règles de contexte sur l'architecture.

## Lecture

- Sur les deux cas de l'article, SecOpsTM trouve désormais toute la vérité terrain ATT&CK et SPARTA. Ces cas ont servi à écrire les règles : ce score dit ce que l'outil sait faire sur ce qu'il connaît.
- Sur les cas jamais vus, le rappel tombe à 78 % (ATT&CK, ROSAT), 50 % et 17 % (SPARTA). C'est l'ordre de grandeur à attendre sur un système spatial nouveau. OPS-SAT manque surtout les étapes propres à une charge utile hébergée (exploitation de la charge, chaîne logicielle du programme d'expérimentation, persistance) ; ROSAT manque la reconnaissance de l'organisation (T1590) et la manipulation de comptes (T1098).
- La précision reste basse partout : les chemins GDAF proposent plus de techniques qu'un incident n'en a utilisé.

## Reproduire

```bash
python -m tooling.eval.spacesec_benchmark
python -m tooling.eval.spacesec_benchmark --out tooling/eval/results/spacesec26-<date>.json
python -m tooling.eval.spacesec_benchmark --ai     # menaces STRIDE avec le LLM configuré
pytest tests/test_spacesec_benchmark.py tests/test_sparta_crosswalk.py
```
