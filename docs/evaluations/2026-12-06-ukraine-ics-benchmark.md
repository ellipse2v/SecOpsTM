Benchmark Ukraine 2015 / 2016 / 2022 : ATT&CK for ICS dans SecOpsTM

<!--
Sources :
- MITRE ATT&CK campagnes C0028 (2015 Ukraine Electric Power Attack), C0025 (2016, Industroyer) et C0034 (2022, Industroyer2), https://attack.mitre.org/campaigns/
- INL CyOTE, "Case Study: Ukraine 2015" (30 juin 2022), https://cyote.inl.gov/content/uploads/24/2025/12/CyOTE-Case-Study_Ukraine-2015.pdf
- E-ISAC / SANS ICS, "Analysis of the Cyber Attack on the Ukrainian Power Grid" (18 mars 2016)
- MITRE, "Detection Engineering in ICS. Ukraine 2016 Attack" (2022), https://www.mitre.org/sites/default/files/2022-04/pr-22-0094-detection-engineering-in-industrial-control-systems-ukraine-2016-attack-case-study.pdf
- Bundles STIX ATT&CK Enterprise v17.1 et ATT&CK for ICS v17.1 livrés dans threat_analysis/external_data/
-->

Évaluation du 6 décembre 2026, branche claude/ukraine-ics-benchmark. Sans LLM. Commande : `python -m tooling.eval.ukraine_benchmark` (résultats bruts : `tooling/eval/results/ukraine-ics-baseline.json`).

## Ce qui est mesuré

La vérité terrain de chaque cas est la liste des techniques que MITRE relie à la campagne (relations `uses` dans les bundles STIX v17.1), séparée en ATT&CK Enterprise et ATT&CK for ICS. `tests/test_ukraine_benchmark.py` vérifie que les fichiers `tooling/eval/fixtures/ukraine/*/ground_truth.yaml` correspondent toujours aux bundles.

Les modèles reproduisent les architectures décrites dans les rapports :

- `threatModel_Template/Power_Distribution_Utility` : réseau d'un distributeur (2015) : bureautique, VPN, SCADA/DMS, convertisseurs série-Ethernet, RTU, onduleurs.
- `threatModel_Template/Power_Transmission_Substation` : poste de transport (2016 et 2022) : IEC-104, IEC-61850, OPC DA, IED de protection.

Score : rappel (techniques de la campagne retrouvées dans les menaces ou les chemins d'attaque GDAF), précision (part des techniques prédites qui sont dans la campagne). Les sous-techniques comptent pour leur parent.

## Résultats

| Cas | Enterprise, main | Enterprise, branche | ICS, main | ICS, branche | Précision ICS |
|---|---|---|---|---|---|
| 2015, distributeur (C0028) | 8/17 (47 %) | 8/17 (47 %) | 0/20 | 12/20 (60 %) | 57 % |
| 2016, Industroyer (C0025) | 5/15 (33 %) | 5/15 (33 %) | 0/6 | 5/6 (83 %) | 17 % |
| 2022, Industroyer2 (C0034) | 1/10 (10 %) | 1/10 (10 %) | 0/5 | 3/5 (60 %) | 10 % |

Avant cette branche, SecOpsTM ne connaissait aucune technique ATT&CK for ICS : le rappel ICS était nul par construction.

## Ce qui a changé dans l'outil

- `attack_techniques.json` contient les 83 techniques ATT&CK for ICS (`"matrix": "ics"`), construites par `tooling/build_attack_techniques_cache.py` depuis `ics-attack.json` ; les techniques Enterprise sont inchangées.
- Le validateur d'identifiants accepte les ids ICS ; le mapping STRIDE connaît les tactiques ICS (Evasion, Impair Process Control, Inhibit Response Function).
- Nouveaux types d'actifs OT (rtu, ied, data-historian, engineering-workstation, serial-gateway, ot-jump-host, ups) et protocoles (DNP3, IEC-104, IEC-101, IEC-61850, OPC-DA, série), avec règles de menaces OT.
- GDAF : pour un actif OT, la moitié des techniques candidates d'un saut vient d'ATT&CK for ICS. Les branches alternatives d'un saut (OR dans le .afb) privilégient une autre famille que la technique principale (T1078 → T1190, T1133 au lieu de T1078.001, T1078.003), ce qui a ramené T1133 (VPN) sur le cas 2015.

## Ce qui manque encore

- Enterprise : la découverte et le mouvement latéral internes (T1018, T1570), les outils de l'attaquant (T1105, T1071, T1095), la persistance Windows (T1136, T1543, T1505) et l'effacement (T1485, wiper) ne sortent pas des règles actuelles.
- ICS : sur 2015, les versions ICS des techniques IT (T0822 External Remote Services, T0859 Valid Accounts, T0886 Remote Services, T0846 Remote System Discovery, T0867 Lateral Tool Transfer, T0884/T0885 pour le C2) et l'impact métier T0828 ; sur 2016 T0849 (Masquerading) ; sur 2022 T0894 (System Binary Proxy Execution) et T0895 (Autorun Image). Une table de correspondance Enterprise → ICS (T1133 → T0822, T1078 → T0859, ...) en récupérerait une bonne partie.
- La précision ICS sur 2016 et 2022 est faible : le modèle du poste porte beaucoup de règles OT génériques alors que la campagne n'en utilise que quelques-unes.
