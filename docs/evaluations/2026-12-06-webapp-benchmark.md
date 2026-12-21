Benchmark AzureGoat et VulnBank (Adamov et al. 2026) : SecOpsTM contre Microsoft TMT et ThreMoLIA

<!--
Sources :
- Adamov, Fucci, Jedrzejewski, Britto, Saini, "Validating Threat Modeling Results with the Help of Vulnerable Test Applications", arXiv 2605.23695 (22 mai 2026), https://arxiv.org/abs/2605.23695
- INE Labs, AzureGoat, https://github.com/ine-labs/AzureGoat (b970459)
- Commando-X, vuln-bank, https://github.com/Commando-X/vuln-bank (README à 8db8c92, code à c25af71)
- OWASP Top 10:2021, OWASP API Security Top 10 2023, OWASP Top 10 for LLM Applications 2025
-->

Évaluation du 6 décembre 2026, branche claude/azuregoat-vulnbank-benchmark. Sans LLM. Commande : `python -m tooling.eval.webapp_benchmark` (résultats bruts : `tooling/eval/results/webapp-baseline.json`).

## Le protocole du papier et le nôtre

Adamov et al. ont modélisé deux applications volontairement vulnérables avec Microsoft Threat Modeling Tool (MTMT) et avec ThreMoLIA (GPT-5), puis compté les vulnérabilités connues couvertes par au moins une menace. Un expert jugeait la correspondance « sémantique ». Leur classeur n'est pas publié.

- **AzureGoat** : les 7 vulnérabilités de la Table II du papier (identiques au README d'AzureGoat).
- **VulnBank** : le papier en compte 63, mais sa liste n'est pas publiée. Nous prenons les 80 entrées « Implemented Vulnerabilities » du README (inchangées entre le 3 mai 2026, avant le papier, et aujourd'hui). Les pourcentages sont donc comparables, pas les nombres.
- **Correspondance** : écrite dans chaque `ground_truth.yaml` (composants concernés, expressions régulières du concept, identifiants CAPEC précis). Les noms des éléments du modèle sont retirés du texte avant comparaison. Les motifs ont été revus une fois après la première mesure, pour ajouter des synonymes (« non-expiring », « stored in plaintext »). C'est un biais possible, à garder en tête.
- **Modèles** : `threatModel_Template/AzureGoat` (Terraform et organisation du code) et `threatModel_Template/VulnBank` (routes Flask, docker-compose). Ils décrivent l'architecture, sans les listes de vulnérabilités.

## Résultats

| | AzureGoat (7) | VulnBank (80 ; papier : 63) |
|---|---|---|
| MTMT (papier) | 4/7 (57 %) | 35/63 (56 %) |
| ThreMoLIA GPT-5 (papier) | 7/7 (100 %) | 58/63 (92 %) |
| SecOpsTM main, sans LLM | 2/7 (29 %) | 17/80 (21 %) |
| + bibliothèque pytm réactivée | 5/7 (71 %) | 21/80 (26 %) |
| + règles OWASP seules | 7/7 (100 %) | 72/80 (90 %) |
| **Les deux (cette branche)** | **7/7 (100 %)** | **72/80 (90 %)** |

Sur VulnBank par catégorie (cette branche) : authentification 9/9, données 5/6, transactions 6/6, fichiers 7/7, sessions 3/4, client et serveur 4/4, cartes virtuelles 9/11, paiements de factures 9/9, API marchand 7/8, assistant IA 10/10, GraphQL 3/6.

Restent manquées : stockage des mots de passe et des cartes en clair dans la base (2.3, 7.4), jeton dans l'URL (5.4), absence de vérification des transactions (7.9), messages d'erreur détaillés de l'API marchand (9.7), introspection GraphQL, erreurs GraphQL brutes et exposition des requêtes admin (11.1, 11.5, 11.6).

## Ce qui a changé dans l'outil

1. **La bibliothèque de menaces pytm n'était jamais appliquée.** Depuis pytm 1.4, `tm.process()` n'appelle `resolve()` que si sa propre ligne de commande demande `--report`, `--json` ou `--stale_days`. Les 113 menaces de `pytm/threatlib/threats.json` (XSS, injections, CSRF, usurpation...) ne produisaient donc aucun résultat. `ThreatModel.process_threats()` appelle maintenant `resolve()` et garde les résultats des seuls éléments du modèle.
2. **Règles applicatives OWASP** (`threat_analysis/web_app_rules.py`) : sur les composants exposés à Internet qui exécutent du code (web-server, app-server, faas) : injection, XSS, CSRF, IDOR/BOLA, mass assignment, SSRF, sessions et jetons, force brute, mauvaise configuration, logique métier, secrets dans la configuration. S'y ajoutent des règles pour client-browser, file-server (traversée de chemin, téléversement), payment-gateway (rejeu, données de carte, identifiants prévisibles, BOLA) et un nouveau type `llm-app` (OWASP LLM01, 02, 05, 06, 07, 10).
3. La CI `coverage` tourne aussi à chaque push sur main.

## Le prix : plus de menaces, plus génériques

`python -m tooling.eval.threat_quality` sur le jeu de référence :

| Modèle | Menaces avant → après | Rappel avant → après | Part générique avant → après |
|---|---|---|---|
| Three_Tier_Architecture | 34 → 117 | 0,889 → 1,0 | 0,0 → 0,73 |
| Advanced_Cloud_WebApp | 38 → 140 | 0,889 → 0,889 | 0,0 → 0,73 |
| On-Prem_Enterprise_Network | 175 → 576 | 0,917 → 0,917 | 0,34 → 0,78 |

Aucune menace « bogus » et aucune sortie invalide, mais le rapport ressemble davantage à une liste de contrôle, comme celui de MTMT. L'essentiel vient de pytm : par exemple 9 variantes de XSS (« XSS Targeting Error Pages », « XSS Using MIME Type Mismatch »...) sur chaque serveur. Sur ce benchmark, pytm n'apporte qu'une vulnérabilité de plus que les règles OWASP seules (l'injection NoSQL d'AzureGoat). Une suite naturelle serait de regrouper les variantes pytm d'une même famille par élément.
