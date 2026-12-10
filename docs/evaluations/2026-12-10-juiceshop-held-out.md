OWASP Juice Shop : ce que SecOpsTM trouvait sur une application jamais vue, puis les familles ajoutées

<!--
Sources :
- OWASP Juice Shop v20.5.0 (licence MIT), https://github.com/juice-shop/juice-shop : server.ts, package.json, Dockerfile, config/default.yml (modèle) et data/static/challenges.yml (vérité terrain)
- B. Kimminich, « Pwning OWASP Juice Shop », https://pwning.owasp-juice.shop
- Pour la comparaison : docs/evaluations/2026-12-06-webapp-benchmark.md (AzureGoat, VulnBank, Adamov et al., arXiv 2605.23695)
-->

Évaluation du 10 décembre 2026, sans LLM, sur main c0cc44a. Commande : `python -m tooling.eval.webapp_benchmark` (résultats bruts : `tooling/eval/results/webapp-baseline.json`).

## Pourquoi ce cas

AzureGoat et VulnBank sont des cas d'entraînement : les règles OWASP de `threat_analysis/web_app_rules.py` ont été écrites en regardant leurs listes de vulnérabilités, et les motifs de VulnBank ont été retouchés une fois après la première mesure. Leur score (100 % et 90 %) dit ce que l'outil sait faire sur ce qu'il connaît, pas ce qu'il fera sur un système nouveau.

OWASP Juice Shop est le système volontairement vulnérable le plus documenté : 118 défis publiés avec leur catégorie, leur description et un lien de remédiation. Aucune règle n'a été écrite pour lui. Son score donne donc l'ordre de grandeur à attendre de SecOpsTM sur un modèle inconnu.

## Protocole

- **Modèle** : `threatModel_Template/OWASP_Juice_Shop` (12 composants, 19 flux, BOM avec les versions de package.json), écrit à partir des routes, des dépendances et du Dockerfile, sans la liste des défis. Limite : l'auteur du modèle avait lu cette liste ; le modèle décrit des faits d'architecture (JWT en local storage, ordres B2B évalués dans un bac à sable vm, fichiers servis sous /ftp), pas des failles.
- **Vérité terrain** : `tooling/eval/fixtures/web_apps/juiceshop/ground_truth.yaml`. 106 défis sur 118 ; les 12 écartés sont des fonctions ou des énigmes que nul modèle d'architecture ne peut trouver (tableau des scores caché, politique de confidentialité, œufs de Pâques, stéganographie...). La liste et la raison sont en tête du fichier.
- **Appariement** : la même règle que les deux autres cas (composant + expression régulière ou CAPEC précis), avec le vocabulaire de VulnBank. Les motifs ont été figés avant la première mesure (sha256 `065edcd1…`) et n'ont pas été modifiés après.
- **Précision (borne basse)** : part des menaces qui couvrent au moins une vulnérabilité connue. Nouvelle mesure, calculée pour les trois cas. C'est une borne basse : une menace hors liste n'est pas forcément fausse.

## Résultats

| | AzureGoat (connu) | VulnBank (connu) | **Juice Shop (jamais vu)** |
|---|---|---|---|
| Vulnérabilités | 7 | 80 | 106 |
| Rappel, appariement automatique | 7/7 (100 %) | 72/80 (90 %) | **78/106 (74 %)** |
| Rappel après relecture stricte | non relu | non relu | **60/106 (57 %)** |
| Menaces produites | 56 | 88 | 114 |
| Menaces qui couvrent une vulnérabilité | 9 (16 %) | 38 (43 %) | **27 (24 %)** |
| Microsoft TMT (Adamov et al.) | 4/7 (57 %) | 35/63 (56 %) | non publié |

Sur un cas jamais vu, le rappel automatique baisse de 16 points par rapport à VulnBank, et la part de menaces utiles est presque divisée par deux.

Par catégorie Juice Shop (automatique) : injection 14/14, XSS 8/8, validation des entrées 11/11, anti-automatisation 4/4, contrôle d'accès 10/12, données sensibles 12/16, authentification 7/10, mauvaise configuration 4/5, observabilité 3/4, composants vulnérables 4/9, divers 1/2, cryptographie 0/4, désérialisation 0/3, redirections 0/2, XXE 0/2.

## Relecture stricte (18 correspondances refusées)

L'appariement automatique accepte une menace dès qu'un mot-clé apparaît. Relues une par une, 18 correspondances ne décrivent pas la faille :

- **Fichiers exposés** (accessLog, directoryListing, forgottenDevBackup, forgottenBackup, misplacedSignatureFile, web3Sandbox, deprecatedInterface) : couverts par la menace générique « mauvaise configuration : mode debug, fichiers de configuration exposés ». Elle ne parle ni de listage de répertoire, ni de sauvegardes, ni de journaux servis.
- **JWT** (jwtForged, jwtUnsigned, iacLeakedKey) : la menace « secret de signature faible » ne couvre ni `alg: none`, ni la confusion RSA/HMAC, ni une clé fuitée dans des fichiers d'infrastructure.
- **Web3** (web3Wallet, nftMint) : couverts par « logique métier, requêtes concurrentes » du serveur ; la faille est dans le contrat intelligent, que le modèle ne décrit pas comme composant.
- **Divers** : geoStalkingMeta (le mot « metadata » vient de la menace SSRF sur le service de métadonnées cloud), retrieveBlueprint (« données en clair entre le serveur et le disque »), loginRapper et loginSupport (force brute, alors que le mot de passe vient d'une chanson publique ou d'un fichier KeePass dans /ftp), extraLanguage (force brute de connexion, pas de fichiers), aiDebugging (injection de prompt, alors que c'est une fonction de débogage ouverte aux non-admins).

## Ce que SecOpsTM ne voit pas du tout

Aucune menace produite pour Juice Shop ne couvre ces familles : XXE et bombes XML/YAML/ZIP, exécution de code dans un bac à sable (`vm`, `eval`), redirections ouvertes, point /metrics exposé, listage de répertoires et fichiers de sauvegarde, faiblesses cryptographiques (hash, codes de réduction, hashids), TOTP et passkeys, OAuth, contrats intelligents, CORS/JSONP, secrets écrits en dur dans le code client, composants vulnérables quand la BOM n'a pas de CVE, typosquatting et chaîne d'approvisionnement.

Sur un modèle inconnu, ce sont les familles à vérifier à la main (ou à confier au LLM).

## Bruit

Sur 114 menaces, 28 sont des interceptions « homme du milieu » et leurs versions chaînées, dont 13 sur des flux qui ne quittent pas le conteneur (serveur vers SQLite, vers MarsDB, vers le disque), et 7 sont la même « évasion de conteneur » répétée sur chaque composant du même conteneur. Ces deux familles font près de la moitié des 87 menaces qui ne couvrent rien.

## Ce qu'on en retient pour un modèle inconnu

1. Sans LLM, compter sur environ trois quarts des failles d'une application web (un peu plus de la moitié en lecture stricte), et sur une menace utile sur quatre.
2. Les familles classiques OWASP (injection, XSS, contrôle d'accès, validation, anti-automatisation) se généralisent bien : ce sont des règles par type de composant, pas par application.
3. Sur les 28 failles manquées, 26 relèvent des familles absentes ci-dessus ; les 2 autres (section admin, modification de produit) sont du contrôle d'accès au niveau fonction, que les règles devraient couvrir. L'écart avec VulnBank vient donc surtout des familles absentes, pas d'un surapprentissage des motifs.

## Après mesure : les familles ajoutées (même jour)

À la demande de Sylvain, les écarts ont ensuite été comblés. Juice Shop devient donc un cas d'entraînement, comme AzureGoat et VulnBank (`held_out: false`) ; les chiffres « jamais vu » ci-dessus restent la mesure de référence pour un modèle inconnu.

**Règles ajoutées** (`threat_analysis/web_app_rules.py`). Chaque famille ne se déclenche que si la description du composant dit que la fonction existe (nouvelle condition `mentions`, une expression régulière sur le nom et la description) : pas de menace XXE sur un modèle sans XML.

- Sur web-server, app-server, faas et api-gateway exposés, selon la description : XXE (XML), analyse d'archives et de YAML (bombes, zip slip), injection de code et évasion de bac à sable (eval, vm, moteurs de gabarits), redirection ouverte, points /metrics, fichiers exposés (listage de répertoires, sauvegardes, journaux, clés, IaC), inventaire d'API (versions et interfaces anciennes), codes falsifiables (coupons, hashids), TOTP, passkeys, OAuth, falsification de JWT (alg none, confusion RSA/HMAC), récupération de compte par question secrète, contrats intelligents et portefeuilles.
- Sur toute application web exposée (liste OWASP, sauf les mandataires inverses et répartiteurs) : contrôle d'accès au niveau fonction (API5), composants vulnérables et chaîne d'approvisionnement (A06, A08), politique cross-origin permissive (CORS, JSONP, CSP).
- Navigateur : secrets livrés dans le code client. Base de données dont la description cite des mots de passe : stockage en clair ou hash rapide. LLM : la fuite du prompt système cite aussi la sortie de débogage.

**Bruit retiré** : les flux de protocole File, In-process, IPC ou loopback ne reçoivent plus de menace « homme du milieu » (13 menaces en moins sur Juice Shop).

**Résultats** (sans LLM) :

| | Jamais vu | Après les règles |
|---|---|---|
| Juice Shop, rappel automatique | 78/106 (74 %) | 106/106 (100 %) |
| Juice Shop, relecture stricte | 60/106 (57 %) | 105/106 (99 %) |
| Juice Shop, menaces utiles | 27/114 (24 %) | 45/114 (39 %) |
| VulnBank | 72/80, 43 % utiles | 72/80, 46 % utiles (94 menaces) |
| AzureGoat | 7/7, 16 % utiles | 7/7, 14 % utiles (63 menaces) |

En relecture stricte, seule loginRapper reste mal couverte (mot de passe tiré d'une chanson publique : aucune menace ne parle de mots de passe trouvés en ligne).

**Effet sur les autres modèles** : sur les 30 modèles à la racine de `threatModel_Template`, seuls changent les modèles qui ont une application web exposée : +3 menaces (les trois items OWASP génériques) et parfois +1 (secrets côté navigateur, JWT). Jeu de référence `tooling.eval.threat_quality` : rappel inchangé (Three_Tier 0,889, Advanced_Cloud 0,889, On-Prem 0,917), aucune menace « bogus ».

## Suites possibles

- Mesure avec LLM sur le NAS : `python -m tooling.eval.webapp_benchmark --cases juiceshop --ai`.
- Second cas jamais vu dans un autre domaine (TARA conduite autonome de Woo & Lee, VehicleSec 2026) pour vérifier que la conclusion vaut hors web.
- Juice Shop n'étant plus jamais vu, il faut un nouveau cas web jamais vu pour mesurer ces règles (crAPI, DVWA), avec le même protocole : motifs figés avant la première mesure.
