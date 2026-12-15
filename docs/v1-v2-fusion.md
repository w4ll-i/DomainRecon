# Fusion v1 / v2

Document de travail pour la convergence du moteur historique (`scanner/modules/*.py`)
et du moteur v2 (`modules_v2/*.py`, orchestration `engine/`). La cible est une
sortie unique : une note, un rapport, un graphe.

## 1. Etat actuel

Deux moteurs cohabitent dans la meme distribution.

Le moteur v1 est forme de 84 modules situes dans `scanner/modules/`. Chaque
fichier expose un objet `SPEC = ModuleSpec(...)` consomme par `scanner.engine`.
Les modules v1 sont declenches par listes nommees (`SCAN_PROFILES`) et chaque
module renvoie une liste de `Finding` plus eventuellement des artefacts bruts.

Le moteur v2 est forme de 40 modules repartis sur 9 fichiers dans `modules_v2/`.
Les modules v2 sont enregistres dans `engine.scheduler.DEFAULT_REGISTRY` et
executes par un ordonnanceur a DAG (`engine.scheduler.DagScheduler`). Chaque
module v2 declare ses dependances (`requires`), sa famille de score
(`family`), son niveau de furtivite (`stealth`) et sa fonction asynchrone.

Les deux moteurs ne partagent pas :

- la table de resultats (findings v1 vs observations v2)
- la note finale (grade v1 historique vs grade `engine.scoring.compute_grade`)
- le pipeline de rapport (`exporter.*` vs `engine.report_v2`)
- la vue frontend (page Results v1 vs composant V2Panel)

La bascule 50 / 50 existe deja dans `engine.scoring.blend_with_legacy`, mais
elle ne sert qu'a affichage comparatif. Aucune decision de scoring n'est
reellement prise sur le total blended.

## 2. Objectifs de la fusion

Un seul produit, livre dans la version 1.3, qui offre :

- Une seule note globale, calculee par `blend_with_legacy` puis consolidee en
  grade unique via `engine.scoring.compute_grade`.
- Une seule table de resultats, alimentee par les deux pipelines mais exposee
  sous le modele `Observation` du moteur v2 (plus riche, deja decore de
  `severity`, `confidence`, `evidence`).
- Un seul rapport HTML / Markdown / PDF / JSON, genere par
  `engine.report_v2` enrichi des champs historiques v1.
- Un seul graphe de surface, construit par `engine.bridge.surface_graph` et
  nourri a la fois par les enregistrements DNS v1 et par les constats v2
  (certificats, bannieres, ASN, CVE).

Objectif secondaire : reduire la surface de maintenance. La duplication des
probes (DNS, TLS, HTTP) force deux resolveurs, deux clients HTTP, deux
politiques de retry, deux caches.

## 3. Mapping module v1 vers famille v2

La table ci-dessous rattache chaque module v1 significatif a sa famille v2
(web, tls, dns, network, email, reputation, identity, leaks). Les familles
pondent la note finale selon le bareme fixe par `engine.scoring` : web 20,
tls 18, dns 15, network 12, email 12, reputation 10, identity 8, leaks 5.

### 3.1 Modules a colonne historique (couverts aussi par v2)

| Module v1 | Famille v2 | Equivalent v2 | Statut cible |
|---|---|---|---|
| dns_records.py | dns | dns_authoritative | Fusionner (v2 superset) |
| dns_records_extra.py | dns | dns_authoritative | Fusionner (v2 superset) |
| dnssec_data.py | dns | dns_authoritative | Fusionner (v2 inclut NSEC3) |
| wildcard_dns.py | dns | dns_authoritative | Fusionner |
| doh_comparison.py | dns | dns_authoritative | Conserver (DoH non traite v2) |
| zone_transfer.py | dns | dns_authoritative | Fusionner (AXFR dans v2) |
| tls_certificate.py | tls | tls_quic_lab | Fusionner (JA4 cote v2) |
| tls_deep.py | tls | tls_quic_lab | Fusionner |
| cert_revocation.py | tls | tls_quic_lab | Fusionner |
| hsts_preload.py | tls | tls_quic_lab | Conserver (preload hors v2) |
| security_headers.py | web | web_edge | Fusionner |
| headers_extra.py | web | web_edge | Fusionner |
| csp_grade.py | web | web_edge | Fusionner |
| cors.py | web | web_edge | Fusionner |
| cookie_security.py | web | web_edge | Fusionner |
| http_methods.py | web | web_lab | Fusionner |
| http_versions.py | web | web_lab | Fusionner (QUIC cote tls_quic_lab) |
| email_security.py | email | mail_security | Fusionner (SPF / DMARC) |
| dkim.py | email | mail_security | Fusionner |
| mta_sts.py | email | mail_security | Fusionner |
| smtp_security.py | email | mail_security | Fusionner (SMTP smuggling v2) |
| mail_provider.py | email | mail_security | Fusionner |
| spoofability.py | email | mail_security | Fusionner |
| bimi.py | email | mail_security | Fusionner |
| open_ports.py | network | net_transport | Fusionner |
| network_extended.py | network | net_transport | Fusionner |
| bgp.py | network | cloud_rpki | Fusionner (RPKI cote v2) |
| rdap_ip.py | network | cloud_rpki | Fusionner |

### 3.2 Modules sans equivalent v2 (a conserver tels quels)

| Module v1 | Famille cible | Role |
|---|---|---|
| subdomains.py | identity | Enumeration CT + DNS brute |
| subdomains_passive.py | identity | Sources passives (SecurityTrails, OTX) |
| subdomain_bruteforce.py | identity | Brute force actif |
| subdomain_takeover.py | identity | Detection CNAME orphelin |
| takeover_extended.py | identity | Signatures etendues |
| typosquatting.py | identity | Variantes orthographiques |
| phishing.py | reputation | Reputation phishtank / openphish |
| safebrowsing.py | reputation | Google Safe Browsing |
| dnsbl.py | reputation | Listes de blocage |
| virustotal.py | reputation | Aggregation VT |
| abuseipdb.py | reputation | Reputation IP |
| otx.py | reputation | AlienVault |
| urlscan.py | reputation | Captures urlscan.io |
| emailrep.py | reputation | Reputation adresses mail |
| intelx.py | leaks | Fuites IntelX |
| hibp.py | leaks | Have I Been Pwned |
| leakix.py | leaks | LeakIX |
| paste.py | leaks | Pastes publics |
| github_dork.py | leaks | Dorks GitHub |
| ct_logs.py | identity | Certificate Transparency brut |
| certsh_data.py | identity | crt.sh |
| censys.py | identity | Censys |
| shodan.py | identity | Shodan |
| builtwith.py | web | Technos externes |
| technologies.py | web | Fingerprint techno |
| tech_stack.py | web | Stack applicatif |
| tech_cves.py | web | CVE par techno |
| nuclei.py | web | Templates nuclei |
| waf.py | web | Detection WAF |
| cms_data.py | web | CMS |
| js_dependencies.py | web | SBOM JS |
| js_secrets.py | web | Secrets dans le JS |
| html_intel.py | web | Meta HTML |
| favicon_hash.py | web | Hash Shodan |
| screenshot.py | web | Capture |
| web_files.py | web | Fichiers exposes |
| web_files_extra.py | web | Fichiers exposes etendus |
| sensitive_files.py | web | Fichiers sensibles |
| admin_panels.py | web | Panneaux admin |
| api_endpoints.py | web | Endpoints decouverts |
| dast_data.py | web | DAST externe |
| cloud_storage.py | web | Buckets exposes |
| crypto_audit.py | tls | Audit crypto applicatif |
| banners.py | network | Bannieres TCP |
| origin_ip.py | network | IP d'origine derriere CDN |
| reverse_dns.py | network | PTR |
| geo_data.py | network | Geolocalisation |
| linked_domains.py | identity | Domaines lies |
| whois_data.py | identity | Whois |
| securitytrails.py | identity | Historique DNS |
| pdns_data.py | identity | Passive DNS |
| robtex.py | identity | Robtex |
| wayback_data.py | identity | Wayback Machine |
| redirect_chain.py | web | Chaines de redirection |
| observatory.py | web | Mozilla Observatory |
| dns_rebinding.py | dns | Tests de rebinding |
| v2_postfrontier.py | identity | Pont historique v1 vers v2 |

## 4. Chevauchements detectes

### 4.1 DNS

Le module v1 `dns.py` (24 ko) traite CAA, DMARC, DKIM inline et quelques
signaux reputationnels. Le module v2 `dns_authoritative.py` (1317 lignes) va
plus profond : perturbation 0x20, DNS Cookies, cassage NSEC3 (walk + offline
crack), DANE / TLSA, controle de drapeaux Authoritative et Recursion
Available, verification d'EDNS 0 avec padding.

Convergence : v2 recupere les probes CAA et DMARC inline de v1, v1 est
supprime et seules les sorties CAA / DMARC specifiques (vue applicative) sont
re-exposees via mail_security v2.

### 4.2 TLS

v1 `tls_certificate.py` et `tls_deep.py` (12 ko) couvrent le parsing du
certificat, la chaine, HSTS, HPKP, OCSP. v2 `tls_quic_lab.py` (1313 lignes)
ajoute JA4 / JA4S, detection ROCA, matrice STARTTLS (SMTP, IMAP, POP3, LDAP,
XMPP), tests QUIC retry, bornes de versions.

Convergence : la fonction de parsing du certificat est migree dans v2 (le
seul endroit qui touche OpenSSL). HSTS preload et HPKP restent cote v1 car
non traites par v2. Le bareme TLS consolide passe par
`engine.scoring.score_impact` applique sur la famille `tls`.

### 4.3 Email

v1 `email_security.py` (26 ko) tient SPF, DMARC, DKIM baseline, MX, PTR,
STARTTLS avec rapport RFC 7489. v2 `mail_security.py` (1682 lignes) ajoute
SMTP smuggling (CVE 2023 51764), MTA STS strict, DANE sur MX, verification
RFC 8461, politique TLS Reporting (RFC 8460), DKIM selectors multiples.

Convergence : SPF, DMARC, DKIM baseline sont deplaces dans v2. Le bareme
email est reconsolide. Les constats restent sous `Observation`.

## 5. Strategie proposee

### 5.1 Version 1.2

- Reecrire `engine.scoring.blend_with_legacy` pour cesser le 50 / 50 aveugle.
  Chaque constat v1 est converti en `Observation` et classe dans sa famille.
  Un seul `compute_grade` est execute sur l'union des deux sources.
- Introduire `scanner.compat.FindingAdapter` qui transforme un `Finding` v1
  en `Observation` v2 (severity map 1 : 1, evidence serialisee en JSON).
- Marquer les modules v1 duplicatas comme `legacy = True` dans leur
  `ModuleSpec`. Le selecteur de profil peut les ignorer selon un flag.

### 5.2 Version 1.3

- Supprimer les modules v1 dont la couverture est strictement incluse dans
  v2 : `dns_records_extra`, `dnssec_data`, `wildcard_dns`, `zone_transfer`,
  `tls_certificate`, `tls_deep`, `cert_revocation`, `security_headers`,
  `headers_extra`, `csp_grade`, `cors`, `cookie_security`, `http_methods`,
  `http_versions`, `email_security`, `dkim`, `mta_sts`, `smtp_security`,
  `mail_provider`, `spoofability`, `bimi`, `open_ports`,
  `network_extended`, `bgp`, `rdap_ip`.
- Les constats de ces modules sont deja projetes dans la table unifiee grace
  a l'adapter v1.2 ; aucune donnee n'est perdue pour les scans historiques.

### 5.4 Version 1.4

- Rapport unique. Le format v2-html devient le format html. Les clefs
  `--format v2-html`, `v2-md`, `v2-pdf`, `v2-json` sont depreciees et
  continuent de fonctionner comme alias.
- Le sommaire du rapport integre les familles v2 et les sections historiques
  (reputation, leaks, identity) sans doublon.

### 5.5 Version 1.5

- Page Results frontend unifiee. Le composant `V2Panel` est fusionne avec
  `ResultsPage`. Les onglets famille (web, tls, dns, network, email,
  reputation, identity, leaks) remplacent la separation v1 / v2.
- Les filtres de severity et de confidence sont ceux du modele v2.
- Le graphe de surface est unique, source `engine.bridge.surface_graph`.

## 6. Impact migration pour les utilisateurs

- Les scans sauvegardes avant 1.2 restent lisibles. Le lecteur de bundle
  `.drb` detecte la version et applique l'adapter v1 vers v2 a la volee.
- Les notes v1 et v2 sont affichees cote a cote pendant la 1.2. En 1.3 la
  note v1 n'apparait plus dans l'interface mais reste calculable pour la
  retro compatibilite CLI (`export --legacy-score`).
- Les scripts automatises doivent passer de `scan` a `scan-v2` d'ici la 1.3,
  puis a `scan` tout court en 1.4 (meme comportement, nom unifie).
- La CLI `update` ne change pas de contrat (`UpdateManifest` reste signe
  Ed25519, sha256 et size_bytes toujours exiges).

## 7. Risques et contre-mesures

### 7.1 Double resolveur DNS

v1 utilise `dnspython` standard, v2 utilise `engine.core.resolver` avec
cache LRU et timeout adaptatif. Risque : perturbation 0x20 echouee cote v1
cassant un test v2 en flight.

Contre-mesure : rendre `engine.core.resolver` seul resolveur du processus
des la 1.2 (patch sur l'import `dnspython` dans scanner/modules/*).

### 7.2 Double client HTTP

v1 utilise `httpx` synchrone, v2 utilise `engine.core.http` asynchrone avec
pooling. Risque : empreinte TLS incoherente entre probes.

Contre-mesure : exposer un wrapper synchrone au dessus de `engine.core.http`
et migrer les 18 modules v1 web vers ce wrapper en 1.2.

### 7.3 Duplication de probes

Un meme flux (JARM, JA3, JA4) peut etre teste par deux modules differents.
Risque : trafic double vers la cible, non-respect du niveau de furtivete.

Contre-mesure : table de probes idempotents dans `engine.core.probes`
indexee par (host, port, probe-id). Toute reemission dans la meme fenetre
scan est bloquee.

### 7.4 Divergence de severity

v1 utilise `low | medium | high | critical`. v2 utilise les memes niveaux
plus `info`. Risque : constat v1 marque `low` qui aurait du etre `info`.

Contre-mesure : table de correspondance dans `FindingAdapter` avec
regles de retrogradation documentees.

### 7.5 Scoring parasitaire

Si 25 modules v1 nourrissent la famille `web`, cette famille domine le
grade. Risque : la note tourne autour de la seule famille historique.

Contre-mesure : le `score_impact` v2 est calcule par famille normalisee.
Les constats agreges ne depassent pas 100 % par famille avant ponderation.

## 8. Checklist 1.2

Tests a ecrire :

- `tests/test_blend_with_legacy.py` : union de familles, grade unique.
- `tests/test_finding_adapter.py` : mapping severity, evidence,
  conservation du module source.
- `tests/test_resolver_single.py` : garantir qu'aucun module n'importe
  `dns.resolver` en direct.

Flags a retirer :

- `--legacy-blend` (devient le defaut), `--v2-only` et `--v1-only` fusionnes derriere `--profile legacy|lab|full`.

APIs a deprecier (restent 2 versions) :

- `scanner.engine.run_scan(..., legacy_score=True)`.
- `exporter.render_html(..., mode="v1")`.
- Formats CLI `v2-html`, `v2-md`, `v2-pdf`, `v2-json`.

Configuration cible dans `config/scanner.yaml` apres 1.2 :

```yaml
scoring:
  mode: blended
  legacy_weight: 0.5
  families:
    web: 20
    tls: 18
    dns: 15
    network: 12
    email: 12
    reputation: 10
    identity: 8
    leaks: 5
resolver:
  single_resolver: true
http:
  shared_client: true
probes:
  dedupe_window_seconds: 60
```

Metadonnee publiee dans l'UpdateManifest apres la 1.2 :

```json
{
  "version": "1.2.0",
  "schema": 2,
  "sha256": "<64 hex>",
  "size_bytes": 0,
  "signature": "<base64 ed25519>",
  "legacy_adapter": true
}
```

## 9. Jalons

- 1.2 : adapter actif, scoring unifie, dedup des probes.
- 1.3 : suppression des 25 modules v1 redondants, lecteur retro compatible.
- 1.4 : rapport unique.
- 1.5 : page frontend unique, graphe unique.

A partir de la 1.5 il n'y a plus de v1 et plus de v2 dans le vocabulaire du
projet : il y a DomainRecon et ses huit familles.
