# Journal des modifications

Toutes les modifications notables de DomainRecon sont consignées ici. Le format suit
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le projet respecte le
[versionnage sémantique](https://semver.org/lang/fr/).

## [Non publié]

## [1.1.0] - 2026-10-27

Moteur post-frontière v2 : audit DAG déterministe à plafond de furtivité réglable.

### Ajouté

- Moteur v2 (`domainrecon/engine/`) : socle StealthLevel F0 à F5, Evidence et Finding bilingues,
  AIMDController adaptatif, FingerprintStore JA4/JA4S/HASSH, SurfaceGraph avec entropie de Shannon
  et chasse par rapport information, calibrage réseau local (baseline), DAGScheduler Kahn avec
  dépendances inter-modules et estimation de budget.
- 40 modules de spec consolidés en 32 sondes réelles sur 9 fichiers (`domainrecon/modules_v2/`) :
  empreinte pile TCP + IP ID + stateless scans + horloge, amplification UDP 5 protocoles,
  traceroute Paris, PMTUD middlebox, laboratoire TLS ClientHello avec forge GREASE et fragmentation,
  JA4/JA4S, détecteur ROCA, sentinelle downgrade TLS 1.3, matrice STARTTLS 6 ports,
  QUIC Version Negotiation, audit DNS wire 0x20 avec EDNS0 Cookies et NSID, cassage NSEC3 hors ligne,
  chaîne DNSSEC DS/DNSKEY, snoop résolveur ouvert, SVCB/HTTPS avec ECH, laboratoire web (HTTP desync
  par timing, h2/h3 + h2c, différentiel vhost et chemin, cache deception, bisect de limitation),
  profilage WAF 10 vendors, pivot favicon MurmurHash3, audit CSP/COOP/COEP/CHIPS/SRI, SMTP smuggling
  CVE-2023-51764, SPF/DKIM/DMARC profond, MTA-STS/DANE/TLS-RPT, règles de corrélation R1-R6 sur
  SurfaceGraph, pivot d'entropie Shannon, classification CIDR cloud et validation ROA/RPKI,
  détection cold-start et bufferbloat, typosquats TR39 + homoglyphes IDN, DNS multi-vantage.
- Scoring v2 (`engine/scoring.py`) : grade A à F sur seuils 90/75/60/40/0, pondération par famille
  web 20 / tls 18 / dns 15 / network 12 / email 12 / reputation 10 / identity 8 / leaks 5,
  redistribution proportionnelle des familles non mesurées, blend pondéré avec le score legacy.
- Laboratoire déterministe (`engine/lab.py`) : FixtureStore disque, MockedTransport prefix-32,
  RecordingTransport auto-id, replay_scan 100 % hors ligne, fixture_fingerprint SHA256 stable.
- Pont scanner v1 ↔ moteur v2 (`engine/bridge.py` et `scanner/modules/v2_postfrontier.py`) :
  conversion ScanContext, mapping V2 → familles scanner, résolveur de plafond via variable
  d'environnement `DOMAINRECON_V2_STEALTH`, ModuleSpec auto-découvert en vague 3.
- Deux sous-commandes CLI : `domainrecon scan-v2 <domaine> --stealth F0..F5 [--dry-run]` et
  `domainrecon lab-v2 record|replay|fingerprint --fixture-dir <dossier>`.
- Suite de tests pytest (`tests/test_v2_*.py`) : 34 cas hors ligne, aucun appel réseau.

- Systeme d'auto-update (`domainrecon/updater/`) : paquet `manifest.py` (UpdateManifest,
  `fetch_manifest`, `compare_versions`, `is_update_available`), `downloader.py` (telechargement
  streaming avec verification SHA256 obligatoire), `applier.py` (`plan_apply`, `write_windows_swap_script`
  pour le swap atomique Windows via script batch detache, `apply_update`, `rollback` conservant la
  version precedente dans un backup).
- Nouvelle commande CLI `domainrecon update [--check|--apply|--rollback|--channel {stable,beta}|--yes]`.
- Nouveau router API `/api/update/check`, `/api/update/apply`, `/api/update/rollback`
  (branche dans `api/app.py`).
- Rapport v2 bilingue (FR/EN) : nouveaux formats CLI `v2-html`, `v2-md`, `v2-pdf`, `v2-json`
  (`domainrecon export <scan_id> --format v2-html`). Payload v2 consomme les Finding et le scoring
  (`reports/v2_payload.py`), rendus par `reports/v2_html.py`, `reports/v2_markdown.py`
  (GitHub Flavored Markdown), `reports/v2_pdf.py` (Playwright Chromium). Chaque constat liste
  severite, score impact, titre bilingue, explication, etapes, extrait de configuration et lien
  vers la documentation officielle. Table par famille coloree, badge grade A-F avec couleur.
- Persistance du scoring v2 en base : 3 nouvelles colonnes `v2_score` (dict scoring complet),
  `v2_findings` (liste des Finding serialises), `v2_stealth` (plafond de furtivite) ajoutees a la
  table `scans`. Migration automatique au demarrage via `ensure_v2_columns(engine)`. Le payload
  d'un scan expose maintenant un bloc `v2` compose par Pydantic (`ScanResponse`), null quand le
  scan v2 n a pas tourne. Commande `domainrecon history --with-v2` filtre les scans portant un
  resultat v2.
- Interface React v2 : nouveau composant `StealthLevelSelect` (groupe radio segmente F0-F5 avec
  descriptions bilingues) ajoute au formulaire de scan derriere un volet avance ; nouveau panneau
  `V2Panel` sur la page resultat (badge note global, grille par famille, table des constats triee
  par severite, modal de remediation) ; nouveau composant `SurfaceGraph` (Cytoscape, graphe de
  surface avec noeuds colores par type) ; 20 nouvelles cles i18n sous le namespace `scanV2`.

### Corrigé

- Le plafond de furtivité choisi dans l'interface est transmis au moteur v2 (`stealth` de `POST /api/scans`) ;
  il était ignoré et le scan tournait toujours au défaut.
- `domainrecon update` fonctionne : `--check`, `--apply` et `--rollback` appelaient des fonctions inexistantes.
- La mise à jour est réservée au portable en un seul fichier ; depuis les sources, elle visait le dossier du projet.
- Le manifeste de mise à jour est lu sur les releases GitHub : l'adresse prévue n'était pas un domaine enregistré.
- Surveillance : un arrêt pendant la réservation d'une échéance ne fait plus sauter le passage prévu.
- Dépendances de l'interface : correctifs de sécurité (cross-spawn, react-router, undici, minimatch, vitest).

### Modifié

- `DEFAULT_REGISTRY` du moteur v2 aligné sur les 40 module_ids exacts de la spec,
  avec `callable_name` pointant vers les sondes réelles de `modules_v2/*.py`.

## [1.0.0] - 2026-10-16

Première version publique.

### Ajouté

- Application de bureau pour Windows et Linux : fenêtre native (WebView2, WebKitGTK), repli dans le
  navigateur, mode serveur seul.
- 84 modules de scan en 8 familles (Web, TLS, E-mail, DNS et sous-domaines, Réseau, Identité, Réputation,
  Fuites de données), répartis en catégories passif, actif, clé d'API et sensible.
- Profils rapide, complet et personnalisé ; autorisation de tester la cible exigée, côté serveur, pour les
  modules actifs et sensibles.
- Note de sécurité de A à F et score sur 100, calculés sur les seuls critères mesurés, avec couverture du
  barème, pénalités pour les services sensibles exposés et plafond en cas de faille critique.
- Volet « Comprendre et corriger » pour chaque constat : explication, étapes, extrait de configuration et
  documentation officielle, en français et en anglais.
- Résultat en direct, page par famille avec un onglet par module, carte réseau, carte géographique hors
  ligne, capture d'écran, notes et tags.
- Tableau de bord, historique, timeline d'un domaine, comparaison de deux scans, lot de domaines.
- Surveillance planifiée avec règles d'alerte et canaux : centre de notifications, bureau, Discord, Slack,
  Teams, webhook JSON, e-mail SMTP ; tâche système (Planificateur de tâches Windows, minuteur systemd).
- Exports PDF, HTML, Markdown, CSV, JSON, SARIF et JUnit.
- Ligne de commande : `scan`, `batch`, `history`, `export`, `modules`, `import`, `monitor`, avec
  `--fail-under` pour l'intégration continue.
- Clés d'API chiffrées au repos, avec test de chaque clé depuis les Réglages ; proxy sortant.
- Interface en français et en anglais, visite guidée, aide, FAQ et glossaire intégrés.
- Import d'une ancienne base DomainRecon, sauvegarde de la base, désinstallation complète depuis les Réglages.
- API locale documentée, avec suivi des scans en direct (Server-Sent Events).
- Protections : écoute locale par défaut, contrôle de l'en-tête `Host`, jeton d'accès facultatif, refus des
  cibles non publiques (anti-SSRF), politique de sécurité du contenu stricte.
- Livrables : installeur Windows, portable Windows en un seul fichier, portable Windows zip, paquet `.deb`
  pour Ubuntu 22.04+ et Debian 12+, avec empreintes `SHA256SUMS` et attestations de provenance.

[Non publié]: https://github.com/w4ll-i/DomainRecon/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/w4ll-i/DomainRecon/releases/tag/v1.1.0
[1.0.0]: https://github.com/w4ll-i/DomainRecon/releases/tag/v1.0.0
