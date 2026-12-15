# Guide utilisateur DomainRecon v2

Guide complet du moteur v2. Francais en premiere lecture, anglais abrege a la fin. Sommaire : 1. Introduction - 2. Installation - 3. Scan v2 - 4. Laboratoire - 5. Rapports - 6. Interface web - 7. Scoring - 8. Auto-update - 9. Manifeste - 10. Depannage - 11. English short version.

---

## 1. Introduction

DomainRecon v2 est une refonte complete du moteur de collecte. La v1 reposait sur une boucle sequentielle d'une poignee de collecteurs isoles. La v2 consolide 40 modules repartis en 9 familles (web, tls, dns, network, email, reputation, identity, leaks, lab) et introduit quatre apports structurants.

**Ce que la v2 apporte**

| Axe | v1 | v2 |
|-----|----|----|
| Modules | 8 collecteurs | 40 modules consolides |
| Furtivite | aucun plafond | niveaux F0 a F5 avec plafond par module |
| Scoring | score libre 0 a 100 | grade A-F pondere par famille |
| Replay | non | laboratoire deterministe (record + replay) |
| Rapports | HTML simple | HTML, Markdown, PDF, JSON v2 |
| Remediation | texte libre | fiches bilingues par constat |

Le moteur reste pur Python 3.10+ avec stdlib et la dependance `cryptography` deja presente dans le projet. Les binaires externes (nmap, masscan, chromium) sont optionnels et detectes au demarrage ; en leur absence, les modules concernes basculent sur un fallback userland ou se desactivent proprement.

**Determinisme**. Un scan rejoue a partir d'un enregistrement laboratoire produit le meme fingerprint SHA256. Cela permet de valider une correction sans recontacter la cible et de rejouer un dossier en demonstration.

**Plafond de furtivite**. Chaque module declare son profil minimal (F0 passif a F5 intrusif). Le scheduler refuse de lancer un module au-dessus du plafond demande. Les niveaux F3 et plus exigent la mention explicite `--authorized` pour attester de l'accord ecrit du proprietaire.

---

## 2. Installation

Trois livrables Windows et un paquet Linux. Choisir selon le poste et la politique d'exploitation.

### 2.1 Windows

| Livrable | Fichier | Usage |
|----------|---------|-------|
| Installeur | `DomainRecon-Setup-x64.exe` | Installation classique dans `Program Files`, raccourci menu Demarrer |
| Portable | `DomainRecon-Portable-x64.exe` | Executable autonome, aucune ecriture systeme |
| Archive | `DomainRecon-Portable-x64.zip` | Decompression manuelle, deploiement reseau |

Lancement :

```powershell
# Installeur
Start-Process .\DomainRecon-Setup-x64.exe

# Portable
.\DomainRecon-Portable-x64.exe scan-v2 example.com --stealth F1

# Archive
Expand-Archive DomainRecon-Portable-x64.zip -DestinationPath C:\Tools\DomainRecon
C:\Tools\DomainRecon\domainrecon.exe --version
```

### 2.2 Linux

```bash
sudo dpkg -i domainrecon_2.0.0_amd64.deb
sudo apt install -f   # resout les dependances au besoin
domainrecon --version
```

Le paquet installe la commande `domainrecon` dans `/usr/bin`, les ressources dans `/usr/share/domainrecon` et une unite systemd optionnelle pour l'API web.

---

## 3. Scan v2 pas a pas

La sous-commande `scan-v2` remplace l'ancien `scan`. L'ancien reste disponible pour la compatibilite.

### 3.1 Dry-run : voir le budget sans emettre un paquet

```bash
domainrecon scan-v2 example.com --dry-run
```

Sortie type :

```
Target        : example.com
Stealth       : F1 (safe)
Authorized    : no
Modules eligi : 18 / 40
Est. duration : 42 s
Est. requests : 126 HTTP, 24 DNS, 0 TLS actif
Blocked modules :
  - port.masscan     (requires F3+)
  - web.active_fuzz  (requires F2+ and authorized)
```

Le dry-run n'ouvre aucune socket et n'emet aucune requete. Il sert a verifier le plan avant un scan sur une cible sensible.

### 3.2 Niveaux de furtivite

Tableau des plafonds et de ce que chaque niveau debloque.

| Niveau | Posture | Debloque | Exemples de modules |
|--------|---------|----------|---------------------|
| F0 | Observateur pur, aucune connexion vers la cible | OSINT public | `web.wayback`, `dns.passive`, `leaks.hibp`, `reputation.virustotal` |
| F1 | Safe, trafic standard indiscernable d'un navigateur | HTTP GET racine, DNS resolveur local | `web.homepage`, `dns.resolve`, `tls.handshake`, `email.spf_dmarc` |
| F2 | Light, enumeration douce | sous-domaines CT, headers etendus, favicon hash | `dns.ct_logs`, `web.headers`, `identity.favicon`, `web.robots` |
| F3 | Active, requiert `--authorized` | fuzz dirs, nmap top 100, cert chain active | `web.dir_fuzz`, `port.nmap_top`, `tls.chain_fetch` |
| F4 | Deep, trafic plus bruyant | nmap full, SMB probe, SMTP VRFY | `port.nmap_full`, `network.smb`, `email.smtp_probe` |
| F5 | Intrusif, exploration maximale | masscan /24, scripts NSE large | `port.masscan`, `network.nse_broad` |

Un module ne tourne jamais au-dessus du plafond demande. Un module F3 est silencieusement ignore si l'operateur demande F1.

### 3.3 Autorisation ecrite

```bash
domainrecon scan-v2 example.com --stealth F3 --authorized
```

Le drapeau `--authorized` est obligatoire des F3. Il atteste que l'operateur dispose d'une autorisation ecrite du proprietaire du domaine. Sans ce drapeau, les modules F3+ sont bloques et le scan ne demarre pas si aucun module compatible ne reste.

### 3.4 Formats de sortie

```bash
# Texte lisible
domainrecon scan-v2 example.com --format text

# JSON structure, pipeable
domainrecon scan-v2 example.com --format json | jq '.summary.grade'
```

Exemple de sortie texte abregee :

```
Scan ID       : 2026-10-28_14-12-03_example.com
Grade         : B (score 78)
Modules run   : 18
Findings      : 7 (0 critical, 2 high, 3 medium, 2 low)

Family breakdown
  web          -8   (hsts missing, csp report-only)
  tls          -4   (chain contains sha1 intermediate)
  dns          -3   (dnssec partial)
  email        -5   (dmarc policy=none)
  reputation    0
  identity     -2   (favicon leak)
  leaks         0
  network       0
```

### 3.5 Options utiles

| Option | Effet |
|--------|-------|
| `--only web,tls` | Limite aux familles listees |
| `--skip port,network` | Exclut certaines familles |
| `--timeout 90` | Timeout global en secondes |
| `--out ./reports` | Dossier de sortie (defaut: `./out`) |
| `--tag prod,external` | Etiquettes ajoutees au scan pour filtrage ulterieur |
| `--profile cfg/profile.yml` | Charge un profil YAML (modules, timeouts, user-agent) |

---

## 4. Mode laboratoire (replay offline)

Le laboratoire permet d'enregistrer un scan reel une fois, puis de le rejouer autant que necessaire sans emettre un seul paquet. C'est le mode conseille pour :

- demontrer un rapport sans retoucher la cible,
- valider une correction du moteur en garantissant le meme input,
- entrainer un operateur sans consommer de budget furtivite.

### 4.1 Enregistrer

```bash
domainrecon lab-v2 record example.com --stealth F2 --out lab/example-20261028.recon
```

Un enregistrement est un conteneur `.recon` (zip gzip) qui contient :

- `manifest.json` (cible, horodatage, stealth, modules)
- `transcript/` (reponses brutes HTTP, DNS, TLS, scans ports)
- `fingerprint.txt` (SHA256 du transcript trie)

### 4.2 Rejouer

```bash
domainrecon lab-v2 replay lab/example-20261028.recon --format text
```

Le replay reconstruit le contexte reseau depuis le transcript. Aucun socket n'est ouvert. La sortie est strictement identique au scan live d'origine.

### 4.3 Verifier le determinisme

```bash
domainrecon lab-v2 fingerprint lab/example-20261028.recon
# Fingerprint: 7f3a9c... (SHA256)

domainrecon lab-v2 replay lab/example-20261028.recon --fingerprint-check
# OK: replay fingerprint matches recorded fingerprint
```

En cas de divergence, le code sort en 2 et liste les cles de transcript modifiees. C'est le signal qu'une regression de parseur ou de scoring est entree dans le moteur.

### 4.4 Partager un enregistrement

Un `.recon` est portable. Il peut etre joint a un ticket pour qu'un collegue rejoue exactement le meme scan sur sa machine, sans acces reseau a la cible.

---

## 5. Rapports v2

Un scan termine est exporte dans quatre formats.

```bash
domainrecon export <scan_id> --format v2-html
domainrecon export <scan_id> --format v2-md
domainrecon export <scan_id> --format v2-pdf
domainrecon export <scan_id> --format v2-json
```

### 5.1 Champs principaux (JSON v2)

| Champ | Description |
|-------|-------------|
| `scan_id` | Identifiant unique du scan |
| `target` | Domaine ou IP cible |
| `started_at` / `finished_at` | ISO 8601 UTC |
| `stealth` | Niveau applique (F0..F5) |
| `authorized` | Booleen, drapeau `--authorized` |
| `grade` | Note A, B, C, D ou F |
| `score` | Entier 0..100 |
| `per_family` | Objet famille -> `{weight, impact, score}` |
| `findings` | Liste des constats (voir ci-dessous) |
| `modules_run` | Liste des modules executes |
| `modules_blocked` | Modules bloques et motif |
| `fingerprint` | SHA256 du transcript |

### 5.2 Champ `findings`

```json
{
  "id": "web.hsts.missing",
  "family": "web",
  "severity": "medium",
  "score_impact": 4,
  "title_fr": "En-tete HSTS absent",
  "title_en": "Missing HSTS header",
  "evidence": {
    "url": "https://example.com/",
    "headers": {"strict-transport-security": null}
  },
  "remediation": {
    "fr": "Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "en": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"
  },
  "refs": ["https://developer.mozilla.org/.../Strict-Transport-Security"]
}
```

### 5.3 Rapport HTML v2

Le HTML v2 est autonome (CSS inlined, pas de CDN) et contient :

- bandeau grade avec jauge circulaire,
- grille des familles avec impact et poids,
- table triable des constats,
- modal remediation par constat (fr + en),
- graphe de surface Cytoscape (sous-domaines, dependances HTTP, enregistrements MX).

Le rapport est imprimable en PDF via le navigateur. L'export `v2-pdf` utilise la meme feuille de style et produit un PDF multi-pages pagine, sans dependre d'un chromium installe (fallback `weasyprint` embarque).

---

## 6. Interface web v2

L'API web expose les scans v2 sur `/api/v2/`. L'interface integree, servie sur le meme port, propose un formulaire de scan et une page resultat.

### 6.1 Formulaire scan

Champ cible (domaine ou IP). Volet **Avance** replie par defaut : selecteur de furtivite (F0..F5) avec description de chaque niveau, case `authorized` requise si le selecteur passe a F3+ (le bouton reste grise sinon), liste des familles a inclure (toutes cochees par defaut), zone etiquettes. Bouton **Lancer le scan** : l'API renvoie un `scan_id` et la page bascule sur un flux SSE qui affiche l'avancement module par module.

### 6.2 Page resultat

Entete : grade (lettre + couleur), score, cible, horodatage, stealth, nombre de modules. **Grille famille** : une tuile par famille avec impact, score, poids ; clic : filtre la table. **Table des constats** : triable par severite, famille, impact, barre de recherche, chaque ligne ouvre une modale. **Modale remediation** : titre fr/en, evidence (JSON pretty), remediation fr + en cote a cote, references cliquables. **Graphe de surface** : rendu Cytoscape, noeuds = sous-domaines + IP + MX + CDN, aretes = relations constatees (CNAME, A, MX, HTTP redirect), glisser-deposer, zoom molette, export PNG.

### 6.3 Routes API utiles

| Methode | Chemin | Role |
|---------|--------|------|
| POST | `/api/v2/scans` | Lance un scan, retourne `scan_id` |
| GET | `/api/v2/scans/{id}` | Statut et resume |
| GET | `/api/v2/scans/{id}/stream` | Flux SSE d'avancement |
| GET | `/api/v2/scans/{id}/report?format=html` | Rapport |
| GET | `/api/v2/scans/{id}/findings` | Liste JSON des constats |

---

## 7. Scoring A-F pondere

### 7.1 Formule

```
score = 100 - somme( impact_pondere(constat) pour tous les constats )
score = clip(score, 0, 100)
grade = seuil(score)
```

Chaque constat porte un `score_impact` entier positif. L'impact est multiplie par le poids de la famille, puis divise par 100 pour revenir sur l'echelle 0..100.

```
impact_pondere = score_impact * poids_famille / 100
```

### 7.2 Seuils grade

| Grade | Score minimal |
|-------|---------------|
| A | 90 |
| B | 75 |
| C | 60 |
| D | 40 |
| F | 0 |

### 7.3 Poids par famille

| Famille | Poids | Portee |
|---------|-------|--------|
| web | 20 | Headers, CSP, cookies, exposition applicative |
| tls | 18 | Chaine certificat, protocoles, suites, OCSP |
| dns | 15 | DNSSEC, enregistrements, CAA, zone transfer |
| network | 12 | Ports ouverts, services exposes, SMB, NSE |
| email | 12 | SPF, DKIM, DMARC, MTA-STS, TLS-RPT |
| reputation | 10 | VirusTotal, listes DNSBL, abuse feeds |
| identity | 8 | Favicon, logos, titre, metadonnees |
| leaks | 5 | HIBP, pastes, dumps publics |

Somme des poids : 100.

### 7.4 Blend v1

Pour les operateurs qui conservent des scans v1, le moteur applique le meme bareme sur les constats v1 convertis. Score v1 et score v2 sur la meme cible sont donc directement comparables.

---

## 8. Systeme d'auto-update

Le moteur se met a jour via la sous-commande `update`.

### 8.1 Commandes CLI

```bash
# Verifier la presence d'une version plus recente
domainrecon update --check

# Appliquer la mise a jour
domainrecon update --apply

# Revenir a la version precedente
domainrecon update --rollback

# Changer de canal
domainrecon update --channel stable
domainrecon update --channel beta
```

Sortie type de `--check` :

```
Current version : 2.0.0
Latest (stable) : 2.1.0
Release date    : 2026-10-24
Size            : 42.1 MB
SHA256          : 7f3a9c...
Signature       : present (Ed25519)
Changelog       : https://.../releases/2.1.0
Run: domainrecon update --apply
```

### 8.2 Routes API

| Methode | Chemin | Role |
|---------|--------|------|
| GET | `/api/update/check` | Retourne le manifeste courant et l'etat |
| POST | `/api/update/apply` | Lance le telechargement et le swap |
| POST | `/api/update/rollback` | Restaure le backup precedent |

### 8.3 Verification et swap

- Le binaire telecharge est verifie par SHA256 avant toute action.
- Si une signature Ed25519 est presente, elle est verifiee contre la cle publique embarquee dans l'application.
- Un echec de verification annule la mise a jour et conserve l'ancienne version intacte.
- Sous Windows, le swap est atomique via un script batch (`updater.bat`) genere a la volee : il attend la sortie du processus, deplace l'ancien binaire dans `backup/`, copie le nouveau, puis relance.
- Sous Linux, le swap utilise `rename(2)` qui est atomique sur le meme systeme de fichiers.
- Le dernier backup est conserve dans `backup/` et sert au rollback. Les anciens backups sont purges au-dela de trois versions.

### 8.4 Canaux

- `stable` : versions publiees et validees, defaut.
- `beta` : versions candidates, mises a jour plus frequentes. Les enregistrements laboratoire d'une beta peuvent avoir un fingerprint different d'une stable precedente ; c'est attendu.

---

## 9. Format du manifeste d'update

Le manifeste est servi en JSON a une URL fixe par canal.

```json
{
  "channel": "stable",
  "version": "2.1.0",
  "released_at": "2026-10-24T09:00:00Z",
  "min_prev_version": "2.0.0",
  "artifacts": [
    {
      "platform": "windows-x64",
      "kind": "portable",
      "url": "https://.../DomainRecon-Portable-x64-2.1.0.exe",
      "size_bytes": 44138496,
      "sha256": "7f3a9c2b1e8f...a01",
      "signature": "base64:MEUCIQD..."
    },
    {
      "platform": "linux-amd64",
      "kind": "deb",
      "url": "https://.../domainrecon_2.1.0_amd64.deb",
      "size_bytes": 39112233,
      "sha256": "a1b2c3d4...88f",
      "signature": "base64:MEUCIQB..."
    }
  ],
  "notes_url": "https://.../releases/2.1.0",
  "mandatory": false
}
```

Champs :

- `channel` : `stable` ou `beta`.
- `version` : SemVer.
- `min_prev_version` : version minimale admise pour la mise a jour differentielle.
- `artifacts[].sha256` : empreinte obligatoire, verifiee apres telechargement.
- `artifacts[].signature` : signature Ed25519 base64 du binaire, optionnelle mais verifiee si presente.
- `mandatory` : si `true`, le CLI refuse de scanner tant que la mise a jour n'est pas appliquee.

---

## 10. Depannage

### 10.1 Raw socket indisponible

Les modules reseau bas niveau (masscan, SYN scan natif) requierent un privilege eleve. Sous Windows, lancer la console en administrateur ; si Winsock refuse les raw sockets, le moteur bascule sur un scan TCP connect userland (plus lent, moins furtif) avec le message `raw socket unavailable, using userland TCP connect fallback`. Sous Linux, utiliser `sudo setcap cap_net_raw,cap_net_admin=eip $(which domainrecon)` pour eviter de lancer en root.

### 10.2 Chromium out of sync

Les modules qui prennent des captures web utilisent un Chromium headless. En cas d'incompatibilite : `domainrecon update --component chromium`. En l'absence de Chromium, `web.screenshot` et `identity.visual` sont desactives sans bloquer le scan.

### 10.3 Scans offline

Pour un poste sans acces reseau, utiliser exclusivement `lab-v2 replay`. Un enregistrement `.recon` suffit a produire tous les rapports (`export --format v2-*`). Le fingerprint check garantit que le replay est identique a l'original.

### 10.4 Modules bloques inattendus

Lancer `domainrecon scan-v2 <cible> --dry-run` pour voir la liste des modules bloques et leur motif (plafond furtivite, `--authorized` manquant, dependance externe absente).

### 10.5 Signature Ed25519 invalide

Verifier l'horloge systeme, supprimer `cache/update/` et relancer `update --check`. Si l'echec persiste, le binaire telecharge a ete altere : ne pas appliquer, remonter l'incident.

---

## 11. English short version

### 11.1 What v2 brings

v2 consolidates 40 modules across 9 families, adds an F0..F5 stealth ceiling, a weighted A-F grading system and a deterministic lab mode (record + replay). Legacy v1 scans are rescored with the same weights so results stay comparable. Runtime is pure Python 3.10+, stdlib plus `cryptography`. External binaries (nmap, masscan, chromium) are optional.

### 11.2 Running a v2 scan

```bash
# Dry run, no packets emitted
domainrecon scan-v2 example.com --dry-run

# Safe scan (F1)
domainrecon scan-v2 example.com --stealth F1

# Active scan (F3), authorization required
domainrecon scan-v2 example.com --stealth F3 --authorized

# JSON output
domainrecon scan-v2 example.com --format json | jq '.summary.grade'
```

Stealth ceiling in short:

| Level | Posture | Unlocks |
|-------|---------|---------|
| F0 | passive OSINT only | public sources |
| F1 | safe, browser-like | HTTP GET, DNS resolve, TLS handshake |
| F2 | light enumeration | CT logs, headers, favicon |
| F3 | active, needs `--authorized` | dir fuzz, nmap top ports |
| F4 | deep | nmap full, SMB, SMTP probe |
| F5 | intrusive | masscan, broad NSE scripts |

Export: `domainrecon export <id> --format v2-html|v2-json`. Lab: `lab-v2 record` then `lab-v2 replay --fingerprint-check`. Updates: `update --check|--apply|--rollback`, SHA256 mandatory, Ed25519 verified when present, atomic swap on both platforms.
