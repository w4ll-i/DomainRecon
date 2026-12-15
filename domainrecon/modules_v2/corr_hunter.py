"""Famille 7.X : chasse aux correlations sur le graphe de surface.

Deux sondes pures in-memory, sans IO reseau.
- probe_surface_graph_rules : regles d'inference R1..R6 sur SurfaceGraph.
- probe_uncertainty_hunter  : suggere la prochaine sonde a lancer selon
  le gain d'information attendu (Shannon).

Les deux sondes consomment les donnees produites par les modules precedents
(context.graph, context.findings). Fail-closed, deterministe, stdlib-only.
"""
from __future__ import annotations

import math
import time
from collections.abc import Iterable
from typing import Any

from domainrecon.engine.core import (
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    SurfaceGraph,
)

# ---------------------------------------------------------------------------
# Constantes du module
# ---------------------------------------------------------------------------

_MODULE_ID = "corr_hunter"

# Bareme d'impact par severite (reutilise pour les regles qui n'overriden pas).
_SEVERITY_SCORE: dict[str, int] = {
    "INFO": 0,
    "LOW": -1,
    "MEDIUM": -3,
    "HIGH": -5,
    "CRITICAL": -10,
}

# Fournisseurs connus de prise de controle de sous-domaine (R1).
# Chaque motif est un suffixe FQDN mappe vers son fournisseur lisible.
_TAKEOVER_PATTERNS: dict[str, str] = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "azurewebsites.net": "Azure Web Apps",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "cloudapp.net": "Azure Cloud App",
    "s3.amazonaws.com": "AWS S3",
    "pantheonsite.io": "Pantheon",
    "trafficmanager.net": "Azure Traffic Manager",
    "wpengine.com": "WP Engine",
    "readthedocs.io": "Read the Docs",
    "netlify.app": "Netlify",
    "fly.dev": "Fly.io",
    "bitbucket.io": "Bitbucket Pages",
}

# Seuil d'entropie residuelle au-dela duquel une sonde additionnelle vaut la peine.
_ENTROPY_THRESHOLD_BITS = 0.25

# Fenetre maximale (ppm) pour regrouper des IP par derive d'horloge (R5).
_CLOCK_SKEW_WINDOW_PPM = 2.0


# ---------------------------------------------------------------------------
# Helpers de fabrication d'Evidence, Finding et Remediation
# ---------------------------------------------------------------------------

def _blank_evidence(
    kind: EvidenceKind,
    confidence: float,
    metadata: dict[str, Any],
) -> Evidence:
    """Fabrique une Evidence sans RTT ni octets bruts (regle d'inference pure)."""
    return Evidence(
        kind=kind,
        confidence=confidence,
        timestamp_ns=time.time_ns(),
        rtt_ms=0.0,
        raw_truncated=b"",
        samples=[],
        metadata=dict(metadata),
    )


def _remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    config_snippet: str = "",
    doc_url: str = "",
) -> RemediationSpec:
    """Compacte la fabrication d'un RemediationSpec bilingue."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=config_snippet,
        doc_url=doc_url,
    )


def _finding(
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    evidence: Evidence,
    remediation: RemediationSpec,
    score_override: int | None = None,
) -> Finding:
    """Fabrique un Finding dans le module corr_hunter."""
    score = (
        _SEVERITY_SCORE.get(severity, 0)
        if score_override is None
        else int(score_override)
    )
    return Finding(
        module_id=_MODULE_ID,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=score,
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# Helpers de traversee du graphe
# ---------------------------------------------------------------------------

def _candidate_names(node_id: str, attrs: dict[str, Any]) -> set[str]:
    """Retourne l'ensemble des noms FQDN normalises associes a un noeud.

    Couvre les cles usuelles (fqdn, host, name, domain, target) et replie
    la casse plus le point final.
    """
    names: set[str] = set()
    if isinstance(node_id, str) and node_id:
        names.add(node_id.lower().rstrip("."))
    for key in ("fqdn", "host", "name", "domain", "target", "exchange"):
        value = attrs.get(key)
        if isinstance(value, str) and value:
            names.add(value.lower().rstrip("."))
    return names


def _parents_of(
    graph: SurfaceGraph,
    node_id: str,
) -> list[tuple[str, dict[str, Any]]]:
    """Retourne la liste (parent_id, parent_attrs) qui pointent vers node_id."""
    parents: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    for src, _rel, dst in graph.edges:
        if dst != node_id or src in seen:
            continue
        attrs = graph.nodes.get(src)
        if attrs is None:
            continue
        parents.append((src, dict(attrs)))
        seen.add(src)
    return parents


def _attr_bool(attrs: dict[str, Any], *keys: str) -> bool:
    """Lit un booleen eventuellement imbrique dans attrs['metadata']."""
    for key in keys:
        if key in attrs:
            if bool(attrs.get(key)):
                return True
    meta = attrs.get("metadata")
    if isinstance(meta, dict):
        for key in keys:
            if bool(meta.get(key)):
                return True
    return False


def _attr_str(attrs: dict[str, Any], *keys: str) -> str:
    """Lit la premiere valeur str non vide parmi keys, y compris dans metadata."""
    for key in keys:
        value = attrs.get(key)
        if isinstance(value, str) and value:
            return value
    meta = attrs.get("metadata")
    if isinstance(meta, dict):
        for key in keys:
            value = meta.get(key)
            if isinstance(value, str) and value:
                return value
    return ""


# ---------------------------------------------------------------------------
# R1 : Prise de controle de sous-domaine via CNAME dangling
# ---------------------------------------------------------------------------

def _r1_takeover(graph: SurfaceGraph) -> Iterable[Finding]:
    """Repere les CNAME vers un fournisseur connu sans A/AAAA correspondant."""
    resolved_hosts: set[str] = set()
    for nid, attrs in graph.nodes.items():
        kind = attrs.get("kind")
        if kind in ("A_record", "AAAA_record"):
            resolved_hosts |= _candidate_names(nid, attrs)

    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "cname_target":
            continue
        own_names = _candidate_names(nid, attrs)
        if not own_names:
            continue
        if own_names & resolved_hosts:
            # Un A/AAAA actif couvre le nom : plus de dangling.
            continue

        matched_provider: str | None = None
        matched_pattern: str | None = None
        for name in own_names:
            for pattern, provider in _TAKEOVER_PATTERNS.items():
                if name == pattern or name.endswith("." + pattern):
                    matched_provider = provider
                    matched_pattern = pattern
                    break
            if matched_provider is not None:
                break
        if matched_provider is None:
            continue

        target_fqdn = sorted(own_names)[0]
        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.85,
            metadata={
                "rule": "R1",
                "target": target_fqdn,
                "provider": matched_provider,
                "pattern": matched_pattern,
                "node_id": nid,
            },
        )
        yield _finding(
            finding_id=f"takeover_candidate::{nid}",
            severity="CRITICAL",
            title_fr=f"Prise de controle potentielle via {matched_provider}",
            title_en=f"Potential subdomain takeover ({matched_provider})",
            evidence=evidence,
            remediation=_remediation(
                fr_expl=(
                    "Le CNAME pointe vers une cible fournisseur sans enregistrement"
                    " A/AAAA actif : la ressource peut etre reclamee par un tiers."
                ),
                en_expl=(
                    "The CNAME points to a provider target without an active"
                    " A/AAAA record: a third party could claim the asset."
                ),
                fr_steps=(
                    "Supprimer le CNAME dangling ou re-reclamer la ressource chez le fournisseur."
                ),
                en_steps=(
                    "Remove the dangling CNAME or reclaim the asset at the provider."
                ),
                doc_url="https://owasp.org/www-community/attacks/Subdomain_Takeover",
            ),
        )


# ---------------------------------------------------------------------------
# R2 : Contournement d'origine derriere un CDN
# ---------------------------------------------------------------------------

def _r2_origin_bypass(graph: SurfaceGraph) -> Iterable[Finding]:
    """Detecte une IP d'origine joignable en direct alors qu'un CDN protege le parent."""
    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "origin_ip":
            continue
        direct_200 = _attr_bool(attrs, "direct_200")
        if not direct_200:
            continue

        parents = _parents_of(graph, nid)
        cdn_vendor: str | None = None
        parent_domain: str | None = None
        for pid, pattrs in parents:
            vendor = pattrs.get("cdn_vendor")
            if isinstance(vendor, str) and vendor:
                cdn_vendor = vendor
                parent_domain = pid
                break
            meta = pattrs.get("metadata")
            if isinstance(meta, dict):
                vendor_meta = meta.get("cdn_vendor")
                if isinstance(vendor_meta, str) and vendor_meta:
                    cdn_vendor = vendor_meta
                    parent_domain = pid
                    break
        if cdn_vendor is None or parent_domain is None:
            continue

        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.9,
            metadata={
                "rule": "R2",
                "origin_ip": nid,
                "cdn_vendor": cdn_vendor,
                "parent_domain": parent_domain,
            },
        )
        yield _finding(
            finding_id=f"origin_bypass::{nid}",
            severity="HIGH",
            title_fr="Origine joignable derriere le CDN",
            title_en="Origin reachable behind CDN",
            evidence=evidence,
            remediation=_remediation(
                fr_expl=(
                    "L'IP d'origine repond en direct, court-circuitant la protection"
                    " du CDN (WAF, bot management, cache)."
                ),
                en_expl=(
                    "The origin IP answers directly, bypassing the CDN edge"
                    " (WAF, bot management, caching)."
                ),
                fr_steps=(
                    "Restreindre le pare-feu de l'origine aux plages IP du CDN"
                    " et activer un en-tete partage edge-origine."
                ),
                en_steps=(
                    "Restrict origin firewall to CDN IP ranges and enable"
                    " a shared edge-to-origin auth header."
                ),
                doc_url="",
            ),
        )


# ---------------------------------------------------------------------------
# R3 : Chaine DNSSEC incompatible entre DS parent et DNSKEY enfant
# ---------------------------------------------------------------------------

def _r3_dnssec_chain(graph: SurfaceGraph) -> Iterable[Finding]:
    """Repere les zones enfants publiant un DS parent sans DNSKEY correspondant."""
    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "zone":
            continue
        ds_records = attrs.get("ds_records")
        if not isinstance(ds_records, (list, tuple)) or not ds_records:
            continue

        for src, rel, dst in graph.edges:
            if src != nid or rel != "delegates_to":
                continue
            child_attrs = graph.nodes.get(dst)
            if not isinstance(child_attrs, dict):
                continue
            matches = child_attrs.get("dnskey_matches_ds")
            dnskey = child_attrs.get("dnskey_records")
            dnskey_count = len(dnskey) if isinstance(dnskey, (list, tuple)) else 0
            if matches is True:
                continue
            if matches is False or dnskey_count == 0:
                evidence = _blank_evidence(
                    kind=EvidenceKind.INFERRED,
                    confidence=0.9,
                    metadata={
                        "rule": "R3",
                        "parent_zone": nid,
                        "child_zone": dst,
                        "ds_count": len(ds_records),
                        "dnskey_count": dnskey_count,
                        "dnskey_matches_ds": matches,
                    },
                )
                yield _finding(
                    finding_id=f"dnssec_chain_broken::{dst}",
                    severity="HIGH",
                    title_fr="Chaine DNSSEC rompue (DS parent sans DNSKEY correspondant)",
                    title_en="Broken DNSSEC chain (parent DS without matching DNSKEY)",
                    evidence=evidence,
                    remediation=_remediation(
                        fr_expl=(
                            "Le parent publie un DS mais la zone enfant n'expose pas"
                            " de DNSKEY compatible : la validation DNSSEC echoue."
                        ),
                        en_expl=(
                            "Parent publishes DS but child zone has no matching"
                            " DNSKEY: DNSSEC validation fails downstream."
                        ),
                        fr_steps=(
                            "Republier le DNSKEY correspondant ou faire retirer le DS parent."
                        ),
                        en_steps=(
                            "Re-publish the matching DNSKEY or request DS retraction upstream."
                        ),
                        doc_url="https://datatracker.ietf.org/doc/html/rfc4035",
                    ),
                    score_override=-6,
                )


# ---------------------------------------------------------------------------
# R4 : MX dangling, risque de spoofing mail
# ---------------------------------------------------------------------------

def _r4_dangling_mx(graph: SurfaceGraph) -> Iterable[Finding]:
    """Repere les MX dont l'hote cible ne resout plus en A/AAAA."""
    resolved_hosts: set[str] = set()
    for nid, attrs in graph.nodes.items():
        kind = attrs.get("kind")
        if kind in ("A_record", "AAAA_record"):
            resolved_hosts |= _candidate_names(nid, attrs)

    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "mx_record":
            continue
        target_raw = _attr_str(attrs, "target", "exchange", "host")
        if not target_raw:
            continue
        target_norm = target_raw.lower().rstrip(".")
        if not target_norm:
            continue
        if {target_norm} & resolved_hosts:
            continue

        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.8,
            metadata={
                "rule": "R4",
                "mx_target": target_norm,
                "node_id": nid,
            },
        )
        yield _finding(
            finding_id=f"dangling_mx::{nid}",
            severity="HIGH",
            title_fr="MX dangling, risque de spoofing mail",
            title_en="Dangling MX, mail spoofing risk",
            evidence=evidence,
            remediation=_remediation(
                fr_expl=(
                    "Le MX pointe vers un hote qui ne resout plus en A ni AAAA :"
                    " un attaquant peut capter le relais et usurper l'emetteur."
                ),
                en_expl=(
                    "The MX points to a host that no longer resolves in A/AAAA:"
                    " an attacker can take over the relay and spoof the sender."
                ),
                fr_steps=(
                    "Retirer ou corriger l'enregistrement MX puis publier SPF/DKIM/DMARC stricts."
                ),
                en_steps=(
                    "Remove or fix the MX record and publish strict SPF/DKIM/DMARC."
                ),
                doc_url="https://datatracker.ietf.org/doc/html/rfc7489",
            ),
            score_override=-4,
        )


# ---------------------------------------------------------------------------
# R5 : Hote physique partage via clock skew et Server header
# ---------------------------------------------------------------------------

def _r5_shared_infra(graph: SurfaceGraph) -> Iterable[Finding]:
    """Groupe les target_ip qui partagent la derive d'horloge et le Server header."""
    rows: list[tuple[float, str, str]] = []
    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "target_ip":
            continue
        skew = attrs.get("clock_skew_ppm")
        if isinstance(skew, bool) or not isinstance(skew, (int, float)):
            continue
        server = _attr_str(attrs, "http_server", "server_header")
        if not server:
            continue
        rows.append((float(skew), server, nid))

    by_server: dict[str, list[tuple[float, str]]] = {}
    for skew, server, nid in rows:
        by_server.setdefault(server, []).append((skew, nid))

    def _emit(cluster: list[tuple[float, str]], server: str) -> Finding:
        ips = sorted(nid for _, nid in cluster)
        skews = [s for s, _ in cluster]
        center = sum(skews) / len(skews)
        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.6,
            metadata={
                "rule": "R5",
                "cluster_size": len(cluster),
                "ips": ips,
                "server_header": server,
                "clock_skew_center_ppm": center,
                "clock_skew_min_ppm": min(skews),
                "clock_skew_max_ppm": max(skews),
            },
        )
        return _finding(
            finding_id=f"shared_host::{server}::{ips[0]}",
            severity="INFO",
            title_fr="Candidat hote physique partage",
            title_en="Shared physical host candidate",
            evidence=evidence,
            remediation=_remediation(
                fr_expl=(
                    "Plusieurs IP presentent la meme derive d'horloge et le meme"
                    " Server header : fort indice de co-location materielle."
                ),
                en_expl=(
                    "Several IPs show the same clock skew and Server banner:"
                    " strong hint of physical co-location."
                ),
                fr_steps=(
                    "Explorer les correlations de latence et de certificats pour"
                    " confirmer la co-location puis pivoter sur l'infrastructure."
                ),
                en_steps=(
                    "Explore latency and certificate correlations to confirm"
                    " co-location, then pivot on the shared infrastructure."
                ),
                doc_url="",
            ),
            score_override=0,
        )

    for server, items in sorted(by_server.items()):
        items.sort(key=lambda t: (t[0], t[1]))
        cluster: list[tuple[float, str]] = []
        for skew, nid in items:
            if not cluster:
                cluster = [(skew, nid)]
                continue
            if skew - cluster[0][0] <= _CLOCK_SKEW_WINDOW_PPM:
                cluster.append((skew, nid))
            else:
                if len(cluster) >= 2:
                    yield _emit(cluster, server)
                cluster = [(skew, nid)]
        if len(cluster) >= 2:
            yield _emit(cluster, server)


# ---------------------------------------------------------------------------
# R6 : SNI qui diverge du SAN du certificat servi
# ---------------------------------------------------------------------------

def _r6_sni_san(graph: SurfaceGraph) -> Iterable[Finding]:
    """Compare sni et cert_san_match sur les tls_endpoint."""
    for nid, attrs in graph.nodes.items():
        if attrs.get("kind") != "tls_endpoint":
            continue
        sni = attrs.get("sni")
        san_match = attrs.get("cert_san_match")
        if san_match is None:
            # Pas d'info sur l'alignement : rien a affirmer.
            continue
        if sni == san_match:
            continue

        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.8,
            metadata={
                "rule": "R6",
                "sni": sni,
                "cert_san_match": san_match,
                "node_id": nid,
            },
        )
        yield _finding(
            finding_id=f"sni_san_mismatch::{nid}",
            severity="MEDIUM",
            title_fr="SNI differe du SAN du certificat",
            title_en="SNI differs from certificate SAN",
            evidence=evidence,
            remediation=_remediation(
                fr_expl=(
                    "Le SNI envoye par le client ne figure dans aucun SAN du"
                    " certificat servi : routage mal cale ou configuration residuelle."
                ),
                en_expl=(
                    "The SNI sent by the client is absent from the served"
                    " certificate SAN set: misrouting or stale configuration."
                ),
                fr_steps=(
                    "Aligner le certificat (SAN) avec les SNI attendus ou"
                    " corriger la configuration cote serveur."
                ),
                en_steps=(
                    "Align the certificate SAN set with the expected SNIs or"
                    " fix the server-side configuration."
                ),
                doc_url="https://datatracker.ietf.org/doc/html/rfc6066",
            ),
        )


# ---------------------------------------------------------------------------
# Sonde 1 : regles d'inference sur le graphe
# ---------------------------------------------------------------------------

async def probe_surface_graph_rules(context: Any) -> list[Finding]:
    """F0 - applique R1..R6 sur context.graph. Fail-closed en liste vide."""
    graph = getattr(context, "graph", None)
    if not isinstance(graph, SurfaceGraph):
        return []

    findings: list[Finding] = []
    rules = (
        _r1_takeover,
        _r2_origin_bypass,
        _r3_dnssec_chain,
        _r4_dangling_mx,
        _r5_shared_infra,
        _r6_sni_san,
    )
    for rule in rules:
        try:
            findings.extend(rule(graph))
        except Exception:
            # Fail-closed : une regle qui casse ne bloque pas les autres.
            continue

    # Tri stable pour un rendu deterministe (severite croissante, id ensuite).
    _severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(
        key=lambda f: (
            _severity_order.get(f.severity, 99),
            f.finding_id,
        )
    )
    return findings


# ---------------------------------------------------------------------------
# Helpers d'entropie et de gain attendu
# ---------------------------------------------------------------------------

def _entropy(distribution: dict[str, float]) -> float:
    """Entropie de Shannon (bits) sur une distribution brute (renormalisee)."""
    if not isinstance(distribution, dict) or not distribution:
        return 0.0
    total = 0.0
    for p in distribution.values():
        try:
            value = float(p)
        except (TypeError, ValueError):
            continue
        if value > 0.0:
            total += value
    if total <= 0.0:
        return 0.0
    entropy = 0.0
    for p in distribution.values():
        try:
            value = float(p)
        except (TypeError, ValueError):
            continue
        if value <= 0.0:
            continue
        prob = value / total
        entropy -= prob * math.log2(prob)
    return entropy


def compute_expected_gain(
    hypotheses: dict[str, float],
    probe_outcomes: dict[str, dict[str, float]],
) -> dict[str, float]:
    """Retourne {probe_id: gain d'information attendu en bits}.

    Modele : H(prior) - E_outcome[H(posterior)]. Chaque entree
    probe_outcomes[probe_id] est traitee comme la distribution posterieure
    projetee apres la sonde ; le gain vaut H(prior) - H(posterior) et
    est seuille a zero (une sonde ne peut pas rendre l'operateur plus
    incertain dans ce modele).
    """
    if not isinstance(hypotheses, dict):
        return {}
    prior_h = _entropy(hypotheses)

    gains: dict[str, float] = {}
    if not isinstance(probe_outcomes, dict):
        return gains

    for probe_id, posterior in probe_outcomes.items():
        if not isinstance(probe_id, str):
            continue
        if not isinstance(posterior, dict) or not posterior:
            gains[probe_id] = 0.0
            continue
        posterior_h = _entropy(posterior)
        gain = prior_h - posterior_h
        if gain < 0.0:
            gain = 0.0
        gains[probe_id] = gain
    return gains


# ---------------------------------------------------------------------------
# Sonde 2 : pivot par entropie residuelle
# ---------------------------------------------------------------------------

async def probe_uncertainty_hunter(
    context: Any,
    candidate_probes: dict[str, list[tuple[str, float]]],
) -> list[Finding]:
    """F3 - suggere la prochaine sonde a lancer, sans l'executer.

    Pour chaque categorie dont shannon_entropy > 0.25 bits, choisit la sonde
    candidate maximisant expected_info_gain_bits et emet un Finding INFO
    tague PIVOT_SUGGESTION. Le scheduler decide ou non de la lancer.
    """
    graph = getattr(context, "graph", None)
    if not isinstance(graph, SurfaceGraph):
        return []
    if not isinstance(candidate_probes, dict) or not candidate_probes:
        return []

    findings: list[Finding] = []
    for category in sorted(graph.hypotheses.keys()):
        try:
            entropy = graph.shannon_entropy(category)
        except Exception:
            continue
        if entropy <= _ENTROPY_THRESHOLD_BITS:
            continue

        candidates = candidate_probes.get(category)
        if not isinstance(candidates, list) or not candidates:
            continue

        best_id: str = ""
        best_gain: float = float("-inf")
        for item in candidates:
            if not isinstance(item, tuple) or len(item) != 2:
                continue
            probe_id, gain = item
            if not isinstance(probe_id, str) or not probe_id:
                continue
            try:
                gain_f = float(gain)
            except (TypeError, ValueError):
                continue
            if gain_f > best_gain:
                best_gain = gain_f
                best_id = probe_id
        if not best_id or best_gain == float("-inf"):
            continue

        evidence = _blank_evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.5,
            metadata={
                "kind": "PIVOT_SUGGESTION",
                "category": category,
                "next_probe": best_id,
                "entropy_before": entropy,
                "expected_gain": best_gain,
            },
        )
        findings.append(
            _finding(
                finding_id=f"PIVOT_SUGGESTION::{category}::{best_id}",
                severity="INFO",
                title_fr=f"Pivot suggere : lancer {best_id} pour {category}",
                title_en=f"Suggested pivot: run {best_id} for {category}",
                evidence=evidence,
                remediation=_remediation(
                    fr_expl=(
                        "L'entropie residuelle de la categorie justifie une sonde"
                        " supplementaire pour reduire l'incertitude."
                    ),
                    en_expl=(
                        "Residual entropy for this category justifies an extra"
                        " probe to lower uncertainty."
                    ),
                    fr_steps=(
                        f"Executer la sonde {best_id} puis reevaluer l'entropie"
                        f" de la categorie {category}."
                    ),
                    en_steps=(
                        f"Run probe {best_id} then reassess entropy for"
                        f" category {category}."
                    ),
                    doc_url="",
                ),
                score_override=0,
            )
        )

    findings.sort(key=lambda f: f.finding_id)
    return findings


__all__ = [
    "probe_surface_graph_rules",
    "probe_uncertainty_hunter",
    "compute_expected_gain",
]
