"""Famille 7.5 : provenance cloud, RPKI/BGP et latence multi-tier.

Sondes :
- probe_rpki_hijack_map : classification cloud par CIDR, resolution ASN via
  cache local puis fallback DNS Cymru, validation ROA/VRP et marquage des
  ASN bulletproof.
- probe_rtt_ttfb_bloat : distribution de latences (connect, TTFB), detection
  de pool partage par k-means 1D, cold-start et bufferbloat.

Pur standard-lib + dnspython. Deterministe : toute randomisation passe par
random.Random(seed). Fail closed sur toute erreur reseau ou parsing.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import random
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from domainrecon.engine.core import (
    AIMDController,
    BaselineMetrics,
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    StealthLevel,
)

try:
    import dns.asyncresolver as _dns_async  # type: ignore

    _HAS_DNS = True
except Exception:
    _HAS_DNS = False


# ---------------------------------------------------------------------------
# Identite du module
# ---------------------------------------------------------------------------

MODULE_ID = "cloud_rpki"

# Precision temporelle minimale exigee pour les mesures de latence (ms).
_REQUIRED_TIMING_PRECISION_MS = 50.0

# Nombre d'echantillons et cadence par defaut pour la sonde de latence.
_RTT_SAMPLE_COUNT = 40
_RTT_SPACING_MS = 100.0
_RTT_SPACING_JITTER = 0.35  # +/- 35 % du pas nominal
_RTT_CONCURRENT_LOAD = 10

# Timeouts par palier de furtivite (secondes).
_TIMEOUTS: dict[StealthLevel, float] = {
    StealthLevel.F0_PASSIVE: 2.0,
    StealthLevel.F1_QUASI_PASSIVE: 2.5,
    StealthLevel.F2_LIGHT: 3.0,
    StealthLevel.F3_MEASURED: 4.0,
    StealthLevel.F4_ACTIVE: 5.0,
    StealthLevel.F5_INTRUSIVE: 6.0,
}


# ---------------------------------------------------------------------------
# Plages IP cloud (jeu bootstrap)
# ---------------------------------------------------------------------------

# Le jeu embarque est volontairement court : il assure une classification
# raisonnable sans dependance reseau. Les jeux complets sont fournis via
# scanner/cache et merges par reload_from_cache(path).
CLOUD_IP_RANGES: dict[str, list[tuple[str, str]]] = {
    "aws": [
        ("3.5.140.0/22", "ec2.ap-northeast-2"),
        ("13.32.0.0/15", "cloudfront.global"),
        ("13.224.0.0/14", "cloudfront.global"),
        ("13.248.0.0/14", "global-accelerator"),
        ("15.177.0.0/18", "ec2.global"),
        ("18.32.0.0/11", "ec2.us-east-1"),
        ("18.64.0.0/12", "cloudfront.global"),
        ("18.154.0.0/15", "cloudfront.global"),
        ("18.160.0.0/15", "cloudfront.global"),
        ("18.200.0.0/16", "ec2.eu-west-1"),
        ("34.192.0.0/12", "ec2.us-east-1"),
        ("34.224.0.0/12", "ec2.us-east-1"),
        ("35.71.64.0/22", "ec2.us-east-1"),
        ("35.153.0.0/16", "ec2.us-east-1"),
        ("52.0.0.0/15", "ec2.us-east-1"),
        ("52.84.0.0/15", "cloudfront.global"),
        ("52.92.0.0/17", "s3.us-east-1"),
        ("52.216.0.0/15", "s3.us-east-1"),
        ("54.192.0.0/16", "cloudfront.global"),
        ("99.86.0.0/16", "cloudfront.global"),
    ],
    "gcp": [
        ("8.8.4.0/24", "google-public-dns"),
        ("8.8.8.0/24", "google-public-dns"),
        ("23.236.48.0/20", "gcp.global"),
        ("34.64.0.0/10", "gce.global"),
        ("34.128.0.0/10", "gce.global"),
        ("35.184.0.0/13", "gce.us-central1"),
        ("35.192.0.0/14", "gce.us-central1"),
        ("35.196.0.0/15", "gce.us-east1"),
        ("35.198.0.0/16", "gce.europe-west1"),
        ("35.199.0.0/17", "gce.australia-southeast1"),
        ("35.200.0.0/13", "gce.asia-northeast1"),
        ("35.208.0.0/12", "gce.us-central1"),
        ("35.224.0.0/12", "gce.us-central1"),
        ("35.240.0.0/13", "gce.europe-west1"),
        ("104.154.0.0/15", "gce.us-central1"),
        ("104.196.0.0/14", "gce.us-east1"),
        ("104.198.0.0/16", "gce.us-east1"),
        ("107.167.160.0/19", "gcp.global"),
        ("130.211.0.0/22", "gce.lb"),
        ("146.148.0.0/17", "gce.us-east1"),
    ],
    "azure": [
        ("13.64.0.0/11", "azure.us-west"),
        ("13.96.0.0/13", "azure.us-east"),
        ("13.104.0.0/14", "azure.cdn"),
        ("20.33.0.0/16", "azure.us-east"),
        ("20.36.0.0/14", "azure.australia-east"),
        ("20.40.0.0/13", "azure.europe-north"),
        ("20.48.0.0/12", "azure.europe-west"),
        ("20.64.0.0/10", "azure.multi"),
        ("20.128.0.0/16", "azure.us-east2"),
        ("20.150.0.0/15", "azure.us-south"),
        ("20.184.0.0/13", "azure.us-east"),
        ("23.96.0.0/13", "azure.us-east"),
        ("40.64.0.0/10", "azure.multi"),
        ("40.112.0.0/13", "azure.us-west"),
        ("51.4.0.0/15", "azure.us-west"),
        ("52.96.0.0/12", "azure.us-east"),
        ("52.112.0.0/14", "azure.o365"),
        ("52.137.0.0/16", "azure.us-east"),
    ],
    "cloudflare": [
        ("103.21.244.0/22", "cf.anycast"),
        ("103.22.200.0/22", "cf.anycast"),
        ("103.31.4.0/22", "cf.anycast"),
        ("104.16.0.0/13", "cf.anycast"),
        ("104.24.0.0/14", "cf.anycast"),
        ("108.162.192.0/18", "cf.anycast"),
        ("131.0.72.0/22", "cf.anycast"),
        ("141.101.64.0/18", "cf.anycast"),
        ("162.158.0.0/15", "cf.anycast"),
        ("172.64.0.0/13", "cf.anycast"),
        ("173.245.48.0/20", "cf.anycast"),
        ("188.114.96.0/20", "cf.anycast"),
        ("190.93.240.0/20", "cf.anycast"),
        ("197.234.240.0/22", "cf.anycast"),
        ("198.41.128.0/17", "cf.anycast"),
    ],
}


# Reseaux reconnus pour heberger du trafic abusif ou offshore (bulletproof).
# Liste non exhaustive ; sert d'indice, non de preuve.
BULLETPROOF_ASNS: tuple[int, ...] = (
    29073, 48666, 50673, 25762, 206446, 206216, 20473,
)


def reload_from_cache(path: str) -> int:
    """Merge un cache JSON {provider: [[cidr, tag], ...]} dans CLOUD_IP_RANGES.

    Retourne le nombre de plages ajoutees. Fail closed : fichier absent ou
    JSON invalide renvoie 0 sans jamais lever.
    """
    try:
        if not path or not os.path.isfile(path):
            return 0
        with open(path, "rb") as fh:
            payload = json.loads(fh.read().decode("utf-8", errors="replace"))
    except Exception:
        return 0
    if not isinstance(payload, dict):
        return 0
    added = 0
    for provider, entries in payload.items():
        if not isinstance(provider, str) or not isinstance(entries, list):
            continue
        bucket = CLOUD_IP_RANGES.setdefault(provider, [])
        known = {c for c, _ in bucket}
        for item in entries:
            try:
                cidr = str(item[0])
                tag = str(item[1]) if len(item) > 1 else "unknown"
            except Exception:
                continue
            try:
                ipaddress.ip_network(cidr, strict=False)
            except Exception:
                continue
            if cidr in known:
                continue
            bucket.append((cidr, tag))
            known.add(cidr)
            added += 1
    return added


# ---------------------------------------------------------------------------
# Helpers IP et CIDR
# ---------------------------------------------------------------------------

def ip_in_cidr(ip_str: str, cidr: str) -> bool:
    """Vrai si ip_str appartient au reseau cidr. Fail closed sur toute erreur."""
    try:
        addr = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False
    try:
        return addr.version == net.version and addr in net
    except Exception:
        return False


def _classify_cloud(target_ip: str) -> tuple[str, str, str] | None:
    """Retourne (provider, service_tag, matching_cidr) ou None."""
    for provider, ranges in CLOUD_IP_RANGES.items():
        for cidr, tag in ranges:
            if ip_in_cidr(target_ip, cidr):
                return provider, tag, cidr
    return None


# ---------------------------------------------------------------------------
# Resolution ASN
# ---------------------------------------------------------------------------

def _reverse_ipv4(ip_str: str) -> str | None:
    """Inverse les octets d'une IPv4 pour la convention Cymru/DNS reverse."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except Exception:
        return None
    if addr.version != 4:
        return None
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    return ".".join(reversed(parts))


def _parse_cymru_txt(record: str) -> tuple[int, str, str, str] | None:
    """Parse "ASN | Prefix | CC | Registry | Date" renvoye par Cymru.

    Retourne (asn, prefix, country, registry) ou None.
    """
    try:
        fields = [p.strip() for p in record.strip().strip('"').split("|")]
    except Exception:
        return None
    if len(fields) < 2:
        return None
    asn_token = fields[0].split()[0] if fields[0] else ""
    try:
        asn = int(asn_token)
    except ValueError:
        return None
    prefix = fields[1]
    try:
        ipaddress.ip_network(prefix, strict=False)
    except Exception:
        return None
    country = fields[2] if len(fields) > 2 else ""
    registry = fields[3] if len(fields) > 3 else ""
    return asn, prefix, country, registry


def _lookup_asn_cache(cache_path: str | None, target_ip: str) -> tuple[int, str] | None:
    """Consulte un cache local MaxMind-like (JSON) pour (ASN, prefix).

    Format attendu : {"entries": [{"prefix": "x.x.x.x/n", "asn": 15169}, ...]}
    ou liste simple d'entrees. Fail closed.
    """
    if not cache_path or not os.path.isfile(cache_path):
        return None
    try:
        with open(cache_path, "rb") as fh:
            payload = json.loads(fh.read().decode("utf-8", errors="replace"))
    except Exception:
        return None
    if isinstance(payload, dict):
        entries = payload.get("entries") or payload.get("data") or []
    else:
        entries = payload
    if not isinstance(entries, list):
        return None
    best: tuple[int, str, int] | None = None  # (asn, prefix, prefixlen)
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        prefix = entry.get("prefix")
        asn = entry.get("asn")
        if not isinstance(prefix, str) or not isinstance(asn, int):
            continue
        if not ip_in_cidr(target_ip, prefix):
            continue
        try:
            prefixlen = ipaddress.ip_network(prefix, strict=False).prefixlen
        except Exception:
            continue
        if best is None or prefixlen > best[2]:
            best = (asn, prefix, prefixlen)
    if best is None:
        return None
    return best[0], best[1]


async def _resolve_asn_cymru(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> tuple[int, str] | None:
    """Resolution ASN via DNS TXT origin.asn.cymru.com.

    Convention : pour 1.2.3.4, requete TXT sur 4.3.2.1.origin.asn.cymru.com.
    Retourne (asn, prefix) ou None.
    """
    if not _HAS_DNS:
        return None
    reversed_ip = _reverse_ipv4(target_ip)
    if reversed_ip is None:
        return None
    qname = f"{reversed_ip}.origin.asn.cymru.com"
    timeout = _TIMEOUTS.get(stealth, 3.0)
    try:
        resolver = _dns_async.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout * 2.0
        answer = await asyncio.wait_for(
            resolver.resolve(qname, "TXT"),
            timeout=timeout * 2.0,
        )
    except Exception:
        aimd.on_throttle_or_drop()
        return None
    aimd.on_success()
    best: tuple[int, str, int] | None = None
    for rr in answer:
        try:
            text = b"".join(rr.strings).decode("utf-8", errors="replace")
        except Exception:
            try:
                text = rr.to_text()
            except Exception:
                continue
        parsed = _parse_cymru_txt(text)
        if parsed is None:
            continue
        asn, prefix, _cc, _reg = parsed
        try:
            prefixlen = ipaddress.ip_network(prefix, strict=False).prefixlen
        except Exception:
            continue
        if best is None or prefixlen > best[2]:
            best = (asn, prefix, prefixlen)
    if best is None:
        return None
    return best[0], best[1]


# ---------------------------------------------------------------------------
# Validation ROA / RPKI VRP
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Vrp:
    """Validated ROA Payload : (ASN, prefix, maxLength)."""
    asn: int
    prefix: str
    max_length: int


def _load_vrp_cache(path: str | None) -> list[_Vrp]:
    """Charge un cache JSON de VRPs. Fail closed : erreur -> liste vide."""
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "rb") as fh:
            payload = json.loads(fh.read().decode("utf-8", errors="replace"))
    except Exception:
        return []
    if isinstance(payload, dict):
        payload = payload.get("roas") or payload.get("vrps") or payload.get("data") or []
    if not isinstance(payload, list):
        return []
    out: list[_Vrp] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        asn = item.get("asn")
        if isinstance(asn, str):
            # Normalise "AS15169" vers 15169.
            cleaned = asn.strip().upper().removeprefix("AS")
            try:
                asn = int(cleaned)
            except ValueError:
                continue
        prefix = item.get("prefix")
        max_length = item.get("maxLength") or item.get("max_length")
        if not isinstance(asn, int) or not isinstance(prefix, str):
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except Exception:
            continue
        if not isinstance(max_length, int):
            max_length = net.prefixlen
        out.append(_Vrp(asn=asn, prefix=prefix, max_length=int(max_length)))
    return out


def _rpki_covered(asn: int, prefix: str, vrps: list[_Vrp]) -> bool | None:
    """Retourne True si (asn, prefix) est couvert par au moins un VRP valide.

    False si des VRPs couvrent le prefixe mais pas pour cet ASN ou longueur.
    None si aucun VRP ne couvre le prefixe (etat unknown / not-found).
    """
    try:
        target_net = ipaddress.ip_network(prefix, strict=False)
    except Exception:
        return None
    target_len = target_net.prefixlen
    any_covering = False
    for vrp in vrps:
        try:
            vrp_net = ipaddress.ip_network(vrp.prefix, strict=False)
        except Exception:
            continue
        if vrp_net.version != target_net.version:
            continue
        if not target_net.subnet_of(vrp_net):
            continue
        any_covering = True
        if vrp.asn != asn:
            continue
        if target_len > vrp.max_length:
            continue
        return True
    if any_covering:
        return False
    return None


# ---------------------------------------------------------------------------
# Fabriques de findings
# ---------------------------------------------------------------------------

def _mk_remediation(
    fr: str,
    en: str,
    steps_fr: str,
    steps_en: str,
    snippet: str,
    doc_url: str,
) -> RemediationSpec:
    return RemediationSpec(
        explanation=BilingualText(fr=fr, en=en),
        steps=BilingualText(fr=steps_fr, en=steps_en),
        config_snippet=snippet,
        doc_url=doc_url,
    )


def _mk_finding(
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    evidence: Evidence,
    score_impact: int,
    remediation: RemediationSpec,
) -> Finding:
    return Finding(
        module_id=MODULE_ID,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=score_impact,
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# F1 : probe_rpki_hijack_map
# ---------------------------------------------------------------------------

async def probe_rpki_hijack_map(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    rpki_cache_path: str | None = None,
    asn_cache_path: str | None = None,
) -> list[Finding]:
    """Sonde provenance ASN, classification cloud, validation RPKI, bulletproof.

    - Classification cloud : CIDR match contre CLOUD_IP_RANGES (INFO).
    - Resolution ASN : cache local JSON, puis fallback DNS Cymru TXT.
    - Validation RPKI : cache VRP local (JSON) ; invalide -> HIGH (-4).
    - Bulletproof : ASN dans BULLETPROOF_ASNS -> MEDIUM (-3).
    """
    findings: list[Finding] = []
    try:
        ipaddress.ip_address(target_ip)
    except Exception:
        return findings

    await aimd.acquire(stealth)

    # 1. Classification cloud.
    cloud_hit = _classify_cloud(target_ip)
    cloud_provider = cloud_hit[0] if cloud_hit else None
    cloud_service = cloud_hit[1] if cloud_hit else None
    cloud_cidr = cloud_hit[2] if cloud_hit else None

    # 2. Resolution ASN : cache local prioritaire, fallback DNS Cymru.
    asn: int | None = None
    prefix: str | None = None
    source = "unresolved"
    cached = _lookup_asn_cache(asn_cache_path, target_ip)
    if cached is not None:
        asn, prefix = cached
        source = "local_cache"
    else:
        resolved = await _resolve_asn_cymru(target_ip, aimd, stealth)
        if resolved is not None:
            asn, prefix = resolved
            source = "cymru_txt"

    # 3. Finding INFO classification cloud.
    if cloud_hit is not None:
        ev = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.95,
            timestamp_ns=time.time_ns(),
            rtt_ms=0.0,
            raw_truncated=f"{cloud_provider}|{cloud_service}|{cloud_cidr}".encode(
                "utf-8", errors="replace"
            )[:512],
            metadata={
                "ip": target_ip,
                "cloud_provider": cloud_provider,
                "service_tag": cloud_service,
                "matching_cidr": cloud_cidr,
                "asn": asn,
                "prefix": prefix,
                "asn_source": source,
            },
        )
        rem = _mk_remediation(
            fr="L'IP cible est hebergee chez un fournisseur cloud identifie.",
            en="Target IP sits inside a known cloud provider range.",
            steps_fr="Croiser avec les buckets, zones DNS et certificats du tenant.",
            steps_en="Cross-check tenant buckets, DNS zones and certificates.",
            snippet=f"# Provider: {cloud_provider} / Service: {cloud_service}",
            doc_url="https://ipinfo.io/countries",
        )
        findings.append(
            _mk_finding(
                finding_id=f"{MODULE_ID}.cloud_match",
                severity="INFO",
                title_fr=f"IP dans la plage {cloud_provider} ({cloud_service})",
                title_en=f"IP within {cloud_provider} range ({cloud_service})",
                evidence=ev,
                score_impact=0,
                remediation=rem,
            )
        )

    # 4. Finding RPKI invalide.
    if asn is not None and prefix is not None and rpki_cache_path:
        vrps = _load_vrp_cache(rpki_cache_path)
        if vrps:
            status = _rpki_covered(asn, prefix, vrps)
            if status is False:
                raw = f"ASN={asn} prefix={prefix} vrps={len(vrps)}".encode(
                    "utf-8", errors="replace"
                )
                ev = Evidence(
                    kind=EvidenceKind.INFERRED,
                    confidence=0.85,
                    timestamp_ns=time.time_ns(),
                    rtt_ms=0.0,
                    raw_truncated=raw[:512],
                    metadata={
                        "ip": target_ip,
                        "asn": asn,
                        "prefix": prefix,
                        "cloud_provider": cloud_provider,
                        "vrp_count": len(vrps),
                        "rpki_status": "invalid",
                        "asn_source": source,
                    },
                )
                rem = _mk_remediation(
                    fr="L'annonce BGP du prefixe n'est couverte par aucun ROA RPKI valide.",
                    en="BGP announcement is not covered by any valid RPKI ROA.",
                    steps_fr=(
                        "Publier un ROA RPKI (ASN d'origine + maxLength) via "
                        "le RIR. Verifier via rpki-client ou routinator."
                    ),
                    steps_en=(
                        "Publish a RPKI ROA (origin ASN + maxLength) via the "
                        "RIR. Validate with rpki-client or routinator."
                    ),
                    snippet=(
                        "# routinator vrps --output-format json | "
                        "jq '.roas[] | select(.prefix==\"<prefix>\")'"
                    ),
                    doc_url="https://nlnetlabs.nl/projects/routing/routinator/",
                )
                findings.append(
                    _mk_finding(
                        finding_id=f"{MODULE_ID}.rpki_invalid",
                        severity="HIGH",
                        title_fr="RPKI invalide (risque de hijack BGP)",
                        title_en="RPKI invalid (BGP hijack risk)",
                        evidence=ev,
                        score_impact=-4,
                        remediation=rem,
                    )
                )

    # 5. Finding bulletproof ASN.
    if asn is not None and asn in BULLETPROOF_ASNS:
        raw = f"ASN={asn} prefix={prefix}".encode("utf-8", errors="replace")
        ev = Evidence(
            kind=EvidenceKind.INFERRED,
            confidence=0.75,
            timestamp_ns=time.time_ns(),
            rtt_ms=0.0,
            raw_truncated=raw[:512],
            metadata={
                "ip": target_ip,
                "asn": asn,
                "prefix": prefix,
                "cloud_provider": cloud_provider,
                "flag": "bulletproof",
                "asn_source": source,
            },
        )
        rem = _mk_remediation(
            fr="ASN reference comme hebergeur bulletproof.",
            en="ASN flagged as bulletproof hosting.",
            steps_fr=(
                "Isoler le trafic sortant, forcer un rate-limit strict et "
                "activer la geo-blocklist cote reverse proxy."
            ),
            steps_en=(
                "Isolate egress traffic, enforce strict rate-limit and "
                "enable geo-blocklist on the reverse proxy."
            ),
            snippet="# nftables add rule inet filter input ip saddr @bulletproof drop",
            doc_url="https://www.spamhaus.org/asn-drop/",
        )
        findings.append(
            _mk_finding(
                finding_id=f"{MODULE_ID}.bulletproof_asn",
                severity="MEDIUM",
                title_fr=f"ASN bulletproof connu (AS{asn})",
                title_en=f"Known bulletproof ASN (AS{asn})",
                evidence=ev,
                score_impact=-3,
                remediation=rem,
            )
        )

    return findings


# ---------------------------------------------------------------------------
# k-means 1D deterministe
# ---------------------------------------------------------------------------

def k_means_1d(
    data: list[float],
    k: int,
    iterations: int = 20,
) -> tuple[list[float], list[int]]:
    """k-means 1D deterministe sur une serie de reels.

    Initialisation : centroides places sur des quantiles equidistants
    (q = (i + 0.5)/k) de la serie triee. Garantit la reproductibilite.

    Retourne (centroids, assignments). assignments est aligne sur data.
    Fail closed : k <= 0, data vide, ou donnees non numeriques renvoie
    ([], []).
    """
    if k <= 0 or not data:
        return [], []
    try:
        values = [float(x) for x in data]
    except Exception:
        return [], []
    n = len(values)
    if k >= n:
        # Chaque point son propre cluster.
        sorted_pairs = sorted(enumerate(values), key=lambda p: p[1])
        centroids = [v for _, v in sorted_pairs[:k]]
        assignments = [0] * n
        for cluster_idx, (orig_idx, _) in enumerate(sorted_pairs[:k]):
            assignments[orig_idx] = cluster_idx
        return centroids, assignments

    sorted_vals = sorted(values)
    centroids = []
    for i in range(k):
        q = (i + 0.5) / k
        pos = q * (n - 1)
        lo = int(math.floor(pos))
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        centroids.append(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)

    assignments = [0] * n
    for _ in range(max(1, int(iterations))):
        # Assignation : plus proche centroide.
        changed = False
        new_assign = [0] * n
        for idx, v in enumerate(values):
            best_c = 0
            best_d = abs(v - centroids[0])
            for ci in range(1, k):
                d = abs(v - centroids[ci])
                if d < best_d:
                    best_d = d
                    best_c = ci
            new_assign[idx] = best_c
            if new_assign[idx] != assignments[idx]:
                changed = True
        assignments = new_assign
        # Recalcul des centroides.
        sums = [0.0] * k
        counts = [0] * k
        for idx, v in enumerate(values):
            sums[assignments[idx]] += v
            counts[assignments[idx]] += 1
        for ci in range(k):
            if counts[ci] > 0:
                centroids[ci] = sums[ci] / counts[ci]
        if not changed:
            break
    return centroids, assignments


# ---------------------------------------------------------------------------
# Mesure de latence HTTP par etapes
# ---------------------------------------------------------------------------

def _parse_url(url: str) -> tuple[str, str, int, str] | None:
    """Decoupe une URL en (scheme, host, port, path). None si invalide."""
    try:
        parsed = urlparse(url)
    except Exception:
        return None
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or ""
    if scheme not in ("http", "https") or not host:
        return None
    default_port = 443 if scheme == "https" else 80
    port = parsed.port or default_port
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


async def _one_http_sample(
    scheme: str,
    host: str,
    port: int,
    path: str,
    timeout: float,
) -> dict[str, float] | None:
    """Un tir HTTP GET avec decoupage temporel (dns, tcp, tls, ttfb, total).

    Toutes les mesures en millisecondes. Monotonic uniquement. Fail closed :
    retourne None sur toute erreur.
    """
    loop = asyncio.get_event_loop()
    writer = None
    try:
        t0 = time.monotonic()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        if not infos:
            return None
        t_dns = time.monotonic()
        family, _stype, _proto, _cname, sockaddr = infos[0]

        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout)
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return None
        t_tcp = time.monotonic()

        ssl_ctx: ssl.SSLContext | None = None
        if scheme == "https":
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = True
            ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    sock=sock,
                    ssl=ssl_ctx,
                    server_hostname=host if ssl_ctx else None,
                ),
                timeout=timeout,
            )
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return None
        t_tls = time.monotonic()

        # Requete minimaliste, Connection: close pour eviter le keep-alive.
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: DomainRecon/latency-probe\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        try:
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        except Exception:
            return None
        try:
            first = await asyncio.wait_for(reader.read(1), timeout=timeout)
        except Exception:
            return None
        if not first:
            return None
        t_ttfb = time.monotonic()
        # Draine un peu pour terminer proprement, sans compter dans le TTFB.
        try:
            await asyncio.wait_for(reader.read(2048), timeout=min(0.5, timeout))
        except Exception:
            pass
        t_total = time.monotonic()
        return {
            "dns_ms": (t_dns - t0) * 1000.0,
            "tcp_ms": (t_tcp - t_dns) * 1000.0,
            "tls_ms": (t_tls - t_tcp) * 1000.0,
            "ttfb_ms": (t_ttfb - t_tls) * 1000.0,
            "connect_ms": (t_tcp - t_dns) * 1000.0 + (t_tls - t_tcp) * 1000.0,
            "total_ms": (t_total - t0) * 1000.0,
        }
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
                except Exception:
                    pass
            except Exception:
                pass


async def _probe_connect_only(host: str, port: int, timeout: float) -> float | None:
    """Mesure un connect TCP seul (RTT reseau proche de l'origine) en ms."""
    loop = asyncio.get_event_loop()
    try:
        t0 = time.monotonic()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        if not infos:
            return None
        family, _stype, _proto, _cname, sockaddr = infos[0]
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout)
            t_tcp = time.monotonic()
            return (t_tcp - t0) * 1000.0
        finally:
            try:
                sock.close()
            except Exception:
                pass
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Statistiques utilitaires
# ---------------------------------------------------------------------------

def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    n = len(s)
    mid = n // 2
    if n % 2:
        return s[mid]
    return (s[mid - 1] + s[mid]) / 2.0


# ---------------------------------------------------------------------------
# F3 : probe_rtt_ttfb_bloat
# ---------------------------------------------------------------------------

async def probe_rtt_ttfb_bloat(
    target_url: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    baseline: BaselineMetrics,
    seed: int = 1337,
) -> list[Finding]:
    """Distribution RTT/TTFB, cold-start, bufferbloat.

    40 GET espacees de 100 ms (+/- 35 % de gigue). Decoupe :
    - k-means 1D (k=2) sur les temps de connect. Deux centroides espaces de
      plus de 50 ms avec poids > 25 % chacun : INFO pool partage.
    - Cold-start : 2 premiers TTFB > 3 x mediane des 20 suivants ET > 500 ms.
    - Bufferbloat : RTT connect idle vs sous charge (10 GET concurrents).
      loaded - idle > 300 ms -> LOW bufferbloat.

    Honore baseline.is_timing_reliable(50) : skip avec INFO si trop bruite.
    """
    findings: list[Finding] = []
    url_parts = _parse_url(target_url)
    if url_parts is None:
        return findings
    scheme, host, port, path = url_parts

    if not baseline.is_timing_reliable(_REQUIRED_TIMING_PRECISION_MS):
        ev = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.9,
            timestamp_ns=time.time_ns(),
            rtt_ms=baseline.rtt_median_ms,
            raw_truncated=(
                f"skip:unreliable|mad_ms={baseline.rtt_mad_ms}|loss={baseline.loss_rate}"
            ).encode("utf-8", errors="replace")[:512],
            metadata={
                "target_url": target_url,
                "required_precision_ms": _REQUIRED_TIMING_PRECISION_MS,
                "rtt_median_ms": baseline.rtt_median_ms,
                "rtt_mad_ms": baseline.rtt_mad_ms,
                "loss_rate": baseline.loss_rate,
                "reason": "timing_not_reliable",
            },
        )
        rem = _mk_remediation(
            fr="Precision temporelle insuffisante pour les inferences de latence.",
            en="Timing precision below threshold for latency inferences.",
            steps_fr="Relancer depuis un noeud a jitter plus faible ou un lien plus stable.",
            steps_en="Rerun from a lower-jitter node or a more stable link.",
            snippet="# baseline.rtt_mad_ms * 2.5 >= 50 ms",
            doc_url="",
        )
        findings.append(
            _mk_finding(
                finding_id=f"{MODULE_ID}.timing_skipped",
                severity="INFO",
                title_fr="Mesure latence ignoree (timing non fiable)",
                title_en="Latency probe skipped (timing not reliable)",
                evidence=ev,
                score_impact=0,
                remediation=rem,
            )
        )
        return findings

    timeout = _TIMEOUTS.get(stealth, 4.0)
    rng = random.Random(seed)

    # 1. 40 echantillons sequentiels, espaces de 100 ms +/- gigue.
    samples: list[dict[str, float]] = []
    base_spacing = _RTT_SPACING_MS / 1000.0
    for i in range(_RTT_SAMPLE_COUNT):
        await aimd.acquire(stealth)
        sample = await _one_http_sample(scheme, host, port, path, timeout)
        if sample is None:
            aimd.on_throttle_or_drop()
        else:
            aimd.on_success()
            samples.append(sample)
        if i < _RTT_SAMPLE_COUNT - 1:
            jitter = rng.uniform(-_RTT_SPACING_JITTER, _RTT_SPACING_JITTER) * base_spacing
            delay = max(0.0, base_spacing + jitter)
            await asyncio.sleep(delay)

    if len(samples) < 4:
        # Trop peu d'echantillons : fail closed, pas de finding.
        return findings

    connect_times = [s["connect_ms"] for s in samples]
    ttfb_times = [s["ttfb_ms"] for s in samples]

    # 2. k-means 1D sur les connect : 2 tiers ?
    centroids, assignments = k_means_1d(connect_times, k=2, iterations=20)
    if len(centroids) == 2:
        c_low, c_high = sorted(centroids)
        c_sep = c_high - c_low
        n_total = len(assignments)
        w0 = assignments.count(0) / float(n_total)
        w1 = assignments.count(1) / float(n_total)
        w_min = min(w0, w1)
        w_max = max(w0, w1)
        if c_sep > 50.0 and w_min > 0.25 and w_max > 0.25:
            raw = (
                f"c_low={c_low:.1f}ms c_high={c_high:.1f}ms "
                f"sep={c_sep:.1f}ms w={w0:.2f}/{w1:.2f}"
            ).encode("utf-8", errors="replace")
            ev = Evidence(
                kind=EvidenceKind.INFERRED,
                confidence=0.7,
                timestamp_ns=time.time_ns(),
                rtt_ms=_median(connect_times),
                raw_truncated=raw[:512],
                samples=connect_times[:],
                metadata={
                    "target_url": target_url,
                    "centroid_low_ms": c_low,
                    "centroid_high_ms": c_high,
                    "separation_ms": c_sep,
                    "cluster_weights": [w0, w1],
                    "n_samples": n_total,
                },
            )
            rem = _mk_remediation(
                fr="Deux niveaux de latence de connect suggerent un pool partage.",
                en="Two connect-latency tiers suggest a shared backend pool.",
                steps_fr=(
                    "Verifier la LB sticky-session, l'anycast et les paths "
                    "ECMP divergents."
                ),
                steps_en=(
                    "Review sticky-session LB, anycast and divergent ECMP "
                    "paths."
                ),
                snippet="# tcptraceroute <host> 443 ; mtr -r <host>",
                doc_url="",
            )
            findings.append(
                _mk_finding(
                    finding_id=f"{MODULE_ID}.two_tier_latency",
                    severity="INFO",
                    title_fr="Latence de connect a deux niveaux (pool partage ?)",
                    title_en="Two-tier connect latency (shared pool?)",
                    evidence=ev,
                    score_impact=0,
                    remediation=rem,
                )
            )

    # 3. Cold-start : 2 premiers TTFB vs mediane des 20 suivants.
    if len(ttfb_times) >= 22:
        first_two = ttfb_times[:2]
        following = ttfb_times[2:22]
        med_follow = _median(following)
        worst_first = max(first_two)
        if med_follow > 0.0 and worst_first > 3.0 * med_follow and worst_first > 500.0:
            raw = (
                f"first={first_two[0]:.1f},{first_two[1]:.1f}ms "
                f"median_next20={med_follow:.1f}ms"
            ).encode("utf-8", errors="replace")
            ev = Evidence(
                kind=EvidenceKind.INFERRED,
                confidence=0.75,
                timestamp_ns=time.time_ns(),
                rtt_ms=med_follow,
                raw_truncated=raw[:512],
                samples=ttfb_times[:22],
                metadata={
                    "target_url": target_url,
                    "ttfb_first_two_ms": first_two,
                    "ttfb_median_next20_ms": med_follow,
                    "ratio": worst_first / med_follow,
                },
            )
            rem = _mk_remediation(
                fr="TTFB initiaux tres superieurs au regime : exposition cold-start.",
                en="Initial TTFBs far above steady state: cold-start exposure.",
                steps_fr=(
                    "Precharger les lambdas / containers, activer un keep-alive "
                    "et un provisioned concurrency."
                ),
                steps_en=(
                    "Prewarm lambdas / containers, enable keep-alive and "
                    "provisioned concurrency."
                ),
                snippet="# aws lambda put-provisioned-concurrency-config ...",
                doc_url=(
                    "https://docs.aws.amazon.com/lambda/latest/dg/"
                    "provisioned-concurrency.html"
                ),
            )
            findings.append(
                _mk_finding(
                    finding_id=f"{MODULE_ID}.cold_start_exposure",
                    severity="LOW",
                    title_fr="Exposition cold-start (TTFB initial x3)",
                    title_en="Cold-start exposure (initial TTFB x3)",
                    evidence=ev,
                    score_impact=-2,
                    remediation=rem,
                )
            )

    # 4. Bufferbloat : RTT connect idle vs sous charge.
    await aimd.acquire(stealth)
    idle_rtt = await _probe_connect_only(host, port, timeout)
    if idle_rtt is not None:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    loaded_rtt: float | None = None
    if idle_rtt is not None:
        # 10 GET concurrents + 1 probe connect en parallele.
        async def _load_tick() -> None:
            await _one_http_sample(scheme, host, port, path, timeout)

        load_tasks = [asyncio.create_task(_load_tick()) for _ in range(_RTT_CONCURRENT_LOAD)]
        # Petite attente pour laisser demarrer la congestion.
        await asyncio.sleep(0.05)
        loaded_rtt = await _probe_connect_only(host, port, timeout)
        # Attend que la charge retombe pour ne pas polluer les mesures suivantes.
        for t in load_tasks:
            try:
                await asyncio.wait_for(t, timeout=timeout + 1.0)
            except Exception:
                try:
                    t.cancel()
                except Exception:
                    pass
        if loaded_rtt is not None:
            aimd.on_success()
        else:
            aimd.on_throttle_or_drop()

    if idle_rtt is not None and loaded_rtt is not None:
        delta = loaded_rtt - idle_rtt
        if delta > 300.0:
            raw = (
                f"idle={idle_rtt:.1f}ms loaded={loaded_rtt:.1f}ms delta={delta:.1f}ms"
            ).encode("utf-8", errors="replace")
            ev = Evidence(
                kind=EvidenceKind.OBSERVED,
                confidence=0.7,
                timestamp_ns=time.time_ns(),
                rtt_ms=loaded_rtt,
                raw_truncated=raw[:512],
                samples=[idle_rtt, loaded_rtt],
                metadata={
                    "target_url": target_url,
                    "idle_rtt_ms": idle_rtt,
                    "loaded_rtt_ms": loaded_rtt,
                    "delta_ms": delta,
                    "concurrent_load": _RTT_CONCURRENT_LOAD,
                },
            )
            rem = _mk_remediation(
                fr="RTT sous charge > idle + 300 ms : bufferbloat sur l'uplink.",
                en="Loaded RTT > idle + 300 ms: bufferbloat on the uplink.",
                steps_fr=(
                    "Activer un AQM (fq_codel, cake), reduire les tailles de "
                    "buffer et respecter ECN."
                ),
                steps_en=(
                    "Enable AQM (fq_codel, cake), shrink buffer sizes and "
                    "respect ECN."
                ),
                snippet="# tc qdisc replace dev eth0 root cake bandwidth 100mbit",
                doc_url="https://www.bufferbloat.net/projects/codel/wiki/",
            )
            findings.append(
                _mk_finding(
                    finding_id=f"{MODULE_ID}.bufferbloat",
                    severity="LOW",
                    title_fr="Bufferbloat detecte sur l'uplink vers l'origine",
                    title_en="Bufferbloat detected on uplink to origin",
                    evidence=ev,
                    score_impact=-2,
                    remediation=rem,
                )
            )

    return findings


__all__ = [
    "MODULE_ID",
    "CLOUD_IP_RANGES",
    "BULLETPROOF_ASNS",
    "reload_from_cache",
    "ip_in_cidr",
    "k_means_1d",
    "probe_rpki_hijack_map",
    "probe_rtt_ttfb_bloat",
]
