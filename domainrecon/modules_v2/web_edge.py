"""Module 7.3 : Bord web, origine et politiques navigateur.

Famille 7.3 du moteur DomainRecon. Trois sondes :

- F3 ``probe_backend_waf_edge`` : estime la taille du pool backend via 20 GET en
  keep-alive TLS, identifie les en-tetes d'affinite (AWSALB, cf-ray, X-Backend,
  Server-Timing, X-Pool, x-amz-id, X-Cache), bucketise les horodatages serveur,
  et empreinte le WAF via une table de correspondance (headers + canaries).
- F2 ``probe_origin_favicon_hunt`` : hash MurmurHash3 32-bit du favicon encode
  base64, pivot via un cache CT local (ip,fingerprint,title) et comparaison
  SHA1 des 2 KiB plus comparaison des SAN du certificat direct.
- F2 ``probe_csp_supply_cookie`` : analyse CSP (entropie Shannon des nonces),
  SRI des scripts tiers absolus, COOP, COEP, cookies (__Host-, __Secure-,
  Partitioned/CHIPS) et detection de fingerprinting canvas.

Pas de dependance lourde : le parseur HTML est volontairement regex seul,
documente ci-dessous. Fail closed sur erreur reseau, les sondes retournent
une liste vide ou un Finding INFO explicite. Deterministe : la seule source
d'aleatoire tolere est passee via ``aimd`` (random.Random(seed) interne).

Limites du parseur regex HTML :
- Pas de resolution de scripts injectes par JS (document.write).
- Les attributs multi-ligne et les commentaires conditionnels IE ne sont pas
  depouilles ; les balises dans commentaires HTML sont ignorees.
- Un script sans attribut src (inline) est ignore volontairement : SRI
  ne s'applique qu'aux sous-ressources chargees via URL.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import math
import re
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any

from domainrecon.engine.core import (
    AIMDController,
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    StealthLevel,
)

# ---------------------------------------------------------------------------
# Constantes partagees
# ---------------------------------------------------------------------------

_MODULE_ID = "web_edge"
_DEFAULT_TIMEOUT = 5.0
_POOL_PROBE_COUNT = 20
_FAVICON_PIVOT_MAX_IPS = 32
_FAVICON_FETCH_BYTES = 65536
_HTML_FETCH_BYTES = 262144
_UA_DEFAULT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


def _now_ns() -> int:
    """Timestamp d'evidence : time_ns consigne tel quel."""
    return time.time_ns()


def _rtt_ms(start_monotonic: float) -> float:
    """Delta en millisecondes depuis un time.monotonic() de depart."""
    return max(0.0, (time.monotonic() - start_monotonic) * 1000.0)


def _bilingual(fr: str, en: str) -> BilingualText:
    return BilingualText(fr=fr, en=en)


_EMPTY_REMEDIATION = RemediationSpec(
    explanation=_bilingual("", ""),
    steps=_bilingual("", ""),
    config_snippet="",
    doc_url="",
)


# ---------------------------------------------------------------------------
# MurmurHash3 32-bit (pure Python, mmh3-compatible, favicon pivot)
# ---------------------------------------------------------------------------

def murmur3_32(key: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, signe (compatible mmh3.hash() de Shodan).

    Entree : bytes bruts. Pour l'empreinte favicon, l'appelant encode d'abord
    en base64 avec saut de ligne tous les 76 caracteres + '\\n' final, c'est
    la convention Shodan reprise par les pivots favicon-hash.
    """
    length = len(key)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    # Corps : blocs de 4 octets little-endian.
    for i in range(nblocks):
        off = i * 4
        k1 = (
            key[off]
            | (key[off + 1] << 8)
            | (key[off + 2] << 16)
            | (key[off + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    # Queue : jusqu'a 3 octets restants.
    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= key[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= key[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= key[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    # Finalisation.
    h1 ^= length & 0xFFFFFFFF
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    # Conversion vers int signe 32-bit (convention mmh3).
    if h1 & 0x80000000:
        return -((~h1 & 0xFFFFFFFF) + 1)
    return h1


def _favicon_mmh3_payload(raw: bytes) -> bytes:
    """Encode base64 76-cols + newline final, convention Shodan favicon."""
    b64 = base64.encodebytes(raw)
    # base64.encodebytes insere deja un '\\n' tous les 76 chars et un final.
    return b64


# ---------------------------------------------------------------------------
# httpx lazy import : fallback sur erreur pour rester fail-closed
# ---------------------------------------------------------------------------

def _import_httpx() -> Any:
    """Import differe d'httpx ; retourne None si indisponible."""
    try:
        import httpx  # type: ignore[import-not-found]

        return httpx
    except Exception:
        return None


# ---------------------------------------------------------------------------
# F3 : probe_backend_waf_edge
# ---------------------------------------------------------------------------

# Table d'empreinte WAF : (nom vendor, callback(headers_lower, body) -> score).
_WAF_HEADER_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "cloudflare": [
        ("server", "cloudflare"),
        ("cf-ray", ""),
        ("cf-cache-status", ""),
    ],
    "akamai": [
        ("server", "akamaighost"),
        ("x-akamai-request-id", ""),
        ("x-akamai-transformed", ""),
    ],
    "aws_waf": [
        ("x-amz-cf-id", ""),
        ("x-amz-cf-pop", ""),
        ("x-amzn-requestid", ""),
    ],
    "imperva": [
        ("x-iinfo", ""),
        ("x-cdn", "incapsula"),
        ("set-cookie", "incap_ses"),
        ("set-cookie", "visid_incap"),
    ],
    "f5_asm": [
        ("server", "bigip"),
        ("set-cookie", "ts01"),
        ("set-cookie", "f5_cspm"),
    ],
    "modsecurity": [
        ("server", "mod_security"),
        ("server", "modsecurity"),
    ],
    "sucuri": [
        ("x-sucuri-id", ""),
        ("x-sucuri-cache", ""),
        ("server", "sucuri"),
    ],
    "barracuda": [
        ("set-cookie", "barra_counter_session"),
        ("server", "barracuda"),
    ],
    "fortinet": [
        ("set-cookie", "fortiwafsid"),
        ("server", "fortiweb"),
    ],
    "azure_frontdoor": [
        ("x-azure-ref", ""),
        ("x-fd-healthprobe", ""),
        ("server", "microsoft-iis"),
    ],
}

# Canaries de detection : paths et query strings suspects.
_WAF_CANARIES: tuple[str, ...] = (
    "/?x=' OR '1'='1",
    "/?x=<script>alert(1)</script>",
)


def _match_waf(headers: dict[str, str]) -> list[str]:
    """Retourne les vendors matches dans l'ordre deterministe de la table."""
    hits: list[str] = []
    lowered = {k.lower(): v.lower() for k, v in headers.items()}
    for vendor, rules in _WAF_HEADER_PATTERNS.items():
        for header_name, needle in rules:
            value = lowered.get(header_name, "")
            if needle:
                if needle in value:
                    hits.append(vendor)
                    break
            else:
                if header_name in lowered:
                    hits.append(vendor)
                    break
    # Dedoublonnage en preservant l'ordre.
    seen: set[str] = set()
    out: list[str] = []
    for v in hits:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


# En-tetes d'affinite backend : (nom, fonction de normalisation).
def _norm_cfray(value: str) -> str:
    """CF-Ray : conserver les 8 premiers caracteres hex (ray id, pas datacenter)."""
    if not value:
        return ""
    core = value.split("-", 1)[0].strip().lower()
    return core[:8]


def _norm_identity(value: str) -> str:
    return value.strip()


_POOL_HEADERS: tuple[tuple[str, Any], ...] = (
    ("cf-ray", _norm_cfray),
    ("x-amz-id-2", _norm_identity),
    ("x-amz-cf-id", _norm_identity),
    ("x-backend-server", _norm_identity),
    ("x-pool", _norm_identity),
    ("x-served-by", _norm_identity),
    ("x-cache", _norm_identity),
    ("server-timing", _norm_identity),
    ("x-azure-ref", _norm_identity),
    ("x-akamai-request-id", _norm_identity),
)

# Cookies porteurs d'affinite backend.
_POOL_COOKIE_KEYS: tuple[str, ...] = (
    "AWSALB",
    "AWSELB",
    "AWSALBCORS",
    "ROUTEID",
    "backend",
    "pool",
    "ServerID",
    "JSESSIONID",
    "BIGipServer",
    "incap_ses",
    "visid_incap",
    "TS01",
)


def _parse_set_cookies(headers: Any) -> list[str]:
    """Extrait toutes les valeurs Set-Cookie (multi-set support via get_list)."""
    cookies: list[str] = []
    try:
        get_list = getattr(headers, "get_list", None)
        if callable(get_list):
            cookies = list(get_list("set-cookie"))
        else:
            raw = headers.get("set-cookie", "")
            if raw:
                cookies = [raw]
    except Exception:
        cookies = []
    return cookies


def _pool_signatures(headers: Any, cookies: list[str]) -> list[str]:
    """Collecte des identifiants backend normalises depuis headers + cookies."""
    out: list[str] = []
    for name, norm in _POOL_HEADERS:
        try:
            value = headers.get(name)
        except Exception:
            value = None
        if not value:
            continue
        normalized = norm(value)
        if normalized:
            out.append(f"{name}={normalized}")
    for cookie in cookies:
        # Format : "key=value; Path=/; HttpOnly" ou "key=value" seul.
        head = cookie.split(";", 1)[0]
        if "=" not in head:
            continue
        key, _, value = head.partition("=")
        key = key.strip()
        value = value.strip()
        if not key or not value:
            continue
        for marker in _POOL_COOKIE_KEYS:
            if marker.lower() in key.lower():
                out.append(f"{key}={value}")
                break
    return out


def _bucket_date_header(headers: Any) -> str | None:
    """Normalise l'en-tete Date a la seconde (format RFC 7231) pour clusterisation."""
    try:
        value = headers.get("date")
    except Exception:
        value = None
    if not value:
        return None
    return value.strip()


async def probe_backend_waf_edge(
    target_host: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F3 : empreinte pool backend + WAF via 20 GET keep-alive TLS."""
    findings: list[Finding] = []
    httpx = _import_httpx()
    if httpx is None:
        return findings

    scheme = "https" if port in (443, 8443) else "http"
    base_url = f"{scheme}://{target_host}:{port}"
    pool_ids: list[str] = []
    date_buckets: dict[str, int] = {}
    waf_counts: dict[str, int] = {}
    sample_rtts: list[float] = []
    sample_raw: bytes = b""
    first_server_header: str = ""

    limits = httpx.Limits(
        max_keepalive_connections=1,
        max_connections=1,
        keepalive_expiry=60.0,
    )
    headers = {
        "User-Agent": _UA_DEFAULT,
        "Accept": "*/*",
        "Connection": "keep-alive",
    }

    try:
        async with httpx.AsyncClient(
            http2=True,
            verify=False,
            timeout=_DEFAULT_TIMEOUT,
            limits=limits,
            headers=headers,
            follow_redirects=False,
        ) as client:
            for _i in range(_POOL_PROBE_COUNT):
                await aimd.acquire(stealth)
                start = time.monotonic()
                try:
                    resp = await client.get(base_url + "/")
                except Exception:
                    aimd.on_throttle_or_drop()
                    continue
                sample_rtts.append(_rtt_ms(start))
                aimd.on_success()

                if not sample_raw:
                    body = resp.content[:512] if resp.content else b""
                    sample_raw = body

                cookies = _parse_set_cookies(resp.headers)
                for sig in _pool_signatures(resp.headers, cookies):
                    pool_ids.append(sig)

                bucket = _bucket_date_header(resp.headers)
                if bucket:
                    date_buckets[bucket] = date_buckets.get(bucket, 0) + 1

                for vendor in _match_waf(dict(resp.headers)):
                    waf_counts[vendor] = waf_counts.get(vendor, 0) + 1

                if not first_server_header:
                    try:
                        first_server_header = resp.headers.get("server", "") or ""
                    except Exception:
                        first_server_header = ""

            # Canaries pour reveler des WAF transparents.
            for canary in _WAF_CANARIES:
                await aimd.acquire(stealth)
                try:
                    resp = await client.get(base_url + canary)
                except Exception:
                    aimd.on_throttle_or_drop()
                    continue
                aimd.on_success()
                for vendor in _match_waf(dict(resp.headers)):
                    waf_counts[vendor] = waf_counts.get(vendor, 0) + 1
                try:
                    body_lower = (resp.text or "")[:4096].lower()
                except Exception:
                    body_lower = ""
                if "cloudflare" in body_lower and "ray id" in body_lower:
                    waf_counts["cloudflare"] = waf_counts.get("cloudflare", 0) + 1
                if "access denied" in body_lower and "akamai" in body_lower:
                    waf_counts["akamai"] = waf_counts.get("akamai", 0) + 1
    except Exception:
        return findings

    distinct_pool = len(set(pool_ids))
    rtt_median = 0.0
    if sample_rtts:
        ordered = sorted(sample_rtts)
        mid = len(ordered) // 2
        rtt_median = (
            ordered[mid]
            if len(ordered) % 2 == 1
            else 0.5 * (ordered[mid - 1] + ordered[mid])
        )

    pool_evidence = Evidence(
        kind=EvidenceKind.INFERRED,
        confidence=0.65 if distinct_pool >= 2 else 0.4,
        timestamp_ns=_now_ns(),
        rtt_ms=rtt_median,
        raw_truncated=sample_raw,
        samples=list(sample_rtts),
        metadata={
            "probe": "backend_pool_estimate",
            "target_host": target_host,
            "port": port,
            "requests_sent": len(sample_rtts),
            "pool_size_estimate": distinct_pool,
            "pool_signatures": sorted(set(pool_ids))[:64],
            "date_buckets": dict(sorted(date_buckets.items())),
            "server_header": first_server_header,
        },
    )
    findings.append(
        Finding(
            module_id=_MODULE_ID,
            finding_id="backend_pool_estimate",
            severity="INFO",
            title=_bilingual(
                fr=f"Estimation du pool backend : {distinct_pool} identifiant(s) distincts",
                en=f"Backend pool estimate: {distinct_pool} distinct identifier(s)",
            ),
            evidence=pool_evidence,
            score_impact=0,
            remediation=_EMPTY_REMEDIATION,
        )
    )

    waf_vendor = ""
    if waf_counts:
        waf_vendor = max(waf_counts.items(), key=lambda kv: (kv[1], kv[0]))[0]
    waf_evidence = Evidence(
        kind=EvidenceKind.OBSERVED if waf_counts else EvidenceKind.INFERRED,
        confidence=0.9 if waf_counts else 0.3,
        timestamp_ns=_now_ns(),
        rtt_ms=rtt_median,
        raw_truncated=sample_raw,
        metadata={
            "probe": "waf_fingerprint",
            "target_host": target_host,
            "port": port,
            "waf_vendor": waf_vendor,
            "waf_hits": dict(sorted(waf_counts.items())),
            "canaries_sent": list(_WAF_CANARIES),
        },
    )
    title_fr = (
        f"Empreinte WAF : {waf_vendor}"
        if waf_vendor
        else "Aucune empreinte WAF reconnue"
    )
    title_en = (
        f"WAF fingerprint: {waf_vendor}"
        if waf_vendor
        else "No WAF fingerprint recognised"
    )
    findings.append(
        Finding(
            module_id=_MODULE_ID,
            finding_id="waf_fingerprint",
            severity="INFO",
            title=_bilingual(title_fr, title_en),
            evidence=waf_evidence,
            score_impact=0,
            remediation=_EMPTY_REMEDIATION,
        )
    )

    return findings


# ---------------------------------------------------------------------------
# F2 : probe_origin_favicon_hunt
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _CTCacheRow:
    """Entree de cache Certificate Transparency : (ip, fingerprint, title)."""

    ip: str
    fingerprint: str
    title: str


def _load_ct_cache(path: str, target_hash: int | None) -> list[_CTCacheRow]:
    """Charge un cache CT ligne par ligne, fail-closed sur erreur IO."""
    rows: list[_CTCacheRow] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(",", 2)
                if len(parts) < 2:
                    continue
                ip = parts[0].strip()
                fp = parts[1].strip()
                title = parts[2].strip() if len(parts) == 3 else ""
                if not ip or not fp:
                    continue
                rows.append(_CTCacheRow(ip=ip, fingerprint=fp, title=title))
    except Exception:
        return []
    if target_hash is not None:
        target_str = str(target_hash)
        rows = [r for r in rows if r.fingerprint == target_str]
    return rows[:_FAVICON_PIVOT_MAX_IPS]


def _sha1_prefix(data: bytes, size: int = 2048) -> str:
    """SHA1 hex des 2 KiB d'entete, utilise pour comparer CDN vs origine."""
    return hashlib.sha1(data[:size]).hexdigest()


def _san_contains(cert_pem_or_der: bytes, target: str) -> bool:
    """Vrai si le certificat PEM/DER liste ``target`` dans SAN DNS ou subject CN."""
    try:
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import serialization  # noqa: F401

        try:
            cert = x509.load_pem_x509_certificate(cert_pem_or_der)
        except ValueError:
            cert = x509.load_der_x509_certificate(cert_pem_or_der)
        target_l = target.lower()
        # SAN DNS
        try:
            san = cert.extensions.get_extension_for_oid(
                x509.OID_SUBJECT_ALTERNATIVE_NAME
            ).value
            for name in san.get_values_for_type(x509.DNSName):
                nl = name.lower()
                if nl == target_l:
                    return True
                if nl.startswith("*.") and target_l.endswith(nl[1:]):
                    return True
        except Exception:
            pass
        # Subject CN
        try:
            for attr in cert.subject:
                if attr.oid == x509.NameOID.COMMON_NAME:
                    if attr.value.lower() == target_l:
                        return True
        except Exception:
            pass
    except Exception:
        return False
    return False


async def _fetch_cdn_favicon(
    httpx: Any,
    domain: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> tuple[bytes, bytes, str]:
    """Recupere favicon + echantillon racine via le CDN. Retourne (favicon, root_sample, server_header)."""
    headers = {"User-Agent": _UA_DEFAULT, "Accept": "*/*"}
    favicon_bytes = b""
    root_bytes = b""
    server_header = ""
    try:
        async with httpx.AsyncClient(
            verify=True,
            timeout=_DEFAULT_TIMEOUT,
            headers=headers,
            follow_redirects=True,
        ) as client:
            await aimd.acquire(stealth)
            try:
                r = await client.get(f"https://{domain}/favicon.ico")
                favicon_bytes = r.content[:_FAVICON_FETCH_BYTES]
                aimd.on_success()
            except Exception:
                aimd.on_throttle_or_drop()
            await aimd.acquire(stealth)
            try:
                r = await client.get(f"https://{domain}/")
                root_bytes = r.content[:_FAVICON_FETCH_BYTES]
                server_header = r.headers.get("server", "") or ""
                aimd.on_success()
            except Exception:
                aimd.on_throttle_or_drop()
    except Exception:
        return (b"", b"", "")
    return (favicon_bytes, root_bytes, server_header)


async def _fetch_direct_ip(
    httpx: Any,
    ip: str,
    host_header: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> tuple[bytes, bytes]:
    """GET https://<ip>/ avec Host: <domain>, SNI aligne, sans verification cert.

    Retourne (root_sample, cert_bytes_der). ``cert_bytes_der`` est vide si
    l'extraction du certificat echoue (CDN qui refuse, timeout, etc.).
    """
    headers = {
        "User-Agent": _UA_DEFAULT,
        "Host": host_header,
        "Accept": "*/*",
    }
    root_sample = b""
    cert_der = b""
    # Extraction cert via ssl brut en parallele du GET httpx (plus sur).
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        loop = asyncio.get_event_loop()

        def _grab_cert() -> bytes:
            with socket.create_connection((ip, 443), timeout=_DEFAULT_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host_header) as tls:
                    der = tls.getpeercert(binary_form=True) or b""
                    return der

        cert_der = await loop.run_in_executor(None, _grab_cert)
    except Exception:
        cert_der = b""

    try:
        await aimd.acquire(stealth)
        async with httpx.AsyncClient(
            verify=False,
            timeout=_DEFAULT_TIMEOUT,
            headers=headers,
            follow_redirects=False,
        ) as client:
            try:
                r = await client.get(f"https://{ip}/")
                root_sample = r.content[:_FAVICON_FETCH_BYTES]
                aimd.on_success()
            except Exception:
                aimd.on_throttle_or_drop()
    except Exception:
        root_sample = b""

    return (root_sample, cert_der)


async def probe_origin_favicon_hunt(
    target_domain: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    ct_cache_path: str | None = None,
) -> list[Finding]:
    """F2 : empreinte favicon + pivot cache CT + comparaison SHA1(2 KiB) et SAN."""
    findings: list[Finding] = []
    httpx = _import_httpx()
    if httpx is None:
        return findings

    favicon_raw, cdn_root, cdn_server = await _fetch_cdn_favicon(
        httpx, target_domain, aimd, stealth
    )
    if not favicon_raw:
        return findings

    payload = _favicon_mmh3_payload(favicon_raw)
    favicon_hash = murmur3_32(payload, seed=0)
    cdn_sha1 = _sha1_prefix(cdn_root)

    base_evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=1.0,
        timestamp_ns=_now_ns(),
        rtt_ms=0.0,
        raw_truncated=favicon_raw[:512],
        metadata={
            "probe": "favicon_hash",
            "target_domain": target_domain,
            "favicon_mmh3": favicon_hash,
            "favicon_size": len(favicon_raw),
            "cdn_server": cdn_server,
            "cdn_root_sha1_2kib": cdn_sha1,
        },
    )
    findings.append(
        Finding(
            module_id=_MODULE_ID,
            finding_id="favicon_hash",
            severity="INFO",
            title=_bilingual(
                fr=f"Empreinte favicon mmh3 : {favicon_hash}",
                en=f"Favicon mmh3 fingerprint: {favicon_hash}",
            ),
            evidence=base_evidence,
            score_impact=0,
            remediation=_EMPTY_REMEDIATION,
        )
    )

    if not ct_cache_path:
        return findings

    rows = _load_ct_cache(ct_cache_path, favicon_hash)
    if not rows:
        return findings

    for row in rows:
        direct_root, cert_der = await _fetch_direct_ip(
            httpx, row.ip, target_domain, aimd, stealth
        )
        if direct_root:
            direct_sha1 = _sha1_prefix(direct_root)
            if direct_sha1 == cdn_sha1 and cdn_sha1:
                evidence = Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    timestamp_ns=_now_ns(),
                    rtt_ms=0.0,
                    raw_truncated=direct_root[:512],
                    metadata={
                        "probe": "origin_exposed_favicon_pivot",
                        "target_domain": target_domain,
                        "candidate_ip": row.ip,
                        "ct_fingerprint": row.fingerprint,
                        "ct_title": row.title,
                        "favicon_mmh3": favicon_hash,
                        "sha1_2kib": direct_sha1,
                    },
                )
                findings.append(
                    Finding(
                        module_id=_MODULE_ID,
                        finding_id="origin_ip_exposed_favicon",
                        severity="CRITICAL",
                        title=_bilingual(
                            fr=f"IP d'origine exposee (pivot favicon) : {row.ip}",
                            en=f"Origin IP exposed (favicon pivot): {row.ip}",
                        ),
                        evidence=evidence,
                        score_impact=-5,
                        remediation=RemediationSpec(
                            explanation=_bilingual(
                                fr=(
                                    "Le serveur direct repond avec le meme contenu "
                                    "racine que le CDN, l'origine est atteignable "
                                    "sans passer par le reverse proxy."
                                ),
                                en=(
                                    "The direct server returns the same root body "
                                    "as the CDN, so the origin is reachable "
                                    "bypassing the reverse proxy."
                                ),
                            ),
                            steps=_bilingual(
                                fr=(
                                    "Filtrer l'origine par ACL IP sur le CDN, "
                                    "rotater l'IP, forcer TLS mTLS entre CDN et origine."
                                ),
                                en=(
                                    "ACL the origin to CDN egress IPs only, "
                                    "rotate the origin IP, enforce mTLS CDN<->origin."
                                ),
                            ),
                            config_snippet=(
                                "# nginx : exiger un header shared-secret du CDN\n"
                                "if ($http_x_cdn_secret != \"<rotated>\") { return 403; }\n"
                            ),
                            doc_url="https://developers.cloudflare.com/fundamentals/basic-tasks/protect-your-origin-server/",
                        ),
                    )
                )
                continue

        if cert_der and _san_contains(cert_der, target_domain):
            evidence = Evidence(
                kind=EvidenceKind.OBSERVED,
                confidence=0.85,
                timestamp_ns=_now_ns(),
                rtt_ms=0.0,
                raw_truncated=cert_der[:512],
                metadata={
                    "probe": "origin_cert_san_match",
                    "target_domain": target_domain,
                    "candidate_ip": row.ip,
                    "ct_fingerprint": row.fingerprint,
                    "ct_title": row.title,
                    "favicon_mmh3": favicon_hash,
                },
            )
            findings.append(
                Finding(
                    module_id=_MODULE_ID,
                    finding_id="origin_cert_san_leak",
                    severity="HIGH",
                    title=_bilingual(
                        fr=f"Certificat direct avec SAN du domaine : {row.ip}",
                        en=f"Direct certificate carries domain SAN: {row.ip}",
                    ),
                    evidence=evidence,
                    score_impact=-5,
                    remediation=RemediationSpec(
                        explanation=_bilingual(
                            fr=(
                                "Le certificat servi directement par l'IP contient "
                                "le domaine protege en SAN ou CN, ce qui confirme "
                                "l'origine derriere le CDN."
                            ),
                            en=(
                                "The certificate served on the direct IP lists the "
                                "protected domain in SAN or CN, confirming the "
                                "origin behind the CDN."
                            ),
                        ),
                        steps=_bilingual(
                            fr=(
                                "Delivrer un certificat specifique a l'origine, "
                                "sans SAN public, et verrouiller l'origine par ACL."
                            ),
                            en=(
                                "Issue an origin-specific certificate without public "
                                "SAN and lock down the origin by ACL."
                            ),
                        ),
                        config_snippet="",
                        doc_url="https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/",
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# F2 : probe_csp_supply_cookie
# ---------------------------------------------------------------------------

# Regex HTML minimale. Limites documentees dans le docstring du module.
_SCRIPT_RE = re.compile(
    rb"<script\b([^>]*)>", re.IGNORECASE | re.DOTALL
)
_LINK_RE = re.compile(
    rb"<link\b([^>]*)>", re.IGNORECASE | re.DOTALL
)
_ATTR_RE = re.compile(
    rb"""([a-zA-Z_:][\w:.\-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"""
)
_CSP_NONCE_RE = re.compile(r"'nonce-([^']+)'", re.IGNORECASE)
_CANVAS_FINGERPRINTING_MARKERS: tuple[str, ...] = (
    "/canvas-fingerprint/",
    "fingerprintjs",
    "fingerprint2",
)


def _parse_attrs(blob: bytes) -> dict[str, str]:
    """Extrait les attributs d'un fragment de tag HTML (noms lowercase)."""
    attrs: dict[str, str] = {}
    for match in _ATTR_RE.finditer(blob):
        name = match.group(1).decode("ascii", errors="replace").lower()
        value_bytes = match.group(2) or match.group(3) or match.group(4) or b""
        try:
            value = value_bytes.decode("utf-8", errors="replace")
        except Exception:
            value = ""
        attrs[name] = value
    return attrs


def _is_same_origin(url: str, host: str) -> bool:
    """Vrai si l'URL est relative ou pointe sur le meme host (schemeless OK)."""
    if not url:
        return True
    stripped = url.strip()
    if stripped.startswith("//"):
        rest = stripped[2:]
        slash = rest.find("/")
        candidate = rest[:slash] if slash >= 0 else rest
        candidate = candidate.split("@")[-1].split(":")[0].lower()
        return candidate == host.lower()
    lowered = stripped.lower()
    if lowered.startswith("http://") or lowered.startswith("https://"):
        rest = stripped.split("://", 1)[1]
        slash = rest.find("/")
        candidate = rest[:slash] if slash >= 0 else rest
        candidate = candidate.split("@")[-1].split(":")[0].lower()
        return candidate == host.lower()
    return True


def _shannon_bits(sample: str) -> float:
    """Entropie de Shannon totale (bits) sur base64 : -sum(p*log2(p)) * len."""
    if not sample:
        return 0.0
    counts: dict[str, int] = {}
    for ch in sample:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(sample)
    per_char = 0.0
    for c in counts.values():
        p = c / total
        if p > 0.0:
            per_char -= p * math.log2(p)
    return per_char * total


def _parse_csp(csp: str) -> dict[str, list[str]]:
    """Parse une directive CSP en dict directive -> sources."""
    out: dict[str, list[str]] = {}
    for chunk in csp.split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        directive = parts[0].lower()
        out[directive] = parts[1:]
    return out


def _cookie_flags(cookie: str) -> dict[str, Any]:
    """Decoupe un Set-Cookie en flags : secure, httponly, samesite, prefix, etc."""
    parts = [p.strip() for p in cookie.split(";")]
    if not parts or "=" not in parts[0]:
        return {}
    name, _, value = parts[0].partition("=")
    name = name.strip()
    flags: dict[str, Any] = {
        "name": name,
        "value": value,
        "secure": False,
        "httponly": False,
        "samesite": "",
        "domain": "",
        "path": "",
        "partitioned": False,
    }
    for attr in parts[1:]:
        low = attr.lower()
        if low == "secure":
            flags["secure"] = True
        elif low == "httponly":
            flags["httponly"] = True
        elif low == "partitioned":
            flags["partitioned"] = True
        elif low.startswith("samesite="):
            flags["samesite"] = attr.split("=", 1)[1].strip()
        elif low.startswith("domain="):
            flags["domain"] = attr.split("=", 1)[1].strip()
        elif low.startswith("path="):
            flags["path"] = attr.split("=", 1)[1].strip()
    return flags


def _host_from_url(url: str) -> str:
    """Extrait un host d'URL http(s), minuscule, sans port."""
    stripped = url.strip()
    if "://" in stripped:
        rest = stripped.split("://", 1)[1]
    else:
        rest = stripped
    slash = rest.find("/")
    candidate = rest[:slash] if slash >= 0 else rest
    candidate = candidate.split("@")[-1].split(":")[0]
    return candidate.lower()


async def probe_csp_supply_cookie(
    target_url: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F2 : audit CSP, SRI, COOP/COEP, cookies et canvas fingerprinting (1 GET)."""
    findings: list[Finding] = []
    httpx = _import_httpx()
    if httpx is None:
        return findings

    host = _host_from_url(target_url)
    headers = {"User-Agent": _UA_DEFAULT, "Accept": "text/html,*/*;q=0.9"}
    body_bytes = b""
    resp_headers: dict[str, str] = {}
    set_cookies: list[str] = []
    rtt_val = 0.0

    try:
        await aimd.acquire(stealth)
        start = time.monotonic()
        async with httpx.AsyncClient(
            verify=True,
            timeout=_DEFAULT_TIMEOUT,
            headers=headers,
            follow_redirects=True,
        ) as client:
            try:
                resp = await client.get(target_url)
                aimd.on_success()
            except Exception:
                aimd.on_throttle_or_drop()
                return findings
            body_bytes = (resp.content or b"")[:_HTML_FETCH_BYTES]
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = _parse_set_cookies(resp.headers)
            rtt_val = _rtt_ms(start)
    except Exception:
        return findings

    raw_slice = body_bytes[:512]

    # ----- CSP et nonces -----
    csp_header = (
        resp_headers.get("content-security-policy")
        or resp_headers.get("content-security-policy-report-only")
        or ""
    )
    csp_directives = _parse_csp(csp_header)
    script_sources = csp_directives.get("script-src") or csp_directives.get("default-src") or []
    nonce_entropies: list[tuple[str, float]] = []
    for src in script_sources:
        for match in _CSP_NONCE_RE.finditer(src):
            nonce = match.group(1)
            nonce_entropies.append((nonce, _shannon_bits(nonce)))
    has_unsafe_inline = "'unsafe-inline'" in script_sources
    has_unsafe_eval = "'unsafe-eval'" in script_sources
    has_nonce = any(src.startswith("'nonce-") for src in script_sources)

    weak_nonce = any(bits < 32.0 for _, bits in nonce_entropies)
    dangerous_combo = has_unsafe_inline and has_unsafe_eval and not has_nonce
    if csp_header and (weak_nonce or dangerous_combo):
        reasons: list[str] = []
        if weak_nonce:
            reasons.append("nonce_entropy_below_32_bits")
        if dangerous_combo:
            reasons.append("unsafe_inline_plus_unsafe_eval_without_nonce")
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="csp_weakness",
                severity="MEDIUM",
                title=_bilingual(
                    fr="CSP affaibli : nonce faible ou unsafe-inline + unsafe-eval",
                    en="Weak CSP: low-entropy nonce or unsafe-inline + unsafe-eval",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "csp_weakness",
                        "target_url": target_url,
                        "csp_header": csp_header[:1024],
                        "nonce_entropies": [
                            {"nonce": n[:16], "bits": round(b, 2)}
                            for n, b in nonce_entropies
                        ],
                        "reasons": reasons,
                    },
                ),
                score_impact=-3,
                remediation=RemediationSpec(
                    explanation=_bilingual(
                        fr=(
                            "Un CSP qui autorise unsafe-inline et unsafe-eval sans "
                            "nonce fort ne protege pas contre une injection XSS."
                        ),
                        en=(
                            "A CSP that allows unsafe-inline and unsafe-eval without "
                            "a strong nonce does not block XSS payload execution."
                        ),
                    ),
                    steps=_bilingual(
                        fr=(
                            "Emettre un nonce de 128 bits par requete, retirer "
                            "unsafe-inline et unsafe-eval, utiliser 'strict-dynamic'."
                        ),
                        en=(
                            "Issue a 128-bit per-request nonce, drop unsafe-inline "
                            "and unsafe-eval, use 'strict-dynamic'."
                        ),
                    ),
                    config_snippet=(
                        "Content-Security-Policy: default-src 'self'; "
                        "script-src 'nonce-<rand16>' 'strict-dynamic'; "
                        "object-src 'none'; base-uri 'none'\n"
                    ),
                    doc_url="https://developer.mozilla.org/docs/Web/HTTP/CSP",
                ),
            )
        )

    # ----- SRI sur scripts et styles tiers -----
    third_party_missing: list[dict[str, str]] = []
    for match in _SCRIPT_RE.finditer(body_bytes):
        attrs = _parse_attrs(match.group(1))
        src = attrs.get("src", "")
        if not src:
            continue
        if _is_same_origin(src, host):
            continue
        if not attrs.get("integrity"):
            third_party_missing.append({"tag": "script", "src": src[:256]})
            continue
        integrity = attrs["integrity"].lower()
        if not (integrity.startswith("sha256-") or integrity.startswith("sha384-") or integrity.startswith("sha512-")):
            third_party_missing.append({"tag": "script", "src": src[:256]})
    for match in _LINK_RE.finditer(body_bytes):
        attrs = _parse_attrs(match.group(1))
        rel = attrs.get("rel", "").lower()
        if "stylesheet" not in rel:
            continue
        href = attrs.get("href", "")
        if not href:
            continue
        if _is_same_origin(href, host):
            continue
        if not attrs.get("integrity"):
            third_party_missing.append({"tag": "link", "src": href[:256]})

    if third_party_missing:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="sri_missing_third_party",
                severity="MEDIUM",
                title=_bilingual(
                    fr=f"SRI absent sur {len(third_party_missing)} sous-ressource(s) tierce(s)",
                    en=f"SRI missing on {len(third_party_missing)} third-party subresource(s)",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "sri_missing_third_party",
                        "target_url": target_url,
                        "missing_count": len(third_party_missing),
                        "missing_samples": third_party_missing[:16],
                    },
                ),
                score_impact=-3,
                remediation=RemediationSpec(
                    explanation=_bilingual(
                        fr=(
                            "Toute sous-ressource chargee depuis un domaine tiers "
                            "doit porter un attribut integrity sha256/384/512."
                        ),
                        en=(
                            "Any subresource loaded from a third-party origin must "
                            "carry an integrity sha256/384/512 attribute."
                        ),
                    ),
                    steps=_bilingual(
                        fr=(
                            "Generer les hash SRI au build, les figer dans le HTML, "
                            "epingler les versions des CDN tiers."
                        ),
                        en=(
                            "Generate SRI hashes at build time, pin them in the HTML, "
                            "lock third-party CDN versions."
                        ),
                    ),
                    config_snippet=(
                        "<script src=\"https://cdn.example/x.js\" "
                        "integrity=\"sha384-<base64>\" crossorigin=\"anonymous\"></script>\n"
                    ),
                    doc_url="https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity",
                ),
            )
        )

    # ----- COOP / COEP : isolation d'origine -----
    coop = (resp_headers.get("cross-origin-opener-policy") or "").strip().lower()
    coep = (resp_headers.get("cross-origin-embedder-policy") or "").strip().lower()
    coop_ok = coop in ("same-origin", "same-origin-allow-popups")
    coep_ok = coep in ("require-corp", "credentialless")
    if not (coop_ok and coep_ok):
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="coop_coep_missing",
                severity="MEDIUM",
                title=_bilingual(
                    fr="Isolation d'origine incomplete (COOP/COEP)",
                    en="Cross-Origin isolation incomplete (COOP/COEP)",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=1.0,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "coop_coep_missing",
                        "target_url": target_url,
                        "coop_observed": coop,
                        "coep_observed": coep,
                        "coop_ok": coop_ok,
                        "coep_ok": coep_ok,
                    },
                ),
                score_impact=-3,
                remediation=RemediationSpec(
                    explanation=_bilingual(
                        fr=(
                            "Sans COOP same-origin et COEP require-corp ou "
                            "credentialless, la page reste exposee a Spectre et "
                            "aux attaques XS-Leaks."
                        ),
                        en=(
                            "Without COOP same-origin and COEP require-corp or "
                            "credentialless, the page remains exposed to Spectre "
                            "and XS-Leaks attacks."
                        ),
                    ),
                    steps=_bilingual(
                        fr=(
                            "Ajouter les en-tetes COOP et COEP, revoir les "
                            "sous-ressources tierces pour qu'elles emettent CORP."
                        ),
                        en=(
                            "Add the COOP and COEP headers, review third-party "
                            "subresources so they emit CORP."
                        ),
                    ),
                    config_snippet=(
                        "Cross-Origin-Opener-Policy: same-origin\n"
                        "Cross-Origin-Embedder-Policy: require-corp\n"
                    ),
                    doc_url="https://web.dev/articles/coop-coep",
                ),
            )
        )

    # ----- Cookies : prefixes et attributs -----
    cookie_issues: list[dict[str, Any]] = []
    partitioned_count = 0
    for cookie_raw in set_cookies:
        flags = _cookie_flags(cookie_raw)
        if not flags:
            continue
        name = flags["name"]
        name_l = name.lower()
        problems: list[str] = []
        if not flags["secure"]:
            problems.append("missing_secure")
        if not flags["httponly"]:
            problems.append("missing_httponly")
        if not flags["samesite"]:
            problems.append("missing_samesite")
        if name_l.startswith("__host-"):
            if not flags["secure"]:
                problems.append("host_prefix_requires_secure")
            if flags["path"] != "/":
                problems.append("host_prefix_requires_path_root")
            if flags["domain"]:
                problems.append("host_prefix_rejects_domain")
        if name_l.startswith("__secure-") and not flags["secure"]:
            problems.append("secure_prefix_requires_secure")
        if flags["partitioned"]:
            partitioned_count += 1
        if problems:
            cookie_issues.append({"name": name, "problems": problems})

    if cookie_issues:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="cookie_hygiene",
                severity="MEDIUM",
                title=_bilingual(
                    fr=f"Hygiene cookie insuffisante sur {len(cookie_issues)} cookie(s)",
                    en=f"Insufficient cookie hygiene on {len(cookie_issues)} cookie(s)",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=1.0,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "cookie_hygiene",
                        "target_url": target_url,
                        "cookie_issues": cookie_issues[:32],
                        "cookies_total": len(set_cookies),
                    },
                ),
                score_impact=-3,
                remediation=RemediationSpec(
                    explanation=_bilingual(
                        fr=(
                            "Tous les cookies doivent porter Secure, HttpOnly et "
                            "SameSite. Les prefixes __Host- et __Secure- imposent "
                            "des contraintes supplementaires."
                        ),
                        en=(
                            "All cookies must carry Secure, HttpOnly and SameSite. "
                            "The __Host- and __Secure- prefixes impose extra "
                            "constraints."
                        ),
                    ),
                    steps=_bilingual(
                        fr=(
                            "Renommer les cookies de session en __Host-sid, "
                            "forcer SameSite=Lax ou Strict, remettre les flags."
                        ),
                        en=(
                            "Rename session cookies to __Host-sid, force "
                            "SameSite=Lax or Strict, add the missing flags."
                        ),
                    ),
                    config_snippet=(
                        "Set-Cookie: __Host-sid=<rand>; Secure; HttpOnly; "
                        "SameSite=Lax; Path=/\n"
                    ),
                    doc_url="https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie",
                ),
            )
        )

    if partitioned_count > 0:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="cookies_partitioned",
                severity="INFO",
                title=_bilingual(
                    fr=f"CHIPS observe sur {partitioned_count} cookie(s) Partitioned",
                    en=f"CHIPS observed on {partitioned_count} Partitioned cookie(s)",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=1.0,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "cookies_partitioned",
                        "target_url": target_url,
                        "partitioned_count": partitioned_count,
                    },
                ),
                score_impact=0,
                remediation=_EMPTY_REMEDIATION,
            )
        )

    # ----- Canvas fingerprinting -----
    try:
        body_lower = body_bytes.decode("utf-8", errors="replace").lower()
    except Exception:
        body_lower = ""
    canvas_hits = [m for m in _CANVAS_FINGERPRINTING_MARKERS if m in body_lower]
    if canvas_hits:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="canvas_fingerprinting",
                severity="INFO",
                title=_bilingual(
                    fr=f"Fingerprinting canvas detecte ({len(canvas_hits)} marqueur(s))",
                    en=f"Canvas fingerprinting detected ({len(canvas_hits)} marker(s))",
                ),
                evidence=Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.75,
                    timestamp_ns=_now_ns(),
                    rtt_ms=rtt_val,
                    raw_truncated=raw_slice,
                    metadata={
                        "probe": "canvas_fingerprinting",
                        "target_url": target_url,
                        "markers_matched": canvas_hits,
                    },
                ),
                score_impact=0,
                remediation=_EMPTY_REMEDIATION,
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Exports publics
# ---------------------------------------------------------------------------

__all__ = [
    "murmur3_32",
    "probe_backend_waf_edge",
    "probe_origin_favicon_hunt",
    "probe_csp_supply_cookie",
]
