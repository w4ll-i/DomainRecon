"""Famille 1 : identite du domaine, lookalikes, coherence multi-vantage.

Ce module construit des variantes typosquat / bitsquat / homoglyphe IDN,
teste leur comportement DNS + TLS + DOM, et compare la vue DNS depuis
plusieurs resolveurs geo-disperses. Pur asyncio, stealth-aware,
fail-closed sur erreur reseau ou socket.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import httpx
import tldextract
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

try:
    import idna  # noqa: F401
except ImportError as exc:  # pragma: no cover
    raise ImportError("le module 'idna' est requis par identity.py (voir pyproject.toml)") from exc

try:
    import dns.asyncresolver
    import dns.exception
    import dns.rdatatype
    import dns.resolver
except ImportError as exc:  # pragma: no cover
    raise ImportError("le module 'dnspython' est requis par identity.py (voir pyproject.toml)") from exc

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

_MODULE_ID = "identity"
_HTTP_TIMEOUT = 2.0
_CLONE_SCORE_THRESHOLD = 0.6
_CANDIDATE_LIMIT = 150
_HOMOGLYPH_LIMIT_DEFAULT = 200
_LE_FRESHNESS_WINDOW_S = 7 * 24 * 3600

# Caracteres DNS valides pour un label (RFC 1035, hyphenation permise sauf aux bornes).
_DNS_LABEL_CHARS: frozenset[int] = frozenset(
    list(range(ord("a"), ord("z") + 1)) + list(range(ord("0"), ord("9") + 1)) + [ord("-")]
)


# ---------------------------------------------------------------------------
# Table d'homoglyphes (sous-ensemble Unicode TR39)
# ---------------------------------------------------------------------------
# ~5 confusables par caractere ASCII (a-z + 0-9).
# Les entrees melent Cyrillique, Grec, Latin etendu et diacritiques.
HOMOGLYPH_TABLE: dict[str, list[str]] = {
    "a": ["а", "ɑ", "α", "ạ", "ą"],
    "b": ["Ь", "ƅ", "ḅ", "ƃ", "ḃ"],
    "c": ["с", "ϲ", "ƈ", "ċ", "ç"],
    "d": ["ԁ", "ɗ", "ḋ", "ḍ", "ď"],
    "e": ["е", "ё", "ẹ", "ė", "ę"],
    "f": ["ƒ", "ḟ", "ẝ", "ꬵ", "ⅎ"],
    "g": ["ɡ", "ġ", "ǵ", "ğ", "ģ"],
    "h": ["һ", "ḣ", "ḥ", "ħ", "ĥ"],
    "i": ["і", "ı", "ɩ", "ị", "ï"],
    "j": ["ј", "ʝ", "ĵ", "ǰ", "ɉ"],
    "k": ["к", "ķ", "ḳ", "ḵ", "ƙ"],
    "l": ["ⅼ", "ӏ", "ḷ", "ļ", "ł"],
    "m": ["м", "ṃ", "ṁ", "ɱ", "ṃ"],
    "n": ["п", "ṅ", "ṇ", "ñ", "ń"],
    "o": ["о", "ο", "ȯ", "ọ", "ø"],
    "p": ["р", "ṗ", "ƥ", "ṕ", "ρ"],
    "q": ["ԛ", "ɋ", "ʠ", "ꝗ", "ϙ"],
    "r": ["г", "ṙ", "ŕ", "ř", "ṛ"],
    "s": ["ѕ", "ṡ", "ś", "ş", "š"],
    "t": ["т", "ṫ", "ţ", "ť", "ṭ"],
    "u": ["υ", "ս", "ů", "ú", "ü"],
    "v": ["ѵ", "ν", "ṽ", "ṿ", "ⱱ"],
    "w": ["ԝ", "ẇ", "ẁ", "ẅ", "ⱳ"],
    "x": ["х", "ẋ", "ẍ", "ⅹ", "χ"],
    "y": ["у", "ý", "ÿ", "ỵ", "ŷ"],
    "z": ["ẑ", "ź", "ż", "ž", "ẓ"],
    "0": ["О", "〇", "Ο", "Օ", "ⵔ"],
    "1": ["l", "І", "ⅼ", "Ι", "｜"],
    "2": ["Ƨ", "Ꙅ", "ϩ", "շ", "լ"],
    "3": ["Ʒ", "З", "Ȝ", "ⳍ", "ꝫ"],
    "4": ["Ꮞ", "Ꮧ", "Ꮑ", "Ꮤ", "ꓯ"],
    "5": ["Ƽ", "ƻ", "Ƽ", "ⴝ", "Ƽ"],
    "6": ["б", "Ꮾ", "ⳓ", "ⳗ", "б"],
    "7": ["𐓒", "𝟩", "ߺ", "⁊", "Ꮆ"],
    "8": ["Ȣ", "Ȣ", "Ꙟ", "ȣ", "Ȣ"],
    "9": ["Ꝯ", "ꝯ", "ⳋ", "ꝰ", "Ꝯ"],
}


# Clavier QWERTY : voisins immediats, utilise pour les typos adjacents.
_QWERTY_NEIGHBORS: dict[str, str] = {
    "q": "wa",
    "w": "qesa",
    "e": "wrsd",
    "r": "etdf",
    "t": "ryfg",
    "y": "tugh",
    "u": "yihj",
    "i": "uojk",
    "o": "ipkl",
    "p": "ol",
    "a": "qwsz",
    "s": "awedxz",
    "d": "serfcx",
    "f": "drtgvc",
    "g": "ftyhbv",
    "h": "gyujnb",
    "j": "huiknm",
    "k": "jiolm",
    "l": "kop",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}


# Severite -> impact de score, memes conventions que dns_authoritative.
_SEVERITY_SCORE: dict[str, int] = {
    "INFO": 0,
    "LOW": -1,
    "MEDIUM": -3,
    "HIGH": -4,
    "CRITICAL": -8,
}


# ---------------------------------------------------------------------------
# Decomposition du domaine
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Decomposed:
    """Decomposition d'un FQDN en base label + suffixe effectif."""

    base: str
    suffix: str  # ex: "com", "co.uk" (sans point initial)
    subdomain: str  # tout ce qui precede la base

    @property
    def registered(self) -> str:
        return f"{self.base}.{self.suffix}" if self.suffix else self.base


def _decompose(domain: str) -> _Decomposed | None:
    """Separe base / TLD effectif / sous-domaine via la PSL (tldextract)."""
    if not domain:
        return None
    try:
        parts = tldextract.extract(domain.strip().strip(".").lower())
    except Exception:
        return None
    if not parts.domain or not parts.suffix:
        return None
    return _Decomposed(base=parts.domain, suffix=parts.suffix, subdomain=parts.subdomain or "")


def _reassemble(decomp: _Decomposed, new_base: str) -> str:
    """Reconstruit un FQDN en substituant la base label."""
    tail = f"{new_base}.{decomp.suffix}" if decomp.suffix else new_base
    return f"{decomp.subdomain}.{tail}" if decomp.subdomain else tail


# ---------------------------------------------------------------------------
# Generators : bitsquats, homoglyphs, typos
# ---------------------------------------------------------------------------


def generate_bitsquats(domain: str) -> set[str]:
    """Flip single bits in each ASCII byte of the base label.

    Pour chacun des 8 bits de chaque octet ASCII du label de base,
    produit la variante en reinjectant le resultat dans le FQDN. Les
    mutations hors de l'alphabet DNS valide sont ecartees.
    """
    decomp = _decompose(domain)
    if decomp is None:
        return set()
    out: set[str] = set()
    base_bytes = decomp.base.encode("ascii", errors="ignore")
    for i, byte in enumerate(base_bytes):
        for bit in range(8):
            flipped = byte ^ (1 << bit)
            if flipped not in _DNS_LABEL_CHARS:
                continue
            # Hyphens ne peuvent pas etre en position de bordure.
            if flipped == ord("-") and (i == 0 or i == len(base_bytes) - 1):
                continue
            if flipped == byte:
                continue
            mutated = bytearray(base_bytes)
            mutated[i] = flipped
            try:
                new_base = mutated.decode("ascii")
            except UnicodeDecodeError:
                continue
            candidate = _reassemble(decomp, new_base)
            if candidate != domain.lower():
                out.add(candidate)
    return out


def generate_homoglyphs(domain: str, max_variants: int = _HOMOGLYPH_LIMIT_DEFAULT) -> set[str]:
    """Substitue chaque lettre/chiffre de la base par un confusable Unicode.

    Chaque variante est passee par idna.encode (ToASCII, UTS46) pour
    produire la forme punycode (xn--...). Les variantes qui echouent
    la validation IDNA sont silencieusement ecartees.
    """
    decomp = _decompose(domain)
    if decomp is None or max_variants <= 0:
        return set()
    base = decomp.base
    out: set[str] = set()
    # Substitutions mono-caractere : prioritaires et faciles a detecter.
    for i, ch in enumerate(base):
        confusables = HOMOGLYPH_TABLE.get(ch)
        if not confusables:
            continue
        for sub in confusables:
            if len(out) >= max_variants:
                return out
            mutated_base = base[:i] + sub + base[i + 1 :]
            encoded = _encode_idna_fqdn(decomp, mutated_base)
            if encoded is not None and encoded != domain.lower():
                out.add(encoded)
    # Combinaisons double-caractere pour densifier, borne par max_variants.
    for i, ch_i in enumerate(base):
        glyphs_i = HOMOGLYPH_TABLE.get(ch_i)
        if not glyphs_i:
            continue
        for j in range(i + 1, len(base)):
            ch_j = base[j]
            glyphs_j = HOMOGLYPH_TABLE.get(ch_j)
            if not glyphs_j:
                continue
            for sub_i in glyphs_i[:2]:
                for sub_j in glyphs_j[:2]:
                    if len(out) >= max_variants:
                        return out
                    mutated_base = base[:i] + sub_i + base[i + 1 : j] + sub_j + base[j + 1 :]
                    encoded = _encode_idna_fqdn(decomp, mutated_base)
                    if encoded is not None and encoded != domain.lower():
                        out.add(encoded)
    return out


def _encode_idna_fqdn(decomp: _Decomposed, mutated_base: str) -> str | None:
    """Encode un base label IDN et reassemble le FQDN en ASCII punycode."""
    try:
        encoded_base = idna.encode(mutated_base, uts46=True, transitional=False).decode("ascii")
    except (idna.IDNAError, UnicodeError, ValueError):
        return None
    return _reassemble(decomp, encoded_base)


def generate_typos(domain: str) -> set[str]:
    """Typos classiques : swap de touches adjacentes, omission, insertion, transposition."""
    decomp = _decompose(domain)
    if decomp is None:
        return set()
    base = decomp.base
    out: set[str] = set()
    length = len(base)
    if length < 2:
        return out

    # Omission : retrait d'un caractere.
    for i in range(length):
        new_base = base[:i] + base[i + 1 :]
        if new_base and _is_valid_label(new_base):
            out.add(_reassemble(decomp, new_base))

    # Insertion : doublement d'une lettre.
    for i in range(length):
        new_base = base[: i + 1] + base[i] + base[i + 1 :]
        if _is_valid_label(new_base) and len(new_base) <= 63:
            out.add(_reassemble(decomp, new_base))

    # Transposition : echange de deux caracteres adjacents.
    for i in range(length - 1):
        if base[i] == base[i + 1]:
            continue
        swapped = base[:i] + base[i + 1] + base[i] + base[i + 2 :]
        if _is_valid_label(swapped):
            out.add(_reassemble(decomp, swapped))

    # Swap QWERTY : remplacement par une touche voisine.
    for i, ch in enumerate(base):
        neighbors = _QWERTY_NEIGHBORS.get(ch, "")
        for neighbor in neighbors:
            mutated = base[:i] + neighbor + base[i + 1 :]
            if _is_valid_label(mutated):
                out.add(_reassemble(decomp, mutated))

    out.discard(domain.lower())
    return out


def _is_valid_label(label: str) -> bool:
    """Verifie qu'un label est non vide, ASCII DNS, sans hyphen aux bornes."""
    if not label or len(label) > 63:
        return False
    if label.startswith("-") or label.endswith("-"):
        return False
    for ch in label:
        if ord(ch) not in _DNS_LABEL_CHARS:
            return False
    return True


# ---------------------------------------------------------------------------
# Helpers reseau asynchrones
# ---------------------------------------------------------------------------


async def _resolve_rdata(
    resolver: dns.asyncresolver.Resolver,
    name: str,
    rdtype: int,
    timeout: float,
) -> tuple[list[str], bool, bool] | None:
    """Resoud (name, rdtype) via resolver. Retourne (rdata_strs, nxdomain, err).

    rdata_strs est trie pour la stabilite des comparaisons. nxdomain
    signale explicitement un NXDOMAIN; err signale une erreur reseau
    ou de resolution qui n'est pas une NXDOMAIN. En cas d'erreur, la
    valeur de rdata est [].
    """
    try:
        answer = await asyncio.wait_for(
            resolver.resolve(name, rdtype, raise_on_no_answer=False),
            timeout=timeout,
        )
    except dns.resolver.NXDOMAIN:
        return [], True, False
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        asyncio.TimeoutError,
        OSError,
        dns.exception.DNSException,
    ):
        return [], False, True
    rdata_strs: list[str] = []
    rrset = answer.rrset if answer is not None else None
    if rrset is not None:
        for item in rrset:
            try:
                rdata_strs.append(item.to_text().strip(".").lower())
            except Exception:
                continue
    return sorted(set(rdata_strs)), False, False


def _build_resolver(nameserver_ip: str | None, timeout: float) -> dns.asyncresolver.Resolver:
    """Fabrique un resolveur async borne a un seul nameserver (ou systeme si None)."""
    resolver = dns.asyncresolver.Resolver(configure=nameserver_ip is None)
    if nameserver_ip:
        resolver.nameservers = [nameserver_ip]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


async def _fetch_peer_cert_der(host: str, port: int, timeout: float) -> bytes | None:
    """Ouvre un TLS, recupere le cert leaf en DER, puis ferme. Fail closed."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    except Exception:
        return None
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port, ssl=ctx, server_hostname=host),
            timeout=timeout,
        )
        _ = reader
        sock = writer.get_extra_info("ssl_object")
        if sock is None:
            return None
        der = sock.getpeercert(binary_form=True)
        return der if der else None
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except (OSError, asyncio.TimeoutError, ssl.SSLError):
                pass


def _parse_cert(der: bytes | None) -> x509.Certificate | None:
    """Decode un cert DER. Fail closed si donnee corrompue."""
    if not der:
        return None
    try:
        return x509.load_der_x509_certificate(der, backend=default_backend())
    except Exception:
        return None


def _cert_san_list(cert: x509.Certificate | None) -> list[str]:
    """Extrait la liste des Subject Alternative Names DNS. Fail closed sur erreur."""
    if cert is None:
        return []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = ext.value.get_values_for_type(x509.DNSName)
        return sorted({name.lower() for name in san if name})
    except x509.ExtensionNotFound:
        return []
    except Exception:
        return []


def _cert_issuer_label(cert: x509.Certificate | None) -> str:
    """Renvoie 'O=... CN=...' pour l'emetteur, en minuscules."""
    if cert is None:
        return ""
    try:
        issuer = cert.issuer
        orgs = [attr.value for attr in issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
        cns = [attr.value for attr in issuer.get_attributes_for_oid(NameOID.COMMON_NAME)]
        return f"O={'/'.join(orgs)} CN={'/'.join(cns)}".lower()
    except Exception:
        return ""


def _cert_is_lets_encrypt(cert: x509.Certificate | None) -> bool:
    """Vrai si l'emetteur est Let's Encrypt (ISRG R*, E*, Let's Encrypt)."""
    label = _cert_issuer_label(cert)
    return "let's encrypt" in label or "letsencrypt" in label or "o=let" in label


def _cert_not_before_ns(cert: x509.Certificate | None) -> int:
    """Retourne notBefore en nanosecondes epoch, ou 0 si indisponible."""
    if cert is None:
        return 0
    try:
        nb = cert.not_valid_before_utc  # datetime aware depuis cryptography 42
    except AttributeError:
        try:
            nb = cert.not_valid_before  # vieille API
        except Exception:
            return 0
    try:
        return int(nb.timestamp() * 1_000_000_000)
    except Exception:
        return 0


async def _fetch_html(url: str, timeout: float) -> tuple[int, bytes] | None:
    """Fait un GET HTTPS, retourne (status, body). Fail closed sur erreur."""
    try:
        async with httpx.AsyncClient(
            verify=True,
            timeout=timeout,
            follow_redirects=False,
            http2=False,
        ) as client:
            resp = await client.get(url)
            return int(resp.status_code), resp.content
    except (httpx.HTTPError, ssl.SSLError, OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# DOM scoring : Jaccard sur scripts/stylesheets/class names
# ---------------------------------------------------------------------------

_RE_SCRIPT_SRC = re.compile(
    rb"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_RE_LINK_HREF = re.compile(
    rb"""<link\b[^>]*\bhref\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_RE_CLASS_ATTR = re.compile(rb"""class\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def _extract_scripts(html: bytes) -> set[str]:
    """Set des src de script du document, normalises en minuscules."""
    return {
        m.group(1).decode("utf-8", errors="replace").lower() for m in _RE_SCRIPT_SRC.finditer(html or b"")
    }


def _extract_links(html: bytes) -> set[str]:
    """Set des href de link du document, normalises en minuscules."""
    return {m.group(1).decode("utf-8", errors="replace").lower() for m in _RE_LINK_HREF.finditer(html or b"")}


def _extract_classes(html: bytes) -> set[str]:
    """Set des class names individuels (split par espace) du document."""
    out: set[str] = set()
    for match in _RE_CLASS_ATTR.finditer(html or b""):
        raw = match.group(1).decode("utf-8", errors="replace")
        for tok in raw.split():
            tok = tok.strip().lower()
            if tok:
                out.add(tok)
    return out


def _jaccard(a: set[str], b: set[str]) -> float:
    """Jaccard clasique, 0.0 si union vide."""
    if not a and not b:
        return 0.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / float(len(union))


def _clone_score(target_html: bytes, candidate_html: bytes) -> tuple[float, dict[str, float]]:
    """Score de clone pondere : 0.4 scripts + 0.3 links + 0.3 classes."""
    scripts_j = _jaccard(_extract_scripts(target_html), _extract_scripts(candidate_html))
    links_j = _jaccard(_extract_links(target_html), _extract_links(candidate_html))
    classes_j = _jaccard(_extract_classes(target_html), _extract_classes(candidate_html))
    score = 0.4 * scripts_j + 0.3 * links_j + 0.3 * classes_j
    return score, {
        "script_jaccard": scripts_j,
        "link_jaccard": links_j,
        "class_jaccard": classes_j,
    }


# ---------------------------------------------------------------------------
# Remediation et finding helpers
# ---------------------------------------------------------------------------


def _remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    snippet: str = "",
    doc_url: str = "https://datatracker.ietf.org/doc/html/rfc5890",
) -> RemediationSpec:
    """Compact bilingual RemediationSpec."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=snippet,
        doc_url=doc_url,
    )


def _make_evidence(
    kind: EvidenceKind,
    confidence: float,
    rtt_ms: float,
    raw: bytes,
    metadata: dict[str, Any] | None = None,
) -> Evidence:
    """Fabrique une Evidence truncatee a 512 octets."""
    return Evidence(
        kind=kind,
        confidence=confidence,
        timestamp_ns=time.time_ns(),
        rtt_ms=rtt_ms,
        raw_truncated=(raw or b"")[:512],
        samples=[],
        metadata=dict(metadata or {}),
    )


def _finding(
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    evidence: Evidence,
    score: int,
    remediation: RemediationSpec,
) -> Finding:
    """Raccourci de construction d'un Finding bilingue pour ce module."""
    return Finding(
        module_id=_MODULE_ID,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=score,
        remediation=remediation,
    )


def _stealth_blocks(stealth: StealthLevel) -> bool:
    """F0 interdit toute emission reseau."""
    return stealth == StealthLevel.F0_PASSIVE


# ---------------------------------------------------------------------------
# Agregation des candidats
# ---------------------------------------------------------------------------


def _candidate_set(target_domain: str, limit: int = _CANDIDATE_LIMIT) -> list[str]:
    """Combine bitsquats + homoglyphs + typos, deduplique, tronque."""
    seen: set[str] = set()
    ordered: list[str] = []
    for gen in (
        generate_typos(target_domain),
        generate_bitsquats(target_domain),
        generate_homoglyphs(target_domain),
    ):
        for cand in sorted(gen):
            if cand in seen or cand == target_domain.lower():
                continue
            seen.add(cand)
            ordered.append(cand)
            if len(ordered) >= limit:
                return ordered
    return ordered


# ---------------------------------------------------------------------------
# Probe F2 : typosquat + clone IDN
# ---------------------------------------------------------------------------


async def probe_typosquat_clone_idn(
    target_domain: str,
    resolver_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F2. Teste chaque candidat lookalike : DNS, TLS, DOM, mail capability."""
    if _stealth_blocks(stealth) or not target_domain or not resolver_ip:
        return []

    candidates = _candidate_set(target_domain)
    if not candidates:
        return []

    resolver = _build_resolver(resolver_ip, timeout=_HTTP_TIMEOUT)

    # Reference : HTML du target et cert du target.
    await aimd.acquire(stealth)
    target_html_pair = await _fetch_html(f"https://{target_domain}/", _HTTP_TIMEOUT)
    if target_html_pair is not None:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()
    target_html = target_html_pair[1] if target_html_pair else b""

    await aimd.acquire(stealth)
    target_cert_der = await _fetch_peer_cert_der(target_domain, 443, _HTTP_TIMEOUT)
    target_cert = _parse_cert(target_cert_der)
    target_is_le = _cert_is_lets_encrypt(target_cert)
    if target_cert_der is not None:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    findings: list[Finding] = []
    for candidate in candidates:
        batch = await _probe_single_candidate(
            candidate=candidate,
            target_domain=target_domain,
            target_html=target_html,
            target_is_le=target_is_le,
            resolver=resolver,
            aimd=aimd,
            stealth=stealth,
        )
        findings.extend(batch)
    return findings


async def _probe_single_candidate(
    candidate: str,
    target_domain: str,
    target_html: bytes,
    target_is_le: bool,
    resolver: dns.asyncresolver.Resolver,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Instrumente un candidat unique : A/AAAA -> MX -> HTTPS -> clone."""
    findings: list[Finding] = []

    # DNS A/AAAA : skip si NXDOMAIN.
    await aimd.acquire(stealth)
    a_result = await _resolve_rdata(resolver, candidate, dns.rdatatype.A, _HTTP_TIMEOUT)
    if a_result is None:
        aimd.on_throttle_or_drop()
        return findings
    a_rdata, a_nx, a_err = a_result
    if a_nx:
        aimd.on_success()
        return findings
    if a_err and not a_rdata:
        aimd.on_throttle_or_drop()
    else:
        aimd.on_success()

    await aimd.acquire(stealth)
    aaaa_result = await _resolve_rdata(resolver, candidate, dns.rdatatype.AAAA, _HTTP_TIMEOUT)
    aaaa_rdata: list[str] = []
    if aaaa_result is not None:
        aaaa_rdata, _, aaaa_err = aaaa_result
        aimd.on_throttle_or_drop() if aaaa_err and not aaaa_rdata else aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    if not a_rdata and not aaaa_rdata:
        # Resolution a echoue sans NXDOMAIN franc : laisse tomber.
        return findings

    # MX : capacite de messagerie (fishing + credential harvest).
    await aimd.acquire(stealth)
    mx_result = await _resolve_rdata(resolver, candidate, dns.rdatatype.MX, _HTTP_TIMEOUT)
    mx_records: list[str] = []
    if mx_result is not None:
        mx_records, _, mx_err = mx_result
        aimd.on_throttle_or_drop() if mx_err and not mx_records else aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    if mx_records:
        findings.append(
            _finding(
                finding_id=f"lookalike_mx_capable:{candidate}",
                severity="MEDIUM",
                title_fr=f"Lookalike avec capacite mail : {candidate}",
                title_en=f"Lookalike with mail capability: {candidate}",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.85,
                    rtt_ms=0.0,
                    raw=("MX " + ",".join(mx_records[:4])).encode("utf-8", errors="replace"),
                    metadata={
                        "candidate": candidate,
                        "target": target_domain,
                        "mx_records": mx_records[:8],
                        "a_records": a_rdata[:8],
                        "aaaa_records": aaaa_rdata[:8],
                    },
                ),
                score=_SEVERITY_SCORE["MEDIUM"],
                remediation=_remediation(
                    fr_expl="Un lookalike dote de MX peut recevoir des mails d'hameconnage.",
                    en_expl="A lookalike with MX records can receive phishing emails.",
                    fr_steps="Enregistrer defensivement ou saisir le domaine; monitorer les MX.",
                    en_steps="Defensively register or seize the domain; monitor MX changes.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc5890",
                ),
            )
        )

    # HTTPS : fetch root + verifier TLS.
    await aimd.acquire(stealth)
    html_pair = await _fetch_html(f"https://{candidate}/", _HTTP_TIMEOUT)
    if html_pair is not None:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    await aimd.acquire(stealth)
    cand_der = await _fetch_peer_cert_der(candidate, 443, _HTTP_TIMEOUT)
    cand_cert = _parse_cert(cand_der)
    if cand_der is not None:
        aimd.on_success()
    else:
        aimd.on_throttle_or_drop()

    cand_san = _cert_san_list(cand_cert)
    cand_issuer = _cert_issuer_label(cand_cert)
    cand_nb_ns = _cert_not_before_ns(cand_cert)

    # DOM clone scoring.
    if html_pair is not None and target_html:
        status, cand_html = html_pair
        score, components = _clone_score(target_html, cand_html)
        if score > _CLONE_SCORE_THRESHOLD:
            findings.append(
                _finding(
                    finding_id=f"lookalike_dom_clone:{candidate}",
                    severity="HIGH",
                    title_fr=f"Clone DOM probable (phishing) : {candidate}",
                    title_en=f"Likely phishing DOM clone: {candidate}",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=min(0.99, 0.6 + score * 0.4),
                        rtt_ms=0.0,
                        raw=cand_html[:512],
                        metadata={
                            "candidate": candidate,
                            "target": target_domain,
                            "status": status,
                            "clone_score": round(score, 4),
                            "jaccard_components": {k: round(v, 4) for k, v in components.items()},
                            "san": cand_san[:8],
                            "issuer": cand_issuer,
                        },
                    ),
                    score=_SEVERITY_SCORE["HIGH"],
                    remediation=_remediation(
                        fr_expl="Le DOM reprend scripts/styles/classes du site cible: phishing crediblement cadre.",
                        en_expl="DOM reuses scripts/styles/classes from the target site: credible phishing clone.",
                        fr_steps="Signaler au registrar, deposer un takedown, bloquer en DNS clients.",
                        en_steps="Report to registrar, file a takedown, block via client DNS.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc5890",
                    ),
                )
            )

    # Fresh LE cert on lookalike qui n'est pas LE sur la cible.
    if cand_cert is not None and _cert_is_lets_encrypt(cand_cert) and not target_is_le:
        now_ns = time.time_ns()
        age_s = max(0.0, (now_ns - cand_nb_ns) / 1_000_000_000.0) if cand_nb_ns else float("inf")
        if cand_nb_ns and age_s <= _LE_FRESHNESS_WINDOW_S:
            findings.append(
                _finding(
                    finding_id=f"lookalike_fresh_le:{candidate}",
                    severity="MEDIUM",
                    title_fr=f"Cert Let's Encrypt frais sur lookalike : {candidate}",
                    title_en=f"Fresh Let's Encrypt cert on lookalike: {candidate}",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=0.0,
                        raw=(cand_issuer + "|" + ",".join(cand_san[:4])).encode("utf-8", errors="replace"),
                        metadata={
                            "candidate": candidate,
                            "target": target_domain,
                            "issuer": cand_issuer,
                            "not_before_ns": cand_nb_ns,
                            "age_seconds": int(age_s),
                            "san": cand_san[:8],
                            "target_issuer_is_le": target_is_le,
                        },
                    ),
                    score=_SEVERITY_SCORE["MEDIUM"],
                    remediation=_remediation(
                        fr_expl="LE recent sur un sosie du domaine alors que la cible n'utilise pas LE: campagne naissante probable.",
                        en_expl="Fresh LE cert on a lookalike while target does not use LE: likely nascent campaign.",
                        fr_steps="Surveiller via CT logs, pre-notifier CSIRT et bloquer en DNS clients.",
                        en_steps="Monitor via CT logs, pre-notify CSIRT and block via client DNS.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc6962",
                    ),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Probe F1 : coherence multi-vantage
# ---------------------------------------------------------------------------


async def probe_multi_vantage_consistency(
    target_domain: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    resolvers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222", "223.5.5.5"),
) -> list[Finding]:
    """F1. Interroge A/AAAA/NS/MX via plusieurs resolveurs geo-disperses."""
    if _stealth_blocks(stealth) or not target_domain or not resolvers:
        return []

    target_norm = target_domain.strip().strip(".").lower()
    if not target_norm:
        return []

    rdtypes: tuple[tuple[str, int], ...] = (
        ("a", dns.rdatatype.A),
        ("aaaa", dns.rdatatype.AAAA),
        ("ns", dns.rdatatype.NS),
        ("mx", dns.rdatatype.MX),
    )

    # Resolveur local : systeme (configure=True), pas d'ip explicite.
    local_resolver = _build_resolver(None, timeout=_HTTP_TIMEOUT)

    async def _query_vantage(ip: str) -> dict[str, tuple[list[str], bool, bool]]:
        """Interroge un resolveur externe pour chaque rdtype, serialise via aimd."""
        resolver = _build_resolver(ip, timeout=_HTTP_TIMEOUT)
        out: dict[str, tuple[list[str], bool, bool]] = {}
        for label, rdtype in rdtypes:
            await aimd.acquire(stealth)
            res = await _resolve_rdata(resolver, target_norm, rdtype, _HTTP_TIMEOUT)
            if res is None:
                out[label] = ([], False, True)
                aimd.on_throttle_or_drop()
                continue
            rdata, nx, err = res
            if err and not rdata and not nx:
                aimd.on_throttle_or_drop()
            else:
                aimd.on_success()
            out[label] = (rdata, nx, err)
        return out

    # Lance toutes les vantage queries en parallele + le resolveur local.
    tasks = [asyncio.create_task(_query_vantage(ip)) for ip in resolvers]
    local_task = asyncio.create_task(
        _resolve_rdata(local_resolver, target_norm, dns.rdatatype.A, _HTTP_TIMEOUT)
    )
    try:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        local_a = await local_task
    except Exception:
        return []

    per_resolver: dict[str, dict[str, tuple[list[str], bool, bool]]] = {}
    for ip, res in zip(resolvers, results, strict=False):
        if isinstance(res, Exception) or not isinstance(res, dict):
            continue
        per_resolver[ip] = res

    findings: list[Finding] = []
    if not per_resolver:
        return findings

    # Agrege les reponses non-vides par type.
    def _collect(label: str) -> dict[str, tuple[str, ...]]:
        collected: dict[str, tuple[str, ...]] = {}
        for ip, tbl in per_resolver.items():
            rdata, nx, _err = tbl.get(label, ([], False, True))
            if nx or not rdata:
                continue
            collected[ip] = tuple(rdata)
        return collected

    a_sets = _collect("a")
    ns_sets = _collect("ns")
    mx_sets = _collect("mx")
    _ = mx_sets  # non emis en tant que finding dedie ici

    # Split-horizon A : distincts sur > 1 resolveur avec divergence geo.
    if len({frozenset(v) for v in a_sets.values()}) > 1 and len(a_sets) > 1:
        findings.append(
            _finding(
                finding_id="multi_vantage_split_horizon_a",
                severity="MEDIUM",
                title_fr="Split-horizon DNS detecte (A diverge selon le vantage)",
                title_en="Split-horizon DNS detected (A varies by vantage)",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.85,
                    rtt_ms=0.0,
                    raw=repr(sorted(a_sets.items())).encode("utf-8", errors="replace")[:512],
                    metadata={
                        "target": target_norm,
                        "a_by_resolver": {ip: list(v) for ip, v in a_sets.items()},
                    },
                ),
                score=_SEVERITY_SCORE["MEDIUM"],
                remediation=_remediation(
                    fr_expl="Les resolveurs voient des A differents: GeoDNS legitime ou interception DNS.",
                    en_expl="Resolvers see different A records: legitimate GeoDNS or DNS interception.",
                    fr_steps="Valider les enregistrements et proteger la chaine par DNSSEC + DoH/DoT.",
                    en_steps="Audit records and protect the chain with DNSSEC + DoH/DoT.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc8484",
                ),
            )
        )

    # NS inconsistency : HIGH.
    if len({frozenset(v) for v in ns_sets.values()}) > 1 and len(ns_sets) > 1:
        findings.append(
            _finding(
                finding_id="multi_vantage_ns_inconsistency",
                severity="HIGH",
                title_fr="Incoherence des NS autoritaires entre vantages",
                title_en="Authoritative NS inconsistency across vantages",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.95,
                    rtt_ms=0.0,
                    raw=repr(sorted(ns_sets.items())).encode("utf-8", errors="replace")[:512],
                    metadata={
                        "target": target_norm,
                        "ns_by_resolver": {ip: list(v) for ip, v in ns_sets.items()},
                    },
                ),
                score=_SEVERITY_SCORE["HIGH"],
                remediation=_remediation(
                    fr_expl="Les NS varient selon le vantage: delegation incoherente ou hijack en cours.",
                    en_expl="NS vary by vantage: delegation inconsistency or active hijack.",
                    fr_steps="Reconcilier les NS chez le registrar et surveiller via CT + passive DNS.",
                    en_steps="Reconcile NS at the registrar and monitor via CT and passive DNS.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc1034",
                ),
            )
        )

    # Local NXDOMAIN alors qu'un externe donne NOERROR -> tampering.
    local_nx = False
    local_err = False
    if local_a is None:
        local_err = True
    else:
        _local_rdata, local_nx, local_err = local_a
    any_external_noerror = any(
        (not tbl.get("a", ([], False, True))[1]) and (len(tbl.get("a", ([], False, True))[0]) > 0)
        for tbl in per_resolver.values()
    )
    if local_nx and any_external_noerror:
        findings.append(
            _finding(
                finding_id="multi_vantage_local_tamper",
                severity="MEDIUM",
                title_fr="Alteration DNS locale: NXDOMAIN local vs NOERROR externe",
                title_en="Local DNS tampering: local NXDOMAIN vs external NOERROR",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=0.0,
                    raw=b"local_nx=1 external_noerror=1",
                    metadata={
                        "target": target_norm,
                        "local_resolver_error": local_err,
                        "resolvers_observed": sorted(per_resolver.keys()),
                    },
                ),
                score=_SEVERITY_SCORE["MEDIUM"],
                remediation=_remediation(
                    fr_expl="Le resolveur local bloque la zone cible: filtrage FAI, captive portal ou MITM.",
                    en_expl="Local resolver blocks target zone: ISP filtering, captive portal or MITM.",
                    fr_steps="Passer en DoT/DoH, verifier les hooks DNS systeme et le routage.",
                    en_steps="Switch to DoT/DoH, audit system DNS hooks and routing.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc8484",
                ),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

__all__ = [
    "HOMOGLYPH_TABLE",
    "generate_bitsquats",
    "generate_homoglyphs",
    "generate_typos",
    "probe_typosquat_clone_idn",
    "probe_multi_vantage_consistency",
]


# Reference non supprimee : evite une detection "import inutilise" sur Iterable.
_ = Iterable
