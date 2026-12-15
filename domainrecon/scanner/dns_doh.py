# =============================================================================
# DomainRecon - Scanner : DNS over HTTPS (RFC 8484, API JSON)
# =============================================================================
# Client asynchrone de secours quand UDP 53 est bloqué en sortie (pare-feu
# d'entreprise, VPN, Freebox, antivirus). Pur httpx + stdlib : aucune
# dépendance dnspython ici ; seules les exceptions dnspython sont levées
# dans les fonctions pour que le code appelant (scanner/dns.py et consorts)
# n'ait rien à brancher. Trois fournisseurs essayés dans l'ordre, bascule
# au premier échec, timeout court par fournisseur ; sonde HTTPS 443 avec
# cache court pour trancher au démarrage.
# =============================================================================
# EN: Async DNS over HTTPS client (RFC 8484 JSON form) used as fallback when
# outbound UDP 53 is blocked. Keeps stdlib + httpx only; dnspython exception
# types are raised to stay drop-in compatible with the existing callers.
# =============================================================================

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable
from dataclasses import dataclass

import httpx

# -----------------------------------------------------------------------------
# Fournisseurs DoH : (nom, URL, drapeau API JSON)
# EN: DoH providers tried in order. First Status==0 wins.
# -----------------------------------------------------------------------------
DEFAULT_PROVIDERS: tuple[tuple[str, str, bool], ...] = (
    ("cloudflare", "https://cloudflare-dns.com/dns-query", True),
    ("google", "https://dns.google/resolve", True),
    ("quad9", "https://dns11.quad9.net:5053/dns-query", True),
)

# Codes RFC 1035 / IANA utilisés par le paramètre `type` de la forme JSON.
# EN: Common rrtype -> IANA numeric code map.
_MAP_TYPE: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "DS": 43,
    "RRSIG": 46,
    "NSEC": 47,
    "DNSKEY": 48,
    "NSEC3": 50,
    "TLSA": 52,
    "SVCB": 64,
    "HTTPS": 65,
    "CAA": 257,
}

# Reverse map pour normaliser le champ `type` renvoyé par le fournisseur.
_CODE_TO_TYPE: dict[int, str] = {code: name for name, code in _MAP_TYPE.items()}

# En-tête obligatoire pour la forme JSON (RFC 8484 §4.2.1).
_JSON_HEADERS = {"accept": "application/dns-json"}

# Statuts DNS (RFC 1035 §4.1.1).
_STATUS_NOERROR = 0
_STATUS_NXDOMAIN = 3

# Sonde HTTPS 443 : cache module-level, horodatage monotone.
_PROBE_TTL = 60.0
_CACHE: dict[str, tuple[float, bool]] = {}


# -----------------------------------------------------------------------------
# Réponse normalisée
# -----------------------------------------------------------------------------
@dataclass(frozen=True)
class DoHAnswer:
    """Réponse DoH normalisée (shape proche de dnspython .rrset[0].to_text())."""

    rrtype: str
    name: str
    data: str
    ttl: int


# -----------------------------------------------------------------------------
# Exceptions dnspython-compatibles : import tardif pour tenir la contrainte
# "stdlib + httpx only" au chargement du module.
# EN: Lazy import so the module itself stays stdlib + httpx only.
# -----------------------------------------------------------------------------
def _nxdomain_exc() -> type[BaseException]:
    import dns.resolver  # import tardif

    return dns.resolver.NXDOMAIN


def _lifetime_timeout_exc() -> type[BaseException]:
    import dns.resolver  # import tardif

    return dns.resolver.LifetimeTimeout


# -----------------------------------------------------------------------------
# Normalisation d'une entrée JSON vers DoHAnswer
# -----------------------------------------------------------------------------
def _normalize_entry(entry: dict, fallback_type: str) -> DoHAnswer | None:
    """Convertit une entrée Answer JSON en DoHAnswer, ou None si invalide."""
    if not isinstance(entry, dict):
        return None
    raw_type = entry.get("type")
    if isinstance(raw_type, int):
        rrtype = _CODE_TO_TYPE.get(raw_type, str(raw_type))
    elif isinstance(raw_type, str):
        rrtype = raw_type.upper()
    else:
        rrtype = fallback_type
    name = str(entry.get("name", "")).rstrip(".")
    try:
        ttl = int(entry.get("TTL", 0))
    except (TypeError, ValueError):
        ttl = 0
    data = entry.get("data")
    if not isinstance(data, str):
        return None
    # TXT : enlever les guillemets qui enveloppent chaque chaîne.
    # EN: TXT values arrive quoted; strip surrounding quotes.
    if rrtype == "TXT":
        data = data.strip()
        if len(data) >= 2 and data.startswith('"') and data.endswith('"'):
            data = data[1:-1]
    return DoHAnswer(rrtype=rrtype, name=name, data=data, ttl=ttl)


def _filter_rrtype(entries: Iterable[DoHAnswer], rrtype: str) -> list[DoHAnswer]:
    """Garde les enregistrements du type demandé (le fournisseur peut inclure les CNAME intermédiaires)."""
    kept = [a for a in entries if a.rrtype == rrtype]
    return kept or list(entries)


# -----------------------------------------------------------------------------
# Interrogation d'un fournisseur
# -----------------------------------------------------------------------------
async def _query_provider(
    client: httpx.AsyncClient,
    url: str,
    name: str,
    rrtype_name: str,
    rrtype_code: int,
    timeout: float,
) -> tuple[int, list[DoHAnswer]]:
    """Interroge un fournisseur DoH. Renvoie (Status, réponses).

    Lève httpx.HTTPError, asyncio.TimeoutError ou ValueError si la requête
    échoue : l'appelant bascule alors sur le fournisseur suivant.
    """
    # Les deux formes de paramètre `type` sont acceptées par les trois
    # fournisseurs : on envoie le code numérique, plus compact et sans
    # ambiguïté sur les types rares.
    params = {"name": name, "type": str(rrtype_code), "ct": "application/dns-json"}
    resp = await client.get(url, params=params, headers=_JSON_HEADERS, timeout=timeout)
    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, dict):
        raise ValueError("payload non-dict")
    status = int(payload.get("Status", -1))
    answers: list[DoHAnswer] = []
    raw_answers = payload.get("Answer")
    if isinstance(raw_answers, list):
        for entry in raw_answers:
            normalized = _normalize_entry(entry, rrtype_name)
            if normalized is not None:
                answers.append(normalized)
    return status, _filter_rrtype(answers, rrtype_name)


# -----------------------------------------------------------------------------
# API publique : résolution
# -----------------------------------------------------------------------------
async def resolve_doh(
    name: str,
    rrtype: str,
    *,
    client: httpx.AsyncClient | None = None,
    providers: Iterable[tuple[str, str, bool]] = DEFAULT_PROVIDERS,
    timeout: float = 5.0,
) -> list[DoHAnswer]:
    """Résout `name`/`rrtype` via DoH. Fail-closed : jamais de propagation réseau brute.

    Essaie les fournisseurs dans l'ordre. Status==0 : succès renvoyé.
    Status==3 (NXDOMAIN) : lève dns.resolver.NXDOMAIN pour rester compatible
    avec le code appelant qui traite déjà cette exception.
    Tout autre code / timeout / erreur réseau : bascule sur le suivant.
    Si tous échouent : lève dns.resolver.LifetimeTimeout.
    """
    rrtype_name = rrtype.upper().strip()
    rrtype_code = _MAP_TYPE.get(rrtype_name)
    if rrtype_code is None:
        # Code inconnu : on tente quand même en envoyant le nom (les fournisseurs
        # acceptent les deux formes), sans mapping inverse pour la normalisation.
        try:
            rrtype_code = int(rrtype_name)
        except ValueError as e:
            raise ValueError(f"rrtype inconnu : {rrtype}") from e

    query_name = name.strip().rstrip(".")
    if not query_name:
        raise _nxdomain_exc()

    owns_client = client is None
    http_client = client or httpx.AsyncClient(http2=False, follow_redirects=False)
    try:
        last_nxdomain = False
        for _provider_name, url, _use_json in providers:
            try:
                status, answers = await _query_provider(
                    http_client, url, query_name, rrtype_name, rrtype_code, timeout
                )
            except (httpx.HTTPError, asyncio.TimeoutError, TimeoutError, ValueError):
                continue
            if status == _STATUS_NOERROR:
                return answers
            if status == _STATUS_NXDOMAIN:
                # Un seul fournisseur suffit à affirmer NXDOMAIN : il peut
                # cependant être filtrant, on retient le signal mais on
                # continue si un suivant répond mieux.
                last_nxdomain = True
                continue
            # Autre code RCODE : traité comme un échec, essai suivant.
            continue
        if last_nxdomain:
            raise _nxdomain_exc()
        raise _lifetime_timeout_exc()
    finally:
        if owns_client:
            await http_client.aclose()


# -----------------------------------------------------------------------------
# Sonde HTTPS 443 : au moins un fournisseur joignable ?
# -----------------------------------------------------------------------------
async def _probe_once(timeout: float = 3.0) -> bool:
    """Teste HTTPS 443 vers chaque fournisseur jusqu'à un succès."""
    async with httpx.AsyncClient(http2=False, follow_redirects=False) as client:
        for _name, url, _use_json in DEFAULT_PROVIDERS:
            params = {"name": "cloudflare.com", "type": "1"}
            try:
                resp = await client.get(url, params=params, headers=_JSON_HEADERS, timeout=timeout)
                if resp.status_code == 200:
                    return True
            except (httpx.HTTPError, asyncio.TimeoutError, TimeoutError):
                continue
    return False


def is_doh_available() -> bool:
    """True si HTTPS 443 atteint au moins un fournisseur DoH.

    Résultat mis en cache 60 s (clé module-level, horodatage monotone).
    Non bloquant côté boucle existante : à appeler via asyncio.run uniquement
    au démarrage ou dans un contexte sans boucle active.
    """
    now = time.monotonic()
    cached = _CACHE.get("probe")
    if cached is not None and now - cached[0] < _PROBE_TTL:
        return cached[1]
    try:
        available = asyncio.run(_probe_once())
    except RuntimeError:
        # Boucle déjà active : impossible d'ouvrir asyncio.run ici.
        # Pas de probe synchrone fiable : réponse conservatrice False,
        # non mise en cache pour que l'appel suivant retente.
        return False
    except Exception:
        available = False
    _CACHE["probe"] = (now, available)
    return available
