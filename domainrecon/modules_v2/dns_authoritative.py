"""Famille 7.3 : sondes DNS autoritatives avancees.

Primitives wire DNS (encodage/decodage), 0x20 bit randomization, EDNS0
cookies, NSEC/NSEC3 walking et crack offline, verification de la chaine
DNSSEC, snoop d'open resolver et sondes SVCB/HTTPS. Pur stdlib,
deterministe, fail-closed.
"""

from __future__ import annotations

import asyncio
import hashlib
import random
import socket
import struct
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
# Constantes wire DNS
# ---------------------------------------------------------------------------

_B32_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_B32_HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
_TO_B32HEX = str.maketrans(_B32_STD, _B32_HEX)


# Types RR couramment manipules.
_TYPE_A = 1
_TYPE_NS = 2
_TYPE_SOA = 6
_TYPE_AAAA = 28
_TYPE_OPT = 41
_TYPE_DS = 43
_TYPE_RRSIG = 46
_TYPE_NSEC = 47
_TYPE_DNSKEY = 48
_TYPE_NSEC3 = 50
_TYPE_NSEC3PARAM = 51
_TYPE_SVCB = 64
_TYPE_HTTPS = 65

_CLASS_IN = 1

# Options EDNS0.
_EDNS_NSID = 3
_EDNS_COOKIE = 10

# Wordlist embarquee : hotes communs pour cracker NSEC3 hors ligne.
COMMON_HOSTS: list[str] = [
    "www",
    "mail",
    "api",
    "dev",
    "staging",
    "test",
    "admin",
    "portal",
    "vpn",
    "mx",
    "mx1",
    "mx2",
    "smtp",
    "pop",
    "imap",
    "ns1",
    "ns2",
    "git",
    "jira",
    "wiki",
    "intranet",
    "mobile",
    "beta",
    "preprod",
    "cdn",
    "static",
    "assets",
    "img",
    "download",
    "upload",
    "support",
    "docs",
    "status",
    "cloud",
    "backup",
    "autodiscover",
    "owa",
    "exchange",
    "sip",
    "ftp",
    "sftp",
    "ssh",
    "monitoring",
    "metrics",
    "grafana",
    "kibana",
    "sentry",
    "ci",
]


# Timeouts par palier de furtivite (secondes).
_TIMEOUTS: dict[StealthLevel, float] = {
    StealthLevel.F0_PASSIVE: 1.5,
    StealthLevel.F1_QUASI_PASSIVE: 2.0,
    StealthLevel.F2_LIGHT: 2.5,
    StealthLevel.F3_MEASURED: 3.0,
    StealthLevel.F4_ACTIVE: 4.0,
    StealthLevel.F5_INTRUSIVE: 5.0,
}


# Severite -> impact de score par defaut.
_SEVERITY_SCORE: dict[str, int] = {
    "INFO": 0,
    "LOW": -1,
    "MEDIUM": -3,
    "HIGH": -6,
    "CRITICAL": -8,
}


# ---------------------------------------------------------------------------
# Remediations canoniques
# ---------------------------------------------------------------------------


def _remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    snippet: str = "",
    doc_url: str = "https://datatracker.ietf.org/doc/html/rfc5155",
) -> RemediationSpec:
    """Fabrique une RemediationSpec bilingue compacte."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=snippet,
        doc_url=doc_url,
    )


# ---------------------------------------------------------------------------
# Encodage / decodage de noms DNS
# ---------------------------------------------------------------------------


def encode_dns_name(domain: str) -> bytes:
    """Encode un FQDN en labels longueur-prefixes termines par 0x00.

    La casse fournie est preservee (le choix de normaliser revient a
    l'appelant). Les labels vides sont ignores pour tolerer les points
    terminaux ou doublons.
    """
    if domain is None:
        return b"\x00"
    out = bytearray()
    for label in domain.split("."):
        if not label:
            continue
        raw = label.encode("ascii", errors="strict") if _is_pure_ascii(label) else label.encode("idna")
        if len(raw) > 63:
            # Fail closed : label hors norme -> racine seule.
            return b"\x00"
        out.append(len(raw))
        out.extend(raw)
    out.append(0x00)
    return bytes(out)


def _is_pure_ascii(label: str) -> bool:
    """Vrai si tous les caracteres du label sont ASCII imprimables."""
    try:
        label.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode un nom DNS avec support de la compression (0xc0...).

    Retourne (fqdn, nouvel_offset). En cas de donnee corrompue, retourne
    ("", offset_initial) pour fail-closed.
    """
    if offset < 0 or offset >= len(data):
        return "", offset
    labels: list[str] = []
    cursor = offset
    jumped = False
    end_offset = offset
    guard = 0
    while True:
        guard += 1
        if guard > 128:
            # Boucle de compression suspecte : fail closed.
            return "", offset
        if cursor >= len(data):
            return "", offset
        length = data[cursor]
        if length == 0x00:
            cursor += 1
            if not jumped:
                end_offset = cursor
            break
        if (length & 0xC0) == 0xC0:
            if cursor + 1 >= len(data):
                return "", offset
            pointer = ((length & 0x3F) << 8) | data[cursor + 1]
            if not jumped:
                end_offset = cursor + 2
            if pointer >= cursor:
                # Un pointeur doit referencer un offset anterieur.
                return "", offset
            cursor = pointer
            jumped = True
            continue
        if (length & 0xC0) != 0x00:
            # EDNS0 extended label types non supportes ici.
            return "", offset
        start = cursor + 1
        stop = start + length
        if stop > len(data):
            return "", offset
        try:
            labels.append(data[start:stop].decode("ascii", errors="strict"))
        except UnicodeDecodeError:
            labels.append(data[start:stop].decode("latin-1", errors="replace"))
        cursor = stop
    fqdn = ".".join(labels)
    if fqdn:
        fqdn = fqdn + "."
    else:
        fqdn = "."
    return fqdn, end_offset


# ---------------------------------------------------------------------------
# 0x20 bit randomization
# ---------------------------------------------------------------------------


def randomize_0x20(domain: str, prng: random.Random) -> str:
    """Mele aleatoirement la casse des caracteres alphabetiques du FQDN.

    Les points et chiffres sont preserves tels quels. L'alea est tire du
    PRNG injecte afin que l'operation reste reproductible.
    """
    if not domain:
        return domain
    out_chars: list[str] = []
    for ch in domain:
        if ch == ".":
            out_chars.append(ch)
            continue
        if ch.isalpha():
            if prng.random() < 0.5:
                out_chars.append(ch.upper())
            else:
                out_chars.append(ch.lower())
        else:
            out_chars.append(ch)
    return "".join(out_chars)


# ---------------------------------------------------------------------------
# Construction de la requete DNS avec OPT RR (NSID + Cookie)
# ---------------------------------------------------------------------------


def build_edns0_cookie_query(
    qname: str,
    qtype: int,
    txid: int,
    client_cookie: bytes,
) -> bytes:
    """Forge une requete DNS portant un OPT RR avec NSID et DNS Cookie.

    - DO bit arme (DNSSEC OK) dans le champ TTL de l'OPT RR.
    - UDP payload size annonce : 1232 octets (safe MTU EDNS0).
    - NSID : option 3, longueur 0 (demande d'echo d'identite).
    - DNS Cookie : option 10, 8 octets client (RFC 7873).
    """
    if client_cookie is None:
        client_cookie = b"\x00" * 8
    cookie = client_cookie[:8].ljust(8, b"\x00")

    header = struct.pack(
        ">HHHHHH",
        txid & 0xFFFF,
        0x0120,  # RD=1, AD=1
        1,  # QDCOUNT
        0,  # ANCOUNT
        0,  # NSCOUNT
        1,  # ARCOUNT (OPT RR)
    )
    question = encode_dns_name(qname) + struct.pack(">HH", qtype & 0xFFFF, _CLASS_IN)

    # OPT RR : NAME=root, TYPE=41, CLASS=udp_payload_size, TTL=flags+rcode_ext.
    # DO bit arme (bit 15 du MSB du TTL EDNS, soit 0x8000 dans la partie flags).
    opt_name = b"\x00"
    udp_payload = 1232
    ext_rcode = 0
    edns_version = 0
    do_flag = 0x8000
    ttl = (ext_rcode << 24) | (edns_version << 16) | do_flag

    # RDATA : concatenation des options (code, length, data).
    nsid_opt = struct.pack(">HH", _EDNS_NSID, 0)
    cookie_opt = struct.pack(">HH", _EDNS_COOKIE, 8) + cookie
    rdata = nsid_opt + cookie_opt

    opt_rr = opt_name + struct.pack(">HHIH", _TYPE_OPT, udp_payload, ttl & 0xFFFFFFFF, len(rdata)) + rdata
    return header + question + opt_rr


# ---------------------------------------------------------------------------
# Parsing de la reponse DNS
# ---------------------------------------------------------------------------


def parse_dns_response(data: bytes) -> dict[str, Any]:
    """Parse minimal d'une reponse DNS.

    Retourne un dict {txid, flags, rcode, questions, answers, authority,
    additional}. Chaque enregistrement RR est {name, type, ttl, rdata_raw}.
    En cas de corruption, retourne un squelette vide fail-closed.
    """
    empty: dict[str, Any] = {
        "txid": 0,
        "flags": 0,
        "rcode": 0,
        "questions": [],
        "answers": [],
        "authority": [],
        "additional": [],
    }
    if not data or len(data) < 12:
        return empty
    try:
        txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return empty
    rcode = flags & 0x000F
    out: dict[str, Any] = {
        "txid": txid,
        "flags": flags,
        "rcode": rcode,
        "questions": [],
        "answers": [],
        "authority": [],
        "additional": [],
    }
    offset = 12
    # Section questions.
    for _ in range(qd):
        name, offset = decode_dns_name(data, offset)
        if not name or offset + 4 > len(data):
            return empty
        qtype, qclass = struct.unpack(">HH", data[offset : offset + 4])
        offset += 4
        out["questions"].append({"name": name, "type": qtype, "class": qclass})
    # Sections repetees.
    for section, count in (("answers", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            name, offset = decode_dns_name(data, offset)
            if offset + 10 > len(data):
                return out
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                return out
            rdata_raw = data[offset : offset + rdlen]
            offset += rdlen
            out[section].append(
                {
                    "name": name,
                    "type": rtype,
                    "class": rclass,
                    "ttl": ttl,
                    "rdata_raw": rdata_raw,
                }
            )
    return out


# ---------------------------------------------------------------------------
# NSEC3 : hash RFC 5155 et crack offline
# ---------------------------------------------------------------------------


def nsec3_hash(fqdn: str, salt: bytes, iterations: int) -> str:
    """Calcule le hash NSEC3 (RFC 5155) et retourne base32hex sans padding.

    Procedure : wire-encoding minuscule du nom + salt, SHA1, puis
    iterations supplementaires de SHA1(prev + salt). Resultat retourne
    en base32hex minuscule.
    """
    if iterations < 0:
        iterations = 0
    if iterations > 2500:
        # Garde-fou : au-dela, consideree comme hostile (RFC 9276).
        iterations = 2500
    wire = encode_dns_name((fqdn or "").lower())
    digest = hashlib.sha1(wire + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    import base64

    b32 = base64.b32encode(digest).decode("ascii").rstrip("=")
    return b32.translate(_TO_B32HEX).lower()


def crack_nsec3_hashes_offline(
    zone: str,
    salt_hex: str,
    iterations: int,
    captured_hashes: list[str],
    wordlist: list[str],
) -> dict[str, str]:
    """Essaye d'inverser des hashes NSEC3 par force brute dictionnaire.

    Si iterations > 500, le dictionnaire est tronque aux 500 premieres
    entrees pour contenir le cout CPU. Retourne un dict {hash: fqdn}
    pour les correspondances.
    """
    if not zone or not captured_hashes or not wordlist:
        return {}
    try:
        salt = bytes.fromhex(salt_hex or "")
    except ValueError:
        return {}
    effective = wordlist if iterations <= 500 else wordlist[:500]
    captured_norm = {h.lower().rstrip(".") for h in captured_hashes if h}
    hits: dict[str, str] = {}
    zone_norm = zone.strip(".").lower()
    for word in effective:
        if not word:
            continue
        fqdn = f"{word}.{zone_norm}".strip(".")
        h = nsec3_hash(fqdn, salt, iterations)
        if h in captured_norm:
            hits[h] = fqdn
    return hits


# ---------------------------------------------------------------------------
# Primitives reseau asynchrones
# ---------------------------------------------------------------------------


@dataclass
class _UdpResult:
    """Tuple de retour d'une requete UDP."""

    data: bytes
    rtt_ms: float


class _UdpProtocol(asyncio.DatagramProtocol):
    """Protocole datagramme minimal collectant une seule reponse."""

    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self._future = future
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        if not self._future.done():
            self._future.set_result(bytes(data))

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._future.done() and exc is not None:
            self._future.set_exception(exc)


async def _udp_query(
    ip: str,
    port: int,
    payload: bytes,
    timeout: float,
) -> _UdpResult | None:
    """Emet un datagramme et attend une reponse unique. Fail closed sur erreur."""
    loop = asyncio.get_event_loop()
    future: asyncio.Future[bytes] = loop.create_future()
    transport = None
    start = time.monotonic()
    try:
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _UdpProtocol(future),
            remote_addr=(ip, port),
            family=socket.AF_INET if ":" not in ip else socket.AF_INET6,
        )
        transport.sendto(payload)
        data = await asyncio.wait_for(future, timeout=timeout)
    except (OSError, asyncio.TimeoutError, ValueError):
        return None
    finally:
        if transport is not None:
            try:
                transport.close()
            except OSError:
                pass
    rtt_ms = (time.monotonic() - start) * 1000.0
    return _UdpResult(data=data, rtt_ms=rtt_ms)


async def _tcp_dns_query(
    ip: str,
    port: int,
    payload: bytes,
    timeout: float,
) -> _UdpResult | None:
    """Emet une requete DNS en TCP (prefixe de longueur 2 octets)."""
    writer = None
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=ip, port=port),
            timeout=timeout,
        )
        framed = struct.pack(">H", len(payload)) + payload
        writer.write(framed)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        (resp_len,) = struct.unpack(">H", header)
        if resp_len == 0 or resp_len > 65535:
            return None
        data = await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError):
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
            except OSError:
                pass
    rtt_ms = (time.monotonic() - start) * 1000.0
    return _UdpResult(data=data, rtt_ms=rtt_ms)


def _stealth_blocks(stealth: StealthLevel) -> bool:
    """Vrai si le palier de furtivite interdit toute emission sortante."""
    return stealth == StealthLevel.F0_PASSIVE


def _timeout_for(stealth: StealthLevel) -> float:
    """Retourne le timeout reseau associe au palier de furtivite."""
    return _TIMEOUTS.get(stealth, 2.5)


def _make_evidence(
    kind: EvidenceKind,
    confidence: float,
    rtt_ms: float,
    raw: bytes,
    metadata: dict[str, Any] | None = None,
) -> Evidence:
    """Fabrique une Evidence avec truncation defensive a 512 octets."""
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
    module_id: str,
    finding_id: str,
    severity: str,
    title_fr: str,
    title_en: str,
    evidence: Evidence,
    score: int,
    remediation: RemediationSpec,
) -> Finding:
    """Raccourci de construction d'un Finding bilingue."""
    return Finding(
        module_id=module_id,
        finding_id=finding_id,
        severity=severity,
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=score,
        remediation=remediation,
    )


# ---------------------------------------------------------------------------
# Probe 1 : 0x20 + EDNS0 Cookie + NSID + fallback TCP/53
# ---------------------------------------------------------------------------


async def probe_wire_0x20_cookies(
    nameserver_ip: str,
    zone: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    prng: random.Random,
) -> list[Finding]:
    """Sonde la robustesse DNS : preservation 0x20, DNS Cookie, TCP/53."""
    if _stealth_blocks(stealth) or not nameserver_ip or not zone:
        return []
    await aimd.acquire(stealth)
    timeout = _timeout_for(stealth)

    randomized = randomize_0x20(zone.strip("."), prng)
    txid = prng.randint(0, 0xFFFF)
    client_cookie = (
        prng.randbytes(8) if hasattr(prng, "randbytes") else bytes(prng.randint(0, 255) for _ in range(8))
    )
    query = build_edns0_cookie_query(randomized, _TYPE_SOA, txid, client_cookie)

    udp_task = asyncio.create_task(_udp_query(nameserver_ip, 53, query, timeout))
    tcp_task = asyncio.create_task(_tcp_dns_query(nameserver_ip, 53, query, timeout))
    try:
        udp_result, tcp_result = await asyncio.gather(udp_task, tcp_task, return_exceptions=True)
    except Exception:
        return []

    findings: list[Finding] = []

    if isinstance(udp_result, _UdpResult) and udp_result is not None:
        aimd.on_success()
        parsed = parse_dns_response(udp_result.data)
        questions = parsed.get("questions") or []
        echoed_name = (questions[0]["name"] if questions else "").rstrip(".")
        case_preserved = (echoed_name == randomized) or (
            echoed_name.lower() == randomized.lower() and _has_case_match(echoed_name, randomized)
        )
        cookie_echoed, server_cookie_len = _edns_cookie_echoed(parsed, client_cookie)
        if not case_preserved:
            findings.append(
                _finding(
                    module_id="dns_authoritative",
                    finding_id="dns_0x20_folded",
                    severity="MEDIUM",
                    title_fr="Nameserver replie la casse (0x20 non supporte)",
                    title_en="Nameserver folds case (0x20 unsupported)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=udp_result.rtt_ms,
                        raw=udp_result.data,
                        metadata={
                            "sent": randomized,
                            "echoed": echoed_name,
                        },
                    ),
                    score=_SEVERITY_SCORE["MEDIUM"],
                    remediation=_remediation(
                        fr_expl="Le serveur ne preserve pas la casse (0x20); vulnerable au cache poisoning.",
                        en_expl="Server does not preserve case (0x20); weaker against cache poisoning.",
                        fr_steps="Activer la preservation de la casse ou mettre a jour le logiciel.",
                        en_steps="Enable case preservation or upgrade the DNS software.",
                        doc_url="https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00",
                    ),
                )
            )
        if not cookie_echoed:
            findings.append(
                _finding(
                    module_id="dns_authoritative",
                    finding_id="dns_cookie_missing",
                    severity="MEDIUM",
                    title_fr="EDNS0 Cookie non echoe (RFC 7873)",
                    title_en="EDNS0 Cookie not echoed (RFC 7873)",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        rtt_ms=udp_result.rtt_ms,
                        raw=udp_result.data,
                        metadata={
                            "server_cookie_len": server_cookie_len,
                            "client_cookie": client_cookie.hex(),
                        },
                    ),
                    score=_SEVERITY_SCORE["MEDIUM"],
                    remediation=_remediation(
                        fr_expl="Les DNS Cookies protegent contre le spoofing hors chemin.",
                        en_expl="DNS Cookies mitigate off-path spoofing attacks.",
                        fr_steps="Activer EDNS0 Cookies sur le serveur autoritaire.",
                        en_steps="Enable EDNS0 Cookies on the authoritative server.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc7873",
                    ),
                )
            )
    else:
        aimd.on_throttle_or_drop()

    if not isinstance(tcp_result, _UdpResult) or tcp_result is None:
        findings.append(
            _finding(
                module_id="dns_authoritative",
                finding_id="dns_tcp53_down",
                severity="HIGH",
                title_fr="Nameserver refuse TCP/53 (RFC 7766 non respecte)",
                title_en="Nameserver refuses TCP/53 (RFC 7766 non-compliance)",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.85,
                    rtt_ms=0.0,
                    raw=b"",
                    metadata={"nameserver": nameserver_ip},
                ),
                score=_SEVERITY_SCORE["HIGH"],
                remediation=_remediation(
                    fr_expl="TCP/53 est obligatoire (RFC 7766) et requis pour les reponses > 512 octets.",
                    en_expl="TCP/53 is mandatory (RFC 7766) and required for responses > 512 bytes.",
                    fr_steps="Ouvrir TCP/53 cote reseau et activer la prise en charge TCP cote serveur.",
                    en_steps="Open TCP/53 on the firewall and enable TCP on the authoritative server.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc7766",
                ),
            )
        )

    return findings


def _has_case_match(echoed: str, sent: str) -> bool:
    """Verifie que la casse echo = casse envoyee bit a bit sur chaque label."""
    if len(echoed) != len(sent):
        return False
    for a, b in zip(echoed, sent, strict=False):
        if a != b:
            return False
    return True


def _edns_cookie_echoed(
    parsed: dict[str, Any],
    client_cookie: bytes,
) -> tuple[bool, int]:
    """Inspecte la section additional pour trouver un OPT RR avec cookie."""
    for rr in parsed.get("additional") or []:
        if rr.get("type") != _TYPE_OPT:
            continue
        rdata = rr.get("rdata_raw") or b""
        pos = 0
        while pos + 4 <= len(rdata):
            opt_code, opt_len = struct.unpack(">HH", rdata[pos : pos + 4])
            pos += 4
            if pos + opt_len > len(rdata):
                break
            if opt_code == _EDNS_COOKIE:
                cookie_data = rdata[pos : pos + opt_len]
                if len(cookie_data) >= 8 and cookie_data[:8] == client_cookie[:8]:
                    return True, max(0, len(cookie_data) - 8)
                return False, max(0, len(cookie_data) - 8)
            pos += opt_len
    return False, 0


# ---------------------------------------------------------------------------
# Probe 2 : NSEC / NSEC3 walking
# ---------------------------------------------------------------------------


async def probe_nsec3_walk(
    nameserver_ip: str,
    zone: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Interroge des noms sentinelles et extrait NSEC/NSEC3 pour walking."""
    if _stealth_blocks(stealth) or not nameserver_ip or not zone:
        return []
    timeout = _timeout_for(stealth)
    zone_norm = zone.strip(".").lower()
    sentinels = [f"a000.{zone_norm}", f"m000.{zone_norm}", f"z000.{zone_norm}"]

    findings: list[Finding] = []
    seen_nsec3_params: tuple[int, bytes] | None = None
    captured_hashes: list[str] = []
    raw_sample: bytes = b""
    rtt_total = 0.0

    txid_base = 0x4000
    for idx, qname in enumerate(sentinels):
        await aimd.acquire(stealth)
        query = build_edns0_cookie_query(qname, _TYPE_A, txid_base + idx, b"\x00" * 8)
        result = await _udp_query(nameserver_ip, 53, query, timeout)
        if result is None:
            aimd.on_throttle_or_drop()
            continue
        aimd.on_success()
        rtt_total += result.rtt_ms
        if not raw_sample:
            raw_sample = result.data
        parsed = parse_dns_response(result.data)
        for rr in parsed.get("authority") or []:
            rtype = rr.get("type")
            rdata = rr.get("rdata_raw") or b""
            if rtype == _TYPE_NSEC:
                next_name, _ = decode_dns_name(rdata, 0)
                findings.append(
                    _finding(
                        module_id="dns_authoritative",
                        finding_id="dns_nsec_walkable",
                        severity="HIGH",
                        title_fr="NSEC permet le walking complet de la zone",
                        title_en="NSEC enables full zone walking",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.95,
                            rtt_ms=result.rtt_ms,
                            raw=result.data,
                            metadata={
                                "owner": rr.get("name"),
                                "next": next_name,
                                "query": qname,
                            },
                        ),
                        score=_SEVERITY_SCORE["HIGH"],
                        remediation=_remediation(
                            fr_expl="NSEC expose les noms adjacents; migrer vers NSEC3 avec hash opt-out.",
                            en_expl="NSEC leaks neighboring names; migrate to NSEC3 with opt-out.",
                            fr_steps="Resigner la zone avec NSEC3 et un salt rotatif.",
                            en_steps="Resign the zone with NSEC3 and a rotating salt.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc5155",
                        ),
                    )
                )
            elif rtype == _TYPE_NSEC3:
                parsed_params = _parse_nsec3_record(rdata, rr.get("name"))
                if parsed_params:
                    iterations, salt, next_hash_b32hex, owner_hash = parsed_params
                    seen_nsec3_params = (iterations, salt)
                    if owner_hash:
                        captured_hashes.append(owner_hash)
                    if next_hash_b32hex:
                        captured_hashes.append(next_hash_b32hex)

    if seen_nsec3_params is not None:
        iterations, salt = seen_nsec3_params
        cracked = crack_nsec3_hashes_offline(
            zone=zone_norm,
            salt_hex=salt.hex(),
            iterations=iterations,
            captured_hashes=captured_hashes,
            wordlist=COMMON_HOSTS,
        )
        severity = "MEDIUM" if cracked else "LOW"
        findings.append(
            _finding(
                module_id="dns_authoritative",
                finding_id="dns_nsec3_param",
                severity=severity,
                title_fr="NSEC3 observe : parametres captures",
                title_en="NSEC3 observed: parameters captured",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=rtt_total,
                    raw=raw_sample,
                    metadata={
                        "iterations": iterations,
                        "salt_hex": salt.hex(),
                        "captured_hashes": captured_hashes[:16],
                        "cracked_subdomains": cracked,
                    },
                ),
                score=_SEVERITY_SCORE[severity],
                remediation=_remediation(
                    fr_expl="NSEC3 avec peu d'iterations ou noms communs est crackable hors ligne.",
                    en_expl="NSEC3 with low iterations or common names is crackable offline.",
                    fr_steps="Reduire les hotes exposes et suivre RFC 9276 (iterations proches de 0).",
                    en_steps="Reduce exposed hosts and follow RFC 9276 (iterations close to 0).",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc9276",
                ),
            )
        )

    return findings


def _parse_nsec3_record(
    rdata: bytes,
    owner: str | None,
) -> tuple[int, bytes, str, str] | None:
    """Decode un RDATA NSEC3 : (hash_alg, flags, iterations, salt_len, salt,
    hash_len, next_hashed, type_bitmap). Retourne (iterations, salt,
    next_hash_b32hex, owner_hash_b32hex).
    """
    if len(rdata) < 5:
        return None
    try:
        _hash_alg, _flags, iterations, salt_len = struct.unpack(">BBHB", rdata[:5])
    except struct.error:
        return None
    pos = 5
    if pos + salt_len > len(rdata):
        return None
    salt = rdata[pos : pos + salt_len]
    pos += salt_len
    if pos >= len(rdata):
        return None
    hash_len = rdata[pos]
    pos += 1
    if pos + hash_len > len(rdata):
        return None
    next_hashed = rdata[pos : pos + hash_len]
    import base64

    next_b32hex = base64.b32encode(next_hashed).decode("ascii").rstrip("=").translate(_TO_B32HEX).lower()
    owner_label = ""
    if owner:
        first = owner.split(".", 1)[0].lower()
        owner_label = first
    return iterations, salt, next_b32hex, owner_label


# ---------------------------------------------------------------------------
# Probe 3 : DNSSEC delegation chain
# ---------------------------------------------------------------------------


async def probe_dnssec_delegation(
    resolver_ip: str,
    zone: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Verifie la coherence DS (parent) <-> DNSKEY (zone)."""
    if _stealth_blocks(stealth) or not resolver_ip or not zone:
        return []
    timeout = _timeout_for(stealth)
    zone_norm = zone.strip(".").lower()

    await aimd.acquire(stealth)
    ds_query = build_edns0_cookie_query(zone_norm, _TYPE_DS, 0x5100, b"\x00" * 8)
    ds_resp = await _udp_query(resolver_ip, 53, ds_query, timeout)

    await aimd.acquire(stealth)
    dk_query = build_edns0_cookie_query(zone_norm, _TYPE_DNSKEY, 0x5101, b"\x00" * 8)
    dk_resp = await _udp_query(resolver_ip, 53, dk_query, timeout)

    if ds_resp is None or dk_resp is None:
        aimd.on_throttle_or_drop()
        return []
    aimd.on_success()

    ds_parsed = parse_dns_response(ds_resp.data)
    dk_parsed = parse_dns_response(dk_resp.data)

    ds_records = [rr for rr in ds_parsed.get("answers") or [] if rr.get("type") == _TYPE_DS]
    dnskey_records = [rr for rr in dk_parsed.get("answers") or [] if rr.get("type") == _TYPE_DNSKEY]

    if not ds_records or not dnskey_records:
        return []

    ksk_present = False
    zsk_present = False
    matched = False
    matched_tag: int | None = None

    for rr in dnskey_records:
        rdata = rr.get("rdata_raw") or b""
        if len(rdata) < 4:
            continue
        try:
            flags, _proto, _alg = struct.unpack(">HBB", rdata[:4])
        except struct.error:
            continue
        if flags & 0x0001:
            # SEP bit arme -> KSK candidate.
            ksk_present = True
            tag = _dnskey_keytag(rdata)
            for ds in ds_records:
                ds_rdata = ds.get("rdata_raw") or b""
                if len(ds_rdata) < 4:
                    continue
                ds_tag, _ds_alg, ds_digest_type = struct.unpack(">HBB", ds_rdata[:4])
                ds_digest = ds_rdata[4:]
                if ds_tag != tag:
                    continue
                computed = _ds_digest(zone_norm, rdata, ds_digest_type)
                if computed is not None and computed == ds_digest:
                    matched = True
                    matched_tag = tag
                    break
        else:
            zsk_present = True

    findings: list[Finding] = []

    if not matched:
        findings.append(
            _finding(
                module_id="dns_authoritative",
                finding_id="dnssec_chain_broken",
                severity="HIGH",
                title_fr="Chaine DNSSEC rompue (lame delegation)",
                title_en="DNSSEC chain broken (lame delegation)",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    rtt_ms=(ds_resp.rtt_ms + dk_resp.rtt_ms),
                    raw=(ds_resp.data + dk_resp.data)[:512],
                    metadata={
                        "ds_count": len(ds_records),
                        "dnskey_count": len(dnskey_records),
                        "ksk_present": ksk_present,
                        "zsk_present": zsk_present,
                    },
                ),
                score=_SEVERITY_SCORE["HIGH"],
                remediation=_remediation(
                    fr_expl="Aucun DS parent ne correspond a une KSK publiee; les validateurs vont bogus.",
                    en_expl="No parent DS matches a published KSK; validators will mark the zone bogus.",
                    fr_steps="Republier le DS correct chez le registrar et resigner la zone.",
                    en_steps="Republish the correct DS at the registrar and resign the zone.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc4035",
                ),
            )
        )

    if not (ksk_present and zsk_present):
        findings.append(
            _finding(
                module_id="dns_authoritative",
                finding_id="dnssec_role_missing",
                severity="MEDIUM",
                title_fr="DNSKEY: role KSK ou ZSK absent",
                title_en="DNSKEY: KSK or ZSK role missing",
                evidence=_make_evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.85,
                    rtt_ms=dk_resp.rtt_ms,
                    raw=dk_resp.data,
                    metadata={
                        "ksk_present": ksk_present,
                        "zsk_present": zsk_present,
                        "matched_tag": matched_tag,
                    },
                ),
                score=_SEVERITY_SCORE["MEDIUM"],
                remediation=_remediation(
                    fr_expl="Separer KSK (SEP=1) et ZSK (SEP=0) reduit l'impact des rotations.",
                    en_expl="Splitting KSK (SEP=1) and ZSK (SEP=0) reduces rotation blast radius.",
                    fr_steps="Introduire une ZSK dediee et resigner la zone.",
                    en_steps="Introduce a dedicated ZSK and resign the zone.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc6781",
                ),
            )
        )

    return findings


def _dnskey_keytag(rdata: bytes) -> int:
    """Calcule le keytag d'une DNSKEY (RFC 4034 appendix B)."""
    if not rdata:
        return 0
    acc = 0
    for i, byte in enumerate(rdata):
        if i & 1:
            acc += byte
        else:
            acc += byte << 8
    acc += (acc >> 16) & 0xFFFF
    return acc & 0xFFFF


def _ds_digest(zone: str, dnskey_rdata: bytes, digest_type: int) -> bytes | None:
    """Produit le digest DS (SHA1=1, SHA256=2, SHA384=4) ou None si inconnu."""
    wire = encode_dns_name(zone.lower())
    payload = wire + dnskey_rdata
    if digest_type == 1:
        return hashlib.sha1(payload).digest()
    if digest_type == 2:
        return hashlib.sha256(payload).digest()
    if digest_type == 4:
        return hashlib.sha384(payload).digest()
    return None


# ---------------------------------------------------------------------------
# Probe 4 : open recursion / cache snoop
# ---------------------------------------------------------------------------


async def probe_open_resolver_snoop(
    nameserver_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    sentinel_external: str = "root-servers.net",
    cache_sentinel: str = "login.microsoftonline.com",
) -> list[Finding]:
    """Teste la recursion ouverte et la fuite via cache snooping."""
    if _stealth_blocks(stealth) or not nameserver_ip:
        return []
    timeout = _timeout_for(stealth)

    await aimd.acquire(stealth)
    rec_query = _build_query(sentinel_external, _TYPE_A, 0x6000, rd=True)
    rec_resp = await _udp_query(nameserver_ip, 53, rec_query, timeout)

    await aimd.acquire(stealth)
    snoop_query = _build_query(cache_sentinel, _TYPE_SOA, 0x6001, rd=False)
    snoop_resp = await _udp_query(nameserver_ip, 53, snoop_query, timeout)

    findings: list[Finding] = []
    if rec_resp is not None:
        parsed = parse_dns_response(rec_resp.data)
        if parsed.get("rcode") == 0 and parsed.get("answers"):
            findings.append(
                _finding(
                    module_id="dns_authoritative",
                    finding_id="dns_open_recursion",
                    severity="CRITICAL",
                    title_fr="Recursion ouverte sur NS autoritaire",
                    title_en="Open recursion on authoritative NS",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.95,
                        rtt_ms=rec_resp.rtt_ms,
                        raw=rec_resp.data,
                        metadata={
                            "sentinel": sentinel_external,
                            "answers": len(parsed.get("answers") or []),
                        },
                    ),
                    score=_SEVERITY_SCORE["CRITICAL"],
                    remediation=_remediation(
                        fr_expl="La recursion ouverte expose au DNS amplification et au cache poisoning.",
                        en_expl="Open recursion enables DNS amplification and cache poisoning.",
                        fr_steps="Desactiver la recursion sur les NS autoritaires (recursion no).",
                        en_steps="Disable recursion on authoritative NS (recursion no).",
                        doc_url="https://www.rfc-editor.org/rfc/rfc5358",
                    ),
                )
            )

    if snoop_resp is not None:
        parsed = parse_dns_response(snoop_resp.data)
        if parsed.get("rcode") == 0 and parsed.get("answers"):
            findings.append(
                _finding(
                    module_id="dns_authoritative",
                    finding_id="dns_cache_snoop",
                    severity="MEDIUM",
                    title_fr="Cache snoop revele l'usage d'ecosysteme tiers",
                    title_en="Cache snoop leaks third-party ecosystem usage",
                    evidence=_make_evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.85,
                        rtt_ms=snoop_resp.rtt_ms,
                        raw=snoop_resp.data,
                        metadata={
                            "sentinel": cache_sentinel,
                            "answers": len(parsed.get("answers") or []),
                        },
                    ),
                    score=_SEVERITY_SCORE["MEDIUM"],
                    remediation=_remediation(
                        fr_expl="Les requetes non recursives revelent le contenu du cache resolveur.",
                        en_expl="Non-recursive queries disclose resolver cache contents.",
                        fr_steps="Restreindre l'acces du resolveur aux clients internes uniquement.",
                        en_steps="Restrict resolver access to internal clients only.",
                        doc_url="https://datatracker.ietf.org/doc/html/rfc5452",
                    ),
                )
            )

    return findings


def _build_query(qname: str, qtype: int, txid: int, rd: bool = True) -> bytes:
    """Variante compacte de requete DNS sans OPT RR."""
    flags = 0x0100 if rd else 0x0000
    header = struct.pack(
        ">HHHHHH",
        txid & 0xFFFF,
        flags,
        1,
        0,
        0,
        0,
    )
    body = encode_dns_name(qname) + struct.pack(">HH", qtype & 0xFFFF, _CLASS_IN)
    return header + body


# ---------------------------------------------------------------------------
# Probe 5 : SVCB / HTTPS discovery
# ---------------------------------------------------------------------------


async def probe_svcb_https(
    resolver_ip: str,
    hostname: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    known_ipv4: list[str] | None = None,
    known_ipv6: list[str] | None = None,
) -> list[Finding]:
    """Interroge SVCB/HTTPS et croise ipv4hint / ipv6hint / ech avec A/AAAA."""
    if _stealth_blocks(stealth) or not resolver_ip or not hostname:
        return []
    timeout = _timeout_for(stealth)

    await aimd.acquire(stealth)
    https_query = build_edns0_cookie_query(hostname, _TYPE_HTTPS, 0x7000, b"\x00" * 8)
    https_resp = await _udp_query(resolver_ip, 53, https_query, timeout)

    await aimd.acquire(stealth)
    svcb_query = build_edns0_cookie_query(hostname, _TYPE_SVCB, 0x7001, b"\x00" * 8)
    svcb_resp = await _udp_query(resolver_ip, 53, svcb_query, timeout)

    findings: list[Finding] = []
    for resp, label in ((https_resp, "HTTPS"), (svcb_resp, "SVCB")):
        if resp is None:
            continue
        parsed = parse_dns_response(resp.data)
        for rr in parsed.get("answers") or []:
            if rr.get("type") not in (_TYPE_SVCB, _TYPE_HTTPS):
                continue
            params = _parse_svcb_rdata(rr.get("rdata_raw") or b"")
            if params is None:
                continue
            alpn = params.get("alpn") or []
            ipv4_hints = params.get("ipv4hint") or []
            ipv6_hints = params.get("ipv6hint") or []
            ech = params.get("ech")

            known4 = set(known_ipv4 or [])
            known6 = set(known_ipv6 or [])
            disagree = False
            if known4 and ipv4_hints and not (set(ipv4_hints) & known4):
                disagree = True
            if known6 and ipv6_hints and not (set(ipv6_hints) & known6):
                disagree = True

            if disagree:
                findings.append(
                    _finding(
                        module_id="dns_authoritative",
                        finding_id=f"dns_{label.lower()}_hint_mismatch",
                        severity="LOW",
                        title_fr=f"{label}: ipv4hint/ipv6hint diverge des A/AAAA observes",
                        title_en=f"{label}: ipv4hint/ipv6hint disagree with observed A/AAAA",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.75,
                            rtt_ms=resp.rtt_ms,
                            raw=resp.data,
                            metadata={
                                "alpn": alpn,
                                "ipv4_hints": ipv4_hints,
                                "ipv6_hints": ipv6_hints,
                                "known_ipv4": sorted(known4),
                                "known_ipv6": sorted(known6),
                            },
                        ),
                        score=-3,
                        remediation=_remediation(
                            fr_expl=f"Les hints {label} ne pointent pas vers l'infra observee.",
                            en_expl=f"{label} hints do not point to observed infrastructure.",
                            fr_steps="Realigner les hints avec les enregistrements A/AAAA actuels.",
                            en_steps="Realign hints with the current A/AAAA records.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc9460",
                        ),
                    )
                )

            if ech:
                findings.append(
                    _finding(
                        module_id="dns_authoritative",
                        finding_id=f"dns_{label.lower()}_ech_published",
                        severity="INFO",
                        title_fr=f"{label}: ECHConfig publie dans les parametres",
                        title_en=f"{label}: ECHConfig published in parameters",
                        evidence=_make_evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.9,
                            rtt_ms=resp.rtt_ms,
                            raw=resp.data,
                            metadata={
                                "alpn": alpn,
                                "ech_bytes": len(ech),
                            },
                        ),
                        score=0,
                        remediation=_remediation(
                            fr_expl="ECH chiffre le SNI; verifier la rotation des cles publiques.",
                            en_expl="ECH encrypts SNI; verify public key rotation hygiene.",
                            fr_steps="Automatiser la rotation ECHConfig et surveiller la coherence.",
                            en_steps="Automate ECHConfig rotation and monitor consistency.",
                            doc_url="https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni",
                        ),
                    )
                )

    return findings


def _parse_svcb_rdata(rdata: bytes) -> dict[str, Any] | None:
    """Decode un RDATA SVCB/HTTPS : priority, target, puis parametres."""
    if len(rdata) < 3:
        return None
    try:
        (priority,) = struct.unpack(">H", rdata[:2])
    except struct.error:
        return None
    pos = 2
    target_name, pos = decode_dns_name(rdata, pos)
    if pos > len(rdata):
        return None
    params: dict[str, Any] = {"priority": priority, "target": target_name}
    while pos + 4 <= len(rdata):
        key, length = struct.unpack(">HH", rdata[pos : pos + 4])
        pos += 4
        if pos + length > len(rdata):
            break
        value = rdata[pos : pos + length]
        pos += length
        if key == 1:  # alpn
            alpns: list[str] = []
            sub = 0
            while sub < len(value):
                ln = value[sub]
                sub += 1
                if sub + ln > len(value):
                    break
                try:
                    alpns.append(value[sub : sub + ln].decode("ascii"))
                except UnicodeDecodeError:
                    pass
                sub += ln
            params["alpn"] = alpns
        elif key == 4:  # ipv4hint
            hints: list[str] = []
            for i in range(0, len(value), 4):
                if i + 4 <= len(value):
                    hints.append(socket.inet_ntop(socket.AF_INET, value[i : i + 4]))
            params["ipv4hint"] = hints
        elif key == 6:  # ipv6hint
            hints6: list[str] = []
            for i in range(0, len(value), 16):
                if i + 16 <= len(value):
                    hints6.append(socket.inet_ntop(socket.AF_INET6, value[i : i + 16]))
            params["ipv6hint"] = hints6
        elif key == 5:  # ech
            params["ech"] = value
        else:
            params.setdefault("extra", {})[key] = value
    return params


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

__all__ = [
    "_B32_STD",
    "_B32_HEX",
    "_TO_B32HEX",
    "COMMON_HOSTS",
    "encode_dns_name",
    "decode_dns_name",
    "randomize_0x20",
    "build_edns0_cookie_query",
    "parse_dns_response",
    "nsec3_hash",
    "crack_nsec3_hashes_offline",
    "probe_wire_0x20_cookies",
    "probe_nsec3_walk",
    "probe_dnssec_delegation",
    "probe_open_resolver_snoop",
    "probe_svcb_https",
]
