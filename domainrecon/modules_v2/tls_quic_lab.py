"""Laboratoire TLS/QUIC : furtivite ClientHello, downgrade sentinel, ROCA, STARTTLS, QUIC VN.

Familles 7.2 (furtivite TLS) et 7.4 (etat TLS/PKI/QUIC) du moteur DomainRecon.
Forge brut d'un ClientHello en pur Python, parseur ServerHello, calcul JA4/JA4S,
sonde de tolerance GREASE, sentinelle anti-downgrade (RFC 8446), detection ROCA
(CVE-2017-15361), matrice STARTTLS cleartext, et negociation de version QUIC.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import random
import socket
import ssl
import struct
import time
from typing import Any

from domainrecon.engine.core import (
    AIMDController,
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    FingerprintStore,
    RemediationSpec,
    StealthLevel,
)

# ---------------------------------------------------------------------------
# Constantes de la famille 7.2 / 7.4
# ---------------------------------------------------------------------------

# Valeurs GREASE (RFC 8701) utilisables dans ciphers, extensions, versions, groups.
GREASE_VALUES: frozenset[int] = frozenset(
    {
        0x0A0A,
        0x1A1A,
        0x2A2A,
        0x3A3A,
        0x4A4A,
        0x5A5A,
        0x6A6A,
        0x7A7A,
        0x8A8A,
        0x9A9A,
        0xAAAA,
        0xBABA,
        0xCACA,
        0xDADA,
        0xEAEA,
        0xFAFA,
    }
)

# Sentinelle de downgrade TLS 1.3 vers 1.2 (RFC 8446 section 4.1.3).
DOWNGRADE_SENTINEL_12: bytes = b"\x44\x4f\x57\x4e\x47\x52\x44\x01"

# Signature algorithms modernes (TLS 1.3 + TLS 1.2 compat).
_SIG_ALGS: list[int] = [
    0x0403,
    0x0804,
    0x0401,
    0x0503,
    0x0805,
    0x0501,
    0x0806,
    0x0601,
    0x0201,
]

# Groupes supportes (x25519, secp256r1, secp384r1).
_SUPPORTED_GROUPS: list[int] = [0x001D, 0x0017, 0x0018]

# ALPN par defaut : h2 + http/1.1.
_DEFAULT_ALPN: list[bytes] = [b"h2", b"http/1.1"]

# Secret HMAC pour derivation deterministe de la cle publique x25519 factice.
_KEYSHARE_SECRET: bytes = b"domainrecon::tls_quic_lab::keyshare::v1"


# ---------------------------------------------------------------------------
# Helpers remediation (textes bilingues reutilises)
# ---------------------------------------------------------------------------


def _mk_remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    snippet: str = "",
    doc_url: str = "",
) -> RemediationSpec:
    """Fabrique courte de RemediationSpec bilingue."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=snippet,
        doc_url=doc_url,
    )


_REMEDIATION_INFO = _mk_remediation(
    fr_expl="Observation informative sans impact direct.",
    en_expl="Informational observation with no direct impact.",
    fr_steps="Rien a faire, trace conservee pour correlation.",
    en_steps="No action required, trace retained for correlation.",
    doc_url="https://datatracker.ietf.org/doc/html/rfc8446",
)


# ---------------------------------------------------------------------------
# Encodage brut TLS
# ---------------------------------------------------------------------------


def _u8(value: int) -> bytes:
    """Encode un entier 8-bit non signe."""
    return struct.pack("!B", value & 0xFF)


def _u16(value: int) -> bytes:
    """Encode un entier 16-bit non signe."""
    return struct.pack("!H", value & 0xFFFF)


def _u24(value: int) -> bytes:
    """Encode un entier 24-bit non signe (handshake length)."""
    v = value & 0xFFFFFF
    return bytes([(v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF])


def _vector8(payload: bytes) -> bytes:
    """Vecteur TLS avec prefixe de longueur 8-bit."""
    return _u8(len(payload)) + payload


def _vector16(payload: bytes) -> bytes:
    """Vecteur TLS avec prefixe de longueur 16-bit."""
    return _u16(len(payload)) + payload


def _derive_x25519_pub(hostname: str) -> bytes:
    """Derive 32 octets pseudo-cle publique x25519 de maniere deterministe.

    Note : il ne s'agit pas d'un point x25519 valide, uniquement d'un bourrage
    deterministe destine au byte-shape du handshake de sondage.
    """
    mac = hmac.new(_KEYSHARE_SECRET, hostname.encode("utf-8", errors="replace"), hashlib.sha256)
    return mac.digest()[:32]


def _profile_resolve(profile_name: str) -> dict[str, Any]:
    """Resout un alias de profil vers l'entree concrete du FingerprintStore."""
    # Alias courants : 'chrome_124' -> 'chrome_124_win11'.
    direct = FingerprintStore.PROFILES.get(profile_name)
    if direct is not None:
        return direct
    for key, value in FingerprintStore.PROFILES.items():
        if key.startswith(profile_name):
            return value
    # Fail closed : premier profil connu si alias totalement inconnu.
    return next(iter(FingerprintStore.PROFILES.values()))


# ---------------------------------------------------------------------------
# Encodeurs d'extensions
# ---------------------------------------------------------------------------


def _ext_server_name(hostname: str) -> bytes:
    """Extension SNI (type 0x0000) pour un hostname de type DNS."""
    name = hostname.encode("ascii", errors="replace")
    entry = _u8(0x00) + _vector16(name)
    body = _vector16(entry)
    return _u16(0x0000) + _vector16(body)


def _ext_supported_versions(include_grease: bool) -> bytes:
    """Extension supported_versions (0x002b) avec TLS 1.3 et TLS 1.2."""
    versions: list[int] = []
    if include_grease:
        versions.append(0x0A0A)
    versions.append(0x0304)
    versions.append(0x0303)
    body = _vector8(b"".join(_u16(v) for v in versions))
    return _u16(0x002B) + _vector16(body)


def _ext_signature_algorithms() -> bytes:
    """Extension signature_algorithms (0x000d)."""
    algs = b"".join(_u16(a) for a in _SIG_ALGS)
    body = _vector16(algs)
    return _u16(0x000D) + _vector16(body)


def _ext_supported_groups() -> bytes:
    """Extension supported_groups (0x000a) : x25519, secp256r1, secp384r1."""
    groups = b"".join(_u16(g) for g in _SUPPORTED_GROUPS)
    body = _vector16(groups)
    return _u16(0x000A) + _vector16(body)


def _ext_key_share(hostname: str) -> bytes:
    """Extension key_share (0x0033) avec un x25519 factice deterministe."""
    pub = _derive_x25519_pub(hostname)
    entry = _u16(0x001D) + _vector16(pub)
    body = _vector16(entry)
    return _u16(0x0033) + _vector16(body)


def _ext_alpn() -> bytes:
    """Extension ALPN (0x0010) avec h2 et http/1.1."""
    protocols = b"".join(_vector8(p) for p in _DEFAULT_ALPN)
    body = _vector16(protocols)
    return _u16(0x0010) + _vector16(body)


def _ext_psk_key_exchange_modes() -> bytes:
    """Extension psk_key_exchange_modes (0x002d) avec psk_dhe_ke (0x01)."""
    body = _vector8(_u8(0x01))
    return _u16(0x002D) + _vector16(body)


def _ext_ec_point_formats() -> bytes:
    """Extension ec_point_formats (0x000b) avec uncompressed (0x00)."""
    body = _vector8(_u8(0x00))
    return _u16(0x000B) + _vector16(body)


def _ext_grease_filler() -> bytes:
    """Extension GREASE opaque de longueur zero, type 0x0A0A."""
    return _u16(0x0A0A) + _vector16(b"")


# ---------------------------------------------------------------------------
# Forge d'un ClientHello
# ---------------------------------------------------------------------------


def build_client_hello(
    hostname: str,
    profile_name: str,
    grease: bool = True,
    fragment: bool = False,
) -> bytes:
    """Forge un ClientHello TLS brut, octet par octet, en pur Python.

    - hostname : SNI envoye en extension server_name.
    - profile_name : cle (ou alias) dans FingerprintStore.PROFILES.
    - grease : injecte des valeurs GREASE dans ciphers, extensions, versions.
    - fragment : scinde le record TLS en deux fragments TCP (45 premiers octets
      du handshake sur le premier record, le reste sur le second).
    """
    try:
        profile = _profile_resolve(profile_name)
    except Exception:
        return b""

    ciphers = list(profile.get("ciphers", []))
    extension_ids = list(profile.get("extensions", []))

    # Injection GREASE sur les ciphers (en tete).
    if grease and 0x0A0A not in ciphers:
        ciphers = [0x0A0A] + ciphers

    # Random deterministe depuis hostname + profile pour reproductibilite.
    rand_mac = hmac.new(
        _KEYSHARE_SECRET,
        (hostname + "|" + profile_name).encode("utf-8", errors="replace"),
        hashlib.sha256,
    ).digest()
    client_random = rand_mac[:32]

    # Session ID : 32 octets deterministes pour compat TLS 1.3 middlebox.
    session_id = hashlib.sha256(client_random + b"|sess").digest()[:32]

    # Encodage des ciphers.
    cipher_bytes = b"".join(_u16(c) for c in ciphers)

    # Encodage des extensions reelles.
    ext_blobs: list[bytes] = []
    if grease:
        ext_blobs.append(_ext_grease_filler())
    ext_blobs.append(_ext_server_name(hostname))
    ext_blobs.append(_ext_supported_groups())
    ext_blobs.append(_ext_ec_point_formats())
    ext_blobs.append(_ext_signature_algorithms())
    ext_blobs.append(_ext_alpn())
    ext_blobs.append(_ext_supported_versions(include_grease=grease))
    ext_blobs.append(_ext_psk_key_exchange_modes())
    ext_blobs.append(_ext_key_share(hostname))

    # On enrichit avec les extensions du profil non encore couvertes (opaques vides).
    seen = {0x0A0A, 0x0000, 0x000A, 0x000B, 0x000D, 0x0010, 0x002B, 0x002D, 0x0033}
    for ext_id in extension_ids:
        if ext_id in seen:
            continue
        if ext_id in GREASE_VALUES:
            continue
        ext_blobs.append(_u16(ext_id) + _vector16(b""))
        seen.add(ext_id)

    extensions_payload = b"".join(ext_blobs)

    body = (
        _u16(0x0303)  # client_version = TLS 1.2 pour compat
        + client_random
        + _vector8(session_id)
        + _vector16(cipher_bytes)
        + _vector8(_u8(0x00))  # compression methods : null uniquement
        + _vector16(extensions_payload)
    )

    handshake = _u8(0x01) + _u24(len(body)) + body

    if not fragment:
        record = _u8(0x16) + _u16(0x0301) + _vector16(handshake)
        return record

    # Fragmentation : 45 octets du handshake dans le premier record, reste dans le second.
    if len(handshake) <= 45:
        record = _u8(0x16) + _u16(0x0301) + _vector16(handshake)
        return record
    first = handshake[:45]
    second = handshake[45:]
    rec1 = _u8(0x16) + _u16(0x0301) + _vector16(first)
    rec2 = _u8(0x16) + _u16(0x0301) + _vector16(second)
    return rec1 + rec2


# ---------------------------------------------------------------------------
# Parseur minimal ServerHello
# ---------------------------------------------------------------------------


def parse_server_hello(data: bytes) -> dict:
    """Parse minimal d'un enregistrement TLS ServerHello ou Alert.

    Retourne un dict {version, cipher, extensions, alpn, server_random_last8}.
    En cas de donnee corrompue, dict partiel avec valeurs None.
    """
    result: dict[str, Any] = {
        "version": None,
        "cipher": None,
        "extensions": [],
        "alpn": None,
        "server_random_last8": b"",
        "alert_level": None,
        "alert_description": None,
        "handshake_type": None,
    }
    if len(data) < 5:
        return result

    content_type = data[0]
    record_version = (data[1] << 8) | data[2]
    record_len = (data[3] << 8) | data[4]
    body = data[5 : 5 + record_len]
    result["record_version"] = record_version

    # Alert record (0x15) : capture code pour les sondes de tolerance.
    if content_type == 0x15 and len(body) >= 2:
        result["alert_level"] = body[0]
        result["alert_description"] = body[1]
        return result

    if content_type != 0x16 or len(body) < 4:
        return result

    hs_type = body[0]
    result["handshake_type"] = hs_type
    hs_len = (body[1] << 16) | (body[2] << 8) | body[3]
    hs_body = body[4 : 4 + hs_len]
    if hs_type != 0x02 or len(hs_body) < 2 + 32 + 1:
        return result

    try:
        offset = 0
        server_version = (hs_body[offset] << 8) | hs_body[offset + 1]
        offset += 2
        server_random = hs_body[offset : offset + 32]
        offset += 32
        session_id_len = hs_body[offset]
        offset += 1
        offset += session_id_len
        if offset + 3 > len(hs_body):
            return result
        cipher = (hs_body[offset] << 8) | hs_body[offset + 1]
        offset += 2
        compression = hs_body[offset]
        offset += 1
        _ = compression

        ext_ids: list[int] = []
        alpn: str | None = None
        negotiated_version = server_version
        if offset + 2 <= len(hs_body):
            ext_len = (hs_body[offset] << 8) | hs_body[offset + 1]
            offset += 2
            ext_end = min(offset + ext_len, len(hs_body))
            while offset + 4 <= ext_end:
                ext_type = (hs_body[offset] << 8) | hs_body[offset + 1]
                ext_size = (hs_body[offset + 2] << 8) | hs_body[offset + 3]
                offset += 4
                if offset + ext_size > ext_end:
                    break
                ext_data = hs_body[offset : offset + ext_size]
                offset += ext_size
                ext_ids.append(ext_type)

                if ext_type == 0x002B and len(ext_data) >= 2:
                    # supported_versions cote serveur : 2 octets de version negociee.
                    negotiated_version = (ext_data[0] << 8) | ext_data[1]
                elif ext_type == 0x0010 and len(ext_data) >= 3:
                    # ALPN : list length + entry.
                    lst_len = (ext_data[0] << 8) | ext_data[1]
                    if 2 + lst_len <= len(ext_data):
                        inner = ext_data[2 : 2 + lst_len]
                        if len(inner) >= 1:
                            name_len = inner[0]
                            if 1 + name_len <= len(inner):
                                try:
                                    alpn = inner[1 : 1 + name_len].decode("ascii", errors="replace")
                                except Exception:
                                    alpn = None

        result["version"] = negotiated_version
        result["cipher"] = cipher
        result["extensions"] = ext_ids
        result["alpn"] = alpn
        result["server_random_last8"] = bytes(server_random[-8:])
        return result
    except Exception:
        return result


# ---------------------------------------------------------------------------
# Sonde reseau : envoi/reception d'un ClientHello
# ---------------------------------------------------------------------------


async def _tls_roundtrip(
    hostname: str,
    port: int,
    payload: bytes,
    timeout_s: float = 4.0,
    read_bytes: int = 8192,
) -> tuple[bytes, float]:
    """Ouvre une connexion TCP, envoie payload, lit jusqu'a read_bytes.

    Retourne (buffer, rtt_ms). En cas d'echec reseau, (b'', 0.0).
    """
    loop = asyncio.get_event_loop()
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=hostname, port=port),
            timeout=timeout_s,
        )
    except (asyncio.TimeoutError, OSError, socket.gaierror):
        return b"", 0.0
    try:
        writer.write(payload)
        try:
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError):
            pass
        try:
            data = await asyncio.wait_for(reader.read(read_bytes), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError):
            data = b""
    finally:
        try:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, OSError):
                pass
        except Exception:
            pass
    rtt_ms = (time.monotonic() - start) * 1000.0
    _ = loop
    return data, rtt_ms


# ---------------------------------------------------------------------------
# Probe 1 : JA4 / JA4S
# ---------------------------------------------------------------------------


async def probe_ja4_ja4s(
    hostname: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Envoie un ClientHello chrome_124, capture le ServerHello, calcule JA4/JA4S.

    Finding INFO sans impact de score, metadata porte les deux empreintes.
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    try:
        await aimd.acquire(stealth)
        payload = build_client_hello(hostname, "chrome_124_win11", grease=True, fragment=False)
        if not payload:
            return []
        buffer, rtt_ms = await _tls_roundtrip(hostname, port, payload)
        if not buffer:
            aimd.on_throttle_or_drop()
            return []
        parsed = parse_server_hello(buffer)
        if parsed.get("version") is None or parsed.get("cipher") is None:
            aimd.on_throttle_or_drop()
            return []

        aimd.on_success()
        profile = _profile_resolve("chrome_124_win11")
        ja4_client = FingerprintStore.compute_ja4(
            proto="t",
            tls_version="13" if parsed["version"] == 0x0304 else "12",
            sni_present=True,
            ciphers=list(profile.get("ciphers", [])),
            extensions=list(profile.get("extensions", [])),
            alpn=profile.get("alpn", ""),
            sig_algs=_SIG_ALGS,
        )
        tls_version_str = "13" if parsed["version"] == 0x0304 else "12"
        ja4s = FingerprintStore.compute_ja4s(
            tls_version=tls_version_str,
            cipher=int(parsed["cipher"]),
            extensions=list(parsed["extensions"]),
            alpn=parsed.get("alpn") or "",
        )

        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.95,
            timestamp_ns=time.time_ns(),
            rtt_ms=rtt_ms,
            raw_truncated=buffer[:256],
            metadata={
                "ja4": ja4_client,
                "ja4s": ja4s,
                "server_version": parsed["version"],
                "server_cipher": parsed["cipher"],
                "alpn": parsed.get("alpn"),
            },
        )
        return [
            Finding(
                module_id="tls_quic_lab",
                finding_id="ja4_ja4s",
                severity="INFO",
                title=BilingualText(
                    fr="Empreintes TLS JA4/JA4S collectees",
                    en="TLS JA4/JA4S fingerprints captured",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=_REMEDIATION_INFO,
            )
        ]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Probe 2 : tolerance au GREASE et aux fragments
# ---------------------------------------------------------------------------


async def probe_grease_tolerance(
    hostname: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Sonde la tolerance aux valeurs GREASE et a la fragmentation du handshake.

    Deux handshakes :
      - grease=True, fragment=True (handshake coupe en 2 records).
      - grease=True, fragment=False.
    Si l'un provoque un alert 50 (decode_error) ou 40 (handshake_failure),
    emission d'un finding HIGH (-4 pts).
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    findings: list[Finding] = []
    for frag_flag in (True, False):
        try:
            await aimd.acquire(stealth)
            payload = build_client_hello(hostname, "chrome_124_win11", grease=True, fragment=frag_flag)
            if not payload:
                continue
            buffer, rtt_ms = await _tls_roundtrip(hostname, port, payload)
            if not buffer:
                aimd.on_throttle_or_drop()
                continue
            parsed = parse_server_hello(buffer)
            alert_desc = parsed.get("alert_description")
            if alert_desc in (40, 50):
                aimd.on_success()
                evidence = Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    timestamp_ns=time.time_ns(),
                    rtt_ms=rtt_ms,
                    raw_truncated=buffer[:128],
                    metadata={
                        "alert_level": parsed.get("alert_level"),
                        "alert_description": alert_desc,
                        "fragmented": frag_flag,
                    },
                )
                findings.append(
                    Finding(
                        module_id="tls_quic_lab",
                        finding_id="grease_tolerance_fail",
                        severity="HIGH",
                        title=BilingualText(
                            fr="Serveur TLS intolerant au GREASE ou aux fragments",
                            en="TLS server intolerant to GREASE or fragments",
                        ),
                        evidence=evidence,
                        score_impact=-4,
                        remediation=_mk_remediation(
                            fr_expl="Le serveur rejette un ClientHello conforme RFC 8701 avec GREASE.",
                            en_expl="Server rejects an RFC 8701-compliant ClientHello carrying GREASE.",
                            fr_steps="Mettre a jour la pile TLS et verifier le middlebox devant le serveur.",
                            en_steps="Upgrade the TLS stack and inspect the middlebox in front of the server.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc8701",
                        ),
                    )
                )
            else:
                aimd.on_success()
        except Exception:
            continue
    return findings


# ---------------------------------------------------------------------------
# Probe 3 : sentinelle anti-downgrade (RFC 8446 section 4.1.3)
# ---------------------------------------------------------------------------


async def probe_downgrade_sentinel(
    hostname: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Verifie la sentinelle anti-downgrade TLS 1.3 vers TLS 1.2.

    Si le serveur negocie TLS 1.2 malgre un ClientHello moderne et que les 8
    derniers octets du server_random ne portent PAS la sentinelle RFC 8446,
    emission d'un finding HIGH (-6 pts).
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    try:
        await aimd.acquire(stealth)
        payload = build_client_hello(hostname, "chrome_124_win11", grease=True, fragment=False)
        if not payload:
            return []
        buffer, rtt_ms = await _tls_roundtrip(hostname, port, payload)
        if not buffer:
            aimd.on_throttle_or_drop()
            return []
        parsed = parse_server_hello(buffer)
        if parsed.get("version") is None:
            aimd.on_throttle_or_drop()
            return []
        aimd.on_success()
        if parsed["version"] != 0x0303:
            # TLS 1.3 ou autre : rien a signaler ici.
            return []
        tail = parsed.get("server_random_last8") or b""
        if tail == DOWNGRADE_SENTINEL_12:
            return []
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.95,
            timestamp_ns=time.time_ns(),
            rtt_ms=rtt_ms,
            raw_truncated=buffer[:160],
            metadata={
                "negotiated_version": parsed["version"],
                "server_random_tail": tail.hex(),
                "expected_sentinel": DOWNGRADE_SENTINEL_12.hex(),
            },
        )
        return [
            Finding(
                module_id="tls_quic_lab",
                finding_id="downgrade_sentinel_absent",
                severity="HIGH",
                title=BilingualText(
                    fr="Sentinelle anti-downgrade TLS 1.3 absente",
                    en="TLS 1.3 downgrade sentinel absent",
                ),
                evidence=evidence,
                score_impact=-6,
                remediation=_mk_remediation(
                    fr_expl="Le serveur negocie TLS 1.2 sans marquer la sentinelle RFC 8446.",
                    en_expl="Server negotiates TLS 1.2 without emitting the RFC 8446 downgrade sentinel.",
                    fr_steps="Mettre a jour la pile TLS pour supporter TLS 1.3 et generer la sentinelle en fallback.",
                    en_steps="Upgrade the TLS stack to support TLS 1.3 and emit the sentinel on fallback.",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.3",
                ),
            )
        ]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# ROCA (CVE-2017-15361)
# ---------------------------------------------------------------------------

_ROCA_PRIMES: tuple[int, ...] = (
    11,
    13,
    17,
    19,
    37,
    53,
    61,
    71,
    73,
    79,
    97,
    103,
    107,
    109,
    127,
    151,
    157,
)


def roca_check_modulus(n: int) -> bool:
    """Teste si n est un module RSA probablement vulnerable a ROCA (CVE-2017-15361).

    Pour chaque petit premier p du jeu standard, on verifie que (n mod p)
    appartient au sous-groupe multiplicatif engendre par 65537 mod p. Si tous
    les premiers sont d'accord, le module est marque suspect.
    """
    try:
        if n is None or n <= 1:
            return False
        base = 65537
        for p in _ROCA_PRIMES:
            residue = n % p
            if residue == 0:
                return False
            subgroup = set()
            value = 1 % p
            # Enumeration bornee par p-1 (ordre maximal possible).
            for _ in range(p):
                if value in subgroup:
                    break
                subgroup.add(value)
                value = (value * base) % p
            if residue not in subgroup:
                return False
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Probe 4 : ROCA et chiffrements TLS deprecies
# ---------------------------------------------------------------------------

_WEAK_CIPHER_MARKERS: tuple[tuple[str, str, int], ...] = (
    ("RC4", "RC4 autorise par le serveur TLS", -6),
    ("3DES", "3DES autorise par le serveur TLS", -6),
    ("NULL", "Chiffrement NULL autorise par le serveur TLS", -6),
)


async def probe_roca_and_legacy_crypto(
    hostname: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Verifie la presence d'un module RSA ROCA et de chiffrements TLS faibles.

    - Handshake court via ssl.wrap_socket (fallback ClientHello brut si echec).
    - DER du certificat decode par 'cryptography' pour extraire la cle RSA.
    - Si RSA, roca_check_modulus. Si vrai : CRITICAL (-8).
    - Si le cipher negocie contient RC4/3DES/NULL : HIGH (-6).
    - ImportError sur cryptography -> finding INFO soft, pas d'echec dur.
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    findings: list[Finding] = []
    ssl_context: ssl.SSLContext | None = None
    try:
        await aimd.acquire(stealth)
    except Exception:
        pass

    cert_der: bytes = b""
    cipher_name: str | None = None
    rtt_ms: float = 0.0
    try:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        # Autorise les protocoles anciens pour exposer les faiblesses.
        try:
            ssl_context.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        start = time.monotonic()
        raw_sock = socket.create_connection((hostname, port), timeout=5.0)
        try:
            tls_sock = ssl_context.wrap_socket(
                raw_sock,
                server_hostname=hostname,
                do_handshake_on_connect=True,
            )
            try:
                cert_der = tls_sock.getpeercert(binary_form=True) or b""
                try:
                    cipher_info = tls_sock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else None
                except Exception:
                    cipher_name = None
            finally:
                try:
                    tls_sock.close()
                except Exception:
                    pass
        finally:
            try:
                raw_sock.close()
            except Exception:
                pass
        rtt_ms = (time.monotonic() - start) * 1000.0
    except (TimeoutError, ssl.SSLError, OSError):
        # Fallback : ClientHello brut sans certificat.
        try:
            payload = build_client_hello(hostname, "chrome_124_win11", grease=False, fragment=False)
            buffer, rtt_ms = await _tls_roundtrip(hostname, port, payload)
            if buffer:
                parsed = parse_server_hello(buffer)
                cipher_val = parsed.get("cipher")
                if cipher_val is not None:
                    cipher_name = f"0x{int(cipher_val):04X}"
        except Exception:
            pass

    # Analyse ROCA si certificat present.
    if cert_der:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import rsa

            try:
                cert = x509.load_der_x509_certificate(cert_der)
                pubkey = cert.public_key()
                if isinstance(pubkey, rsa.RSAPublicKey):
                    numbers = pubkey.public_numbers()
                    modulus = int(numbers.n)
                    if roca_check_modulus(modulus):
                        evidence = Evidence(
                            kind=EvidenceKind.OBSERVED,
                            confidence=0.98,
                            timestamp_ns=time.time_ns(),
                            rtt_ms=rtt_ms,
                            raw_truncated=cert_der[:256],
                            metadata={
                                "modulus_bits": modulus.bit_length(),
                                "cve": "CVE-2017-15361",
                            },
                        )
                        findings.append(
                            Finding(
                                module_id="tls_quic_lab",
                                finding_id="roca_vulnerable_modulus",
                                severity="CRITICAL",
                                title=BilingualText(
                                    fr="Module RSA ROCA detecte (CVE-2017-15361)",
                                    en="ROCA-vulnerable RSA modulus detected (CVE-2017-15361)",
                                ),
                                evidence=evidence,
                                score_impact=-8,
                                remediation=_mk_remediation(
                                    fr_expl="La cle RSA porte la signature ROCA d'Infineon.",
                                    en_expl="The RSA key carries the Infineon ROCA fingerprint.",
                                    fr_steps="Revoquer le certificat, generer une nouvelle cle hors TPM Infineon affecte.",
                                    en_steps="Revoke the certificate and regenerate the key off the affected Infineon TPM.",
                                    doc_url="https://nvd.nist.gov/vuln/detail/CVE-2017-15361",
                                ),
                            )
                        )
            except Exception:
                pass
        except ImportError:
            evidence = Evidence(
                kind=EvidenceKind.INFERRED,
                confidence=0.3,
                timestamp_ns=time.time_ns(),
                rtt_ms=rtt_ms,
                raw_truncated=cert_der[:64],
                metadata={"skipped": "cryptography package not available"},
            )
            findings.append(
                Finding(
                    module_id="tls_quic_lab",
                    finding_id="roca_check_skipped",
                    severity="INFO",
                    title=BilingualText(
                        fr="Verification ROCA ignoree (cryptography absent)",
                        en="ROCA check skipped (cryptography package missing)",
                    ),
                    evidence=evidence,
                    score_impact=0,
                    remediation=_REMEDIATION_INFO,
                )
            )

    # Analyse chiffrement negocie.
    if cipher_name:
        upper = cipher_name.upper()
        for marker, label_fr, impact in _WEAK_CIPHER_MARKERS:
            if marker in upper:
                evidence = Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    timestamp_ns=time.time_ns(),
                    rtt_ms=rtt_ms,
                    metadata={"cipher": cipher_name, "marker": marker},
                )
                findings.append(
                    Finding(
                        module_id="tls_quic_lab",
                        finding_id=f"legacy_cipher_{marker.lower()}",
                        severity="HIGH",
                        title=BilingualText(
                            fr=label_fr,
                            en=f"{marker} cipher negotiated by TLS server",
                        ),
                        evidence=evidence,
                        score_impact=impact,
                        remediation=_mk_remediation(
                            fr_expl=f"Le serveur accepte toujours le chiffrement {marker}.",
                            en_expl=f"Server still accepts the {marker} cipher suite.",
                            fr_steps="Desactiver la suite dans la configuration TLS et redemarrer le service.",
                            en_steps="Disable the cipher suite in the TLS configuration and restart the service.",
                            doc_url="https://wiki.mozilla.org/Security/Server_Side_TLS",
                        ),
                    )
                )
                break
    return findings


# ---------------------------------------------------------------------------
# Probe 5 : matrice STARTTLS
# ---------------------------------------------------------------------------

_STARTTLS_EHLO_DOMAIN: str = "probe.domainrecon.local"


async def _starttls_tcp_once(
    target_ip: str,
    port: int,
    dialect: str,
    timeout_s: float = 4.0,
) -> dict[str, Any]:
    """Execute un dialecte STARTTLS unique, retourne un dict trace.

    Jamais d'exception propagee : status 'error' sur erreur reseau.
    """
    result: dict[str, Any] = {
        "port": port,
        "dialect": dialect,
        "status": "unknown",
        "banner": b"",
        "starttls_response": b"",
        "auth_cleartext": False,
    }
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=target_ip, port=port),
            timeout=timeout_s,
        )
    except (asyncio.TimeoutError, OSError, socket.gaierror):
        result["status"] = "error"
        return result

    try:
        try:
            banner = await asyncio.wait_for(reader.read(512), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError):
            banner = b""
        result["banner"] = banner

        async def _send_wait(payload: bytes, expect_prefix: bytes) -> bytes:
            writer.write(payload)
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout_s)
            except (asyncio.TimeoutError, OSError):
                return b""
            try:
                reply = await asyncio.wait_for(reader.read(512), timeout=timeout_s)
            except (asyncio.TimeoutError, OSError):
                reply = b""
            if expect_prefix and reply.startswith(expect_prefix):
                return reply
            return reply

        if dialect == "smtp":
            ehlo = ("EHLO " + _STARTTLS_EHLO_DOMAIN + "\r\n").encode("ascii")
            ehlo_reply = await _send_wait(ehlo, b"250")
            # Si AUTH est annonce en clair sans STARTTLS prealable, drapeau d'alerte.
            upper = ehlo_reply.upper()
            if b"AUTH " in upper and b"STARTTLS" not in upper:
                result["auth_cleartext"] = True
            reply = await _send_wait(b"STARTTLS\r\n", b"220 ")
            result["starttls_response"] = reply
            result["status"] = "ok" if reply.startswith(b"220 ") else "refused"
        elif dialect == "imap":
            reply = await _send_wait(b"a001 STARTTLS\r\n", b"a001 OK")
            result["starttls_response"] = reply
            result["status"] = "ok" if reply.startswith(b"a001 OK") else "refused"
        elif dialect == "pop3":
            reply = await _send_wait(b"STLS\r\n", b"+OK")
            result["starttls_response"] = reply
            result["status"] = "ok" if reply.startswith(b"+OK") else "refused"
        elif dialect == "ftp":
            reply = await _send_wait(b"AUTH TLS\r\n", b"234")
            result["starttls_response"] = reply
            result["status"] = "ok" if reply.startswith(b"234") else "refused"
        elif dialect == "postgres":
            # SSLRequest : length=8, code=80877103 (0x04d2162f).
            reply = await _send_wait(b"\x00\x00\x00\x08\x04\xd2\x16\x2f", b"S")
            result["starttls_response"] = reply
            result["status"] = "ok" if reply.startswith(b"S") else "refused"
        else:
            result["status"] = "unknown"
    finally:
        try:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, OSError):
                pass
        except Exception:
            pass
    return result


_STARTTLS_MATRIX: tuple[tuple[int, str], ...] = (
    (25, "smtp"),
    (587, "smtp"),
    (143, "imap"),
    (110, "pop3"),
    (21, "ftp"),
    (5432, "postgres"),
)


async def probe_starttls_matrix(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Sonde la matrice STARTTLS sur ports [25, 587, 143, 110, 21, 5432].

    Si un dialecte SMTP annonce AUTH en clair sans STARTTLS prealable sur
    25/587, emission d'un finding HIGH (-5 pts). Les autres dialectes sont
    enregistres en trace informative (pas d'impact de score).
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    findings: list[Finding] = []
    for port, dialect in _STARTTLS_MATRIX:
        try:
            await aimd.acquire(stealth)
            trace = await _starttls_tcp_once(target_ip, port, dialect)
            if trace.get("status") == "error":
                aimd.on_throttle_or_drop()
                continue
            aimd.on_success()
            if dialect == "smtp" and trace.get("auth_cleartext"):
                evidence = Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.9,
                    timestamp_ns=time.time_ns(),
                    rtt_ms=0.0,
                    raw_truncated=(trace.get("banner") or b"")[:128],
                    metadata={
                        "port": port,
                        "dialect": dialect,
                        "cleartext_auth": True,
                    },
                )
                findings.append(
                    Finding(
                        module_id="tls_quic_lab",
                        finding_id=f"smtp_auth_cleartext_{port}",
                        severity="HIGH",
                        title=BilingualText(
                            fr=f"AUTH SMTP accepte en clair sur le port {port}",
                            en=f"SMTP AUTH accepted in cleartext on port {port}",
                        ),
                        evidence=evidence,
                        score_impact=-5,
                        remediation=_mk_remediation(
                            fr_expl="Le serveur SMTP annonce AUTH avant STARTTLS, les identifiants fuient.",
                            en_expl="The SMTP server advertises AUTH before STARTTLS, credentials leak.",
                            fr_steps="Imposer STARTTLS avant AUTH, retirer AUTH du banner cleartext.",
                            en_steps="Require STARTTLS before AUTH, remove AUTH from the cleartext banner.",
                            doc_url="https://datatracker.ietf.org/doc/html/rfc3207",
                        ),
                    )
                )
            else:
                evidence = Evidence(
                    kind=EvidenceKind.OBSERVED,
                    confidence=0.7,
                    timestamp_ns=time.time_ns(),
                    rtt_ms=0.0,
                    raw_truncated=(trace.get("starttls_response") or b"")[:128],
                    metadata={
                        "port": port,
                        "dialect": dialect,
                        "status": trace.get("status"),
                    },
                )
                findings.append(
                    Finding(
                        module_id="tls_quic_lab",
                        finding_id=f"starttls_trace_{port}",
                        severity="INFO",
                        title=BilingualText(
                            fr=f"Trace STARTTLS sur port {port} ({dialect})",
                            en=f"STARTTLS trace on port {port} ({dialect})",
                        ),
                        evidence=evidence,
                        score_impact=0,
                        remediation=_REMEDIATION_INFO,
                    )
                )
        except Exception:
            continue
    return findings


# ---------------------------------------------------------------------------
# QUIC : encodage varint + Initial GREASE
# ---------------------------------------------------------------------------


def _quic_varint(value: int) -> bytes:
    """Encode un entier RFC 9000 en varint (1, 2, 4 ou 8 octets)."""
    v = max(0, int(value))
    if v < 0x40:
        return struct.pack("!B", v)
    if v < 0x4000:
        return struct.pack("!H", v | 0x4000)
    if v < 0x40000000:
        return struct.pack("!I", v | 0x80000000)
    return struct.pack("!Q", v | 0xC000000000000000)


def _build_quic_initial_grease(hostname: str, size: int = 1200) -> tuple[bytes, bytes]:
    """Construit un paquet QUIC Long Header Initial de 1200 octets avec version GREASE.

    Retourne (paquet, dcid) pour correlation avec la reponse Version Negotiation.
    """
    rng = random.Random(hashlib.sha256(hostname.encode("utf-8", errors="replace")).digest())
    dcid = bytes(rng.getrandbits(8) for _ in range(8))
    scid = bytes(rng.getrandbits(8) for _ in range(8))

    # Octet de forme : long header, fixed bit, type Initial (00), reserved 00, pn_len 00.
    first_byte = 0b11000000
    header = bytes([first_byte]) + struct.pack("!I", 0xBABABABA)
    header += bytes([len(dcid)]) + dcid
    header += bytes([len(scid)]) + scid
    header += _quic_varint(0)  # token length

    # On vise une taille totale 'size'. On calcule l'enveloppe restante.
    pn_len = 1
    # Payload de PADDING frames (0x00) + packet number.
    overhead = len(header)
    # Longueur = pn_len + taille payload. On fixe payload a size - overhead - longueur_varint - pn_len.
    remaining = max(0, size - overhead - 2 - pn_len)  # 2 octets reserves pour varint length (16-bit)
    length_value = pn_len + remaining
    length_bytes = _quic_varint(length_value)
    # Ajustement si varint plus court ou plus long que les 2 octets prevus.
    while overhead + len(length_bytes) + length_value < size and remaining < size:
        remaining += 1
        length_value = pn_len + remaining
        length_bytes = _quic_varint(length_value)
    while overhead + len(length_bytes) + length_value > size and remaining > 0:
        remaining -= 1
        length_value = pn_len + remaining
        length_bytes = _quic_varint(length_value)

    packet = header + length_bytes + bytes([0x00]) + (b"\x00" * remaining)
    if len(packet) < size:
        packet = packet + (b"\x00" * (size - len(packet)))
    return packet[:size], dcid


def _parse_quic_version_negotiation(data: bytes) -> list[int]:
    """Parse une reponse QUIC Version Negotiation : liste de versions 32-bit.

    Retourne [] si le paquet n'est pas une VN ou est tronque.
    """
    if len(data) < 7:
        return []
    first = data[0]
    if (first & 0x80) == 0:
        return []
    version = struct.unpack("!I", data[1:5])[0]
    if version != 0x00000000:
        return []
    offset = 5
    if offset >= len(data):
        return []
    dcid_len = data[offset]
    offset += 1
    offset += dcid_len
    if offset >= len(data):
        return []
    scid_len = data[offset]
    offset += 1
    offset += scid_len
    versions: list[int] = []
    while offset + 4 <= len(data):
        versions.append(struct.unpack("!I", data[offset : offset + 4])[0])
        offset += 4
    return versions


async def _udp_quic_roundtrip(
    target_ip: str,
    port: int,
    payload: bytes,
    timeout_s: float = 2.0,
) -> bytes:
    """Envoie payload en UDP et lit une reponse eventuelle, b'' si rien."""
    loop = asyncio.get_event_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setblocking(False)
        try:
            await loop.sock_connect(sock, (target_ip, port))
        except OSError:
            try:
                sock.connect((target_ip, port))
            except OSError:
                return b""
        try:
            await loop.sock_sendall(sock, payload)
        except OSError:
            return b""
        try:
            data = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError):
            data = b""
        return data
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Probe 6 : QUIC Version Negotiation
# ---------------------------------------------------------------------------


async def probe_quic_version_negotiation(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    port: int = 443,
) -> list[Finding]:
    """Envoie un QUIC Initial 1200 octets avec version GREASE 0xbabababa.

    En cas de reponse Version Negotiation, emission d'un finding INFO portant
    la liste des versions annoncees en hex. Pas de reponse : aucun finding.
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    try:
        await aimd.acquire(stealth)
        payload, dcid = _build_quic_initial_grease(hostname=target_ip, size=1200)
        if not payload:
            return []
        response = await _udp_quic_roundtrip(target_ip, port, payload, timeout_s=2.0)
        if not response:
            aimd.on_throttle_or_drop()
            return []
        versions = _parse_quic_version_negotiation(response)
        if not versions:
            aimd.on_success()
            return []
        aimd.on_success()
        version_hex = [f"0x{v:08x}" for v in versions]
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.9,
            timestamp_ns=time.time_ns(),
            rtt_ms=0.0,
            raw_truncated=response[:128],
            metadata={
                "versions": version_hex,
                "dcid_hex": dcid.hex(),
                "probed_version": "0xbabababa",
            },
        )
        return [
            Finding(
                module_id="tls_quic_lab",
                finding_id="quic_version_negotiation",
                severity="INFO",
                title=BilingualText(
                    fr="Negociation de version QUIC capturee",
                    en="QUIC Version Negotiation captured",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=_REMEDIATION_INFO,
            )
        ]
    except Exception:
        return []


__all__ = [
    "GREASE_VALUES",
    "DOWNGRADE_SENTINEL_12",
    "build_client_hello",
    "parse_server_hello",
    "probe_ja4_ja4s",
    "probe_grease_tolerance",
    "probe_downgrade_sentinel",
    "roca_check_modulus",
    "probe_roca_and_legacy_crypto",
    "probe_starttls_matrix",
    "probe_quic_version_negotiation",
]
