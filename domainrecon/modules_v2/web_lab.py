"""Laboratoire Web : desync HTTP, lab de frames H2/H3, diff vhost/path, cache echo, rate bisect.

Famille 7.5 (Web lab) du moteur DomainRecon. Controle byte-level via TCP+TLS brut
pour la mesure de desync et le handshake H2, httpx pour la circulation keep-alive.
Toutes les sondes sont async, deterministes, et retournent des Findings qualifies.
"""
from __future__ import annotations

import asyncio
import hashlib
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
    RemediationSpec,
    StealthLevel,
)

try:  # httpx fait partie des deps declarees du projet
    import httpx  # type: ignore
except Exception:  # pragma: no cover - fail closed si env incomplet
    httpx = None  # type: ignore

try:
    import dns.message  # type: ignore
    import dns.query  # type: ignore
    import dns.rdatatype  # type: ignore
    _DNS_OK = True
except Exception:  # pragma: no cover
    _DNS_OK = False


# ---------------------------------------------------------------------------
# Constantes et helpers de remediation
# ---------------------------------------------------------------------------

# Preface HTTP/2 obligatoire (RFC 7540 section 3.5).
_H2_PREFACE: bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# Identifiants des parametres SETTINGS HTTP/2 (RFC 7540 section 6.5.2).
H2_SETTINGS_IDS: dict[str, int] = {
    "HEADER_TABLE_SIZE": 0x1,
    "ENABLE_PUSH": 0x2,
    "MAX_CONCURRENT_STREAMS": 0x3,
    "INITIAL_WINDOW_SIZE": 0x4,
    "MAX_FRAME_SIZE": 0x5,
    "MAX_HEADER_LIST_SIZE": 0x6,
}

# User-Agent neutre pour les sondes httpx. Pas d'identite revendiquee.
_UA: str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"


def _mk_remediation(
    fr_expl: str,
    en_expl: str,
    fr_steps: str,
    en_steps: str,
    snippet: str = "",
    doc_url: str = "",
) -> RemediationSpec:
    """Fabrique bilingue de RemediationSpec."""
    return RemediationSpec(
        explanation=BilingualText(fr=fr_expl, en=en_expl),
        steps=BilingualText(fr=fr_steps, en=en_steps),
        config_snippet=snippet,
        doc_url=doc_url,
    )


_REM_INFO = _mk_remediation(
    fr_expl="Observation informative sans impact direct.",
    en_expl="Informational observation with no direct impact.",
    fr_steps="Rien a faire, trace conservee pour correlation.",
    en_steps="No action required, trace retained for correlation.",
    doc_url="https://datatracker.ietf.org/doc/html/rfc7540",
)


# ---------------------------------------------------------------------------
# Primitives HTTP/2 raw
# ---------------------------------------------------------------------------

def build_h2_preface() -> bytes:
    """Retourne la preface HTTP/2 (24 octets fixes de la RFC 7540)."""
    return _H2_PREFACE


def h2_settings_frame(settings: dict[int, int]) -> bytes:
    """Encode une frame SETTINGS HTTP/2.

    Chaque entree est un couple (identifier 16-bit, value 32-bit).
    Frame layout : length(24) | type(8)=0x4 | flags(8)=0x0 | r+stream_id(32)=0 | payload.
    """
    payload = b"".join(struct.pack("!HI", key & 0xFFFF, val & 0xFFFFFFFF) for key, val in settings.items())
    length = len(payload) & 0xFFFFFF
    header = bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, 0x04, 0x00])
    header += struct.pack("!I", 0)
    return header + payload


def _parse_h2_frame(data: bytes, offset: int) -> tuple[int, int, int, bytes, int]:
    """Parse un frame header H2 et retourne (length, type, flags, payload, new_offset).

    Retourne (0, -1, 0, b'', offset) si donnee insuffisante.
    """
    if offset + 9 > len(data):
        return 0, -1, 0, b"", offset
    length = (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]
    ftype = data[offset + 3]
    flags = data[offset + 4]
    end = offset + 9 + length
    if end > len(data):
        return length, ftype, flags, b"", offset + 9
    payload = data[offset + 9:end]
    return length, ftype, flags, payload, end


def _parse_h2_settings_payload(payload: bytes) -> list[tuple[int, int]]:
    """Decoupe une charge SETTINGS en couples (id, value). Fail closed sur taille invalide."""
    pairs: list[tuple[int, int]] = []
    offset = 0
    while offset + 6 <= len(payload):
        sid = (payload[offset] << 8) | payload[offset + 1]
        val = struct.unpack("!I", payload[offset + 2:offset + 6])[0]
        pairs.append((sid, val))
        offset += 6
    return pairs


# ---------------------------------------------------------------------------
# Roundtrips TCP et TLS
# ---------------------------------------------------------------------------

async def _tcp_write_measure(
    host: str,
    port: int,
    payload: bytes,
    timeout_s: float,
    use_tls: bool,
    alpn: list[str] | None = None,
    read_bytes: int = 4096,
) -> tuple[bytes, float]:
    """Ouvre une connexion TCP/TLS, envoie payload, lit read_bytes.

    Retourne (buffer, rtt_ms). (b'', 0.0) sur echec reseau.
    """
    ssl_ctx: ssl.SSLContext | None = None
    if use_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        if alpn:
            try:
                ssl_ctx.set_alpn_protocols(alpn)
            except Exception:
                pass
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port, ssl=ssl_ctx, server_hostname=host if use_tls else None),
            timeout=timeout_s,
        )
    except (asyncio.TimeoutError, OSError, ssl.SSLError, socket.gaierror):
        return b"", 0.0
    try:
        try:
            writer.write(payload)
            await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass
        try:
            data = await asyncio.wait_for(reader.read(read_bytes), timeout=timeout_s)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            data = b""
    finally:
        try:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                pass
        except Exception:
            pass
    rtt_ms = (time.monotonic() - start) * 1000.0
    return data, rtt_ms


# ---------------------------------------------------------------------------
# Probe 1 : log footprint guard (F0 passif)
# ---------------------------------------------------------------------------

async def probe_log_footprint_guard(context: Any) -> list[Finding]:
    """F0. Lit la telemetrie du scheduler et resume le budget de bruit.

    context.telemetry attendu : dict[str, int|float] avec cles
    'distinct_404_paths', 'keep_alive_reused', 'ua_entropy_bits', 'total_requests'.
    Finding INFO sans impact de score, metadata porte les compteurs bruts.
    """
    try:
        telemetry = getattr(context, "telemetry", None)
        if not isinstance(telemetry, dict):
            telemetry = {}
    except Exception:
        telemetry = {}

    distinct_404 = int(telemetry.get("distinct_404_paths", 0) or 0)
    keep_alive = int(telemetry.get("keep_alive_reused", 0) or 0)
    ua_bits = float(telemetry.get("ua_entropy_bits", 0.0) or 0.0)
    total_req = int(telemetry.get("total_requests", 0) or 0)

    # Petit score composite pour inspection humaine (jamais utilise pour decider).
    budget_pct = 0.0
    if total_req > 0:
        budget_pct = round(100.0 * min(1.0, distinct_404 / max(1, total_req)), 2)

    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=1.0,
        timestamp_ns=time.time_ns(),
        rtt_ms=0.0,
        raw_truncated=b"",
        metadata={
            "distinct_404_paths": distinct_404,
            "keep_alive_reused": keep_alive,
            "ua_entropy_bits": ua_bits,
            "total_requests": total_req,
            "noise_budget_pct": budget_pct,
        },
    )
    return [
        Finding(
            module_id="web_lab",
            finding_id="log_footprint_summary",
            severity="INFO",
            title=BilingualText(
                fr="Budget de bruit mesure par le scheduler",
                en="Noise budget as measured by the scheduler",
            ),
            evidence=evidence,
            score_impact=0,
            remediation=_REM_INFO,
        )
    ]


# ---------------------------------------------------------------------------
# Probe 2 : desync HTTP (CL.TE, TE.CL, CL.0) par timing uniquement
# ---------------------------------------------------------------------------

_DESYNC_SHAPES: tuple[tuple[str, str, str], ...] = (
    (
        "cl_te",
        "POST /",
        "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n",
    ),
    (
        "te_cl",
        "POST /",
        "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n",
    ),
    (
        "cl_0",
        "GET /",
        "Content-Length: 20\r\n",
    ),
)


def _build_desync_request(shape_id: str, host: str) -> bytes:
    """Construit la requete deformee pour une forme de desync donnee."""
    if shape_id == "cl_te":
        head = (
            f"POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {_UA}\r\n"
            f"Content-Length: 6\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        body = "0\r\n\r\nG"
        return (head + body).encode("ascii", errors="replace")
    if shape_id == "te_cl":
        head = (
            f"POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {_UA}\r\n"
            f"Transfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
        )
        body = "5c\r\nGPOST /x HTTP/1.1\r\n\r\n0\r\n\r\n"
        return (head + body).encode("ascii", errors="replace")
    if shape_id == "cl_0":
        head = (
            f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {_UA}\r\n"
            f"Content-Length: 20\r\nConnection: close\r\n\r\n"
        )
        tail = "A" * 20
        return (head + tail).encode("ascii", errors="replace")
    return b""


def _build_baseline_request(host: str) -> bytes:
    """GET / HTTP/1.1 propre pour mesurer la ligne de base."""
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {_UA}\r\nConnection: close\r\n\r\n"
    ).encode("ascii", errors="replace")


async def probe_http_desync(
    target_host: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
    prng: random.Random | None = None,
) -> list[Finding]:
    """F5. Mesure trois formes de desync (CL.TE, TE.CL, CL.0) par timing seul.

    Pour chaque forme : un GET baseline puis la requete deformee sur une
    NOUVELLE connexion. delta_ms = crafted_rtt - baseline_rtt. Aucune pollution
    de la connexion suspecte, socket ferme systematiquement apres mesure.

    Score : CRITICAL (-8) si delta_ms > 2500, HIGH (-6) si delta_ms > 800.
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    _ = prng  # reserve pour variations futures, pas de randomisation ici
    use_tls = port in (443, 8443)
    findings: list[Finding] = []

    for shape_id, _label, _hdr in _DESYNC_SHAPES:
        try:
            await aimd.acquire(stealth)
            baseline_payload = _build_baseline_request(target_host)
            _, baseline_rtt = await _tcp_write_measure(
                host=target_host,
                port=port,
                payload=baseline_payload,
                timeout_s=6.0,
                use_tls=use_tls,
                read_bytes=512,
            )
            if baseline_rtt <= 0.0:
                aimd.on_throttle_or_drop()
                continue

            await aimd.acquire(stealth)
            crafted_payload = _build_desync_request(shape_id, target_host)
            if not crafted_payload:
                continue
            buffer, crafted_rtt = await _tcp_write_measure(
                host=target_host,
                port=port,
                payload=crafted_payload,
                timeout_s=10.0,
                use_tls=use_tls,
                read_bytes=512,
            )
            if crafted_rtt <= 0.0:
                aimd.on_throttle_or_drop()
                continue
            aimd.on_success()

            delta_ms = crafted_rtt - baseline_rtt
            if delta_ms <= 800.0:
                continue

            severity = "CRITICAL" if delta_ms > 2500.0 else "HIGH"
            score = -8 if severity == "CRITICAL" else -6

            evidence = Evidence(
                kind=EvidenceKind.INFERRED,
                confidence=0.75 if severity == "HIGH" else 0.9,
                timestamp_ns=time.time_ns(),
                rtt_ms=crafted_rtt,
                raw_truncated=crafted_payload[:512],
                samples=[baseline_rtt, crafted_rtt],
                metadata={
                    "shape": shape_id,
                    "baseline_rtt_ms": round(baseline_rtt, 3),
                    "crafted_rtt_ms": round(crafted_rtt, 3),
                    "delta_ms": round(delta_ms, 3),
                    "response_head": buffer[:64].decode("latin-1", errors="replace"),
                    "use_tls": use_tls,
                    "port": port,
                },
            )
            findings.append(
                Finding(
                    module_id="web_lab",
                    finding_id=f"http_desync_{shape_id}",
                    severity=severity,
                    title=BilingualText(
                        fr=f"Suspicion de desync HTTP ({shape_id.upper()}) via timing",
                        en=f"HTTP desync suspicion ({shape_id.upper()}) via timing",
                    ),
                    evidence=evidence,
                    score_impact=score,
                    remediation=_mk_remediation(
                        fr_expl="Divergence temporelle entre frontal et backend sur l'interpretation de la longueur.",
                        en_expl="Timing divergence between frontend and backend when parsing length semantics.",
                        fr_steps="Aligner la pile frontale et le backend sur la meme interpretation CL/TE, bloquer les requetes hybrides.",
                        en_steps="Align the frontend stack and backend on identical CL/TE parsing, reject hybrid requests.",
                        doc_url="https://portswigger.net/web-security/request-smuggling",
                    ),
                )
            )
        except Exception:
            continue
    return findings


# ---------------------------------------------------------------------------
# Probe 3 : lab de frames H2/H3
# ---------------------------------------------------------------------------

_H2_CUSTOM_SETTINGS: dict[int, int] = {
    H2_SETTINGS_IDS["HEADER_TABLE_SIZE"]: 4096,
    H2_SETTINGS_IDS["MAX_CONCURRENT_STREAMS"]: 100,
    H2_SETTINGS_IDS["INITIAL_WINDOW_SIZE"]: 65535,
    H2_SETTINGS_IDS["MAX_FRAME_SIZE"]: 16384,
}


def _h2_fingerprint(server_pairs: list[tuple[int, int]]) -> str:
    """Calcule l'empreinte ja4h2 : sha256 des settings tries, 12 premiers caracteres hex."""
    canon = ",".join(f"{sid:04x}:{val:08x}" for sid, val in sorted(server_pairs))
    return hashlib.sha256(canon.encode("ascii")).hexdigest()[:12]


async def _h2_handshake_capture(target_host: str, port: int) -> tuple[list[tuple[int, int]], bytes, float]:
    """Realise preface + SETTINGS vers un serveur H2, retourne (settings_serveur, raw, rtt)."""
    payload = _H2_PREFACE + h2_settings_frame(_H2_CUSTOM_SETTINGS)
    buffer, rtt_ms = await _tcp_write_measure(
        host=target_host,
        port=port,
        payload=payload,
        timeout_s=5.0,
        use_tls=True,
        alpn=["h2"],
        read_bytes=4096,
    )
    if not buffer:
        return [], buffer, rtt_ms

    pairs: list[tuple[int, int]] = []
    offset = 0
    while offset + 9 <= len(buffer):
        length, ftype, flags, inner, offset = _parse_h2_frame(buffer, offset)
        if ftype == -1:
            break
        if ftype == 0x04 and not (flags & 0x01):  # SETTINGS non-ACK
            pairs.extend(_parse_h2_settings_payload(inner))
        if length == 0 and ftype == 0x04:
            # frame SETTINGS vide signalee, on avance
            continue
    return pairs, buffer, rtt_ms


async def _h2c_upgrade_check(target_host: str, port: int = 80) -> tuple[bool, bytes]:
    """Tente l'upgrade h2c sur port cleartext, retourne (switched, head)."""
    req = (
        f"GET / HTTP/1.1\r\nHost: {target_host}\r\nUser-Agent: {_UA}\r\n"
        "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
        "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n"
    ).encode("ascii", errors="replace")
    buffer, _ = await _tcp_write_measure(
        host=target_host,
        port=port,
        payload=req,
        timeout_s=4.0,
        use_tls=False,
        read_bytes=512,
    )
    if not buffer:
        return False, b""
    head = buffer[:128]
    return b"101 Switching Protocols" in head, head


async def probe_h3_altsvc(
    target_host: str,
    resolver_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Helper F3. Interroge un resolveur sur l'enregistrement HTTPS (type 65) pour h3.

    En cas de reponse portant alpn 'h3' ou 'h3-29', emission d'un finding INFO.
    """
    if stealth == StealthLevel.F0_PASSIVE or not _DNS_OK:
        return []
    try:
        await aimd.acquire(stealth)
        q = dns.message.make_query(target_host, dns.rdatatype.from_text("HTTPS"))
        loop = asyncio.get_event_loop()
        try:
            resp = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: dns.query.udp(q, resolver_ip, timeout=3.0)),
                timeout=5.0,
            )
        except (asyncio.TimeoutError, Exception):
            aimd.on_throttle_or_drop()
            return []
        aimd.on_success()
        raw = bytes(resp.to_wire())
        text = raw.decode("latin-1", errors="replace")
        found_h3 = ("h3" in text) or ("h3-29" in text)
        if not found_h3:
            return []
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.9,
            timestamp_ns=time.time_ns(),
            rtt_ms=0.0,
            raw_truncated=raw[:256],
            metadata={
                "resolver": resolver_ip,
                "qname": target_host,
                "altsvc": "h3",
            },
        )
        return [
            Finding(
                module_id="web_lab",
                finding_id="h3_altsvc_present",
                severity="INFO",
                title=BilingualText(
                    fr="Enregistrement HTTPS annonce HTTP/3",
                    en="HTTPS record advertises HTTP/3",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=_REM_INFO,
            )
        ]
    except Exception:
        return []


async def probe_h2_h3_frame_lab(
    target_host: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F4. Handshake H2 brut avec SETTINGS personnalises + upgrade h2c cleartext.

    Produit jusqu'a deux findings INFO : empreinte ja4h2 et presence d'un upgrade h2c.
    """
    if stealth == StealthLevel.F0_PASSIVE:
        return []
    findings: list[Finding] = []

    # H2 via ALPN sur TLS.
    try:
        await aimd.acquire(stealth)
        pairs, raw, rtt_ms = await _h2_handshake_capture(target_host, port)
        if pairs:
            aimd.on_success()
            ja4h2 = _h2_fingerprint(pairs)
            evidence = Evidence(
                kind=EvidenceKind.OBSERVED,
                confidence=0.9,
                timestamp_ns=time.time_ns(),
                rtt_ms=rtt_ms,
                raw_truncated=raw[:256],
                metadata={
                    "ja4h2": ja4h2,
                    "server_settings": [
                        {"id": f"0x{sid:04x}", "value": val} for sid, val in sorted(pairs)
                    ],
                    "client_settings_sent": {hex(k): v for k, v in _H2_CUSTOM_SETTINGS.items()},
                },
            )
            findings.append(
                Finding(
                    module_id="web_lab",
                    finding_id="h2_fingerprint_ja4h2",
                    severity="INFO",
                    title=BilingualText(
                        fr="Empreinte HTTP/2 ja4h2 capturee",
                        en="HTTP/2 ja4h2 fingerprint captured",
                    ),
                    evidence=evidence,
                    score_impact=0,
                    remediation=_REM_INFO,
                )
            )
        else:
            aimd.on_throttle_or_drop()
    except Exception:
        pass

    # Upgrade h2c sur port 80.
    try:
        await aimd.acquire(stealth)
        switched, head = await _h2c_upgrade_check(target_host, port=80)
        if switched:
            aimd.on_success()
            evidence = Evidence(
                kind=EvidenceKind.OBSERVED,
                confidence=0.95,
                timestamp_ns=time.time_ns(),
                rtt_ms=0.0,
                raw_truncated=head[:256],
                metadata={
                    "upgrade": "h2c",
                    "port": 80,
                    "status_line": head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace"),
                },
            )
            findings.append(
                Finding(
                    module_id="web_lab",
                    finding_id="h2c_upgrade_available",
                    severity="INFO",
                    title=BilingualText(
                        fr="Upgrade h2c accepte en clair",
                        en="h2c upgrade accepted in cleartext",
                    ),
                    evidence=evidence,
                    score_impact=0,
                    remediation=_REM_INFO,
                )
            )
        else:
            aimd.on_success() if head else aimd.on_throttle_or_drop()
    except Exception:
        pass

    return findings


# ---------------------------------------------------------------------------
# Probe 4 : diff vhost et normalisation de chemin
# ---------------------------------------------------------------------------

def _length_bucket(length: int) -> int:
    """Discretise une longueur HTTP en bucket log2."""
    if length <= 0:
        return 0
    return int(length).bit_length()


def _simhash_response(status: int, content_length: int, title_hash: str) -> str:
    """SimHash leger : sha1 d'un tuple canonicalise (status, bucket, title)."""
    canon = f"{status}|{_length_bucket(content_length)}|{title_hash}"
    return hashlib.sha1(canon.encode("ascii")).hexdigest()[:12]


def _title_hash(body: bytes) -> str:
    """Hash du 64 premiers octets du body pour signature de rendu."""
    return hashlib.sha1(body[:64]).hexdigest()[:12]


async def _single_get(
    client: Any,
    url: str,
    headers: dict[str, str],
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """GET unique via httpx. Retourne (status, length, title_hash, time_ms, body_head)."""
    start = time.monotonic()
    try:
        resp = await client.get(url, headers=headers, timeout=timeout_s)
    except Exception:
        return {
            "status": 0,
            "content_length": 0,
            "title_hash": "",
            "time_ms": (time.monotonic() - start) * 1000.0,
            "body_head": b"",
        }
    try:
        body = resp.content or b""
    except Exception:
        body = b""
    return {
        "status": int(resp.status_code),
        "content_length": len(body),
        "title_hash": _title_hash(body),
        "time_ms": (time.monotonic() - start) * 1000.0,
        "body_head": body[:64],
    }


async def probe_vhost_path_diff(
    target_host: str,
    port: int,
    candidate_hosts: list[str],
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F4. Compare les reponses sur une connexion keep-alive pour des Host alternatifs
    puis des chemins mutants. Emet MEDIUM (-5) si un vhost sort du cluster du baseline,
    HIGH (-5) si un chemin mutant devie de plus de 20 octets et retourne 200/301/302.
    """
    if stealth == StealthLevel.F0_PASSIVE or httpx is None:
        return []

    scheme = "https" if port in (443, 8443) else "http"
    base_url = f"{scheme}://{target_host}:{port}"
    findings: list[Finding] = []

    verify = False  # on sonde, on n'authentifie pas
    limits = httpx.Limits(max_keepalive_connections=1, max_connections=1)
    transport = httpx.AsyncHTTPTransport(verify=verify, retries=0)
    try:
        async with httpx.AsyncClient(
            base_url=base_url,
            headers={"User-Agent": _UA},
            http2=False,
            verify=verify,
            timeout=5.0,
            limits=limits,
            transport=transport,
            follow_redirects=False,
        ) as client:
            # Baseline : Host d'origine.
            await aimd.acquire(stealth)
            baseline = await _single_get(client, "/", {"Host": target_host})
            if baseline["status"] == 0:
                aimd.on_throttle_or_drop()
                return findings
            aimd.on_success()
            baseline_sig = _simhash_response(
                baseline["status"], baseline["content_length"], baseline["title_hash"]
            )

            # Diff vhost.
            for candidate in candidate_hosts:
                try:
                    await aimd.acquire(stealth)
                    probe = await _single_get(client, "/", {"Host": candidate})
                    if probe["status"] == 0:
                        aimd.on_throttle_or_drop()
                        continue
                    aimd.on_success()
                    sig = _simhash_response(
                        probe["status"], probe["content_length"], probe["title_hash"]
                    )
                    if sig == baseline_sig:
                        continue
                    evidence = Evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.75,
                        timestamp_ns=time.time_ns(),
                        rtt_ms=probe["time_ms"],
                        raw_truncated=probe["body_head"][:128],
                        metadata={
                            "candidate_host": candidate,
                            "baseline_status": baseline["status"],
                            "probe_status": probe["status"],
                            "baseline_sig": baseline_sig,
                            "probe_sig": sig,
                            "delta_bytes": abs(
                                probe["content_length"] - baseline["content_length"]
                            ),
                        },
                    )
                    findings.append(
                        Finding(
                            module_id="web_lab",
                            finding_id=f"vhost_distinct_{hashlib.sha1(candidate.encode()).hexdigest()[:8]}",
                            severity="MEDIUM",
                            title=BilingualText(
                                fr=f"Reponse distincte pour vhost {candidate}",
                                en=f"Distinct response for vhost {candidate}",
                            ),
                            evidence=evidence,
                            score_impact=-5,
                            remediation=_mk_remediation(
                                fr_expl="Le frontal expose un vhost non prevu via l'en-tete Host.",
                                en_expl="The frontend exposes an unexpected vhost through the Host header.",
                                fr_steps="Restreindre le routage Host aux domaines autorises et refuser le default_server implicite.",
                                en_steps="Restrict Host routing to allowed domains and deny the implicit default_server.",
                                doc_url="https://portswigger.net/web-security/host-header",
                            ),
                        )
                    )
                except Exception:
                    continue

            # Normalisation de chemin.
            mutants = ["/..;/", "/.", "//", "/%2e%2e/"]
            for path in mutants:
                try:
                    await aimd.acquire(stealth)
                    probe = await _single_get(client, path, {"Host": target_host})
                    if probe["status"] == 0:
                        aimd.on_throttle_or_drop()
                        continue
                    aimd.on_success()
                    delta_bytes = abs(probe["content_length"] - baseline["content_length"])
                    if delta_bytes <= 20:
                        continue
                    if probe["status"] not in (200, 301, 302):
                        continue
                    evidence = Evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.85,
                        timestamp_ns=time.time_ns(),
                        rtt_ms=probe["time_ms"],
                        raw_truncated=probe["body_head"][:128],
                        metadata={
                            "mutant_path": path,
                            "baseline_status": baseline["status"],
                            "probe_status": probe["status"],
                            "delta_bytes": delta_bytes,
                        },
                    )
                    findings.append(
                        Finding(
                            module_id="web_lab",
                            finding_id=f"path_norm_{hashlib.sha1(path.encode()).hexdigest()[:8]}",
                            severity="HIGH",
                            title=BilingualText(
                                fr=f"Normalisation de chemin divergente ({path})",
                                en=f"Diverging path normalization ({path})",
                            ),
                            evidence=evidence,
                            score_impact=-5,
                            remediation=_mk_remediation(
                                fr_expl="Les composants frontal et applicatif normalisent le chemin differemment.",
                                en_expl="Front and application components normalize the path differently.",
                                fr_steps="Imposer la normalisation RFC 3986 avant transfert au backend et bloquer les motifs .. et //.",
                                en_steps="Enforce RFC 3986 normalization before forwarding and block .. and // patterns.",
                                doc_url="https://datatracker.ietf.org/doc/html/rfc3986#section-6",
                            ),
                        )
                    )
                except Exception:
                    continue
    except Exception:
        return findings
    return findings


# ---------------------------------------------------------------------------
# Probe 5 : cache proxy echo (deception, reflection, TRACE)
# ---------------------------------------------------------------------------

async def probe_cache_proxy_echo(
    target_host: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F3. Trois categories : cache deception sur .css, reflection d'en-tete non-cle,
    TRACE/CONNECT. Emet MEDIUM (-5) si TRACE 200 avec headers reflechis, ou si un
    en-tete non cle est renvoye en reponse cachee.
    """
    if stealth == StealthLevel.F0_PASSIVE or httpx is None:
        return []

    scheme = "https" if port in (443, 8443) else "http"
    base_url = f"{scheme}://{target_host}:{port}"
    findings: list[Finding] = []
    canary = "canary" + hashlib.sha1(target_host.encode("utf-8", errors="replace")).hexdigest()[:10] + ".example"

    try:
        async with httpx.AsyncClient(
            base_url=base_url,
            headers={"User-Agent": _UA},
            http2=False,
            verify=False,
            timeout=5.0,
            follow_redirects=False,
        ) as client:
            # Cache deception : /index.css avec Accept text/html.
            try:
                await aimd.acquire(stealth)
                resp = await client.get("/index.css", headers={"Accept": "text/html"})
                aimd.on_success()
                ct = resp.headers.get("content-type", "")
                cache_hdr = resp.headers.get("x-cache") or resp.headers.get("age") or ""
                if "text/html" in ct.lower() and cache_hdr:
                    evidence = Evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.8,
                        timestamp_ns=time.time_ns(),
                        rtt_ms=0.0,
                        raw_truncated=(resp.content or b"")[:256],
                        metadata={
                            "path": "/index.css",
                            "content_type": ct,
                            "cache_header": cache_hdr,
                            "status": int(resp.status_code),
                        },
                    )
                    findings.append(
                        Finding(
                            module_id="web_lab",
                            finding_id="cache_deception_css_html",
                            severity="MEDIUM",
                            title=BilingualText(
                                fr="Cache deception possible sur /index.css",
                                en="Possible cache deception on /index.css",
                            ),
                            evidence=evidence,
                            score_impact=-5,
                            remediation=_mk_remediation(
                                fr_expl="Le cache stocke un HTML sous une cle d'extension statique.",
                                en_expl="The cache stores HTML content under a static-extension key.",
                                fr_steps="Normaliser la cle de cache a partir du Content-Type effectif ou interdire la mise en cache des reponses dynamiques.",
                                en_steps="Normalize cache keys from the effective Content-Type or forbid caching of dynamic responses.",
                                doc_url="https://portswigger.net/web-security/web-cache-deception",
                            ),
                        )
                    )
            except Exception:
                pass

            # Unkeyed header reflection : XFH avec canary puis GET sans en-tete.
            try:
                await aimd.acquire(stealth)
                _ = await client.get("/", headers={"X-Forwarded-Host": canary})
                aimd.on_success()
                await aimd.acquire(stealth)
                probe = await client.get("/")
                aimd.on_success()
                body = probe.content or b""
                if canary.encode("ascii") in body:
                    evidence = Evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.9,
                        timestamp_ns=time.time_ns(),
                        rtt_ms=0.0,
                        raw_truncated=body[:256],
                        metadata={
                            "canary": canary,
                            "status": int(probe.status_code),
                            "echoed_header": "X-Forwarded-Host",
                        },
                    )
                    findings.append(
                        Finding(
                            module_id="web_lab",
                            finding_id="unkeyed_header_cached_reflection",
                            severity="MEDIUM",
                            title=BilingualText(
                                fr="En-tete non-cle reflechi et cache",
                                en="Unkeyed header reflected and cached",
                            ),
                            evidence=evidence,
                            score_impact=-5,
                            remediation=_mk_remediation(
                                fr_expl="Un en-tete reflechi est mis en cache sans faire partie de la cle.",
                                en_expl="A reflected header is cached without being part of the cache key.",
                                fr_steps="Ajouter l'en-tete reflechi a la cle de cache ou retirer la reflection.",
                                en_steps="Add the reflected header to the cache key or stop reflecting it.",
                                doc_url="https://portswigger.net/web-security/web-cache-poisoning",
                            ),
                        )
                    )
            except Exception:
                pass

            # TRACE : attention a l'ancien XST.
            try:
                await aimd.acquire(stealth)
                marker = "DomainReconProbe: " + hashlib.sha1(target_host.encode()).hexdigest()[:8]
                trace_resp = await client.request(
                    "TRACE", "/", headers={"X-DomainRecon-Marker": marker.split(": ", 1)[1]}
                )
                aimd.on_success()
                body = trace_resp.content or b""
                if trace_resp.status_code == 200 and b"X-DomainRecon-Marker" in body:
                    evidence = Evidence(
                        kind=EvidenceKind.OBSERVED,
                        confidence=0.95,
                        timestamp_ns=time.time_ns(),
                        rtt_ms=0.0,
                        raw_truncated=body[:256],
                        metadata={
                            "method": "TRACE",
                            "status": 200,
                            "marker_echoed": True,
                        },
                    )
                    findings.append(
                        Finding(
                            module_id="web_lab",
                            finding_id="trace_method_echoes_headers",
                            severity="MEDIUM",
                            title=BilingualText(
                                fr="TRACE actif et reflechit les en-tetes",
                                en="TRACE enabled and echoes request headers",
                            ),
                            evidence=evidence,
                            score_impact=-5,
                            remediation=_mk_remediation(
                                fr_expl="La methode TRACE renvoie les en-tetes, exposant les cookies et tokens.",
                                en_expl="The TRACE method echoes headers, exposing cookies and tokens.",
                                fr_steps="Desactiver TRACE sur le serveur web et sur tous les proxys amont.",
                                en_steps="Disable TRACE on the web server and on every upstream proxy.",
                                doc_url="https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                            ),
                        )
                    )
            except Exception:
                pass
    except Exception:
        return findings
    return findings


# ---------------------------------------------------------------------------
# Probe 6 : bisection de rate limit
# ---------------------------------------------------------------------------

async def _burst_count_429(client: Any, url: str, rps: int, budget: int) -> tuple[int, int]:
    """Envoie min(rps, budget) requetes en parallele, retourne (sent, count_429)."""
    n = max(1, min(rps, budget))
    tasks = [client.get(url, timeout=4.0) for _ in range(n)]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    count = 0
    for r in results:
        if isinstance(r, Exception):
            continue
        try:
            if getattr(r, "status_code", 0) == 429:
                count += 1
        except Exception:
            continue
    return n, count


async def probe_rate_limit_bisect(
    target_url: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """F4. Recherche dichotomique du seuil 429 (bornes 1 a 128 rps), budget max 300 req.

    Decouvre ensuite la portee du compteur (per IP, per path, per Host) en variant
    une dimension a la fois. Emet LOW (-3) avec seuil et portee.
    """
    if stealth == StealthLevel.F0_PASSIVE or httpx is None:
        return []
    budget_total = 300
    low, high = 1, 128
    threshold: int | None = None
    tries: list[dict[str, Any]] = []

    try:
        async with httpx.AsyncClient(
            headers={"User-Agent": _UA},
            http2=False,
            verify=False,
            timeout=5.0,
            follow_redirects=False,
        ) as client:
            # Bisection : plus petit N qui declenche >= 1 x 429.
            while low <= high and budget_total > 0:
                mid = (low + high) // 2
                if mid < 1:
                    break
                await aimd.acquire(stealth)
                sent, hits = await _burst_count_429(client, target_url, mid, budget_total)
                budget_total -= sent
                tries.append({"rps": mid, "sent": sent, "hits_429": hits})
                if hits >= 1:
                    threshold = mid
                    aimd.on_throttle_or_drop()
                    high = mid - 1
                else:
                    aimd.on_success()
                    low = mid + 1
                # pause courte pour laisser la fenetre glisser
                await asyncio.sleep(1.0)

            if threshold is None:
                return []

            # Detection de portee : varier Host puis path puis les deux a seuil-1.
            scope: dict[str, Any] = {"per_ip_default": True, "per_host": None, "per_path": None}
            baseline_hits = threshold
            probe_rps = max(1, threshold)

            if budget_total >= probe_rps:
                await aimd.acquire(stealth)
                async with httpx.AsyncClient(
                    headers={"User-Agent": _UA, "Host": "probe.alternative.example"},
                    http2=False,
                    verify=False,
                    timeout=5.0,
                    follow_redirects=False,
                ) as client_alt:
                    sent, hits = await _burst_count_429(client_alt, target_url, probe_rps, budget_total)
                    budget_total -= sent
                    tries.append({"variation": "host", "rps": probe_rps, "hits_429": hits})
                    scope["per_host"] = hits < baseline_hits
                    aimd.on_success()

            if budget_total >= probe_rps:
                await aimd.acquire(stealth)
                alt_url = target_url.rstrip("/") + "/__rl_probe_" + hashlib.sha1(target_url.encode()).hexdigest()[:8]
                sent, hits = await _burst_count_429(client, alt_url, probe_rps, budget_total)
                budget_total -= sent
                tries.append({"variation": "path", "rps": probe_rps, "hits_429": hits})
                scope["per_path"] = hits < baseline_hits
                aimd.on_success()

            evidence = Evidence(
                kind=EvidenceKind.OBSERVED,
                confidence=0.85,
                timestamp_ns=time.time_ns(),
                rtt_ms=0.0,
                raw_truncated=b"",
                samples=[float(t.get("hits_429", 0)) for t in tries],
                metadata={
                    "threshold_rps": threshold,
                    "scope": scope,
                    "tries": tries,
                    "budget_used": 300 - budget_total,
                    "target_url": target_url,
                },
            )
            return [
                Finding(
                    module_id="web_lab",
                    finding_id="rate_limit_threshold",
                    severity="LOW",
                    title=BilingualText(
                        fr=f"Seuil de rate limit mesure : ~{threshold} rps",
                        en=f"Measured rate-limit threshold: ~{threshold} rps",
                    ),
                    evidence=evidence,
                    score_impact=-3,
                    remediation=_mk_remediation(
                        fr_expl="Le seuil decouvert permet de calibrer brute force et scraping.",
                        en_expl="The discovered threshold lets attackers calibrate brute force and scraping.",
                        fr_steps="Ajouter de la variance randomisee au seuil, lier le compteur a plusieurs dimensions (IP, user, path).",
                        en_steps="Add randomized variance to the threshold, bind the counter to several dimensions (IP, user, path).",
                        doc_url="https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
                    ),
                )
            ]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

__all__ = [
    "build_h2_preface",
    "h2_settings_frame",
    "probe_log_footprint_guard",
    "probe_http_desync",
    "probe_h2_h3_frame_lab",
    "probe_h3_altsvc",
    "probe_vhost_path_diff",
    "probe_cache_proxy_echo",
    "probe_rate_limit_bisect",
]
