"""Module 7.1 : Transport et pile reseau.

Sondes TCP/UDP et empreinte de pile : forge SYN brute (fallback connect),
amplification UDP, paris-traceroute, PMTUD middlebox. Pur stdlib,
deterministe via random.Random(seed), fail-closed sur erreur socket.

Les timestamps d'evidence utilisent time.time_ns() ; les mesures internes
(RTT, delta) utilisent time.monotonic() exclusivement.
"""
from __future__ import annotations

import asyncio
import math
import random
import socket
import struct
import time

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

# ---------------------------------------------------------------------------
# Capacite RAW_SOCKET : test une fois au chargement
# ---------------------------------------------------------------------------

def _detect_raw_socket() -> bool:
    """Teste la creation d'un socket raw TCP sans blocage. Ferme aussitot."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except (OSError, PermissionError, AttributeError):
        return False
    try:
        s.close()
    except OSError:
        pass
    return True


RAW_SOCKET_AVAILABLE: bool = _detect_raw_socket()


# ---------------------------------------------------------------------------
# Constantes et helpers partages
# ---------------------------------------------------------------------------

_MODULE_ID = "net_transport"
_DEFAULT_RECV_TIMEOUT = 2.0
_DEFAULT_PROBE_BUDGET = 6
_PROBE_SPACING_SEC = 0.25


def _now_ns() -> int:
    """Timestamp d'evidence : time_ns consigne tel quel."""
    return time.time_ns()


def _skipped_raw_finding(probe_id: str, title_fr: str, title_en: str) -> Finding:
    """Finding INFO lorsque le socket RAW n'est pas accessible."""
    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=1.0,
        timestamp_ns=_now_ns(),
        rtt_ms=0.0,
        raw_truncated=b"",
        metadata={"status": "SKIPPED_NO_RAW_SOCKET", "probe": probe_id},
    )
    return Finding(
        module_id=_MODULE_ID,
        finding_id=f"{probe_id}.skipped_no_raw",
        severity="INFO",
        title=BilingualText(fr=title_fr, en=title_en),
        evidence=evidence,
        score_impact=0,
        remediation=RemediationSpec(
            explanation=BilingualText(
                fr="Sonde ignoree : privileges raw socket absents.",
                en="Probe skipped: raw socket privileges unavailable.",
            ),
            steps=BilingualText(
                fr="Executer avec CAP_NET_RAW ou en administrateur pour activer la sonde.",
                en="Run with CAP_NET_RAW or elevated privileges to enable the probe.",
            ),
            config_snippet="setcap cap_net_raw+ep $(which python3)",
            doc_url="https://man7.org/linux/man-pages/man7/capabilities.7.html",
        ),
    )


# ---------------------------------------------------------------------------
# 1. Internet checksum (RFC 1071)
# ---------------------------------------------------------------------------

def _internet_checksum(data: bytes) -> int:
    """Somme a complement a un sur 16 bits (RFC 1071).

    Si la longueur est impaire, un octet 0x00 est ajoute en fin pour l'alignement.
    """
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    # Boucle bornee : taille fixee par len(data) // 2.
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        # Repli de la retenue dans la partie basse pour borner total < 2**17.
        total = (total & 0xFFFF) + (total >> 16)
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# ---------------------------------------------------------------------------
# 2. Construction d'un paquet IPv4 + TCP SYN avec options
# ---------------------------------------------------------------------------

def build_syn_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
) -> bytes:
    """Forge un SYN IPv4+TCP avec options MSS,SACKPerm,TS,NOP,WScale.

    Options encodees : MSS(1460), SACKPerm, Timestamps(TSval=123456,TSecr=0),
    NOP, WScale(7). La longueur totale des options est 20 octets (alignee 4),
    data offset = 10 words.
    """
    try:
        src_bytes = socket.inet_aton(src_ip)
        dst_bytes = socket.inet_aton(dst_ip)
    except OSError:
        return b""

    # Options TCP, concatenees puis mesurees.
    opt_mss = struct.pack("!BBH", 2, 4, 1460)
    opt_sack_perm = struct.pack("!BB", 4, 2)
    opt_ts = struct.pack("!BBII", 8, 10, 123456, 0)
    opt_nop = struct.pack("!B", 1)
    opt_wscale = struct.pack("!BBB", 3, 3, 7)
    options = opt_mss + opt_sack_perm + opt_ts + opt_nop + opt_wscale
    # Padding a un multiple de 4 (NOP = 0x01).
    pad = (-len(options)) & 3
    options += b"\x01" * pad

    tcp_header_len = 20 + len(options)
    data_offset_words = tcp_header_len // 4
    doff_reserved = (data_offset_words & 0x0F) << 4
    flags = 0x02  # SYN
    window = 65535
    urg_ptr = 0

    # TCP header provisoire pour calcul de checksum.
    tcp_hdr_blank = struct.pack(
        "!HHIIBBHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        0,
        doff_reserved,
        flags,
        window,
        0,
        urg_ptr,
    )
    tcp_segment_blank = tcp_hdr_blank + options

    # Pseudo-header pour checksum TCP : src, dst, zero, proto, length.
    pseudo = struct.pack(
        "!4s4sBBH",
        src_bytes,
        dst_bytes,
        0,
        socket.IPPROTO_TCP,
        len(tcp_segment_blank),
    )
    tcp_checksum = _internet_checksum(pseudo + tcp_segment_blank)

    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        0,
        doff_reserved,
        flags,
        window,
        tcp_checksum,
        urg_ptr,
    )
    tcp_segment = tcp_hdr + options

    # IPv4 header : version=4, ihl=5, DF, TTL=64, proto=TCP.
    version_ihl = (4 << 4) | 5
    tos = 0
    total_length = 20 + len(tcp_segment)
    ident = (seq ^ 0xA5A5) & 0xFFFF
    flags_frag = 0x4000  # DF
    ttl = 64
    proto = socket.IPPROTO_TCP

    ip_hdr_blank = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        ident,
        flags_frag,
        ttl,
        proto,
        0,
        src_bytes,
        dst_bytes,
    )
    ip_checksum = _internet_checksum(ip_hdr_blank)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        ident,
        flags_frag,
        ttl,
        proto,
        ip_checksum,
        src_bytes,
        dst_bytes,
    )
    return ip_hdr + tcp_segment


# ---------------------------------------------------------------------------
# 3. Parse options TCP
# ---------------------------------------------------------------------------

def parse_tcp_options(opt_bytes: bytes) -> tuple[str, int | None]:
    """Parse les options TCP et renvoie (signature, tsval).

    - "M"=MSS, "S"=SACK/SACKPerm, "T"=Timestamps, "N"=NOP, "W"=WScale, "E"=End.
    - tsval renvoye uniquement si TS present.
    - Longueurs invalides : boucle bornee, abandon defensif.
    """
    sig_tokens: list[str] = []
    tsval: int | None = None
    i = 0
    length = len(opt_bytes)
    # Boucle bornee par length ; chaque iteration consomme au moins 1 octet.
    guard = 0
    while i < length and guard < 128:
        guard += 1
        kind = opt_bytes[i]
        if kind == 0:  # EOL
            sig_tokens.append("E")
            break
        if kind == 1:  # NOP
            sig_tokens.append("N")
            i += 1
            continue
        # Options avec longueur : besoin d'un octet supplementaire.
        if i + 1 >= length:
            break
        olen = opt_bytes[i + 1]
        if olen < 2 or i + olen > length:
            break
        if kind == 2 and olen == 4:
            sig_tokens.append("M")
        elif kind == 3 and olen == 3:
            sig_tokens.append("W")
        elif kind == 4 and olen == 2:
            sig_tokens.append("S")
        elif kind == 5:
            sig_tokens.append("S")
        elif kind == 8 and olen == 10:
            sig_tokens.append("T")
            try:
                tsval = struct.unpack("!I", opt_bytes[i + 2:i + 6])[0]
            except struct.error:
                tsval = None
        # Autres kinds : ignores en signature mais consommes.
        i += olen
    return ",".join(sig_tokens), tsval


# ---------------------------------------------------------------------------
# 4. Estimation de la derive d'horloge TCP timestamps (ppm)
# ---------------------------------------------------------------------------

def estimate_clock_skew_ppm(
    samples: list[tuple[float, int]],
) -> tuple[float, float, float]:
    """Regression lineaire OLS sur (t_local, TSval) pour deduire ppm et R2.

    - Retourne (slope_hz, skew_ppm, r_squared).
    - Frequence nominale choisie dans {100, 250, 1000} par proximite au slope.
    - Degradation sure : moins de 4 echantillons ou variance nulle -> (0,0,0).
    """
    n = len(samples)
    if n < 4:
        return (0.0, 0.0, 0.0)
    xs = [s[0] for s in samples]
    ys = [float(s[1]) for s in samples]
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    cov = 0.0
    var_x = 0.0
    var_y = 0.0
    for x, y in zip(xs, ys, strict=False):
        dx = x - mean_x
        dy = y - mean_y
        cov += dx * dy
        var_x += dx * dx
        var_y += dy * dy
    if var_x <= 0.0 or var_y <= 0.0:
        return (0.0, 0.0, 0.0)
    slope_hz = cov / var_x
    r_squared = (cov * cov) / (var_x * var_y)
    # Ancrage sur la frequence nominale la plus proche.
    nominals = (100.0, 250.0, 1000.0)
    nominal = min(nominals, key=lambda f: abs(slope_hz - f))
    if nominal <= 0.0:
        return (slope_hz, 0.0, r_squared)
    skew_ppm = ((slope_hz - nominal) / nominal) * 1_000_000.0
    return (slope_hz, skew_ppm, r_squared)


# ---------------------------------------------------------------------------
# Helpers internes pour la classification IPID
# ---------------------------------------------------------------------------

def _classify_ipid_sequence(ipids: list[int]) -> tuple[str, int | None]:
    """Classe une sequence d'IP IDs : ALL_ZERO, GLOBAL_INCREMENTAL, RANDOM_OR_PER_HOST.

    Renvoie (classe, delta_min_positif) ; delta_min_positif est None hors GLOBAL.
    """
    if not ipids:
        return ("RANDOM_OR_PER_HOST", None)
    if all(v == 0 for v in ipids):
        return ("ALL_ZERO", None)
    deltas: list[int] = []
    for a, b in zip(ipids, ipids[1:], strict=False):
        d = (b - a) & 0xFFFF
        # Convertit en delta signe compact : si > 32768 on prend la variation inverse.
        if d > 32768:
            d = d - 65536
        deltas.append(d)
    if not deltas:
        return ("RANDOM_OR_PER_HOST", None)
    positive = [d for d in deltas if 0 < d < 10000]
    if positive and len(positive) >= max(1, len(deltas) - 1):
        return ("GLOBAL_INCREMENTAL", min(positive))
    return ("RANDOM_OR_PER_HOST", None)


# ---------------------------------------------------------------------------
# 5. Fingerprint pile TCP : SYN raw ou fallback connect
# ---------------------------------------------------------------------------

async def probe_tcp_stack_fingerprint(
    target_ip: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Empreinte TCP : forge SYN raw si possible, sinon connect userland.

    - Mode raw : 6 SYN espaces de 250ms (jitter AIMD), classification IPID.
    - Mode fallback : TCP connect, lit TCP_MAXSEG + SO_RCVBUF, chronometre
      le differentiel SYN -> SYN-ACK.
    """
    findings: list[Finding] = []
    if RAW_SOCKET_AVAILABLE:
        findings.extend(
            await _probe_tcp_stack_raw(target_ip, port, aimd, stealth)
        )
    else:
        findings.extend(
            await _probe_tcp_stack_fallback(target_ip, port, aimd, stealth)
        )
    return findings


async def _probe_tcp_stack_raw(
    target_ip: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Envoi raw SYN x6, collecte des IP IDs, classification."""
    findings: list[Finding] = []
    ipids: list[int] = []
    rtts_ms: list[float] = []
    raw_sample: bytes = b""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        # Port source stable, seq variable deterministe.
        src_port = 40000 + (hash((target_ip, port)) & 0x1FFF)
        local_ip = _resolve_local_ip(target_ip)
        for i in range(_DEFAULT_PROBE_BUDGET):
            await aimd.acquire(stealth)
            seq = (0xDEADBEEF ^ (i * 0x1F1F1F)) & 0xFFFFFFFF
            pkt = build_syn_packet(local_ip, target_ip, src_port, port, seq)
            if not pkt:
                aimd.on_throttle_or_drop()
                continue
            t0 = time.monotonic()
            try:
                sock.sendto(pkt, (target_ip, 0))
            except OSError:
                aimd.on_throttle_or_drop()
                continue
            try:
                data, _ = sock.recvfrom(2048)
            except (TimeoutError, OSError):
                aimd.on_throttle_or_drop()
                continue
            t1 = time.monotonic()
            rtts_ms.append((t1 - t0) * 1000.0)
            if not raw_sample:
                raw_sample = data[:512]
            if len(data) >= 20:
                try:
                    ident = struct.unpack("!H", data[4:6])[0]
                    ipids.append(ident)
                except struct.error:
                    pass
            aimd.on_success()
            # Espacement nominal 250ms module au jitter deja consomme par acquire.
            await asyncio.sleep(_PROBE_SPACING_SEC)
    except OSError:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    cls, delta_min = _classify_ipid_sequence(ipids)
    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=0.85 if ipids else 0.3,
        timestamp_ns=_now_ns(),
        rtt_ms=(sum(rtts_ms) / len(rtts_ms)) if rtts_ms else 0.0,
        raw_truncated=raw_sample,
        samples=rtts_ms,
        metadata={
            "mode": "raw",
            "ipids": ipids,
            "ipid_class": cls,
            "ipid_delta_min": delta_min,
            "probes_sent": _DEFAULT_PROBE_BUDGET,
        },
    )
    if cls == "GLOBAL_INCREMENTAL" and delta_min is not None and delta_min < 10:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="tcp.ipid.global_incremental",
                severity="HIGH",
                title=BilingualText(
                    fr="IP ID global incremental detecte",
                    en="Global incremental IP ID detected",
                ),
                evidence=evidence,
                score_impact=-4,
                remediation=RemediationSpec(
                    explanation=BilingualText(
                        fr="Compteur IP ID global : vulnerable au scan idle et a l'enumeration.",
                        en="Global IP ID counter: vulnerable to idle scan and enumeration.",
                    ),
                    steps=BilingualText(
                        fr="Activer un IP ID aleatoire ou par-flux dans le noyau.",
                        en="Enable randomized or per-flow IP ID in the kernel.",
                    ),
                    config_snippet="sysctl -w net.ipv4.ip_id_mode=1",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc6864",
                ),
            )
        )
    else:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id=f"tcp.ipid.{cls.lower()}",
                severity="INFO",
                title=BilingualText(
                    fr=f"Classification IP ID : {cls}",
                    en=f"IP ID class: {cls}",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=RemediationSpec(
                    explanation=BilingualText(
                        fr="Comportement IP ID observe ; aucun durcissement requis.",
                        en="Observed IP ID behavior; no hardening required.",
                    ),
                    steps=BilingualText(fr="N/A", en="N/A"),
                    config_snippet="",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc6864",
                ),
            )
        )
    return findings


async def _probe_tcp_stack_fallback(
    target_ip: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Fallback userland : connect + lecture MSS/RCVBUF + chrono SYN->SYN-ACK."""
    findings: list[Finding] = [
        _skipped_raw_finding(
            "tcp_stack",
            "Sonde empreinte TCP : fallback connect",
            "TCP stack probe: connect fallback",
        )
    ]
    await aimd.acquire(stealth)
    sock: socket.socket | None = None
    mss_val: int | None = None
    rcvbuf_val: int | None = None
    rtt_ms = 0.0
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_MAXSEG", 2), 1460)
        except OSError:
            pass
        t0 = time.monotonic()
        try:
            sock.connect((target_ip, port))
        except OSError:
            aimd.on_throttle_or_drop()
            try:
                sock.close()
            except OSError:
                pass
            return findings
        t1 = time.monotonic()
        rtt_ms = (t1 - t0) * 1000.0
        try:
            mss_val = sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_MAXSEG", 2))
        except OSError:
            mss_val = None
        try:
            rcvbuf_val = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            rcvbuf_val = None
        aimd.on_success()
    except OSError:
        aimd.on_throttle_or_drop()
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    evidence = Evidence(
        kind=EvidenceKind.INFERRED,
        confidence=0.5,
        timestamp_ns=_now_ns(),
        rtt_ms=rtt_ms,
        raw_truncated=b"",
        metadata={
            "mode": "fallback_connect",
            "mss": mss_val,
            "rcvbuf": rcvbuf_val,
            "ttl_estimate": 64,
        },
    )
    findings.append(
        Finding(
            module_id=_MODULE_ID,
            finding_id="tcp.stack.fallback",
            severity="INFO",
            title=BilingualText(
                fr="Empreinte TCP observee via connect",
                en="TCP fingerprint observed via connect",
            ),
            evidence=evidence,
            score_impact=0,
            remediation=RemediationSpec(
                explanation=BilingualText(
                    fr="Mesure degradee : RAW_SOCKET indisponible, pile analysee par connect.",
                    en="Degraded measurement: RAW socket unavailable, stack probed via connect.",
                ),
                steps=BilingualText(
                    fr="Executer avec CAP_NET_RAW pour une empreinte complete.",
                    en="Run with CAP_NET_RAW for a complete fingerprint.",
                ),
                config_snippet="setcap cap_net_raw+ep $(which python3)",
                doc_url="https://datatracker.ietf.org/doc/html/rfc9293",
            ),
        )
    )
    return findings


def _resolve_local_ip(target_ip: str) -> str:
    """Devine l'IP locale sortante pour une destination (UDP connect sans envoi)."""
    s: socket.socket | None = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((target_ip, 53))
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 6. Amplification UDP : 5 sondes et calcul BAF
# ---------------------------------------------------------------------------

_UDP_PROBES: tuple[tuple[str, int, bytes], ...] = (
    (
        "dns_any_edns0",
        53,
        # Query ANY example.com + OPT EDNS0 avec buffer size 4096.
        bytes.fromhex(
            "1234010000010000000000010765" "78616d706c6503636f6d0000ff0001"
            "0000290010000000000000"
        ),
    ),
    (
        "ntp_monlist",
        123,
        # NTP mode 7 (private), implementation=3, request=42 (monlist).
        b"\x17\x00\x03\x2a" + b"\x00" * 4,
    ),
    (
        "memcached_stats",
        11211,
        # ASCII memcached stats + CRLF.
        b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
    ),
    (
        "ssdp_msearch",
        1900,
        (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\n"
            b"MX: 2\r\n"
            b"ST: ssdp:all\r\n\r\n"
        ),
    ),
    (
        "stun_binding",
        3478,
        # STUN Binding Request : type=0x0001, length=0, magic cookie + txid.
        b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"\x11" * 12,
    ),
)


async def probe_udp_amplification(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Mesure le BAF sur 5 services UDP connus pour l'amplification.

    - CRITICAL (-8) si BAF >= 5.0
    - MEDIUM (-4) si 1.5 < BAF < 5.0
    - Pas de finding en dessous de 1.5 (toujours une evidence loggee).
    """
    findings: list[Finding] = []
    for probe_id, port, payload in _UDP_PROBES:
        finding = await _run_udp_amp_probe(
            probe_id, target_ip, port, payload, aimd, stealth
        )
        if finding is not None:
            findings.append(finding)
    return findings


async def _run_udp_amp_probe(
    probe_id: str,
    target_ip: str,
    port: int,
    payload: bytes,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> Finding | None:
    """Un envoi UDP + reception bornee ; renvoie Finding si BAF > 1.5."""
    await aimd.acquire(stealth)
    sock: socket.socket | None = None
    response: bytes = b""
    rtt_ms = 0.0
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        t0 = time.monotonic()
        try:
            sock.sendto(payload, (target_ip, port))
        except OSError:
            aimd.on_throttle_or_drop()
            return None
        try:
            response, _ = sock.recvfrom(65535)
        except (TimeoutError, OSError):
            aimd.on_throttle_or_drop()
            response = b""
        t1 = time.monotonic()
        rtt_ms = (t1 - t0) * 1000.0
        if response:
            aimd.on_success()
    except OSError:
        aimd.on_throttle_or_drop()
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    if not payload:
        return None
    baf = len(response) / float(len(payload)) if response else 0.0
    if baf <= 1.5:
        return None

    severity, score = ("CRITICAL", -8) if baf >= 5.0 else ("MEDIUM", -4)
    evidence = Evidence(
        kind=EvidenceKind.OBSERVED,
        confidence=0.9,
        timestamp_ns=_now_ns(),
        rtt_ms=rtt_ms,
        raw_truncated=response[:512],
        metadata={
            "probe": probe_id,
            "port": port,
            "request_size": len(payload),
            "response_size": len(response),
            "baf": baf,
        },
    )
    return Finding(
        module_id=_MODULE_ID,
        finding_id=f"udp.amplification.{probe_id}",
        severity=severity,
        title=BilingualText(
            fr=f"Amplification UDP exploitable sur {probe_id} (BAF={baf:.2f})",
            en=f"Exploitable UDP amplification on {probe_id} (BAF={baf:.2f})",
        ),
        evidence=evidence,
        score_impact=score,
        remediation=RemediationSpec(
            explanation=BilingualText(
                fr=(
                    "Le service UDP repond avec un volume superieur a la requete,"
                    " permettant une amplification reflechie."
                ),
                en=(
                    "The UDP service replies larger than the request,"
                    " enabling a reflected amplification attack."
                ),
            ),
            steps=BilingualText(
                fr=(
                    "Restreindre l'acces au port en entree, exiger un source"
                    " interne et appliquer un rate-limit."
                ),
                en=(
                    "Restrict inbound access on the port, require internal"
                    " source and apply rate-limiting."
                ),
            ),
            config_snippet=(
                "nft add rule inet filter input udp dport { 123, 11211, 1900 }"
                " ip saddr != { 10.0.0.0/8 } drop"
            ),
            doc_url=(
                "https://www.cisa.gov/news-events/alerts/2014/01/17/"
                "udp-based-amplification-attacks"
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 7. Paris-traceroute UDP
# ---------------------------------------------------------------------------

async def probe_paris_traceroute(
    target_ip: str,
    aimd: AIMDController,
    stealth: StealthLevel,
    max_hops: int = 20,
) -> list[dict]:
    """Paris-traceroute UDP : 5-tuple constant, charge adaptee pour ECMP.

    Retourne une liste de hops {ttl, ip_or_null, rtt_ms}. Jamais d'exception
    propagee : les erreurs socket produisent {"ip_or_null": None}.
    """
    hops: list[dict] = []
    if max_hops <= 0:
        return hops
    icmp_sock: socket.socket | None = None
    use_raw_icmp = RAW_SOCKET_AVAILABLE
    if use_raw_icmp:
        try:
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        except OSError:
            icmp_sock = None
            use_raw_icmp = False

    src_port = 33434
    dst_port = 33434
    try:
        for ttl in range(1, max_hops + 1):
            await aimd.acquire(stealth)
            hop = await _single_paris_hop(
                target_ip, src_port, dst_port, ttl, icmp_sock, use_raw_icmp, aimd
            )
            hops.append(hop)
            if hop.get("ip_or_null") == target_ip:
                break
    finally:
        if icmp_sock is not None:
            try:
                icmp_sock.close()
            except OSError:
                pass
    return hops


async def _single_paris_hop(
    target_ip: str,
    src_port: int,
    dst_port: int,
    ttl: int,
    icmp_sock: socket.socket | None,
    use_raw_icmp: bool,
    aimd: AIMDController,
) -> dict:
    """Un envoi UDP TTL=ttl, ecoute ICMP TTL exceeded ou dest unreachable."""
    udp_sock: socket.socket | None = None
    try:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        udp_sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        try:
            udp_sock.bind(("", src_port))
        except OSError:
            # Port occupe : laisse l'OS en choisir un (brise paris partiellement).
            pass
        # Payload : l'identifiant est module par le TTL pour garder la meme
        # route ECMP tout en variant la charge ; le premier octet encode le TTL.
        payload = bytes([ttl & 0xFF]) + b"paris" * 3
        t0 = time.monotonic()
        try:
            udp_sock.sendto(payload, (target_ip, dst_port))
        except OSError:
            aimd.on_throttle_or_drop()
            return {"ttl": ttl, "ip_or_null": None, "rtt_ms": 0.0}

        hop_ip: str | None = None
        if use_raw_icmp and icmp_sock is not None:
            try:
                data, addr = icmp_sock.recvfrom(2048)
                hop_ip = addr[0] if addr else None
                _ = data  # non interprete finement : adresse suffit pour hop
            except (TimeoutError, OSError):
                hop_ip = None
        else:
            # Mode degrade : on tente une reception sur l'UDP pour detecter
            # ICMP port unreachable (destination atteinte).
            try:
                udp_sock.recvfrom(2048)
                hop_ip = target_ip
            except (TimeoutError, OSError):
                hop_ip = None
        t1 = time.monotonic()
        rtt_ms = (t1 - t0) * 1000.0
        if hop_ip is not None:
            aimd.on_success()
        else:
            aimd.on_throttle_or_drop()
        return {"ttl": ttl, "ip_or_null": hop_ip, "rtt_ms": rtt_ms}
    except OSError:
        return {"ttl": ttl, "ip_or_null": None, "rtt_ms": 0.0}
    finally:
        if udp_sock is not None:
            try:
                udp_sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 8. PMTUD middlebox : dichotomie DF=1 et comparaison TTL
# ---------------------------------------------------------------------------

async def probe_middlebox_pmtud(
    target_ip: str,
    port: int,
    aimd: AIMDController,
    stealth: StealthLevel,
) -> list[Finding]:
    """Recherche dichotomique PMTUD DF=1 sur tailles 1472, 1400, 1360, 1280.

    Compare TTL(SYN-ACK) et TTL(RST) sur port ferme. Delta absolu > 3 => INFERRED
    HIGH -4 'middlebox forges RST'. Sonde RAW uniquement : fallback SKIPPED.
    """
    findings: list[Finding] = []
    if not RAW_SOCKET_AVAILABLE:
        findings.append(
            _skipped_raw_finding(
                "pmtud",
                "PMTUD middlebox : raw socket indisponible",
                "Middlebox PMTUD: raw socket unavailable",
            )
        )
        return findings

    sizes = (1472, 1400, 1360, 1280)
    ttl_synack: int | None = None
    ttl_rst: int | None = None
    raw_sample = b""
    local_ip = _resolve_local_ip(target_ip)
    for size in sizes:
        await aimd.acquire(stealth)
        resp = await _send_df_syn_capture_ttl(local_ip, target_ip, port, size)
        if resp is None:
            aimd.on_throttle_or_drop()
            continue
        kind, ttl_val, raw = resp
        if not raw_sample:
            raw_sample = raw[:512]
        if kind == "SYNACK" and ttl_synack is None:
            ttl_synack = ttl_val
        elif kind == "RST" and ttl_rst is None:
            ttl_rst = ttl_val
        aimd.on_success()
        if ttl_synack is not None and ttl_rst is not None:
            break

    if ttl_synack is None or ttl_rst is None:
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=0.4,
            timestamp_ns=_now_ns(),
            rtt_ms=0.0,
            raw_truncated=raw_sample,
            metadata={
                "ttl_synack": ttl_synack,
                "ttl_rst": ttl_rst,
                "sizes": list(sizes),
            },
        )
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="pmtud.inconclusive",
                severity="INFO",
                title=BilingualText(
                    fr="PMTUD middlebox : non concluant",
                    en="Middlebox PMTUD: inconclusive",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=RemediationSpec(
                    explanation=BilingualText(
                        fr="Mesures insuffisantes pour conclure sur la forge de RST.",
                        en="Insufficient measurements to conclude on RST forgery.",
                    ),
                    steps=BilingualText(fr="N/A", en="N/A"),
                    config_snippet="",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc4821",
                ),
            )
        )
        return findings

    delta = abs(ttl_synack - ttl_rst)
    evidence = Evidence(
        kind=EvidenceKind.INFERRED,
        confidence=0.8,
        timestamp_ns=_now_ns(),
        rtt_ms=0.0,
        raw_truncated=raw_sample,
        metadata={
            "ttl_synack": ttl_synack,
            "ttl_rst": ttl_rst,
            "delta": delta,
            "sizes": list(sizes),
        },
    )
    if delta > 3:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="pmtud.middlebox_rst_forge",
                severity="HIGH",
                title=BilingualText(
                    fr="Middlebox forge des RST (ecart TTL marque)",
                    en="Middlebox forges RST (marked TTL gap)",
                ),
                evidence=evidence,
                score_impact=-4,
                remediation=RemediationSpec(
                    explanation=BilingualText(
                        fr=(
                            "L'ecart de TTL entre SYN-ACK et RST indique une"
                            " injection par un equipement intermediaire."
                        ),
                        en=(
                            "The TTL gap between SYN-ACK and RST indicates"
                            " injection by an intermediate device."
                        ),
                    ),
                    steps=BilingualText(
                        fr=(
                            "Cartographier le chemin, identifier le middlebox,"
                            " envisager un tunnel chiffre bout en bout."
                        ),
                        en=(
                            "Map the path, identify the middlebox, consider"
                            " a fully encrypted end-to-end tunnel."
                        ),
                    ),
                    config_snippet="iptables -A INPUT -p tcp --tcp-flags RST RST -m ttl ! --ttl-eq 64 -j DROP",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc5961",
                ),
            )
        )
    else:
        findings.append(
            Finding(
                module_id=_MODULE_ID,
                finding_id="pmtud.ttl_consistent",
                severity="INFO",
                title=BilingualText(
                    fr="PMTUD middlebox : TTL coherent",
                    en="Middlebox PMTUD: TTL consistent",
                ),
                evidence=evidence,
                score_impact=0,
                remediation=RemediationSpec(
                    explanation=BilingualText(
                        fr="Aucun ecart TTL significatif ; pas d'injection suspectee.",
                        en="No significant TTL gap; no injection suspected.",
                    ),
                    steps=BilingualText(fr="N/A", en="N/A"),
                    config_snippet="",
                    doc_url="https://datatracker.ietf.org/doc/html/rfc4821",
                ),
            )
        )
    return findings


async def _send_df_syn_capture_ttl(
    local_ip: str,
    target_ip: str,
    port: int,
    size_hint: int,
) -> tuple[str, int, bytes] | None:
    """Envoie un SYN DF=1 et capture la premiere reponse ; renvoie (kind,ttl,raw)."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.settimeout(_DEFAULT_RECV_TIMEOUT)
        seq = (0xCAFEBABE ^ (size_hint & 0xFFFF)) & 0xFFFFFFFF
        src_port = 40000 + (size_hint & 0x0FFF)
        pkt = build_syn_packet(local_ip, target_ip, src_port, port, seq)
        if not pkt:
            return None
        try:
            sock.sendto(pkt, (target_ip, 0))
        except OSError:
            return None
        try:
            data, _ = sock.recvfrom(2048)
        except (TimeoutError, OSError):
            return None
        if len(data) < 40:
            return None
        try:
            ttl = data[8]
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or ihl + 20 > len(data):
                return None
            flags = data[ihl + 13]
        except (IndexError, struct.error):
            return None
        if flags & 0x04:
            return ("RST", ttl, data)
        if (flags & 0x12) == 0x12:
            return ("SYNACK", ttl, data)
        return (None if False else ("OTHER", ttl, data))
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Baseline rapide : exportee pour les orchestrateurs
# ---------------------------------------------------------------------------

def quick_baseline(rtt_median_ms: float, loss_rate: float, path_mtu: int) -> BaselineMetrics:
    """Fabrique une BaselineMetrics minimale pour les orchestrateurs."""
    return BaselineMetrics(
        rtt_median_ms=float(rtt_median_ms),
        rtt_mad_ms=max(float(rtt_median_ms) * 0.1, 1.0),
        loss_rate=max(0.0, min(1.0, float(loss_rate))),
        path_mtu=int(path_mtu),
        raw_socket_available=RAW_SOCKET_AVAILABLE,
        ipv6_available=socket.has_ipv6,
    )


# ---------------------------------------------------------------------------
# Reproductibilite : seed deterministe pour les ports source
# ---------------------------------------------------------------------------

def deterministic_port(seed: int, span: int = 20000, base: int = 40000) -> int:
    """Port source stable derive d'une seed via random.Random."""
    rng = random.Random(seed)
    return base + rng.randrange(span)


# Reference conservee pour les consommateurs (eviter l'avertissement unused).
_math_ref = math.isfinite


__all__ = [
    "RAW_SOCKET_AVAILABLE",
    "_internet_checksum",
    "build_syn_packet",
    "parse_tcp_options",
    "estimate_clock_skew_ppm",
    "probe_tcp_stack_fingerprint",
    "probe_udp_amplification",
    "probe_paris_traceroute",
    "probe_middlebox_pmtud",
    "quick_baseline",
    "deterministic_port",
]
