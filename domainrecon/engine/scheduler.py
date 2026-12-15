"""Moteur de sondage DomainRecon.

Orchestre les 40 modules de sondage sous forme de DAG, applique le plafond de
furtivite, mesure l'etalonnage reseau local (RTT, MAD, PMTU, dispo RAW/IPv6)
et expose un estimateur de budget. Pur stdlib, deterministe (random.Random(seed)).
"""

from __future__ import annotations

import asyncio
import socket
import statistics
import struct
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from .core import (
    AIMDController,
    BaselineMetrics,
    BilingualText,
    Evidence,
    EvidenceKind,
    Finding,
    RemediationSpec,
    StealthLevel,
    SurfaceGraph,
)

# ---------------------------------------------------------------------------
# Specification de module et registre
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModuleSpec:
    """Specification immuable d'un module de sondage.

    - module_id       : identifiant stable (slug).
    - family          : famille logique (net, dns, tls, web, mail, corr).
    - min_stealth     : palier plancher qui active ce module. Si le plafond
                        configure est strictement inferieur, le module est
                        ignore (SKIPPED_STEALTH_CEILING).
    - requires_raw_socket : exige un AF_INET/SOCK_RAW operationnel.
    - depends_on      : module_ids producteurs d'entrees obligatoires.
    - produces        : etiquettes des sorties (A_RECORDS, NS, MX, ASN, ...).
    - estimated_*     : budgets prevus pour l'estimation preliminaire.
    - callable_name   : nom resolvable dans le registre d'appelables.
    """

    module_id: str
    family: str
    min_stealth: StealthLevel
    requires_raw_socket: bool
    depends_on: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()
    estimated_packets: int = 0
    estimated_duration_ms: int = 0
    callable_name: str = ""


class ModuleRegistry:
    """Registre central : module_id -> ModuleSpec."""

    def __init__(self) -> None:
        self._specs: dict[str, ModuleSpec] = {}

    def register(self, spec: ModuleSpec) -> None:
        """Enregistre une specification. Collision : derniere ecriture gagne."""
        self._specs[spec.module_id] = spec

    def get(self, module_id: str) -> ModuleSpec | None:
        """Recupere une specification ou None si absente."""
        return self._specs.get(module_id)

    def all_specs(self) -> list[ModuleSpec]:
        """Retourne la liste des specs enregistrees, dans l'ordre d'insertion."""
        return list(self._specs.values())

    def __contains__(self, module_id: object) -> bool:
        return isinstance(module_id, str) and module_id in self._specs

    def __len__(self) -> int:
        return len(self._specs)


# ---------------------------------------------------------------------------
# Contexte de scan partage entre modules
# ---------------------------------------------------------------------------


@dataclass
class ScanContext:
    """Etat partage entre modules : cible, resolutions, findings, AIMD, graphe."""

    target_domain: str
    stealth_ceiling: StealthLevel
    target_ips: list[str] = field(default_factory=list)
    resolved: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    baseline: BaselineMetrics | None = None
    aimd: dict[str, AIMDController] = field(default_factory=dict)
    graph: SurfaceGraph = field(default_factory=SurfaceGraph)
    seed: int = 42

    def aimd_for(self, target_ip: str) -> AIMDController:
        """Retourne (ou cree) le controleur AIMD pour une IP cible."""
        ctrl = self.aimd.get(target_ip)
        if ctrl is None:
            ctrl = AIMDController(seed=self.seed)
            self.aimd[target_ip] = ctrl
        return ctrl


# ---------------------------------------------------------------------------
# Etalonnage local : RTT median, MAD, PMTU, dispo RAW/IPv6
# ---------------------------------------------------------------------------

_BASELINE_ANCHOR_V4 = "1.1.1.1"
_BASELINE_ANCHOR_V6 = "2606:4700:4700::1111"
_BASELINE_DNS_PORT = 53
_BASELINE_TLS_PORT = 443
_BASELINE_SAMPLES_TOTAL = 15
_BASELINE_WARMUP = 3
_BASELINE_LOSS_THRESHOLD_MS = 500.0


def _build_minimal_dns_query() -> bytes:
    """Construit une requete DNS binaire minimale (A pour cloudflare.com).

    Format fil DNS : header 12 octets, QNAME labels + 0x00, QTYPE=A, QCLASS=IN.
    """
    header = struct.pack(
        ">HHHHHH",
        0x1234,  # transaction id (fixe, deterministe)
        0x0100,  # flags : standard query, recursion desired
        1,  # qdcount
        0,  # ancount
        0,  # nscount
        0,  # arcount
    )
    qname = b""
    for label in ("cloudflare", "com"):
        qname += bytes([len(label)]) + label.encode("ascii")
    qname += b"\x00"
    qtype_qclass = struct.pack(">HH", 1, 1)  # A, IN
    return header + qname + qtype_qclass


async def _probe_udp_dns(anchor: str, timeout_s: float = 0.5) -> float | None:
    """Envoie une requete DNS UDP a l'anchor, retourne le RTT ms ou None."""
    query = _build_minimal_dns_query()
    loop = asyncio.get_event_loop()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        start = time.monotonic()
        await loop.sock_connect(sock, (anchor, _BASELINE_DNS_PORT))
        await loop.sock_sendall(sock, query)
        try:
            await asyncio.wait_for(loop.sock_recv(sock, 512), timeout=timeout_s)
        except asyncio.TimeoutError:
            return None
        return (time.monotonic() - start) * 1000.0
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


async def _probe_tcp_connect(
    anchor: str,
    port: int,
    timeout_s: float = 0.5,
    family: int = socket.AF_INET,
) -> float | None:
    """Mesure le temps d'etablissement TCP (SYN,ACK) vers anchor:port en ms."""
    loop = asyncio.get_event_loop()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        start = time.monotonic()
        try:
            await asyncio.wait_for(
                loop.sock_connect(sock, (anchor, port)),
                timeout=timeout_s,
            )
        except (asyncio.TimeoutError, OSError):
            return None
        return (time.monotonic() - start) * 1000.0
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _test_raw_socket_available() -> bool:
    """Test non bloquant : peut-on ouvrir AF_INET/SOCK_RAW/IPPROTO_TCP ?"""
    try:
        test = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except (OSError, PermissionError, AttributeError):
        return False
    try:
        return True
    finally:
        try:
            test.close()
        except OSError:
            pass


async def _test_ipv6_available(timeout_s: float = 1.0) -> bool:
    """Teste la joignabilite IPv6 via connect TCP court sur l'anchor v6:443."""
    if not socket.has_ipv6:
        return False
    try:
        test = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        test.close()
    except OSError:
        pass
    rtt = await _probe_tcp_connect(
        _BASELINE_ANCHOR_V6,
        _BASELINE_TLS_PORT,
        timeout_s=timeout_s,
        family=socket.AF_INET6,
    )
    return rtt is not None


async def _probe_pmtu(anchor: str, timeout_s: float = 0.5) -> int:
    """PMTU-like probing : par defaut 1500. Degradation vers 1200 si signal ICMP.

    Sans socket RAW, aucune manipulation DF reelle n'est possible : on retombe
    sur 1500 ou 1200 selon la stabilite d'un connect TCP soutenu.
    """
    rtts: list[float] = []
    for _ in range(3):
        rtt = await _probe_tcp_connect(anchor, _BASELINE_TLS_PORT, timeout_s=timeout_s)
        if rtt is not None:
            rtts.append(rtt)
    if not rtts:
        return 1500
    if max(rtts) - min(rtts) > 100.0:
        # Forte variance : hypothese de chemin a MTU reduit.
        return 1200
    return 1500


async def calibrate_baseline(seed: int = 42) -> BaselineMetrics:
    """Etalonne les metriques reseau locales de maniere deterministe.

    15 echantillons DNS/UDP (fallback TCP:443) vers 1.1.1.1, 3 jetes en warm-up,
    puis mediane et MAD. Taux de perte = fraction d'echantillons > 500 ms ou None.
    """
    _ = seed  # seed reservee pour variantes stochastiques futures
    samples: list[float | None] = []
    for _ in range(_BASELINE_SAMPLES_TOTAL):
        rtt = await _probe_udp_dns(_BASELINE_ANCHOR_V4)
        if rtt is None:
            rtt = await _probe_tcp_connect(_BASELINE_ANCHOR_V4, _BASELINE_TLS_PORT)
        samples.append(rtt)

    kept = samples[_BASELINE_WARMUP:]
    good: list[float] = [s for s in kept if s is not None and s <= _BASELINE_LOSS_THRESHOLD_MS]
    loss_count = sum(1 for s in kept if s is None or s > _BASELINE_LOSS_THRESHOLD_MS)
    loss_rate = loss_count / max(len(kept), 1)

    if good:
        rtt_median = float(statistics.median(good))
        deviations = [abs(x - rtt_median) for x in good]
        rtt_mad = float(statistics.median(deviations)) if deviations else 0.0
    else:
        rtt_median = 999.0
        rtt_mad = 999.0

    path_mtu = await _probe_pmtu(_BASELINE_ANCHOR_V4)
    raw_ok = _test_raw_socket_available()
    v6_ok = await _test_ipv6_available()

    return BaselineMetrics(
        rtt_median_ms=rtt_median,
        rtt_mad_ms=rtt_mad,
        loss_rate=loss_rate,
        path_mtu=path_mtu,
        raw_socket_available=raw_ok,
        ipv6_available=v6_ok,
    )


# ---------------------------------------------------------------------------
# Helpers pour fabriquer des findings de type SKIPPED
# ---------------------------------------------------------------------------


def _empty_remediation() -> RemediationSpec:
    """Retourne une remediation vide (modules sautes n'ont rien a corriger)."""
    return RemediationSpec(
        explanation=BilingualText(fr="", en=""),
        steps=BilingualText(fr="", en=""),
        config_snippet="",
        doc_url="",
    )


def _make_skip_finding(module_id: str, reason: str) -> Finding:
    """Fabrique un Finding INFO signalant qu'un module a ete saute."""
    evidence = Evidence(
        kind=EvidenceKind.INFERRED,
        confidence=1.0,
        timestamp_ns=time.time_ns(),
        rtt_ms=0.0,
        metadata={"skip_reason": reason},
    )
    titles = {
        "SKIPPED_STEALTH_CEILING": BilingualText(
            fr="Module ignore : plafond de furtivite insuffisant",
            en="Module skipped: stealth ceiling too low",
        ),
        "SKIPPED_NO_RAW_SOCKET": BilingualText(
            fr="Module ignore : socket brute indisponible",
            en="Module skipped: raw socket unavailable",
        ),
        "SKIPPED_MISSING_DEPENDENCY": BilingualText(
            fr="Module ignore : dependance manquante",
            en="Module skipped: missing dependency",
        ),
    }
    title = titles.get(
        reason,
        BilingualText(fr="Module ignore", en="Module skipped"),
    )
    return Finding(
        module_id=module_id,
        finding_id=f"{module_id}:skip:{reason.lower()}",
        severity="INFO",
        title=title,
        evidence=evidence,
        score_impact=0,
        remediation=_empty_remediation(),
    )


# ---------------------------------------------------------------------------
# Ordonnanceur DAG
# ---------------------------------------------------------------------------

ModuleCallable = Callable[[ScanContext], Awaitable[list[Finding]]]


class DAGScheduler:
    """Topologie Kahn sur depends_on, execution sequentielle respectant le plafond."""

    def __init__(
        self,
        registry: ModuleRegistry,
        context: ScanContext,
        callables: dict[str, ModuleCallable],
    ) -> None:
        self.registry = registry
        self.context = context
        self.callables = dict(callables)

    # ------------------------------------------------------------------
    # Topologie
    # ------------------------------------------------------------------

    def topological_order(self) -> list[str]:
        """Tri topologique Kahn sur depends_on. Levee ValueError sur cycle.

        Les dependances absentes du registre sont tolerees (ignorees) : elles
        signalent une entree externe (ex : target_ips fourni par l'utilisateur).
        """
        specs = self.registry.all_specs()
        ids = {s.module_id for s in specs}
        indeg: dict[str, int] = {s.module_id: 0 for s in specs}
        succ: dict[str, list[str]] = {s.module_id: [] for s in specs}

        for spec in specs:
            for dep in spec.depends_on:
                if dep in ids:
                    indeg[spec.module_id] += 1
                    succ[dep].append(spec.module_id)

        queue: deque[str] = deque()
        # Ordre d'insertion stable : on respecte l'ordre d'enregistrement.
        for spec in specs:
            if indeg[spec.module_id] == 0:
                queue.append(spec.module_id)

        order: list[str] = []
        while queue:
            node = queue.popleft()
            order.append(node)
            for nxt in succ[node]:
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    queue.append(nxt)

        if len(order) != len(specs):
            raise ValueError("Cycle detecte dans le DAG des modules (depends_on circulaire)")
        return order

    # ------------------------------------------------------------------
    # Portails de gating
    # ------------------------------------------------------------------

    def gated_subset(self, current_ceiling: StealthLevel) -> list[str]:
        """Liste des module_ids actifs au plafond donne (sans execution)."""
        return [s.module_id for s in self.registry.all_specs() if s.min_stealth <= current_ceiling]

    def _is_runnable(
        self,
        spec: ModuleSpec,
        completed: set[str],
    ) -> tuple[bool, str | None]:
        """Verifie plafond, RAW, et dependances satisfaites par completed."""
        if spec.min_stealth > self.context.stealth_ceiling:
            return False, "SKIPPED_STEALTH_CEILING"
        if spec.requires_raw_socket:
            baseline = self.context.baseline
            if baseline is None or not baseline.raw_socket_available:
                return False, "SKIPPED_NO_RAW_SOCKET"
        for dep in spec.depends_on:
            if dep in self.registry and dep not in completed:
                return False, "SKIPPED_MISSING_DEPENDENCY"
        return True, None

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def run(self) -> list[Finding]:
        """Execute les modules dans l'ordre topologique.

        Un module ignore produit un Finding INFO (SKIPPED_*) et n'est pas
        considere comme completed pour ses successeurs : une dependance
        manquante propage le skip en cascade.
        """
        order = self.topological_order()
        completed: set[str] = set()

        for module_id in order:
            spec = self.registry.get(module_id)
            if spec is None:
                continue
            runnable, reason = self._is_runnable(spec, completed)
            if not runnable and reason is not None:
                skip = _make_skip_finding(module_id, reason)
                self.context.findings.append(skip)
                continue

            callable_impl = self.callables.get(module_id)
            if callable_impl is None:
                # Pas d'implementation branchee : skip explicite, pas de garbage.
                skip = _make_skip_finding(module_id, "SKIPPED_MISSING_DEPENDENCY")
                self.context.findings.append(skip)
                continue

            try:
                produced = await callable_impl(self.context)
            except Exception:  # fail closed : jamais de garbage, jamais d'exception propagee
                produced = []

            if produced:
                self.context.findings.extend(produced)
            completed.add(module_id)

        return list(self.context.findings)


# ---------------------------------------------------------------------------
# Estimation de budget
# ---------------------------------------------------------------------------


def estimate_budget(
    scheduler: DAGScheduler,
    ceiling: StealthLevel,
) -> dict[str, int]:
    """Agrege paquets et duree estimee pour les modules actifs au plafond donne."""
    active_ids = set(scheduler.gated_subset(ceiling))
    total_packets = 0
    total_ms = 0
    for spec in scheduler.registry.all_specs():
        if spec.module_id not in active_ids:
            continue
        total_packets += spec.estimated_packets
        total_ms += spec.estimated_duration_ms
    return {
        "active_modules": len(active_ids),
        "total_packets": total_packets,
        "total_ms": total_ms,
    }


# ---------------------------------------------------------------------------
# Registre par defaut : les 40 modules de la table de specification
# ---------------------------------------------------------------------------

DEFAULT_REGISTRY = ModuleRegistry()


def _r(
    module_id: str,
    family: str,
    min_stealth: StealthLevel,
    raw: bool,
    depends_on: tuple[str, ...],
    produces: tuple[str, ...],
    packets: int,
    duration_ms: int,
    callable_name: str,
) -> None:
    """Helper d'enregistrement condense pour la table ci-dessous."""
    DEFAULT_REGISTRY.register(
        ModuleSpec(
            module_id=module_id,
            family=family,
            min_stealth=min_stealth,
            requires_raw_socket=raw,
            depends_on=depends_on,
            produces=produces,
            estimated_packets=packets,
            estimated_duration_ms=duration_ms,
            callable_name=callable_name,
        )
    )


# --- Famille net : pile IP, TCP, timings bas niveau -------------------------

_r(
    "net_tcp_stack_fp",
    "net",
    StealthLevel.F4_ACTIVE,
    True,
    (),
    (),
    6,
    1500,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_ipid_idle_probe",
    "net",
    StealthLevel.F4_ACTIVE,
    True,
    (),
    (),
    20,
    4000,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_stateless_scan_modes",
    "net",
    StealthLevel.F4_ACTIVE,
    True,
    (),
    (),
    18,
    5000,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_clock_skew_fp",
    "net",
    StealthLevel.F3_MEASURED,
    True,
    (),
    (),
    60,
    120000,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_syn_backlog_cookies",
    "net",
    StealthLevel.F5_INTRUSIVE,
    True,
    (),
    (),
    150,
    3000,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_middlebox_pmtud",
    "net",
    StealthLevel.F4_ACTIVE,
    True,
    (),
    (),
    14,
    4000,
    "net_transport.probe_middlebox_pmtud",
)

_r(
    "net_ip_frag_options",
    "net",
    StealthLevel.F4_ACTIVE,
    True,
    (),
    (),
    16,
    3000,
    "net_transport.probe_tcp_stack_fingerprint",
)

_r(
    "net_udp_amp_sweep",
    "net",
    StealthLevel.F4_ACTIVE,
    False,
    (),
    (),
    28,
    6000,
    "net_transport.probe_udp_amplification",
)

_r(
    "net_paris_multipath_as",
    "net",
    StealthLevel.F3_MEASURED,
    False,
    (),
    (),
    90,
    8000,
    "net_transport.probe_paris_traceroute",
)

_r(
    "net_egress_ingress_map",
    "net",
    StealthLevel.F3_MEASURED,
    False,
    (),
    (),
    32,
    5000,
    "net_transport.probe_tcp_stack_fingerprint",
)


# --- Famille tls : handshake, QUIC, telemetrie serveur ----------------------

_r(
    "tls_client_hello_lab",
    "tls",
    StealthLevel.F2_LIGHT,
    False,
    ("net_tcp_stack_fp",),
    (),
    36,
    3000,
    "tls_quic_lab.probe_grease_tolerance",
)

_r(
    "tls_ja4_hassh_fp",
    "tls",
    StealthLevel.F2_LIGHT,
    False,
    ("net_tcp_stack_fp",),
    (),
    20,
    2000,
    "tls_quic_lab.probe_ja4_ja4s",
)

_r(
    "tls_grease_tolerance",
    "tls",
    StealthLevel.F3_MEASURED,
    False,
    ("net_tcp_stack_fp",),
    (),
    30,
    3000,
    "tls_quic_lab.probe_grease_tolerance",
)

_r(
    "tls_state_0rtt_downgrade",
    "tls",
    StealthLevel.F3_MEASURED,
    False,
    ("net_tcp_stack_fp",),
    (),
    32,
    3000,
    "tls_quic_lab.probe_downgrade_sentinel",
)

_r(
    "tls_chain_key_legacy",
    "tls",
    StealthLevel.F2_LIGHT,
    False,
    ("net_tcp_stack_fp",),
    (),
    24,
    3000,
    "tls_quic_lab.probe_roca_and_legacy_crypto",
)

_r(
    "tls_starttls_matrix",
    "tls",
    StealthLevel.F3_MEASURED,
    False,
    ("net_tcp_stack_fp",),
    (),
    60,
    6000,
    "tls_quic_lab.probe_starttls_matrix",
)

_r(
    "tls_quic_ech_probe",
    "tls",
    StealthLevel.F3_MEASURED,
    False,
    ("net_tcp_stack_fp",),
    (),
    25,
    3000,
    "tls_quic_lab.probe_quic_version_negotiation",
)


# --- Famille web : HTTP, cache, WAF, edge, client -------------------------

_r(
    "web_log_footprint_guard",
    "web",
    StealthLevel.F0_PASSIVE,
    False,
    ("tls_client_hello_lab",),
    (),
    0,
    100,
    "web_lab.probe_log_footprint_guard",
)

_r(
    "web_http_desync_probe",
    "web",
    StealthLevel.F5_INTRUSIVE,
    False,
    ("tls_client_hello_lab",),
    (),
    24,
    12000,
    "web_lab.probe_http_desync",
)

_r(
    "web_h2_h3_frame_lab",
    "web",
    StealthLevel.F4_ACTIVE,
    False,
    ("tls_client_hello_lab",),
    (),
    40,
    4000,
    "web_lab.probe_h2_h3_frame_lab",
)

_r(
    "web_vhost_path_diff",
    "web",
    StealthLevel.F4_ACTIVE,
    False,
    ("tls_client_hello_lab",),
    (),
    70,
    5000,
    "web_lab.probe_vhost_path_diff",
)

_r(
    "web_cache_proxy_echo",
    "web",
    StealthLevel.F3_MEASURED,
    False,
    ("tls_client_hello_lab",),
    (),
    36,
    4000,
    "web_lab.probe_cache_proxy_echo",
)

_r(
    "web_rate_limit_bisect",
    "web",
    StealthLevel.F4_ACTIVE,
    False,
    ("tls_client_hello_lab",),
    (),
    90,
    15000,
    "web_lab.probe_rate_limit_bisect",
)

_r(
    "corr_backend_waf_edge",
    "web",
    StealthLevel.F3_MEASURED,
    False,
    ("tls_client_hello_lab", "dns_wire_0x20_tcp"),
    (),
    45,
    5000,
    "web_edge.probe_backend_waf_edge",
)

_r(
    "cloud_origin_favicon_hunt",
    "web",
    StealthLevel.F2_LIGHT,
    False,
    ("tls_client_hello_lab",),
    (),
    25,
    4000,
    "web_edge.probe_origin_favicon_hunt",
)

_r(
    "client_csp_supply_cookie",
    "web",
    StealthLevel.F2_LIGHT,
    False,
    ("tls_client_hello_lab",),
    (),
    8,
    1500,
    "web_edge.probe_csp_supply_cookie",
)


# --- Famille dns : zone, DNSSEC, snoop, vantage ----------------------------

_r(
    "dns_wire_0x20_tcp",
    "dns",
    StealthLevel.F3_MEASURED,
    False,
    (),
    (),
    24,
    3000,
    "dns_authoritative.probe_wire_0x20_cookies",
)

_r(
    "dns_nsec_walk_crack",
    "dns",
    StealthLevel.F3_MEASURED,
    False,
    (),
    (),
    80,
    15000,
    "dns_authoritative.probe_nsec3_walk",
)

_r(
    "dns_dnssec_delegation",
    "dns",
    StealthLevel.F2_LIGHT,
    False,
    (),
    (),
    30,
    4000,
    "dns_authoritative.probe_dnssec_delegation",
)

_r(
    "dns_open_resolver_snoop",
    "dns",
    StealthLevel.F3_MEASURED,
    False,
    (),
    (),
    20,
    3000,
    "dns_authoritative.probe_open_resolver_snoop",
)

_r(
    "dns_anycast_ptr_svcb",
    "dns",
    StealthLevel.F2_LIGHT,
    False,
    (),
    (),
    45,
    4000,
    "dns_authoritative.probe_svcb_https",
)

_r(
    "multi_vantage_consistency",
    "dns",
    StealthLevel.F1_QUASI_PASSIVE,
    False,
    (),
    (),
    20,
    3000,
    "identity.probe_multi_vantage_consistency",
)


# --- Famille mail : SMTP, SPF/DKIM/DMARC, MTA-STS/DANE ---------------------

_r(
    "mail_smtp_smuggling_behav",
    "mail",
    StealthLevel.F3_MEASURED,
    False,
    ("dns_wire_0x20_tcp",),
    (),
    24,
    4000,
    "mail_security.probe_smtp_smuggling_behav",
)

_r(
    "mail_spf_dkim_dmarc_deep",
    "mail",
    StealthLevel.F1_QUASI_PASSIVE,
    False,
    ("dns_wire_0x20_tcp",),
    (),
    35,
    3000,
    "mail_security.probe_spf_dkim_dmarc_deep",
)

_r(
    "mail_mta_sts_dane_rpt",
    "mail",
    StealthLevel.F2_LIGHT,
    False,
    ("dns_wire_0x20_tcp",),
    (),
    20,
    3000,
    "mail_security.probe_mta_sts_dane_rpt",
)


# --- Famille corr : graphe de surface, incertitude -------------------------

_r(
    "corr_surface_graph_rules",
    "corr",
    StealthLevel.F0_PASSIVE,
    False,
    ("tls_client_hello_lab", "dns_wire_0x20_tcp"),
    (),
    0,
    200,
    "corr_hunter.probe_surface_graph_rules",
)

_r(
    "corr_uncertainty_hunter",
    "corr",
    StealthLevel.F3_MEASURED,
    False,
    ("tls_client_hello_lab", "dns_wire_0x20_tcp"),
    (),
    15,
    2000,
    "corr_hunter.probe_uncertainty_hunter",
)


# --- Famille cloud : RPKI, hijack map --------------------------------------

_r(
    "cloud_rpki_hijack_map",
    "cloud",
    StealthLevel.F1_QUASI_PASSIVE,
    False,
    ("net_tcp_stack_fp",),
    (),
    6,
    2000,
    "cloud_rpki.probe_rpki_hijack_map",
)


# --- Famille time : RTT/TTFB bloat -----------------------------------------

_r(
    "time_rtt_ttfb_bloat",
    "time",
    StealthLevel.F3_MEASURED,
    False,
    ("tls_client_hello_lab",),
    (),
    80,
    10000,
    "cloud_rpki.probe_rtt_ttfb_bloat",
)


# --- Famille identity : typosquat, clones, IDN -----------------------------

_r(
    "id_typosquat_clone_idn",
    "identity",
    StealthLevel.F2_LIGHT,
    False,
    ("dns_wire_0x20_tcp",),
    (),
    60,
    8000,
    "identity.probe_typosquat_clone_idn",
)


__all__ = [
    "ModuleSpec",
    "ModuleRegistry",
    "ScanContext",
    "DAGScheduler",
    "calibrate_baseline",
    "estimate_budget",
    "DEFAULT_REGISTRY",
]
