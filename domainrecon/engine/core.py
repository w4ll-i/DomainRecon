"""Noyau du moteur DomainRecon.

Primitives furtives, controle de debit AIMD, empreintes JA4/JA4S/HASSH,
graphe de surface et bareme d'evidence. Pur standard-lib, deterministe.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import random
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any

# ---------------------------------------------------------------------------
# Enumerations et types de base
# ---------------------------------------------------------------------------


class StealthLevel(IntEnum):
    """Paliers de furtivite (F0 strictement passif a F5 intrusif)."""

    F0_PASSIVE = 0
    F1_QUASI_PASSIVE = 1
    F2_LIGHT = 2
    F3_MEASURED = 3
    F4_ACTIVE = 4
    F5_INTRUSIVE = 5


class EvidenceKind(str, Enum):
    """Nature de la preuve : observee directement ou inferee."""

    OBSERVED = "observed"
    INFERRED = "inferred"


# ---------------------------------------------------------------------------
# Textes et remediation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BilingualText:
    """Chaine bilingue FR/EN pour UI, rapports et logs."""

    fr: str
    en: str

    def to_dict(self) -> dict[str, str]:
        return {"fr": self.fr, "en": self.en}


@dataclass(frozen=True)
class RemediationSpec:
    """Specification de remediation : explication, etapes, snippet, lien doc."""

    explanation: BilingualText
    steps: BilingualText
    config_snippet: str
    doc_url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "explanation": self.explanation.to_dict(),
            "steps": self.steps.to_dict(),
            "config_snippet": self.config_snippet,
            "doc_url": self.doc_url,
        }


# ---------------------------------------------------------------------------
# Preuves et findings
# ---------------------------------------------------------------------------


@dataclass
class Evidence:
    """Trace brute d'une observation : horodatage, RTT, echantillons, metadonnees."""

    kind: EvidenceKind
    confidence: float
    timestamp_ns: int
    rtt_ms: float
    raw_truncated: bytes = b""
    samples: list[float] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Troncature defensive : jamais plus de 512 octets conserves.
        if len(self.raw_truncated) > 512:
            self.raw_truncated = self.raw_truncated[:512]
        # Clamp de la confiance dans [0, 1].
        if self.confidence < 0.0:
            self.confidence = 0.0
        elif self.confidence > 1.0:
            self.confidence = 1.0

    def to_replay_dict(self) -> dict[str, Any]:
        """Serialise la preuve en dict JSON-safe pour le rejeu."""
        return {
            "kind": self.kind.value,
            "confidence": self.confidence,
            "timestamp_ns": self.timestamp_ns,
            "rtt_ms": self.rtt_ms,
            "raw_hex": self.raw_truncated[:512].hex(),
            "samples": list(self.samples),
            "metadata": dict(self.metadata),
        }


@dataclass
class Finding:
    """Resultat qualifie d'un module : severite, titre, preuve, remediation."""

    module_id: str
    finding_id: str
    severity: str  # INFO | LOW | MEDIUM | HIGH | CRITICAL
    title: BilingualText
    evidence: Evidence
    score_impact: int
    remediation: RemediationSpec

    _VALID_SEVERITY = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

    def __post_init__(self) -> None:
        if self.severity not in self._VALID_SEVERITY:
            # Fail closed : severite inconnue retombe sur INFO.
            self.severity = "INFO"

    def to_dict(self) -> dict[str, Any]:
        """Export JSON pour rapport, replay et API."""
        return {
            "module_id": self.module_id,
            "finding_id": self.finding_id,
            "severity": self.severity,
            "title": self.title.to_dict(),
            "evidence": self.evidence.to_replay_dict(),
            "score_impact": self.score_impact,
            "remediation": self.remediation.to_dict(),
        }


# ---------------------------------------------------------------------------
# Metriques de ligne de base
# ---------------------------------------------------------------------------


@dataclass
class BaselineMetrics:
    """Mesures de reseau utilisees pour decider si une inference temporelle est fiable."""

    rtt_median_ms: float
    rtt_mad_ms: float  # Median Absolute Deviation
    loss_rate: float
    path_mtu: int
    raw_socket_available: bool
    ipv6_available: bool

    def is_timing_reliable(self, required_precision_ms: float) -> bool:
        """Vrai si la precision temporelle disponible couvre la precision requise."""
        return (self.rtt_mad_ms * 2.5) < required_precision_ms and self.loss_rate < 0.05


# ---------------------------------------------------------------------------
# Controleur AIMD (Additive Increase, Multiplicative Decrease)
# ---------------------------------------------------------------------------


class AIMDController:
    """Pilote le debit de sondes avec +0.5 au succes et x0.5 au throttle."""

    def __init__(
        self,
        initial_rps: float = 5.0,
        min_rps: float = 0.2,
        max_rps: float = 50.0,
        seed: int = 42,
    ) -> None:
        self.min_rps = float(min_rps)
        self.max_rps = float(max_rps)
        self.rate_rps = max(self.min_rps, min(float(initial_rps), self.max_rps))
        self._rng = random.Random(seed)
        self._lock = asyncio.Lock()

    def on_success(self) -> None:
        """Succes : additive increase borne par max_rps."""
        self.rate_rps = min(self.rate_rps + 0.5, self.max_rps)

    def on_throttle_or_drop(self) -> None:
        """Throttle ou drop : multiplicative decrease borne par min_rps."""
        self.rate_rps = max(self.rate_rps * 0.5, self.min_rps)

    async def acquire(self, stealth: StealthLevel) -> float:
        """Attend le creneau prochain. Retourne la duree effective dormie (sec)."""
        if stealth == StealthLevel.F0_PASSIVE:
            return 0.0
        async with self._lock:
            base = 1.0 / max(self.rate_rps, 1e-6)
            jitter_factor = 0.35 if stealth <= StealthLevel.F3_MEASURED else 0.15
            jitter = self._rng.uniform(-jitter_factor, jitter_factor) * base
            delay = max(0.0, base + jitter)
        await asyncio.sleep(delay)
        return delay


# ---------------------------------------------------------------------------
# Empreintes JA4 / JA4S / HASSH
# ---------------------------------------------------------------------------


class FingerprintStore:
    """Catalogue de profils TLS et calculs d'empreintes JA4/JA4S/HASSH."""

    # Valeurs GREASE RFC 8701 : 0x0a0a, 0x1a1a, ... 0xfafa.
    _GREASE: frozenset[int] = frozenset({(v << 8) | v for v in range(0x0A, 0xFB, 0x10)})

    PROFILES: dict[str, dict[str, Any]] = {
        "chrome_124_win11": {
            "ciphers": [
                0x1301,
                0x1302,
                0x1303,
                0xC02B,
                0xC02F,
                0xC02C,
                0xC030,
                0xCCA9,
                0xCCA8,
                0xC013,
                0xC014,
                0x009C,
                0x009D,
                0x002F,
                0x0035,
            ],
            "extensions": [
                0x0000,
                0x0017,
                0xFF01,
                0x000A,
                0x000B,
                0x0023,
                0x0010,
                0x0005,
                0x000D,
                0x0012,
                0x0033,
                0x002D,
                0x002B,
                0x001B,
                0x0015,
            ],
            "alpn": "h2",
            "grease": True,
            "h2_settings": {
                "HEADER_TABLE_SIZE": 65536,
                "ENABLE_PUSH": 0,
                "MAX_CONCURRENT_STREAMS": 1000,
                "INITIAL_WINDOW_SIZE": 6291456,
                "MAX_HEADER_LIST_SIZE": 262144,
            },
            "window_update": 15663105,
        },
        "firefox_125_linux": {
            "ciphers": [
                0x1301,
                0x1303,
                0x1302,
                0xC02B,
                0xC02F,
                0xCCA9,
                0xCCA8,
                0xC02C,
                0xC030,
                0xC013,
                0xC014,
                0x009C,
                0x009D,
                0x002F,
                0x0035,
            ],
            "extensions": [
                0x0000,
                0x0017,
                0xFF01,
                0x000A,
                0x000B,
                0x0023,
                0x0010,
                0x0005,
                0x0022,
                0x0033,
                0x002B,
                0x002D,
                0x001C,
                0x0015,
            ],
            "alpn": "h2",
            "grease": False,
            "h2_settings": {
                "HEADER_TABLE_SIZE": 65536,
                "INITIAL_WINDOW_SIZE": 131072,
                "MAX_FRAME_SIZE": 16384,
            },
            "window_update": 12517377,
        },
    }

    # -----------------------------------------------------------------
    # Utilitaires internes
    # -----------------------------------------------------------------

    @staticmethod
    def _strip_grease(values: list[int]) -> list[int]:
        """Retire les valeurs GREASE (RFC 8701) d'une liste."""
        return [v for v in values if v not in FingerprintStore._GREASE]

    @staticmethod
    def _hex_list(values: list[int]) -> str:
        """Serialise une liste d'entiers en hex 4-digits separes par virgule."""
        return ",".join(f"{v:04x}" for v in values)

    @staticmethod
    def _alpn_code(alpn: str) -> str:
        """Code ALPN 2-caracteres : premier + dernier char, ou '00' si vide."""
        if not alpn:
            return "00"
        if len(alpn) == 1:
            return alpn + alpn
        return alpn[0] + alpn[-1]

    # -----------------------------------------------------------------
    # JA4 : empreinte TLS cote client
    # -----------------------------------------------------------------

    @staticmethod
    def compute_ja4(
        proto: str,
        tls_version: str,
        sni_present: bool,
        ciphers: list[int],
        extensions: list[int],
        alpn: str,
        sig_algs: list[int],
    ) -> str:
        """Calcule l'empreinte JA4 (format A_B_C).

        - Retrait des valeurs GREASE sur ciphers / extensions / sig_algs.
        - SNI : 'd' si present (domain), 'i' sinon (ip).
        - Part A : proto + tlsver + sni + cc + ec + alpn.
        - Part B : sha256(ciphers tries, hex, joint virgule)[:12].
        - Part C : sha256(extensions tries hors 0x0000/0x0010 + '_' + sig_algs hex)[:12].
        """
        clean_ciphers = FingerprintStore._strip_grease(list(ciphers))
        clean_exts = FingerprintStore._strip_grease(list(extensions))
        clean_sig = FingerprintStore._strip_grease(list(sig_algs))

        sni_char = "d" if sni_present else "i"
        cc = f"{min(len(clean_ciphers), 99):02d}"
        ec = f"{min(len(clean_exts), 99):02d}"
        alpn_code = FingerprintStore._alpn_code(alpn)

        part_a = f"{proto}{tls_version}{sni_char}{cc}{ec}{alpn_code}"

        sorted_ciphers = sorted(clean_ciphers)
        cipher_str = FingerprintStore._hex_list(sorted_ciphers)
        part_b = hashlib.sha256(cipher_str.encode("ascii")).hexdigest()[:12]

        # Pour la part C : extensions triees, SNI (0x0000) et ALPN (0x0010) exclus.
        filtered_exts = sorted(e for e in clean_exts if e != 0x0000 and e != 0x0010)
        ext_str = FingerprintStore._hex_list(filtered_exts)
        sig_str = FingerprintStore._hex_list(clean_sig)
        payload_c = f"{ext_str}_{sig_str}"
        part_c = hashlib.sha256(payload_c.encode("ascii")).hexdigest()[:12]

        return f"{part_a}_{part_b}_{part_c}"

    # -----------------------------------------------------------------
    # JA4S : empreinte TLS cote serveur
    # -----------------------------------------------------------------

    @staticmethod
    def compute_ja4s(
        tls_version: str,
        cipher: int,
        extensions: list[int],
        alpn: str,
    ) -> str:
        """Calcule l'empreinte JA4S (serveur). Format A_B_C.

        - Part A : 's' + tlsver + '00' + ec + alpn_code.
        - Part B : sha256(hex(cipher))[:12].
        - Part C : sha256(hex(extensions triees sans GREASE))[:12].
        """
        clean_exts = FingerprintStore._strip_grease(list(extensions))
        ec = f"{min(len(clean_exts), 99):02d}"
        alpn_code = FingerprintStore._alpn_code(alpn)

        part_a = f"s{tls_version}00{ec}{alpn_code}"

        cipher_str = f"{cipher:04x}"
        part_b = hashlib.sha256(cipher_str.encode("ascii")).hexdigest()[:12]

        sorted_exts = sorted(clean_exts)
        ext_str = FingerprintStore._hex_list(sorted_exts)
        part_c = hashlib.sha256(ext_str.encode("ascii")).hexdigest()[:12]

        return f"{part_a}_{part_b}_{part_c}"

    # -----------------------------------------------------------------
    # HASSH : empreinte SSH
    # -----------------------------------------------------------------

    @staticmethod
    def compute_hassh(
        kex_algs: list[str],
        enc_algs: list[str],
        mac_algs: list[str],
        comp_algs: list[str],
    ) -> str:
        """Empreinte HASSH : md5 hex de 'kex;enc;mac;comp' joints par virgule."""
        payload = ";".join(
            [
                ",".join(kex_algs),
                ",".join(enc_algs),
                ",".join(mac_algs),
                ",".join(comp_algs),
            ]
        )
        return hashlib.md5(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Graphe de surface d'attaque
# ---------------------------------------------------------------------------


class SurfaceGraph:
    """Graphe d'actifs et d'hypotheses probabilistes pour l'orientation des sondes."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: list[tuple[str, str, str]] = []
        self.hypotheses: dict[str, dict[str, float]] = {}

    # -----------------------------------------------------------------
    # Mutations
    # -----------------------------------------------------------------

    def add_node(self, node_id: str, kind: str, **attrs: Any) -> None:
        """Ajoute ou met a jour un noeud (fusion defensive des attributs)."""
        if node_id in self.nodes:
            self.nodes[node_id].update(attrs)
            self.nodes[node_id]["kind"] = kind
            return
        payload: dict[str, Any] = {"kind": kind}
        payload.update(attrs)
        self.nodes[node_id] = payload

    def add_edge(self, src: str, rel: str, dst: str) -> None:
        """Ajoute une arete orientee (src, rel, dst) sans doublon."""
        triple = (src, rel, dst)
        if triple not in self.edges:
            self.edges.append(triple)

    # -----------------------------------------------------------------
    # Information : entropie et selection
    # -----------------------------------------------------------------

    def shannon_entropy(self, category: str) -> float:
        """Entropie de Shannon (bits) sur la distribution d'hypotheses d'une categorie."""
        dist = self.hypotheses.get(category) or {}
        total = sum(p for p in dist.values() if p > 0.0)
        if total <= 0.0:
            return 0.0
        entropy = 0.0
        for p in dist.values():
            if p <= 0.0:
                continue
            prob = p / total
            if prob > 0.0:
                entropy -= prob * math.log2(prob)
        return entropy

    def select_next_probe(
        self,
        category: str,
        candidate_probes: dict[str, float],
    ) -> str | None:
        """Retourne la sonde maximisant le gain d'information attendu.

        Retourne None si l'entropie actuelle est deja inferieure au seuil (0.25 bits)
        ou si aucune sonde candidate n'est fournie.
        """
        if not candidate_probes:
            return None
        if self.shannon_entropy(category) <= 0.25:
            return None
        return max(candidate_probes.items(), key=lambda kv: kv[1])[0]

    # -----------------------------------------------------------------
    # Navigation
    # -----------------------------------------------------------------

    def neighbors(
        self,
        node_id: str,
        relation: str | None = None,
    ) -> Iterator[str]:
        """Iterateur sur les destinations depuis node_id, filtre optionnel par relation."""
        for src, rel, dst in self.edges:
            if src != node_id:
                continue
            if relation is not None and rel != relation:
                continue
            yield dst

    # -----------------------------------------------------------------
    # Prise de controle : cname -> cible dangling
    # -----------------------------------------------------------------

    def find_takeover_candidates(self) -> list[str]:
        """Repere les noeuds pointes par un CNAME dont la cible est marquee dangling."""
        flagged: list[str] = []
        seen: set[str] = set()
        for _src, rel, dst in self.edges:
            if rel != "cname":
                continue
            dst_node = self.nodes.get(dst)
            if not dst_node:
                continue
            if dst_node.get("kind") == "dangling_target" or dst_node.get("dangling") is True:
                if dst not in seen:
                    seen.add(dst)
                    flagged.append(dst)
        return flagged


# ---------------------------------------------------------------------------
# Helpers deterministes
# ---------------------------------------------------------------------------


def hmac_seed(secret: bytes, label: str) -> int:
    """Derive un entier 64-bit deterministe via HMAC-SHA256.

    Utilise pour choisir ports source et ISN (Initial Sequence Numbers)
    de maniere reproductible et sans fuite de biais.
    """
    mac = hmac.new(secret, label.encode("utf-8"), hashlib.sha256).digest()
    return int.from_bytes(mac[:8], "big")


# Marqueurs d'horloge monotone : evites volontairement dans les chemins deterministes.
# Les timestamps d'evidence utilisent time.time_ns() et sont consignes tels quels.
_ = time.monotonic  # reference conservee pour les consommateurs

# JSON marker : la serialisation deterministe passe par json.dumps(sort_keys=True).
_json_dumps = json.dumps


__all__ = [
    "StealthLevel",
    "EvidenceKind",
    "BilingualText",
    "RemediationSpec",
    "Evidence",
    "Finding",
    "BaselineMetrics",
    "AIMDController",
    "FingerprintStore",
    "SurfaceGraph",
    "hmac_seed",
]
