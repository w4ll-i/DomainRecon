"""Lab mode : capture et rejeu offline des echanges reseau.

Deux chemins :
  - mode 'record' : RecordingTransport observe les sends, derive un finding_id
    sequentiel par module, et depose un FixtureRecord dans un FixtureStore ;
  - mode 'replay' : MockedTransport sert les FixtureRecord dans l'ordre, sans
    reseau. replay_scan reconstruit des Findings a partir du store.

Deterministe : aucun time.time() dans les chemins calcules. Fail closed :
record casse -> ignore ; store absent -> aucun fixture servi.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .core import BilingualText, Evidence, EvidenceKind, Finding, RemediationSpec

# ---------------------------------------------------------------------------
# Mode global
# ---------------------------------------------------------------------------

# Lu par le bridge quand un run est lance : 'live' lance les transports reels,
# 'record' derive via RecordingTransport, 'replay' sert via MockedTransport.
CURRENT_MODE: str = "live"


# Noms de fichiers portes par le store sur disque.
_FIXTURES_FILENAME = "fixtures.json"


# ---------------------------------------------------------------------------
# FixtureRecord : trace d'un echange capture
# ---------------------------------------------------------------------------

@dataclass
class FixtureRecord:
    """Trace d'un send : module source, id, octets envoyes et recus, RTT, horodatage.

    Les octets `sent` / `received` sont stockes bruts (bytes). Serialises en
    hex pour la persistance disque.
    """

    module_id: str
    finding_id: str
    sent: bytes = b""
    received: bytes = b""
    rtt_ms: float = 0.0
    timestamp_ns: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    # ---- Serialisation -----------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": self.module_id,
            "finding_id": self.finding_id,
            "sent_hex": self.sent.hex(),
            "received_hex": self.received.hex(),
            "rtt_ms": float(self.rtt_ms),
            "timestamp_ns": int(self.timestamp_ns),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FixtureRecord:
        return cls(
            module_id=str(data.get("module_id") or ""),
            finding_id=str(data.get("finding_id") or ""),
            sent=bytes.fromhex(data.get("sent_hex") or ""),
            received=bytes.fromhex(data.get("received_hex") or ""),
            rtt_ms=float(data.get("rtt_ms") or 0.0),
            timestamp_ns=int(data.get("timestamp_ns") or 0),
            metadata=dict(data.get("metadata") or {}),
        )


# ---------------------------------------------------------------------------
# FixtureStore : collecte en memoire, option persistance disque
# ---------------------------------------------------------------------------

class FixtureStore:
    """Depot de FixtureRecord. API : put, get, all, save, load.

    L'ordre d'insertion est conserve (iteration et `all()` deterministes). La
    cle d'identification est (module_id, finding_id).
    """

    def __init__(self, root: str | Path | None = None) -> None:
        self.root: Path | None = Path(root) if root is not None else None
        # Insertion ordonnee garantie par dict Python >= 3.7.
        self._records: dict[tuple[str, str], FixtureRecord] = {}

    # ---- Mutations ---------------------------------------------------------

    def put(self, record: FixtureRecord) -> None:
        """Depose ou remplace un record. Entree invalide -> ignore."""
        if not isinstance(record, FixtureRecord):
            return
        self._records[(record.module_id, record.finding_id)] = record

    # ---- Lecture -----------------------------------------------------------

    def get(self, module_id: str, finding_id: str) -> FixtureRecord | None:
        return self._records.get((str(module_id), str(finding_id)))

    def all(self) -> list[FixtureRecord]:
        return list(self._records.values())

    def by_module(self, module_id: str) -> list[FixtureRecord]:
        return [r for r in self._records.values() if r.module_id == module_id]

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self) -> Iterator[FixtureRecord]:
        return iter(self._records.values())

    # ---- Persistance disque -----------------------------------------------

    def _target_path(self) -> Path | None:
        if self.root is None:
            return None
        return self.root / _FIXTURES_FILENAME

    def save(self) -> Path | None:
        """Serialise les records en JSON sous `root/fixtures.json`.

        Retourne le chemin ecrit, ou None si aucun `root` n'a ete fourni.
        """
        path = self._target_path()
        if path is None:
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "records": [r.to_dict() for r in self._records.values()],
        }
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return path

    def load(self) -> int:
        """Lit `root/fixtures.json` et peuple le store. Retourne le nb de records.

        Fichier absent ou JSON invalide -> aucune charge, 0 retourne.
        """
        path = self._target_path()
        if path is None or not path.exists():
            return 0
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        records = raw.get("records") if isinstance(raw, dict) else None
        if not isinstance(records, list):
            return 0
        count = 0
        for entry in records:
            if not isinstance(entry, dict):
                continue
            try:
                record = FixtureRecord.from_dict(entry)
            except Exception:
                continue
            self.put(record)
            count += 1
        return count


# ---------------------------------------------------------------------------
# Transports : rejeu et capture
# ---------------------------------------------------------------------------

class MockedTransport:
    """Transport de rejeu : sert les FixtureRecord du store, dans l'ordre.

    strict=True : un module sans fixture disponible lève LookupError. strict=False
    (defaut) : retourne (b'', 0.0). Les records servis sont consommes dans
    l'ordre d'insertion, limites par module_id.
    """

    def __init__(self, store: FixtureStore, strict: bool = False) -> None:
        self.store = store
        self.strict = bool(strict)
        # Queue par module_id : copie des records au moment de la construction.
        self._queue: dict[str, list[FixtureRecord]] = {}
        for record in store.all():
            self._queue.setdefault(record.module_id, []).append(record)

    def send(
        self,
        module_id: str,
        payload: bytes = b"",
    ) -> tuple[bytes, float]:
        """Rejoue le prochain record pour `module_id`. (received, rtt_ms)."""
        queue = self._queue.get(module_id) or []
        if not queue:
            if self.strict:
                raise LookupError(
                    f"MockedTransport: aucun fixture pour {module_id!r}"
                )
            return (b"", 0.0)
        record = queue.pop(0)
        return (record.received, float(record.rtt_ms))


class RecordingTransport:
    """Transport d'enregistrement : derive finding_id sequentiel par module.

    Le finding_id est un compteur 4-chiffres (0001, 0002, ...) propre a chaque
    module_id. L'echange reel est delegue a `wrapped` quand il est fourni ;
    sinon la paire (received, rtt_ms) renvoyee est (b'', 0.0).
    """

    def __init__(
        self,
        store: FixtureStore,
        wrapped: Any = None,
    ) -> None:
        self.store = store
        self.wrapped = wrapped
        self._counters: dict[str, int] = {}

    def _next_finding_id(self, module_id: str) -> str:
        current = self._counters.get(module_id, 0) + 1
        self._counters[module_id] = current
        return f"{current:04d}"

    def send(
        self,
        module_id: str,
        payload: bytes = b"",
    ) -> tuple[bytes, float]:
        received: bytes = b""
        rtt_ms: float = 0.0
        if self.wrapped is not None:
            try:
                result = self.wrapped.send(module_id, payload)
                if isinstance(result, tuple) and len(result) == 2:
                    received = bytes(result[0] or b"")
                    rtt_ms = float(result[1] or 0.0)
            except Exception:
                # Fail closed : wrapped casse -> fixture vide, pas d'exception.
                received, rtt_ms = b"", 0.0
        finding_id = self._next_finding_id(module_id)
        record = FixtureRecord(
            module_id=module_id,
            finding_id=finding_id,
            sent=bytes(payload or b""),
            received=received,
            rtt_ms=rtt_ms,
        )
        self.store.put(record)
        return (received, rtt_ms)


# ---------------------------------------------------------------------------
# Replay offline : reconstruire des Findings depuis un store
# ---------------------------------------------------------------------------

def _default_remediation() -> RemediationSpec:
    return RemediationSpec(
        explanation=BilingualText("", ""),
        steps=BilingualText("", ""),
        config_snippet="",
        doc_url="",
    )


def replay_scan(
    store: FixtureStore,
    module_ids: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Reconstruit un ensemble de Findings a partir d'un FixtureStore.

    Entierement offline : aucune socket, aucun DNS. Les evidences portent les
    octets `received` et un timestamp_ns a 0 (deterministe).
    """
    allow = set(module_ids) if module_ids is not None else None
    findings: list[Finding] = []
    for record in store.all():
        if allow is not None and record.module_id not in allow:
            continue
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            confidence=1.0,
            timestamp_ns=int(record.timestamp_ns or 0),
            rtt_ms=float(record.rtt_ms or 0.0),
            raw_truncated=record.received[:512],
            samples=[float(record.rtt_ms or 0.0)],
            metadata={"replay": True, "module_id": record.module_id},
        )
        finding = Finding(
            module_id=record.module_id,
            finding_id=record.finding_id,
            severity="INFO",
            title=BilingualText(
                fr=f"replay {record.module_id}",
                en=f"replay {record.module_id}",
            ),
            evidence=evidence,
            score_impact=0,
            remediation=_default_remediation(),
        )
        findings.append(finding)
    return {
        "findings": findings,
        "total": len(findings),
        "mode": "replay",
    }


# ---------------------------------------------------------------------------
# Empreinte deterministe d'un ensemble de fixtures
# ---------------------------------------------------------------------------

def fixture_fingerprint(records: Iterable[FixtureRecord]) -> str:
    """Hash SHA-256 stable sur l'ensemble des records.

    Tri sur (module_id, finding_id) pour que l'ordre d'insertion ne compte pas.
    """
    hasher = hashlib.sha256()
    sortable: list[FixtureRecord] = []
    for record in records or []:
        if isinstance(record, FixtureRecord):
            sortable.append(record)
    sortable.sort(key=lambda r: (r.module_id, r.finding_id))
    for record in sortable:
        payload = json.dumps(
            record.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )
        hasher.update(payload.encode("utf-8"))
        hasher.update(b"\x1f")
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# Contexte global : bascule du mode lab
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def lab_mode(store: FixtureStore, mode: str) -> Iterator[FixtureStore]:
    """Context manager qui bascule CURRENT_MODE pour la duree du with.

    En sortie, la valeur precedente est restauree, meme en cas d'exception.
    """
    global CURRENT_MODE
    previous = CURRENT_MODE
    CURRENT_MODE = str(mode)
    try:
        yield store
    finally:
        CURRENT_MODE = previous


__all__ = [
    "CURRENT_MODE",
    "FixtureRecord",
    "FixtureStore",
    "MockedTransport",
    "RecordingTransport",
    "replay_scan",
    "fixture_fingerprint",
    "lab_mode",
]
