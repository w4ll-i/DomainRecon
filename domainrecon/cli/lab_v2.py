# =============================================================================
# DomainRecon - Ligne de commande : domainrecon lab-v2 <mode>
# =============================================================================
# Mode laboratoire du moteur v2 : trois sous-commandes pour tracer, rejouer
# et verifier le determinisme d'un scan.
#
#   record       : lance un scan v2 reel et ecrit chaque reponse brute dans un
#                  dossier de fixtures (une sous-arborescence par module_id).
#   replay       : rejoue un dossier de fixtures hors-ligne, reconstitue les
#                  Findings et les affiche en texte ou JSON.
#   fingerprint  : calcule l'empreinte stable d'un dossier de fixtures ; deux
#                  dossiers egaux produisent la meme empreinte, deux dossiers
#                  qui divergent la font bouger.
#
# Imports lourds (engine.lab, scanner.registry, modules_v2) differes dans les
# handlers : `domainrecon --help` reste rapide. Toute import ImportError sur
# engine.lab retombe sur une erreur usage lisible plutot qu'une pile.
# =============================================================================

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
from typing import Any

from ._common import CliError, parse_modules, write_output

# Correspondance plafond F* -> entier (F3+ declenche l'exigence d'autorisation).
_STEALTH_INT: dict[str, int] = {
    "F0": 0,
    "F1": 1,
    "F2": 2,
    "F3": 3,
    "F4": 4,
    "F5": 5,
}


# Ordre d'affichage des severites, du plus grave au plus faible.
_SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# ---------------------------------------------------------------------------
# Declaration des sous-parseurs
# ---------------------------------------------------------------------------


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "lab-v2",
        help="moteur v2 en mode laboratoire (enregistre/rejoue des fixtures)",
        description=(
            "Mode laboratoire du moteur v2 : enregistre un scan reel dans un "
            "dossier de fixtures, rejoue ces fixtures hors-ligne, ou calcule "
            "l'empreinte deterministe du dossier."
        ),
    )
    sub = parser.add_subparsers(dest="mode", required=True, metavar="<mode>")

    p_record = sub.add_parser(
        "record",
        help="enregistre un scan v2 reel dans un dossier de fixtures",
        description="Lance un scan v2 reel et ecrit chaque reponse dans --fixture-dir.",
    )
    p_record.add_argument("domain", metavar="domaine", help="domaine cible")
    p_record.add_argument(
        "--stealth",
        choices=("F0", "F1", "F2", "F3", "F4", "F5"),
        default="F2",
        help="plafond de furtivite (defaut : F2)",
    )
    p_record.add_argument(
        "--fixture-dir",
        required=True,
        metavar="DOSSIER",
        help="dossier ou ecrire les fixtures JSON",
    )
    p_record.add_argument(
        "--authorized",
        action="store_true",
        help="je declare avoir l'autorisation de tester la cible (F3+)",
    )
    p_record.add_argument(
        "--seed",
        type=int,
        default=42,
        help="graine deterministe (defaut : 42)",
    )
    p_record.set_defaults(handler=run_record)

    p_replay = sub.add_parser(
        "replay",
        help="rejoue un dossier de fixtures hors-ligne et affiche les constats",
        description="Reconstitue les Findings a partir des fixtures, sans reseau.",
    )
    p_replay.add_argument(
        "--fixture-dir",
        required=True,
        metavar="DOSSIER",
        help="dossier source des fixtures",
    )
    p_replay.add_argument(
        "--modules",
        help="sous-ensemble de modules (separes par des virgules)",
    )
    p_replay.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="format de sortie (defaut : text)",
    )
    p_replay.add_argument(
        "-o",
        "--output",
        metavar="FICHIER",
        help="ecrit le resultat dans ce fichier",
    )
    p_replay.set_defaults(handler=run_replay)

    p_fp = sub.add_parser(
        "fingerprint",
        help="calcule l'empreinte d'un dossier de fixtures (determinisme)",
        description="Empreinte stable : deux dossiers egaux rendent la meme chaine hex.",
    )
    p_fp.add_argument(
        "--fixture-dir",
        required=True,
        metavar="DOSSIER",
        help="dossier source des fixtures",
    )
    p_fp.set_defaults(handler=run_fingerprint)


# ---------------------------------------------------------------------------
# Resolution DNS best-effort : liste vide si echec (fail closed)
# ---------------------------------------------------------------------------


def _resolve_addresses(domain: str) -> list[str]:
    """Resout les adresses de `domain` via socket.gethostbyname_ex.

    Fail closed : toute exception reseau (gaierror, OSError, UnicodeError)
    retombe sur une liste vide. L'appelant decide quoi faire d'un domaine
    qui ne resout pas.
    """
    try:
        _hostname, _aliases, ipv4 = socket.gethostbyname_ex(domain)
    except (socket.gaierror, OSError, UnicodeError):
        return []
    seen: dict[str, None] = {}
    for addr in ipv4 or ():
        if isinstance(addr, str) and addr:
            seen.setdefault(addr, None)
    # Les enregistrements AAAA ne sont pas remontes par gethostbyname_ex :
    # on complete avec getaddrinfo pour couvrir IPv6, meme en fail closed.
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        infos = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if not sockaddr:
            continue
        candidate = sockaddr[0]
        if not isinstance(candidate, str):
            continue
        if family == socket.AF_INET6 and "%" in candidate:
            candidate = candidate.split("%", 1)[0]
        seen.setdefault(candidate, None)
    return list(seen.keys())


# ---------------------------------------------------------------------------
# Chargement differe du module engine.lab
# ---------------------------------------------------------------------------


def _import_lab() -> Any:
    """Importe engine.lab ; message d'erreur usage si absent.

    engine.lab est optionnel dans l'arbre : s'il manque, lab-v2 reste la
    seule porte visible mais toutes ses actions retombent sur CliError.
    """
    try:
        from ..engine import lab as lab_module  # type: ignore[attr-defined]
    except ImportError as exc:
        raise CliError(
            "Module engine.lab indisponible : installez la variante laboratoire "
            f"({type(exc).__name__}: {exc})."
        ) from exc
    return lab_module


# ---------------------------------------------------------------------------
# record : scan reel avec capture des fixtures
# ---------------------------------------------------------------------------


def run_record(args: argparse.Namespace) -> int:
    """Execute `domainrecon lab-v2 record` : scan reel, fixtures ecrites."""
    stealth_label = str(args.stealth).upper()
    stealth_int = _STEALTH_INT.get(stealth_label, 2)
    if stealth_int >= 3 and not args.authorized:
        print("[!] Les niveaux F3+ exigent --authorized.", file=sys.stderr)
        return 2

    # Imports lourds en interne : --help reste rapide (cli/__init__.py).
    try:
        lab = _import_lab()
        from ..engine.bridge import STEALTH_FROM_STRING, run_v2_dag
        from ..scanner.registry import ScanContext as ScannerScanContext
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code
    except Exception as exc:
        print(f"[!] Import impossible : {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    stealth_level = STEALTH_FROM_STRING(stealth_label)

    # Resolution DNS : fail closed, erreur usage si rien ne resout.
    addresses = _resolve_addresses(args.domain)
    if not addresses:
        print(
            f"[!] Domaine {args.domain} introuvable (resolution DNS vide).",
            file=sys.stderr,
        )
        return 2

    scanner_ctx = ScannerScanContext(
        domain=args.domain,
        apex=args.domain,
        site=args.domain,
        addresses=list(addresses),
    )

    # Construction du magasin de fixtures et bascule du mode lab.
    store_cls = getattr(lab, "FixtureStore", None)
    lab_mode_cm = getattr(lab, "lab_mode", None)
    if store_cls is None or lab_mode_cm is None:
        print(
            "[!] engine.lab incomplet : FixtureStore ou lab_mode manquant.",
            file=sys.stderr,
        )
        return 2

    try:
        store = store_cls(args.fixture_dir)
    except Exception as exc:
        print(
            f"[!] FixtureStore inutilisable : {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    record_count = 0
    try:
        with lab_mode_cm("record", store=store):
            asyncio.run(
                run_v2_dag(
                    scanner_ctx,
                    stealth_level,
                    seed=args.seed,
                    lang="fr",
                )
            )
        # Persistance du magasin : la plupart des implementations exposent
        # `save` ou `flush`. On tente les deux sans se vexer.
        for method_name in ("save", "flush"):
            method = getattr(store, method_name, None)
            if callable(method):
                method()
                break
        count_attr = getattr(store, "record_count", None)
        if callable(count_attr):
            record_count = int(count_attr() or 0)
        elif isinstance(count_attr, int):
            record_count = count_attr
        else:
            # Fallback : taille du dict interne si expose, sinon zero.
            records = getattr(store, "records", None)
            if isinstance(records, dict):
                record_count = sum(len(v) for v in records.values() if hasattr(v, "__len__"))
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print(f"fixtures enregistrees: {record_count}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# replay : rejoue un dossier de fixtures hors-ligne
# ---------------------------------------------------------------------------


def _format_findings_text(findings: list[Any]) -> str:
    """Ligne par finding, triee du plus grave au plus faible."""
    order_index = {sev: idx for idx, sev in enumerate(_SEVERITY_ORDER)}
    rows = list(findings or [])
    rows.sort(
        key=lambda f: order_index.get(
            str(_field(f, "severity") or "INFO").upper(),
            len(_SEVERITY_ORDER),
        )
    )
    lines: list[str] = []
    for finding in rows:
        sev = str(_field(finding, "severity") or "INFO").upper()
        module_id = str(_field(finding, "module_id") or "")
        finding_id = str(_field(finding, "finding_id") or "")
        title = _field(finding, "title") or ""
        if hasattr(title, "fr"):
            title = getattr(title, "fr", "") or ""
        lines.append(f"[{sev}] {module_id}/{finding_id}: {title}")
    if not lines:
        lines.append("Aucun finding rejoue.")
    return "\n".join(lines) + "\n"


def _format_findings_json(findings: list[Any]) -> str:
    """Rend les findings en JSON stable (indent 2, utf-8 non echappe)."""
    payload = [_finding_to_jsonable(f) for f in (findings or [])]
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _field(obj: Any, name: str) -> Any:
    """Lecture tolerante : attribut d'instance ou cle de dict."""
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _finding_to_jsonable(finding: Any) -> dict[str, Any]:
    """Convertit un Finding en dict JSON-safe pour la sortie replay."""
    title = _field(finding, "title")
    if hasattr(title, "to_dict"):
        try:
            title = title.to_dict()
        except Exception:
            title = str(getattr(title, "fr", "") or "")
    elif hasattr(title, "fr"):
        title = {"fr": getattr(title, "fr", ""), "en": getattr(title, "en", "")}
    evidence = _field(finding, "evidence")
    evidence_payload: Any = None
    if evidence is not None:
        to_replay = getattr(evidence, "to_replay_dict", None)
        if callable(to_replay):
            try:
                evidence_payload = to_replay()
            except Exception:
                evidence_payload = None
    return {
        "module_id": _field(finding, "module_id") or "",
        "finding_id": _field(finding, "finding_id") or "",
        "severity": str(_field(finding, "severity") or "INFO").upper(),
        "title": title,
        "score_impact": int(_field(finding, "score_impact") or 0),
        "evidence": evidence_payload,
    }


def run_replay(args: argparse.Namespace) -> int:
    """Execute `domainrecon lab-v2 replay` : fixtures -> findings."""
    try:
        lab = _import_lab()
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code

    replay_fn = getattr(lab, "replay_scan", None)
    store_cls = getattr(lab, "FixtureStore", None)
    if not callable(replay_fn) or store_cls is None:
        print("[!] engine.lab.replay_scan ou FixtureStore indisponible.", file=sys.stderr)
        return 2

    module_filter: tuple[str, ...] | None = None
    if args.modules:
        selected = parse_modules(args.modules)
        module_filter = tuple(selected) if selected else None

    try:
        store = store_cls(args.fixture_dir)
    except FileNotFoundError as exc:
        print(f"[!] Dossier introuvable : {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[!] FixtureStore inutilisable : {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    load_fn = getattr(store, "load", None)
    if callable(load_fn):
        try:
            load_fn()
        except Exception as exc:
            print(f"[!] Lecture des fixtures impossible : {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2

    try:
        raw = replay_fn(store, module_ids=module_filter)
        if asyncio.iscoroutine(raw):
            raw = asyncio.run(raw)
    except FileNotFoundError as exc:
        print(f"[!] Dossier introuvable : {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if isinstance(raw, dict):
        findings_list = list(raw.get("findings") or [])
    else:
        findings_list = list(raw or [])

    if args.format == "json":
        content = _format_findings_json(findings_list)
    else:
        content = _format_findings_text(findings_list)

    try:
        write_output(content.encode("utf-8"), args.output, args.format)
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code
    return 0


# ---------------------------------------------------------------------------
# fingerprint : empreinte stable d'un dossier de fixtures
# ---------------------------------------------------------------------------


def run_fingerprint(args: argparse.Namespace) -> int:
    """Execute `domainrecon lab-v2 fingerprint` : empreinte hex du dossier."""
    try:
        lab = _import_lab()
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code

    store_cls = getattr(lab, "FixtureStore", None)
    fingerprint_fn = getattr(lab, "fixture_fingerprint", None)
    if store_cls is None or not callable(fingerprint_fn):
        print(
            "[!] engine.lab incomplet : FixtureStore ou fixture_fingerprint manquant.",
            file=sys.stderr,
        )
        return 2

    try:
        store = store_cls(args.fixture_dir)
    except FileNotFoundError as exc:
        print(f"[!] Dossier introuvable : {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(
            f"[!] FixtureStore inutilisable : {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    # Chargement : certaines implementations lisent au ctor, d'autres via
    # `load()`. On tente `load` sans se vexer si ce n'est pas la.
    load_fn = getattr(store, "load", None)
    if callable(load_fn):
        try:
            load_fn()
        except Exception as exc:
            print(
                f"[!] Lecture des fixtures impossible : {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
            return 2

    records: list[Any] = []
    try:
        iter_fn = getattr(store, "all_records", None)
        if callable(iter_fn):
            records = list(iter_fn())
        else:
            records_attr = getattr(store, "records", None)
            if isinstance(records_attr, dict):
                for module_id in sorted(records_attr.keys()):
                    bucket = records_attr[module_id]
                    if isinstance(bucket, dict):
                        for key in sorted(bucket.keys()):
                            records.append(bucket[key])
                    else:
                        for item in bucket or ():
                            records.append(item)
    except Exception as exc:
        print(
            f"[!] Collecte des fixtures impossible : {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    try:
        digest = fingerprint_fn(records)
    except Exception as exc:
        print(
            f"[!] Calcul d'empreinte impossible : {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    hex_value = _coerce_hex(digest)
    sys.stdout.write(f"fingerprint: {hex_value}\n")
    sys.stdout.flush()
    return 0


def _coerce_hex(value: Any) -> str:
    """Normalise une empreinte en hex : bytes.hex(), str tel quel, repr sinon."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, str):
        return value
    hex_attr = getattr(value, "hexdigest", None)
    if callable(hex_attr):
        try:
            return str(hex_attr())
        except Exception:
            return str(value)
    return str(value)


__all__ = [
    "register",
    "run_record",
    "run_replay",
    "run_fingerprint",
]
