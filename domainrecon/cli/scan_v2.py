# =============================================================================
# DomainRecon - Ligne de commande : domainrecon scan-v2 <domaine>
# =============================================================================
# Lance le moteur post-frontiere v2 (DAG, 40 modules, plafond de furtivite
# F0..F5). Pas d'enregistrement dans l'historique : la sortie est le rapport
# lui meme (text ou json), sur la sortie standard ou dans -o. Les niveaux
# F3 et au-dela exigent --authorized. --dry-run calcule et affiche le budget
# estime (modules actifs, paquets, duree), sans toucher au reseau.
# =============================================================================

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
from typing import Any

from ._common import CliError, add_lang, info, parse_modules, write_output

# Ordre d'affichage des severites, du plus grave au plus faible.
_SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Correspondance plafond F* -> entier (F3+ declenche l'exigence d'autorisation).
_STEALTH_INT: dict[str, int] = {
    "F0": 0,
    "F1": 1,
    "F2": 2,
    "F3": 3,
    "F4": 4,
    "F5": 5,
}


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "scan-v2",
        help="scanne un domaine avec le moteur post-frontiere v2 (40 modules)",
        description="Audit v2 : moteur DAG, 40 modules, plafond de furtivite F0 a F5.",
    )
    parser.add_argument("domain", metavar="domaine", help="domaine ou sous-domaine a auditer")
    parser.add_argument(
        "--stealth",
        choices=("F0", "F1", "F2", "F3", "F4", "F5"),
        default="F2",
        help="plafond de furtivite (defaut : F2)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="graine deterministe (defaut : 42)",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="je declare avoir l'autorisation de tester la cible (modules F3+)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="affiche le budget estime et quitte, sans lancer de requete",
    )
    parser.add_argument(
        "--modules",
        help="sous-ensemble de modules v2 a lancer (separes par des virgules)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="format de sortie (defaut : text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FICHIER",
        help="ecrit le rapport dans ce fichier",
    )
    add_lang(parser)
    parser.set_defaults(handler=run)


# ---------------------------------------------------------------------------
# Resolution DNS best-effort via socket. Fail closed : liste vide si echec.
# ---------------------------------------------------------------------------


def _resolve_addresses(domain: str) -> list[str]:
    """Resout les adresses A/AAAA de `domain` ; liste vide si impossible.

    Utilise socket.getaddrinfo pour couvrir IPv4 et IPv6 sans dependance
    externe. Toute exception reseau (socket.gaierror, OSError) retombe sur
    une liste vide : l'appelant decide quoi faire d'un domaine qui ne
    resout pas.
    """
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        return []
    seen: dict[str, None] = {}
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if not sockaddr:
            continue
        addr = sockaddr[0]
        if not isinstance(addr, str):
            continue
        # getaddrinfo peut rendre une zone id ('fe80::1%eth0') : conserve
        # seulement la partie adresse pour alimenter le contexte scanner.
        if family == socket.AF_INET6 and "%" in addr:
            addr = addr.split("%", 1)[0]
        seen.setdefault(addr, None)
    return list(seen.keys())


# ---------------------------------------------------------------------------
# Mise en forme texte du resultat v2
# ---------------------------------------------------------------------------


def _format_text(result: dict[str, Any], stealth: str) -> str:
    """Rapport texte lisible : budget, severites, familles, findings non INFO."""
    findings = list(result.get("findings") or [])
    per_family = dict(result.get("per_family") or {})
    score_impact = int(result.get("score_impact") or 0)
    budget = dict(result.get("budget") or {})

    severity_counts: dict[str, int] = {sev: 0 for sev in _SEVERITY_ORDER}
    for finding in findings:
        sev = str(finding.get("severity") or "INFO").upper()
        if sev not in severity_counts:
            severity_counts[sev] = 0
        severity_counts[sev] += 1

    lines: list[str] = []
    lines.append(f"Audit v2 - plafond de furtivite : {stealth}")
    lines.append(
        "Modules actifs : "
        f"{budget.get('active_modules', 0)} "
        f"(paquets estimes : {budget.get('total_packets', 0)}, "
        f"duree estimee : {budget.get('total_ms', 0)} ms)"
    )
    resolved = budget.get("resolved_callables")
    if resolved is not None:
        lines.append(f"Callables resolus : {resolved}")
    skipped = list(budget.get("skipped_import") or [])
    if skipped:
        lines.append(f"Imports ignores : {', '.join(skipped)}")

    lines.append("")
    lines.append(f"Total findings : {len(findings)}")
    for sev in _SEVERITY_ORDER:
        lines.append(f"  {sev:<9}: {severity_counts.get(sev, 0)}")

    if per_family:
        lines.append("")
        lines.append("Par famille :")
        for family in sorted(per_family):
            lines.append(f"  {family:<12}: {per_family[family]}")

    non_info = [f for f in findings if str(f.get("severity") or "INFO").upper() != "INFO"]
    if non_info:
        lines.append("")
        lines.append("Findings notables :")
        # Tri du plus grave au plus faible ; ordre stable pour les ex aequo.
        order_index = {sev: idx for idx, sev in enumerate(_SEVERITY_ORDER)}
        non_info.sort(
            key=lambda f: order_index.get(str(f.get("severity") or "INFO").upper(), len(_SEVERITY_ORDER))
        )
        for finding in non_info:
            sev = str(finding.get("severity") or "INFO").upper()
            module_id = str(finding.get("module_id") or "")
            finding_id = str(finding.get("finding_id") or "")
            title = str(finding.get("title") or "")
            lines.append(f"[{sev}] {module_id}/{finding_id}: {title}")

    lines.append("")
    lines.append(f"Note deltas v2 : {score_impact} points")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Point d'entree de la sous-commande
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> int:
    """Execute `domainrecon scan-v2 <domaine>` et renvoie le code de sortie."""
    # Imports lourds en interne : --help reste rapide (voir cli/__init__.py).
    from ..engine.bridge import STEALTH_FROM_STRING, run_v2_dag
    from ..engine.scheduler import DEFAULT_REGISTRY, DAGScheduler, ModuleRegistry, estimate_budget
    from ..scanner.registry import ScanContext as ScannerScanContext

    stealth_label = str(args.stealth).upper()
    stealth_int = _STEALTH_INT.get(stealth_label, 2)
    if stealth_int >= 3 and not args.authorized:
        info("Les niveaux F3+ exigent --authorized")
        return 2

    stealth_level = STEALTH_FROM_STRING(stealth_label)

    # Resolution du domaine : fail closed, erreur usage si rien ne resout.
    try:
        addresses = _resolve_addresses(args.domain)
    except Exception as exc:  # defense en profondeur : _resolve_addresses ne leve pas
        info(f"[!] {type(exc).__name__}: {exc}")
        return 2
    if not addresses:
        info(f"[!] Domaine {args.domain} introuvable (resolution DNS vide).")
        return 2

    scanner_ctx = ScannerScanContext(
        domain=args.domain,
        apex=args.domain,
        site=args.domain,
        addresses=list(addresses),
    )

    module_filter: tuple[str, ...] | None = None
    if args.modules:
        selected = parse_modules(args.modules)
        module_filter = tuple(selected) if selected else None

    # --- Dry run : estimation sans toucher au reseau --------------------
    if args.dry_run:
        try:
            registry: ModuleRegistry = DEFAULT_REGISTRY
            if module_filter is not None:
                allowed = set(module_filter)
                filtered = ModuleRegistry()
                for spec in DEFAULT_REGISTRY.all_specs():
                    if spec.module_id in allowed:
                        filtered.register(spec)
                registry = filtered
            # DAGScheduler accepte un dict de callables vide : estimate_budget
            # n'appelle que gated_subset(ceiling) sur ses specs.
            scheduler = DAGScheduler(
                registry, _build_dry_engine_ctx(args.domain, addresses, stealth_level, args.seed), {}
            )
            budget = estimate_budget(scheduler, stealth_level)
        except Exception as exc:
            print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            payload = {
                "stealth_ceiling": stealth_label,
                "seed": args.seed,
                "domain": args.domain,
                "dry_run": True,
                "budget": dict(budget),
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        else:
            lines = [
                f"Budget estime - plafond {stealth_label} (dry-run, aucune requete envoyee)",
                f"Modules actifs   : {budget.get('active_modules', 0)}",
                f"Paquets estimes  : {budget.get('total_packets', 0)}",
                f"Duree estimee ms : {budget.get('total_ms', 0)}",
            ]
            content = "\n".join(lines) + "\n"
        try:
            write_output(content.encode("utf-8"), args.output, args.format)
        except CliError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return exc.code
        return 0

    # --- Execution reelle du DAG v2 ------------------------------------
    try:
        result = asyncio.run(
            run_v2_dag(
                scanner_ctx,
                stealth_level,
                seed=args.seed,
                lang=args.lang,
                module_filter=module_filter,
            )
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        content = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    else:
        content = _format_text(result, stealth_label)

    try:
        write_output(content.encode("utf-8"), args.output, args.format)
    except CliError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return exc.code
    return 0


# ---------------------------------------------------------------------------
# Contexte moteur minimal pour le dry-run (pas d'IO : calibre_baseline evite)
# ---------------------------------------------------------------------------


def _build_dry_engine_ctx(domain: str, addresses: list[str], stealth_level: Any, seed: int) -> Any:
    """Contexte moteur statique pour l'estimation : pas d'await, pas d'IO."""
    from ..engine.scheduler import ScanContext as EngineScanContext

    a_records = [ip for ip in addresses if ":" not in ip]
    aaaa_records = [ip for ip in addresses if ":" in ip]
    return EngineScanContext(
        target_domain=domain,
        stealth_ceiling=stealth_level,
        target_ips=list(addresses),
        resolved={"A": a_records, "AAAA": aaaa_records},
        seed=seed,
    )
