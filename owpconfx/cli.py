from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from .audit import audit_targets, filter_min, worst_severity
from .colours import set_no_color
from .config_store import CONFIG
from .demo import run_demo
from .identity import __edition__, __website__
from .install import discover
from .render import render_result
from .report import EXPORTERS, _md_esc
from .rules import RULES
from .salts_templates import HARDENED_TEMPLATES, explain_rule, generate_salts, template_text
from .severity import SEVERITIES, sev_at_least

_EPILOG = """examples:
  OWpConfX /var/www/html                                 audit one WordPress root
  OWpConfX --config /etc/wordpress/wp-config.php         audit a single wp-config.php
  OWpConfX --discover /var/www                           find & audit every install below /var/www
  OWpConfX /var/www/html --sarif -o owpconfx.sarif --min-severity medium --fail-on high
  OWpConfX --list-rules --format md
  OWpConfX --explain WPC-010
  OWpConfX --template wp-config > wp-config.php
  OWpConfX --salts                                       print 8 fresh keys & salts
  OWpConfX --demo                                        self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OWpConfX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OWpConfX — offline, read-only WordPress installation configuration auditor")
    parser.add_argument("roots", nargs="*", metavar="WP_ROOT", help="WordPress root directory (ABSPATH)")
    parser.add_argument("-c", "--config", metavar="FILE", action="append",
                        help="audit a single wp-config.php without webroot context (repeatable)")
    parser.add_argument("--discover", metavar="DIR", action="append",
                        help="find WordPress installs below DIR and audit them (repeatable)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / directory permission checks")
    parser.add_argument("--no-inventory", action="store_true", help="skip plugin / theme inventory")
    parser.add_argument("--max-depth", type=int, help="discovery depth (default from settings)")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. WPC-010)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened template")
    parser.add_argument("--salts", action="store_true", help="print 8 freshly generated keys & salts")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OWpConfX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_inventory:
        CONFIG["inventory"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    if args.max_depth:
        CONFIG["max_depth"] = max(1, args.max_depth)
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.salts:
        return _emit(generate_salts(), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    roots: List[Path] = []
    configs: List[Path] = []
    for r in args.roots or []:
        p = Path(r).expanduser()
        if p.is_file() and p.name.startswith("wp-config"):
            configs.append(p); continue
        if not p.is_dir():
            print(f"[ERROR] not a directory: {r}", file=sys.stderr)
            return 1
        roots.append(p)
    for c in args.config or []:
        p = Path(c).expanduser()
        if p.is_dir():
            p = p / "wp-config.php"
        if not p.is_file():
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        configs.append(p)
    for d in args.discover or []:
        base = Path(d).expanduser()
        if not base.is_dir():
            print(f"[ERROR] not a directory: {d}", file=sys.stderr)
            return 1
        found = discover(base)
        if not found:
            print(f"[!] no WordPress installs discovered under {base}", file=sys.stderr)
        known = {str(x.resolve()) for x in roots}
        roots += [x for x in found if str(x.resolve()) not in known]
    if not roots and not configs:
        if args.discover:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(roots, configs)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
