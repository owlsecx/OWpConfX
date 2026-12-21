from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_targets, filter_min
from .colours import C, color
from .config_store import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import run_demo
from .helpers import _KEY_NAMES, mask_secret, read_text
from .identity import __author__, __edition__, __license__, __website__
from .install import discover, is_wp_root
from .output import _safe_name, offer_clipboard, offer_export, offer_save
from .php_parser import Dyn, _php_str
from .render import render_findings, render_result
from .rules import RULES
from .salts_templates import HARDENED_TEMPLATES, explain_rule, generate_salts, template_text
from .severity import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, sev_label
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn
from .wpconfig import parse_wp_config

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not p.exists():
        err("Not found: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    _LAST["result"] = res
    min_sev = CONFIG.get("min_severity", "info")
    render_result(filter_min(res, min_sev), verbose=True)
    offer_export(res, label)

def _run_and_show(roots: List[Path], configs: List[Path], label: str) -> None:
    res = spinner_run(lambda: audit_targets(roots, configs), "auditing")
    if not res["reports"]:
        warn("Nothing to audit.")
        return
    _show_result(res, label)

def module_audit_install() -> None:
    print_header("Audit WordPress Installation")
    hint("Give the WordPress root (ABSPATH — the directory containing wp-load.php / wp-includes).")
    p = _ask_path("WordPress root", must_dir=True)
    if not p:
        return
    if not is_wp_root(p):
        warn("No wp-includes/version.php, wp-settings.php or wp-load.php found — auditing anyway.")
    _run_and_show([p], [], _safe_name(str(p)))

def module_audit_config() -> None:
    print_header("Audit a wp-config.php File")
    hint("Configuration-only audit: no webroot, uploads or inventory checks.")
    p = _ask_path("Path to wp-config.php")
    if not p:
        return
    if p.is_dir():
        p = p / "wp-config.php"
        if not p.is_file():
            err("No wp-config.php in that directory.")
            return
    _run_and_show([], [p], "wp-config")

def module_discover() -> None:
    print_header("Discover & Audit Installs")
    base = _ask_path("Base directory to search (e.g. /var/www)", must_dir=True)
    if not base:
        return
    found = spinner_run(lambda: discover(base), "discovering")
    if not found:
        warn("No WordPress installations found under " + str(base))
        return
    ok(str(len(found)) + " installation(s) found:")
    for f in found:
        print("  │ " + color(str(f), C.CYAN))
    if not confirm("Audit all of them?", True):
        return
    _run_and_show(found, [], _safe_name(str(base)))

def module_view_config() -> None:
    print_header("wp-config.php Constant Viewer")
    hint("Shows what the safe tokenizer extracted — PHP is never executed. Secrets are masked.")
    p = _ask_path("Path to wp-config.php")
    if not p:
        return
    if p.is_dir():
        p = p / "wp-config.php"
    txt, e = read_text(p)
    if txt is None:
        err(e)
        return
    cfg = parse_wp_config(txt, p)
    rows = []
    secret_names = set(_KEY_NAMES) | {"DB_PASSWORD", "FTP_PASS", "WP_CACHE_KEY_SALT"}
    for d in cfg.all_defines:
        v = d.value
        if isinstance(v, Dyn):
            vs = color("runtime: " + str(v)[:40], C.MAGENTA)
        elif d.name in secret_names:
            vs = color(mask_secret(_php_str(v)), C.ORANGE)
        elif isinstance(v, bool):
            vs = color("true" if v else "false", C.GREEN if v else C.DIM)
        else:
            vs = str(v)[:46]
        flags = []
        if d.after_settings:
            flags.append(color("after wp-settings", C.RED))
        if d.conditional:
            flags.append("conditional")
        if cfg.defines.get(d.name) is not d and not d.after_settings:
            flags.append(color("ignored dup", C.ORANGE))
        rows.append([str(d.line), d.name, vs, ", ".join(flags)])
    table(["Line", "Constant", "Value", "Notes"], rows, max_col=48)
    print()
    for k, v in cfg.vars.items():
        info("$" + k + " = " + (str(v) if isinstance(v, Dyn) else repr(v))[:60] + "  (line " +
             str(cfg.var_lines.get(k, 0)) + ")")
    for raw, ln in cfg.includes:
        info("include line " + str(ln) + ": " + raw[:70])
    for msg, ln in cfg.problems:
        warn("parse: " + msg + " (line " + str(ln) + ")")
    if cfg.settings_line:
        info("wp-settings.php loaded at line " + str(cfg.settings_line))

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Category View")
    keys = list(CATEGORIES)
    for i, k in enumerate(keys, 1):
        n = sum(1 for r in res["reports"] for f in r["findings"] if f["category"] == k)
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {CATEGORIES[k]:<36} {color(str(n), C.CYAN)}")
    ch = ask("Category number")
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice.")
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_salts() -> None:
    print_header("Key & Salt Generator")
    hint("Generated locally with Python's secrets module — nothing is fetched from the network.")
    text = generate_salts()
    print()
    print(color(text, C.GREEN))
    print()
    warn("Replacing keys logs out every user — do it in a maintenance window.")
    offer_save(text, "wp-salts.php")
    offer_clipboard(text)

def module_hardening_template() -> None:
    print_header("Hardened Templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): k + "  →  " + HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = keys[int(ch) - 1]
    fname = HARDENED_TEMPLATES[key][0]
    text = template_text(key)
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_rules() -> None:
    print_header("Rule Catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for rid in sorted(RULES):
        r = RULES[rid]
        rows.append([rid, color(r["severity"].upper(), _SEV_COLOR.get(r["severity"], C.WHITE)),
                     r["category"], r["title"], r["cwe"] or "-", r["mitre"] or "-"])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)

def module_explain() -> None:
    print_header("Explain Rule")
    rid = ask("Rule ID (e.g. WPC-010 or 10)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print()
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-Test Demo")
    hint("Builds a deliberately weak and a hardened WordPress tree in a temp dir, audits both, then deletes them.")
    rc = run_demo(verbose=True)
    if rc != 0:
        warn("Exit code would be " + str(rc))

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OWpConfX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ grade A+ ≥95 · A ≥85 · B ≥75 · C ≥60 · D ≥45 · E ≥30 · F; any critical caps at E")
    print()
    hint("Offline by design: files are only read — never modified, never executed, no network connections.")
    hint("Scope: WordPress install configuration only (wp-config.php, webroot, wp-content, permissions).")
    hint("php.ini → OPhpIni · web-server config → OHttpdX · live web scanning → OWeb.")
    hint("Secrets (DB/FTP passwords, keys & salts) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
