from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .checks_config import check_admin, check_cookies, check_database, check_debug, check_fs, check_keys, check_meta, check_updates
from .checks_inventory import check_inventory, check_perms, world_writable_dirs
from .checks_webroot import check_backups, check_content, check_htaccess, check_webroot
from .helpers import mask_secret, read_text
from .identity import __version__
from .install import Install
from .php_parser import Dyn, _php_str
from .rules import finding
from .scoring import _safe_run, compute_score, dedupe, sort_findings
from .severity import _SEV_RANK, sev_at_least
from .ui import stamp
from .wpconfig import WpConfig, parse_wp_config

def install_summary(inst: Install) -> Dict[str, Any]:
    cfg = inst.cfg
    s: Dict[str, Any] = {"role": "WordPress " + (inst.version or "?")}
    s["abspath"] = str(inst.root)
    s["wp-config"] = (str(inst.config_path) + (" (outside webroot)" if inst.config_outside else "")) \
        if inst.config_path else "not found"
    if cfg is not None:
        s["defines"] = len(cfg.defines)
        s["DB_HOST"] = str(cfg.get("DB_HOST", "-"))
        s["DB_NAME"] = str(cfg.get("DB_NAME", "-"))
        s["DB_USER"] = str(cfg.get("DB_USER", "-"))
        pw = cfg.get("DB_PASSWORD")
        s["DB_PASSWORD"] = ("inline " + mask_secret(_php_str(pw))) if cfg.has("DB_PASSWORD") and not isinstance(pw, Dyn) \
            else (str(pw) if cfg.has("DB_PASSWORD") else "-")
        tp = cfg.vars.get("table_prefix")
        s["table_prefix"] = str(tp) if tp is not None else "-"
        s["WP_DEBUG"] = _show_val(cfg, "WP_DEBUG", "false (default)")
        s["FILE_EDIT"] = "disabled" if (cfg.is_true("DISALLOW_FILE_EDIT") or cfg.is_true("DISALLOW_FILE_MODS")) \
            else "enabled (default)"
        s["FORCE_SSL_ADMIN"] = _show_val(cfg, "FORCE_SSL_ADMIN", "false (default)")
        s["auto-updates"] = "disabled" if cfg.is_true("AUTOMATIC_UPDATER_DISABLED") else \
            _show_val(cfg, "WP_AUTO_UPDATE_CORE", "minor (default)")
    s["content dir"] = inst.rel(inst.content)
    s["files scanned"] = str(len(inst.tree)) + (" (truncated)" if inst.truncated else "")
    return s

def _show_val(cfg: WpConfig, name: str, default: str) -> str:
    if not cfg.has(name):
        return default
    v = cfg.get(name)
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)

def audit_install(inst: Install, config_only: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    if not inst.tree and not config_only:
        inst.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in inst.read_errors:
        ff.append(finding("WPC-145", file=disp, evidence=e))
    ww = world_writable_dirs(inst)
    if inst.cfg is not None:
        for fn in (check_debug, check_admin, check_database, check_cookies, check_meta):
            _safe_run(ff, (lambda f=fn: f(inst)), inst.display)
        _safe_run(ff, lambda: check_keys(inst), inst.display)
        _safe_run(ff, lambda: check_fs(inst, ww), inst.display)
    _safe_run(ff, lambda: check_updates(inst), inst.display)
    for fn in (() if config_only else (check_webroot, check_htaccess, check_content, check_backups, check_inventory)):
        _safe_run(ff, (lambda f=fn: f(inst)), inst.display)
    _safe_run(ff, lambda: check_perms(inst, ww), inst.display)
    summary = install_summary(inst)
    ff.append(finding("WPC-140", file=inst.cfg_file(),
                      evidence=summary["role"] + ", " + str(summary.get("defines", 0)) + " constants, " +
                      summary["files scanned"] + " paths"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": inst.display, "path": str(inst.root), "kind": "wordpress", "role": summary["role"],
        "summary": summary, "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_config_only(path: Path) -> Dict[str, Any]:
    """Audit a lone wp-config.php (no webroot, uploads or inventory context)."""
    inst = Install(path.parent, str(path))
    inst.config_path = path
    txt, e = read_text(path)
    if txt is None:
        inst.read_errors.append((path.name, e))
    else:
        inst.cfg = parse_wp_config(txt, path)
    rep = audit_install(inst, config_only=True)
    rep.update({"path": str(path), "kind": "wp-config", "role": "wp-config.php only"})
    rep["summary"]["role"] = "wp-config.php only"
    return rep

def audit_targets(roots: List[Path], configs: Optional[List[Path]] = None) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for r in roots:
        reports.append(audit_install(Install(r, str(r)).load()))
    for c in configs or []:
        reports.append(audit_config_only(c))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OWpConfX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "reports": reports, "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
