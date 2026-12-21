from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .helpers import _KEY_NAMES, _PLACEHOLDER, is_local_host, key_weakness, mask_secret, password_weakness
from .install import Install
from .php_parser import Dyn, _php_str, _php_truthy
from .rules import finding
from .wpconfig import WpConfig

def _ev(cfg: WpConfig, name: str) -> str:
    d = cfg.defines.get(name)
    if not d:
        return name + " not defined"
    return "define( '" + name + "', " + d.raw + " )"

def _in_webroot(inst: Install, p: Path) -> bool:
    try:
        rp = p.resolve()
        rr = inst.root.resolve()
    except OSError:
        return False
    return rr == rp or rr in rp.parents

def _flag(ff: List[Dict[str, Any]], cfg: WpConfig, fn: str, rid: str, name: str) -> None:
    """Emit rid when constant `name` is a literal truthy value."""
    if cfg.is_true(name):
        ff.append(finding(rid, fn, cfg.line(name), _ev(cfg, name)))

def check_debug(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    dbg = cfg.is_true("WP_DEBUG")
    if dbg:
        ff.append(finding("WPC-001", fn, cfg.line("WP_DEBUG"), _ev(cfg, "WP_DEBUG")))
        disp = cfg.is_true("WP_DEBUG_DISPLAY")
        if disp is None and not cfg.is_dyn("WP_DEBUG_DISPLAY"):
            ff.append(finding("WPC-002", fn, cfg.line("WP_DEBUG"),
                              "WP_DEBUG_DISPLAY not defined — defaults to true while WP_DEBUG is on"))
        elif disp:
            ff.append(finding("WPC-002", fn, cfg.line("WP_DEBUG_DISPLAY"), _ev(cfg, "WP_DEBUG_DISPLAY")))
        log = cfg.get("WP_DEBUG_LOG")
        if isinstance(log, str) and log not in ("", "0", "1"):
            lp = Path(log)
            if not lp.is_absolute():
                lp = inst.root / log
            if _in_webroot(inst, lp) or log.startswith(str(inst.root)):
                ff.append(finding("WPC-004", fn, cfg.line("WP_DEBUG_LOG"), "log path " + log))
        elif log is True or log in ("1", 1):
            ff.append(finding("WPC-003", fn, cfg.line("WP_DEBUG_LOG"),
                              "WP_DEBUG_LOG = true → " + inst.rel(inst.content / "debug.log")))
    elif dbg is False or not cfg.has("WP_DEBUG"):
        ff.append(finding("WPC-009", fn, cfg.line("WP_DEBUG"),
                          _ev(cfg, "WP_DEBUG") if cfg.has("WP_DEBUG") else "WP_DEBUG not defined (default false)"))
    _flag(ff, cfg, fn, "WPC-005", "SCRIPT_DEBUG")
    _flag(ff, cfg, fn, "WPC-006", "SAVEQUERIES")
    for name, val, ln in cfg.ini_sets:
        if name.strip().lower() in ("display_errors", "display_startup_errors"):
            v = _php_str(val).strip().lower() if not isinstance(val, Dyn) else "dyn"
            if v in ("1", "on", "true", "yes", "stdout", "stderr"):
                ff.append(finding("WPC-007", fn, ln, "ini_set( '" + name + "', " + repr(val) + " )"))
    env = cfg.get("WP_ENVIRONMENT_TYPE")
    if isinstance(env, str) and env.lower() in ("development", "local"):
        ff.append(finding("WPC-008", fn, cfg.line("WP_ENVIRONMENT_TYPE"), _ev(cfg, "WP_ENVIRONMENT_TYPE")))
    return ff

def check_admin(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    mods = cfg.is_true("DISALLOW_FILE_MODS")
    edit = cfg.is_true("DISALLOW_FILE_EDIT")
    if mods:
        ff.append(finding("WPC-011", fn, cfg.line("DISALLOW_FILE_MODS"), _ev(cfg, "DISALLOW_FILE_MODS")))
    if edit or mods:
        ff.append(finding("WPC-022", fn, cfg.line("DISALLOW_FILE_EDIT") or cfg.line("DISALLOW_FILE_MODS"),
                          _ev(cfg, "DISALLOW_FILE_EDIT" if edit else "DISALLOW_FILE_MODS")))
    elif not cfg.is_dyn("DISALLOW_FILE_EDIT"):
        ff.append(finding("WPC-010", fn, cfg.line("DISALLOW_FILE_EDIT"), _ev(cfg, "DISALLOW_FILE_EDIT")))
    _flag(ff, cfg, fn, "WPC-012", "ALLOW_UNFILTERED_UPLOADS")
    _flag(ff, cfg, fn, "WPC-013", "WP_ALLOW_REPAIR")
    ssl = cfg.is_true("FORCE_SSL_ADMIN")
    if ssl:
        ff.append(finding("WPC-023", fn, cfg.line("FORCE_SSL_ADMIN"), _ev(cfg, "FORCE_SSL_ADMIN")))
    elif not cfg.is_dyn("FORCE_SSL_ADMIN"):
        home = str(cfg.get("WP_HOME", "") or cfg.get("WP_SITEURL", "") or "")
        sev = "low" if home.startswith("https://") else None
        ff.append(finding("WPC-014", fn, cfg.line("FORCE_SSL_ADMIN"),
                          _ev(cfg, "FORCE_SSL_ADMIN") + (" (site URL is https://, lowered)" if sev else ""),
                          severity=sev))
    if cfg.has("FORCE_SSL_LOGIN") and not ssl:
        ff.append(finding("WPC-014", fn, cfg.line("FORCE_SSL_LOGIN"),
                          "FORCE_SSL_LOGIN is deprecated since WP 4.0 — use FORCE_SSL_ADMIN", severity="low"))
    if not cfg.is_true("DISALLOW_UNFILTERED_HTML") and not cfg.is_dyn("DISALLOW_UNFILTERED_HTML"):
        ff.append(finding("WPC-015", fn, cfg.line("DISALLOW_UNFILTERED_HTML"), _ev(cfg, "DISALLOW_UNFILTERED_HTML")))
    cs = cfg.get("CONCATENATE_SCRIPTS")
    if not cfg.has("CONCATENATE_SCRIPTS") or (not isinstance(cs, Dyn) and _php_truthy(cs)):
        ff.append(finding("WPC-016", fn, cfg.line("CONCATENATE_SCRIPTS"), _ev(cfg, "CONCATENATE_SCRIPTS")))
    _flag(ff, cfg, fn, "WPC-017", "RELOCATE")
    if cfg.has("WP_HTTP_BLOCK_EXTERNAL"):
        ff.append(finding("WPC-018", fn, cfg.line("WP_HTTP_BLOCK_EXTERNAL"), _ev(cfg, "WP_HTTP_BLOCK_EXTERNAL")))
        hosts = cfg.get("WP_ACCESSIBLE_HOSTS")
        if isinstance(hosts, str) and any(h.strip() == "*" for h in hosts.split(",")):
            ff.append(finding("WPC-019", fn, cfg.line("WP_ACCESSIBLE_HOSTS"), _ev(cfg, "WP_ACCESSIBLE_HOSTS")))
    return ff

def check_keys(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    values: Dict[str, str] = {}
    bad = False
    for k in _KEY_NAMES:
        if not cfg.has(k):
            ff.append(finding("WPC-030", fn, 0, k + " not defined")); bad = True; continue
        v = cfg.get(k)
        if isinstance(v, Dyn):
            ff.append(finding("WPC-035", fn, cfg.line(k), k + " = " + str(v)[:60])); continue
        v = _php_str(v)
        if v.strip().lower() == _PLACEHOLDER or _PLACEHOLDER in v.lower():
            ff.append(finding("WPC-031", fn, cfg.line(k), k + " = '" + _PLACEHOLDER + "'")); bad = True; continue
        why = key_weakness(v)
        if why:
            ff.append(finding("WPC-032", fn, cfg.line(k), k + ": " + why + " — " + mask_secret(v))); bad = True
        values[k] = v
    inv: Dict[str, List[str]] = {}
    for k, v in values.items():
        inv.setdefault(v, []).append(k)
    for v, ks in inv.items():
        if len(ks) > 1:
            ff.append(finding("WPC-033", fn, cfg.line(ks[1]), " = ".join(ks) + " share one value")); bad = True
    if not bad and len(values) == len(_KEY_NAMES):
        ff.append(finding("WPC-034", fn, cfg.line("AUTH_KEY"), "8/8 keys, unique, high entropy"))
    return ff

_PLACEHOLDER_DB = {"database_name_here", "username_here", "password_here", "yourdbname", "yourusername",
                   "yourpasswordhere"}

def _client_flags(cfg: WpConfig) -> Tuple[Optional[int], str]:
    v = cfg.get("MYSQL_CLIENT_FLAGS")
    d = cfg.defines.get("MYSQL_CLIENT_FLAGS")
    raw = d.raw if d else ""
    if isinstance(v, int) and not isinstance(v, bool):
        return v, raw
    return None, raw

def check_database(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    user = cfg.get("DB_USER")
    pw = cfg.get("DB_PASSWORD")
    name = cfg.get("DB_NAME")
    host = cfg.get("DB_HOST")
    placeholders = [k for k, v in (("DB_NAME", name), ("DB_USER", user), ("DB_PASSWORD", pw))
                    if isinstance(v, str) and v.lower() in _PLACEHOLDER_DB]
    if placeholders:
        ff.append(finding("WPC-049", fn, cfg.line(placeholders[0]), ", ".join(placeholders) + " hold sample values"))
    if cfg.has("DB_PASSWORD"):
        if isinstance(pw, Dyn):
            ff.append(finding("WPC-051", fn, cfg.line("DB_PASSWORD"), "DB_PASSWORD = " + str(pw)[:80]))
        else:
            pws = _php_str(pw)
            if pws == "":
                ff.append(finding("WPC-041", fn, cfg.line("DB_PASSWORD"), "DB_PASSWORD = ''"))
            else:
                ff.append(finding("WPC-040", fn, cfg.line("DB_PASSWORD"), "DB_PASSWORD = " + mask_secret(pws)))
                why = password_weakness(pws, user if isinstance(user, str) else "")
                if why and "DB_PASSWORD" not in placeholders:
                    ff.append(finding("WPC-042", fn, cfg.line("DB_PASSWORD"), why + " — " + mask_secret(pws)))
    if isinstance(user, str) and user.lower() in ("root", "admin", "sa", "mysql", "administrator", "dbadmin"):
        ff.append(finding("WPC-043", fn, cfg.line("DB_USER"), "DB_USER = '" + user + "'"))
    if isinstance(host, str) and not is_local_host(host):
        flags, raw = _client_flags(cfg)
        raw_u = raw.upper()
        has_ssl = (flags is not None and flags & 2048) or "MYSQLI_CLIENT_SSL" in raw_u
        if not has_ssl:
            ff.append(finding("WPC-044", fn, cfg.line("DB_HOST"),
                              "DB_HOST = '" + host + "'" + (", MYSQL_CLIENT_FLAGS = " + raw if raw else
                                                            ", MYSQL_CLIENT_FLAGS not defined")))
    flags, raw = _client_flags(cfg)
    if "DONT_VERIFY" in raw.upper() or (flags is not None and flags & 64):
        ff.append(finding("WPC-045", fn, cfg.line("MYSQL_CLIENT_FLAGS"), "MYSQL_CLIENT_FLAGS = " + raw))
    tp = cfg.vars.get("table_prefix")
    if isinstance(tp, str):
        if tp == "wp_":
            ff.append(finding("WPC-046", fn, cfg.line("table_prefix"), "$table_prefix = 'wp_'"))
        elif not re.fullmatch(r"[A-Za-z0-9_]+", tp):
            ff.append(finding("WPC-047", fn, cfg.line("table_prefix"), "$table_prefix = '" + tp + "'"))
    elif "table_prefix" not in cfg.vars:
        ff.append(finding("WPC-047", fn, 0, "$table_prefix not assigned", severity="low",
                          title="$table_prefix not found in wp-config.php"))
    cs = cfg.get("DB_CHARSET")
    if isinstance(cs, str) and cs.lower() not in ("utf8mb4", ""):
        ff.append(finding("WPC-048", fn, cfg.line("DB_CHARSET"), "DB_CHARSET = '" + cs + "'"))
    ftp = [k for k in ("FTP_PASS", "FTP_PRIKEY", "FTP_PUBKEY") if cfg.has(k) and not cfg.is_dyn(k)
           and _php_str(cfg.get(k))]
    if ftp:
        ev = ", ".join(k + "=" + (mask_secret(_php_str(cfg.get(k))) if k == "FTP_PASS" else _php_str(cfg.get(k)))
                       for k in ftp)
        ff.append(finding("WPC-050", fn, cfg.line(ftp[0]), ev))
    return ff

def check_updates(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    cfg = inst.cfg
    fn = inst.cfg_file()
    if cfg is not None:
        if cfg.is_true("AUTOMATIC_UPDATER_DISABLED"):
            ff.append(finding("WPC-055", fn, cfg.line("AUTOMATIC_UPDATER_DISABLED"),
                              _ev(cfg, "AUTOMATIC_UPDATER_DISABLED")))
        auc = cfg.get("WP_AUTO_UPDATE_CORE")
        if cfg.has("WP_AUTO_UPDATE_CORE") and (auc is False or (isinstance(auc, str) and auc.lower() == "false")):
            ff.append(finding("WPC-056", fn, cfg.line("WP_AUTO_UPDATE_CORE"), _ev(cfg, "WP_AUTO_UPDATE_CORE")))
        elif not cfg.is_true("AUTOMATIC_UPDATER_DISABLED") and not cfg.is_true("DISALLOW_FILE_MODS"):
            ff.append(finding("WPC-059", fn, cfg.line("WP_AUTO_UPDATE_CORE"),
                              _ev(cfg, "WP_AUTO_UPDATE_CORE") if cfg.has("WP_AUTO_UPDATE_CORE")
                              else "default: minor releases auto-update"))
    if inst.version:
        ff.append(finding("WPC-057", "wp-includes/version.php", 0, "WordPress " + inst.version))
        st = version_status(inst.version)
        if st:
            ff.append(finding("WPC-058", "wp-includes/version.php", 0, "WordPress " + inst.version + " — " + st))
    return ff

# Offline knowledge of WordPress branches (as of 2026). Security backports target only the
# most recent branches; everything else is considered out of support.
_WP_LATEST_BRANCH = (6, 8)
_WP_SUPPORTED_MIN = (6, 6)

def _ver_tuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:3]) if nums else (0,)

def version_status(v: str) -> str:
    t = _ver_tuple(v)
    br = t[:2] if len(t) >= 2 else (t[0], 0)
    if "-" in v or "alpha" in v or "beta" in v or "RC" in v:
        return "pre-release build in use"
    if br < (4, 7):
        return "branch " + str(br[0]) + "." + str(br[1]) + " is long end-of-life (no security updates)"
    if br < _WP_SUPPORTED_MIN:
        return ("branch " + str(br[0]) + "." + str(br[1]) + " older than currently supported " +
                str(_WP_SUPPORTED_MIN[0]) + "." + str(_WP_SUPPORTED_MIN[1]) + "+")
    return ""

def check_cookies(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    cd = cfg.get("COOKIE_DOMAIN")
    if isinstance(cd, str) and cd:
        host = str(cfg.get("WP_HOME", "") or cfg.get("WP_SITEURL", "") or "")
        host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0].lower()
        wild = cd.startswith(".") or "*" in cd or (host and host != cd.lower() and host.endswith("." + cd.lower()))
        if wild:
            ff.append(finding("WPC-060", fn, cfg.line("COOKIE_DOMAIN"), _ev(cfg, "COOKIE_DOMAIN")))
    for k in ("WP_HOME", "WP_SITEURL"):
        v = cfg.get(k)
        if isinstance(v, str) and v.lower().startswith("http://") and not re.match(r"http://(localhost|127\.)", v):
            ff.append(finding("WPC-061", fn, cfg.line(k), _ev(cfg, k)))
    return ff

def check_fs(inst: Install, ww_dirs: List[str]) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    fsm = cfg.get("FS_METHOD")
    if isinstance(fsm, str) and fsm.lower() == "direct":
        if ww_dirs:
            ff.append(finding("WPC-125", fn, cfg.line("FS_METHOD"),
                              "FS_METHOD 'direct' + " + str(len(ww_dirs)) + " world-writable dir(s) e.g. " + ww_dirs[0]))
        else:
            ff.append(finding("WPC-126", fn, cfg.line("FS_METHOD"), _ev(cfg, "FS_METHOD")))
    for k in ("FS_CHMOD_FILE", "FS_CHMOD_DIR"):
        v = cfg.get(k)
        d = cfg.defines.get(k)
        if d is None:
            continue
        mode = v if isinstance(v, int) and not isinstance(v, bool) else None
        if mode is None:
            m = re.search(r"\b0?([0-7]{3,4})\b", d.raw)
            mode = int(m.group(1), 8) if m else None
        if mode is not None and mode & 0o002:
            ff.append(finding("WPC-127", fn, d.line, k + " = " + oct(mode).replace("0o", "0")))
    return ff

def check_meta(inst: Install) -> List[Dict[str, Any]]:
    cfg = inst.cfg
    assert cfg is not None
    ff: List[Dict[str, Any]] = []
    fn = inst.cfg_file()
    hard = {"DISALLOW_FILE_EDIT", "DISALLOW_FILE_MODS", "FORCE_SSL_ADMIN", "WP_DEBUG", "WP_DEBUG_DISPLAY",
            "WP_DEBUG_LOG", "AUTOMATIC_UPDATER_DISABLED", "WP_AUTO_UPDATE_CORE", "DISALLOW_UNFILTERED_HTML",
            "CONCATENATE_SCRIPTS", "DB_PASSWORD", "DB_HOST", "DB_USER", "DB_NAME", "COOKIE_DOMAIN",
            "WP_ALLOW_REPAIR", "ALLOW_UNFILTERED_UPLOADS"} | set(_KEY_NAMES)
    for d in cfg.all_defines:
        if d.after_settings and d.name in hard:
            ff.append(finding("WPC-141", fn, d.line, d.name + " defined after wp-settings.php (line " +
                              str(cfg.settings_line) + ")"))
    counts: Dict[str, List[int]] = {}
    for d in cfg.all_defines:
        if not d.conditional:
            counts.setdefault(d.name, []).append(d.line)
    for nm, lines in counts.items():
        if len(lines) > 1:
            ff.append(finding("WPC-142", fn, lines[1], nm + " defined on lines " + ", ".join(str(x) for x in lines)))
    for msg, ln in cfg.problems[:3]:
        ff.append(finding("WPC-143", fn, ln, msg))
    for raw, ln in cfg.includes[:5]:
        ff.append(finding("WPC-146", fn, ln, raw[:120]))
    return ff
