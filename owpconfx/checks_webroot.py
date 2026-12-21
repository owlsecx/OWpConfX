from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import CONFIG
from .helpers import fmt_mode, read_head, safe_stat
from .install import Install
from .rules import finding

_LEFTOVER_RE = re.compile(
    r"^(phpinfo|info|pi|test|php_?info|i|adminer(-[\d.]+)?(-en|-mysql)?|searchreplacedb2|"
    r"search-replace-db|srdb|installer|installer-backup|wso|shell|c99|r57|filemanager|"
    r"phpmyadmin|pma|dump|db|mysql|sql|backup|bigdump|wp-cli)\.php$", re.I)
_VCS_DIRS = (".git", ".svn", ".hg", ".bzr", "CVS")
_CFG_BACKUP_RE = re.compile(
    r"^\.?wp-config(\.php)?(\.(bak|backup|old|orig|original|save|sav|swp|swo|tmp|txt|dist|copy|1|2|\d{8}|zip|gz)|~|-backup|-old|_old|_bak|\.php_)+$"
    r"|^\.wp-config\.php\.sw[a-p]$|^wp-config\.php\.\w*bak\w*$|^#wp-config\.php#$|^wp-config( - )?copy\.php$", re.I)
_SQL_RE = re.compile(r"\.(sql|sql\.gz|sql\.bz2|sql\.zip|sql\.xz|mysql|dump|sqlite|db)$", re.I)
_ARCHIVE_RE = re.compile(r"\.(zip|tar|tar\.gz|tgz|tar\.bz2|tbz2|tar\.xz|7z|rar|wpress|daf|jpa)$", re.I)
_BACKUP_DIRS = ("updraft", "ai1wm-backups", "backups-dup-lite", "backups-dup-pro", "backwpup", "backup-db",
                "backups", "wpvivid_backup", "wp-snapshots", "backupbuddy_backups", "uploads/backwpup",
                "uploads/backup-guard", "uploads/wp-staging", "wpvividbackups")
_ERRLOG_RE = re.compile(r"^(error_log|php_errors?\.log|php-errors?\.log|errors?\.log)$", re.I)
_SUSPICIOUS_PHP = re.compile(
    r"\b(eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev|\$_(POST|GET|REQUEST|COOKIE))|"
    r"assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)|preg_replace\s*\(\s*['\"].*/e['\"]|"
    r"create_function\s*\(|gzinflate\s*\(\s*base64_decode|"
    r"(system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER))", re.I)

def _rel_list(inst: Install, paths: List[Path], n: int = 4) -> str:
    out = ", ".join(inst.rel(p) for p in paths[:n])
    if len(paths) > n:
        out += " (+" + str(len(paths) - n) + " more)"
    return out

def htaccess_text(inst: Install, d: Optional[Path] = None) -> str:
    p = (d or inst.root) / ".htaccess"
    return read_head(p, 262144) if p.is_file() else ""

def _strip_ht_comments(t: str) -> str:
    return "\n".join(ln for ln in t.splitlines() if not ln.strip().startswith("#"))

def xmlrpc_blocked(inst: Install) -> Tuple[bool, str]:
    ht = _strip_ht_comments(htaccess_text(inst))
    if re.search(r"<Files\s+[\"']?xmlrpc\.php[\"']?\s*>[^<]*(Require\s+all\s+denied|Deny\s+from\s+all|Order\s+deny)",
                 ht, re.I | re.S):
        return True, ".htaccess <Files xmlrpc.php>"
    if re.search(r"<FilesMatch[^>]*xmlrpc[^>]*>[^<]*(Require\s+all\s+denied|Deny\s+from\s+all)", ht, re.I | re.S):
        return True, ".htaccess <FilesMatch xmlrpc>"
    if re.search(r"RewriteRule\s+\^?/?xmlrpc\\?\.php\S*\s+\S+\s+\[[^\]]*(F|G|R=40[34])", ht, re.I):
        return True, ".htaccess RewriteRule xmlrpc.php [F]"
    for p in mu_plugin_files(inst):
        t = read_head(p)
        if re.search(r"xmlrpc_enabled['\"]\s*,\s*['\"]?__return_false", t) or \
                re.search(r"xmlrpc_methods['\"]\s*,\s*['\"]?__return_empty_array", t):
            return True, inst.rel(p)
    for d in ("disable-xml-rpc", "disable-xml-rpc-api", "manage-xml-rpc"):
        if (inst.content / "plugins" / d).is_dir():
            return True, "plugin " + d + " installed (activation not verifiable offline)"
    return False, ""

def rest_users_restricted(inst: Install) -> Tuple[bool, str]:
    ht = _strip_ht_comments(htaccess_text(inst))
    if re.search(r"wp-json/wp/v2/users|wp/v2/users|author=\\?d|\^author=", ht, re.I):
        return True, ".htaccess rule"
    for p in mu_plugin_files(inst) + [inst.content / "themes"]:
        if p.is_file():
            t = read_head(p)
            if re.search(r"rest_endpoints|wp/v2/users|rest_authentication_errors", t):
                return True, inst.rel(p)
    for d in ("disable-json-api", "stop-user-enumeration", "wordfence", "better-wp-security",
              "all-in-one-wp-security-and-firewall", "sucuri-scanner", "disable-wp-rest-api"):
        if (inst.content / "plugins" / d).is_dir():
            return True, "plugin " + d
    return False, ""

def mu_plugin_files(inst: Install) -> List[Path]:
    mu = inst.content / "mu-plugins"
    out: List[Path] = []
    if mu.is_dir():
        try:
            for p in sorted(mu.iterdir()):
                if p.is_file() and p.suffix.lower() == ".php":
                    out.append(p)
                elif p.is_dir():
                    for q in sorted(p.glob("*.php"))[:20]:
                        out.append(q)
        except OSError:
            pass
    return out

def check_webroot(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    r = inst.root
    if (r / "readme.html").is_file():
        ver = ""
        m = re.search(r"[Vv]ersion\s+([\d.]+)", read_head(r / "readme.html", 8192))
        if m:
            ver = " (discloses version " + m.group(1) + ")"
        ff.append(finding("WPC-070", "readme.html", 0, "readme.html present" + ver))
    if (r / "license.txt").is_file():
        ff.append(finding("WPC-071", "license.txt", 0, "license.txt present"))
    if (r / "wp-config-sample.php").is_file():
        ff.append(finding("WPC-077", "wp-config-sample.php", 0, "sample config present"))
    inst_php = r / "wp-admin" / "install.php"
    if inst.config_path is None and (inst_php.is_file() or (r / "wp-admin" / "setup-config.php").is_file()):
        ff.append(finding("WPC-073", "wp-admin/setup-config.php", 0, "no wp-config.php in ABSPATH or its parent"))
    elif inst_php.is_file():
        ff.append(finding("WPC-072", "wp-admin/install.php", 0, "installer present"))
    if (r / "xmlrpc.php").is_file():
        blocked, how = xmlrpc_blocked(inst)
        if blocked:
            ff.append(finding("WPC-088", "xmlrpc.php", 0, "blocked by " + how))
        else:
            ff.append(finding("WPC-074", "xmlrpc.php", 0, "xmlrpc.php present, no deny rule / filter found"))
    leftovers = []
    vcs = []
    errlogs = []
    for p, st in inst.tree:
        try:
            rel_parts = p.relative_to(r).parts
        except ValueError:
            continue
        if stat.S_ISDIR(st.st_mode):
            if p.name in _VCS_DIRS and len(rel_parts) <= 4:
                vcs.append(p)
            continue
        if len(rel_parts) == 1 and _LEFTOVER_RE.match(p.name):
            leftovers.append(p)
        if _ERRLOG_RE.match(p.name):
            errlogs.append(p)
    if leftovers:
        ff.append(finding("WPC-075", inst.rel(leftovers[0]), 0, _rel_list(inst, leftovers)))
    if vcs:
        ff.append(finding("WPC-076", inst.rel(vcs[0]), 0, _rel_list(inst, vcs)))
    if errlogs:
        ff.append(finding("WPC-080", inst.rel(errlogs[0]), 0, _rel_list(inst, errlogs)))
    if inst.config_path and inst.config_outside:
        ff.append(finding("WPC-079", inst.cfg_file(), 0, "wp-config.php is in " + str(inst.config_path.parent)))
    elif inst.config_path:
        ht = _strip_ht_comments(htaccess_text(inst))
        if not re.search(r"<Files(Match)?\s+[\"'~^]*[^>]*wp-config[^>]*>", ht, re.I):
            ff.append(finding("WPC-078", inst.cfg_file(), 0, "no <Files wp-config.php> deny rule in .htaccess"))
    return ff

def check_htaccess(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    raw = htaccess_text(inst)
    if not raw or "# BEGIN WordPress" not in raw:
        ff.append(finding("WPC-085", ".htaccess", 0,
                          ".htaccess missing" if not raw else "no '# BEGIN WordPress' marker"))
    for i, ln in enumerate(raw.splitlines(), 1):
        s = ln.strip()
        if s.startswith("#"):
            continue
        if re.match(r"Options\s+.*(\+Indexes|(^|\s)Indexes)", s, re.I) and "-Indexes" not in s:
            ff.append(finding("WPC-086", ".htaccess", i, s[:100]))
    ok_, how = rest_users_restricted(inst)
    if not ok_:
        ff.append(finding("WPC-087", ".htaccess", 0, "/wp-json/wp/v2/users and ?author=N not restricted"))
    return ff

def _uploads_dir(inst: Install) -> Path:
    if inst.cfg is not None:
        up = inst.cfg.get("UPLOADS")
        if isinstance(up, str) and up:
            p = inst.root / up
            if p.is_dir():
                return p
    return inst.content / "uploads"

def check_content(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    up = _uploads_dir(inst)
    if up.is_dir() and CONFIG.get("scan_uploads", True):
        php = []
        allowed_names = {"index.php"}
        for p, st in inst.files():
            try:
                p.relative_to(up)
            except ValueError:
                continue
            if re.search(r"\.(php\d?|phtml|phar|pht|phps|inc)$", p.name, re.I) or \
                    re.search(r"\.php\.", p.name, re.I):
                if p.name.lower() in allowed_names and p.stat().st_size < 200 and \
                        not re.search(r"\$_|eval|system|exec", read_head(p, 400)):
                    continue
                php.append(p)
        if php:
            sus = [p for p in php if _SUSPICIOUS_PHP.search(read_head(p, 131072))]
            ev = _rel_list(inst, sus or php)
            if sus:
                ev = str(len(sus)) + " with backdoor primitives: " + ev
            ff.append(finding("WPC-090", inst.rel((sus or php)[0]), 0, str(len(php)) + " PHP file(s): " + ev
                              if not sus else ev, severity="critical" if sus else None))
        has_index = any((up / n).is_file() for n in ("index.php", "index.html", "index.htm"))
        uht = _strip_ht_comments(htaccess_text(inst, up))
        root_ht = _strip_ht_comments(htaccess_text(inst))
        no_idx = bool(re.search(r"Options\s+[^\n]*-Indexes", uht + "\n" + root_ht, re.I))
        if not has_index and not no_idx:
            ff.append(finding("WPC-091", inst.rel(up), 0, "no index.php / index.html and no Options -Indexes"))
        denies_php = bool(re.search(r"<Files(Match)?[^>]*php[^>]*>[^<]*(Require\s+all\s+denied|Deny\s+from\s+all)",
                                    uht, re.I | re.S)) or bool(re.search(r"php_flag\s+engine\s+off", uht, re.I)) \
            or bool(re.search(r"RemoveHandler[^\n]*\.php|SetHandler\s+none|RemoveType[^\n]*\.php", uht, re.I))
        if not denies_php:
            ff.append(finding("WPC-092", inst.rel(up / ".htaccess"), 0,
                              "uploads/.htaccess missing" if not uht else "no PHP deny rule in uploads/.htaccess"))
        if not php and denies_php:
            ff.append(finding("WPC-098", inst.rel(up), 0, "no PHP, execution denied"))
    dl = inst.content / "debug.log"
    if dl.is_file():
        st = safe_stat(dl)
        size = st.st_size if st else 0
        ff.append(finding("WPC-093", inst.rel(dl), 0, "debug.log " + format(size, ",") + " bytes"))
        if st is not None and st.st_mode & stat.S_IROTH:
            ff.append(finding("WPC-094", inst.rel(dl), 0, "mode " + fmt_mode(st.st_mode)))
    mus = mu_plugin_files(inst)
    if mus:
        ff.append(finding("WPC-096", inst.rel(inst.content / "mu-plugins"), 0,
                          str(len(mus)) + ": " + ", ".join(p.name for p in mus[:8])))
    dropins = [n for n in ("advanced-cache.php", "object-cache.php", "db.php", "db-error.php", "install.php",
                           "maintenance.php", "sunrise.php", "blog-deleted.php", "blog-inactive.php",
                           "blog-suspended.php", "php-error.php", "fatal-error-handler.php")
               if (inst.content / n).is_file()]
    if dropins:
        ff.append(finding("WPC-097", inst.rel(inst.content), 0, ", ".join(dropins)))
    for p in mus + [inst.content / n for n in dropins]:
        t = read_head(p, 262144)
        m = _SUSPICIOUS_PHP.search(t)
        if m:
            ln = t.count("\n", 0, m.start()) + 1
            ff.append(finding("WPC-095", inst.rel(p), ln, m.group(0)[:80]))
    return ff

def check_backups(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    cfgb: List[Path] = []
    sql: List[Path] = []
    arch: List[Path] = []
    search_roots = [inst.root]
    if inst.config_outside:
        search_roots.append(inst.root.parent)
    for p, st in inst.files():
        nm = p.name
        if _CFG_BACKUP_RE.match(nm):
            cfgb.append(p); continue
        if _SQL_RE.search(nm) and not nm.lower().endswith(".db") or nm.lower().endswith((".sql", ".sql.gz")):
            if "/node_modules/" not in str(p):
                sql.append(p); continue
        if _ARCHIVE_RE.search(nm):
            arch.append(p)
    for p in cfgb:
        st = safe_stat(p)
        ff.append(finding("WPC-100", inst.rel(p), 0,
                          inst.rel(p) + (" mode " + fmt_mode(st.st_mode) if st else "")))
    if sql:
        ff.append(finding("WPC-101", inst.rel(sql[0]), 0, str(len(sql)) + " dump(s): " + _rel_list(inst, sql)))
    if arch:
        ff.append(finding("WPC-102", inst.rel(arch[0]), 0, str(len(arch)) + " archive(s): " + _rel_list(inst, arch)))
    for bd in _BACKUP_DIRS:
        d = inst.content / bd
        if not d.is_dir():
            continue
        try:
            items = [q for q in d.iterdir() if q.is_file()]
        except OSError:
            continue
        data = [q for q in items if _ARCHIVE_RE.search(q.name) or _SQL_RE.search(q.name) or q.suffix == ".gz"]
        if not data:
            continue
        ht = _strip_ht_comments(htaccess_text(inst, d))
        protected = bool(re.search(r"(Require\s+all\s+denied|Deny\s+from\s+all)", ht, re.I))
        if not protected:
            ff.append(finding("WPC-103", inst.rel(d), 0, str(len(data)) + " backup file(s), no deny-all .htaccess"))
    return ff
