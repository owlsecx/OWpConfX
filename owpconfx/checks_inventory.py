from __future__ import annotations

import re
import stat
from typing import Any, Dict, List

from .config_store import CONFIG
from .helpers import fmt_mode, read_head, safe_stat
from .install import Install
from .rules import finding

_HDR_RE = {
    "name":    re.compile(r"^[ \t/*#@]*(Plugin|Theme) Name\s*:\s*(.+)$", re.M | re.I),
    "version": re.compile(r"^[ \t/*#@]*Version\s*:\s*(.+)$", re.M | re.I),
    "stable":  re.compile(r"^[ \t/*#@]*Stable tag\s*:\s*(.+)$", re.M | re.I),
    "tested":  re.compile(r"^[ \t/*#@]*Tested up to\s*:\s*(.+)$", re.M | re.I),
}

def _hdr(text: str, key: str) -> str:
    m = _HDR_RE[key].search(text)
    if not m:
        return ""
    return m.group(m.lastindex or 1).strip().strip("*").strip()[:60]

def plugin_inventory(inst: Install) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    pd = inst.content / "plugins"
    if not pd.is_dir():
        return out
    try:
        entries = sorted(pd.iterdir())
    except OSError:
        return out
    for e in entries:
        if e.name.startswith(".") or e.name == "index.php":
            continue
        rec = {"slug": e.name if e.is_dir() else e.stem, "name": "", "version": "", "stable": "", "tested": "",
               "source": ""}
        if e.is_dir():
            readme = e / "readme.txt"
            if readme.is_file():
                rt = read_head(readme, 16384)
                rec["stable"] = _hdr(rt, "stable")
                rec["tested"] = _hdr(rt, "tested")
                rec["source"] = "readme.txt"
            main = e / (e.name + ".php")
            cands = [main] if main.is_file() else []
            if not cands:
                try:
                    cands = sorted(e.glob("*.php"))[:8]
                except OSError:
                    cands = []
            for c in cands:
                ht = read_head(c, 8192)
                nm = _hdr(ht, "name")
                if nm:
                    rec["name"] = nm
                    rec["version"] = _hdr(ht, "version")
                    break
        elif e.suffix == ".php":
            ht = read_head(e, 8192)
            rec["name"] = _hdr(ht, "name")
            rec["version"] = _hdr(ht, "version")
            if not rec["name"]:
                continue
        else:
            continue
        out.append(rec)
    return out

def theme_inventory(inst: Install) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    td = inst.content / "themes"
    if not td.is_dir():
        return out
    try:
        entries = sorted(td.iterdir())
    except OSError:
        return out
    for e in entries:
        if not e.is_dir() or e.name.startswith("."):
            continue
        css = read_head(e / "style.css", 8192) if (e / "style.css").is_file() else ""
        rt = read_head(e / "readme.txt", 8192) if (e / "readme.txt").is_file() else ""
        out.append({"slug": e.name, "name": _hdr(css, "name"), "version": _hdr(css, "version"),
                    "stable": _hdr(rt, "stable"), "tested": _hdr(rt, "tested")})
    return out

def check_inventory(inst: Install) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("inventory", True):
        return ff
    plugins = plugin_inventory(inst)
    themes = theme_inventory(inst)
    if plugins:
        txt = ", ".join(p["slug"] + " " + (p["version"] or p["stable"] or "?") for p in plugins[:12])
        ff.append(finding("WPC-110", inst.rel(inst.content / "plugins"), 0,
                          str(len(plugins)) + ": " + txt + (" …" if len(plugins) > 12 else "")))
    if themes:
        txt = ", ".join(t["slug"] + " " + (t["version"] or t["stable"] or "?") for t in themes[:10])
        ff.append(finding("WPC-111", inst.rel(inst.content / "themes"), 0, str(len(themes)) + ": " + txt))
    defaults = [t["slug"] for t in themes if t["slug"].startswith("twenty")]
    if len(defaults) >= 3:
        ff.append(finding("WPC-113", inst.rel(inst.content / "themes"), 0, ", ".join(defaults)))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — permissions
# ═══════════════════════════════════════════════════════════════

def world_writable_dirs(inst: Install) -> List[str]:
    out = []
    for p, st in inst.dirs():
        if st.st_mode & stat.S_IWOTH and not (st.st_mode & stat.S_ISVTX and p.name in ("tmp",)):
            out.append(inst.rel(p))
    return out

def check_perms(inst: Install, ww_dirs: List[str]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    if inst.config_path:
        st = safe_stat(inst.config_path)
        if st is not None:
            m = st.st_mode
            fn = inst.cfg_file()
            if m & stat.S_IWOTH:
                ff.append(finding("WPC-121", fn, 0, "mode " + fmt_mode(m)))
            elif m & stat.S_IROTH:
                ff.append(finding("WPC-120", fn, 0, "mode " + fmt_mode(m) + " (expected 0400 / 0440)"))
            if not m & (stat.S_IROTH | stat.S_IWOTH):
                ff.append(finding("WPC-129", fn, 0, "mode " + fmt_mode(m)))
    if ww_dirs:
        ff.append(finding("WPC-123", ww_dirs[0], 0, str(len(ww_dirs)) + " dir(s): " + ", ".join(ww_dirs[:5]) +
                          (" …" if len(ww_dirs) > 5 else "")))
    wwf = [inst.rel(p) for p, st in inst.files() if p.suffix.lower() in (".php", ".phtml")
           and st.st_mode & stat.S_IWOTH]
    if wwf:
        ff.append(finding("WPC-124", wwf[0], 0, str(len(wwf)) + " file(s): " + ", ".join(wwf[:5])))
    ht = inst.root / ".htaccess"
    if ht.is_file():
        st = safe_stat(ht)
        if st is not None and st.st_mode & stat.S_IWOTH:
            ff.append(finding("WPC-128", ".htaccess", 0, "mode " + fmt_mode(st.st_mode)))
    return ff
