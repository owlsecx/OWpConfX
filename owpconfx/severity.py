from __future__ import annotations

from typing import Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "debug":     "Debugging & Error Disclosure",
    "admin":     "Admin & Capability Hardening",
    "keys":      "Authentication Keys & Salts",
    "database":  "Database Credentials & Transport",
    "updates":   "Core Updates & Version",
    "cookies":   "Cookies, URLs & Transport",
    "webroot":   "Webroot Files & Exposure",
    "htaccess":  ".htaccess / Request Blocking",
    "content":   "wp-content & Uploads",
    "backups":   "Backups, Dumps & Leftovers",
    "inventory": "Plugins, Themes & Drop-ins",
    "perms":     "File & Directory Permissions",
    "meta":      "Parser & Configuration Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
