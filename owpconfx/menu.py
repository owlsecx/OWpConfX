from __future__ import annotations

import sys
import time

from .colours import C, color, no_color
from .identity import __website__
from .interactive import module_about, module_audit_config, module_audit_install, module_category_view, module_demo, module_discover, module_explain, module_hardening_template, module_rules, module_salts, module_settings, module_view_config
from .ui import banner, clear, err, pause, terminal_width, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Install",        "full WordPress root (ABSPATH)"),
    ("2",  C.GREEN,   "Audit wp-config.php",  "single configuration file"),
    ("3",  C.GREEN,   "Discover Installs",    "find & audit installs under a dir"),
    ("4",  C.CYAN,    "Constant Viewer",      "what the safe tokenizer parsed"),
    ("5",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("6",  C.CYAN,    "Key/Salt Generator",   "8 fresh secrets, offline"),
    ("7",  C.MAGENTA, "Hardened Templates",   "wp-config, .htaccess, mu-plugin, perms"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened installs"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_install,
    "2": module_audit_config,
    "3": module_discover,
    "4": module_view_config,
    "5": module_category_view,
    "6": module_salts,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
                return
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
