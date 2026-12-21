from __future__ import annotations

import math
import os
import re
import stat
import string
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config_store import CONFIG
from .php_parser import Dyn

def mask_secret(s: Any) -> str:
    if isinstance(s, Dyn):
        return str(s)
    s = str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "<empty>"
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * min(12, len(s) - 4) + s[-2:] + " (" + str(len(s)) + " chars)"

def entropy_bits_per_char(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

def fmt_mode(m: int) -> str:
    return "0" + format(stat.S_IMODE(m), "o").zfill(3)

def safe_stat(p: Path) -> Optional[os.stat_result]:
    try:
        return p.lstat()
    except OSError:
        return None

def read_text(p: Path, limit: int = 2_000_000) -> Tuple[Optional[str], str]:
    try:
        with open(p, "rb") as f:
            data = f.read(limit)
        return data.decode("utf-8", errors="replace"), ""
    except OSError as e:
        return None, type(e).__name__ + ": " + str(e)

def read_head(p: Path, limit: int = 65536) -> str:
    t, _ = read_text(p, limit)
    return t or ""

def is_local_host(h: str) -> bool:
    h = (h or "").strip().lower()
    if h.startswith("p:"):
        h = h[2:]
    host = h
    if host.startswith("["):
        host = host[1:host.find("]")] if "]" in host else host
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if ":/" in h or h.startswith("/"):
        return True     # unix socket path
    return host in ("", "localhost", "127.0.0.1", "::1", "localhost.localdomain") or host.startswith("127.")

_WEAK_PASSWORDS: Set[str] = {
    "password", "password1", "password123", "passw0rd", "p@ssw0rd", "p@ssword", "123456", "12345678",
    "123456789", "1234567890", "qwerty", "qwerty123", "letmein", "welcome", "admin", "admin123",
    "administrator", "root", "toor", "mysql", "wordpress", "wordpress123", "wp", "wpuser", "secret",
    "changeme", "test", "test123", "default", "pass", "pass123", "abc123", "iloveyou", "dbpass",
    "database", "password_here", "yourpasswordhere", "your_password", "example", "demo", "master",
}
_KEY_NAMES: List[str] = ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
                         "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"]
_PLACEHOLDER = "put your unique phrase here"

def password_weakness(pw: str, user: str = "") -> str:
    """Return a non-empty reason string when the DB password is weak."""
    minlen = int(CONFIG.get("min_db_pass_len", 12))
    low = pw.lower()
    if low in _WEAK_PASSWORDS:
        return "common / default password"
    if user and low == user.lower():
        return "password equals DB_USER"
    if user and user.lower() in low and len(low) - len(user) < 5:
        return "password derived from DB_USER"
    if len(pw) < minlen:
        return "shorter than " + str(minlen) + " characters"
    classes = sum(1 for cl in (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation)
                  if any(c in cl for c in pw))
    if classes <= 1 and len(pw) < 20:
        return "single character class"
    if re.fullmatch(r"(.)\1+", pw):
        return "repeated character"
    return ""

def key_weakness(v: str) -> str:
    minlen = int(CONFIG.get("min_key_len", 32))
    if len(v) < minlen:
        return "only " + str(len(v)) + " characters"
    e = entropy_bits_per_char(v)
    if e < 3.5:
        return "low entropy (" + format(e, ".1f") + " bits/char)"
    return ""
