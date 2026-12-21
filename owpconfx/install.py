from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import List, Optional, Set, Tuple

from .config_store import CONFIG
from .helpers import read_head, read_text, safe_stat
from .wpconfig import WpConfig, parse_wp_config

_SKIP_WALK: Set[str] = {"node_modules", ".git", ".svn", ".hg", "__pycache__", "cache", ".cache"}

class Install:
    """A WordPress installation on disk (ABSPATH = root)."""
    def __init__(self, root: Path, display: Optional[str] = None) -> None:
        self.root = root
        self.display = display or str(root)
        self.config_path: Optional[Path] = None
        self.config_outside = False
        self.cfg: Optional[WpConfig] = None
        self.read_errors: List[Tuple[str, str]] = []
        self.content = root / "wp-content"
        self.version = ""
        self.tree: List[Tuple[Path, os.stat_result]] = []
        self.truncated = False
    def locate_config(self) -> None:
        inside = self.root / "wp-config.php"
        above = self.root.parent / "wp-config.php"
        if inside.is_file():
            self.config_path = inside
        elif above.is_file() and not (self.root.parent / "wp-settings.php").exists():
            self.config_path = above
            self.config_outside = True
    def load(self) -> "Install":
        self.locate_config()
        if self.config_path:
            txt, e = read_text(self.config_path)
            if txt is None:
                self.read_errors.append((self.rel(self.config_path), e))
            else:
                self.cfg = parse_wp_config(txt, self.config_path)
                cd = self.cfg.get("WP_CONTENT_DIR")
                if isinstance(cd, str) and cd:
                    cp = Path(cd)
                    if not cp.is_absolute():
                        cp = self.root / cd
                    if cp.is_dir():
                        self.content = cp
        vp = self.root / "wp-includes" / "version.php"
        if vp.is_file():
            vt = read_head(vp)
            m = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]", vt)
            if m:
                self.version = m.group(1)
        self.walk()
        return self
    def walk(self) -> None:
        maxf = int(CONFIG.get("max_files", 20000))
        maxd = int(CONFIG.get("max_depth", 6)) + 3
        base_depth = len(self.root.parts)
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dp = Path(dirpath)
            depth = len(dp.parts) - base_depth
            keep = []
            for d in dirnames:
                st = safe_stat(dp / d)
                if st is not None:
                    self.tree.append((dp / d, st))
                if d in _SKIP_WALK or depth >= maxd:
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                st = safe_stat(dp / fn)
                if st is not None:
                    self.tree.append((dp / fn, st))
            if len(self.tree) >= maxf:
                self.truncated = True
                break
    def rel(self, p: Path) -> str:
        try:
            return str(p.relative_to(self.root))
        except ValueError:
            try:
                return "../" + str(p.relative_to(self.root.parent))
            except ValueError:
                return str(p)
    def files(self) -> List[Tuple[Path, os.stat_result]]:
        return [(p, s) for p, s in self.tree if stat.S_ISREG(s.st_mode)]
    def dirs(self) -> List[Tuple[Path, os.stat_result]]:
        return [(p, s) for p, s in self.tree if stat.S_ISDIR(s.st_mode)]
    def cfg_file(self) -> str:
        return self.rel(self.config_path) if self.config_path else "wp-config.php"

def is_wp_root(p: Path) -> bool:
    return (p / "wp-includes" / "version.php").is_file() or (
        (p / "wp-config.php").is_file() and (p / "wp-settings.php").is_file()) or (
        (p / "wp-load.php").is_file() and (p / "wp-admin").is_dir())

def discover(base: Path, max_depth: Optional[int] = None) -> List[Path]:
    """Find WordPress roots under base (read-only walk)."""
    md = max_depth if max_depth is not None else int(CONFIG.get("max_depth", 6))
    found: List[Path] = []
    if not base.is_dir():
        return found
    base_depth = len(base.parts)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dp = Path(dirpath)
        if dp.name in ("proc", "sys", "dev", "run") and len(dp.parts) == 2:
            dirnames[:] = []
            continue
        if "wp-load.php" in filenames or "wp-settings.php" in filenames:
            if is_wp_root(dp):
                found.append(dp)
                dirnames[:] = []
                continue
        if len(dp.parts) - base_depth >= md:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in _SKIP_WALK and not d.startswith(".")
                       and d not in ("wp-content", "proc", "sys")]
    return sorted(found)
