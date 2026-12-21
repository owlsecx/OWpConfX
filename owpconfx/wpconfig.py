from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .php_parser import Define, Dyn, Tok, _matching, _php_str, _php_truthy, eval_expr, php_tokenize, tokens_src

class WpConfig:
    """Parsed representation of a wp-config.php file (no PHP is executed)."""
    def __init__(self, path: Optional[Path], text: str) -> None:
        self.path = path
        self.text = text
        self.defines: Dict[str, Define] = {}
        self.all_defines: List[Define] = []
        self.vars: Dict[str, Any] = {}
        self.var_lines: Dict[str, int] = {}
        self.includes: List[Tuple[str, int]] = []
        self.ini_sets: List[Tuple[str, Any, int]] = []
        self.problems: List[Tuple[str, int]] = []
        self.settings_line = 0
        self.parse()

    # ── parsing ──
    def parse(self) -> None:
        toks, self.problems = php_tokenize(self.text)
        stmts = self._statements(toks)
        cond_depth = 0
        for st in stmts:
            if not st:
                continue
            head = st[0]
            # track if/else blocks roughly (defines inside "if ( ! defined(...) )" are conditional)
            if head.kind == "ident" and str(head.value).lower() in ("if", "elseif", "else"):
                cond_depth = 1
            self._stmt(st, cond_depth > 0)
            if any(t.kind == "punct" and t.value == "}" for t in st):
                cond_depth = 0
    def _statements(self, toks: List[Tok]) -> List[List[Tok]]:
        out: List[List[Tok]] = []
        cur: List[Tok] = []
        depth = 0
        for t in toks:
            if t.kind == "punct" and t.value in ("(", "["):
                depth += 1
            elif t.kind == "punct" and t.value in (")", "]"):
                depth = max(0, depth - 1)
            if depth == 0 and t.kind == "punct" and t.value in (";", "{", "}"):
                cur.append(t)
                out.append(cur)
                cur = []
                continue
            cur.append(t)
        if cur:
            out.append(cur)
        return out
    def _stmt(self, st: List[Tok], conditional: bool) -> None:
        # strip leading control tokens like "if ( ! defined( 'X' ) )"
        k = 0
        while k < len(st):
            t = st[k]
            if t.kind == "ident" and str(t.value).lower() in ("if", "elseif") and k + 1 < len(st) \
                    and st[k + 1].kind == "punct" and st[k + 1].value == "(":
                e = _matching(st, k + 1)
                if e < 0:
                    return
                k = e + 1
                conditional = True
                continue
            if t.kind == "ident" and str(t.value).lower() == "else":
                k += 1; conditional = True; continue
            if t.kind == "punct" and t.value in ("{", "}", "@", ":"):
                k += 1; continue
            break
        st = st[k:]
        if not st:
            return
        head = st[0]
        name_l = str(head.value).lower().lstrip("\\") if head.kind == "ident" else ""
        if name_l in ("define", "const"):
            if name_l == "const":
                self._const_stmt(st, conditional)
            else:
                self._define(st, conditional)
            return
        if name_l in ("require", "require_once", "include", "include_once"):
            raw = tokens_src(st[1:]).rstrip(";")
            if "wp-settings.php" in raw:
                self.settings_line = head.line
            else:
                self.includes.append((raw, head.line))
            return
        if name_l in ("ini_set", "error_reporting", "set_error_handler", "putenv"):
            args = self._call_args(st, 1)
            vals = [eval_expr(a, self._cvals(), self.vars) for a in args]
            if name_l == "ini_set" and len(vals) >= 2:
                self.ini_sets.append((_php_str(vals[0]) if not isinstance(vals[0], Dyn) else str(vals[0]),
                                      vals[1], head.line))
            return
        if head.kind == "var" and len(st) >= 3 and st[1].kind == "punct" and st[1].value == "=":
            body = st[2:]
            if body and body[-1].kind == "punct" and body[-1].value == ";":
                body = body[:-1]
            self.vars[str(head.value)] = eval_expr(body, self._cvals(), self.vars)
            self.var_lines[str(head.value)] = head.line
            return
    def _call_args(self, st: List[Tok], open_idx: int) -> List[List[Tok]]:
        if open_idx >= len(st) or st[open_idx].kind != "punct" or st[open_idx].value != "(":
            return []
        end = _matching(st, open_idx)
        if end < 0:
            self.problems.append(("unbalanced parentheses", st[0].line))
            return []
        inner = st[open_idx + 1:end]
        if not inner:
            return []
        args: List[List[Tok]] = [[]]
        depth = 0
        for t in inner:
            if t.kind == "punct" and t.value in ("(", "[", "{"):
                depth += 1
            elif t.kind == "punct" and t.value in (")", "]", "}"):
                depth -= 1
            if depth == 0 and t.kind == "punct" and t.value == ",":
                args.append([]); continue
            args[-1].append(t)
        return [a for a in args if a]
    def _cvals(self) -> Dict[str, Any]:
        return {k: d.value for k, d in self.defines.items()}
    def _add_define(self, name: str, val: Any, line: int, raw: str, cond: bool) -> None:
        after = bool(self.settings_line and line > self.settings_line)
        d = Define(name, val, line, raw, after, cond)
        self.all_defines.append(d)
        if name not in self.defines and not after:   # defines after wp-settings.php have no effect
            self.defines[name] = d
    def _define(self, st: List[Tok], cond: bool) -> None:
        args = self._call_args(st, 1)
        if len(args) < 2:
            return
        nm = eval_expr(args[0], {}, {})
        if isinstance(nm, Dyn) or not isinstance(nm, str):
            return
        val = eval_expr(args[1], self._cvals(), self.vars)
        self._add_define(nm, val, st[0].line, tokens_src(args[1])[:200], cond)
    def _const_stmt(self, st: List[Tok], cond: bool) -> None:
        if len(st) >= 4 and st[1].kind == "ident" and st[2].kind == "punct" and st[2].value == "=":
            body = st[3:]
            if body and body[-1].kind == "punct" and body[-1].value == ";":
                body = body[:-1]
            self._add_define(str(st[1].value), eval_expr(body, self._cvals(), self.vars),
                             st[0].line, tokens_src(body)[:200], cond)

    # ── accessors ──
    def has(self, name: str) -> bool:
        return name in self.defines
    def get(self, name: str, default: Any = None) -> Any:
        d = self.defines.get(name)
        return d.value if d else default
    def line(self, name: str) -> int:
        d = self.defines.get(name)
        if d:
            return d.line
        return self.var_lines.get(name.lstrip("$"), 0)
    def is_true(self, name: str) -> Optional[bool]:
        """True/False if literal, None if undefined or dynamic."""
        if name not in self.defines:
            return None
        v = self.defines[name].value
        if isinstance(v, Dyn):
            return None
        return _php_truthy(v)
    def is_dyn(self, name: str) -> bool:
        return name in self.defines and isinstance(self.defines[name].value, Dyn)

def parse_wp_config(text: str, path: Optional[Path] = None) -> WpConfig:
    return WpConfig(path, text)
