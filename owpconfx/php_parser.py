from __future__ import annotations

import re
import string
from typing import Any, Dict, List, Tuple

class Tok:
    __slots__ = ("kind", "value", "line")
    def __init__(self, kind: str, value: Any, line: int) -> None:
        self.kind = kind      # str | num | ident | var | punct | heredoc | interp
        self.value = value
        self.line = line

_PHP_SQ_ESC = {"\\": "\\", "'": "'"}
_PHP_DQ_ESC = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f",
               "\\": "\\", "$": "$", '"': '"', "0": "\0"}
_PUNCT2 = ("::", "=>", "->", "==", "!=", "<=", ">=", "&&", "||", "??", ".=", "+=", "-=", "|=", "&=", "<<", ">>", "**")
_IDENT_START = set(string.ascii_letters + "_\\")
_IDENT_CHARS = set(string.ascii_letters + string.digits + "_\\")

def php_tokenize(text: str) -> Tuple[List[Tok], List[Tuple[str, int]]]:
    """Tokenise PHP source into a flat token list.

    Only code inside <?php … ?> is tokenised; inline HTML is skipped.  Single-quoted strings are
    unescaped per PHP rules; double-quoted strings are unescaped and flagged as interpolated when
    they contain a $variable.  Comments (#, //, /* */) are dropped.  Returns (tokens, problems).
    """
    toks: List[Tok] = []
    problems: List[Tuple[str, int]] = []
    i, n, line = 0, len(text), 1
    in_php = False
    while i < n:
        if not in_php:
            j = text.find("<?", i)
            if j < 0:
                break
            line += text.count("\n", i, j)
            if text.startswith("<?php", j):
                i = j + 5
            elif text.startswith("<?=", j):
                i = j + 3
            else:
                i = j + 2
            in_php = True
            continue
        ch = text[i]
        if ch == "\n":
            line += 1; i += 1; continue
        if ch in " \t\r\f\v":
            i += 1; continue
        if text.startswith("?>", i):
            in_php = False; i += 2; continue
        if ch == "#" and not text.startswith("#[", i) or text.startswith("//", i):
            while i < n and text[i] != "\n":
                if text.startswith("?>", i):
                    break
                i += 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                problems.append(("unterminated /* comment", line))
                break
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if ch == "'":
            start_line = line
            buf: List[str] = []
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n and text[i + 1] in _PHP_SQ_ESC:
                    buf.append(text[i + 1]); i += 2; continue
                if c == "'":
                    closed = True; i += 1; break
                if c == "\n":
                    line += 1
                buf.append(c); i += 1
            if not closed:
                problems.append(("unterminated single-quoted string", start_line))
            toks.append(Tok("str", "".join(buf), start_line))
            continue
        if ch == '"':
            start_line = line
            buf = []
            i += 1
            closed = False
            interp = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nx = text[i + 1]
                    if nx in _PHP_DQ_ESC:
                        buf.append(_PHP_DQ_ESC[nx]); i += 2; continue
                    buf.append(c); i += 1; continue
                if c == '"':
                    closed = True; i += 1; break
                if c == "$" and i + 1 < n and (text[i + 1] in _IDENT_START or text[i + 1] == "{"):
                    interp = True
                if c == "{" and i + 1 < n and text[i + 1] == "$":
                    interp = True
                if c == "\n":
                    line += 1
                buf.append(c); i += 1
            if not closed:
                problems.append(("unterminated double-quoted string", start_line))
            toks.append(Tok("interp" if interp else "str", "".join(buf), start_line))
            continue
        if text.startswith("<<<", i):
            m = re.match(r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1\r?\n", text[i:])
            if m:
                label = m.group(2)
                body_start = i + m.end()
                endm = re.compile(r"^[ \t]*" + re.escape(label) + r"\b", re.M).search(text, body_start)
                start_line = line
                if not endm:
                    problems.append(("unterminated heredoc", start_line))
                    break
                body = text[body_start:endm.start()].rstrip("\r\n")
                line += text.count("\n", i, endm.end())
                toks.append(Tok("heredoc", body, start_line))
                i = endm.end()
                continue
        if ch == "$" and i + 1 < n and (text[i + 1].isalpha() or text[i + 1] == "_"):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            toks.append(Tok("var", text[i + 1:j], line))
            i = j
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            m = re.match(r"0[xX][0-9A-Fa-f_]+|0[bB][01_]+|0[oO]?[0-7_]+(?![\d.eE])|\d[\d_]*(\.\d+)?([eE][+-]?\d+)?|\.\d+",
                         text[i:])
            raw = m.group(0) if m else ch
            toks.append(Tok("num", _php_num(raw), line))
            i += len(raw)
            continue
        if ch in _IDENT_START:
            j = i
            while j < n and text[j] in _IDENT_CHARS:
                j += 1
            toks.append(Tok("ident", text[i:j], line))
            i = j
            continue
        two = text[i:i + 2]
        if two in _PUNCT2:
            toks.append(Tok("punct", two, line)); i += 2; continue
        toks.append(Tok("punct", ch, line))
        i += 1
    return toks, problems

def _php_num(raw: str) -> Any:
    r = raw.replace("_", "")
    try:
        if r[:2].lower() == "0x":
            return int(r, 16)
        if r[:2].lower() == "0b":
            return int(r[2:], 2)
        if r[:2].lower() == "0o":
            return int(r[2:], 8)
        if len(r) > 1 and r[0] == "0" and r.isdigit():
            return int(r, 8)
        if any(c in r for c in ".eE"):
            return float(r)
        return int(r)
    except ValueError:
        return raw

# ═══════════════════════════════════════════════════════════════
# wp-config.php STATEMENT PARSER
# ═══════════════════════════════════════════════════════════════

class Dyn:
    """A value that can only be known at runtime (getenv(), constant, expression)."""
    __slots__ = ("expr", "kind")
    def __init__(self, expr: str, kind: str = "expr") -> None:
        self.expr = expr
        self.kind = kind   # env | const | expr | call
    def __repr__(self) -> str:
        return "<dyn " + self.kind + ": " + self.expr + ">"
    def __str__(self) -> str:
        return self.expr

def _tok_src(t: Tok) -> str:
    if t.kind == "str" or t.kind == "interp":
        return "'" + str(t.value).replace("'", "\\'") + "'"
    if t.kind == "var":
        return "$" + str(t.value)
    if t.kind == "heredoc":
        return "<<<EOT…EOT"
    return str(t.value)

def tokens_src(ts: List[Tok]) -> str:
    out = []
    for t in ts:
        s = _tok_src(t)
        if out and (t.kind in ("ident", "num", "var") and re.match(r"[\w$]", out[-1][-1:] or " ")):
            out.append(" ")
        out.append(s)
    return "".join(out)

_INT_CONSTS = {
    "MYSQLI_CLIENT_SSL": 2048, "MYSQLI_CLIENT_COMPRESS": 32, "MYSQLI_CLIENT_INTERACTIVE": 1024, "MYSQLI_CLIENT_IGNORE_SPACE": 256,
    "MYSQLI_CLIENT_FOUND_ROWS": 2, "MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT": 64, "MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT": 1073741824,
    "E_ALL": 32767, "E_ERROR": 1, "E_WARNING": 2, "E_PARSE": 4, "E_NOTICE": 8, "E_STRICT": 2048, "E_DEPRECATED": 8192,
}

def eval_expr(ts: List[Tok], consts: Dict[str, Any], vars_: Dict[str, Any]) -> Any:
    """Very small, side-effect-free constant folder for wp-config right-hand sides.

    Supports literals, true/false/null, unary minus / !, '.' concatenation, '|' of known integer
    flags, parentheses and known constants.  Anything else becomes a Dyn() placeholder.
    """
    ts = [t for t in ts]
    while ts and ts[0].kind == "punct" and ts[0].value == "(" and _matching(ts, 0) == len(ts) - 1:
        ts = ts[1:-1]
    if not ts:
        return Dyn("", "expr")
    if len(ts) == 1:
        t = ts[0]
        if t.kind in ("str", "num", "heredoc"):
            return t.value
        if t.kind == "interp":
            return Dyn('"' + str(t.value) + '"', "expr")
        if t.kind == "ident":
            low = str(t.value).lower().lstrip("\\")
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "null":
                return None
            nm = str(t.value).lstrip("\\")
            if nm in consts and not isinstance(consts[nm], Dyn):
                return consts[nm]
            if nm in _INT_CONSTS:
                return _INT_CONSTS[nm]
            return Dyn(nm, "const")
        if t.kind == "var":
            v = vars_.get(str(t.value))
            return v if v is not None and not isinstance(v, Dyn) else Dyn("$" + str(t.value), "expr")
    if ts[0].kind == "punct" and ts[0].value in ("-", "!", "@", "+") and len(ts) >= 2:
        inner = eval_expr(ts[1:], consts, vars_)
        if isinstance(inner, Dyn):
            return Dyn(tokens_src(ts), inner.kind)
        if ts[0].value == "-" and isinstance(inner, (int, float)) and not isinstance(inner, bool):
            return -inner
        if ts[0].value == "!":
            return not _php_truthy(inner)
        return inner
    # function calls of interest
    if ts[0].kind == "ident" and len(ts) >= 3 and ts[1].kind == "punct" and ts[1].value == "(":
        fname = str(ts[0].value).lower().lstrip("\\")
        end = _matching(ts, 1)
        if end == len(ts) - 1:
            if fname in ("getenv", "env", "\\getenv", "get_env", "$_env", "$_server"):
                return Dyn(tokens_src(ts), "env")
            if fname in ("defined",):
                return Dyn(tokens_src(ts), "expr")
            return Dyn(tokens_src(ts), "call")
    # binary '.', '|'
    for op in (".", "|"):
        parts = _split_top(ts, op)
        if len(parts) > 1:
            vals = [eval_expr(p, consts, vars_) for p in parts]
            if any(isinstance(v, Dyn) for v in vals):
                kind = "env" if any(isinstance(v, Dyn) and v.kind == "env" for v in vals) else "expr"
                return Dyn(tokens_src(ts), kind)
            if op == ".":
                return "".join(_php_str(v) for v in vals)
            acc = 0
            for v in vals:
                if isinstance(v, bool) or not isinstance(v, int):
                    return Dyn(tokens_src(ts), "expr")
                acc |= v
            return acc
    if any(t.kind == "var" and str(t.value) in ("_ENV", "_SERVER") for t in ts):
        return Dyn(tokens_src(ts), "env")
    return Dyn(tokens_src(ts), "expr")

def _php_str(v: Any) -> str:
    if v is True:
        return "1"
    if v is False or v is None:
        return ""
    return str(v)

def _php_truthy(v: Any) -> bool:
    if isinstance(v, Dyn):
        return True
    if isinstance(v, str):
        return v not in ("", "0")
    return bool(v)

def _matching(ts: List[Tok], idx: int) -> int:
    pairs = {"(": ")", "[": "]", "{": "}"}
    open_c = ts[idx].value
    close_c = pairs.get(open_c, ")")
    depth = 0
    for k in range(idx, len(ts)):
        t = ts[k]
        if t.kind != "punct":
            continue
        if t.value == open_c:
            depth += 1
        elif t.value == close_c:
            depth -= 1
            if depth == 0:
                return k
    return -1

def _split_top(ts: List[Tok], sep: str) -> List[List[Tok]]:
    parts: List[List[Tok]] = [[]]
    depth = 0
    for t in ts:
        if t.kind == "punct" and t.value in ("(", "[", "{"):
            depth += 1
        elif t.kind == "punct" and t.value in (")", "]", "}"):
            depth -= 1
        if depth == 0 and t.kind == "punct" and t.value == sep:
            parts.append([])
            continue
        parts[-1].append(t)
    return parts if all(parts) else [ts]

class Define:
    __slots__ = ("name", "value", "line", "raw", "after_settings", "conditional")
    def __init__(self, name: str, value: Any, line: int, raw: str, after: bool, cond: bool) -> None:
        self.name = name
        self.value = value
        self.line = line
        self.raw = raw
        self.after_settings = after
        self.conditional = cond
