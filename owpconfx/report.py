from __future__ import annotations

import csv
import io
import json
import re
import textwrap
from typing import Any, Dict, List, Set, Tuple

from .identity import __author__, __version__, __website__
from .rules import RULES
from .severity import SEVERITIES, _SARIF_LEVEL

def _summary_line(r: Dict[str, Any]) -> str:
    c = r["score"]["counts"]
    return ("grade " + r["score"]["grade"] + "  score " + str(r["score"]["score"]) + "/100  (" +
            ", ".join(str(c[s]) + " " + s for s in SEVERITIES[:5] if c.get(s)) + ")")

def report_to_txt(result: Dict[str, Any]) -> str:
    L = ["OWpConfX " + __version__ + " — WordPress Configuration Hardening Report",
         "Generated : " + result["generated"], "Author    : " + __author__ + " (" + __website__ + ")", "=" * 72]
    for r in result["reports"]:
        L += ["", "TARGET : " + r["target"], "ROLE   : " + str(r.get("role", "")), "RESULT : " + _summary_line(r)]
        s = r.get("summary") or {}
        for k, v in s.items():
            if k != "role":
                L.append("  " + str(k).ljust(18) + str(v))
        L.append("-" * 72)
        for f in r["findings"]:
            L.append("[" + f["severity"].upper() + "] " + f["rule"] + "  " + f["title"])
            if f["evidence"]:
                L.append("    evidence : " + f["evidence"])
            if f["file"]:
                L.append("    location : " + f["file"] + (":" + str(f["line"]) if f["line"] else ""))
            if f["severity"] not in ("info", "pass"):
                if f["cwe"] or f["mitre"]:
                    L.append("    refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
                for i, ln in enumerate(textwrap.wrap(f["fix"], 90)):
                    L.append(("    fix      : " if i == 0 else "               ") + ln)
    if len(result["reports"]) > 1:
        ov = result["overall"]
        L += ["", "=" * 72, "OVERALL : grade " + ov["grade"] + "  score " + str(ov["score"]) + "/100"]
    return "\n".join(L) + "\n"

def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(result: Dict[str, Any]) -> str:
    L = ["# OWpConfX — WordPress Configuration Hardening Report", "",
         "*Generated " + result["generated"] + " · OWpConfX " + __version__ + " · " + __website__ + "*", ""]
    for r in result["reports"]:
        L += ["## " + _md_esc(r["target"]), "", "**" + _summary_line(r) + "**", ""]
        s = r.get("summary") or {}
        if s:
            L += ["| Setting | Value |", "|---|---|"]
            for k, v in s.items():
                L.append("| " + _md_esc(k) + " | `" + _md_esc(v) + "` |")
            L.append("")
        L += ["| Severity | Rule | Title | Evidence | Location | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for f in r["findings"]:
            L.append("| " + " | ".join([f["severity"].upper(), f["rule"], _md_esc(f["title"]),
                                        "`" + _md_esc(f["evidence"]) + "`" if f["evidence"] else "",
                                        _md_esc(f["file"] + (":" + str(f["line"]) if f["line"] else "")),
                                        f["cwe"], f["mitre"]]) + " |")
        fixes = [f for f in r["findings"] if f["severity"] not in ("info", "pass")]
        if fixes:
            L += ["", "### Remediation", ""]
            done: Set[str] = set()
            for f in fixes:
                if f["rule"] in done:
                    continue
                done.add(f["rule"])
                L.append("- **" + f["rule"] + "** " + _md_esc(f["title"]) + " — " + _md_esc(f["fix"]))
        L.append("")
    return "\n".join(L)

def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)

def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "rule", "severity", "category", "title", "evidence", "file", "line", "cwe", "mitre", "fix"])
    for r in result["reports"]:
        for f in r["findings"]:
            w.writerow([r["target"], f["rule"], f["severity"], f["category"], f["title"], f["evidence"],
                        f["file"], f["line"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(result: Dict[str, Any]) -> str:
    used: List[str] = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] != "pass" and f["rule"] not in used:
                used.append(f["rule"])
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = ["security", "wordpress"]
        if m.get("cwe"):
            tags.append("external/cwe/" + m["cwe"].lower())
        if m.get("mitre"):
            tags.append("mitre-attack/" + m["mitre"])
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", m.get("title", rid).title())[:60],
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": str(
                {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}.get(m.get("severity", ""), 0.0))},
        })
    results = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            base = r.get("path", r["target"])
            uri = f["file"] if f["file"].startswith("/") else (base.rstrip("/") + "/" + f["file"] if f["file"] else base)
            if r.get("kind") == "wp-config":
                uri = base
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri.lstrip("/")}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            results.append({
                "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "OWpConfX", "version": __version__,
                                      "informationUri": "https://" + __website__, "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}
