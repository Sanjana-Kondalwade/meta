#!/usr/bin/env python3
"""Turn CodeQL SARIF results into a findings report and AI-triage facts.

Produces two Markdown files from the SARIF emitted by the CodeQL analyze step:

  --report  Human-readable findings report (uploaded as the workflow artifact).
  --facts   Top findings with surrounding source code, used as input for the AI
            triage step that separates false positives from findings needing fixes.

Source snippets are read from the local checkout/build tree (--source-root), so
code that only exists after `zopen build` (e.g. upstream sources) is covered too.

Usage:
  python3 tools/codeql_sarif_report.py --sarif-dir sarif-results \
      --report codeql-report/report.md --facts codeql-report/triage_facts.md \
      --target zopencommunity/curlport@main --language c-cpp --github-output
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import unquote

LEVELS = ("error", "warning", "note")
CONTEXT_WINDOW = 15  # lines of context before/after the flagged lines
MAX_MESSAGE = 200
MAX_REPORT_ROWS = 100


def md_cell(text: str, limit: int = MAX_MESSAGE) -> str:
    text = " ".join(str(text).split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text.replace("|", "\\|")


def collect_rules(run: dict) -> dict[str, dict]:
    tool = run.get("tool", {})
    components = [tool.get("driver", {})] + list(tool.get("extensions", []))
    rules: dict[str, dict] = {}
    for component in components:
        for rule in component.get("rules", []) or []:
            if "id" in rule:
                rules[rule["id"]] = rule
    return rules


def to_float(value: object) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0


def load_findings(sarif_dir: Path) -> tuple[list[dict], bool]:
    """Return (findings, sarif_found) aggregated over every *.sarif under sarif_dir."""
    files = sorted(sarif_dir.rglob("*.sarif")) if sarif_dir.is_dir() else []
    findings: list[dict] = []
    for sarif_file in files:
        with sarif_file.open(encoding="utf-8") as fh:
            sarif = json.load(fh)
        for run in sarif.get("runs", []):
            rules = collect_rules(run)
            for result in run.get("results", []):
                rule_id = result.get("ruleId", "unknown-rule")
                rule = rules.get(rule_id, {})
                props = rule.get("properties", {})
                level = (
                    result.get("level")
                    or rule.get("defaultConfiguration", {}).get("level")
                    or "warning"
                )
                if level not in LEVELS:
                    level = "warning"  # treat unknown levels as warnings

                path, start, end = "", 1, 1
                locations = result.get("locations") or []
                if locations:
                    physical = locations[0].get("physicalLocation", {})
                    path = physical.get("artifactLocation", {}).get("uri", "")
                    region = physical.get("region", {})
                    start = region.get("startLine", 1)
                    end = region.get("endLine", start)
                path = unquote(path.removeprefix("file://"))

                tags = props.get("tags", [])
                findings.append(
                    {
                        "rule_id": rule_id,
                        "rule_desc": rule.get("shortDescription", {}).get("text", ""),
                        "level": level,
                        "score": to_float(props.get("security-severity")),
                        "cwe": [t for t in tags if t.lower().startswith("external/cwe/")],
                        "message": result.get("message", {}).get("text", ""),
                        "path": path,
                        "start": start,
                        "end": end,
                    }
                )
    return findings, bool(files)


def sort_key(finding: dict) -> tuple:
    return (LEVELS.index(finding["level"]), -finding["score"], finding["path"], finding["start"])


def resolve_source(root: Path, rel_path: str) -> Path | None:
    """Find rel_path under root, or one directory level below it (e.g. the zopen build dir)."""
    if not rel_path:
        return None
    root = root.resolve()
    candidates = [root / rel_path]
    candidates += [child / rel_path for child in sorted(root.iterdir()) if child.is_dir() and not child.name.startswith(".")]
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root)  # reject path traversal / symlinks leaving the tree
        except (ValueError, OSError):
            continue
        if resolved.is_file():
            return resolved
    return None


def code_snippet(file_path: Path, start: int, end: int) -> str:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    first = max(1, start - CONTEXT_WINDOW)
    last = min(len(lines), end + CONTEXT_WINDOW)
    out = []
    for lno in range(first, last + 1):
        marker = ">>" if start <= lno <= end else "  "
        out.append(f"{marker} {lno:5d} | {lines[lno - 1]}")
    return "\n".join(out)


def write_report(path: Path, findings: list[dict], sarif_found: bool, target: str, language: str) -> None:
    counts = {level: sum(1 for f in findings if f["level"] == level) for level in LEVELS}
    lines = ["# CodeQL findings report", ""]
    if target:
        lines.append(f"- **Target:** `{target}`")
    if language:
        lines.append(f"- **Language:** `{language}`")
    lines.append("")

    if not sarif_found:
        lines += ["No SARIF results file found.", ""]
    else:
        lines += [
            "## Summary",
            "",
            "| Severity  | Count |",
            "|-----------|------:|",
            f"| Error     | {counts['error']} |",
            f"| Warning   | {counts['warning']} |",
            f"| Note      | {counts['note']} |",
            f"| **Total** | **{len(findings)}** |",
            "",
        ]
        if findings:
            by_rule: dict[tuple[str, str], int] = {}
            for f in findings:
                by_rule[(f["rule_id"], f["level"])] = by_rule.get((f["rule_id"], f["level"]), 0) + 1
            lines += ["## Findings by rule", "", "| Rule | Severity | Count |", "|------|----------|------:|"]
            for (rule_id, level), n in sorted(by_rule.items(), key=lambda kv: (LEVELS.index(kv[0][1]), -kv[1], kv[0][0])):
                lines.append(f"| `{md_cell(rule_id)}` | {level} | {n} |")
            lines.append("")

            ordered = sorted(findings, key=sort_key)
            lines += ["## Findings", "", "| # | Severity | Rule | Location | Message |", "|--:|----------|------|----------|---------|"]
            for i, f in enumerate(ordered[:MAX_REPORT_ROWS], 1):
                lines.append(
                    f"| {i} | {f['level']} | `{md_cell(f['rule_id'])}` | `{md_cell(f['path'])}:{f['start']}` | {md_cell(f['message'])} |"
                )
            if len(ordered) > MAX_REPORT_ROWS:
                lines += ["", f"_Showing {MAX_REPORT_ROWS} of {len(ordered)} findings. See the SARIF file for the full list._"]
            lines.append("")

    lines += ["Full SARIF results are included in this artifact.", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def write_facts(path: Path, findings: list[dict], source_root: Path, max_alerts: int, target: str) -> None:
    ordered = sorted(findings, key=sort_key)
    selected = ordered[:max_alerts]
    lines = [f"# CodeQL triage facts for `{target}`" if target else "# CodeQL triage facts", ""]
    lines.append(f"- **Total findings:** {len(findings)}")
    lines.append(f"- **Findings included below:** {len(selected)} (highest severity first)")
    lines.append("")
    if not selected:
        lines += ["No findings to triage.", ""]
    for i, f in enumerate(selected, 1):
        lines.append(f"### Finding {i}: `{f['rule_id']}` ({f['level'].upper()})")
        if f["rule_desc"]:
            lines.append(f"- **Rule:** {f['rule_desc']}")
        lines.append(f"- **Message:** {' '.join(f['message'].split())[:500]}")
        if f["cwe"]:
            lines.append(f"- **CWE:** {', '.join(f['cwe'])}")
        lines.append(f"- **Location:** `{f['path']}` (lines {f['start']}-{f['end']})")
        lines.append("")
        source = resolve_source(source_root, f["path"])
        if source is not None:
            ext = Path(f["path"]).suffix.lstrip(".")
            lang = "c" if ext in ("c", "h", "cpp", "hpp", "cc", "cxx") else ext or "text"
            lines += ["**Source code context:**", f"```{lang}", code_snippet(source, f["start"], f["end"]), "```"]
        else:
            lines.append("> Source file not available in the workspace; judge from the message only.")
        lines += ["", "---", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a CodeQL report and AI-triage facts from SARIF.")
    parser.add_argument("--sarif-dir", default="sarif-results", help="Directory containing *.sarif files")
    parser.add_argument("--source-root", default=".", help="Root used to locate flagged source files")
    parser.add_argument("--report", required=True, help="Output path for the findings report")
    parser.add_argument("--facts", required=True, help="Output path for the AI-triage facts")
    parser.add_argument("--max-alerts", type=int, default=15, help="Max findings (with code) to include in the facts")
    parser.add_argument("--target", default="", help="Scanned target, e.g. owner/repo@ref")
    parser.add_argument("--language", default="", help="Analyzed language(s)")
    parser.add_argument("--github-output", action="store_true", help="Append counts to $GITHUB_OUTPUT")
    args = parser.parse_args()

    findings, sarif_found = load_findings(Path(args.sarif_dir))

    report_path, facts_path = Path(args.report), Path(args.facts)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    facts_path.parent.mkdir(parents=True, exist_ok=True)
    write_report(report_path, findings, sarif_found, args.target, args.language)
    write_facts(facts_path, findings, Path(args.source_root), args.max_alerts, args.target)

    if args.github_output and os.environ.get("GITHUB_OUTPUT"):
        counts = {level: sum(1 for f in findings if f["level"] == level) for level in LEVELS}
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"sarif_found={'true' if sarif_found else 'false'}\n")
            out.write(f"total={len(findings)}\n")
            for level in LEVELS:
                out.write(f"{level}={counts[level]}\n")

    print(f"Wrote {report_path} and {facts_path} ({len(findings)} findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
