"""CLI entrypoint for oplet-scriptguard (scan, check, SARIF 2.1.0, and offline --har)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .diff_engine import compute_drift
from .har_scanner import HARError, MAX_HAR_BYTES, scan_har_dict
from .scanner import scan_url
from .ssrf import SSRFError

_SEV_RANK = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
_CLOUD_TIP = "Tip: Need managed daily 11.6.1 monitoring, tamper-evident hash chains, webhooks & A4 QSA PDFs? https://scriptguard.oplet.nz"


def _slug_rule_id(prefix: str, text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "finding").lower()).strip("-")[:48]
    return f"{prefix}/{slug or 'general'}"


def _sarif_envelope(rules: list[dict[str, Any]], results: list[dict[str, Any]]) -> str:
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "oplet-scriptguard",
                        "version": __version__,
                        "informationUri": "https://scriptguard.oplet.nz/cli",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _format_scan_sarif(result: dict[str, Any]) -> str:
    target = str(result.get("final_url") or result.get("target_url") or "checkout")
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in result.get("findings") or []:
        sev = str(f.get("severity") or "INFO").upper()
        title = str(f.get("title") or "PCI DSS finding")
        clause = str(f.get("pci_clause") or "6.4.3 / 11.6.1")
        rid = _slug_rule_id("scriptguard", title)
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": title[:80],
                "shortDescription": {"text": title},
                "fullDescription": {"text": str(f.get("detail") or title)},
                "help": {"text": f"PCI DSS {clause} — {f.get('remediation') or ''}"},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "note")},
                "properties": {"tags": ["security", "pci-dss", clause]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(sev, "note"),
                "message": {"text": f"[{sev}] ({clause}) {title}: {f.get('detail') or ''}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    return _sarif_envelope(list(rules_by_id.values()), results)


def _format_drift_sarif(result: dict[str, Any], drift: dict[str, Any]) -> str:
    target = str(result.get("final_url") or result.get("target_url") or "checkout")
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for ev in drift.get("events") or []:
        sev = str(ev.get("severity") or "INFO").upper()
        kind = str(ev.get("kind") or "drift")
        summary = str(ev.get("summary") or kind)
        rid = _slug_rule_id("scriptguard-drift", kind)
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": f"Drift: {kind}"[:80],
                "shortDescription": {"text": f"PCI DSS 11.6.1 drift ({kind})"},
                "fullDescription": {"text": f"Detected payment-page drift event of kind '{kind}' relative to approved baseline."},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "note")},
                "properties": {"tags": ["security", "pci-dss", "11.6.1", "drift"]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL.get(sev, "note"),
                "message": {"text": f"[{sev}] {kind}: {summary}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    return _sarif_envelope(list(rules_by_id.values()), results)


def _format_csv(result: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "script_type",
            "src_url",
            "vendor",
            "category",
            "is_third_party",
            "risk_level",
            "sri_integrity",
            "sha256",
            "sri_sha384",
            "size_bytes",
            "draft_business_justification_6_4_3",
        ]
    )
    for s in result.get("scripts", []):
        writer.writerow(
            [
                s.get("script_type", ""),
                s.get("src_url", ""),
                s.get("vendor", ""),
                s.get("category", ""),
                "yes" if s.get("is_third_party") else "no",
                s.get("risk_level", ""),
                s.get("integrity") or "",
                s.get("sha256", ""),
                s.get("sri_sha384", ""),
                s.get("size_bytes", 0),
                s.get("default_justification", ""),
            ]
        )
    return buf.getvalue()


def _format_scan_table(result: dict[str, Any]) -> str:
    st = result.get("stats", {})
    source = " (HAR offline)" if result.get("scan_source") == "har" else ""
    lines = [
        f"Oplet ScriptGuard Scan{source} — {result.get('final_url', result.get('target_url'))}",
        f"Grade: {result.get('grade')} ({result.get('score')}/100) | HTTP {result.get('http_status')}",
        f"Scripts: {st.get('total_scripts', 0)} total | {st.get('third_party_scripts', 0)} 3P | "
        f"{st.get('missing_sri_count', 0)} 3P missing SRI | {st.get('third_party_beacons', 0)} 3P beacons",
        "",
        "Findings:",
    ]
    findings = result.get("findings") or []
    if not findings:
        lines.append("  (none)")
    for f in findings:
        lines.append(f"  [{f.get('severity')}] ({f.get('pci_clause')}) {f.get('title')}")
    lines.append("")
    lines.append("Scripts:")
    for s in result.get("scripts") or []:
        sri = "SRI" if s.get("integrity") else ("3P-NO-SRI" if s.get("is_third_party") else "1P")
        lines.append(f"  - [{s.get('risk_level')}] [{sri}] {s.get('src_url')} ({s.get('vendor')})")
    lines.append("")
    lines.append(_CLOUD_TIP)
    return "\n".join(lines) + "\n"


def _format_scan_markdown(result: dict[str, Any]) -> str:
    st = result.get("stats", {})
    lines = [
        f"### Oplet ScriptGuard — `{result.get('hostname')}` (Grade **{result.get('grade')}**, {result.get('score')}/100)",
        "",
        f"- **URL:** {result.get('final_url', result.get('target_url'))}",
        f"- **Scripts:** {st.get('total_scripts', 0)} total / {st.get('third_party_scripts', 0)} third-party / {st.get('missing_sri_count', 0)} 3P missing SRI",
        f"- **3P Beacons:** {st.get('third_party_beacons', 0)}",
        "",
        "| Severity | Clause | Finding |",
        "| --- | --- | --- |",
    ]
    for f in result.get("findings") or []:
        lines.append(f"| {f.get('severity')} | `{f.get('pci_clause')}` | {f.get('title')} |")
    lines.extend(["", f"> {_CLOUD_TIP}", ""])
    return "\n".join(lines)


def _format_drift_table(result: dict[str, Any], drift: dict[str, Any]) -> str:
    status = "DRIFT DETECTED" if drift["drift_detected"] else "CLEAN"
    lines = [
        f"Oplet ScriptGuard Drift Check — {result.get('final_url', result.get('target_url'))}",
        f"Status: {status} | Max severity: {drift['max_severity']} | Events: {drift['event_count']} ({drift['actionable_count']} actionable)",
        "",
    ]
    for ev in drift.get("events", []):
        lines.append(f"  [{ev.get('severity')}] {ev.get('kind')} — {ev.get('summary')}")
    if not drift.get("events"):
        lines.append("  No changes observed vs. baseline.")
    lines.extend(["", _CLOUD_TIP])
    return "\n".join(lines) + "\n"


def _format_drift_markdown(result: dict[str, Any], drift: dict[str, Any]) -> str:
    badge = "DRIFT DETECTED" if drift["drift_detected"] else "CLEAN"
    lines = [
        f"### Oplet ScriptGuard Drift Check — `{result.get('hostname')}` (**{badge}**)",
        "",
        f"- **Max Severity:** `{drift['max_severity']}`",
        f"- **Events:** {drift['event_count']} ({drift['actionable_count']} actionable)",
        "",
    ]
    if drift.get("events"):
        lines.extend(["| Severity | Kind | Summary |", "| --- | --- | --- |"])
        for ev in drift["events"]:
            lines.append(f"| {ev.get('severity')} | `{ev.get('kind')}` | {ev.get('summary')} |")
    else:
        lines.append("No changes observed relative to the approved baseline.")
    lines.extend(["", f"> {_CLOUD_TIP}", ""])
    return "\n".join(lines)


def _write_output(rendered: str, output_path: str | None) -> None:
    if output_path:
        op = Path(output_path)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(rendered, encoding="utf-8")
        print(f"Wrote output to {op}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)


def _write_gh_outputs(values: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if out_path:
        try:
            with open(out_path, "a", encoding="utf-8") as fh:
                for k, v in values.items():
                    fh.write(f"{k}={v}\n")
        except OSError:
            pass


def _write_gh_summary(md: str) -> None:
    sum_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if sum_path:
        try:
            with open(sum_path, "a", encoding="utf-8") as fh:
                fh.write(md + "\n")
        except OSError:
            pass


def _exceeds_scan_threshold(result: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    min_rank = _SEV_RANK[fail_on.upper()]
    for f in result.get("findings") or []:
        if _SEV_RANK.get(str(f.get("severity", "INFO")).upper(), 0) >= min_rank:
            return True
    return False


def _exceeds_drift_threshold(drift: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "any":
        return bool(drift.get("event_count", 0) > 0)
    min_rank = _SEV_RANK[fail_on.upper()]
    return _SEV_RANK.get(str(drift.get("max_severity", "NONE")).upper(), 0) >= min_rank


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oplet-scriptguard",
        description="Real-browser & offline HAR PCI DSS v4.0.1 (6.4.3 & 11.6.1) payment-page script scanner & drift checker.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a payment/checkout URL in headless Chromium or an offline .har capture.")
    p_scan.add_argument("url", nargs="?", help="Target HTTPS URL (omit when using --har).")
    p_scan.add_argument("--har", metavar="FILE", help="Offline DevTools .har file (no browser launched; strips cookies/auth).")
    p_scan.add_argument("--page-url-filter", default="", help="Optional URL substring filter when selecting HTML document from --har.")
    p_scan.add_argument("--format", choices=["table", "json", "csv", "markdown", "sarif"], default="table")
    p_scan.add_argument("--output", metavar="FILE", help="Write formatted output to FILE instead of stdout.")
    p_scan.add_argument("--save-baseline", metavar="FILE", help="Write full JSON scan baseline to FILE.")
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "none"], default="none")
    p_scan.add_argument("--timeout-ms", type=int, default=15000)
    p_scan.add_argument("--allow-private", action="store_true", help="Allow localhost/private HTTP URLs for local testing.")

    p_check = sub.add_parser("check", help="Scan URL or offline .har and diff scripts/headers/beacons against a baseline JSON.")
    p_check.add_argument("url", nargs="?", help="Target HTTPS URL (omit when using --har).")
    p_check.add_argument("--har", metavar="FILE", help="Offline DevTools .har file (no browser launched; strips cookies/auth).")
    p_check.add_argument("--page-url-filter", default="", help="Optional URL substring filter when selecting HTML document from --har.")
    p_check.add_argument("--baseline", required=True, metavar="FILE", help="Path to baseline JSON created by --save-baseline.")
    p_check.add_argument("--format", choices=["table", "json", "markdown", "sarif"], default="table")
    p_check.add_argument("--output", metavar="FILE", help="Write formatted output to FILE instead of stdout.")
    p_check.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any", "none"], default="high")
    p_check.add_argument("--timeout-ms", type=int, default=15000)
    p_check.add_argument("--allow-private", action="store_true", help="Allow localhost/private HTTP URLs for local testing.")
    return parser


def _load_har_result(har_path: str, page_url_filter: str) -> dict[str, Any]:
    hp = Path(har_path)
    if not hp.is_file():
        raise HARError(f"HAR file not found: {hp}")
    if hp.stat().st_size > MAX_HAR_BYTES:
        raise HARError("HAR file exceeds 10 MB limit.")
    try:
        har_data = json.loads(hp.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HARError(f"Invalid HAR JSON: {exc}") from exc
    return scan_har_dict(har_data, page_url_filter=page_url_filter)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if bool(args.url) == bool(args.har):
        print("Error: supply exactly one of <url> or --har FILE.", file=sys.stderr)
        return 2

    try:
        if args.har:
            result = _load_har_result(args.har, args.page_url_filter)
        else:
            result = asyncio.run(
                scan_url(
                    args.url,
                    timeout_ms=max(3000, int(args.timeout_ms)),
                    max_concurrency=1,
                    allow_private_for_testing=bool(args.allow_private),
                )
            )
    except (SSRFError, HARError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Scan error: {exc}", file=sys.stderr)
        return 2

    st = result.get("stats", {})

    if args.command == "scan":
        if args.save_baseline:
            bp = Path(args.save_baseline)
            bp.parent.mkdir(parents=True, exist_ok=True)
            bp.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

        if args.format == "json":
            rendered = json.dumps(result, indent=2) + "\n"
        elif args.format == "csv":
            rendered = _format_csv(result)
        elif args.format == "markdown":
            rendered = _format_scan_markdown(result)
        elif args.format == "sarif":
            rendered = _format_scan_sarif(result)
        else:
            rendered = _format_scan_table(result)
        _write_output(rendered, args.output)

        _write_gh_outputs(
            {
                "grade": str(result.get("grade", "")),
                "score": str(result.get("score", 0)),
                "script_count": str(st.get("total_scripts", 0)),
                "drift_detected": "false",
            }
        )
        _write_gh_summary(_format_scan_markdown(result))
        return 1 if _exceeds_scan_threshold(result, args.fail_on) else 0

    # args.command == "check"
    bp = Path(args.baseline)
    if not bp.is_file():
        print(f"Error: baseline file not found: {bp}", file=sys.stderr)
        return 2
    try:
        baseline = json.loads(bp.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Error reading baseline JSON: {exc}", file=sys.stderr)
        return 2

    drift = compute_drift(baseline, result)
    if args.format == "json":
        rendered = json.dumps({"scan": result, "drift": drift}, indent=2) + "\n"
    elif args.format == "markdown":
        rendered = _format_drift_markdown(result, drift)
    elif args.format == "sarif":
        rendered = _format_drift_sarif(result, drift)
    else:
        rendered = _format_drift_table(result, drift)
    _write_output(rendered, args.output)

    _write_gh_outputs(
        {
            "grade": str(result.get("grade", "")),
            "score": str(result.get("score", 0)),
            "script_count": str(st.get("total_scripts", 0)),
            "drift_detected": "true" if drift["drift_detected"] else "false",
        }
    )
    _write_gh_summary(_format_drift_markdown(result, drift))
    return 1 if _exceeds_drift_threshold(drift, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
