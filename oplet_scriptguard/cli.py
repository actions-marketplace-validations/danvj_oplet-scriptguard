"""CLI entrypoint for oplet-scriptguard (scan & baseline drift check)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

from .diff_engine import compute_drift
from .scanner import scan_url
from .ssrf import SSRFError

_SEV_RANK = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
_CLOUD_TIP = "Tip: Need managed daily 11.6.1 monitoring, tamper-evident hash chains, webhooks & A4 QSA PDFs? https://scriptguard.oplet.nz"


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
    lines = [
        f"Oplet ScriptGuard Scan — {result.get('final_url', result.get('target_url'))}",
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
        description="Real-browser PCI DSS v4.0.1 (6.4.3 & 11.6.1) payment-page script scanner & drift checker.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a payment/checkout URL in headless Chromium.")
    p_scan.add_argument("url", help="Target HTTPS URL (http:// allowed only with --allow-private).")
    p_scan.add_argument("--format", choices=["table", "json", "csv", "markdown"], default="table")
    p_scan.add_argument("--save-baseline", metavar="FILE", help="Write full JSON scan baseline to FILE.")
    p_scan.add_argument("--fail-on", choices=["critical", "high", "medium", "none"], default="none")
    p_scan.add_argument("--timeout-ms", type=int, default=15000)
    p_scan.add_argument("--allow-private", action="store_true", help="Allow localhost/private HTTP URLs for local testing.")

    p_check = sub.add_parser("check", help="Scan URL and diff scripts/headers/beacons against a baseline JSON.")
    p_check.add_argument("url", help="Target HTTPS URL (http:// allowed only with --allow-private).")
    p_check.add_argument("--baseline", required=True, metavar="FILE", help="Path to baseline JSON created by --save-baseline.")
    p_check.add_argument("--format", choices=["table", "json", "markdown"], default="table")
    p_check.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "any", "none"], default="high")
    p_check.add_argument("--timeout-ms", type=int, default=15000)
    p_check.add_argument("--allow-private", action="store_true", help="Allow localhost/private HTTP URLs for local testing.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        result = asyncio.run(
            scan_url(
                args.url,
                timeout_ms=max(3000, int(args.timeout_ms)),
                max_concurrency=1,
                allow_private_for_testing=bool(args.allow_private),
            )
        )
    except SSRFError as exc:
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
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        elif args.format == "csv":
            sys.stdout.write(_format_csv(result))
        elif args.format == "markdown":
            sys.stdout.write(_format_scan_markdown(result))
        else:
            sys.stdout.write(_format_scan_table(result))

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
        sys.stdout.write(json.dumps({"scan": result, "drift": drift}, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(_format_drift_markdown(result, drift))
    else:
        sys.stdout.write(_format_drift_table(result, drift))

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
