"""PCI DSS v4.0.1 Requirement 11.6.1 drift/tamper detection and hash chaining."""

from __future__ import annotations

import hashlib
import json
from typing import Any

_SEVERITY_RANK = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
_CRITICAL_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
)


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_chain_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute tamper-evident SHA-256 chain link."""
    raw = f"{prev_hash}:{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_hash_chain(runs: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Verify ascending list of monitor_runs dicts (`prev_chain_hash`, `chain_hash`, `chain_payload`).

    Returns (is_valid, first_bad_index_or_None).
    """
    expected_prev = "0" * 64
    for idx, run in enumerate(runs):
        if run.get("prev_chain_hash") != expected_prev:
            return False, idx
        payload = run.get("chain_payload")
        if payload is None:
            payload = {
                "monitor_id": run["monitor_id"],
                "scan_id": run["scan_id"],
                "created_at": run["created_at"],
                "drift_detected": bool(run["drift_detected"]),
                "max_severity": run["max_severity"],
                "result_sha256": run.get("result_sha256", ""),
            }
        recomputed = compute_chain_hash(expected_prev, payload)
        if run.get("chain_hash") != recomputed:
            return False, idx
        expected_prev = recomputed
    return True, None


def _index_scripts(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    idx: dict[str, dict[str, Any]] = {}
    for s in scan.get("scripts", []):
        key = s.get("script_key") or s.get("src_url") or f"inline:{s.get('sha256', '')[:16]}"
        idx[key] = s
    return idx


def _max_sev(events: list[dict[str, Any]]) -> str:
    best = "NONE"
    for ev in events:
        sev = ev.get("severity", "INFO")
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(best, 0):
            best = sev
    return best


def compute_drift(
    baseline_scan: dict[str, Any],
    current_scan: dict[str, Any],
    authorized_scripts: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compare current real-browser scan against baseline and authorized 6.4.3 registry."""
    auth = authorized_scripts or {}
    events: list[dict[str, Any]] = []

    base_scripts = _index_scripts(baseline_scan)
    curr_scripts = _index_scripts(current_scan)

    # 1. Added & modified scripts
    for key, cur in curr_scripts.items():
        base = base_scripts.get(key)
        reg = auth.get(key)
        is_third_party = bool(cur.get("is_third_party"))
        is_inline = cur.get("script_type") == "inline"

        if base is None:
            if reg and reg.get("authorized") and reg.get("approved_sha256") == cur.get("sha256"):
                continue
            if is_inline:
                sev = "CRITICAL"
                summary = f"New inline script detected on payment page ({cur.get('size_bytes', 0)} bytes)."
            elif is_third_party:
                sev = "CRITICAL"
                summary = f"New unauthorized third-party script loaded: {cur.get('src_url')} ({cur.get('vendor')})."
            else:
                sev = "MEDIUM"
                summary = f"New first-party script loaded: {cur.get('src_url')}."
            events.append(
                {
                    "kind": "script_added",
                    "severity": sev,
                    "pci_clause": "6.4.3 / 11.6.1",
                    "target": cur.get("src_url") or key,
                    "summary": summary,
                    "before": None,
                    "after": cur.get("sha256"),
                }
            )
            continue

        # Present in baseline — check hash & SRI attribute changes
        expected_hash = (
            reg.get("approved_sha256")
            if (reg and reg.get("authorized") and reg.get("approved_sha256"))
            else base.get("sha256")
        )
        if expected_hash and cur.get("sha256") and cur.get("sha256") != expected_hash:
            sev = "CRITICAL" if is_third_party else "MEDIUM"
            events.append(
                {
                    "kind": "script_hash_changed",
                    "severity": sev,
                    "pci_clause": "11.6.1",
                    "target": cur.get("src_url") or key,
                    "summary": (
                        f"SHA-256 content changed for {'third-party' if is_third_party else 'first-party'} "
                        f"script {cur.get('src_url')} — potential unauthorized modification or unlogged deploy."
                    ),
                    "before": expected_hash,
                    "after": cur.get("sha256"),
                }
            )

        if base.get("integrity") and not cur.get("integrity"):
            events.append(
                {
                    "kind": "sri_removed",
                    "severity": "HIGH",
                    "pci_clause": "6.4.3",
                    "target": cur.get("src_url") or key,
                    "summary": f"Subresource Integrity (SRI) attribute removed from {cur.get('src_url')}.",
                    "before": base.get("integrity"),
                    "after": None,
                }
            )

    # 2. Removed scripts
    for key, base in base_scripts.items():
        if key not in curr_scripts:
            events.append(
                {
                    "kind": "script_removed",
                    "severity": "INFO",
                    "pci_clause": "6.4.3",
                    "target": base.get("src_url") or key,
                    "summary": f"Script no longer observed: {base.get('src_url') or key}.",
                    "before": base.get("sha256"),
                    "after": None,
                }
            )

    # 3. Security-impacting HTTP headers
    base_hdrs = {k.lower(): (v or "") for k, v in (baseline_scan.get("headers") or {}).items()}
    curr_hdrs = {k.lower(): (v or "") for k, v in (current_scan.get("headers") or {}).items()}
    all_hdr_keys = sorted(set(base_hdrs) | set(curr_hdrs))
    for hdr in all_hdr_keys:
        bval = base_hdrs.get(hdr, "").strip()
        cval = curr_hdrs.get(hdr, "").strip()
        if bval == cval:
            continue
        if bval and not cval and hdr in _CRITICAL_HEADERS:
            sev = "HIGH"
            summary = f"Security-impacting HTTP header '{hdr}' was REMOVED from payment page response."
        elif hdr in _CRITICAL_HEADERS:
            sev = "HIGH" if ("unsafe-inline" in cval and "unsafe-inline" not in bval) or ("unsafe-eval" in cval and "unsafe-eval" not in bval) else "MEDIUM"
            summary = f"Security-impacting HTTP header '{hdr}' changed."
        else:
            sev = "LOW"
            summary = f"HTTP header '{hdr}' changed."
        events.append(
            {
                "kind": "header_changed",
                "severity": sev,
                "pci_clause": "11.6.1",
                "target": hdr,
                "summary": summary,
                "before": bval or None,
                "after": cval or None,
            }
        )

    # 4. Outbound third-party beacon origins (exfiltration watch)
    base_beacons = {
        b["origin"] for b in (baseline_scan.get("beacons") or []) if b.get("is_third_party") and b.get("origin")
    }
    curr_beacons = {
        b["origin"] for b in (current_scan.get("beacons") or []) if b.get("is_third_party") and b.get("origin")
    }
    for origin in sorted(curr_beacons - base_beacons):
        events.append(
            {
                "kind": "beacon_added",
                "severity": "CRITICAL",
                "pci_clause": "11.6.1",
                "target": origin,
                "summary": f"New third-party outbound network destination observed (potential data exfiltration): {origin}.",
                "before": None,
                "after": origin,
            }
        )

    actionable = [e for e in events if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL")]
    return {
        "drift_detected": bool(actionable),
        "event_count": len(events),
        "actionable_count": len(actionable),
        "max_severity": _max_sev(events),
        "events": events,
    }
