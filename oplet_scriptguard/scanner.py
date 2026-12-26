"""Real-browser PCI DSS v4.0.1 (6.4.3 & 11.6.1) payment-page scanner using Playwright."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import async_playwright

from .ssrf import is_public_hostname, validate_target_url
from .vendors import classify_url, registrable_domain

SECURITY_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)

MAX_SCRIPT_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap per script body
_SCAN_SEMAPHORE: asyncio.Semaphore | None = None
_SCAN_SEM_SIZE = 0


def _get_semaphore(max_concurrency: int) -> asyncio.Semaphore:
    global _SCAN_SEMAPHORE, _SCAN_SEM_SIZE
    if _SCAN_SEMAPHORE is None or _SCAN_SEM_SIZE != max_concurrency:
        _SCAN_SEMAPHORE = asyncio.Semaphore(max_concurrency)
        _SCAN_SEM_SIZE = max_concurrency
    return _SCAN_SEMAPHORE


def _parse_csp_directives(csp: str) -> dict[str, list[str]]:
    """Parse a CSP header into lowercase directive -> tokens (first directive wins per CSP3)."""
    directives: dict[str, list[str]] = {}
    for clause in (csp or "").split(";"):
        parts = clause.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name not in directives:
            directives[name] = [t.lower() for t in parts[1:]]
    return directives


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.netloc:
            return f"{parts.scheme.lower()}://{parts.netloc.lower()}"
    except ValueError:
        pass
    return ""


def _sri_sha384(data: bytes) -> str:
    digest = base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")
    return f"sha384-{digest}"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _redact_preview(text: str, limit: int = 120) -> str:
    compact = re.sub(r"\s+", " ", (text or "").strip())
    return compact[:limit] + ("..." if len(compact) > limit else "")


def evaluate_compliance(scan: dict[str, Any]) -> dict[str, Any]:
    """Deterministically score PCI DSS 6.4.3 / 11.6.1 readiness and generate CSP + SRI fixes."""
    score = 100
    findings: list[dict[str, Any]] = []
    headers = scan.get("headers") or {}
    scripts = scan.get("scripts") or []
    beacons = scan.get("beacons") or []
    frames = scan.get("frames") or []
    forms = scan.get("forms") or []

    csp = (headers.get("content-security-policy") or "").strip()
    csp_ro = (headers.get("content-security-policy-report-only") or "").strip()
    hsts = (headers.get("strict-transport-security") or "").strip()
    xfo = (headers.get("x-frame-options") or "").strip()
    xcto = (headers.get("x-content-type-options") or "").strip()
    ref_pol = (headers.get("referrer-policy") or "").strip()

    ext_scripts = [s for s in scripts if s["script_type"] == "external"]
    inline_scripts = [s for s in scripts if s["script_type"] == "inline"]
    third_party_scripts = [s for s in scripts if s["is_third_party"]]
    ext_missing_sri = [s for s in ext_scripts if s["is_third_party"] and not s.get("integrity")]
    tag_managers = [s for s in scripts if s.get("category") == "tag_manager"]
    ad_or_widget = [s for s in scripts if s.get("category") in ("analytics", "widget")]
    unknown_tp = [s for s in scripts if s.get("category") == "unknown_third_party"]

    directives = _parse_csp_directives(csp) if csp else {}

    # Header checks (11.6.1 security-impacting HTTP headers)
    if not csp:
        score -= 20
        findings.append(
            {
                "severity": "HIGH",
                "pci_clause": "6.4.3 / 11.6.1",
                "title": "Missing Content-Security-Policy (CSP) header",
                "detail": (
                    "No enforcing CSP header was returned. Without CSP restricting script-src and connect-src, "
                    "any injected script can execute and exfiltrate payment data."
                    + (" (Note: Report-Only CSP detected — good staging step, not yet enforcing.)" if csp_ro else "")
                ),
                "remediation": "Deploy the tailored strict Content-Security-Policy header generated below (start in Report-Only, verify checkout, then enforce).",
            }
        )
    else:
        script_elem_tokens = (
            directives["script-src-elem"]
            if "script-src-elem" in directives
            else (directives["script-src"] if "script-src" in directives else directives.get("default-src", []))
        )
        script_src_tokens = (
            directives["script-src"] if "script-src" in directives else directives.get("default-src", [])
        )
        has_script_nonce_or_hash = any(
            t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'"
            for t in script_elem_tokens
        )
        if "'unsafe-inline'" in script_elem_tokens and not has_script_nonce_or_hash:
            score -= 10
            findings.append(
                {
                    "severity": "MEDIUM",
                    "pci_clause": "6.4.3",
                    "title": "CSP allows 'unsafe-inline' scripts",
                    "detail": "Your Content-Security-Policy permits 'unsafe-inline' without nonces or hashes, weakening XSS and Magecart script-injection protection.",
                    "remediation": "Replace 'unsafe-inline' in script-src with cryptographic nonces or SHA-384 hashes listed in this report.",
                }
            )
        if "'unsafe-eval'" in script_src_tokens:
            score -= 8
            findings.append(
                {
                    "severity": "MEDIUM",
                    "pci_clause": "6.4.3",
                    "title": "CSP allows 'unsafe-eval'",
                    "detail": "Dynamic eval() execution expands the attack surface for injected e-skimming payloads.",
                    "remediation": "Audit dependent scripts and remove 'unsafe-eval' from script-src.",
                }
            )
        if "*" in script_elem_tokens or "*" in script_src_tokens:
            score -= 12
            findings.append(
                {
                    "severity": "HIGH",
                    "pci_clause": "6.4.3",
                    "title": "CSP script-src uses wildcard (*)",
                    "detail": "A wildcard in script-src allows loading scripts from any arbitrary attacker-controlled domain.",
                    "remediation": "Replace wildcard with the explicit origin allowlist generated below.",
                }
            )

    if not hsts:
        score -= 8
        findings.append(
            {
                "severity": "MEDIUM",
                "pci_clause": "11.6.1",
                "title": "Missing Strict-Transport-Security (HSTS) header",
                "detail": "Without HSTS, visitors risk SSL-stripping downgrade attacks on initial navigation.",
                "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            }
        )

    if not xfo and "frame-ancestors" not in directives:
        score -= 6
        findings.append(
            {
                "severity": "MEDIUM",
                "pci_clause": "11.6.1",
                "title": "Missing clickjacking defense (X-Frame-Options / frame-ancestors)",
                "detail": "Neither X-Frame-Options nor CSP frame-ancestors is set, allowing transparent iframe overlay attacks.",
                "remediation": "Add X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
            }
        )

    if xcto.lower() != "nosniff":
        score -= 4
        findings.append(
            {
                "severity": "LOW",
                "pci_clause": "11.6.1",
                "title": "Missing X-Content-Type-Options: nosniff",
                "detail": "Browsers may MIME-sniff non-script responses into executable scripts.",
                "remediation": "Add: X-Content-Type-Options: nosniff",
            }
        )

    if not ref_pol:
        score -= 2
        findings.append(
            {
                "severity": "LOW",
                "pci_clause": "11.6.1",
                "title": "Missing Referrer-Policy header",
                "detail": "Checkout URLs or query parameters could leak to third-party origins via Referer.",
                "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
            }
        )

    # Script inventory & integrity checks (6.4.3)
    if tag_managers:
        score -= 18
        findings.append(
            {
                "severity": "CRITICAL",
                "pci_clause": "6.4.3 / SAQ A FAQ 1588",
                "title": f"Dynamic tag manager detected on payment page ({len(tag_managers)} script(s))",
                "detail": "Tag managers (e.g., GTM) dynamically load arbitrary unreviewed scripts into the checkout DOM at runtime, making SRI pinning impossible and undermining SAQ A 'not susceptible to script attacks' eligibility.",
                "remediation": "Remove tag managers from checkout/payment routes entirely and move conversion events server-side.",
            }
        )

    if unknown_tp:
        score -= min(18, 6 * len(unknown_tp))
        findings.append(
            {
                "severity": "HIGH",
                "pci_clause": "6.4.3",
                "title": f"{len(unknown_tp)} unclassified third-party script(s) loaded",
                "detail": "These scripts come from unrecognized third-party hosts and must be inventoried with explicit owner, written business justification, and integrity verification.",
                "remediation": "Confirm whether each script is strictly required for payment processing; remove unnecessary ones or authorize in your 6.4.3 register.",
            }
        )

    if ext_missing_sri:
        score -= min(15, 4 * len(ext_missing_sri))
        findings.append(
            {
                "severity": "HIGH",
                "pci_clause": "6.4.3",
                "title": f"{len(ext_missing_sri)} third-party script(s) lack Subresource Integrity (SRI)",
                "detail": "External scripts loaded without integrity=\"sha384-...\" execute unchecked if the vendor CDN is compromised (note: dynamically updated SDKs like Stripe.js prohibit static SRI and rely on CSP + 11.6.1 tamper monitoring).",
                "remediation": "Add SRI hashes below for static libraries, and pair dynamic payment SDKs with strict CSP + continuous 11.6.1 drift alerts.",
            }
        )

    if ad_or_widget:
        score -= min(10, 3 * len(ad_or_widget))
        findings.append(
            {
                "severity": "MEDIUM",
                "pci_clause": "6.4.3 / SAQ A",
                "title": f"{len(ad_or_widget)} analytics, ad-pixel, or chat widget script(s) present",
                "detail": "Non-payment third-party scripts widen your PCI 6.4.3 compliance scope and Magecart exposure.",
                "remediation": "Disable chat widgets and marketing pixels on checkout routes where feasible, or document business justifications.",
            }
        )

    if inline_scripts:
        score -= min(8, 2 * len(inline_scripts))
        findings.append(
            {
                "severity": "MEDIUM",
                "pci_clause": "6.4.3",
                "title": f"{len(inline_scripts)} inline <script> block(s) executed",
                "detail": "Inline scripts bypass origin-based CSP allowlists unless covered by nonces or hashes, and must be monitored for HTML tampering under 11.6.1.",
                "remediation": "Move inline logic to external hashed JS files or pin with CSP nonces/sha384 hashes.",
            }
        )

    if not findings:
        findings.append(
            {
                "severity": "PASS",
                "pci_clause": "6.4.3 / 11.6.1",
                "title": "Strong baseline header & script hygiene observed",
                "detail": "Remember: PCI DSS 11.6.1 still requires ongoing automated change detection at least weekly (or per your Targeted Risk Analysis) with alerting and audit logs.",
                "remediation": "Enable continuous daily monitoring to preserve tamper-evident SHA-256 history.",
            }
        )
    else:
        findings.append(
            {
                "severity": "INFO",
                "pci_clause": "11.6.1",
                "title": "Point-in-time scan only — weekly tamper monitoring required",
                "detail": "A single scan documents your current 6.4.3 inventory, but PCI DSS v4.0.1 Req. 11.6.1 mandates automated change/tamper detection at least every 7 days with alerting.",
                "remediation": "Upgrade to Starter ($29/mo) for daily real-browser 11.6.1 checks, SHA-256 hash-chained evidence, and Slack/webhook alerts.",
            }
        )

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 78:
        grade = "B"
    elif score >= 62:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    # Tailored strict CSP generator from real observed origins
    script_origins = sorted({s["origin"] for s in ext_scripts if s.get("origin") and s["is_third_party"]})
    connect_origins = sorted({b["origin"] for b in beacons if b.get("origin") and b["is_third_party"]})
    frame_origins = sorted({f["origin"] for f in frames if f.get("origin") and f["is_third_party"]})
    form_origins = sorted({fm["origin"] for fm in forms if fm.get("origin") and fm["is_third_party"]})

    script_src = ["'self'"] + script_origins
    if inline_scripts:
        inline_hashes = [f"'{s['sri_sha384']}'" for s in inline_scripts[:12] if s.get("sri_sha384")]
        script_src.extend(inline_hashes)
    connect_src = ["'self'"] + connect_origins
    frame_src = ["'self'"] + frame_origins if frame_origins else ["'none'"]
    form_action = ["'self'"] + form_origins

    recommended_csp = "; ".join(
        [
            "default-src 'self'",
            f"script-src {' '.join(script_src)}",
            f"connect-src {' '.join(connect_src)}",
            f"frame-src {' '.join(frame_src)}",
            "frame-ancestors 'none'",
            f"form-action {' '.join(form_action)}",
            "object-src 'none'",
            "base-uri 'self'",
            "upgrade-insecure-requests",
        ]
    )

    # SRI patch snippets for external scripts missing integrity
    sri_patches = []
    for s in ext_scripts:
        if not s.get("integrity") and s.get("sri_sha384"):
            dynamic_note = s.get("vendor") in ("Stripe", "PayPal / Braintree", "Adyen", "Square", "Tag Manager (Dynamic Loader)")
            sri_patches.append(
                {
                    "src_url": s["src_url"],
                    "vendor": s["vendor"],
                    "is_third_party": s["is_third_party"],
                    "dynamic_warning": dynamic_note,
                    "snippet": (
                        f'<script src="{s["src_url"]}" '
                        f'integrity="{s["sri_sha384"]}" '
                        f'crossorigin="anonymous"></script>'
                    ),
                    "sri_sha384": s["sri_sha384"],
                }
            )

    if tag_managers or unknown_tp or not csp:
        saq_guidance = (
            "Caution: Under PCI DSS v4.0.1 SAQ A Revision 1 (FAQ 1588), merchants claiming SAQ A must confirm their site "
            "is 'not susceptible to attacks from scripts that could affect the e-commerce system(s)'. Dynamic tag managers, "
            "unclassified third-party scripts, or missing CSP weaken that attestation and may push you toward SAQ A-EP/D controls (full 6.4.3 & 11.6.1)."
        )
    else:
        saq_guidance = (
            "Baseline posture looks cleaner, but confirm with your QSA/acquirer whether your checkout architecture falls under "
            "SAQ A (Rev 1 FAQ 1588 script-attack eligibility) or SAQ A-EP (full 6.4.3 & 11.6.1 monitoring required)."
        )

    return {
        "score": score,
        "grade": grade,
        "findings": findings,
        "recommended_csp": recommended_csp,
        "sri_patches": sri_patches,
        "saq_guidance": saq_guidance,
        "stats": {
            "total_scripts": len(scripts),
            "external_scripts": len(ext_scripts),
            "inline_scripts": len(inline_scripts),
            "third_party_scripts": len(third_party_scripts),
            "missing_sri_count": len(ext_missing_sri),
            "tag_manager_count": len(tag_managers),
            "unknown_third_party_count": len(unknown_tp),
            "third_party_beacons": len({b["origin"] for b in beacons if b.get("is_third_party")}),
            "third_party_frames": len(frame_origins),
        },
    }


async def scan_url(
    raw_url: str,
    *,
    timeout_ms: int = 15000,
    max_concurrency: int = 2,
    allow_private_for_testing: bool = False,
) -> dict[str, Any]:
    """Load raw_url in fresh headless Chromium and collect PCI DSS 6.4.3 / 11.6.1 telemetry."""
    target_url = validate_target_url(raw_url, allow_private_for_testing=allow_private_for_testing)
    target_parts = urlsplit(target_url)
    target_host = (target_parts.hostname or "").lower()

    sem = _get_semaphore(max_concurrency)
    async with sem:
        captured_scripts: dict[str, dict[str, Any]] = {}
        beacons: list[dict[str, Any]] = []
        seen_beacons: set[tuple[str, str]] = set()
        redirect_chain: list[str] = []
        blocked_requests: list[str] = []
        doc_headers: dict[str, str] = {}
        http_status = 0
        final_url = target_url
        dom_script_attrs: dict[str, dict[str, Any]] = {}
        inline_scripts_raw: list[dict[str, Any]] = []
        frames_raw: list[str] = []
        forms_raw: list[str] = []
        page_title = ""

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--disable-extensions",
                ],
            )
            try:
                context = await browser.new_context(
                    ignore_https_errors=False,
                    java_script_enabled=True,
                    viewport={"width": 1440, "height": 900},
                    user_agent=(
                        "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OpletScriptGuard/1.0"
                    ),
                )
                page = await context.new_page()

                async def _route_guard(route) -> None:
                    req = route.request
                    rurl = req.url
                    rparts = urlsplit(rurl)
                    if rparts.scheme in ("data", "blob", "about"):
                        await route.continue_()
                        return
                    if not allow_private_for_testing:
                        if rparts.scheme not in ("https", "http"):
                            blocked_requests.append(rurl)
                            await route.abort("blockedbyclient")
                            return
                        if not is_public_hostname(rparts.hostname):
                            blocked_requests.append(rurl)
                            await route.abort("blockedbyclient")
                            return
                    if req.resource_type in ("image", "media", "font"):
                        await route.abort()
                        return
                    await route.continue_()

                await page.route("**/*", _route_guard)

                async def _on_request(req) -> None:
                    if req.resource_type in ("xhr", "fetch", "ping", "websocket", "eventsource"):
                        orig = _origin(req.url)
                        key = (req.resource_type, orig or req.url)
                        if orig and key not in seen_beacons and len(beacons) < 100:
                            seen_beacons.add(key)
                            vinfo = classify_url(req.url, target_host)
                            beacons.append(
                                {
                                    "resource_type": req.resource_type,
                                    "origin": orig,
                                    "url": req.url[:240],
                                    "vendor": vinfo.name,
                                    "is_third_party": vinfo.category != "first_party",
                                }
                            )

                async def _on_response(resp) -> None:
                    req = resp.request
                    if req.is_navigation_request() and req.frame == page.main_frame:
                        if resp.url not in redirect_chain:
                            redirect_chain.append(resp.url)
                    ctype = (resp.headers.get("content-type") or "").lower()
                    is_js = req.resource_type == "script" or "javascript" in ctype or "ecmascript" in ctype
                    if is_js and resp.status in range(200, 300) and len(captured_scripts) < 120:
                        surl = resp.url
                        try:
                            body = await resp.body()
                        except Exception:
                            return
                        if len(body) > MAX_SCRIPT_BYTES:
                            body = body[:MAX_SCRIPT_BYTES]
                        vinfo = classify_url(surl, target_host)
                        sha256_h = _sha256_hex(body)
                        sri = _sri_sha384(body)
                        captured_scripts[surl] = {
                            "script_key": surl,
                            "script_type": "external",
                            "src_url": surl,
                            "origin": _origin(surl),
                            "sha256": sha256_h,
                            "sri_sha384": sri,
                            "size_bytes": len(body),
                            "status": resp.status,
                            "content_type": ctype.split(";", 1)[0].strip(),
                            "is_third_party": vinfo.category != "first_party",
                            "vendor": vinfo.name,
                            "category": vinfo.category,
                            "risk_level": vinfo.risk_level,
                            "default_justification": vinfo.default_justification,
                            "integrity": None,
                            "crossorigin": None,
                            "nonce_present": False,
                            "preview": "",
                        }

                page.on("request", _on_request)
                page.on("response", _on_response)

                nav_resp = await page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    await page.wait_for_load_state("networkidle", timeout=min(5000, timeout_ms // 2))
                except Exception:
                    pass
                # Brief pause to catch late async payment/tag scripts
                await page.wait_for_timeout(400)

                if nav_resp is not None:
                    http_status = nav_resp.status
                    raw_hdrs = await nav_resp.all_headers()
                    for hk in SECURITY_HEADERS:
                        if hk in raw_hdrs:
                            doc_headers[hk] = raw_hdrs[hk]
                final_url = page.url

                dom_data = await page.evaluate(
                    """() => {
                        const ext = {};
                        const inline = [];
                        for (const el of document.querySelectorAll('script')) {
                            const type = (el.getAttribute('type') || '').trim().toLowerCase();
                            const src = el.getAttribute('src');
                            if (src) {
                                ext[el.src] = {
                                    integrity: el.getAttribute('integrity') || null,
                                    crossorigin: el.getAttribute('crossorigin') || null,
                                    nonce_present: Boolean(el.getAttribute('nonce') || el.nonce),
                                    async: Boolean(el.async),
                                    defer: Boolean(el.defer),
                                };
                            } else if (!type || type.includes('javascript') || type === 'module') {
                                const txt = el.textContent || '';
                                if (txt.trim().length > 0) {
                                    inline.push({ content: txt, nonce_present: Boolean(el.getAttribute('nonce') || el.nonce) });
                                }
                            }
                        }
                        const frames = Array.from(document.querySelectorAll('iframe'))
                            .map(f => f.src || '').filter(Boolean);
                        const forms = Array.from(document.querySelectorAll('form'))
                            .map(f => f.action || '').filter(Boolean);
                        return { title: document.title || '', ext, inline, frames, forms };
                    }"""
                )
                page_title = dom_data.get("title", "")[:160]
                dom_script_attrs = dom_data.get("ext", {}) or {}
                inline_scripts_raw = dom_data.get("inline", []) or []
                frames_raw = dom_data.get("frames", []) or []
                forms_raw = dom_data.get("forms", []) or []
            finally:
                await browser.close()

    final_host = (urlsplit(final_url).hostname or target_host).lower()
    final_reg = registrable_domain(final_host)

    # Merge DOM attributes into captured external scripts
    scripts_list: list[dict[str, Any]] = []
    for surl, item in sorted(captured_scripts.items(), key=lambda kv: (not kv[1]["is_third_party"], kv[0])):
        attrs = dom_script_attrs.get(surl) or {}
        if attrs:
            item["integrity"] = attrs.get("integrity")
            item["crossorigin"] = attrs.get("crossorigin")
            item["nonce_present"] = bool(attrs.get("nonce_present"))
        scripts_list.append(item)

    # Add inline executable script blocks
    for idx, blk in enumerate(inline_scripts_raw[:40], start=1):
        content_bytes = (blk.get("content") or "").encode("utf-8", errors="replace")
        sha256_h = _sha256_hex(content_bytes)
        sri = _sri_sha384(content_bytes)
        vinfo = classify_url(f"inline:{idx}", final_host)
        scripts_list.append(
            {
                "script_key": f"inline:{sha256_h[:16]}",
                "script_type": "inline",
                "src_url": f"inline-script-#{idx}",
                "origin": _origin(final_url),
                "sha256": sha256_h,
                "sri_sha384": sri,
                "size_bytes": len(content_bytes),
                "status": http_status,
                "content_type": "text/html (inline)",
                "is_third_party": False,
                "vendor": vinfo.name,
                "category": vinfo.category,
                "risk_level": "LOW" if blk.get("nonce_present") else "MEDIUM",
                "default_justification": vinfo.default_justification,
                "integrity": None,
                "crossorigin": None,
                "nonce_present": bool(blk.get("nonce_present")),
                "preview": _redact_preview(blk.get("content") or ""),
            }
        )

    frames = []
    for fu in sorted(set(frames_raw)):
        fhost = (urlsplit(fu).hostname or "").lower()
        orig = _origin(fu)
        if orig:
            frames.append(
                {
                    "url": fu[:240],
                    "origin": orig,
                    "is_third_party": registrable_domain(fhost) != final_reg,
                    "vendor": classify_url(fu, final_host).name,
                }
            )

    forms = []
    for au in sorted(set(forms_raw)):
        ahost = (urlsplit(au).hostname or "").lower()
        orig = _origin(au)
        if orig:
            forms.append(
                {
                    "action": au[:240],
                    "origin": orig,
                    "is_third_party": registrable_domain(ahost) != final_reg,
                }
            )

    result: dict[str, Any] = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "target_url": target_url,
        "final_url": final_url,
        "hostname": final_host,
        "page_title": page_title,
        "http_status": http_status,
        "redirect_chain": redirect_chain[:10],
        "blocked_requests_count": len(blocked_requests),
        "headers": doc_headers,
        "scripts": scripts_list,
        "beacons": beacons,
        "frames": frames,
        "forms": forms,
    }
    result.update(evaluate_compliance(result))
    return result
