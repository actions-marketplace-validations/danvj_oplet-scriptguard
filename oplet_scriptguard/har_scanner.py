"""Privacy-first offline HTTP Archive (.har) scanner for PCI DSS v4.0.1 (6.4.3 & 11.6.1).

Supports behind-login SaaS billing pages and WooCommerce/Shopify checkout pages that redirect
when visited without a session cookie or cart item.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from .scanner import (
    MAX_SCRIPT_BYTES,
    SECURITY_HEADERS,
    _origin,
    _redact_preview,
    _sha256_hex,
    _sri_sha384,
    evaluate_compliance,
)
from .vendors import classify_url, registrable_domain

MAX_HAR_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
MAX_SCRIPTS = 120
MAX_BEACONS = 100

_SENSITIVE_HEADERS = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-csrf-token",
        "x-xsrf-token",
    }
)


class HARError(ValueError):
    """Raised when an uploaded HAR file is malformed or contains no HTML document."""


class _HTMLDocumentExtractor(HTMLParser):
    """Extract title, external/inline scripts, iframes, and forms from captured HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self._in_script = False
        self._cur_script_attrs: dict[str, str] = {}
        self._cur_script_parts: list[str] = []
        self.ext_scripts: list[dict[str, Any]] = []
        self.inline_scripts: list[dict[str, Any]] = []
        self.frames: list[str] = []
        self.forms: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t == "script":
            self._in_script = True
            self._cur_script_attrs = attr_map
            self._cur_script_parts = []
        elif t == "iframe":
            src = (attr_map.get("src") or "").strip()
            if src:
                self.frames.append(src)
        elif t == "form":
            action = (attr_map.get("action") or "").strip()
            if action:
                self.forms.append(action)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script" and self._in_script:
            self._in_script = False
            attrs = self._cur_script_attrs
            src = (attrs.get("src") or "").strip()
            stype = (attrs.get("type") or "").strip().lower()
            nonce_present = bool((attrs.get("nonce") or "").strip())
            if src:
                self.ext_scripts.append(
                    {
                        "src": src,
                        "integrity": (attrs.get("integrity") or "").strip() or None,
                        "crossorigin": (attrs.get("crossorigin") or "").strip() or None,
                        "nonce_present": nonce_present,
                    }
                )
            elif not stype or "javascript" in stype or stype == "module":
                content = "".join(self._cur_script_parts)
                if content.strip():
                    self.inline_scripts.append(
                        {"content": content, "nonce_present": nonce_present}
                    )
            self._cur_script_attrs = {}
            self._cur_script_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        elif self._in_script:
            self._cur_script_parts.append(data)


def _headers_map(headers_list: Any) -> dict[str, str]:
    """Build lowercase header map while strictly discarding sensitive auth/cookie headers."""
    out: dict[str, str] = {}
    if not isinstance(headers_list, list):
        return out
    for h in headers_list:
        if not isinstance(h, dict):
            continue
        name = str(h.get("name") or "").strip().lower()
        if not name or name.startswith(":") or name in _SENSITIVE_HEADERS:
            continue
        val = str(h.get("value") or "")
        if name in out:
            out[name] = f"{out[name]}; {val}"
        else:
            out[name] = val
    return out


def _decode_content_bytes(content: Any) -> bytes:
    if not isinstance(content, dict):
        return b""
    text = content.get("text")
    if not isinstance(text, str) or not text:
        return b""
    encoding = str(content.get("encoding") or "").strip().lower()
    if encoding == "base64":
        try:
            return base64.b64decode(text, validate=False)
        except Exception:
            return b""
    return text.encode("utf-8", errors="replace")


def _entry_mime(resp: dict[str, Any], hdrs: dict[str, str]) -> str:
    content = resp.get("content")
    mime = ""
    if isinstance(content, dict):
        mime = str(content.get("mimeType") or "").strip().lower()
    if not mime:
        mime = hdrs.get("content-type", "").lower()
    return mime.split(";", 1)[0].strip()


def scan_har_dict(har_data: dict[str, Any], *, page_url_filter: str = "") -> dict[str, Any]:
    """Parse a HAR JSON dictionary into the standard ScriptGuard scan result schema.

    Privacy guarantee: cookies, postData, Authorization, Cookie, Set-Cookie, and CSRF/API-key
    headers are never read, copied, or persisted in the returned result.
    """
    if not isinstance(har_data, dict):
        raise HARError("Invalid HAR file: expected a JSON object.")
    log = har_data.get("log")
    if not isinstance(log, dict):
        raise HARError("Invalid HAR file: missing top-level 'log' object.")
    entries = log.get("entries")
    if not isinstance(entries, list) or not entries:
        raise HARError("Invalid HAR file: 'log.entries' is empty or missing.")

    url_filter = (page_url_filter or "").strip().lower()

    # Step 1: Locate primary 2xx text/html document entry (preferring page_url_filter if supplied).
    doc_entry: dict[str, Any] | None = None
    doc_hdrs: dict[str, str] = {}
    fallback_doc: tuple[dict[str, Any], dict[str, str]] | None = None

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        resp = entry.get("response")
        if not isinstance(req, dict) or not isinstance(resp, dict):
            continue
        status = int(resp.get("status") or 0)
        if status < 200 or status >= 300:
            continue
        hdrs = _headers_map(resp.get("headers"))
        mime = _entry_mime(resp, hdrs)
        if "text/html" not in mime and "application/xhtml" not in mime:
            continue
        req_url = str(req.get("url") or "").strip()
        if not req_url:
            continue
        if url_filter:
            if url_filter in req_url.lower():
                doc_entry = entry
                doc_hdrs = hdrs
                break
            if fallback_doc is None:
                fallback_doc = (entry, hdrs)
        else:
            doc_entry = entry
            doc_hdrs = hdrs
            break

    if doc_entry is None and fallback_doc is not None:
        doc_entry, doc_hdrs = fallback_doc

    if doc_entry is None:
        raise HARError(
            "No HTTP 2xx HTML document found in HAR capture. "
            "Export the HAR with 'Preserve log' enabled after loading your checkout page."
        )

    doc_req = doc_entry.get("request") or {}
    doc_resp = doc_entry.get("response") or {}
    target_url = str(doc_req.get("url") or "").strip()
    if not target_url:
        raise HARError("Primary HTML document entry is missing its request URL.")
    parsed_target = urlsplit(target_url)
    if parsed_target.scheme.lower() not in ("http", "https") or not parsed_target.hostname:
        raise HARError(f"Unsupported document URL in HAR: {target_url[:120]}")

    final_url = target_url
    final_host = parsed_target.hostname.lower()
    final_reg = registrable_domain(final_host)
    http_status = int(doc_resp.get("status") or 200)

    security_headers: dict[str, str] = {}
    for hk in SECURITY_HEADERS:
        if hk in doc_hdrs:
            security_headers[hk] = doc_hdrs[hk]

    # Step 2: Parse captured HTML DOM (if body was included in the HAR export).
    html_bytes = _decode_content_bytes(doc_resp.get("content"))
    extractor = _HTMLDocumentExtractor()
    if html_bytes:
        try:
            extractor.feed(html_bytes.decode("utf-8", errors="replace"))
        except Exception:
            pass
    page_title = "".join(extractor.title_parts).strip()[:160]

    dom_script_attrs: dict[str, dict[str, Any]] = {}
    dom_script_urls: set[str] = set()
    for s in extractor.ext_scripts:
        resolved = urljoin(final_url, s["src"])
        dom_script_urls.add(resolved)
        dom_script_attrs[resolved] = {
            "integrity": s["integrity"],
            "crossorigin": s["crossorigin"],
            "nonce_present": s["nonce_present"],
        }

    # Step 3: Collect external scripts and outbound beacons from HAR entries.
    captured_scripts: dict[str, dict[str, Any]] = {}
    beacons: list[dict[str, Any]] = []
    seen_beacons: set[tuple[str, str]] = set()
    redirect_chain: list[str] = [final_url]

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        resp = entry.get("response")
        if not isinstance(req, dict) or not isinstance(resp, dict):
            continue
        req_url = str(req.get("url") or "").strip()
        if not req_url:
            continue
        parsed_req = urlsplit(req_url)
        if parsed_req.scheme.lower() not in ("http", "https"):
            continue

        rtype = str(entry.get("_resourceType") or "").strip().lower()
        if rtype in ("xhr", "fetch", "ping", "websocket", "eventsource"):
            orig = _origin(req_url)
            bkey = (rtype, orig or req_url)
            if orig and bkey not in seen_beacons and len(beacons) < MAX_BEACONS:
                seen_beacons.add(bkey)
                vinfo = classify_url(req_url, final_host)
                beacons.append(
                    {
                        "resource_type": rtype,
                        "origin": orig,
                        "url": req_url[:240],
                        "vendor": vinfo.name,
                        "is_third_party": vinfo.category != "first_party",
                    }
                )

        status = int(resp.get("status") or 0)
        if not (200 <= status < 300 or status == 304):
            continue
        hdrs = _headers_map(resp.get("headers"))
        mime = _entry_mime(resp, hdrs)
        path_lower = (parsed_req.path or "").lower()
        is_js = (
            rtype == "script"
            or "javascript" in mime
            or "ecmascript" in mime
            or path_lower.endswith((".js", ".mjs"))
            or req_url in dom_script_urls
        )
        if not is_js or len(captured_scripts) >= MAX_SCRIPTS:
            continue
        if req_url in captured_scripts:
            continue

        body = _decode_content_bytes(resp.get("content"))
        if len(body) > MAX_SCRIPT_BYTES:
            body = body[:MAX_SCRIPT_BYTES]

        vinfo = classify_url(req_url, final_host)
        attrs = dom_script_attrs.get(req_url) or {}
        captured_scripts[req_url] = {
            "script_key": req_url,
            "script_type": "external",
            "src_url": req_url,
            "origin": _origin(req_url),
            "sha256": _sha256_hex(body) if body else "",
            "sri_sha384": _sri_sha384(body) if body else "",
            "size_bytes": len(body),
            "status": status,
            "content_type": mime or "application/javascript",
            "is_third_party": vinfo.category != "first_party",
            "vendor": vinfo.name,
            "category": vinfo.category,
            "risk_level": vinfo.risk_level,
            "default_justification": vinfo.default_justification,
            "integrity": attrs.get("integrity"),
            "crossorigin": attrs.get("crossorigin"),
            "nonce_present": bool(attrs.get("nonce_present")),
            "preview": "",
        }

    # Include DOM-referenced external scripts missing from network entries (e.g. disk/memory cache).
    for surl in sorted(dom_script_urls):
        if surl in captured_scripts or len(captured_scripts) >= MAX_SCRIPTS:
            continue
        parsed_s = urlsplit(surl)
        if parsed_s.scheme.lower() not in ("http", "https"):
            continue
        vinfo = classify_url(surl, final_host)
        attrs = dom_script_attrs.get(surl) or {}
        captured_scripts[surl] = {
            "script_key": surl,
            "script_type": "external",
            "src_url": surl,
            "origin": _origin(surl),
            "sha256": "",
            "sri_sha384": "",
            "size_bytes": 0,
            "status": 0,
            "content_type": "application/javascript",
            "is_third_party": vinfo.category != "first_party",
            "vendor": vinfo.name,
            "category": vinfo.category,
            "risk_level": vinfo.risk_level,
            "default_justification": vinfo.default_justification,
            "integrity": attrs.get("integrity"),
            "crossorigin": attrs.get("crossorigin"),
            "nonce_present": bool(attrs.get("nonce_present")),
            "preview": "",
        }

    scripts_list: list[dict[str, Any]] = [
        item for _, item in sorted(captured_scripts.items(), key=lambda kv: (not kv[1]["is_third_party"], kv[0]))
    ]

    # Step 4: Add up to 40 inline executable scripts extracted from the HTML document.
    for idx, blk in enumerate(extractor.inline_scripts[:40], start=1):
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

    # Step 5: Deduplicated iframes and forms resolved against document URL.
    frames: list[dict[str, Any]] = []
    seen_frames: set[str] = set()
    for raw_f in extractor.frames:
        fu = urljoin(final_url, raw_f)
        if fu in seen_frames:
            continue
        seen_frames.add(fu)
        orig = _origin(fu)
        fhost = (urlsplit(fu).hostname or "").lower()
        if orig:
            frames.append(
                {
                    "url": fu[:240],
                    "origin": orig,
                    "is_third_party": registrable_domain(fhost) != final_reg,
                    "vendor": classify_url(fu, final_host).name,
                }
            )

    forms: list[dict[str, Any]] = []
    seen_forms: set[str] = set()
    for raw_a in extractor.forms:
        au = urljoin(final_url, raw_a)
        if au in seen_forms:
            continue
        seen_forms.add(au)
        orig = _origin(au)
        ahost = (urlsplit(au).hostname or "").lower()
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
        "scan_source": "har",
        "target_url": target_url,
        "final_url": final_url,
        "hostname": final_host,
        "page_title": page_title,
        "http_status": http_status,
        "redirect_chain": redirect_chain,
        "blocked_requests_count": 0,
        "headers": security_headers,
        "scripts": scripts_list,
        "beacons": beacons,
        "frames": frames,
        "forms": forms,
    }
    result.update(evaluate_compliance(result))
    return result
