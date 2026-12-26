"""Offline end-to-end tests for oplet-scriptguard CLI using a local HTTP fixture."""

from __future__ import annotations

import functools
import http.server
import json
import threading
from pathlib import Path

from oplet_scriptguard import cli


class _MutableHandler(http.server.BaseHTTPRequestHandler):
    state: dict = {}

    def log_message(self, fmt, *args):  # silence test stderr
        return

    def do_GET(self):
        if self.path == "/app.js":
            body = self.state["app_js"].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/evil.js":
            body = b"console.log('injected-skimmer');"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = self.state["html"].encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in self.state.get("headers", {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_server(state: dict):
    handler = type("Handler", (_MutableHandler,), {"state": state})
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}/checkout"


def test_cli_scan_formats_baseline_and_drift_detection(tmp_path: Path, capsys) -> None:
    state = {
        "headers": {
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        "html": "<!doctype html><html><head><title>Test Checkout</title></head><body><script src='/app.js'></script></body></html>",
        "app_js": "window.__checkoutReady = true;",
    }
    httpd, url = _start_server(state)
    baseline = tmp_path / "baseline.json"
    try:
        # 1. Table format + save baseline
        rc = cli.main(["scan", url, "--allow-private", "--format", "table", "--save-baseline", str(baseline)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "Oplet ScriptGuard Scan" in out
        assert "app.js" in out
        assert baseline.is_file()

        # 2. JSON format
        rc = cli.main(["scan", url, "--allow-private", "--format", "json"])
        assert rc == 0
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["stats"]["external_scripts"] == 1

        # 3. CSV format
        rc = cli.main(["scan", url, "--allow-private", "--format", "csv"])
        assert rc == 0
        csv_out = capsys.readouterr().out
        assert "draft_business_justification_6_4_3" in csv_out
        assert "app.js" in csv_out

        # 4. Markdown format
        rc = cli.main(["scan", url, "--allow-private", "--format", "markdown"])
        assert rc == 0
        md_out = capsys.readouterr().out
        assert "### Oplet ScriptGuard" in md_out

        # 5. Clean check vs baseline passes (exit 0)
        rc = cli.main(["check", url, "--allow-private", "--baseline", str(baseline), "--fail-on", "high"])
        assert rc == 0
        clean_out = capsys.readouterr().out
        assert "Status: CLEAN" in clean_out

        # 6. Mutate page: drop CSP header and inject new script -> check fails (exit 1)
        state["headers"].pop("Content-Security-Policy")
        state["html"] = (
            "<!doctype html><html><head><title>Test Checkout</title></head>"
            "<body><script src='/app.js'></script><script src='/evil.js'></script></body></html>"
        )
        rc = cli.main(["check", url, "--allow-private", "--baseline", str(baseline), "--fail-on", "high", "--format", "json"])
        assert rc == 1
        drift_json = json.loads(capsys.readouterr().out)
        assert drift_json["drift"]["drift_detected"] is True
        kinds = {e["kind"] for e in drift_json["drift"]["events"]}
        assert "script_added" in kinds
        assert "header_changed" in kinds

        # 7. --fail-on none returns 0 even with drift
        rc = cli.main(["check", url, "--allow-private", "--baseline", str(baseline), "--fail-on", "none"])
        assert rc == 0
        assert "DRIFT DETECTED" in capsys.readouterr().out

        # 8. --fail-on medium on scan without CSP exits 1
        rc = cli.main(["scan", url, "--allow-private", "--fail-on", "high"])
        assert rc == 1
        capsys.readouterr()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_cli_blocks_private_url_by_default(capsys) -> None:
    rc = cli.main(["scan", "https://127.0.0.1/checkout"])
    assert rc == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_csp_directive_scoping_ignores_style_src_unsafe_inline() -> None:
    from oplet_scriptguard.scanner import evaluate_compliance

    res = evaluate_compliance(
        {
            "headers": {
                "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
            },
            "scripts": [
                {
                    "script_type": "external",
                    "src_url": "https://shop.example/app.js",
                    "vendor": "First-Party",
                    "category": "first_party",
                    "is_third_party": False,
                    "integrity": None,
                }
            ],
            "beacons": [],
            "frames": [],
            "forms": [],
        }
    )
    assert res["score"] == 100
    assert res["grade"] == "A"
    assert not any("unsafe-inline" in f["title"] for f in res["findings"])


def test_cli_har_offline_scan_check_and_sarif(tmp_path: Path, capsys) -> None:
    import base64

    html = (
        "<!doctype html><html><head><title>Cart Checkout</title></head>"
        "<body><script src='https://js.stripe.com/v3/'></script>"
        "<script>window.boot = true;</script>"
        "<iframe src='https://js.stripe.com/frame'></iframe></body></html>"
    )
    js_body = "/* stripe stub */"
    har = {
        "log": {
            "entries": [
                {
                    "_resourceType": "document",
                    "request": {
                        "url": "https://shop.example/checkout",
                        "cookies": [{"name": "sid", "value": "SECRET_COOKIE"}],
                        "headers": [{"name": "Authorization", "value": "Bearer SECRET_TOKEN"}],
                        "postData": {"text": "password=SUPERSECRET"},
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                            {"name": "Set-Cookie", "value": "sid=SECRET_SET_COOKIE"},
                            {"name": "Strict-Transport-Security", "value": "max-age=31536000"},
                        ],
                        "content": {
                            "mimeType": "text/html",
                            "encoding": "base64",
                            "text": base64.b64encode(html.encode("utf-8")).decode("ascii"),
                        },
                    },
                },
                {
                    "_resourceType": "script",
                    "request": {"url": "https://js.stripe.com/v3/"},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                        "content": {"mimeType": "application/javascript", "text": js_body},
                    },
                },
                {
                    "_resourceType": "fetch",
                    "request": {"url": "https://api.stripe.com/v1/tokens"},
                    "response": {"status": 200, "headers": [], "content": {}},
                },
            ]
        }
    }
    har_path = tmp_path / "checkout.har"
    har_path.write_text(json.dumps(har), encoding="utf-8")
    baseline = tmp_path / "har-baseline.json"
    sarif_path = tmp_path / "out.sarif"

    rc = cli.main(
        [
            "scan",
            "--har",
            str(har_path),
            "--page-url-filter",
            "/checkout",
            "--save-baseline",
            str(baseline),
            "--format",
            "sarif",
            "--output",
            str(sarif_path),
        ]
    )
    assert rc == 0
    assert baseline.is_file()
    sarif_raw = sarif_path.read_text(encoding="utf-8")
    assert "SECRET_COOKIE" not in sarif_raw
    assert "SECRET_TOKEN" not in sarif_raw
    assert "SUPERSECRET" not in sarif_raw
    assert "SECRET_SET_COOKIE" not in sarif_raw
    sarif = json.loads(sarif_raw)
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "oplet-scriptguard"
    assert driver["version"] == "0.2.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    base_raw = baseline.read_text(encoding="utf-8")
    assert "SECRET_COOKIE" not in base_raw
    assert "SECRET_TOKEN" not in base_raw
    assert "SUPERSECRET" not in base_raw
    base_data = json.loads(base_raw)
    assert base_data["scan_source"] == "har"
    assert base_data["stats"]["external_scripts"] == 1
    assert base_data["stats"]["inline_scripts"] == 1
    assert base_data["stats"]["third_party_beacons"] == 1

    # Check drift cleanly passes (exit 0) and emits SARIF 2.1.0
    drift_sarif_path = tmp_path / "drift.sarif"
    rc = cli.main(
        [
            "check",
            "--har",
            str(har_path),
            "--baseline",
            str(baseline),
            "--format",
            "sarif",
            "--output",
            str(drift_sarif_path),
        ]
    )
    assert rc == 0
    drift_sarif = json.loads(drift_sarif_path.read_text(encoding="utf-8"))
    assert drift_sarif["version"] == "2.1.0"
    assert drift_sarif["runs"][0]["results"] == []

    # Invalid combo: both url and --har
    rc = cli.main(["scan", "https://example.com", "--har", str(har_path)])
    assert rc == 2
    capsys.readouterr()
