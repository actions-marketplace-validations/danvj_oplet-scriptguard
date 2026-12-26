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
