# oplet-scriptguard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/oplet-scriptguard.svg)](https://pypi.org/project/oplet-scriptguard/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)

Open-source, real-browser **PCI DSS v4.0.1 (Requirements 6.4.3 & 11.6.1)** payment-page script inventory and drift-detection CLI & GitHub Action — powered by Playwright headless Chromium.

## Why Real-Browser Inspection?

PCI DSS v4.0.1 evaluates checkout scripts and security-impacting HTTP headers **as received by the consumer's browser**, not merely in your Git repository. Compromised CDNs, CMS plugin auto-updates, and Tag Managers bypass static repo scans.

## Quickstart

```bash
pip install oplet-scriptguard
playwright install chromium

# 1. Scan a live checkout URL and save an approved baseline
oplet-scriptguard scan https://yourstore.com/checkout \
  --format table \
  --save-baseline scriptguard-baseline.json

# 2. Export a PCI 6.4.3 CSV script register
oplet-scriptguard scan https://yourstore.com/checkout --format csv > inventory-6-4-3.csv

# 3. Check for script, SRI, CSP/HSTS, or beacon drift (exit 1 on HIGH/CRITICAL)
oplet-scriptguard check https://yourstore.com/checkout \
  --baseline scriptguard-baseline.json \
  --fail-on high

# 4. Offline behind-login / cart-checkout .har scan (no browser launched)
oplet-scriptguard scan --har checkout.har --page-url-filter /checkout --format csv > inventory-6-4-3.csv

# 5. Export SARIF 2.1.0 for GitHub Code Scanning (Security tab alerts)
oplet-scriptguard scan https://yourstore.com/checkout --format sarif --output scriptguard.sarif
```

Exit codes: `0` pass, `1` threshold exceeded (finding or drift), `2` invalid input / scan error.

## GitHub Action

```yaml
name: PCI Checkout Script Check
on:
  schedule:
    - cron: "0 6 * * *" # Daily (exceeds 11.6.1 weekly mandate)
  workflow_dispatch:

jobs:
  scriptguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: danvj/oplet-scriptguard@v0.1.0
        with:
          url: https://yourstore.com/checkout
          mode: check
          baseline: scriptguard-baseline.json
          fail-on: high
```

Outputs: `grade`, `score`, `script_count`, `drift_detected`. Writes a clean Markdown summary straight to `$GITHUB_STEP_SUMMARY`.

## CLI vs. Hosted External 11.6.1 Monitoring

| Capability | `oplet-scriptguard` (MIT CLI) | [Oplet ScriptGuard Cloud](https://scriptguard.oplet.nz) |
| --- | :---: | :---: |
| Real headless Chromium 6.4.3 scan & CSV | Yes | Yes (Free) |
| Baseline drift & header diffing (11.6.1) | Yes | Yes (Daily) |
| External SHA-256 tamper-evident hash chain | Self-managed | **Managed ($29/mo)** |
| Slack / Discord / JSON webhook alerts | Custom CI | **Built-in ($29/mo)** |
| Print-ready A4 QSA PDF + tailored strict CSP | — | **$39 one-time or included** |

## Guides & Benchmark

- Source & GitHub Action: https://github.com/danvj/oplet-scriptguard
- PyPI Package: https://pypi.org/project/oplet-scriptguard/
- GitHub Actions Marketplace: https://github.com/marketplace/actions/oplet-scriptguard-pci-6-4-3-11-6-1-check
- Free online scanner: https://scriptguard.oplet.nz
- 2026 Checkout Script Security Benchmark: https://scriptguard.oplet.nz/benchmark
- PCI DSS 6.4.3 & 11.6.1 guides: https://scriptguard.oplet.nz/guides

## License

MIT — Copyright 2026 Oplet.
