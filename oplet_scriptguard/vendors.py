"""Deterministic payment, analytics, security, and widget vendor classification."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

# Common multi-label public suffixes for lightweight eTLD+1 matching (no external PSL download needed).
_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.nz",
        "org.nz",
        "net.nz",
        "govt.nz",
        "ac.nz",
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "org.au",
        "gov.au",
        "co.jp",
        "com.br",
        "co.za",
        "com.sg",
        "co.in",
    }
)


@dataclass(frozen=True)
class VendorInfo:
    name: str
    category: str  # first_party | payment | security | tag_manager | analytics | widget | cdn | unknown_third_party
    risk_level: str  # LOW | MEDIUM | HIGH
    default_justification: str


_VENDOR_RULES: tuple[tuple[tuple[str, ...], VendorInfo], ...] = (
    # Payment Processors
    (
        ("js.stripe.com", "m.stripe.network", "stripe.com", "r.stripe.com", "checkout.stripe.com"),
        VendorInfo(
            "Stripe",
            "payment",
            "LOW",
            "Required PCI Level 1 payment processor SDK to tokenize cardholder data inside isolated Stripe Elements/Checkout iframes.",
        ),
    ),
    (
        ("paypal.com", "paypalobjects.com", "braintreegateway.com", "braintree-api.com"),
        VendorInfo(
            "PayPal / Braintree",
            "payment",
            "LOW",
            "Required payment gateway SDK for PayPal/Braintree checkout tokenization and buyer authentication.",
        ),
    ),
    (
        ("adyen.com", "adyenpayments.com", "checkoutshopper-live.adyen.com"),
        VendorInfo(
            "Adyen",
            "payment",
            "LOW",
            "Required payment processor Web Drop-in / Secured Fields SDK for card tokenization.",
        ),
    ),
    (
        ("squarecdn.com", "squareup.com", "pci-connect.squareup.com"),
        VendorInfo(
            "Square",
            "payment",
            "LOW",
            "Required Square Web Payments SDK for card tokenization and fraud verification.",
        ),
    ),
    (
        ("windcave.com", "paymentexpress.com"),
        VendorInfo(
            "Windcave",
            "payment",
            "LOW",
            "Required payment gateway script for NZ/AU hosted fields and 3DS authentication.",
        ),
    ),
    (
        ("checkout.com", "cdn.checkout.com", "klarna.com", "klarnacdn.net", "afterpay.com", "static.afterpay.com"),
        VendorInfo(
            "BNPL / Payment Gateway",
            "payment",
            "LOW",
            "Required checkout payment method SDK for card or buy-now-pay-later processing.",
        ),
    ),
    (
        ("pay.google.com", "applepay.cdn-apple.com", "cdn.shopify.com", "shop.app"),
        VendorInfo(
            "Wallet / Commerce Platform",
            "payment",
            "LOW",
            "Required digital wallet or hosted commerce checkout runtime.",
        ),
    ),
    # Dynamic Tag Managers (High Risk on payment pages!)
    (
        ("googletagmanager.com", "gtm.", "tealiumiq.com", "tiqcdn.com", "assets.adobedtm.com"),
        VendorInfo(
            "Tag Manager (Dynamic Loader)",
            "tag_manager",
            "HIGH",
            "WARNING: Dynamic tag managers can inject arbitrary unreviewed scripts at runtime. Remove from payment pages or strictly document controls & justify.",
        ),
    ),
    # Analytics & Ad Pixels (Medium-High risk on payment pages)
    (
        ("google-analytics.com", "analytics.google.com", "doubleclick.net", "googlesyndication.com"),
        VendorInfo(
            "Google Analytics / Ads",
            "analytics",
            "MEDIUM",
            "Conversion/analytics telemetry. Evaluate removing from payment page to reduce PCI 6.4.3 / SAQ A FAQ 1588 attack surface.",
        ),
    ),
    (
        ("connect.facebook.net", "facebook.com", "analytics.tiktok.com", "ads-twitter.com", "snap.licdn.com"),
        VendorInfo(
            "Advertising Pixel",
            "analytics",
            "HIGH",
            "Third-party advertising pixel loaded on payment page. Strongly recommend moving to server-side conversion APIs to cut Magecart/6.4.3 risk.",
        ),
    ),
    (
        ("hotjar.com", "clarity.ms", "fullstory.com", "segment.com", "cdn.segment.com", "mixpanel.com", "amplitude.com", "plausible.io"),
        VendorInfo(
            "Product Analytics / Session Replay",
            "analytics",
            "HIGH",
            "Behavioral analytics or session replay on payment page — verify strict input masking or remove from checkout.",
        ),
    ),
    # Security & Infrastructure
    (
        ("challenges.cloudflare.com", "static.cloudflareinsights.com", "cloudflare.com"),
        VendorInfo(
            "Cloudflare",
            "security",
            "LOW",
            "Bot protection (Turnstile), CDN security, or edge telemetry protecting the checkout flow.",
        ),
    ),
    (
        ("recaptcha.net", "google.com/recaptcha", "gstatic.com/recaptcha", "hcaptcha.com", "js.hcaptcha.com"),
        VendorInfo(
            "CAPTCHA / Fraud Shield",
            "security",
            "LOW",
            "Automated abuse and card-testing protection required on payment submission.",
        ),
    ),
    (
        ("sentry-cdn.com", "browser.sentry-cdn.com", "datadoghq-browser-agent.com", "js-agent.newrelic.com"),
        VendorInfo(
            "Error Monitoring / RUM",
            "security",
            "MEDIUM",
            "Client-side error monitoring to detect checkout outages. Pin with SRI where static.",
        ),
    ),
    # Support / Marketing Widgets
    (
        ("intercom.io", "widget.intercom.io", "crisp.chat", "zdassets.com", "zendesk.com", "klaviyo.com", "hs-scripts.com", "hubspot.com", "drift.com"),
        VendorInfo(
            "Customer Support / Marketing Widget",
            "widget",
            "HIGH",
            "Non-payment chat or marketing widget on payment page. Consider disabling on checkout routes to minimize PCI 6.4.3 scope.",
        ),
    ),
    # Common Static CDNs (still need SRI + justification!)
    (
        ("cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com"),
        VendorInfo(
            "Public JS CDN",
            "cdn",
            "MEDIUM",
            "Public third-party JavaScript CDN library — MUST use Subresource Integrity (SRI) sha384 hash and explicit version pinning.",
        ),
    ),
)


def registrable_domain(hostname: str) -> str:
    """Lightweight eTLD+1 extraction sufficient for first-party vs third-party classification."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LABEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def classify_url(url: str, page_hostname: str) -> VendorInfo:
    """Classify a script or network beacon URL relative to the scanned page hostname."""
    if not url or url.startswith("inline:"):
        return VendorInfo(
            "Inline Script (First-Party HTML)",
            "first_party",
            "MEDIUM",
            "Inline executable script embedded directly in the payment page HTML — must be authorized, hash-monitored, or moved to external SRI-pinned asset.",
        )

    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    full_host_path = f"{host}{parts.path}".lower()

    if registrable_domain(host) == registrable_domain(page_hostname) and host:
        return VendorInfo(
            "First-Party",
            "first_party",
            "LOW",
            "First-party application script served from the merchant domain; include in release integrity verification.",
        )

    for patterns, info in _VENDOR_RULES:
        for pat in patterns:
            if "/" in pat:
                if pat in full_host_path:
                    return info
            elif host == pat or host.endswith(f".{pat}") or (pat.endswith(".") and host.startswith(pat)):
                return info

    return VendorInfo(
        f"Unknown Third-Party ({host or 'unparsed'})",
        "unknown_third_party",
        "HIGH",
        "Unclassified third-party script or endpoint. PCI DSS 6.4.3 requires documented owner, business justification, and integrity control before authorization.",
    )
