"""Logo extraction constants, keyword lists, and data models."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from soclens.core_config.config import (
    get_logo_overrides_file,
    get_rf_verify_ssl,
)

logger = logging.getLogger("soclens.logos.extractor")


DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

DEFAULT_IGNORED_DOMAINS: frozenset[str] = frozenset({"slack.com", "service-now.com"})

# Promotional and non-brand marketing banner keywords
PROMO_KEYWORDS: dict[str, str] = {
    "slider": "Hero/Slider banner",
    "slideshow": "Slideshow banner",
    "carousel": "Carousel slide",
    "hero": "Hero marketing image",
    "banner": "Promotional/marketing banner",
    "billboard": "Billboard ad",
    "promo": "Promotional campaign graphic",
    "promotion": "Promotional campaign graphic",
    "campaign": "Marketing campaign graphic",
    "ad-banner": "Ad banner",
    "advertisement": "Advertisement graphic",
    "special-offer": "Special promotional offer",
    "specialoffer": "Special promotional offer",
    "checking": "Banking product/promotion graphic",
    "savings": "Banking product/promotion graphic",
    "rate": "Interest rate table/promo graphic",
    "cd-rate": "CD rate promo graphic",
    "loan-special": "Loan promotion graphic",
    "mortgage-rate": "Mortgage rate graphic",
    "food-container": "Promotional giveaway graphic",
    "credit-card-offer": "Credit card promotion",
    "bftc": "Community initiative/giveaway graphic",
    "community-logo": "Community program graphic",
    "giveaway": "Promotional giveaway graphic",
    "donation": "Charity/Donation program graphic",
    "mortgage": "Mortgage product/promotion graphic",
    "heloc": "HELOC promotion graphic",
    "auto-loan": "Auto loan promotion graphic",
    "autoloan": "Auto loan promotion graphic",
    "home-equity": "Home equity loan graphic",
    "homeequity": "Home equity loan graphic",
    "cd-special": "CD special rate graphic",
    "certificate-of-deposit": "CD promo graphic",
    "money-market": "Money market promotion graphic",
    "moneymarket": "Money market promotion graphic",
    "hsa": "Health savings account graphic",
    "ira": "IRA retirement account graphic",
    "refinance": "Loan refinance graphic",
    "checking-account": "Checking account promo graphic",
    "savings-account": "Savings account promo graphic",
    "rewards-checking": "Rewards checking promo graphic",
    "card-control": "Card control app graphic",
    "bill-pay": "Bill pay feature graphic",
    "direct-deposit": "Direct deposit promo graphic",
    "estatements": "eStatements promo graphic",
    "e-statements": "eStatements promo graphic",
    "wire-transfer": "Wire transfer service graphic",
}

# UI / Navigation icon keywords
UI_ICON_KEYWORDS: dict[str, str] = {
    "search-icon": "Search icon",
    "magnifying-glass": "Magnifying glass icon",
    "hamburger-menu": "Hamburger menu icon",
    "menu-icon": "Menu icon",
    "chevron": "Chevron/arrow icon",
    "caret": "Caret icon",
    "arrow-left": "Arrow navigation icon",
    "arrow-right": "Arrow navigation icon",
    "arrow-down": "Arrow navigation icon",
    "arrow-up": "Arrow navigation icon",
    "search": "Search icon",
    "menu": "Menu icon",
    "close-icon": "Close icon",
    "close-button": "Close button",
    "spinner": "Loading spinner",
    "loading": "Loading indicator",
    "spacer": "Spacer graphic",
    "blank.gif": "Blank placeholder graphic",
    "pixel.gif": "Tracking pixel",
    "pause": "Media playback pause icon",
    "play": "Media playback play icon",
    "nav-link-arrow": "Navigation link arrow icon",
    "nav-arrow": "Navigation arrow icon",
    "icon-size-xsmall": "Extra-small UI icon",
}

# Layout-only keywords that may be bypassed ONLY when explicitly part of an image filename
# like 'banner-logo.png'. Banking-product, offer, and UI icon keywords are NEVER bypassed.
_BYPASSABLE_LAYOUT_PROMO_KEYWORDS: frozenset[str] = frozenset({"banner", "hero", "billboard"})

# Keywords that require word-boundary regex matching even if length > 4
_WORD_BOUNDARY_KEYWORDS: frozenset[str] = frozenset(
    {
        "award",
        "awards",
        "rating",
        "ratings",
        "search",
        "menu",
        "banner",
        "hero",
        "slider",
        "winner",
        "discover",
        "threads",
        "spinner",
        "loading",
        "spacer",
        "promo",
        "bcorp",
        "play",
        "pause",
        "clients",
        "kofe",
        "imarc",
    }
)

EXCLUSION_KEYWORDS: dict[str, str] = {
    # Deposit Insurance & Regulatory Disclosures
    "fdic": "FDIC logo/text",
    "member fdic": "FDIC logo/text",
    "memberfdic": "FDIC logo/text",
    "ncua": "NCUA logo/text",
    "ncusif": "NCUA insurance (NCUSIF) logo/text",
    "insured by ncua": "NCUA insurance logo/text",
    "equal housing": "Equal Housing Lender logo/text",
    "equalhousing": "Equal Housing Lender logo/text",
    "equal housing lender": "Equal Housing Lender logo/text",
    "equal housing opportunity": "Equal Housing Opportunity logo/text",
    "housing lender": "Equal Housing Lender logo/text",
    "housinglender": "Equal Housing Lender logo/text",
    "ehl": "Equal Housing Lender logo/text",
    "eho": "Equal Housing Opportunity logo/text",
    "nmls": "NMLS logo/text",
    "nmls consumer access": "NMLS Consumer Access badge",
    "nmlsconsumeraccess": "NMLS Consumer Access badge",
    "consumer access": "NMLS Consumer Access badge",
    "dif": "Depositors Insurance Fund (DIF) logo/text",
    "member dif": "Depositors Insurance Fund (DIF) logo/text",
    "depositors insurance fund": "Depositors Insurance Fund (DIF) logo/text",
    "msic": "Massachusetts Credit Union Share Insurance (MSIC) logo/text",
    "share insurance": "Share insurance disclosure",
    "asi": "American Share Insurance (ASI) logo/text",
    "american share insurance": "American Share Insurance (ASI) logo/text",
    "esi": "Excess Share Insurance (ESI) logo/text",
    "excess share insurance": "Excess Share Insurance (ESI) logo/text",
    "sipc": "SIPC logo/text",
    "sba": "Small Business Administration (SBA) badge",
    "sba preferred lender": "Small Business Administration (SBA) badge",
    "cfpb": "Consumer Financial Protection Bureau (CFPB) badge",
    "fincen": "FinCEN compliance badge",
    "usa patriot act": "USA PATRIOT Act notice/badge",
    "patriot act": "USA PATRIOT Act notice/badge",
    "federal reserve": "Federal Reserve Member badge",
    "member federal reserve": "Federal Reserve Member badge",
    # ATM & Interbank Networks
    "allpoint": "ATM network: Allpoint",
    "moneypass": "ATM network: MoneyPass",
    "money pass": "ATM network: MoneyPass",
    "co-op shared branch": "CO-OP Shared Branch logo/text",
    "coop shared branch": "CO-OP Shared Branch logo/text",
    "co-op branch": "CO-OP Shared Branch logo/text",
    "coop branch": "CO-OP Shared Branch logo/text",
    "co-op atm": "ATM network: CO-OP ATM",
    "coop atm": "ATM network: CO-OP ATM",
    "co-op network": "ATM network: CO-OP Network",
    "coop network": "ATM network: CO-OP Network",
    "nyce": "ATM/Debit network: NYCE",
    "star network": "ATM/Debit network: STAR",
    "pulse network": "ATM/Debit network: PULSE",
    "cirrus": "ATM network: Cirrus",
    "plus network": "ATM network: Plus",
    "sum atm": "ATM network: SUM",
    "sum network": "ATM network: SUM",
    "accel network": "Payment/ATM network: Accel",
    "accel debit": "Payment/ATM network: Accel",
    "accel payment": "Payment/ATM network: Accel",
    "affn": "Armed Forces Financial Network (AFFN)",
    # Core Banking & Digital Banking Platforms
    "jack henry": "Core banking platform: Jack Henry",
    "jackhenry": "Core banking platform: Jack Henry",
    "banno": "Digital banking platform: Banno (Jack Henry)",
    "symitar": "Credit union platform: Symitar (Jack Henry)",
    "profitstars": "Fintech platform: ProfitStars (Jack Henry)",
    "fiserv": "Core banking platform: Fiserv",
    "fidelity national information": "Core banking platform: FIS",
    "q2": "Digital banking platform: Q2",
    "alkami": "Digital banking platform: Alkami",
    "narmi": "Digital banking platform: Narmi",
    "apiture": "Digital banking platform: Apiture",
    "finastra": "Core banking platform: Finastra",
    "meridianlink": "Lending platform: MeridianLink",
    "blend mortgage": "Lending platform: Blend",
    "blend lending": "Lending platform: Blend",
    "blend loan": "Lending platform: Blend",
    "blend.com": "Lending platform: Blend",
    "blend-logo": "Lending platform: Blend",
    "plaid": "Fintech/aggregation platform: Plaid",
    "mx technologies": "Fintech platform: MX",
    "kasasa": "Rewards checking program: Kasasa",
    "savvymoney": "Credit score tool: SavvyMoney",
    "savvy money": "Credit score tool: SavvyMoney",
    # Check Printers, Marketing & Security Vendors
    "deluxe": "Check printer/partner: Deluxe",
    "harland clarke": "Check printer/marketing: Harland Clarke",
    "harlandclarke": "Check printer/marketing: Harland Clarke",
    "vericast": "Marketing/banking partner: Vericast",
    "trustwave": "Security seal: Trustwave",
    "securitymetrics": "Security/PCI seal: SecurityMetrics",
    "security metrics": "Security/PCI seal: SecurityMetrics",
    "authorizenet": "Payment gateway: Authorize.Net",
    "authorize.net": "Payment gateway: Authorize.Net",
    "fico": "Credit score badge: FICO",
    "vantagescore": "Credit score badge: VantageScore",
    "vantage score": "Credit score badge: VantageScore",
    # Accessibility Widgets
    "audioeye": "Accessibility widget: AudioEye",
    "userway": "Accessibility widget: UserWay",
    "accessibe": "Accessibility widget: accessiBe",
    "level access": "Accessibility widget: Level Access",
    "levelaccess": "Accessibility widget: Level Access",
    "essential accessibility": "Accessibility widget: Essential Accessibility",
    "monsido": "Accessibility widget: Monsido",
    "equalweb": "Accessibility widget: EqualWeb",
    # Industry Awards, Ratings, Certifications & Publications
    "forbes": "Award/Publication badge: Forbes",
    "newsweek": "Award/Publication badge: Newsweek",
    "bankrate": "Award/Rating badge: Bankrate",
    "nerdwallet": "Award/Rating badge: NerdWallet",
    "five star": "Award badge: Five Star Professional",
    "fivestar": "Award badge: Five Star Professional",
    "best bank": "Award badge: Best Bank",
    "best credit union": "Award badge: Best Credit Union",
    "banking choice": "Award badge: Banking Choice",
    "bauer financial": "Trust/Rating badge: Bauer Financial",
    "bauerfinancial": "Trust/Rating badge: Bauer Financial",
    "bestof": "Award badge",
    "best of": "Award badge",
    "winner": "Award/Winner badge",
    "award": "Award/Winner badge",
    "rating": "Trust/Rating badge",
    "gptw": "Workplace certification badge: Great Place to Work",
    "great place to work": "Workplace certification badge: Great Place to Work",
    "greatplacetowork": "Workplace certification badge: Great Place to Work",
    "top workplace": "Workplace award badge: Top Workplaces",
    "top workplaces": "Workplace award badge: Top Workplaces",
    "topworkplaces": "Workplace award badge: Top Workplaces",
    "topworkplace": "Workplace award badge: Top Workplaces",
    "twp": "Workplace award badge: Top Workplaces",
    "top ceo": "Award badge: Top CEO",
    "topceo": "Award badge: Top CEO",
    "best place to work": "Workplace award badge: Best Place to Work",
    "best places to work": "Workplace award badge: Best Place to Work",
    "bestplacestowork": "Workplace award badge: Best Place to Work",
    "best company to work": "Workplace award badge: Best Company to Work",
    "best companies to work": "Workplace award badge: Best Companies to Work",
    "american banker": "Industry award badge: American Banker",
    "americanbanker": "Industry award badge: American Banker",
    "readers choice": "Award badge: Readers Choice",
    "readerschoice": "Award badge: Readers Choice",
    "super bank": "Award badge: Super Bank",
    "superbank": "Award badge: Super Bank",
    "igel": "Award badge: IGEL Award",
    "certified workplace": "Workplace certification badge",
    "certification": "Certification badge",
    "accredited": "Accreditation badge",
    "accreditation": "Accreditation badge",
    "honoree": "Award/Honoree badge",
    "b-corp": "Certification badge: B Corp",
    "b corp": "Certification badge: B Corp",
    "bcorp": "Certification badge: B Corp",
    # Social Media Networks
    "facebook": "Social media: Facebook",
    "fb logo": "Social media: Facebook",
    "fb-logo": "Social media: Facebook",
    "twitter": "Social media: Twitter",
    "x logo": "Social media: Twitter/X",
    "x-logo": "Social media: Twitter/X",
    "linkedin": "Social media: LinkedIn",
    "instagram": "Social media: Instagram",
    "youtube": "Social media: YouTube",
    "pinterest": "Social media: Pinterest",
    "tiktok": "Social media: TikTok",
    "snapchat": "Social media: Snapchat",
    "vimeo": "Social media: Vimeo",
    "whatsapp": "Social media: WhatsApp",
    "telegram": "Social media: Telegram",
    "wechat": "Social media: WeChat",
    "github": "Social media: GitHub",
    "reddit": "Social media: Reddit",
    "threads": "Social media: Threads",
    "bluesky": "Social media: Bluesky",
    # Mobile App Stores
    "app store": "App store badge",
    "appstore": "App store badge",
    "play store": "App store badge",
    "playstore": "App store badge",
    "google play": "App store badge",
    "googleplay": "App store badge",
    "apple store": "App store badge",
    # Security, Verification & Compliance
    "norton": "Trust/Security badge: Norton",
    "mcafee": "Trust/Security badge: McAfee",
    "trustpilot": "Trust/Security badge: Trustpilot",
    "truste": "Trust/Security badge: TRUSTe",
    "verisign": "Trust/Security badge: VeriSign",
    "digicert": "Trust/Security badge: DigiCert",
    "entrust": "Trust/Security badge: Entrust",
    "geotrust": "Trust/Security badge: GeoTrust",
    "rapidssl": "Trust/Security badge: RapidSSL",
    "sectigo": "Trust/Security badge: Sectigo",
    "comodo": "Trust/Security badge: Comodo",
    "bbb": "Trust/Security badge: Better Business Bureau",
    "recaptcha": "Security badge: Google reCAPTCHA",
    "turnstile": "Security badge: Cloudflare Turnstile",
    "hcaptcha": "Security badge: hCaptcha",
    "cookiebot": "Cookie/Privacy banner: Cookiebot",
    "onetrust": "Cookie/Privacy banner: OneTrust",
    "optanon": "Cookie/Privacy banner: OneTrust/Optanon",
    "usercentrics": "Cookie/Privacy banner: Usercentrics",
    "intercom": "Chat widget: Intercom",
    "zendesk": "Chat widget: Zendesk",
    "soc2": "Compliance badge: SOC 2",
    "soc 2": "Compliance badge: SOC 2",
    "soc-2": "Compliance badge: SOC 2",
    "aicpa": "Compliance badge: AICPA SOC",
    "pci dss": "Compliance badge: PCI DSS",
    "pcidss": "Compliance badge: PCI DSS",
    "pci-dss": "Compliance badge: PCI DSS",
    "iso 27001": "Compliance badge: ISO 27001",
    "iso27001": "Compliance badge: ISO 27001",
    "hipaa": "Compliance badge: HIPAA",
    "fedramp": "Compliance badge: FedRAMP",
    # Payment Methods & Networks
    "visa": "Payment network: Visa",
    "mastercard": "Payment network: Mastercard",
    "master-card": "Payment network: Mastercard",
    "master card": "Payment network: Mastercard",
    "amex": "Payment network: American Express",
    "american express": "Payment network: American Express",
    "americanexpress": "Payment network: American Express",
    "discover": "Payment network: Discover",
    "discover card": "Payment network: Discover",
    "apple pay": "Payment method: Apple Pay",
    "applepay": "Payment method: Apple Pay",
    "google pay": "Payment method: Google Pay",
    "googlepay": "Payment method: Google Pay",
    "zelle": "Payment method: Zelle",
    "paypal": "Payment method: PayPal",
    "venmo": "Payment method: Venmo",
    # Third-Party Partners, Agencies, Client Showcases & Blog Tiles
    "kofe": "Financial education partner: KOFE",
    "imarc": "Web agency badge: Imarc",
    "svgrepo": "Third-party UI icon pack: SVG Repo",
    "client-logo": "Client/customer showcase logo",
    "client_icon": "Client/customer showcase icon",
    "client-icon": "Client/customer showcase icon",
    "wp-post-image": "Blog/post featured image",
    "featuredimg": "Blog/post featured image",
    "featured-image": "Blog/post featured image",
    "post-thumbnail": "Blog/post thumbnail",
}

THIRD_PARTY_BADGE_HOSTS: frozenset[str] = frozenset(
    {
        "facebook.com",
        "fbcdn.net",
        "twitter.com",
        "twimg.com",
        "x.com",
        "linkedin.com",
        "licdn.com",
        "instagram.com",
        "cdninstagram.com",
        "youtube.com",
        "ytimg.com",
        "pinterest.com",
        "tiktok.com",
        "vimeo.com",
        "reddit.com",
        "fdic.gov",
        "ncua.gov",
        "bbb.org",
        "trustpilot.com",
        "truste.com",
        "digicert.com",
        "sectigo.com",
        "norton.com",
        "mcafee.com",
        "userway.org",
        "audioeye.com",
        "accessibe.com",
        "cookiebot.com",
        "onetrust.com",
        "cookielaw.org",
        "paypalobjects.com",
        "greatplacetowork.com",
        "bauerfinancial.com",
    }
)

_RETRY_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_SVG_PRIMITIVES: frozenset[str] = frozenset(
    {"path", "rect", "circle", "ellipse", "polygon", "polyline", "line", "text", "use", "image"}
)
_REJECTED_CONTENT_TYPES: tuple[str, ...] = (
    "text/html",
    "application/xhtml+xml",
    "application/json",
    "application/javascript",
    "text/javascript",
    "application/pdf",
    "text/css",
)
_DOMAIN_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "domain",
        "domains",
        "hostname",
        "host",
        "site",
        "url",
        "entity",
        "entity name",
        "entity_name",
        "name",
    }
)
_FOOTER_NOISE_KWS: tuple[str, ...] = (
    "footer",
    "aside",
    "sidebar",
    "social",
    "badge",
    "sponsor",
    "partner",
    "award",
    "rating",
    "winner",
    "modal",
    "dialog",
    "alert",
    "popup",
    "overlay",
    "lightbox",
    "flyout",
    "drawer",
    "notice",
    "meganav",
    "mega-navigation",
    "megamenu",
    "carousel",
    "slider",
    "hero-banner",
    "clients",
    "client-logo",
    "client-logos",
    "customer-logo",
    "customers",
    "testimonial",
    "testimonials",
    "marquee",
    "post-tile",
    "post_tile",
    "blog-post",
    "news-item",
    "article-card",
    "brand-active",
    "single-brand",
    "autoplay",
    "controls",
    "nav-link-arrow",
    "nav-arrow",
)


@dataclass
class ExtractorConfig:
    """Configuration for multi-source logo discovery, HTTP fetching, and validation."""

    verify_ssl: bool | str = field(default_factory=get_rf_verify_ssl)
    timeout: float = 10.0
    max_retries: int = 2
    backoff_base: float = 0.5
    max_image_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_manifest_bytes: int = 1 * 1024 * 1024  # 1 MB
    max_workers: int = 8
    min_dimension: int = 16
    max_aspect_ratio: float = 6.0
    svg_max_aspect_ratio: float = 10.0
    horizontal_logo_max_aspect_ratio: float = 10.5
    og_max_aspect_ratio: float = 3.5
    user_agent: str = DEFAULT_USER_AGENT
    ignored_domains: frozenset[str] = DEFAULT_IGNORED_DOMAINS
    force_urls: dict[str, list[str]] = field(default_factory=dict)
    allow_urls: set[str] = field(default_factory=set)
    allow_domains: set[str] = field(default_factory=set)

    @classmethod
    def from_overrides(
        cls,
        overrides: Mapping[str, Any] | None = None,
        *,
        insecure: bool = False,
        **kwargs: Any,
    ) -> ExtractorConfig:
        """Build an ``ExtractorConfig`` merging optional JSON overrides and explicit kwargs."""
        cfg = cls(**kwargs)
        if insecure:
            cfg.verify_ssl = False
        if overrides:
            extra_ignored = {
                str(d).strip().lower()
                for d in overrides.get("ignored_domains", [])
                if str(d).strip()
            }
            if extra_ignored:
                cfg.ignored_domains = cfg.ignored_domains | extra_ignored

            raw_force = overrides.get("force_urls", {})
            if isinstance(raw_force, Mapping):
                for dom, urls in raw_force.items():
                    clean_dom = str(dom).strip().lower()
                    if isinstance(urls, str):
                        cfg.force_urls[clean_dom] = [urls]
                    elif isinstance(urls, Iterable):
                        cfg.force_urls[clean_dom] = [str(u) for u in urls if str(u).strip()]

            raw_allow = overrides.get("allow_urls", [])
            if isinstance(raw_allow, Iterable) and not isinstance(raw_allow, (str, bytes)):
                cfg.allow_urls.update(str(u).strip().lower() for u in raw_allow if str(u).strip())

            raw_allow_doms = overrides.get("allow_domains", [])
            if isinstance(raw_allow_doms, Iterable) and not isinstance(raw_allow_doms, (str, bytes)):
                cfg.allow_domains.update(
                    str(d).strip().lower() for d in raw_allow_doms if str(d).strip()
                )
        return cfg


@dataclass(frozen=True)
class ImageInfo:
    """Metadata sniffed from pure-Python magic-byte and dimension headers."""

    format: str
    mime_type: str
    width: int | None = None
    height: int | None = None


@dataclass
class ExtractedLogo:
    """A validated brand logo asset extracted from a domain."""

    domain: str
    image_url: str
    source: str
    md5: str
    sha1: str
    sha256: str
    image_info: ImageInfo | None = None
    byte_length: int = 0

    def to_legacy_dict(self) -> dict[str, str]:
        """Convert to the legacy 4-key dictionary expected by ``get_domain_image_hash``."""
        return {
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "image_url": self.image_url,
        }


@dataclass
class DomainExtractionResult:
    """Full structured result for a single domain logo extraction run."""

    domain: str
    logos: list[ExtractedLogo] = field(default_factory=list)
    to_query_count: int = 0
    domain_error: str | None = None
    image_errors: list[str] = field(default_factory=list)
    discovered_locations: list[dict[str, Any]] = field(default_factory=list)
    final_url: str | None = None

    def to_legacy_tuple(
        self,
    ) -> tuple[list[dict[str, str]], int, str | None, list[str], list[dict[str, Any]]]:
        """Return the legacy 5-tuple expected by ``get_domain_image_hash`` callers."""
        return (
            [logo.to_legacy_dict() for logo in self.logos],
            self.to_query_count,
            self.domain_error,
            self.image_errors,
            self.discovered_locations,
        )


def load_domain_overrides(file_path: str | Path | None = None) -> dict[str, Any]:
    """Load optional domain/URL override rules from JSON or configured setting."""
    raw_path = str(file_path).strip() if file_path is not None else ""
    if not raw_path:
        raw_path = get_logo_overrides_file() or ""
    if not raw_path:
        return {}

    path = Path(raw_path).expanduser()
    if not path.is_file():
        return {}

    try:
        with path.open("r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.warning("Failed to load domain overrides from '%s': %s", path, exc)
        return {}
