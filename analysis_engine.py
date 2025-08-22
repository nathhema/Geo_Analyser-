import re
import math
import datetime
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup
import trafilatura
import textstat
import whois


# -----------------------------
# Helper Functions
# -----------------------------

def get_domain(url: str) -> str:
    """Extract base domain from a URL, stripping subdomains like www."""
    try:
        parsed = urlparse(url)
        host = parsed.netloc or parsed.path
        # Remove port
        host = host.split(":")[0]
        # Remove leading www.
        if host.startswith("www."):
            host = host[4:]
        return host.lower()
    except Exception:
        return ""


# -----------------------------
# Analysis Functions
# -----------------------------

def analyze_on_page(html_content: str, text_content: str) -> Dict[str, float]:
    """Compute readability (0-100) and heading score (100 if exactly one <h1>, else 20)."""
    # Readability using Flesch Reading Ease (clamped to 0..100)
    try:
        readability_raw = textstat.flesch_reading_ease(text_content or "")
        if readability_raw is None or math.isnan(float(readability_raw)):
            readability_raw = 0.0
    except Exception:
        readability_raw = 0.0
    readability_score = max(0, min(100, int(round(readability_raw))))

    # Heading score
    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        h1_count = len(soup.find_all("h1"))
        heading_score = 100 if h1_count == 1 else 20
    except Exception:
        heading_score = 20

    return {
        "readability_score": float(readability_score),
        "heading_score": float(heading_score),
    }


def _is_external_link(href: str, base_domain: str) -> bool:
    if not href:
        return False
    parsed = urlparse(href)
    if parsed.scheme not in ("http", "https", ""):
        return False
    if not parsed.netloc:
        return False
    link_domain = get_domain(href)
    return link_domain and link_domain != base_domain


def _is_high_quality_domain(domain: str) -> bool:
    if not domain:
        return False
    domain = domain.lower()
    # Simple heuristics for high-quality domains
    high_quality_keywords = [
        "wikipedia.org",
        "britannica.com",
        "nature.com",
        "nih.gov",
        "ncbi.nlm.nih.gov",
        "ieee.org",
        "acm.org",
        "nasa.gov",
        "who.int",
        "un.org",
    ]
    if any(k in domain for k in high_quality_keywords):
        return True
    if domain.endswith(".edu") or domain.endswith(".gov"):
        return True
    return False


def analyze_outbound_links(html_content: str, domain: str) -> Dict[str, float]:
    """Compute link_quality_score (0-100) based on percent of external links to high-quality domains.

    If there are no external links, return a neutral score of 50.
    """
    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        links = soup.find_all("a")
        external_links = []
        for a in links:
            href = a.get("href")
            if href and href.startswith("#"):
                continue
            if href and not urlparse(href).netloc:
                # Convert relative to absolute for proper external detection
                # Requires some base URL; since we only have domain we best-effort prefix with https://
                href = urljoin("https://" + domain, href)
            if _is_external_link(href, domain):
                external_links.append(href)

        if not external_links:
            return {"link_quality_score": 50.0}

        high_quality_count = 0
        for href in external_links:
            d = get_domain(href)
            if _is_high_quality_domain(d):
                high_quality_count += 1

        percentage = high_quality_count / max(1, len(external_links))
        link_quality_score = int(round(percentage * 100))
        return {"link_quality_score": float(max(0, min(100, link_quality_score)))}
    except Exception:
        return {"link_quality_score": 50.0}


def _url_exists(url: str, timeout_seconds: int = 8) -> bool:
    try:
        resp = requests.get(url, timeout=timeout_seconds, allow_redirects=True)
        return 200 <= resp.status_code < 400
    except Exception:
        return False


def check_trust_pages(domain: str) -> Dict[str, float]:
    """Check existence of /about, /contact, /privacy-policy pages and score 0-100 equally weighted."""
    if not domain:
        return {"trust_signals_score": 0.0}

    slugs = ["about", "contact", "privacy-policy"]
    found = 0
    for slug in slugs:
        https_url = f"https://{domain}/{slug}"
        http_url = f"http://{domain}/{slug}"
        if _url_exists(https_url) or _url_exists(http_url):
            found += 1
    score = int(round((found / len(slugs)) * 100))
    return {"trust_signals_score": float(score)}


def get_domain_age(domain: str) -> Dict[str, float]:
    """Use python-whois to get domain age; score = min(age_years * 10, 100)."""
    try:
        data = whois.whois(domain)
        creation_date = data.creation_date
        # creation_date might be a list
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if not creation_date:
            return {"domain_age_score": 0.0}
        if isinstance(creation_date, str):
            # Some whois providers return a string; try parsing common ISO formats
            try:
                creation_date = datetime.datetime.fromisoformat(creation_date)
            except Exception:
                # Fallback: try a few common patterns
                for fmt in ("%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d"):
                    try:
                        creation_date = datetime.datetime.strptime(creation_date, fmt)
                        break
                    except Exception:
                        continue
        now = datetime.datetime.utcnow()
        if creation_date.tzinfo is not None:
            # convert to naive UTC
            creation_date = creation_date.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        age_days = (now - creation_date).days
        age_years = max(0.0, age_days / 365.25)
        score = int(round(min(age_years * 10.0, 100.0)))
        return {"domain_age_score": float(score)}
    except Exception:
        return {"domain_age_score": 0.0}


# -----------------------------
# Orchestrator
# -----------------------------

def run_full_analysis(url: str) -> Dict[str, Any]:
    """Run full analysis and return structured GEO Analyzer report JSON."""
    if not url:
        raise ValueError("URL is required")

    base_domain = get_domain(url)

    # Fetch HTML using trafilatura with graceful fallbacks
    html_content: Optional[str] = None
    text_content: Optional[str] = None

    try:
        downloaded = trafilatura.fetch_url(url)
        if downloaded:
            html_content = downloaded
            text_content = trafilatura.extract(downloaded) or ""
    except Exception:
        html_content = None
        text_content = None

    # Fallback to requests if needed
    if not html_content:
        try:
            resp = requests.get(url, timeout=12)
            if 200 <= resp.status_code < 400:
                html_content = resp.text
            else:
                html_content = ""
        except Exception:
            html_content = ""

    if text_content is None:
        try:
            soup = BeautifulSoup(html_content or "", "html.parser")
            # Simple text extraction
            text_content = soup.get_text(" ", strip=True)
        except Exception:
            text_content = ""

    # Individual analyses
    on_page = analyze_on_page(html_content or "", text_content or "")
    outbound = analyze_outbound_links(html_content or "", base_domain)
    trust = check_trust_pages(base_domain)
    domain_age = get_domain_age(base_domain)

    # Pillars
    content_score = int(round((on_page["readability_score"] + on_page["heading_score"]) / 2.0))
    authority_score = int(round((outbound["link_quality_score"] + trust["trust_signals_score"]) / 2.0))
    technical_score = int(round(domain_age["domain_age_score"]))

    overall_score = int(round(
        (content_score * 0.5) + (authority_score * 0.3) + (technical_score * 0.2)
    ))

    # Structure metrics
    content_metrics = [
        {"id": "readability", "label": "Readability", "value": int(round(on_page["readability_score"]))},
        {"id": "heading", "label": "Heading Structure", "value": int(round(on_page["heading_score"]))},
    ]

    authority_metrics = [
        {"id": "outbound_quality", "label": "Outbound Link Quality", "value": int(round(outbound["link_quality_score"]))},
        {"id": "trust_signals", "label": "Trust Signals", "value": int(round(trust["trust_signals_score"]))},
    ]

    technical_metrics = [
        {"id": "domain_age", "label": "Domain Age", "value": int(round(domain_age["domain_age_score"]))},
    ]

    result: Dict[str, Any] = {
        "overallScore": overall_score,
        "pillars": {
            "content": {
                "score": content_score,
                "metrics": content_metrics,
            },
            "authority": {
                "score": authority_score,
                "metrics": authority_metrics,
            },
            "technical": {
                "score": technical_score,
                "metrics": technical_metrics,
            },
        },
    }

    return result