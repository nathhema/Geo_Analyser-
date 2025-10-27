"""
analysis_engine.py

Core analysis logic for the GEO Analyzer backend. This module contains
no Flask code. It exposes helper functions and the master orchestrator
`run_full_analysis(url)` that returns a structured dictionary of scores.
"""
from __future__ import annotations

import datetime
import math
from typing import Dict, Any, Tuple, Optional
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
import trafilatura
import textstat

try:
    import whois  # python-whois
except Exception:  # pragma: no cover - defensive import
    whois = None  # type: ignore


# -------------------------------
# URL/Domain helpers
# -------------------------------

def get_domain(url: str) -> str:
    """Extract the registrable/base domain from a URL string.

    Examples:
    - https://www.example.co.uk/page -> example.co.uk
    - http://sub.domain.example.com/path -> example.com

    Since we avoid extra dependencies, we use heuristics and a small
    curated list of common second-level TLD combos. Fallback is the
    last two labels.
    """
    parsed = urlparse(url.strip())
    host = parsed.netloc.lower()

    # Remove credentials and port if present
    if "@" in host:
        host = host.split("@", 1)[-1]
    if ":" in host:
        host = host.split(":", 1)[0]

    # Remove leading common subdomain prefixes
    if host.startswith("www."):
        host = host[4:]

    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return host

    # Common multi-part public suffixes (not exhaustive, pragmatic)
    common_slds = {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.nz", "org.nz",
        "com.br", "com.mx", "com.tr", "com.hk", "com.sg",
        "co.jp", "co.kr", "co.in"
    }

    last_two = ".".join(labels[-2:])
    last_three = ".".join(labels[-3:])

    if last_two in common_slds or last_three in common_slds:
        # If the public suffix itself is two labels (e.g., co.uk), take three
        if last_two in common_slds and len(labels) >= 3:
            return ".".join(labels[-3:])
        # If the public suffix is three labels (rare in our set), take four
        if last_three in common_slds and len(labels) >= 4:
            return ".".join(labels[-4:])

    # Default heuristic: registrable domain is last two labels
    return last_two


# -------------------------------
# On-page analysis
# -------------------------------

def analyze_on_page(html_content: str, text_content: str) -> Dict[str, float]:
    """Analyze readability and heading structure.

    - clarity: Flesch reading ease score normalized to 0-100
    - structure: 100 if exactly one <h1>, else 20
    """
    # Readability score
    try:
        raw_score = textstat.flesch_reading_ease(text_content or "")
        # Normalize and cap to 0..100 for stability
        if not isinstance(raw_score, (int, float)) or math.isnan(raw_score):
            readability_score = 0.0
        else:
            readability_score = max(0.0, min(100.0, float(raw_score)))
    except Exception:
        readability_score = 0.0

    # Heading score
    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        h1_count = len(soup.find_all("h1"))
        heading_score = 100.0 if h1_count == 1 else 20.0
    except Exception:
        heading_score = 20.0

    return {
        "clarity": round(readability_score, 2),
        "structure": round(heading_score, 2),
    }


# -------------------------------
# Outbound link analysis
# -------------------------------

def _is_external_link(href: str, base_domain: str) -> bool:
    if not href:
        return False
    href_lower = href.strip().lower()
    if href_lower.startswith("mailto:") or href_lower.startswith("tel:"):
        return False
    parsed = urlparse(href_lower)
    if not parsed.netloc:
        # Relative URL -> assume internal
        return False
    link_domain = get_domain(href_lower)
    return link_domain != base_domain


def analyze_outbound_links(html_content: str, domain: str) -> Dict[str, float]:
    """Calculate link_quality based on external links to high-quality sources.

    If there are no external links, returns 50 by specification.
    """
    high_quality_tlds = [".edu", ".gov"]
    high_quality_domains = [
        "wikipedia.org", "reuters.com", "bbc.com", "nature.com"
    ]

    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        anchors = soup.find_all("a", href=True)
    except Exception:
        anchors = []

    external_links: list[str] = []
    for a in anchors:
        href = (a.get("href") or "").strip()
        try:
            if _is_external_link(href, domain):
                external_links.append(href)
        except Exception:
            continue

    if not external_links:
        return {"link_quality": 50.0}

    high_quality_count = 0
    for href in external_links:
        try:
            link_domain = get_domain(href)
            if any(link_domain.endswith(tld) for tld in high_quality_tlds):
                high_quality_count += 1
                continue
            if any(link_domain.endswith(hq) for hq in high_quality_domains):
                high_quality_count += 1
        except Exception:
            continue

    percent_hq = (high_quality_count / len(external_links)) * 100.0
    return {"link_quality": round(percent_hq, 2)}


# -------------------------------
# Trust pages check
# -------------------------------

def _head_or_get(url: str, timeout: float = 8.0) -> Optional[requests.Response]:
    """Attempt HEAD, fall back to GET on 405/403 or if HEAD fails."""
    headers = {
        "User-Agent": "GEO-Analyzer/1.0 (+https://example.com)"
    }
    try:
        resp = requests.head(url, allow_redirects=True, timeout=timeout, headers=headers)
        if resp.status_code in (403, 405):
            # Some servers disallow HEAD
            resp = requests.get(url, allow_redirects=True, timeout=timeout, headers=headers)
        return resp
    except Exception:
        try:
            return requests.get(url, allow_redirects=True, timeout=timeout, headers=headers)
        except Exception:
            return None


def check_trust_pages(url: str, domain: str) -> Dict[str, float]:
    """Check presence of common trust pages and score 33.3 each.

    Pages checked: /about, /contact, /privacy-policy
    """
    targets = [
        f"https://{domain}/about",
        f"https://{domain}/contact",
        f"https://{domain}/privacy-policy",
    ]

    score = 0.0
    for target_url in targets:
        resp = _head_or_get(target_url)
        if resp is not None and resp.status_code < 400:
            score += 33.3

    # Cap cumulative rounding variations at 100
    return {"trust_signals": round(min(score, 100.0), 2)}


# -------------------------------
# Domain age via WHOIS
# -------------------------------

def _extract_creation_date(whois_result: Any) -> Optional[datetime.datetime]:
    creation_date = getattr(whois_result, "creation_date", None)
    if isinstance(creation_date, list):
        # Choose the earliest valid date
        dates = [d for d in creation_date if isinstance(d, datetime.date)]
        if not dates:
            return None
        earliest = min(dates)
        if isinstance(earliest, datetime.datetime):
            return earliest
        return datetime.datetime.combine(earliest, datetime.time.min)
    if isinstance(creation_date, datetime.datetime):
        return creation_date
    if isinstance(creation_date, datetime.date):
        return datetime.datetime.combine(creation_date, datetime.time.min)
    return None


def get_domain_age(domain: str) -> Dict[str, float]:
    """Look up WHOIS data, compute age in years, score = min(age*10, 100).

    Returns 0 on any error.
    """
    try:
        if whois is None:
            return {"domain_age": 0.0}
        result = whois.whois(domain)
        created = _extract_creation_date(result)
        if not created:
            return {"domain_age": 0.0}
        now = datetime.datetime.utcnow()
        age_years = max(0.0, (now - created).days / 365.25)
        score = min(age_years * 10.0, 100.0)
        return {"domain_age": round(score, 2)}
    except Exception:
        return {"domain_age": 0.0}


# -------------------------------
# Orchestrator
# -------------------------------

def run_full_analysis(url: str) -> Dict[str, Any]:
    """Run the complete analysis workflow for a URL.

    - Fetch HTML via trafilatura.fetch_url
    - Extract clean text via trafilatura.extract
    - Compute individual metrics
    - Aggregate into pillar scores and overall weighted score
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A non-empty URL string is required")

    # Fetch HTML
    html = trafilatura.fetch_url(url)
    if not html:
        raise RuntimeError("Unable to fetch the provided URL")

    # Extract text content (may be None)
    try:
        text = trafilatura.extract(html) or ""
    except Exception:
        text = ""

    # Domain
    base_domain = get_domain(url)

    # Individual metrics
    on_page = analyze_on_page(html, text)
    outbound = analyze_outbound_links(html, base_domain)
    trust = check_trust_pages(url, base_domain)
    age = get_domain_age(base_domain)

    # Pillar scores
    clarity = on_page.get("clarity", 0.0)
    structure = on_page.get("structure", 0.0)
    link_quality = outbound.get("link_quality", 0.0)
    trust_signals = trust.get("trust_signals", 0.0)
    domain_age_score = age.get("domain_age", 0.0)

    content_pillar_score = (clarity + structure) / 2.0
    authority_pillar_score = (link_quality + trust_signals) / 2.0
    technical_pillar_score = domain_age_score

    # Weighted overall score
    overall_score = (
        content_pillar_score * 0.5 +
        authority_pillar_score * 0.3 +
        technical_pillar_score * 0.2
    )

    result: Dict[str, Any] = {
        "input": {"url": url, "domain": base_domain},
        "metrics": {
            "clarity": round(clarity, 2),
            "structure": round(structure, 2),
            "link_quality": round(link_quality, 2),
            "trust_signals": round(trust_signals, 2),
            "domain_age": round(domain_age_score, 2),
        },
        "pillars": {
            "content": round(content_pillar_score, 2),
            "authority": round(authority_pillar_score, 2),
            "technical": round(technical_pillar_score, 2),
        },
        "overall_score": round(overall_score, 2),
    }

    return result